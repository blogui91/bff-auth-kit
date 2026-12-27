import "server-only";

import type { Ecomoda } from "../core/ecomoda.js";
import type { LoginCredentials, RateLimited } from "../core/types.js";
import type { CookieJar } from "./cookie-jar.js";
import { logEcomodaError } from "./log-ecomoda-error.js";
import { startActivity } from "./session-activity.js";
import type { SessionCookies } from "./session-cookies.js";

// Lo que usan las Server Actions: llama a Ecomoda, guarda las cookies que
// tocan y dice qué pasó. Los resultados nunca llevan tokens, así que la action
// puede devolverlos a la pantalla. A dónde redirigir lo decide cada proyecto.

export type LoginOutcome =
  | { readonly kind: "authenticated" }
  | { readonly kind: "mfa-required" }
  | { readonly kind: "password-change-required" }
  | { readonly kind: "invalid-credentials" }
  | { readonly kind: "locked" }
  | RateLimited
  | { readonly kind: "unavailable" };

export type VerifyMfaOutcome =
  | { readonly kind: "authenticated" }
  | { readonly kind: "password-change-required" }
  // No hay reto MFA guardado (venció o nunca existió): hay que volver al login.
  | { readonly kind: "no-challenge" }
  | { readonly kind: "invalid-code" }
  | RateLimited
  | { readonly kind: "unavailable" };

export type ChangePasswordOutcome =
  | { readonly kind: "changed" }
  // La sesión restringida venció (o nunca existió): hay que volver al login.
  | { readonly kind: "expired" }
  | { readonly kind: "wrong-current-password" }
  | { readonly kind: "password-rejected" }
  | RateLimited
  | { readonly kind: "unavailable" };

export function createSignIn<Portal extends string>(
  ecomoda: Pick<Ecomoda<Portal>, "login" | "verifyMfa" | "changePassword">,
  cookies: SessionCookies,
) {
  async function login(
    jar: CookieJar,
    credentials: LoginCredentials<Portal>,
  ): Promise<LoginOutcome> {
    try {
      const result = await ecomoda.login(
        credentials,
        cookies.getOrCreateDeviceId(jar),
      );

      switch (result.kind) {
        case "authenticated":
          cookies.saveSessionCookies(
            jar,
            result.session,
            startActivity(new Date()),
          );
          return { kind: "authenticated" };
        case "mfa-required":
          cookies.saveMfaCookie(jar, result.challenge);
          return { kind: "mfa-required" };
        case "password-change-required":
          cookies.savePasswordChangeCookie(jar, result.session);
          return { kind: "password-change-required" };
        default:
          return result;
      }
    } catch (error) {
      logEcomodaError(error);

      return { kind: "unavailable" };
    }
  }

  async function verifyMfa(
    jar: CookieJar,
    code: string,
  ): Promise<VerifyMfaOutcome> {
    const challengeToken = cookies.readMfaToken(jar);

    if (!challengeToken) return { kind: "no-challenge" };

    try {
      const result = await ecomoda.verifyMfa(
        challengeToken,
        code,
        cookies.getOrCreateDeviceId(jar),
      );

      switch (result.kind) {
        case "authenticated":
          cookies.saveSessionCookies(
            jar,
            result.session,
            startActivity(new Date()),
          );
          return { kind: "authenticated" };
        case "password-change-required":
          cookies.savePasswordChangeCookie(jar, result.session);
          return { kind: "password-change-required" };
        default:
          return result;
      }
    } catch (error) {
      logEcomodaError(error);

      return { kind: "unavailable" };
    }
  }

  async function changePassword(
    jar: CookieJar,
    currentPassword: string,
    newPassword: string,
  ): Promise<ChangePasswordOutcome> {
    const accessToken = cookies.readPasswordChangeToken(jar);

    if (!accessToken) return { kind: "expired" };

    try {
      const result = await ecomoda.changePassword(
        accessToken,
        currentPassword,
        newPassword,
      );

      // Hay que entrar otra vez con la contraseña nueva.
      if (result.kind === "changed") cookies.clearSessionCookies(jar);

      return result;
    } catch (error) {
      logEcomodaError(error);

      return { kind: "unavailable" };
    }
  }

  return { login, verifyMfa, changePassword };
}
