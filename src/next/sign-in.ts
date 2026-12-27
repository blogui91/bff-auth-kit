import "server-only";

import type { AuthBackend } from "../core/backend.js";
import type { RateLimited } from "../core/types.js";
import type { CookieJar } from "./cookie-jar.js";
import { logServiceError } from "./log-service-error.js";
import { startActivity } from "./session-activity.js";
import type { SessionCookies } from "./session-cookies.js";

// Lo que usan las Server Actions: llama al backend, guarda las cookies
// que tocan y dice qué pasó. Los resultados nunca llevan tokens, así que la action
// puede devolverlos a la pantalla. A dónde redirigir lo decide cada proyecto.

export type LoginOutcome =
  | { readonly kind: "authenticated" }
  | { readonly kind: "mfa-required" }
  | { readonly kind: "password-change-required" }
  | { readonly kind: "invalid-credentials" }
  | { readonly kind: "locked" }
  | { readonly kind: "rejected"; readonly reason: string }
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

export function createSignIn<Credentials>(
  backend: Pick<
    AuthBackend<Credentials>,
    "login" | "verifyMfa" | "changePassword"
  >,
  cookies: SessionCookies,
) {
  async function login(
    jar: CookieJar,
    credentials: Credentials,
  ): Promise<LoginOutcome> {
    try {
      const result = await backend.login(credentials, {
        deviceId: cookies.getOrCreateDeviceId(jar),
      });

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
      logServiceError(error);

      return { kind: "unavailable" };
    }
  }

  async function verifyMfa(
    jar: CookieJar,
    code: string,
  ): Promise<VerifyMfaOutcome> {
    if (!backend.verifyMfa) throw notImplemented("verifyMfa");

    const challengeToken = cookies.readMfaToken(jar);

    if (!challengeToken) return { kind: "no-challenge" };

    try {
      const result = await backend.verifyMfa(challengeToken, code, {
        deviceId: cookies.getOrCreateDeviceId(jar),
      });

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
      logServiceError(error);

      return { kind: "unavailable" };
    }
  }

  async function changePassword(
    jar: CookieJar,
    currentPassword: string,
    newPassword: string,
  ): Promise<ChangePasswordOutcome> {
    if (!backend.changePassword) throw notImplemented("changePassword");

    const accessToken = cookies.readPasswordChangeToken(jar);

    if (!accessToken) return { kind: "expired" };

    try {
      const result = await backend.changePassword(
        accessToken,
        currentPassword,
        newPassword,
      );

      // Hay que entrar otra vez con la contraseña nueva.
      if (result.kind === "changed") cookies.clearSessionCookies(jar);

      return result;
    } catch (error) {
      logServiceError(error);

      return { kind: "unavailable" };
    }
  }

  return { login, verifyMfa, changePassword };
}

function notImplemented(method: string): Error {
  return new Error(`createAuth: el backend no tiene ${method}`);
}
