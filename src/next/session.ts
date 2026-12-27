import "server-only";

import type { NextRequest, NextResponse } from "next/server";
import type { RefreshResult } from "../core/types.js";
import type {
  AuthenticatedUser,
  TokenVerification,
  VerifyAccessToken,
} from "./access-token.js";
import { type CookieJar, proxyCookieJar } from "./cookie-jar.js";
import { logEcomodaError } from "./log-ecomoda-error.js";
import type { Refresh } from "./refresh-once.js";
import {
  checkActivity,
  type SessionLimits,
  touchActivity,
} from "./session-activity.js";
import type { SessionCookies } from "./session-cookies.js";

// Si al access token le queda un minuto o menos, se renueva antes de usarlo.
const REFRESH_MARGIN_MS = 60_000;

export type SessionEndReason = "idle" | "absolute" | "invalid" | "rejected";

export type SessionResolution<Role extends string = string> =
  | { readonly kind: "anonymous" }
  | { readonly kind: "authenticated"; readonly user: AuthenticatedUser<Role> }
  | { readonly kind: "ended"; readonly reason: SessionEndReason }
  | { readonly kind: "unavailable" };

export type RequestSession = {
  readonly resolution: SessionResolution;
  // Copia a la respuesta las cookies que se renovaron o borraron.
  applyCookies(response: NextResponse): NextResponse;
};

type ResolveOptions = {
  readonly now?: Date;
  readonly countsAsActivity?: boolean;
};

export type SessionParts<Role extends string> = {
  readonly cookies: SessionCookies;
  readonly limits: SessionLimits;
  readonly verifyAccessToken: VerifyAccessToken<Role>;
  readonly refreshOnce: Refresh;
  readonly logout: (refreshToken: string) => Promise<void>;
};

export function createSession<Role extends string>({
  cookies,
  limits,
  verifyAccessToken,
  refreshOnce,
  logout,
}: SessionParts<Role>) {
  // Decide si la petición tiene una sesión válida. Lo usa el proxy en cada
  // petición: revisa inactividad y duración máxima, verifica el access token y
  // lo renueva cuando hace falta. Escribe en el jar las cookies que cambien.
  async function resolveSession(
    jar: CookieJar,
    { now = new Date(), countsAsActivity = true }: ResolveOptions = {},
  ): Promise<SessionResolution<Role>> {
    const stored = cookies.readSessionCookies(jar);

    if (!stored.accessToken && !stored.refreshToken && !stored.activity) {
      return { kind: "anonymous" };
    }

    // Hay tokens pero no una marca de actividad válida: se perdió o la editaron.
    if (!stored.activity) return endWith(jar, "idle");

    const status = checkActivity(stored.activity, now, limits);

    if (status === "absolute-expired") return endWith(jar, "absolute");
    if (status === "idle-expired") return endWith(jar, "idle");

    const activity = countsAsActivity
      ? touchActivity(stored.activity, now)
      : stored.activity;

    const current: TokenVerification<Role> = stored.accessToken
      ? await verifyAccessToken(stored.accessToken)
      : { status: "expired" };

    if (current.status === "invalid") return endWith(jar, "invalid");

    if (
      current.status === "valid" &&
      current.expiresAt.getTime() - now.getTime() > REFRESH_MARGIN_MS
    ) {
      if (countsAsActivity) cookies.saveActivityCookie(jar, activity);

      return { kind: "authenticated", user: current.user };
    }

    if (!stored.refreshToken) return endWith(jar, "invalid");

    let result: RefreshResult;

    try {
      result = await refreshOnce(
        stored.refreshToken,
        cookies.getOrCreateDeviceId(jar),
      );
    } catch (error) {
      logEcomodaError(error);

      // Ecomoda no respondió. Si el token actual aún sirve, la sesión sigue; si
      // no, se avisa sin cerrar la sesión para que el usuario pueda reintentar.
      if (current.status === "valid") {
        if (countsAsActivity) cookies.saveActivityCookie(jar, activity);

        return { kind: "authenticated", user: current.user };
      }

      return { kind: "unavailable" };
    }

    if (result.kind === "rejected") return endWith(jar, "rejected");

    // Lo que entrega Ecomoda se verifica igual que lo que trae el navegador.
    const renewed = await verifyAccessToken(result.session.accessToken);

    if (renewed.status !== "valid") return endWith(jar, "invalid");

    cookies.saveSessionCookies(jar, result.session, activity);

    return { kind: "authenticated", user: renewed.user };
  }

  // Cierra la sesión en Ecomoda y borra las cookies. Las cookies se borran
  // aunque Ecomoda falle: el usuario siempre sale.
  async function endSession(jar: CookieJar): Promise<void> {
    const { refreshToken } = cookies.readSessionCookies(jar);

    try {
      if (refreshToken) await logout(refreshToken);
    } catch (error) {
      logEcomodaError(error);
    } finally {
      cookies.clearSessionCookies(jar);
    }
  }

  async function endWith(
    jar: CookieJar,
    reason: SessionEndReason,
  ): Promise<SessionResolution<Role>> {
    await endSession(jar);

    return { kind: "ended", reason };
  }

  // Para el proxy: ahí no existe cookies() de next/headers.
  async function resolveRequestSession(
    request: NextRequest,
  ): Promise<RequestSession> {
    const jar = proxyCookieJar(request);
    const resolution = await resolveSession(jar);

    return { resolution, applyCookies: jar.applyTo };
  }

  // Para páginas y Server Actions: solo lee, no renueva ni escribe cookies (el
  // proxy ya lo hizo en esta petición). Cualquier duda devuelve null.
  async function readCurrentUser(
    jar: CookieJar,
    now: Date = new Date(),
  ): Promise<AuthenticatedUser<Role> | null> {
    const { accessToken, activity } = cookies.readSessionCookies(jar);

    if (!accessToken || !activity) return null;

    if (checkActivity(activity, now, limits) !== "active") return null;

    const verification = await verifyAccessToken(accessToken);

    return verification.status === "valid" ? verification.user : null;
  }

  return { resolveSession, endSession, resolveRequestSession, readCurrentUser };
}
