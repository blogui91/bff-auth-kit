import "server-only";

import type { NextRequest, NextResponse } from "next/server";
import type { SessionTokens } from "../core/backend.js";
import type { RefreshResult } from "../core/types.js";
import { type CookieJar, proxyCookieJar } from "./cookie-jar.js";
import type { TokenVerification, VerifyAccessToken } from "./jwt-verifier.js";
import { logServiceError } from "./log-service-error.js";
import type { Refresh } from "./refresh-once.js";
import {
  checkActivity,
  type SessionLimits,
  touchActivity,
} from "./session-activity.js";
import type { SessionCookies } from "./session-cookies.js";

// Si al access token le queda un minuto o menos, se renueva antes de usarlo.
const REFRESH_MARGIN_MS = 60_000;

// "expired": venció el access token y no hay con qué renovarlo.
export type SessionEndReason =
  | "idle"
  | "absolute"
  | "expired"
  | "invalid"
  | "rejected";

export type SessionResolution<User = unknown> =
  | { readonly kind: "anonymous" }
  | { readonly kind: "authenticated"; readonly user: User }
  | { readonly kind: "ended"; readonly reason: SessionEndReason }
  | { readonly kind: "unavailable" };

export type RequestSession = {
  readonly resolution: SessionResolution;
  // Copia a la respuesta las cookies que se renovaron o borraron.
  applyCookies(response: NextResponse): NextResponse;
};

export type CurrentSession<User> = {
  readonly user: User;
  readonly accessToken: string;
};

type ResolveOptions = {
  readonly now?: Date;
  readonly countsAsActivity?: boolean;
};

export type SessionParts<User> = {
  readonly cookies: SessionCookies;
  readonly limits: SessionLimits;
  readonly verifyAccessToken: VerifyAccessToken<User>;
  // Solo si el backend los tiene.
  readonly refreshOnce?: Refresh;
  readonly logout?: (tokens: SessionTokens) => Promise<void>;
};

export function createSession<User>({
  cookies,
  limits,
  verifyAccessToken,
  refreshOnce,
  logout,
}: SessionParts<User>) {
  // Decide si la petición tiene una sesión válida. Lo usa el proxy en cada
  // petición: revisa inactividad y duración máxima, verifica el access token y
  // lo renueva cuando hace falta. Escribe en el jar las cookies que cambien.
  async function resolveSession(
    jar: CookieJar,
    { now = new Date(), countsAsActivity = true }: ResolveOptions = {},
  ): Promise<SessionResolution<User>> {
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

    // La sesión sigue con el token que ya tiene.
    const stayWith = (user: User): SessionResolution<User> => {
      if (countsAsActivity) cookies.saveActivityCookie(jar, activity);

      return { kind: "authenticated", user };
    };

    const current = stored.accessToken
      ? await verify(stored.accessToken)
      : ({ status: "expired" } as const);

    if (current.status === "unavailable") return { kind: "unavailable" };
    if (current.status === "invalid") return endWith(jar, "invalid");

    const canRefresh = refreshOnce && stored.refreshToken;

    if (current.status === "valid") {
      const expiresSoon =
        current.expiresAt !== undefined &&
        current.expiresAt.getTime() - now.getTime() <= REFRESH_MARGIN_MS;

      if (!expiresSoon || !canRefresh) return stayWith(current.user);
    }

    if (!refreshOnce || !stored.refreshToken) return endWith(jar, "expired");

    let result: RefreshResult;

    try {
      result = await refreshOnce(stored.refreshToken, {
        deviceId: cookies.getOrCreateDeviceId(jar),
      });
    } catch (error) {
      logServiceError(error);

      // El servicio no respondió. Si el token actual aún sirve, la sesión sigue; si
      // no, se avisa sin cerrar la sesión para que el usuario pueda reintentar.
      return current.status === "valid"
        ? stayWith(current.user)
        : { kind: "unavailable" };
    }

    if (result.kind === "rejected") return endWith(jar, "rejected");

    // Se guarda antes de verificar: el refresh anterior quizá ya no sirve, y si
    // el servicio falla justo ahora se perdería la sesión.
    cookies.saveSessionCookies(
      jar,
      {
        ...result.session,
        refreshToken: result.session.refreshToken ?? stored.refreshToken,
      },
      activity,
    );

    // Lo que entrega el servicio se verifica igual que lo que trae el navegador.
    const renewed = await verify(result.session.accessToken);

    if (renewed.status === "unavailable") return { kind: "unavailable" };
    if (renewed.status !== "valid") return endWith(jar, "invalid");

    return { kind: "authenticated", user: renewed.user };
  }

  // Que el servicio no pueda decir si el token sirve no significa que no sirva.
  async function verify(
    token: string,
  ): Promise<TokenVerification<User> | { readonly status: "unavailable" }> {
    try {
      return await verifyAccessToken(token);
    } catch (error) {
      logServiceError(error);

      return { status: "unavailable" };
    }
  }

  // Cierra la sesión en el servicio y borra las cookies. Las cookies se borran
  // aunque el servicio falle: el usuario siempre sale.
  async function endSession(jar: CookieJar): Promise<void> {
    const { accessToken, refreshToken } = cookies.readSessionCookies(jar);

    try {
      if (logout && (accessToken || refreshToken)) {
        await logout({ accessToken, refreshToken });
      }
    } catch (error) {
      logServiceError(error);
    } finally {
      cookies.clearSessionCookies(jar);
    }
  }

  async function endWith(
    jar: CookieJar,
    reason: SessionEndReason,
  ): Promise<SessionResolution<User>> {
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
  async function readCurrentSession(
    jar: CookieJar,
    now: Date = new Date(),
  ): Promise<CurrentSession<User> | null> {
    const { accessToken, activity } = cookies.readSessionCookies(jar);

    if (!accessToken || !activity) return null;

    if (checkActivity(activity, now, limits) !== "active") return null;

    const verification = await verify(accessToken);

    return verification.status === "valid"
      ? { user: verification.user, accessToken }
      : null;
  }

  return {
    resolveSession,
    endSession,
    resolveRequestSession,
    readCurrentSession,
  };
}
