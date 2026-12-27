import "server-only";

import { randomUUID } from "node:crypto";
import type {
  MfaChallenge,
  PasswordChangeSession,
  Session,
} from "../core/types.js";
import { baseCookieOptions, type CookieJar } from "./cookie-jar.js";
import type { SessionActivity, SessionLimits } from "./session-activity.js";
import { getSessionSecret } from "./session-secret.js";
import { signValue, verifySignedValue } from "./signed-value.js";

// Todas las cookies de la sesión. Son HttpOnly: el navegador las guarda y las
// envía, pero JavaScript no puede leerlas. En producción llevan el prefijo
// __Host-, que obliga a Secure, Path=/ y a no tener Domain.

const DEVICE_COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 365;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type StoredSession = {
  readonly accessToken: string | null;
  readonly refreshToken: string | null;
  readonly activity: SessionActivity | null;
};

export type SessionCookies = ReturnType<typeof createSessionCookies>;

export function cookieNames(cookiePrefix: string) {
  const host = process.env.NODE_ENV === "production" ? "__Host-" : "";
  const prefix = `${host}${cookiePrefix}`;

  return {
    access: `${prefix}_access`,
    refresh: `${prefix}_refresh`,
    passwordChange: `${prefix}_pwd_change`,
    mfa: `${prefix}_mfa`,
    active: `${prefix}_active`,
    device: `${prefix}_device`,
  };
}

export function createSessionCookies(
  cookiePrefix: string,
  limits: SessionLimits,
) {
  const names = cookieNames(cookiePrefix);

  // Las de la sesión. La del dispositivo no está aquí: sobrevive al logout.
  const sessionCookies = [
    names.access,
    names.refresh,
    names.active,
    names.passwordChange,
    names.mfa,
  ];

  function readSessionCookies(jar: CookieJar): StoredSession {
    const signedActivity = jar.get(names.active);

    return {
      accessToken: jar.get(names.access) ?? null,
      refreshToken: jar.get(names.refresh) ?? null,
      activity: signedActivity
        ? decodeActivity(signedActivity, getSessionSecret())
        : null,
    };
  }

  function saveSessionCookies(
    jar: CookieJar,
    session: Session,
    activity: SessionActivity,
  ): void {
    jar.set(names.access, session.accessToken, {
      ...baseCookieOptions(),
      expires: session.accessTokenExpiresAt,
    });
    if (session.refreshToken) {
      // Vive solo lo que le queda a la sesión de su duración máxima.
      jar.set(names.refresh, session.refreshToken, {
        ...baseCookieOptions(),
        maxAge: remainingAbsoluteSeconds(activity),
      });
    } else {
      jar.delete(names.refresh);
    }
    saveActivityCookie(jar, activity);
    jar.delete(names.passwordChange);
    jar.delete(names.mfa);
  }

  function saveActivityCookie(jar: CookieJar, activity: SessionActivity): void {
    jar.set(names.active, encodeActivity(activity, getSessionSecret()), {
      ...baseCookieOptions(),
      maxAge: limits.idleSeconds,
    });
  }

  // La sesión restringida y el reto MFA borran todo lo demás: el usuario no
  // queda con una sesión completa a medias.
  function savePasswordChangeCookie(
    jar: CookieJar,
    session: PasswordChangeSession,
  ): void {
    jar.set(names.passwordChange, session.accessToken, {
      ...baseCookieOptions(),
      expires: session.accessTokenExpiresAt,
    });
    deleteSessionCookies(jar, names.passwordChange);
  }

  function saveMfaCookie(jar: CookieJar, challenge: MfaChallenge): void {
    jar.set(names.mfa, challenge.token, {
      ...baseCookieOptions(),
      expires: challenge.expiresAt,
    });
    deleteSessionCookies(jar, names.mfa);
  }

  function readMfaToken(jar: CookieJar): string | null {
    return jar.get(names.mfa) ?? null;
  }

  function readPasswordChangeToken(jar: CookieJar): string | null {
    return jar.get(names.passwordChange) ?? null;
  }

  function clearSessionCookies(jar: CookieJar): void {
    deleteSessionCookies(jar);
  }

  // Identificador del navegador: se manda al backend en login, MFA y refresh.
  function getOrCreateDeviceId(jar: CookieJar): string {
    const existing = jar.get(names.device);

    if (existing && UUID_PATTERN.test(existing)) return existing;

    const deviceId = randomUUID();

    jar.set(names.device, deviceId, {
      ...baseCookieOptions(),
      maxAge: DEVICE_COOKIE_MAX_AGE_SECONDS,
    });

    return deviceId;
  }

  function deleteSessionCookies(jar: CookieJar, keep?: string): void {
    for (const name of sessionCookies) {
      if (name !== keep) jar.delete(name);
    }
  }

  function remainingAbsoluteSeconds(activity: SessionActivity): number {
    const elapsed = Math.floor(
      (Date.now() - activity.startedAt.getTime()) / 1000,
    );

    return Math.max(1, limits.absoluteSeconds - elapsed);
  }

  return {
    names,
    readSessionCookies,
    saveSessionCookies,
    saveActivityCookie,
    savePasswordChangeCookie,
    saveMfaCookie,
    readMfaToken,
    readPasswordChangeToken,
    clearSessionCookies,
    getOrCreateDeviceId,
  };
}

// La marca de actividad va firmada con HMAC: si alguien la edita para alargar
// su sesión, la firma no coincide y se trata como ausente.

const ACTIVITY_PURPOSE = "session-activity";

function isTimestamp(value: unknown): value is number {
  return Number.isSafeInteger(value) && Number(value) > 0;
}

export function encodeActivity(
  activity: SessionActivity,
  secret: string,
): string {
  const payload = JSON.stringify({
    s: activity.startedAt.getTime(),
    a: activity.lastActivityAt.getTime(),
  });

  return signValue(payload, ACTIVITY_PURPOSE, secret);
}

export function decodeActivity(
  signed: string,
  secret: string,
): SessionActivity | null {
  const value = verifySignedValue(signed, ACTIVITY_PURPOSE, secret);

  if (value === null) return null;

  let payload: { s?: unknown; a?: unknown } | null;

  try {
    payload = JSON.parse(value);
  } catch {
    return null;
  }

  if (!isTimestamp(payload?.s) || !isTimestamp(payload?.a)) return null;

  return {
    startedAt: new Date(payload.s),
    lastActivityAt: new Date(payload.a),
  };
}
