import type {
  MfaChallenge,
  PasswordChangeSession,
  Session,
} from "../core/types.js";
import type { CookieJar, CookieOptions } from "../next/cookie-jar.js";
import type { TokenVerification } from "../next/jwt-verifier.js";
import type {
  SessionActivity,
  SessionLimits,
} from "../next/session-activity.js";
import {
  createSessionCookies,
  encodeActivity,
} from "../next/session-cookies.js";

// 5 minutos de inactividad y 8 horas máximo.
export const LIMITS: SessionLimits = {
  idleSeconds: 5 * 60,
  absoluteSeconds: 8 * 60 * 60,
};

export const testCookies = createSessionCookies("app", LIMITS);
export const AUTH_COOKIE = testCookies.names;

export type TestUser = {
  readonly id: string;
  readonly role: "admin" | "member";
};

export const NOW = new Date("2026-01-01T09:00:00.000Z");

// Llave de prueba para firmar la cookie de actividad (AUTH_SESSION_SECRET).
export const TEST_SECRET = "s".repeat(43);

export function after(base: Date, seconds: number): Date {
  return new Date(base.getTime() + seconds * 1000);
}

export function aSession(overrides: Partial<Session> = {}): Session {
  return {
    accessToken: "access-1",
    accessTokenExpiresAt: after(NOW, 15 * 60),
    refreshToken: "refresh-1",
    ...overrides,
  };
}

export function aPasswordChangeSession(): PasswordChangeSession {
  return {
    accessToken: "restricted-access-1",
    accessTokenExpiresAt: after(NOW, 15 * 60),
  };
}

export function aChallenge(): MfaChallenge {
  return { token: "mfa-token-1", expiresAt: after(NOW, 5 * 60) };
}

export function anActivity(
  startedAt: Date = NOW,
  lastActivityAt: Date = startedAt,
): SessionActivity {
  return { startedAt, lastActivityAt };
}

export function aValidVerification(
  overrides: Partial<
    Extract<TokenVerification<TestUser>, { status: "valid" }>
  > = {},
): TokenVerification<TestUser> {
  return {
    status: "valid",
    user: { id: "user-1", role: "member" },
    expiresAt: after(NOW, 15 * 60),
    ...overrides,
  };
}

// Jar en memoria: guarda lo que se escribe y anota lo que se borra.
export class FakeCookieJar implements CookieJar {
  readonly cookies = new Map<
    string,
    { value: string; options?: CookieOptions }
  >();
  readonly deleted: string[] = [];

  constructor(initial: Record<string, string> = {}) {
    for (const [name, value] of Object.entries(initial)) {
      this.cookies.set(name, { value });
    }
  }

  get(name: string): string | undefined {
    return this.cookies.get(name)?.value;
  }

  set(name: string, value: string, options: CookieOptions): void {
    this.cookies.set(name, { value, options });
  }

  delete(name: string): void {
    this.deleted.push(name);
    this.cookies.delete(name);
  }

  optionsOf(name: string): CookieOptions | undefined {
    return this.cookies.get(name)?.options;
  }
}

// Dispositivo que ya tiene el navegador de las pruebas (debe ser un UUID).
export const DEVICE_ID = "5f0c3a52-8d0e-4d1e-9a39-6a0c2f6f7b11";

type StoredCookies = {
  readonly accessToken?: string;
  readonly refreshToken?: string;
  readonly activity?: SessionActivity;
  readonly mfaToken?: string;
  readonly passwordChangeToken?: string;
};

// Un jar con las cookies que traería el navegador, incluido su dispositivo.
// La actividad va firmada con TEST_SECRET, igual que la escribe session-cookies.ts.
export function jarWith(stored: StoredCookies = {}): FakeCookieJar {
  const initial: Record<string, string> = { [AUTH_COOKIE.device]: DEVICE_ID };

  if (stored.accessToken) initial[AUTH_COOKIE.access] = stored.accessToken;
  if (stored.refreshToken) initial[AUTH_COOKIE.refresh] = stored.refreshToken;
  if (stored.activity) {
    initial[AUTH_COOKIE.active] = encodeActivity(stored.activity, TEST_SECRET);
  }
  if (stored.mfaToken) initial[AUTH_COOKIE.mfa] = stored.mfaToken;
  if (stored.passwordChangeToken) {
    initial[AUTH_COOKIE.passwordChange] = stored.passwordChangeToken;
  }

  return new FakeCookieJar(initial);
}
