import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EcomodaError } from "../core/ecomoda.js";
import {
  AUTH_COOKIE,
  after,
  anActivity,
  aSession,
  aValidVerification,
  DEVICE_ID,
  type FakeCookieJar,
  jarWith,
  LIMITS,
  NOW,
  TEST_SECRET,
  type TestRole,
  testCookies,
} from "../test-support/fixtures.js";
import type { VerifyAccessToken } from "./access-token.js";
import type { Refresh } from "./refresh-once.js";
import { createSession } from "./session.js";

const verifyAccessToken = vi.fn<VerifyAccessToken<TestRole>>();
const refreshOnce = vi.fn<Refresh>();
const logout = vi.fn<(refreshToken: string) => Promise<void>>();
const { readSessionCookies } = testCookies;
const { resolveSession } = createSession({
  cookies: testCookies,
  limits: LIMITS,
  verifyAccessToken,
  refreshOnce,
  logout,
});

const SESSION_COOKIE_NAMES = [
  AUTH_COOKIE.access,
  AUTH_COOKIE.refresh,
  AUTH_COOKIE.active,
  AUTH_COOKIE.passwordChange,
  AUTH_COOKIE.mfa,
];

const activeSession = {
  accessToken: "access-1",
  refreshToken: "refresh-1",
  activity: anActivity(NOW, NOW),
};

function wasCleared(jar: FakeCookieJar): boolean {
  return SESSION_COOKIE_NAMES.every((name) => jar.deleted.includes(name));
}

// Ninguna cookie de sesión se escribió ni se borró.
function untouched(jar: FakeCookieJar): boolean {
  return (
    jar.deleted.length === 0 &&
    SESSION_COOKIE_NAMES.every((name) => jar.optionsOf(name) === undefined)
  );
}

beforeEach(() => {
  vi.stubEnv("AUTH_SESSION_SECRET", TEST_SECRET);
  verifyAccessToken.mockReset();
  refreshOnce.mockReset();
  logout.mockReset().mockResolvedValue(undefined);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("resolveSession", () => {
  describe("sin sesión o con sesión inconsistente", () => {
    it("devuelve anonymous sin tocar nada cuando no hay cookies", async () => {
      const jar = jarWith();

      await expect(resolveSession(jar, { now: NOW })).resolves.toEqual({
        kind: "anonymous",
      });
      expect(untouched(jar)).toBe(true);
      expect(logout).not.toHaveBeenCalled();
    });

    it("cierra la sesión por 'idle' si hay tokens pero la marca de actividad falta o es inválida", async () => {
      const jar = jarWith({
        accessToken: "access-1",
        refreshToken: "refresh-1",
      });

      await expect(resolveSession(jar, { now: NOW })).resolves.toEqual({
        kind: "ended",
        reason: "idle",
      });
      expect(logout).toHaveBeenCalledWith("refresh-1");
      expect(wasCleared(jar)).toBe(true);
    });
  });

  describe("límites de tiempo", () => {
    it("termina por inactividad exactamente en el límite", async () => {
      const jar = jarWith(activeSession);

      const result = await resolveSession(jar, {
        now: after(NOW, LIMITS.idleSeconds),
      });

      expect(result).toEqual({ kind: "ended", reason: "idle" });
      expect(verifyAccessToken).not.toHaveBeenCalled();
      expect(logout).toHaveBeenCalledWith("refresh-1");
      expect(readSessionCookies(jar).refreshToken).toBeNull();
    });

    it("termina por duración absoluta aunque haya habido actividad reciente", async () => {
      const jar = jarWith({
        ...activeSession,
        activity: anActivity(NOW, after(NOW, LIMITS.absoluteSeconds - 5)),
      });

      const result = await resolveSession(jar, {
        now: after(NOW, LIMITS.absoluteSeconds),
      });

      expect(result).toEqual({ kind: "ended", reason: "absolute" });
      expect(verifyAccessToken).not.toHaveBeenCalled();
    });
  });

  describe("access token vigente", () => {
    it("autentica, registra la actividad y no llama a refresh", async () => {
      const jar = jarWith(activeSession);
      const now = after(NOW, 120);
      verifyAccessToken.mockResolvedValue(
        aValidVerification({ expiresAt: after(now, 10 * 60) }),
      );

      const result = await resolveSession(jar, { now });

      expect(result).toEqual({
        kind: "authenticated",
        user: { id: "user-1", role: "employee" },
      });
      expect(readSessionCookies(jar).activity).toEqual({
        startedAt: NOW,
        lastActivityAt: now,
      });
      expect(jar.optionsOf(AUTH_COOKIE.access)).toBeUndefined();
      expect(jar.deleted).toEqual([]);
      expect(refreshOnce).not.toHaveBeenCalled();
    });

    it("no registra actividad cuando la petición no cuenta como actividad", async () => {
      const jar = jarWith(activeSession);
      const now = after(NOW, 120);
      verifyAccessToken.mockResolvedValue(
        aValidVerification({ expiresAt: after(now, 10 * 60) }),
      );

      const result = await resolveSession(jar, {
        now,
        countsAsActivity: false,
      });

      expect(result.kind).toBe("authenticated");
      expect(untouched(jar)).toBe(true);
      expect(readSessionCookies(jar).activity).toEqual(activeSession.activity);
    });

    it("termina por 'invalid' y borra todo si el token no es de confianza", async () => {
      const jar = jarWith(activeSession);
      verifyAccessToken.mockResolvedValue({ status: "invalid" });

      const result = await resolveSession(jar, { now: after(NOW, 10) });

      expect(result).toEqual({ kind: "ended", reason: "invalid" });
      expect(refreshOnce).not.toHaveBeenCalled();
      expect(wasCleared(jar)).toBe(true);
    });
  });

  describe("renovación", () => {
    it("renueva cuando al token le queda un minuto o menos", async () => {
      const jar = jarWith(activeSession);
      const now = after(NOW, 120);
      verifyAccessToken
        .mockResolvedValueOnce(
          aValidVerification({ expiresAt: after(now, 60) }),
        )
        .mockResolvedValueOnce(aValidVerification());
      refreshOnce.mockResolvedValue({
        kind: "refreshed",
        session: aSession({
          accessToken: "access-2",
          refreshToken: "refresh-2",
        }),
      });

      const result = await resolveSession(jar, { now });

      expect(result.kind).toBe("authenticated");
      expect(refreshOnce).toHaveBeenCalledWith("refresh-1", DEVICE_ID);
      expect(readSessionCookies(jar)).toMatchObject({
        accessToken: "access-2",
        refreshToken: "refresh-2",
      });
    });

    it("no reinicia el límite absoluto de 8 horas al renovar", async () => {
      const startedAt = NOW;
      const now = after(NOW, 3 * 60 * 60);
      const jar = jarWith({
        ...activeSession,
        activity: anActivity(startedAt, after(now, -30)),
      });
      verifyAccessToken
        .mockResolvedValueOnce({ status: "expired" })
        .mockResolvedValueOnce(aValidVerification());
      refreshOnce.mockResolvedValue({
        kind: "refreshed",
        session: aSession({ accessToken: "access-2" }),
      });

      await resolveSession(jar, { now });

      expect(readSessionCookies(jar).activity).toEqual({
        startedAt,
        lastActivityAt: now,
      });
    });

    it("renueva cuando el access token ya expiró", async () => {
      const jar = jarWith(activeSession);
      verifyAccessToken
        .mockResolvedValueOnce({ status: "expired" })
        .mockResolvedValueOnce(aValidVerification());
      refreshOnce.mockResolvedValue({
        kind: "refreshed",
        session: aSession({ accessToken: "access-2" }),
      });

      const result = await resolveSession(jar, { now: after(NOW, 30) });

      expect(result.kind).toBe("authenticated");
      expect(refreshOnce).toHaveBeenCalledTimes(1);
    });

    it("renueva cuando falta la cookie del access token pero hay refresh token", async () => {
      const jar = jarWith({
        refreshToken: "refresh-1",
        activity: anActivity(),
      });
      verifyAccessToken.mockResolvedValue(aValidVerification());
      refreshOnce.mockResolvedValue({
        kind: "refreshed",
        session: aSession({ accessToken: "access-2" }),
      });

      const result = await resolveSession(jar, { now: after(NOW, 30) });

      expect(result.kind).toBe("authenticated");
      expect(refreshOnce).toHaveBeenCalledWith("refresh-1", DEVICE_ID);
      expect(readSessionCookies(jar).accessToken).toBe("access-2");
    });

    it("termina por 'invalid' si el token expiró y no hay refresh token", async () => {
      const jar = jarWith({ accessToken: "access-1", activity: anActivity() });
      verifyAccessToken.mockResolvedValue({ status: "expired" });

      const result = await resolveSession(jar, { now: after(NOW, 30) });

      expect(result).toEqual({ kind: "ended", reason: "invalid" });
      expect(refreshOnce).not.toHaveBeenCalled();
    });

    it("termina por 'rejected' y limpia la sesión cuando Ecomoda rechaza el refresh", async () => {
      const jar = jarWith(activeSession);
      verifyAccessToken.mockResolvedValue({ status: "expired" });
      refreshOnce.mockResolvedValue({ kind: "rejected" });

      const result = await resolveSession(jar, { now: after(NOW, 30) });

      expect(result).toEqual({ kind: "ended", reason: "rejected" });
      expect(wasCleared(jar)).toBe(true);
    });

    it("no guarda la sesión renovada si su token no pasa la verificación", async () => {
      const jar = jarWith(activeSession);
      verifyAccessToken
        .mockResolvedValueOnce({ status: "expired" })
        .mockResolvedValueOnce({ status: "invalid" });
      refreshOnce.mockResolvedValue({
        kind: "refreshed",
        session: aSession({ accessToken: "forged" }),
      });

      const result = await resolveSession(jar, { now: after(NOW, 30) });

      expect(result).toEqual({ kind: "ended", reason: "invalid" });
      expect(readSessionCookies(jar).accessToken).toBeNull();
      expect(jar.get(AUTH_COOKIE.access)).not.toBe("forged");
    });
  });

  describe("fallas transitorias de Ecomoda", () => {
    it("mantiene la sesión si el token actual aún es válido", async () => {
      const jar = jarWith(activeSession);
      const now = after(NOW, 120);
      verifyAccessToken.mockResolvedValue(
        aValidVerification({ expiresAt: after(now, 30) }),
      );
      refreshOnce.mockRejectedValue(new EcomodaError("caído"));

      const result = await resolveSession(jar, { now });

      expect(result).toEqual({
        kind: "authenticated",
        user: { id: "user-1", role: "employee" },
      });
      expect(readSessionCookies(jar).refreshToken).toBe("refresh-1");
      expect(jar.optionsOf(AUTH_COOKIE.active)).toBeDefined();
      expect(jar.deleted).toEqual([]);
    });

    it("devuelve unavailable sin cerrar la sesión si el token ya expiró", async () => {
      const jar = jarWith(activeSession);
      verifyAccessToken.mockResolvedValue({ status: "expired" });
      refreshOnce.mockRejectedValue(new EcomodaError("caído"));

      const result = await resolveSession(jar, { now: after(NOW, 30) });

      expect(result).toEqual({ kind: "unavailable" });
      expect(readSessionCookies(jar).refreshToken).toBe("refresh-1");
      expect(untouched(jar)).toBe(true);
      expect(logout).not.toHaveBeenCalled();
    });

    it("vuelve a lanzar los errores que no son de Ecomoda", async () => {
      const jar = jarWith(activeSession);
      verifyAccessToken.mockResolvedValue({ status: "expired" });
      refreshOnce.mockRejectedValue(new TypeError("bug"));

      await expect(
        resolveSession(jar, { now: after(NOW, 30) }),
      ).rejects.toBeInstanceOf(TypeError);
    });
  });
});
