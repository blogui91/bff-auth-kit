import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AUTH_COOKIE,
  aChallenge,
  after,
  anActivity,
  aPasswordChangeSession,
  aSession,
  FakeCookieJar,
  jarWith,
  LIMITS,
  NOW,
  TEST_SECRET,
  testCookies,
} from "../test-support/fixtures.js";
import { decodeActivity, encodeActivity } from "./session-cookies.js";

const {
  clearSessionCookies,
  readMfaToken,
  readPasswordChangeToken,
  readSessionCookies,
  saveActivityCookie,
  saveMfaCookie,
  savePasswordChangeCookie,
  saveSessionCookies,
} = testCookies;

const SESSION_COOKIE_NAMES = [
  AUTH_COOKIE.access,
  AUTH_COOKIE.refresh,
  AUTH_COOKIE.active,
  AUTH_COOKIE.passwordChange,
  AUTH_COOKIE.mfa,
];

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
  vi.stubEnv("AUTH_SESSION_SECRET", TEST_SECRET);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

describe("saveSessionCookies", () => {
  it("escribe access, refresh y marca de actividad con atributos de seguridad", () => {
    const jar = new FakeCookieJar();
    const session = aSession();

    saveSessionCookies(jar, session, anActivity());

    for (const name of [
      AUTH_COOKIE.access,
      AUTH_COOKIE.refresh,
      AUTH_COOKIE.active,
    ]) {
      expect(jar.optionsOf(name)).toMatchObject({
        httpOnly: true,
        sameSite: "strict",
        path: "/",
      });
    }
    expect(jar.get(AUTH_COOKIE.access)).toBe("access-1");
    expect(jar.get(AUTH_COOKIE.refresh)).toBe("refresh-1");
    expect(jar.optionsOf(AUTH_COOKIE.access)?.expires).toEqual(
      session.accessTokenExpiresAt,
    );
  });

  it("firma la marca de actividad y la hace expirar con el límite de inactividad", () => {
    const jar = new FakeCookieJar();
    const activity = anActivity(NOW, NOW);

    saveSessionCookies(jar, aSession(), activity);

    expect(
      decodeActivity(jar.get(AUTH_COOKIE.active) ?? "", TEST_SECRET),
    ).toEqual(activity);
    expect(jar.optionsOf(AUTH_COOKIE.active)?.maxAge).toBe(LIMITS.idleSeconds);
  });

  it("la cookie de refresh vive el tiempo absoluto restante, no 8 horas completas", () => {
    const jar = new FakeCookieJar();

    saveSessionCookies(jar, aSession(), anActivity(after(NOW, -2 * 3600), NOW));

    expect(jar.optionsOf(AUTH_COOKIE.refresh)?.maxAge).toBe(
      LIMITS.absoluteSeconds - 2 * 3600,
    );
  });

  it("la cookie de refresh dura 8 horas al iniciar sesión", () => {
    const jar = new FakeCookieJar();

    saveSessionCookies(jar, aSession(), anActivity());

    expect(jar.optionsOf(AUTH_COOKIE.refresh)?.maxAge).toBe(
      LIMITS.absoluteSeconds,
    );
  });

  it("nunca usa un maxAge menor a un segundo aunque el límite absoluto ya pasó", () => {
    const jar = new FakeCookieJar();

    saveSessionCookies(
      jar,
      aSession(),
      anActivity(after(NOW, -(LIMITS.absoluteSeconds + 100)), NOW),
    );

    expect(jar.optionsOf(AUTH_COOKIE.refresh)?.maxAge).toBe(1);
  });

  it("elimina el reto MFA y la sesión restringida", () => {
    const jar = new FakeCookieJar({
      [AUTH_COOKIE.mfa]: "mfa",
      [AUTH_COOKIE.passwordChange]: "restricted",
    });

    saveSessionCookies(jar, aSession(), anActivity());

    expect(jar.get(AUTH_COOKIE.mfa)).toBeUndefined();
    expect(jar.get(AUTH_COOKIE.passwordChange)).toBeUndefined();
  });
});

describe("readSessionCookies", () => {
  it("devuelve todo nulo cuando no hay cookies", () => {
    expect(readSessionCookies(new FakeCookieJar())).toEqual({
      accessToken: null,
      refreshToken: null,
      activity: null,
    });
  });

  it("devuelve los tokens y la actividad firmada", () => {
    const activity = anActivity(NOW, after(NOW, 30));
    const jar = new FakeCookieJar({
      [AUTH_COOKIE.access]: "access-1",
      [AUTH_COOKIE.refresh]: "refresh-1",
      [AUTH_COOKIE.active]: encodeActivity(activity, TEST_SECRET),
    });

    expect(readSessionCookies(jar)).toEqual({
      accessToken: "access-1",
      refreshToken: "refresh-1",
      activity,
    });
  });

  it("trata como ausente una marca de actividad manipulada", () => {
    const forged = encodeActivity(anActivity(), "x".repeat(43));
    const jar = new FakeCookieJar({
      [AUTH_COOKIE.access]: "access-1",
      [AUTH_COOKIE.active]: forged,
    });

    expect(readSessionCookies(jar).activity).toBeNull();
  });
});

describe("saveActivityCookie", () => {
  it("actualiza solo la marca de actividad", () => {
    const jar = new FakeCookieJar({
      [AUTH_COOKIE.access]: "access-1",
      [AUTH_COOKIE.refresh]: "refresh-1",
    });
    const activity = anActivity(NOW, after(NOW, 60));

    saveActivityCookie(jar, activity);

    expect(
      decodeActivity(jar.get(AUTH_COOKIE.active) ?? "", TEST_SECRET),
    ).toEqual(activity);
    expect(jar.get(AUTH_COOKIE.access)).toBe("access-1");
    expect(jar.get(AUTH_COOKIE.refresh)).toBe("refresh-1");
    expect(jar.deleted).toEqual([]);
  });
});

describe("reto MFA", () => {
  it("guarda el reto con su vencimiento y elimina el resto de cookies de sesión", () => {
    const jar = new FakeCookieJar({
      [AUTH_COOKIE.access]: "access-1",
      [AUTH_COOKIE.refresh]: "refresh-1",
      [AUTH_COOKIE.active]: "x",
      [AUTH_COOKIE.passwordChange]: "restricted",
    });
    const challenge = aChallenge();

    saveMfaCookie(jar, challenge);

    expect(jar.get(AUTH_COOKIE.mfa)).toBe("mfa-token-1");
    expect(jar.optionsOf(AUTH_COOKIE.mfa)).toMatchObject({
      httpOnly: true,
      sameSite: "strict",
      expires: challenge.expiresAt,
    });
    for (const name of SESSION_COOKIE_NAMES.filter(
      (n) => n !== AUTH_COOKIE.mfa,
    )) {
      expect(jar.get(name)).toBeUndefined();
    }
  });

  it("lee el token del reto o null si no existe", () => {
    expect(
      readMfaToken(new FakeCookieJar({ [AUTH_COOKIE.mfa]: "mfa-token-1" })),
    ).toBe("mfa-token-1");
    expect(readMfaToken(new FakeCookieJar())).toBeNull();
  });
});

describe("sesión restringida", () => {
  it("guarda el token restringido y elimina el resto de cookies de sesión", () => {
    const jar = new FakeCookieJar({
      [AUTH_COOKIE.access]: "access-1",
      [AUTH_COOKIE.refresh]: "refresh-1",
      [AUTH_COOKIE.mfa]: "mfa",
    });

    savePasswordChangeCookie(jar, aPasswordChangeSession());

    expect(jar.get(AUTH_COOKIE.passwordChange)).toBe("restricted-access-1");
    expect(jar.get(AUTH_COOKIE.access)).toBeUndefined();
    expect(jar.get(AUTH_COOKIE.refresh)).toBeUndefined();
    expect(jar.get(AUTH_COOKIE.mfa)).toBeUndefined();
  });

  it("no escribe una cookie de refresh para la sesión restringida", () => {
    const jar = new FakeCookieJar();

    savePasswordChangeCookie(jar, aPasswordChangeSession());

    expect(jar.cookies.has(AUTH_COOKIE.refresh)).toBe(false);
  });

  it("lee el token restringido o null si no existe", () => {
    expect(
      readPasswordChangeToken(
        new FakeCookieJar({ [AUTH_COOKIE.passwordChange]: "restricted" }),
      ),
    ).toBe("restricted");
    expect(readPasswordChangeToken(new FakeCookieJar())).toBeNull();
  });
});

describe("clearSessionCookies", () => {
  it("elimina las cinco cookies de sesión y conserva la del dispositivo", () => {
    const jar = new FakeCookieJar({
      [AUTH_COOKIE.access]: "a",
      [AUTH_COOKIE.refresh]: "r",
      [AUTH_COOKIE.active]: "x",
      [AUTH_COOKIE.passwordChange]: "p",
      [AUTH_COOKIE.mfa]: "m",
      [AUTH_COOKIE.device]: "device-id",
    });

    clearSessionCookies(jar);

    expect([...jar.deleted].sort()).toEqual([...SESSION_COOKIE_NAMES].sort());
    expect(jar.get(AUTH_COOKIE.device)).toBe("device-id");
  });
});

describe("sesión sin refresh token", () => {
  it("borra el refresh que hubiera de una sesión anterior", () => {
    vi.stubEnv("AUTH_SESSION_SECRET", TEST_SECRET);
    const jar = jarWith({ refreshToken: "refresh-viejo" });

    testCookies.saveSessionCookies(
      jar,
      aSession({ refreshToken: undefined }),
      anActivity(),
    );

    expect(jar.get(AUTH_COOKIE.access)).toBe("access-1");
    expect(jar.get(AUTH_COOKIE.refresh)).toBeUndefined();
    vi.unstubAllEnvs();
  });
});
