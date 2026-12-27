import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EcomodaError } from "../core/ecomoda.js";
import {
  AUTH_COOKIE,
  anActivity,
  type FakeCookieJar,
  jarWith,
  LIMITS,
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
const { endSession } = createSession({
  cookies: testCookies,
  limits: LIMITS,
  verifyAccessToken,
  refreshOnce,
  logout,
});

function wasCleared(jar: FakeCookieJar): boolean {
  return [
    AUTH_COOKIE.access,
    AUTH_COOKIE.refresh,
    AUTH_COOKIE.active,
    AUTH_COOKIE.passwordChange,
    AUTH_COOKIE.mfa,
  ].every((name) => jar.deleted.includes(name));
}

function signedIn(refreshToken?: string) {
  return jarWith({
    accessToken: "access-1",
    refreshToken,
    activity: anActivity(),
  });
}

beforeEach(() => {
  vi.stubEnv("AUTH_SESSION_SECRET", TEST_SECRET);
  logout.mockReset().mockResolvedValue(undefined);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("endSession", () => {
  it("revoca el refresh token en Ecomoda y borra las cookies", async () => {
    const jar = signedIn("refresh-1");

    await endSession(jar);

    expect(logout).toHaveBeenCalledWith("refresh-1");
    expect(wasCleared(jar)).toBe(true);
    expect(readSessionCookies(jar).refreshToken).toBeNull();
  });

  it("borra las cookies sin llamar a Ecomoda si no hay refresh token", async () => {
    const jar = signedIn();

    await endSession(jar);

    expect(logout).not.toHaveBeenCalled();
    expect(wasCleared(jar)).toBe(true);
  });

  it("conserva la cookie del dispositivo", async () => {
    const jar = signedIn("refresh-1");

    await endSession(jar);

    expect(jar.deleted).not.toContain(AUTH_COOKIE.device);
    expect(jar.get(AUTH_COOKIE.device)).toBeDefined();
  });

  it("borra las cookies aunque Ecomoda no responda", async () => {
    const jar = signedIn("refresh-1");
    logout.mockRejectedValue(new EcomodaError("caído"));

    await expect(endSession(jar)).resolves.toBeUndefined();

    expect(wasCleared(jar)).toBe(true);
    expect(readSessionCookies(jar).accessToken).toBeNull();
  });

  it("registra solo el nombre y el mensaje del error, nunca la causa", async () => {
    logout.mockRejectedValue(
      new EcomodaError("caído", { cause: new Error("refresh-1 secreto") }),
    );

    await endSession(signedIn("refresh-1"));

    const logged = vi
      .mocked(console.error)
      .mock.calls.flat()
      .map(String)
      .join(" ");

    expect(logged).toContain("caído");
    expect(logged).not.toContain("secreto");
  });

  it("borra las cookies y vuelve a lanzar los errores inesperados", async () => {
    const jar = signedIn("refresh-1");
    logout.mockRejectedValue(new TypeError("bug"));

    await expect(endSession(jar)).rejects.toBeInstanceOf(TypeError);

    expect(wasCleared(jar)).toBe(true);
  });
});
