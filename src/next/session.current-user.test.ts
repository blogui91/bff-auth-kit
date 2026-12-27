import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  after,
  anActivity,
  aValidVerification,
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
const { readCurrentUser } = createSession({
  cookies: testCookies,
  limits: LIMITS,
  verifyAccessToken,
  refreshOnce,
  logout,
});

beforeEach(() => {
  vi.stubEnv("AUTH_SESSION_SECRET", TEST_SECRET);
  verifyAccessToken.mockReset();
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("readCurrentUser", () => {
  it("devuelve el usuario cuando todo es válido", async () => {
    const jar = jarWith({ accessToken: "access-1", activity: anActivity() });
    verifyAccessToken.mockResolvedValue(aValidVerification());

    await expect(readCurrentUser(jar, after(NOW, 60))).resolves.toEqual({
      id: "user-1",
      role: "employee",
    });
    expect(verifyAccessToken).toHaveBeenCalledWith("access-1");
  });

  it("devuelve null si no hay token de acceso", async () => {
    const jar = jarWith({ activity: anActivity() });

    await expect(readCurrentUser(jar, NOW)).resolves.toBeNull();
    expect(verifyAccessToken).not.toHaveBeenCalled();
  });

  it("devuelve null si no hay marca de actividad válida", async () => {
    const jar = jarWith({ accessToken: "access-1" });

    await expect(readCurrentUser(jar, NOW)).resolves.toBeNull();
    expect(verifyAccessToken).not.toHaveBeenCalled();
  });

  it("devuelve null por inactividad sin verificar el token", async () => {
    const jar = jarWith({ accessToken: "access-1", activity: anActivity() });

    await expect(
      readCurrentUser(jar, after(NOW, LIMITS.idleSeconds)),
    ).resolves.toBeNull();
    expect(verifyAccessToken).not.toHaveBeenCalled();
  });

  it("devuelve null por duración absoluta aunque haya actividad reciente", async () => {
    const jar = jarWith({
      accessToken: "access-1",
      activity: anActivity(NOW, after(NOW, LIMITS.absoluteSeconds - 5)),
    });

    await expect(
      readCurrentUser(jar, after(NOW, LIMITS.absoluteSeconds)),
    ).resolves.toBeNull();
    expect(verifyAccessToken).not.toHaveBeenCalled();
  });

  it.each([
    { status: "expired" },
    { status: "invalid" },
  ] as const)("devuelve null cuando el token está $status", async (verification) => {
    const jar = jarWith({ accessToken: "access-1", activity: anActivity() });
    verifyAccessToken.mockResolvedValue(verification);

    await expect(readCurrentUser(jar, NOW)).resolves.toBeNull();
  });

  it("es de solo lectura: no escribe ni borra cookies", async () => {
    const jar = jarWith({ accessToken: "access-1", activity: anActivity() });
    const before = new Map(jar.cookies);
    verifyAccessToken.mockResolvedValue(aValidVerification());

    await readCurrentUser(jar, NOW);

    expect(jar.cookies).toEqual(before);
    expect(jar.deleted).toEqual([]);
  });
});
