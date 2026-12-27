import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type Ecomoda, EcomodaError } from "../core/ecomoda.js";
import {
  AUTH_COOKIE,
  aChallenge,
  anActivity,
  aPasswordChangeSession,
  aSession,
  DEVICE_ID,
  type FakeCookieJar,
  jarWith,
  NOW,
  TEST_SECRET,
  type TestRole,
  testCookies,
} from "../test-support/fixtures.js";
import { createSignIn } from "./sign-in.js";

const ecomoda = {
  login: vi.fn<Ecomoda<TestRole>["login"]>(),
  verifyMfa: vi.fn<Ecomoda<TestRole>["verifyMfa"]>(),
  changePassword: vi.fn<Ecomoda<TestRole>["changePassword"]>(),
};
const { readSessionCookies } = testCookies;
const { login, verifyMfa, changePassword } = createSignIn(ecomoda, testCookies);

function loggedErrors(): string {
  return vi.mocked(console.error).mock.calls.flat().map(String).join(" ");
}

// Ninguna cookie de sesión se escribió ni se borró.
function noSessionCookiesWritten(jar: FakeCookieJar): boolean {
  return (
    jar.deleted.length === 0 &&
    [
      AUTH_COOKIE.access,
      AUTH_COOKIE.refresh,
      AUTH_COOKIE.active,
      AUTH_COOKIE.passwordChange,
      AUTH_COOKIE.mfa,
    ].every((name) => jar.optionsOf(name) === undefined)
  );
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
  vi.stubEnv("AUTH_SESSION_SECRET", TEST_SECRET);
  ecomoda.login.mockReset();
  ecomoda.verifyMfa.mockReset();
  ecomoda.changePassword.mockReset();
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("login", () => {
  const credentials = {
    identifier: "+525500000001",
    identifierType: "PHONE",
    password: "Terramoda-Dev#2026",
    portal: "employee",
  } as const;

  it("envía las credenciales con el dispositivo del navegador", async () => {
    ecomoda.login.mockResolvedValue({ kind: "invalid-credentials" });

    await login(jarWith(), credentials);

    expect(ecomoda.login).toHaveBeenCalledWith(credentials, DEVICE_ID);
  });

  it("guarda la sesión con el reloj de actividad iniciado ahora", async () => {
    const jar = jarWith();
    ecomoda.login.mockResolvedValue({
      kind: "authenticated",
      session: aSession(),
    });

    await login(jar, credentials);

    expect(readSessionCookies(jar)).toEqual({
      accessToken: "access-1",
      refreshToken: "refresh-1",
      activity: anActivity(NOW, NOW),
    });
  });

  it("guarda el reto MFA sin crear sesión", async () => {
    const jar = jarWith();
    ecomoda.login.mockResolvedValue({
      kind: "mfa-required",
      challenge: aChallenge(),
    });

    await login(jar, credentials);

    expect(jar.get(AUTH_COOKIE.mfa)).toBe("mfa-token-1");
    expect(readSessionCookies(jar)).toEqual({
      accessToken: null,
      refreshToken: null,
      activity: null,
    });
  });

  it("guarda solo la sesión restringida cuando la contraseña es temporal", async () => {
    const jar = jarWith();
    ecomoda.login.mockResolvedValue({
      kind: "password-change-required",
      session: aPasswordChangeSession(),
    });

    await login(jar, credentials);

    expect(jar.get(AUTH_COOKIE.passwordChange)).toBe("restricted-access-1");
    expect(readSessionCookies(jar).accessToken).toBeNull();
  });

  // toEqual exacto: si un resultado llevara tokens, la prueba falla.
  it.each([
    [{ kind: "authenticated", session: aSession() }, "authenticated"],
    [{ kind: "mfa-required", challenge: aChallenge() }, "mfa-required"],
    [
      { kind: "password-change-required", session: aPasswordChangeSession() },
      "password-change-required",
    ],
  ] as const)("nunca devuelve tokens a quien la llama (%#)", async (result, kind) => {
    ecomoda.login.mockResolvedValue(result);

    await expect(login(jarWith(), credentials)).resolves.toEqual({ kind });
  });

  it.each([
    { kind: "invalid-credentials" },
    { kind: "locked" },
    { kind: "rate-limited", retryAfterSeconds: 10 },
  ] as const)("devuelve $kind sin guardar nada", async (outcome) => {
    const jar = jarWith();
    ecomoda.login.mockResolvedValue(outcome);

    await expect(login(jar, credentials)).resolves.toEqual(outcome);
    expect(noSessionCookiesWritten(jar)).toBe(true);
  });

  it("devuelve unavailable y registra solo nombre y mensaje cuando Ecomoda falla", async () => {
    const jar = jarWith();
    const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
    ecomoda.login.mockRejectedValue(
      new EcomodaError("caído", { cause: new Error("detalle-sensible") }),
    );

    await expect(login(jar, credentials)).resolves.toEqual({
      kind: "unavailable",
    });
    expect(loggedErrors()).toContain("caído");
    expect(loggedErrors()).not.toContain("detalle-sensible");
    expect(log).not.toHaveBeenCalled();
    expect(noSessionCookiesWritten(jar)).toBe(true);
  });

  it("vuelve a lanzar los errores inesperados", async () => {
    ecomoda.login.mockRejectedValue(new TypeError("bug"));

    await expect(login(jarWith(), credentials)).rejects.toBeInstanceOf(
      TypeError,
    );
  });
});

describe("verifyMfa", () => {
  it("devuelve no-challenge sin llamar a Ecomoda si no hay reto guardado", async () => {
    await expect(verifyMfa(jarWith(), "123456")).resolves.toEqual({
      kind: "no-challenge",
    });
    expect(ecomoda.verifyMfa).not.toHaveBeenCalled();
  });

  it("envía el reto guardado, el código y el mismo dispositivo del login", async () => {
    ecomoda.verifyMfa.mockResolvedValue({ kind: "invalid-code" });

    await verifyMfa(jarWith({ mfaToken: "mfa-token-1" }), "A1B2-C3D4E5");

    expect(ecomoda.verifyMfa).toHaveBeenCalledWith(
      "mfa-token-1",
      "A1B2-C3D4E5",
      DEVICE_ID,
    );
  });

  it("crea la sesión, inicia el reloj de actividad y elimina el reto", async () => {
    const jar = jarWith({ mfaToken: "mfa-token-1" });
    ecomoda.verifyMfa.mockResolvedValue({
      kind: "authenticated",
      session: aSession(),
    });

    await expect(verifyMfa(jar, "123456")).resolves.toEqual({
      kind: "authenticated",
    });
    expect(readSessionCookies(jar)).toMatchObject({
      accessToken: "access-1",
      activity: anActivity(NOW, NOW),
    });
    expect(jar.get(AUTH_COOKIE.mfa)).toBeUndefined();
  });

  it("guarda la sesión restringida si además hay contraseña temporal", async () => {
    const jar = jarWith({ mfaToken: "mfa-token-1" });
    ecomoda.verifyMfa.mockResolvedValue({
      kind: "password-change-required",
      session: aPasswordChangeSession(),
    });

    await expect(verifyMfa(jar, "123456")).resolves.toEqual({
      kind: "password-change-required",
    });
    expect(jar.get(AUTH_COOKIE.passwordChange)).toBe("restricted-access-1");
    expect(jar.get(AUTH_COOKIE.mfa)).toBeUndefined();
  });

  it.each([
    { kind: "invalid-code" },
    { kind: "rate-limited", retryAfterSeconds: 5 },
  ] as const)("devuelve $kind y conserva el reto para reintentar", async (outcome) => {
    const jar = jarWith({ mfaToken: "mfa-token-1" });
    ecomoda.verifyMfa.mockResolvedValue(outcome);

    await expect(verifyMfa(jar, "123456")).resolves.toEqual(outcome);
    expect(jar.get(AUTH_COOKIE.mfa)).toBe("mfa-token-1");
    expect(noSessionCookiesWritten(jar)).toBe(true);
  });

  it("devuelve unavailable cuando Ecomoda falla", async () => {
    ecomoda.verifyMfa.mockRejectedValue(new EcomodaError("caído"));

    await expect(
      verifyMfa(jarWith({ mfaToken: "mfa-token-1" }), "123456"),
    ).resolves.toEqual({ kind: "unavailable" });
  });

  it("vuelve a lanzar los errores inesperados", async () => {
    ecomoda.verifyMfa.mockRejectedValue(new TypeError("bug"));

    await expect(
      verifyMfa(jarWith({ mfaToken: "mfa-token-1" }), "123456"),
    ).rejects.toBeInstanceOf(TypeError);
  });
});

describe("changePassword", () => {
  const restricted = () =>
    jarWith({ passwordChangeToken: "restricted-access-1" });

  it("devuelve expired sin llamar a Ecomoda si la sesión restringida venció", async () => {
    await expect(changePassword(jarWith(), "vieja", "nueva")).resolves.toEqual({
      kind: "expired",
    });
    expect(ecomoda.changePassword).not.toHaveBeenCalled();
  });

  it("autentica con el token restringido", async () => {
    ecomoda.changePassword.mockResolvedValue({
      kind: "wrong-current-password",
    });

    await changePassword(restricted(), "vieja", "nueva");

    expect(ecomoda.changePassword).toHaveBeenCalledWith(
      "restricted-access-1",
      "vieja",
      "nueva",
    );
  });

  it("borra las cookies de sesión después de un cambio exitoso", async () => {
    const jar = restricted();
    ecomoda.changePassword.mockResolvedValue({ kind: "changed" });

    await expect(changePassword(jar, "vieja", "nueva")).resolves.toEqual({
      kind: "changed",
    });
    expect(jar.get(AUTH_COOKIE.passwordChange)).toBeUndefined();
  });

  it.each([
    { kind: "wrong-current-password" },
    { kind: "password-rejected" },
    { kind: "rate-limited", retryAfterSeconds: 3 },
  ] as const)("devuelve $kind y conserva la sesión restringida", async (outcome) => {
    const jar = restricted();
    ecomoda.changePassword.mockResolvedValue(outcome);

    await expect(changePassword(jar, "vieja", "nueva")).resolves.toEqual(
      outcome,
    );
    expect(jar.get(AUTH_COOKIE.passwordChange)).toBe("restricted-access-1");
    expect(jar.deleted).toEqual([]);
  });

  it("devuelve unavailable sin borrar la sesión restringida cuando Ecomoda falla", async () => {
    const jar = restricted();
    ecomoda.changePassword.mockRejectedValue(new EcomodaError("caído"));

    await expect(changePassword(jar, "vieja", "nueva")).resolves.toEqual({
      kind: "unavailable",
    });
    expect(jar.deleted).toEqual([]);
  });

  it("vuelve a lanzar los errores inesperados", async () => {
    ecomoda.changePassword.mockRejectedValue(new TypeError("bug"));

    await expect(
      changePassword(restricted(), "vieja", "nueva"),
    ).rejects.toBeInstanceOf(TypeError);
  });
});
