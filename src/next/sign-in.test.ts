import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type AuthBackend, AuthServiceError } from "../core/backend.js";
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
  testCookies,
} from "../test-support/fixtures.js";
import { createSignIn } from "./sign-in.js";

type Credentials = { readonly email: string; readonly password: string };
type Backend = Required<AuthBackend<Credentials>>;

const backend = {
  login: vi.fn<Backend["login"]>(),
  verifyMfa: vi.fn<Backend["verifyMfa"]>(),
  changePassword: vi.fn<Backend["changePassword"]>(),
};
const { readSessionCookies } = testCookies;
const { login, verifyMfa, changePassword } = createSignIn(backend, testCookies);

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
  backend.login.mockReset();
  backend.verifyMfa.mockReset();
  backend.changePassword.mockReset();
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("login", () => {
  const credentials = {
    email: "ana@example.com",
    password: "Contrasena-De-Prueba#1",
  };

  it("envía las credenciales con el dispositivo del navegador", async () => {
    backend.login.mockResolvedValue({ kind: "invalid-credentials" });

    await login(jarWith(), credentials);

    expect(backend.login).toHaveBeenCalledWith(credentials, {
      deviceId: DEVICE_ID,
    });
  });

  it("guarda la sesión con el reloj de actividad iniciado ahora", async () => {
    const jar = jarWith();
    backend.login.mockResolvedValue({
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
    backend.login.mockResolvedValue({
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
    backend.login.mockResolvedValue({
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
    backend.login.mockResolvedValue(result);

    await expect(login(jarWith(), credentials)).resolves.toEqual({ kind });
  });

  it.each([
    { kind: "invalid-credentials" },
    { kind: "locked" },
    { kind: "rejected", reason: "email-not-verified" },
    { kind: "rate-limited", retryAfterSeconds: 10 },
  ] as const)("devuelve $kind sin guardar nada", async (outcome) => {
    const jar = jarWith();
    backend.login.mockResolvedValue(outcome);

    await expect(login(jar, credentials)).resolves.toEqual(outcome);
    expect(noSessionCookiesWritten(jar)).toBe(true);
  });

  it("devuelve unavailable y registra solo nombre y mensaje cuando el servicio falla", async () => {
    const jar = jarWith();
    const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
    backend.login.mockRejectedValue(
      new AuthServiceError("caído", { cause: new Error("detalle-sensible") }),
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
    backend.login.mockRejectedValue(new TypeError("bug"));

    await expect(login(jarWith(), credentials)).rejects.toBeInstanceOf(
      TypeError,
    );
  });
});

describe("verifyMfa", () => {
  it("devuelve no-challenge sin llamar al servicio si no hay reto guardado", async () => {
    await expect(verifyMfa(jarWith(), "123456")).resolves.toEqual({
      kind: "no-challenge",
    });
    expect(backend.verifyMfa).not.toHaveBeenCalled();
  });

  it("envía el reto guardado, el código y el mismo dispositivo del login", async () => {
    backend.verifyMfa.mockResolvedValue({ kind: "invalid-code" });

    await verifyMfa(jarWith({ mfaToken: "mfa-token-1" }), "A1B2-C3D4E5");

    expect(backend.verifyMfa).toHaveBeenCalledWith(
      "mfa-token-1",
      "A1B2-C3D4E5",
      { deviceId: DEVICE_ID },
    );
  });

  it("crea la sesión, inicia el reloj de actividad y elimina el reto", async () => {
    const jar = jarWith({ mfaToken: "mfa-token-1" });
    backend.verifyMfa.mockResolvedValue({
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
    backend.verifyMfa.mockResolvedValue({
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
    backend.verifyMfa.mockResolvedValue(outcome);

    await expect(verifyMfa(jar, "123456")).resolves.toEqual(outcome);
    expect(jar.get(AUTH_COOKIE.mfa)).toBe("mfa-token-1");
    expect(noSessionCookiesWritten(jar)).toBe(true);
  });

  it("devuelve unavailable cuando el servicio falla", async () => {
    backend.verifyMfa.mockRejectedValue(new AuthServiceError("caído"));

    await expect(
      verifyMfa(jarWith({ mfaToken: "mfa-token-1" }), "123456"),
    ).resolves.toEqual({ kind: "unavailable" });
  });

  it("vuelve a lanzar los errores inesperados", async () => {
    backend.verifyMfa.mockRejectedValue(new TypeError("bug"));

    await expect(
      verifyMfa(jarWith({ mfaToken: "mfa-token-1" }), "123456"),
    ).rejects.toBeInstanceOf(TypeError);
  });
});

describe("changePassword", () => {
  const restricted = () =>
    jarWith({ passwordChangeToken: "restricted-access-1" });

  it("devuelve expired sin llamar al servicio si la sesión restringida venció", async () => {
    await expect(changePassword(jarWith(), "vieja", "nueva")).resolves.toEqual({
      kind: "expired",
    });
    expect(backend.changePassword).not.toHaveBeenCalled();
  });

  it("autentica con el token restringido", async () => {
    backend.changePassword.mockResolvedValue({
      kind: "wrong-current-password",
    });

    await changePassword(restricted(), "vieja", "nueva");

    expect(backend.changePassword).toHaveBeenCalledWith(
      "restricted-access-1",
      "vieja",
      "nueva",
    );
  });

  it("borra las cookies de sesión después de un cambio exitoso", async () => {
    const jar = restricted();
    backend.changePassword.mockResolvedValue({ kind: "changed" });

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
    backend.changePassword.mockResolvedValue(outcome);

    await expect(changePassword(jar, "vieja", "nueva")).resolves.toEqual(
      outcome,
    );
    expect(jar.get(AUTH_COOKIE.passwordChange)).toBe("restricted-access-1");
    expect(jar.deleted).toEqual([]);
  });

  it("devuelve unavailable sin borrar la sesión restringida cuando el servicio falla", async () => {
    const jar = restricted();
    backend.changePassword.mockRejectedValue(new AuthServiceError("caído"));

    await expect(changePassword(jar, "vieja", "nueva")).resolves.toEqual({
      kind: "unavailable",
    });
    expect(jar.deleted).toEqual([]);
  });

  it("vuelve a lanzar los errores inesperados", async () => {
    backend.changePassword.mockRejectedValue(new TypeError("bug"));

    await expect(
      changePassword(restricted(), "vieja", "nueva"),
    ).rejects.toBeInstanceOf(TypeError);
  });
});

describe("un backend que solo tiene login", () => {
  const minimal = createSignIn({ login: backend.login }, testCookies);

  it("falla diciendo qué falta, en lugar de fingir que el servicio no responde", async () => {
    await expect(
      minimal.verifyMfa(jarWith({ mfaToken: "mfa-token-1" }), "123456"),
    ).rejects.toThrow("el backend no tiene verifyMfa");
    await expect(
      minimal.changePassword(jarWith(), "vieja", "nueva"),
    ).rejects.toThrow("el backend no tiene changePassword");
  });
});
