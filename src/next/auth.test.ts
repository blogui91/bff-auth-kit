import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AuthBackend } from "../core/backend.js";
import {
  AUTH_COOKIE,
  after,
  anActivity,
  type FakeCookieJar,
  jarWith,
  TEST_SECRET,
  type TestUser,
} from "../test-support/fixtures.js";

// El jar que vería la app (cookies() de Next).
const browser = vi.hoisted(() => ({
  jar: undefined as unknown as FakeCookieJar,
}));

vi.mock("next/navigation", () => ({
  redirect: (location: string): never => {
    throw new Error(`REDIRECT:${location}`);
  },
}));
vi.mock("./cookie-jar.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./cookie-jar.js")>()),
  nextCookieJar: async () => browser.jar,
}));

import { createAuth } from "./auth.js";
import type { AuthOptions } from "./options.js";

type Credentials = { readonly email: string; readonly password: string };

// Una clase con estado propio: comprueba que createAuth no pierde el `this`.
class MemoryBackend implements AuthBackend<Credentials> {
  readonly calls: unknown[] = [];

  async login(credentials: Credentials) {
    this.calls.push(["login", credentials.email]);

    return {
      kind: "authenticated" as const,
      session: {
        accessToken: "access-1",
        accessTokenExpiresAt: after(new Date(), 900),
        refreshToken: "refresh-1",
      },
    };
  }

  async logout(tokens: unknown) {
    this.calls.push(["logout", tokens]);
  }
}

let backend: MemoryBackend;
let options: AuthOptions<Credentials, TestUser>;

beforeEach(() => {
  vi.stubEnv("AUTH_SESSION_SECRET", TEST_SECRET);
  browser.jar = jarWith();
  backend = new MemoryBackend();
  options = {
    backend,
    verifyAccessToken: async (token) =>
      token === "access-1"
        ? { status: "valid", user: { id: "user-1", role: "admin" } }
        : { status: "invalid" },
    publicPaths: ["/sign-up"],
    cookiePrefix: "app",
    idleMinutes: 5,
    maxHours: 8,
  };
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("createAuth", () => {
  it("no lee las variables de entorno al crearse: el build puede no tenerlas", () => {
    vi.unstubAllEnvs();

    expect(() => createAuth(options)).not.toThrow();
  });

  it("login usa el backend del proyecto y guarda la sesión en sus cookies", async () => {
    const outcome = await createAuth(options).login({
      email: "ana@example.com",
      password: "secreta",
    });

    expect(outcome).toEqual({ kind: "authenticated" });
    expect(backend.calls).toEqual([["login", "ana@example.com"]]);
    expect(browser.jar.get(AUTH_COOKIE.access)).toBe("access-1");
  });

  it("logout avisa al backend y borra las cookies", async () => {
    browser.jar = jarWith({ accessToken: "a", refreshToken: "r" });

    await createAuth(options).logout();

    expect(backend.calls).toEqual([
      ["logout", { accessToken: "a", refreshToken: "r" }],
    ]);
    expect(browser.jar.get(AUTH_COOKIE.refresh)).toBeUndefined();
  });

  it("con sesión entrega el usuario y el token para llamar a otras APIs", async () => {
    browser.jar = jarWith({
      accessToken: "access-1",
      activity: anActivity(new Date()),
    });
    const auth = createAuth(options);

    await expect(auth.getCurrentUser()).resolves.toEqual({
      id: "user-1",
      role: "admin",
    });
    await expect(auth.requireUser()).resolves.toMatchObject({ id: "user-1" });
    await expect(auth.getAccessToken()).resolves.toBe("access-1");
  });

  it("nunca entrega un token que no pasó la verificación", async () => {
    browser.jar = jarWith({
      accessToken: "falso",
      activity: anActivity(new Date()),
    });
    const auth = createAuth(options);

    await expect(auth.getAccessToken()).resolves.toBeNull();
    await expect(auth.getCurrentUser()).resolves.toBeNull();
  });

  it("requireUser manda al login configurado cuando no hay sesión", async () => {
    await expect(createAuth(options).requireUser()).rejects.toThrow(
      "REDIRECT:/login",
    );
    await expect(
      createAuth({ ...options, loginPath: "/entrar" }).requireUser(),
    ).rejects.toThrow("REDIRECT:/entrar");
  });

  it("las credenciales y el usuario quedan tipados con los del proyecto", () => {
    const auth = createAuth(options);

    type User = NonNullable<Awaited<ReturnType<typeof auth.getCurrentUser>>>;
    type Input = Parameters<typeof auth.login>[0];
    const role: User["role"] = "admin";
    // @ts-expect-error "root" no es un rol de este proyecto
    const other: User["role"] = "root";
    // @ts-expect-error este proyecto no entra con teléfono
    const input: Input = { phone: "1", password: "x" };

    expect([role, other, input]).toHaveLength(3);
  });

  it.each([
    ["una ruta sin /", { publicPaths: ["sign-up"] }],
    ["una ruta que termina en /", { publicPaths: ["/sign-up/"] }],
    ["una ruta vacía", { publicPaths: [""] }],
    ["un login con query", { loginPath: "/login?x=1" }],
    ["un prefijo con espacios", { cookiePrefix: "a b" }],
    ["un prefijo vacío", { cookiePrefix: "" }],
    ["inactividad en cero", { idleMinutes: 0 }],
    ["inactividad que no es número", { idleMinutes: Number.NaN }],
    ["una duración máxima menor que la inactividad", { maxHours: 0.01 }],
  ])("falla al arrancar con %s", (_name, wrong) => {
    expect(() => createAuth({ ...options, ...wrong })).toThrow(/^createAuth: /);
  });
});
