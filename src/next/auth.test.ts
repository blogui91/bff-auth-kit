import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AUTH_COOKIE,
  type FakeCookieJar,
  jarWith,
  TEST_SECRET,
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

const options = {
  appIds: { admin: "terramoda-web-admin", employee: "terramoda-web-app" },
  roles: { Admin: "admin", User: "employee" },
  publicPaths: ["/onboarding"],
  cookiePrefix: "tm",
  idleMinutes: 5,
  maxHours: 8,
} as const;

const fetchMock = vi.fn<typeof fetch>();

beforeEach(() => {
  vi.stubEnv("AUTH_SERVICE_URL", "http://127.0.0.1:4010");
  vi.stubEnv("AUTH_ECOMODA_SPOKE_CODE", "terramoda");
  vi.stubEnv("AUTH_ECOMODA_ISSUER", "http://127.0.0.1:4010");
  vi.stubEnv("AUTH_ECOMODA_AUDIENCE", "terramoda-core-api");
  vi.stubEnv("AUTH_SESSION_SECRET", TEST_SECRET);
  vi.stubGlobal("fetch", fetchMock);
  fetchMock.mockReset();
  browser.jar = jarWith();
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("createAuth", () => {
  it("no lee las variables de entorno al crearse: el build puede no tenerlas", () => {
    vi.unstubAllEnvs();

    expect(() => createAuth(options)).not.toThrow();
  });

  it("login usa el app_id del proyecto y guarda la sesión en sus cookies", async () => {
    fetchMock.mockResolvedValue(
      Response.json({
        access_token: "access-1",
        expires_in: 900,
        refresh_token: "refresh-1",
        scope: "Admin",
      }),
    );

    const outcome = await createAuth(options).login({
      identifier: "+525500000001",
      identifierType: "PHONE",
      password: "Terramoda-Dev#2026",
      portal: "admin",
    });

    expect(outcome).toEqual({ kind: "authenticated" });
    expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toMatchObject({
      app_id: "terramoda-web-admin",
    });
    expect(browser.jar.get(AUTH_COOKIE.access)).toBe("access-1");
  });

  it("logout revoca el refresh token y borra las cookies", async () => {
    browser.jar = jarWith({ refreshToken: "refresh-1" });
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));

    await createAuth(options).logout();

    expect(String(fetchMock.mock.calls[0][0])).toContain("/auth/logout");
    expect(browser.jar.get(AUTH_COOKIE.refresh)).toBeUndefined();
  });

  it("requireUser manda al login configurado cuando no hay sesión", async () => {
    await expect(createAuth(options).requireUser()).rejects.toThrow(
      "REDIRECT:/login",
    );
    await expect(
      createAuth({ ...options, loginPath: "/entrar" }).requireUser(),
    ).rejects.toThrow("REDIRECT:/entrar");
  });

  it("los roles y portales quedan tipados con los del proyecto", () => {
    const auth = createAuth(options);

    type User = NonNullable<Awaited<ReturnType<typeof auth.getCurrentUser>>>;
    const role: User["role"] = "admin";
    // @ts-expect-error "root" no es un rol de este proyecto
    const other: User["role"] = "root";

    expect([role, other]).toHaveLength(2);
  });

  it.each([
    ["appIds vacío", { appIds: {} }],
    ["un app_id vacío", { appIds: { admin: "" } }],
    ["roles vacío", { roles: {} }],
    ["una ruta sin /", { publicPaths: ["onboarding"] }],
    ["una ruta que termina en /", { publicPaths: ["/onboarding/"] }],
    ["una ruta vacía", { publicPaths: [""] }],
    ["un login con query", { loginPath: "/login?x=1" }],
    ["un prefijo con espacios", { cookiePrefix: "t m" }],
    ["un prefijo vacío", { cookiePrefix: "" }],
    ["inactividad en cero", { idleMinutes: 0 }],
    ["inactividad que no es número", { idleMinutes: Number.NaN }],
    ["una duración máxima menor que la inactividad", { maxHours: 0.01 }],
  ])("falla al arrancar con %s", (_name, wrong) => {
    const invalid = { ...options, ...wrong } as Parameters<
      typeof createAuth
    >[0];

    expect(() => createAuth(invalid)).toThrow(/^createAuth: /);
  });
});
