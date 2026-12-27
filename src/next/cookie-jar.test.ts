import { afterEach, describe, expect, it, vi } from "vitest";
import {
  baseCookieOptions,
  type CookieOptions,
  nextCookieJar,
} from "./cookie-jar.js";

// Mock next/headers
vi.mock("next/headers", () => ({
  cookies: vi.fn(),
}));

import { cookies } from "next/headers";

describe("nextCookieJar", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    vi.clearAllMocks();
  });

  it("devuelve un objeto con los métodos get, set y delete", async () => {
    const fakeStore = {
      get: vi.fn(),
      set: vi.fn(),
    };
    vi.mocked(cookies).mockResolvedValue(
      fakeStore as unknown as Awaited<ReturnType<typeof cookies>>,
    );

    const jar = await nextCookieJar();

    expect(jar).toHaveProperty("get");
    expect(jar).toHaveProperty("set");
    expect(jar).toHaveProperty("delete");
  });

  it("el método get devuelve el valor de la cookie almacenada", async () => {
    const fakeStore = {
      get: vi.fn((name: string) => ({
        value: name === "session" ? "abc123" : undefined,
      })),
      set: vi.fn(),
    };
    vi.mocked(cookies).mockResolvedValue(
      fakeStore as unknown as Awaited<ReturnType<typeof cookies>>,
    );

    const jar = await nextCookieJar();

    expect(jar.get("session")).toBe("abc123");
    expect(jar.get("missing")).toBeUndefined();
  });

  it("el método set llama a store.set con el nombre, valor y opciones pasados", async () => {
    const fakeStore = {
      get: vi.fn(),
      set: vi.fn(),
    };
    vi.mocked(cookies).mockResolvedValue(
      fakeStore as unknown as Awaited<ReturnType<typeof cookies>>,
    );

    const jar = await nextCookieJar();

    const options: CookieOptions = {
      httpOnly: true,
      secure: false,
      sameSite: "strict",
      path: "/",
      maxAge: 3600,
    };

    jar.set("token", "xyz", options);

    expect(fakeStore.set).toHaveBeenCalledWith("token", "xyz", options);
  });

  it("el método delete llama a store.set con maxAge 0 y las opciones base", async () => {
    const fakeStore = {
      get: vi.fn(),
      set: vi.fn(),
    };
    vi.mocked(cookies).mockResolvedValue(
      fakeStore as unknown as Awaited<ReturnType<typeof cookies>>,
    );

    const jar = await nextCookieJar();

    jar.delete("session");

    expect(fakeStore.set).toHaveBeenCalledWith("session", "", {
      ...baseCookieOptions(),
      maxAge: 0,
    });
  });

  it("las opciones base dependen de NODE_ENV", async () => {
    vi.stubEnv("NODE_ENV", "production");
    const fakeStoreProd = {
      get: vi.fn(),
      set: vi.fn(),
    };
    vi.mocked(cookies).mockResolvedValue(
      fakeStoreProd as unknown as Awaited<ReturnType<typeof cookies>>,
    );

    const jarProd = await nextCookieJar();
    jarProd.delete("prodCookie");

    expect(fakeStoreProd.set).toHaveBeenCalledWith("prodCookie", "", {
      ...baseCookieOptions(),
      maxAge: 0,
    });
    expect(fakeStoreProd.set.mock.calls[0][2].secure).toBe(true);

    vi.stubEnv("NODE_ENV", "development");
    const fakeStoreDev = {
      get: vi.fn(),
      set: vi.fn(),
    };
    vi.mocked(cookies).mockResolvedValue(
      fakeStoreDev as unknown as Awaited<ReturnType<typeof cookies>>,
    );

    const jarDev = await nextCookieJar();
    jarDev.delete("devCookie");

    expect(fakeStoreDev.set).toHaveBeenCalledWith("devCookie", "", {
      ...baseCookieOptions(),
      maxAge: 0,
    });
    expect(fakeStoreDev.set.mock.calls[0][2].secure).toBe(false);
  });
});

describe("baseCookieOptions", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("devuelve httpOnly true, sameSite strict y path '/' cuando NODE_ENV no es 'production'", () => {
    vi.stubEnv("NODE_ENV", "development");

    expect(baseCookieOptions()).toEqual({
      httpOnly: true,
      secure: false,
      sameSite: "strict",
      path: "/",
    });
  });

  it("devuelve secure true cuando NODE_ENV es 'production'", () => {
    vi.stubEnv("NODE_ENV", "production");

    expect(baseCookieOptions()).toEqual({
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      path: "/",
    });
  });
});
