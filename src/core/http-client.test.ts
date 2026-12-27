import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { AuthServiceError } from "./backend.js";
import {
  createHttpClient,
  expiresIn,
  rateLimited,
  readJson,
  unexpectedStatus,
} from "./http-client.js";

const fetchMock = vi.fn<typeof fetch>();
const http = createHttpClient({ getBaseUrl: () => "https://auth.example.com" });

function sent() {
  const [url, init] = fetchMock.mock.calls[0];

  return { url: String(url), init, headers: new Headers(init?.headers) };
}

async function failure(promise: Promise<unknown>): Promise<Error> {
  return promise.then(
    () => {
      throw new Error("debió fallar");
    },
    (error) => error,
  );
}

beforeEach(() => {
  vi.stubGlobal("fetch", fetchMock);
  fetchMock.mockReset().mockResolvedValue(new Response(null, { status: 204 }));
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("send", () => {
  it("envía JSON, sin caché y con límite de tiempo", async () => {
    await http.send("POST", "/login", { body: { email: "ana@example.com" } });

    const { url, init, headers } = sent();

    expect(url).toBe("https://auth.example.com/login");
    expect(init).toMatchObject({
      method: "POST",
      body: '{"email":"ana@example.com"}',
      cache: "no-store",
    });
    expect(init?.signal).toBeInstanceOf(AbortSignal);
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(headers.has("Authorization")).toBe(false);
  });

  it("manda el access token y los encabezados del proyecto", async () => {
    await http.send("GET", "/me", {
      accessToken: "access-1",
      headers: { "X-Tenant": "demo" },
    });

    const { init, headers } = sent();

    expect(headers.get("Authorization")).toBe("Bearer access-1");
    expect(headers.get("X-Tenant")).toBe("demo");
    expect(headers.has("Content-Type")).toBe(false);
    expect(init?.body).toBeUndefined();
  });

  it.each([
    ["https://auth.example.com/", "https://auth.example.com/login"],
    ["https://example.com/api/v1/", "https://example.com/api/v1/login"],
    ["http://localhost:4010", "http://localhost:4010/login"],
    ["http://127.0.0.1:4010", "http://127.0.0.1:4010/login"],
  ])("une la URL base %s con la ruta", async (baseUrl, expected) => {
    await createHttpClient({ getBaseUrl: () => baseUrl }).send(
      "POST",
      "/login",
    );

    expect(sent().url).toBe(expected);
  });

  it.each([
    undefined,
    "",
    "auth.example.com",
    "http://auth.example.com",
    "http://localhost.example.com",
    "ftp://auth.example.com",
  ])("no envía nada si la URL base es %j", async (baseUrl) => {
    const misconfigured = createHttpClient({ getBaseUrl: () => baseUrl });
    const error = await failure(misconfigured.send("POST", "/login"));

    // No es AuthServiceError: es un error de configuración y debe notarse.
    expect(error).not.toBeInstanceOf(AuthServiceError);
    expect(error.message).toContain("getBaseUrl");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("devuelve la respuesta con cualquier status", async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 500 }));

    expect((await http.send("POST", "/login")).status).toBe(500);
  });

  it("lanza AuthServiceError si no hubo respuesta", async () => {
    fetchMock.mockRejectedValue(new TypeError("fetch failed"));

    expect(await failure(http.send("POST", "/login"))).toBeInstanceOf(
      AuthServiceError,
    );
  });
});

describe("readJson", () => {
  const schema = z.object({
    access_token: z.string(),
    user: z.object({ id: z.string() }),
  });

  it("devuelve el cuerpo ya validado", async () => {
    const body = { access_token: "access-1", user: { id: "user-1" } };

    await expect(readJson(Response.json(body), schema.parse)).resolves.toEqual(
      body,
    );
  });

  it("nombra los campos inválidos sin exponer sus valores", async () => {
    const body = { access_token: ["secreto"], user: { id: 7 } };
    const error = await failure(readJson(Response.json(body), schema.parse));

    expect(error).toBeInstanceOf(AuthServiceError);
    expect(error.message).toContain("access_token, user.id");
    expect(error.message).not.toContain("secreto");
  });

  it("funciona con un validador que no es Zod, sin copiar su mensaje", async () => {
    const error = await failure(
      readJson(Response.json({}), () => {
        throw new Error("valor secreto");
      }),
    );

    expect(error).toBeInstanceOf(AuthServiceError);
    expect(error.message).not.toContain("secreto");
  });

  it("lanza AuthServiceError si la respuesta no es JSON", async () => {
    expect(
      await failure(readJson(new Response("<html>"), schema.parse)),
    ).toBeInstanceOf(AuthServiceError);
  });
});

describe("ayudas", () => {
  it.each([
    ["10", 10],
    ["1.2", 2],
    ["0", 0],
    ["-1", undefined],
    ["Wed, 21 Oct 2026 07:28:00 GMT", undefined],
    [null, undefined],
  ])("rateLimited lee Retry-After %j", (value, expected) => {
    const headers = value === null ? undefined : { "Retry-After": value };

    expect(rateLimited(new Response(null, { status: 429, headers }))).toEqual({
      kind: "rate-limited",
      retryAfterSeconds: expected,
    });
  });

  it("unexpectedStatus dice qué status llegó", () => {
    expect(
      unexpectedStatus(new Response(null, { status: 502 })).message,
    ).toMatch(/502$/);
  });

  it("expiresIn cuenta desde ahora", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T09:00:00.000Z"));

    expect(expiresIn(900)).toEqual(new Date("2026-01-01T09:15:00.000Z"));
  });
});
