import {
  createLocalJWKSet,
  errors,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  type JWTPayload,
  SignJWT,
} from "jose";
import { beforeAll, describe, expect, it, vi } from "vitest";

const keyset = vi.hoisted(() => ({
  current: undefined as undefined | ((...args: unknown[]) => unknown),
}));

vi.mock("jose", async (importOriginal) => {
  const actual = await importOriginal<typeof import("jose")>();

  return {
    ...actual,
    createRemoteJWKSet:
      () =>
      (...args: unknown[]) =>
        keyset.current?.(...args),
  };
});

import { AuthServiceError } from "../core/backend.js";
import { createJwtVerifier, type JwtVerifierOptions } from "./jwt-verifier.js";

type User = { id: string; role: string };

const ISSUER = "https://auth.example.com";
const AUDIENCE = "example-api";

const options: JwtVerifierOptions<User> = {
  getConfig: () => ({
    jwksUrl: "https://auth.example.com/jwks.json",
    issuer: ISSUER,
    audience: AUDIENCE,
  }),
  toUser: ({ sub, role }) =>
    sub && (role === "admin" || role === "member") ? { id: sub, role } : null,
};

const verifyAccessToken = createJwtVerifier(options);

let signingKey: CryptoKey;
let publicKey: CryptoKey;
let otherKey: CryptoKey;
let rs384Key: CryptoKey;

const nowSeconds = () => Math.floor(Date.now() / 1000);

async function sign(
  claims: JWTPayload = {},
  options: {
    key?: CryptoKey;
    alg?: string;
    issuer?: string;
    audience?: string;
    expiresAt?: number | null;
    subject?: string | null;
  } = {},
): Promise<string> {
  const jwt = new SignJWT({
    role: "member",
    ...claims,
  })
    .setProtectedHeader({ alg: options.alg ?? "RS256", kid: "key-1" })
    .setIssuer(options.issuer ?? ISSUER)
    .setAudience(options.audience ?? AUDIENCE)
    .setIssuedAt(nowSeconds() - 10);

  if (options.subject !== null) jwt.setSubject(options.subject ?? "user-1");
  if (options.expiresAt !== null) {
    jwt.setExpirationTime(options.expiresAt ?? nowSeconds() + 900);
  }

  return jwt.sign(options.key ?? signingKey);
}

describe("verifyAccessToken", () => {
  beforeAll(async () => {
    const pair = await generateKeyPair("RS256", { extractable: true });
    const other = await generateKeyPair("RS256");
    const publicJwk: JWK = {
      ...(await exportJWK(pair.publicKey)),
      kid: "key-1",
      use: "sig",
    };

    signingKey = pair.privateKey;
    publicKey = pair.publicKey;
    otherKey = other.privateKey;
    rs384Key = (await importJWK(
      await exportJWK(pair.privateKey),
      "RS384",
    )) as CryptoKey;
    keyset.current = createLocalJWKSet({ keys: [publicJwk] }) as never;
  });

  const verify = (token: string) => verifyAccessToken(token);

  it("acepta un token válido y devuelve el usuario que arma toUser", async () => {
    const expiresAt = nowSeconds() + 900;

    const result = await verify(await sign({}, { expiresAt }));

    expect(result).toEqual({
      status: "valid",
      user: { id: "user-1", role: "member" },
      expiresAt: new Date(expiresAt * 1000),
    });
  });

  it("acepta varios emisores y audiencias", async () => {
    const verifyMany = createJwtVerifier({
      ...options,
      getConfig: () => ({
        jwksUrl: "https://auth.example.com/jwks.json",
        issuer: [ISSUER, "https://otro.example.com"],
        audience: ["otra-api", AUDIENCE],
      }),
    });
    const token = await sign({}, { issuer: "https://otro.example.com" });

    expect(await verifyMany(token)).toMatchObject({ status: "valid" });
  });

  it("distingue un token expirado de uno inválido", async () => {
    const result = await verify(
      await sign({}, { expiresAt: nowSeconds() - 60 }),
    );

    expect(result).toEqual({ status: "expired" });
  });

  it.each([
    ["una audiencia distinta", { audience: "otra-api" }, {}],
    ["un emisor desconocido", { issuer: "https://evil.example.com" }, {}],
    ["claims que toUser rechaza", {}, { role: "root" }],
    ["sin sujeto, si toUser lo exige", { subject: null }, {}],
    ["sin vencimiento", { expiresAt: null }, {}],
  ] as const)("marca como inválido un token con %s", async (_name, options, claims) => {
    const result = await verify(await sign({ ...claims }, { ...options }));

    expect(result).toEqual({ status: "invalid" });
  });

  it("marca como inválido un token firmado con otra clave", async () => {
    const result = await verify(await sign({}, { key: otherKey }));

    expect(result).toEqual({ status: "invalid" });
  });

  it("rechaza un algoritmo distinto de RS256 aunque la firma sea válida con la clave publicada", async () => {
    const token = await sign({}, { key: rs384Key, alg: "RS384" });

    expect(await verify(token)).toEqual({ status: "invalid" });
  });

  it("marca como inválido un token HS256 firmado con un secreto compartido", async () => {
    const token = await new SignJWT({
      role: "member",
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setSubject("user-1")
      .setExpirationTime(nowSeconds() + 900)
      .sign(new TextEncoder().encode("secreto-de-prueba-de-32-bytes-minimo!!"));

    expect(await verify(token)).toEqual({ status: "invalid" });
  });

  it("marca como inválido un token con alg none", async () => {
    const encode = (value: object) =>
      Buffer.from(JSON.stringify(value)).toString("base64url");
    const token = `${encode({ alg: "none" })}.${encode({
      iss: ISSUER,
      aud: AUDIENCE,
      sub: "user-1",
      role: "member",
      exp: nowSeconds() + 900,
    })}.`;

    expect(await verify(token)).toEqual({ status: "invalid" });
  });

  it.each([
    "",
    "basura",
    "a.b.c",
  ])("marca como inválido el valor mal formado %j", async (token) => {
    expect(await verify(token)).toEqual({ status: "invalid" });
  });

  it("acepta otro algoritmo solo si el proyecto lo pide", async () => {
    const token = await sign({}, { key: rs384Key, alg: "RS384" });
    const original = keyset.current;
    const jwk = { ...(await exportJWK(publicKey)), kid: "key-1" };
    keyset.current = createLocalJWKSet({ keys: [jwk] }) as never;

    try {
      const verifyRs384 = createJwtVerifier({
        ...options,
        algorithms: ["RS384"],
      });

      expect(await verifyRs384(token)).toMatchObject({ status: "valid" });
    } finally {
      keyset.current = original;
    }
  });

  it.each([
    ["la descarga falla", new TypeError("fetch failed")],
    ["se agota el tiempo", new errors.JWKSTimeout()],
    ["la respuesta no son llaves", new errors.JWKSInvalid()],
  ])("lanza AuthServiceError, en lugar de invalidar el token, cuando %s", async (_name, failure) => {
    const original = keyset.current;
    keyset.current = () => Promise.reject(failure);

    try {
      await expect(verify(await sign())).rejects.toBeInstanceOf(
        AuthServiceError,
      );
    } finally {
      keyset.current = original;
    }
  });

  it("marca como inválido un token firmado con una llave que no está publicada", async () => {
    const original = keyset.current;
    keyset.current = () => Promise.reject(new errors.JWKSNoMatchingKey());

    try {
      expect(await verify(await sign())).toEqual({ status: "invalid" });
    } finally {
      keyset.current = original;
    }
  });

  // jose no revisa el emisor ni la audiencia si llegan sin valor: una variable
  // de entorno faltante aceptaría tokens de cualquiera.
  it.each([
    ["issuer", { issuer: undefined }],
    ["issuer", { issuer: "" }],
    ["issuer", { issuer: [] }],
    ["audience", { audience: undefined }],
    ["audience", { audience: ["example-api", ""] }],
    ["jwksUrl", { jwksUrl: undefined }],
    ["jwksUrl", { jwksUrl: "http://auth.example.com/jwks.json" }],
  ])("falla si %s no está bien configurado (%#)", async (name, wrong) => {
    const misconfigured = createJwtVerifier({
      ...options,
      getConfig: () => ({ ...options.getConfig(), ...wrong }),
    });

    await expect(misconfigured(await sign())).rejects.toThrow(name);
  });

  it("no esconde un error dentro de toUser", async () => {
    const buggy = createJwtVerifier({
      ...options,
      toUser: () => {
        throw new TypeError("bug");
      },
    });

    await expect(buggy(await sign())).rejects.toBeInstanceOf(TypeError);
  });
});
