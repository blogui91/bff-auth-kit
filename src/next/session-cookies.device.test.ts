import { describe, expect, it } from "vitest";
import {
  AUTH_COOKIE,
  FakeCookieJar,
  testCookies,
} from "../test-support/fixtures.js";

const { getOrCreateDeviceId } = testCookies;

const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

describe("getOrCreateDeviceId", () => {
  it("crea un UUID aleatorio y lo guarda por un año con atributos de seguridad", () => {
    const jar = new FakeCookieJar();

    const deviceId = getOrCreateDeviceId(jar);

    expect(deviceId).toMatch(UUID);
    expect(jar.get(AUTH_COOKIE.device)).toBe(deviceId);
    expect(jar.optionsOf(AUTH_COOKIE.device)).toMatchObject({
      httpOnly: true,
      sameSite: "strict",
      path: "/",
      maxAge: 60 * 60 * 24 * 365,
    });
  });

  it("reutiliza el identificador existente sin reescribir la cookie", () => {
    const existing = "5f0c3a52-8d0e-4d1e-9a39-6a0c2f6f7b11";
    const jar = new FakeCookieJar({ [AUTH_COOKIE.device]: existing });

    expect(getOrCreateDeviceId(jar)).toBe(existing);
    expect(jar.optionsOf(AUTH_COOKIE.device)).toBeUndefined();
  });

  it.each([
    "no-es-un-uuid",
    "",
    "5f0c3a52-8d0e-4d1e-9a39-6a0c2f6f7b1",
    "5f0c3a52-8d0e-4d1e-9a39-6a0c2f6f7b11-extra",
    "<script>alert(1)</script>",
  ])("reemplaza un valor manipulado %j por un UUID nuevo", (tampered) => {
    const jar = new FakeCookieJar({ [AUTH_COOKIE.device]: tampered });

    const deviceId = getOrCreateDeviceId(jar);

    expect(deviceId).toMatch(UUID);
    expect(deviceId).not.toBe(tampered);
    expect(jar.get(AUTH_COOKIE.device)).toBe(deviceId);
  });

  it("genera identificadores distintos para navegadores distintos", () => {
    const a = getOrCreateDeviceId(new FakeCookieJar());
    const b = getOrCreateDeviceId(new FakeCookieJar());

    expect(a).not.toBe(b);
  });
});
