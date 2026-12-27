import { describe, expect, it } from "vitest";
import { after, NOW } from "../test-support/fixtures.js";
import {
  toMfaChallenge,
  toPasswordChangeSession,
  toSession,
} from "./ecomoda.mapper.js";

const body = {
  access_token: "access-1",
  expires_in: 900,
  refresh_token: "refresh-1",
  scope: "User",
} as const;

describe("toSession", () => {
  it("calcula el vencimiento a partir de expires_in", () => {
    expect(toSession(body, NOW).accessTokenExpiresAt).toEqual(after(NOW, 900));
  });

  it("copia los tokens tal cual", () => {
    const session = toSession(body, NOW);

    expect(session.accessToken).toBe("access-1");
    expect(session.refreshToken).toBe("refresh-1");
  });

  it("no expone el scope: el rol sale del token verificado", () => {
    expect(toSession(body, NOW)).not.toHaveProperty("role");
  });
});

describe("toPasswordChangeSession", () => {
  it("solo conserva el token de acceso y su vencimiento", () => {
    const session = toPasswordChangeSession(body, NOW);

    expect(session).toEqual({
      accessToken: "access-1",
      accessTokenExpiresAt: after(NOW, 900),
    });
    expect(session).not.toHaveProperty("refreshToken");
    expect(session).not.toHaveProperty("role");
  });
});

describe("toMfaChallenge", () => {
  it("calcula el vencimiento del reto", () => {
    expect(
      toMfaChallenge({ mfa_token: "mfa-1", expires_in: 300 }, NOW),
    ).toEqual({ token: "mfa-1", expiresAt: after(NOW, 300) });
  });
});
