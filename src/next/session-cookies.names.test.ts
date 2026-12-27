import { afterEach, describe, expect, it, vi } from "vitest";

import { cookieNames } from "./session-cookies.js";

function namesIn(nodeEnv: string, prefix = "tm") {
  vi.stubEnv("NODE_ENV", nodeEnv);

  return cookieNames(prefix);
}

describe("cookieNames", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("las claves de cookie tienen prefijo '__Host-' cuando NODE_ENV es 'production'", () => {
    const AUTH_COOKIE = namesIn("production");

    expect(AUTH_COOKIE.access).toBe("__Host-tm_access");
    expect(AUTH_COOKIE.refresh).toBe("__Host-tm_refresh");
    expect(AUTH_COOKIE.passwordChange).toBe("__Host-tm_pwd_change");
    expect(AUTH_COOKIE.mfa).toBe("__Host-tm_mfa");
    expect(AUTH_COOKIE.active).toBe("__Host-tm_active");
    expect(AUTH_COOKIE.device).toBe("__Host-tm_device");
  });

  it("las claves de cookie no tienen prefijo cuando NODE_ENV no es 'production'", () => {
    const AUTH_COOKIE = namesIn("test");

    expect(AUTH_COOKIE.access).toBe("tm_access");
    expect(AUTH_COOKIE.refresh).toBe("tm_refresh");
    expect(AUTH_COOKIE.passwordChange).toBe("tm_pwd_change");
    expect(AUTH_COOKIE.mfa).toBe("tm_mfa");
    expect(AUTH_COOKIE.active).toBe("tm_active");
    expect(AUTH_COOKIE.device).toBe("tm_device");
  });

  it("cada proyecto usa su propio prefijo", () => {
    expect(namesIn("test", "otra").access).toBe("otra_access");
    expect(namesIn("production", "otra").access).toBe("__Host-otra_access");
  });
});
