import { afterEach, describe, expect, it, vi } from "vitest";

import { cookieNames } from "./session-cookies.js";

function namesIn(nodeEnv: string, prefix = "app") {
  vi.stubEnv("NODE_ENV", nodeEnv);

  return cookieNames(prefix);
}

describe("cookieNames", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("las claves de cookie tienen prefijo '__Host-' cuando NODE_ENV es 'production'", () => {
    const AUTH_COOKIE = namesIn("production");

    expect(AUTH_COOKIE.access).toBe("__Host-app_access");
    expect(AUTH_COOKIE.refresh).toBe("__Host-app_refresh");
    expect(AUTH_COOKIE.passwordChange).toBe("__Host-app_pwd_change");
    expect(AUTH_COOKIE.mfa).toBe("__Host-app_mfa");
    expect(AUTH_COOKIE.active).toBe("__Host-app_active");
    expect(AUTH_COOKIE.device).toBe("__Host-app_device");
  });

  it("las claves de cookie no tienen prefijo cuando NODE_ENV no es 'production'", () => {
    const AUTH_COOKIE = namesIn("test");

    expect(AUTH_COOKIE.access).toBe("app_access");
    expect(AUTH_COOKIE.refresh).toBe("app_refresh");
    expect(AUTH_COOKIE.passwordChange).toBe("app_pwd_change");
    expect(AUTH_COOKIE.mfa).toBe("app_mfa");
    expect(AUTH_COOKIE.active).toBe("app_active");
    expect(AUTH_COOKIE.device).toBe("app_device");
  });

  it("cada proyecto usa su propio prefijo", () => {
    expect(namesIn("test", "otra").access).toBe("otra_access");
    expect(namesIn("production", "otra").access).toBe("__Host-otra_access");
  });
});
