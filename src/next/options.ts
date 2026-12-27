import type { AuthBackend } from "../core/backend.js";
import type { VerifyAccessToken } from "./jwt-verifier.js";
import type { SessionLimits } from "./session-activity.js";

export type AuthOptions<Credentials, User> = {
  // Cómo se habla con el servicio de autenticación.
  readonly backend: AuthBackend<Credentials>;
  // Quién es el usuario de un access token. Para JWT: createJwtVerifier.
  readonly verifyAccessToken: VerifyAccessToken<User>;
  // Rutas que no piden sesión, con sus subrutas. El login ya es público.
  readonly publicPaths: readonly string[];
  // Distinto en cada proyecto: "app" → app_access, app_refresh…
  readonly cookiePrefix: string;
  readonly idleMinutes: number;
  readonly maxHours: number;
  // Por defecto "/login".
  readonly loginPath?: string;
  // Texto del 503 cuando el servicio no responde y no se puede seguir.
  readonly unavailableMessage?: string;
};

type Checked = Omit<
  AuthOptions<never, unknown>,
  "backend" | "verifyAccessToken"
>;

// Falla al arrancar, no cuando el primer usuario intente entrar.
export function checkOptions(options: Checked): void {
  const { publicPaths, cookiePrefix, idleMinutes, maxHours } = options;

  for (const path of [options.loginPath ?? "/login", ...publicPaths]) {
    if (!/^\/$|^(\/[^/?#]+)+$/.test(path)) {
      fail(`la ruta "${path}" debe empezar con / y no terminar con /`);
    }
  }

  if (!/^[a-z][a-z0-9-]*$/.test(cookiePrefix)) {
    fail("cookiePrefix solo admite minúsculas, números y guiones");
  }
  if (!(Number.isFinite(idleMinutes) && idleMinutes >= 1)) {
    fail("idleMinutes debe ser 1 o más");
  }
  if (!(Number.isFinite(maxHours) && maxHours * 60 >= idleMinutes)) {
    fail("maxHours no puede durar menos que idleMinutes");
  }
}

export function limitsFrom(
  options: Pick<Checked, "idleMinutes" | "maxHours">,
): SessionLimits {
  return {
    idleSeconds: Math.round(options.idleMinutes * 60),
    absoluteSeconds: Math.round(options.maxHours * 60 * 60),
  };
}

function fail(reason: string): never {
  throw new Error(`createAuth: ${reason}`);
}
