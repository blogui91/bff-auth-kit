import type { SessionLimits } from "./session-activity.js";

// Lo único propio de cada proyecto. Las URLs y el secreto van en variables de
// entorno (config.ts), no aquí.
export type AuthOptions<Role extends string, Portal extends string> = {
  // Por dónde entra el usuario → app_id que Ecomoda espera.
  readonly appIds: Readonly<Record<Portal, string>>;
  // Rol de Ecomoda → rol de esta app. Un rol que no esté aquí no puede entrar.
  readonly roles: Readonly<Record<string, Role>>;
  // Rutas que no piden sesión, con sus subrutas. El login ya es público.
  readonly publicPaths: readonly string[];
  // Distinto en cada proyecto: "tm" → tm_access, tm_refresh…
  readonly cookiePrefix: string;
  readonly idleMinutes: number;
  readonly maxHours: number;
  // Por defecto "/login".
  readonly loginPath?: string;
};

// Falla al arrancar, no cuando el primer usuario intente entrar.
export function checkOptions(options: AuthOptions<string, string>): void {
  const { appIds, roles, publicPaths, cookiePrefix, idleMinutes, maxHours } =
    options;

  if (Object.keys(appIds).length === 0) fail("appIds está vacío");
  if (Object.values(appIds).some((id) => !id)) {
    fail("appIds tiene un app_id vacío");
  }
  if (Object.keys(roles).length === 0) fail("roles está vacío");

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
  options: Pick<AuthOptions<string, string>, "idleMinutes" | "maxHours">,
): SessionLimits {
  return {
    idleSeconds: Math.round(options.idleMinutes * 60),
    absoluteSeconds: Math.round(options.maxHours * 60 * 60),
  };
}

function fail(reason: string): never {
  throw new Error(`createAuth: ${reason}`);
}
