import "server-only";

import {
  createRemoteJWKSet,
  errors,
  type JWTPayload,
  type JWTVerifyGetKey,
  jwtVerify,
} from "jose";
import { AuthServiceError } from "../core/backend.js";
import { checkServiceUrl } from "../core/service-url.js";

export type TokenVerification<User> =
  | {
      readonly status: "valid";
      readonly user: User;
      // Con la fecha, la sesión se renueva un minuto antes de que venza.
      readonly expiresAt?: Date;
    }
  | { readonly status: "expired" }
  | { readonly status: "invalid" };

// Si el token no es un JWT, el proyecto escribe esta función a su manera (por
// ejemplo, preguntando al servicio). Si el servicio no responde, debe lanzar
// AuthServiceError: "invalid" cerraría la sesión.
export type VerifyAccessToken<User> = (
  token: string,
) => Promise<TokenVerification<User>>;

export type JwtClaims = JWTPayload;

export type JwtVerifierOptions<User> = {
  // Es una función para que las variables de entorno se lean al usarla.
  readonly getConfig: () => {
    readonly jwksUrl: string | undefined;
    readonly issuer: string | readonly string[] | undefined;
    readonly audience: string | readonly string[] | undefined;
  };
  // Por defecto solo RS256.
  readonly algorithms?: readonly string[];
  // Arma el usuario de la app. Devuelve null si los claims no son aceptables:
  // un rol desconocido, otro tipo de token…
  readonly toUser: (claims: JwtClaims) => User | null;
};

// Verifica firma (con las llaves públicas del servicio), emisor, audiencia y
// vencimiento, y deja a `toUser` los claims propios de cada proyecto.
export function createJwtVerifier<User>({
  getConfig,
  algorithms = ["RS256"],
  toUser,
}: JwtVerifierOptions<User>): VerifyAccessToken<User> {
  let getKey: JWTVerifyGetKey | undefined;

  return async function verifyAccessToken(token) {
    const config = getConfig();
    // jose no revisa el emisor ni la audiencia si llegan vacíos.
    const issuer = requiredList("issuer", config.issuer);
    const audience = requiredList("audience", config.audience);

    getKey ??= remoteKeys(checkServiceUrl("jwksUrl", config.jwksUrl));

    let claims: JwtClaims;

    try {
      const verified = await jwtVerify(token, getKey, {
        algorithms: [...algorithms],
        issuer,
        audience,
        requiredClaims: ["exp"],
      });

      claims = verified.payload;
    } catch (error) {
      if (error instanceof AuthServiceError) throw error;
      if (error instanceof errors.JWTExpired) return { status: "expired" };

      return { status: "invalid" };
    }

    const user = toUser(claims);

    return user === null
      ? { status: "invalid" }
      : {
          status: "valid",
          user,
          expiresAt: new Date(Number(claims.exp) * 1000),
        };
  };
}

// Que no haya una llave para este token es culpa del token. Que no se puedan
// descargar las llaves es una falla del servicio y no debe cerrar la sesión.
function remoteKeys(url: URL): JWTVerifyGetKey {
  const keys = createRemoteJWKSet(url);

  return async (header, token) => {
    try {
      return await keys(header, token);
    } catch (error) {
      if (
        error instanceof errors.JWKSNoMatchingKey ||
        error instanceof errors.JWKSMultipleMatchingKeys ||
        error instanceof errors.JOSENotSupported
      ) {
        throw error;
      }

      throw new AuthServiceError(
        "No fue posible obtener las llaves públicas del servicio de autenticación",
        { cause: error },
      );
    }
  };
}

function requiredList(
  name: string,
  value: string | readonly string[] | undefined,
): string[] {
  const list = typeof value === "string" ? [value] : [...(value ?? [])];

  if (list.length === 0 || list.some((item) => !item)) {
    throw new Error(`createJwtVerifier: ${name} está vacío`);
  }

  return list;
}
