import "server-only";

import { createRemoteJWKSet, errors, jwtVerify } from "jose";
import { getEcomodaConfig } from "./config.js";

export type AuthenticatedUser<Role extends string = string> = {
  readonly id: string;
  readonly role: Role;
};

export type TokenVerification<Role extends string = string> =
  | {
      readonly status: "valid";
      readonly user: AuthenticatedUser<Role>;
      readonly expiresAt: Date;
    }
  | { readonly status: "expired" }
  | { readonly status: "invalid" };

export type VerifyAccessToken<Role extends string> = (
  token: string,
) => Promise<TokenVerification<Role>>;

// `roles` traduce el rol de Ecomoda al de la app: { Admin: "admin" }.
export function createAccessTokenVerifier<Role extends string>(
  roles: Readonly<Record<string, Role>>,
): VerifyAccessToken<Role> {
  let jwks: ReturnType<typeof createRemoteJWKSet> | undefined;

  // Verifica firma (RS256 con las llaves públicas de Ecomoda), emisor, audiencia
  // y los claims que la app exige. Cualquier duda cuenta como "invalid".
  return async function verifyAccessToken(token) {
    const { issuers, audience, jwksUrl, spokeCode } = getEcomodaConfig();

    jwks ??= createRemoteJWKSet(new URL(jwksUrl));

    try {
      const { payload } = await jwtVerify(token, jwks, {
        algorithms: ["RS256"],
        issuer: issuers,
        audience,
      });

      if (
        !payload.sub ||
        typeof payload.role !== "string" ||
        !Object.hasOwn(roles, payload.role) ||
        payload.tid !== spokeCode ||
        typeof payload.exp !== "number" ||
        payload.token_type !== "user_session" ||
        payload.pwd_change_required === true
      ) {
        return { status: "invalid" };
      }

      return {
        status: "valid",
        user: { id: payload.sub, role: roles[payload.role] },
        expiresAt: new Date(payload.exp * 1000),
      };
    } catch (error) {
      if (error instanceof errors.JWTExpired) return { status: "expired" };

      return { status: "invalid" };
    }
  };
}
