// Tipos que comparten `core` y `next`. Los que llevan tokens (Session,
// PasswordChangeSession, MfaChallenge) solo deben vivir en el servidor.

export type IdentifierType = "PHONE" | "EMAIL" | "RFC" | "CURP" | "USERNAME";

// `Portal` son las llaves de `appIds`: por dónde entra el usuario.
export type LoginCredentials<Portal extends string = string> = {
  readonly identifier: string;
  readonly identifierType: IdentifierType;
  readonly password: string;
  readonly portal: Portal;
};

export type Session = {
  readonly accessToken: string;
  readonly accessTokenExpiresAt: Date;
  readonly refreshToken: string;
};

// Sesión restringida: solo sirve para cambiar la contraseña.
export type PasswordChangeSession = {
  readonly accessToken: string;
  readonly accessTokenExpiresAt: Date;
};

export type MfaChallenge = {
  readonly token: string;
  readonly expiresAt: Date;
};

export type RateLimited = {
  readonly kind: "rate-limited";
  readonly retryAfterSeconds?: number;
};

export type LoginResult =
  | { readonly kind: "authenticated"; readonly session: Session }
  | { readonly kind: "mfa-required"; readonly challenge: MfaChallenge }
  | {
      readonly kind: "password-change-required";
      readonly session: PasswordChangeSession;
    }
  | { readonly kind: "invalid-credentials" }
  | { readonly kind: "locked" }
  | RateLimited;

export type MfaVerifyResult =
  | { readonly kind: "authenticated"; readonly session: Session }
  | {
      readonly kind: "password-change-required";
      readonly session: PasswordChangeSession;
    }
  | { readonly kind: "invalid-code" }
  | RateLimited;

export type RefreshResult =
  | { readonly kind: "refreshed"; readonly session: Session }
  | { readonly kind: "rejected" };

export type ChangePasswordResult =
  | { readonly kind: "changed" }
  | { readonly kind: "wrong-current-password" }
  | { readonly kind: "password-rejected" }
  | RateLimited;
