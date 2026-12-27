// Tipos que comparten `core` y `next`. Los que llevan tokens (Session,
// PasswordChangeSession, MfaChallenge) solo deben vivir en el servidor.

export type Session = {
  readonly accessToken: string;
  readonly accessTokenExpiresAt: Date;
  // Sin él la sesión termina cuando vence el access token. Al renovar, si el
  // backend no manda uno nuevo se conserva el anterior.
  readonly refreshToken?: string;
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
  // Cualquier otro motivo propio del backend: "email-not-verified"…
  // `reason` puede llegar a la pantalla: no pongas ahí datos sensibles.
  | { readonly kind: "rejected"; readonly reason: string }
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
