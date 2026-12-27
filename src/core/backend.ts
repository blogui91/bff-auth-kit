import type {
  ChangePasswordResult,
  LoginResult,
  MfaVerifyResult,
  RefreshResult,
} from "./types.js";

export type RequestContext = {
  // UUID del navegador. Es el mismo en login, MFA y renovación.
  readonly deviceId: string;
};

export type SessionTokens = {
  readonly accessToken: string | null;
  readonly refreshToken: string | null;
};

// Lo que cada proyecto escribe: cómo se habla con su servicio de autenticación.
// - Lo que el servicio contesta se devuelve como un resultado con `kind`.
// - Si no responde o responde algo inesperado, se lanza AuthServiceError.
// Solo `login` es obligatorio; lo demás se pone si el servicio lo tiene.
export type AuthBackend<Credentials> = {
  // `Credentials` es lo que pida el servicio: correo, teléfono, empresa…
  login(
    credentials: Credentials,
    context: RequestContext,
  ): Promise<LoginResult>;
  verifyMfa?(
    challengeToken: string,
    code: string,
    context: RequestContext,
  ): Promise<MfaVerifyResult>;
  refresh?(
    refreshToken: string,
    context: RequestContext,
  ): Promise<RefreshResult>;
  // Cambio obligatorio: recibe el token de la sesión restringida.
  changePassword?(
    accessToken: string,
    currentPassword: string,
    newPassword: string,
  ): Promise<ChangePasswordResult>;
  logout?(tokens: SessionTokens): Promise<void>;
};

// El servicio de autenticación no respondió o respondió algo inesperado. El
// mensaje se registra en el log: nunca debe llevar tokens ni contraseñas.
export class AuthServiceError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "AuthServiceError";
  }
}
