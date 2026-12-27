import type { z } from "zod";
import {
  toMfaChallenge,
  toPasswordChangeSession,
  toSession,
} from "./ecomoda.mapper.js";
import {
  mfaBodySchema,
  type SessionBody,
  sessionBodySchemaFor,
} from "./ecomoda.schemas.js";
import type {
  ChangePasswordResult,
  LoginCredentials,
  LoginResult,
  MfaVerifyResult,
  PasswordChangeSession,
  RefreshResult,
  Session,
} from "./types.js";

// Único archivo que habla con Ecomoda Auth. Lo que Ecomoda contesta (401, 423,
// 429…) se devuelve como un resultado con `kind`; si Ecomoda no responde o
// responde algo inesperado, se lanza EcomodaError.

export class EcomodaError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "EcomodaError";
  }
}

export type EcomodaOptions<Portal extends string> = {
  // Es una función para que la configuración se lea al usarla, no al importar.
  readonly getService: () => {
    readonly baseUrl: string;
    readonly spokeCode: string;
  };
  readonly appIds: Readonly<Record<Portal, string>>;
  readonly scopes: readonly string[];
};

export type Ecomoda<Portal extends string> = ReturnType<
  typeof createEcomoda<Portal>
>;

export function createEcomoda<Portal extends string>({
  getService,
  appIds,
  scopes,
}: EcomodaOptions<Portal>) {
  const sessionBodySchema = sessionBodySchemaFor(scopes);

  async function login(
    credentials: LoginCredentials<Portal>,
    deviceId: string,
  ): Promise<LoginResult> {
    if (!Object.hasOwn(appIds, credentials.portal)) {
      throw new Error("El portal no está en appIds");
    }

    const response = await postJson("login", {
      identifier: credentials.identifier,
      identifier_type: credentials.identifierType,
      password: credentials.password,
      device_id: deviceId,
      app_id: appIds[credentials.portal],
    });

    switch (response.status) {
      case 200:
        return readSession(response);
      case 202: {
        const parsed = mfaBodySchema.safeParse(await readJson(response));

        if (!parsed.success) throw invalidBody(parsed.error);

        return {
          kind: "mfa-required",
          challenge: toMfaChallenge(parsed.data, new Date()),
        };
      }
      case 401:
        return { kind: "invalid-credentials" };
      case 423:
        return { kind: "locked" };
      case 429:
        return rateLimited(response);
      default:
        throw unexpectedStatus(response.status);
    }
  }

  async function verifyMfa(
    challengeToken: string,
    code: string,
    deviceId: string,
  ): Promise<MfaVerifyResult> {
    const response = await postJson("mfa/verify", {
      mfa_token: challengeToken,
      totp_code: code,
      device_id: deviceId,
    });

    switch (response.status) {
      case 200:
        return readSession(response);
      case 401:
        return { kind: "invalid-code" };
      case 429:
        return rateLimited(response);
      default:
        throw unexpectedStatus(response.status);
    }
  }

  async function refresh(
    refreshToken: string,
    deviceId: string,
  ): Promise<RefreshResult> {
    const response = await postJson("refresh", {
      refresh_token: refreshToken,
      device_id: deviceId,
    });

    switch (response.status) {
      case 200: {
        const result = await readSession(response);

        // Con la contraseña pendiente de cambio no se renueva: hay que entrar otra vez.
        return result.kind === "authenticated"
          ? { kind: "refreshed", session: result.session }
          : { kind: "rejected" };
      }
      case 401:
        return { kind: "rejected" };
      default:
        throw unexpectedStatus(response.status);
    }
  }

  async function changePassword(
    accessToken: string,
    currentPassword: string,
    newPassword: string,
  ): Promise<ChangePasswordResult> {
    const response = await postJson(
      "change-password",
      { current_password: currentPassword, new_password: newPassword },
      accessToken,
    );

    switch (response.status) {
      case 200:
        return { kind: "changed" };
      case 400:
        return { kind: "password-rejected" };
      case 401:
        return { kind: "wrong-current-password" };
      case 429:
        return rateLimited(response);
      default:
        throw unexpectedStatus(response.status);
    }
  }

  async function logout(refreshToken: string): Promise<void> {
    const response = await postJson("logout", { refreshToken });

    if (!response.ok) throw unexpectedStatus(response.status);
  }

  async function postJson(
    path: string,
    body: unknown,
    bearerToken?: string,
  ): Promise<Response> {
    const { baseUrl, spokeCode } = getService();

    try {
      return await fetch(`${baseUrl}/api/v1/spokes/${spokeCode}/auth/${path}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          ...(bearerToken ? { Authorization: `Bearer ${bearerToken}` } : {}),
        },
        body: JSON.stringify(body),
        cache: "no-store",
        signal: AbortSignal.timeout(10_000),
      });
    } catch (error) {
      throw new EcomodaError(
        "No fue posible contactar el servicio de autenticación",
        { cause: error },
      );
    }
  }

  // Un 200 trae una sesión completa o, si la contraseña es temporal, una
  // restringida que solo sirve para cambiarla.
  async function readSession(response: Response): Promise<
    | { readonly kind: "authenticated"; readonly session: Session }
    | {
        readonly kind: "password-change-required";
        readonly session: PasswordChangeSession;
      }
  > {
    const parsed = sessionBodySchema.safeParse(await readJson(response));

    if (!parsed.success) throw invalidBody(parsed.error);

    const body: SessionBody = parsed.data;
    const now = new Date();

    return body.must_change_password
      ? {
          kind: "password-change-required",
          session: toPasswordChangeSession(body, now),
        }
      : { kind: "authenticated", session: toSession(body, now) };
  }

  return { login, verifyMfa, refresh, changePassword, logout };
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch (error) {
    throw new EcomodaError(
      "El servicio de autenticación devolvió una respuesta que no es JSON",
      { cause: error },
    );
  }
}

function rateLimited(response: Response) {
  return {
    kind: "rate-limited" as const,
    retryAfterSeconds: parseRetryAfter(response.headers.get("Retry-After")),
  };
}

function unexpectedStatus(status: number): EcomodaError {
  return new EcomodaError(`El servicio de autenticación respondió ${status}`);
}

// Nombra los campos que fallaron, nunca sus valores: pueden traer tokens.
function invalidBody(error: z.ZodError): EcomodaError {
  const fields = error.issues
    .map((issue) => issue.path.join(".") || "(raíz)")
    .join(", ");

  return new EcomodaError(
    `Respuesta inesperada del servicio de autenticación. Campos inválidos: ${fields}`,
  );
}

function parseRetryAfter(value: string | null): number | undefined {
  if (!value) return undefined;

  const seconds = Number(value);

  return Number.isFinite(seconds) && seconds >= 0
    ? Math.ceil(seconds)
    : undefined;
}
