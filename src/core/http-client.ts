import { AuthServiceError } from "./backend.js";
import { checkServiceUrl } from "./service-url.js";
import type { RateLimited } from "./types.js";

// Ayudas opcionales para escribir un AuthBackend contra un servicio HTTP con
// JSON. Ya convierten las fallas en AuthServiceError sin exponer tokens.

export type HttpClientOptions = {
  // Es una función para que la variable de entorno se lea al usarla: el build
  // puede no tenerla.
  readonly getBaseUrl: () => string | undefined;
  readonly timeoutMs?: number;
};

export type SendOptions = {
  readonly body?: unknown;
  readonly accessToken?: string;
  readonly headers?: Readonly<Record<string, string>>;
};

export function createHttpClient({
  getBaseUrl,
  timeoutMs = 10_000,
}: HttpClientOptions) {
  // Devuelve la respuesta con cualquier status; solo lanza si no hubo respuesta.
  async function send(
    method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE",
    path: `/${string}`,
    { body, accessToken, headers }: SendOptions = {},
  ): Promise<Response> {
    const baseUrl = checkServiceUrl("getBaseUrl", getBaseUrl());

    try {
      return await fetch(`${baseUrl.href.replace(/\/$/, "")}${path}`, {
        method,
        headers: {
          Accept: "application/json",
          ...(body === undefined ? {} : { "Content-Type": "application/json" }),
          ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      throw new AuthServiceError(
        "No fue posible contactar el servicio de autenticación",
        { cause: error },
      );
    }
  }

  return { send };
}

// Lee el JSON y lo valida con `parse`, que lanza si no tiene la forma esperada.
// Con Zod: readJson(response, schema.parse).
export async function readJson<T>(
  response: Response,
  parse: (value: unknown) => T,
): Promise<T> {
  let json: unknown;

  try {
    json = await response.json();
  } catch (error) {
    throw new AuthServiceError(
      "El servicio de autenticación devolvió una respuesta que no es JSON",
      { cause: error },
    );
  }

  try {
    return parse(json);
  } catch (error) {
    throw new AuthServiceError(
      `Respuesta inesperada del servicio de autenticación${invalidFields(error)}`,
      { cause: error },
    );
  }
}

export function unexpectedStatus(response: Response): AuthServiceError {
  return new AuthServiceError(
    `El servicio de autenticación respondió ${response.status}`,
  );
}

// Para un 429: toma los segundos de Retry-After si vienen.
export function rateLimited(response: Response): RateLimited {
  const value = response.headers.get("Retry-After");
  const seconds = value ? Number(value) : Number.NaN;

  return {
    kind: "rate-limited",
    retryAfterSeconds:
      Number.isFinite(seconds) && seconds >= 0 ? Math.ceil(seconds) : undefined,
  };
}

// Convierte el `expires_in` de una respuesta en fecha.
export function expiresIn(seconds: number): Date {
  return new Date(Date.now() + seconds * 1000);
}

// Nombra los campos que fallaron, nunca sus valores: pueden traer tokens.
function invalidFields(error: unknown): string {
  const issues = (error as { issues?: unknown } | null)?.issues;

  if (!Array.isArray(issues)) return "";

  const fields = issues.map((issue: { path?: unknown }) =>
    Array.isArray(issue.path) && issue.path.length > 0
      ? issue.path.map(String).join(".")
      : "(raíz)",
  );

  return `. Campos inválidos: ${fields.join(", ")}`;
}
