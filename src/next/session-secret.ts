import "server-only";

const MIN_LENGTH = 43;

// Llave con la que se firma la cookie de actividad (session-cookies.ts). Es la
// única variable de entorno que lee el paquete.
export function getSessionSecret(): string {
  const secret = process.env.AUTH_SESSION_SECRET ?? "";

  if (secret.length < MIN_LENGTH) {
    throw new Error(
      `AUTH_SESSION_SECRET debe tener al menos ${MIN_LENGTH} caracteres`,
    );
  }

  return secret;
}
