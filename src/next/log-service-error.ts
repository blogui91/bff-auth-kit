import "server-only";

import { AuthServiceError } from "../core/backend.js";

// Registra solo nombre y mensaje, nunca la causa: puede traer tokens. Si no es
// un AuthServiceError es un bug y se vuelve a lanzar.
export function logServiceError(error: unknown): void {
  if (!(error instanceof AuthServiceError)) throw error;

  console.error(`[auth] ${error.name}: ${error.message}`);
}
