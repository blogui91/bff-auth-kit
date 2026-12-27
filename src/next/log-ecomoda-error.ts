import "server-only";

import { EcomodaError } from "../core/ecomoda.js";

// Registra solo nombre y mensaje, nunca la causa: puede traer tokens. Si el
// error no es de Ecomoda es un bug nuestro y se vuelve a lanzar.
export function logEcomodaError(error: unknown): void {
  if (!(error instanceof EcomodaError)) throw error;

  console.error(`[auth] ${error.name}: ${error.message}`);
}
