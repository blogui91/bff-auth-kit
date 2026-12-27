import "server-only";

import { createHash } from "node:crypto";
import type { RequestContext } from "../core/backend.js";
import type { RefreshResult } from "../core/types.js";

// Si llegan varias peticiones a la vez con el mismo refresh token, se hace una
// sola llamada al servicio y todas comparten el resultado durante 10 s. Muchos
// servicios aceptan cada refresh token una sola vez: sin esto, las demás
// peticiones llegarían con un token ya usado y cerrarían la sesión.
// El registro vive en la memoria del proceso; con varias instancias no se comparte.

const RESULT_TTL_MS = 10_000;

type Flight = {
  readonly promise: Promise<RefreshResult>;
  expiresAt: number;
};

export type Refresh = (
  refreshToken: string,
  context: RequestContext,
) => Promise<RefreshResult>;

// En globalThis porque Next puede cargar este módulo más de una vez.
const globalState = globalThis as typeof globalThis & {
  __authRefreshFlights?: Map<string, Flight>;
};

// La llave es un hash: el registro nunca guarda el refresh token en claro.
function flightKey(refreshToken: string, deviceId: string): string {
  return createHash("sha256")
    .update(`${deviceId}.${refreshToken}`)
    .digest("hex");
}

function sweep(flights: Map<string, Flight>, now: number): void {
  for (const [key, flight] of flights) {
    if (flight.expiresAt <= now) flights.delete(key);
  }
}

export function createRefreshOnce(refresh: Refresh): Refresh {
  globalState.__authRefreshFlights ??= new Map<string, Flight>();

  const flights = globalState.__authRefreshFlights;

  return function refreshOnce(refreshToken, context) {
    sweep(flights, Date.now());

    const key = flightKey(refreshToken, context.deviceId);
    const existing = flights.get(key);

    if (existing) return existing.promise;

    const flight: Flight = {
      promise: refresh(refreshToken, context),
      expiresAt: Number.POSITIVE_INFINITY,
    };

    flights.set(key, flight);

    flight.promise.then(
      () => {
        flight.expiresAt = Date.now() + RESULT_TTL_MS;
      },
      () => {
        flights.delete(key);
      },
    );

    return flight.promise;
  };
}
