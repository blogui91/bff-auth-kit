import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RefreshResult } from "../core/types.js";
import { aSession, NOW } from "../test-support/fixtures.js";
import { createRefreshOnce, type Refresh } from "./refresh-once.js";

const ecomoda = { refresh: vi.fn<Refresh>() };

let refreshOnce: Refresh;

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });

  return { promise, resolve, reject };
}

const refreshed = (accessToken: string): RefreshResult => ({
  kind: "refreshed",
  session: aSession({ accessToken }),
});

describe("refreshOnce", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    ecomoda.refresh.mockReset();
    // Cada prueba empieza con el registro de renovaciones vacío.
    delete (globalThis as { __authRefreshFlights?: unknown })
      .__authRefreshFlights;
    refreshOnce = createRefreshOnce(ecomoda.refresh);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("agrupa las renovaciones simultáneas con el mismo token en una sola llamada", async () => {
    const pending = deferred<RefreshResult>();
    ecomoda.refresh.mockReturnValue(pending.promise);

    const calls = [
      refreshOnce("refresh-1", "device-1"),
      refreshOnce("refresh-1", "device-1"),
      refreshOnce("refresh-1", "device-1"),
    ];
    pending.resolve(refreshed("access-2"));
    const results = await Promise.all(calls);

    expect(ecomoda.refresh).toHaveBeenCalledTimes(1);
    expect(results[0]).toEqual(refreshed("access-2"));
    expect(results[1]).toBe(results[0]);
    expect(results[2]).toBe(results[0]);
  });

  it("no mezcla renovaciones de tokens distintos", async () => {
    ecomoda.refresh.mockImplementation(async (token) =>
      refreshed(`new-${token}`),
    );

    const [a, b] = await Promise.all([
      refreshOnce("refresh-a", "device-1"),
      refreshOnce("refresh-b", "device-1"),
    ]);

    expect(ecomoda.refresh).toHaveBeenCalledTimes(2);
    expect(a).toEqual(refreshed("new-refresh-a"));
    expect(b).toEqual(refreshed("new-refresh-b"));
  });

  it("no mezcla renovaciones del mismo token desde dispositivos distintos", async () => {
    ecomoda.refresh.mockResolvedValue(refreshed("access-2"));

    await Promise.all([
      refreshOnce("refresh-1", "device-a"),
      refreshOnce("refresh-1", "device-b"),
    ]);

    expect(ecomoda.refresh).toHaveBeenCalledTimes(2);
  });

  it("entrega el mismo resultado a las peticiones rezagadas durante 10 segundos", async () => {
    ecomoda.refresh.mockResolvedValue(refreshed("access-2"));

    const first = await refreshOnce("refresh-1", "device-1");
    vi.advanceTimersByTime(9_999);
    const late = await refreshOnce("refresh-1", "device-1");

    expect(late).toBe(first);
    expect(ecomoda.refresh).toHaveBeenCalledTimes(1);
  });

  it("vuelve a llamar a Ecomoda cuando el resultado en caché venció", async () => {
    ecomoda.refresh.mockResolvedValue(refreshed("access-2"));

    await refreshOnce("refresh-1", "device-1");
    vi.advanceTimersByTime(10_001);
    await refreshOnce("refresh-1", "device-1");

    expect(ecomoda.refresh).toHaveBeenCalledTimes(2);
  });

  it("comparte el registro aunque el módulo se cree dos veces en el mismo proceso", async () => {
    ecomoda.refresh.mockResolvedValue(refreshed("access-2"));
    const otra = createRefreshOnce(ecomoda.refresh);

    await Promise.all([
      refreshOnce("refresh-1", "device-1"),
      otra("refresh-1", "device-1"),
    ]);

    expect(ecomoda.refresh).toHaveBeenCalledTimes(1);
  });

  it("no cachea los fallos: el siguiente intento puede volver a probar", async () => {
    ecomoda.refresh
      .mockRejectedValueOnce(new Error("red caída"))
      .mockResolvedValueOnce(refreshed("access-2"));

    await expect(refreshOnce("refresh-1", "device-1")).rejects.toThrow(
      "red caída",
    );
    await expect(refreshOnce("refresh-1", "device-1")).resolves.toEqual(
      refreshed("access-2"),
    );
    expect(ecomoda.refresh).toHaveBeenCalledTimes(2);
  });
});
