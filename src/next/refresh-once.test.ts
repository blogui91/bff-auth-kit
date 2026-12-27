import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RefreshResult } from "../core/types.js";
import { aSession, NOW } from "../test-support/fixtures.js";
import { createRefreshOnce, type Refresh } from "./refresh-once.js";

const backend = { refresh: vi.fn<Refresh>() };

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
    backend.refresh.mockReset();
    // Cada prueba empieza con el registro de renovaciones vacío.
    delete (globalThis as { __authRefreshFlights?: unknown })
      .__authRefreshFlights;
    refreshOnce = createRefreshOnce(backend.refresh);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("agrupa las renovaciones simultáneas con el mismo token en una sola llamada", async () => {
    const pending = deferred<RefreshResult>();
    backend.refresh.mockReturnValue(pending.promise);

    const calls = [
      refreshOnce("refresh-1", { deviceId: "device-1" }),
      refreshOnce("refresh-1", { deviceId: "device-1" }),
      refreshOnce("refresh-1", { deviceId: "device-1" }),
    ];
    pending.resolve(refreshed("access-2"));
    const results = await Promise.all(calls);

    expect(backend.refresh).toHaveBeenCalledTimes(1);
    expect(results[0]).toEqual(refreshed("access-2"));
    expect(results[1]).toBe(results[0]);
    expect(results[2]).toBe(results[0]);
  });

  it("no mezcla renovaciones de tokens distintos", async () => {
    backend.refresh.mockImplementation(async (token) =>
      refreshed(`new-${token}`),
    );

    const [a, b] = await Promise.all([
      refreshOnce("refresh-a", { deviceId: "device-1" }),
      refreshOnce("refresh-b", { deviceId: "device-1" }),
    ]);

    expect(backend.refresh).toHaveBeenCalledTimes(2);
    expect(a).toEqual(refreshed("new-refresh-a"));
    expect(b).toEqual(refreshed("new-refresh-b"));
  });

  it("no mezcla renovaciones del mismo token desde dispositivos distintos", async () => {
    backend.refresh.mockResolvedValue(refreshed("access-2"));

    await Promise.all([
      refreshOnce("refresh-1", { deviceId: "device-a" }),
      refreshOnce("refresh-1", { deviceId: "device-b" }),
    ]);

    expect(backend.refresh).toHaveBeenCalledTimes(2);
  });

  it("entrega el mismo resultado a las peticiones rezagadas durante 10 segundos", async () => {
    backend.refresh.mockResolvedValue(refreshed("access-2"));

    const first = await refreshOnce("refresh-1", { deviceId: "device-1" });
    vi.advanceTimersByTime(9_999);
    const late = await refreshOnce("refresh-1", { deviceId: "device-1" });

    expect(late).toBe(first);
    expect(backend.refresh).toHaveBeenCalledTimes(1);
  });

  it("vuelve a llamar al servicio cuando el resultado en caché venció", async () => {
    backend.refresh.mockResolvedValue(refreshed("access-2"));

    await refreshOnce("refresh-1", { deviceId: "device-1" });
    vi.advanceTimersByTime(10_001);
    await refreshOnce("refresh-1", { deviceId: "device-1" });

    expect(backend.refresh).toHaveBeenCalledTimes(2);
  });

  it("comparte el registro aunque el módulo se cree dos veces en el mismo proceso", async () => {
    backend.refresh.mockResolvedValue(refreshed("access-2"));
    const otra = createRefreshOnce(backend.refresh);

    await Promise.all([
      refreshOnce("refresh-1", { deviceId: "device-1" }),
      otra("refresh-1", { deviceId: "device-1" }),
    ]);

    expect(backend.refresh).toHaveBeenCalledTimes(1);
  });

  it("no cachea los fallos: el siguiente intento puede volver a probar", async () => {
    backend.refresh
      .mockRejectedValueOnce(new Error("red caída"))
      .mockResolvedValueOnce(refreshed("access-2"));

    await expect(
      refreshOnce("refresh-1", { deviceId: "device-1" }),
    ).rejects.toThrow("red caída");
    await expect(
      refreshOnce("refresh-1", { deviceId: "device-1" }),
    ).resolves.toEqual(refreshed("access-2"));
    expect(backend.refresh).toHaveBeenCalledTimes(2);
  });
});
