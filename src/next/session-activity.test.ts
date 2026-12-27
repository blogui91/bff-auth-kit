import { describe, expect, it } from "vitest";
import { after, LIMITS } from "../test-support/fixtures.js";
import {
  checkActivity as check,
  type SessionActivity,
  startActivity,
  touchActivity,
} from "./session-activity.js";

const { idleSeconds, absoluteSeconds } = LIMITS;
const checkActivity = (activity: SessionActivity, now: Date) =>
  check(activity, now, LIMITS);

const START = new Date("2026-01-01T09:00:00.000Z");

describe("checkActivity", () => {
  it("está activa justo al iniciar", () => {
    expect(checkActivity(startActivity(START), START)).toBe("active");
  });

  it("sigue activa un segundo antes del límite de inactividad", () => {
    const activity = startActivity(START);

    expect(checkActivity(activity, after(START, idleSeconds - 1))).toBe(
      "active",
    );
  });

  it("expira por inactividad exactamente en el límite", () => {
    const activity = startActivity(START);

    expect(checkActivity(activity, after(START, idleSeconds))).toBe(
      "idle-expired",
    );
  });

  it("la actividad reciente reinicia el reloj de inactividad", () => {
    const touched = touchActivity(startActivity(START), after(START, 240));

    expect(checkActivity(touched, after(START, 240 + idleSeconds - 1))).toBe(
      "active",
    );
    expect(checkActivity(touched, after(START, 240 + idleSeconds))).toBe(
      "idle-expired",
    );
  });

  it("expira por duración absoluta aunque haya actividad reciente", () => {
    const touched = touchActivity(
      startActivity(START),
      after(START, absoluteSeconds - 10),
    );

    expect(checkActivity(touched, after(START, absoluteSeconds))).toBe(
      "absolute-expired",
    );
  });

  it("el límite absoluto tiene prioridad sobre el de inactividad", () => {
    const activity = startActivity(START);

    expect(checkActivity(activity, after(START, absoluteSeconds))).toBe(
      "absolute-expired",
    );
  });

  it("un segundo antes del límite absoluto sigue activa si hubo actividad", () => {
    const touched = touchActivity(
      startActivity(START),
      after(START, absoluteSeconds - 30),
    );

    expect(checkActivity(touched, after(START, absoluteSeconds - 1))).toBe(
      "active",
    );
  });

  it("tolera un reloj ligeramente anterior al inicio", () => {
    const activity = startActivity(START);

    expect(checkActivity(activity, after(START, -5))).toBe("active");
  });
});

describe("límites configurables", () => {
  it("usa los límites que recibe, no los de Terramoda", () => {
    const limits = { idleSeconds: 60, absoluteSeconds: 120 };
    const activity = startActivity(START);

    expect(check(activity, after(START, 59), limits)).toBe("active");
    expect(check(activity, after(START, 60), limits)).toBe("idle-expired");
    expect(check(activity, after(START, 120), limits)).toBe("absolute-expired");
  });
});

describe("touchActivity", () => {
  it("conserva el inicio y actualiza la última actividad", () => {
    const later = after(START, 60);
    const touched = touchActivity(startActivity(START), later);

    expect(touched.startedAt).toEqual(START);
    expect(touched.lastActivityAt).toEqual(later);
  });

  it("no modifica el objeto original", () => {
    const original = startActivity(START);

    touchActivity(original, after(START, 60));

    expect(original.lastActivityAt).toEqual(START);
  });
});
