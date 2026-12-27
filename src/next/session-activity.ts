export type SessionLimits = {
  readonly idleSeconds: number;
  readonly absoluteSeconds: number;
};

export type SessionActivity = {
  readonly startedAt: Date;
  readonly lastActivityAt: Date;
};

export type ActivityStatus = "active" | "idle-expired" | "absolute-expired";

export function startActivity(now: Date): SessionActivity {
  return {
    startedAt: now,
    lastActivityAt: now,
  };
}

export function touchActivity(
  activity: SessionActivity,
  now: Date,
): SessionActivity {
  return {
    startedAt: activity.startedAt,
    lastActivityAt: now,
  };
}

export function checkActivity(
  activity: SessionActivity,
  now: Date,
  limits: SessionLimits,
): ActivityStatus {
  const sinceStart = (now.getTime() - activity.startedAt.getTime()) / 1000;
  if (sinceStart >= limits.absoluteSeconds) return "absolute-expired";

  const sinceActivity =
    (now.getTime() - activity.lastActivityAt.getTime()) / 1000;

  if (sinceActivity >= limits.idleSeconds) return "idle-expired";

  return "active";
}
