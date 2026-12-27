import type { MfaBody, SessionBody } from "./ecomoda.schemas.js";
import type { MfaChallenge, PasswordChangeSession, Session } from "./types.js";

function addSeconds(date: Date, seconds: number): Date {
  return new Date(date.getTime() + seconds * 1000);
}

export function toSession(body: SessionBody, now: Date): Session {
  return {
    accessToken: body.access_token,
    accessTokenExpiresAt: addSeconds(now, body.expires_in),
    refreshToken: body.refresh_token,
  };
}

export function toPasswordChangeSession(
  body: SessionBody,
  now: Date,
): PasswordChangeSession {
  return {
    accessToken: body.access_token,
    accessTokenExpiresAt: addSeconds(now, body.expires_in),
  };
}

export function toMfaChallenge(body: MfaBody, now: Date): MfaChallenge {
  return {
    token: body.mfa_token,
    expiresAt: addSeconds(now, body.expires_in),
  };
}
