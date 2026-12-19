import { timingSafeEqual } from "./encoding.js";
import { ClaudeSignInError } from "./errors.js";

export interface ClaudeClaims {
  /** Pairwise, opaque, case-sensitive: different for every OAuth app (including your test app). */
  sub: string;
  email?: string;
  /** True only when the token says `email_verified: true`. Absent means unverified. Always false after a refresh. */
  emailVerified: boolean;
  name?: string;
  authTime?: number;
  amr?: string[];
  issuedAt: number;
  expiresAt: number;
  /** The full verified payload, for anything not mapped above. */
  raw: Record<string, unknown>;
}

export interface ClaimRules {
  issuer: string;
  clientId: string;
  nowSeconds: number;
  clockSkewSeconds: number;
  /** Sign-in: the nonce sent in the authorization request. Refresh: undefined (refresh tokens carry none). */
  expectedNonce?: string;
  fromRefresh: boolean;
}

const num = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const fail = (detail: string): never => {
  throw new ClaudeSignInError("claim_invalid", detail);
};

export function validateClaims(p: Record<string, unknown>, r: ClaimRules): ClaudeClaims {
  if (p.iss !== r.issuer) fail("iss");

  const aud = p.aud;
  if (typeof aud === "string") {
    if (aud !== r.clientId) fail("aud");
  } else if (Array.isArray(aud)) {
    if (!aud.includes(r.clientId)) fail("aud");
    if (aud.length > 1 && p.azp !== r.clientId) fail("azp");
  } else fail("aud");

  if (!num(p.exp)) fail("exp");
  if ((p.exp as number) <= r.nowSeconds - r.clockSkewSeconds) throw new ClaudeSignInError("token_expired");
  if (!num(p.iat)) fail("iat");
  if ((p.iat as number) > r.nowSeconds + r.clockSkewSeconds) fail("iat in the future");
  if (p.nbf !== undefined && (!num(p.nbf) || (p.nbf as number) > r.nowSeconds + r.clockSkewSeconds)) fail("nbf");

  const sub = p.sub;
  if (typeof sub !== "string" || sub.length < 1 || sub.length > 255 || !/^[\x21-\x7e]+$/.test(sub)) fail("sub");

  if (!r.fromRefresh) {
    if (r.expectedNonce === undefined) fail("nonce was not sent");
    if (typeof p.nonce !== "string" || !timingSafeEqual(p.nonce, r.expectedNonce as string)) {
      throw new ClaudeSignInError("nonce_mismatch");
    }
  }

  if (p.email !== undefined && typeof p.email !== "string") fail("email");
  if (p.name !== undefined && typeof p.name !== "string") fail("name");

  return {
    sub: sub as string,
    ...(typeof p.email === "string" ? { email: p.email } : {}),
    emailVerified: !r.fromRefresh && p.email_verified === true,
    ...(typeof p.name === "string" ? { name: p.name } : {}),
    ...(num(p.auth_time) ? { authTime: p.auth_time } : {}),
    ...(Array.isArray(p.amr) && p.amr.every((v) => typeof v === "string") ? { amr: p.amr as string[] } : {}),
    issuedAt: p.iat as number,
    expiresAt: p.exp as number,
    raw: p,
  };
}
