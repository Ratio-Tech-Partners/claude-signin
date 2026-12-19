import type { ClaudeClaims } from "./claims.js";

/**
 * Anthropic's rule: lowercase only the letters A to Z in both addresses, then require the whole
 * addresses to be identical. No Unicode case folding, no dot or "+" removal.
 */
export function emailsEqual(a: string, b: string): boolean {
  const lower = (s: string) => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
  return typeof a === "string" && typeof b === "string" && a.length > 0 && lower(a) === lower(b);
}

export interface AccountLookup<A> {
  findBySub(sub: string): Promise<A | null | undefined>;
  /** May match loosely (for example case-insensitive SQL); results are re-checked with emailsEqual. */
  findByEmail(email: string): Promise<A[]>;
  /** The email stored on an account, used for the exact comparison. */
  emailOf(account: A): string | null | undefined;
}

export type AccountDecision<A> =
  /** An account already has this sub: start your session. */
  | { action: "sign_in"; account: A }
  /** Verified email matches exactly one account: store the sub on it, then start your session. */
  | { action: "link"; account: A }
  /** An account has the address but it isn't verified (or several match): the user must log in to it once first. */
  | { action: "require_login"; candidates: A[] }
  /** No account: present your privacy policy and terms (Linked Identity Terms §2), then create one. */
  | { action: "create"; mustPresentTerms: true };

export async function resolveAccount<A>(claims: ClaudeClaims, lookup: AccountLookup<A>): Promise<AccountDecision<A>> {
  const bySub = await lookup.findBySub(claims.sub);
  if (bySub) return { action: "sign_in", account: bySub };
  if (!claims.email) return { action: "create", mustPresentTerms: true };
  const email = claims.email;
  const matches = (await lookup.findByEmail(email)).filter((a) => {
    const stored = lookup.emailOf(a);
    return typeof stored === "string" && emailsEqual(stored, email);
  });
  if (matches.length === 0) return { action: "create", mustPresentTerms: true };
  if (matches.length === 1 && claims.emailVerified === true) return { action: "link", account: matches[0] as A };
  return { action: "require_login", candidates: matches };
}

/**
 * After a refresh, the ID token has no email_verified. Same address as stored: keep the stored
 * verification. Different address: treat it as unverified.
 */
export function compareRefreshedEmail(
  stored: { email: string | null; verified: boolean },
  refreshed: Pick<ClaudeClaims, "email">,
): { email: string | null; verified: boolean; changed: boolean } {
  if (!refreshed.email) return { ...stored, changed: false };
  if (stored.email && emailsEqual(stored.email, refreshed.email)) return { email: stored.email, verified: stored.verified, changed: false };
  return { email: refreshed.email, verified: false, changed: true };
}
