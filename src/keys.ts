import type { IdTokenAlg, ProviderEndpoints } from "./constants.js";
import { ClaudeSignInError } from "./errors.js";
import { getJson, type Fetch } from "./http.js";
import { keyFitsAlg, type Jwk } from "./jwt.js";

const DISCOVERY_TTL_MS = 60 * 60_000;
const JWKS_TTL_MS = 10 * 60_000;
const MIN_REFETCH_MS = 30_000;

interface Discovery {
  issuer: string;
  jwks_uri: string;
}

/** Discovery document and key set, cached, with one refetch on an unknown `kid` (at most every 30 s). */
export class KeyStore {
  private discovery: { value: Discovery; at: number } | null = null;
  private jwks: { keys: Jwk[]; at: number } | null = null;
  private inflight: Promise<Jwk[]> | null = null;

  constructor(
    private readonly provider: ProviderEndpoints,
    private readonly fetchImpl: Fetch,
    private readonly now: () => number = Date.now,
  ) {}

  private async getDiscovery(): Promise<Discovery> {
    if (this.discovery && this.now() - this.discovery.at < DISCOVERY_TTL_MS) return this.discovery.value;
    const doc = await getJson(this.fetchImpl, this.provider.discoveryUrl);
    const d = doc as Partial<Discovery>;
    if (!doc || typeof doc !== "object" || d.issuer !== this.provider.issuer) {
      throw new ClaudeSignInError("discovery_invalid", "issuer in the discovery document does not match");
    }
    if (typeof d.jwks_uri !== "string" || !/^https:\/\//.test(d.jwks_uri) && !isLoopback(d.jwks_uri)) {
      throw new ClaudeSignInError("discovery_invalid", "jwks_uri must be an https URL");
    }
    this.discovery = { value: { issuer: d.issuer, jwks_uri: d.jwks_uri }, at: this.now() };
    return this.discovery.value;
  }

  private fetchKeys(): Promise<Jwk[]> {
    if (this.inflight) return this.inflight;
    this.inflight = (async () => {
      try {
        const { jwks_uri } = await this.getDiscovery();
        const set = (await getJson(this.fetchImpl, jwks_uri)) as { keys?: unknown };
        if (!set || !Array.isArray(set.keys)) throw new ClaudeSignInError("jwks_invalid", "no keys array");
        const keys = set.keys.filter((k): k is Jwk => !!k && typeof k === "object" && typeof (k as Jwk).kid === "string");
        this.jwks = { keys, at: this.now() };
        return keys;
      } finally {
        this.inflight = null;
      }
    })();
    return this.inflight;
  }

  async keyFor(kid: string, alg: IdTokenAlg): Promise<Jwk> {
    const pick = (keys: Jwk[]) => keys.find((k) => k.kid === kid && keyFitsAlg(k, alg));
    const fresh = this.jwks && this.now() - this.jwks.at < JWKS_TTL_MS;
    let key = fresh ? pick(this.jwks!.keys) : undefined;
    if (key) return key;
    const mayRefetch = !this.jwks || this.now() - this.jwks.at >= MIN_REFETCH_MS || !fresh;
    if (mayRefetch) key = pick(await this.fetchKeys());
    if (!key) throw new ClaudeSignInError("key_not_found", `no ${alg} key with kid ${kid}`);
    return key;
  }
}

export function isLoopback(url: string): boolean {
  try {
    const u = new URL(url);
    return u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  } catch {
    return false;
  }
}
