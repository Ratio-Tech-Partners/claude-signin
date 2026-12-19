import { validateClaims, type ClaudeClaims } from "./claims.js";
import { CLAUDE_PROVIDER, JWT_BEARER, SUPPORTED_ID_TOKEN_ALGS, SUPPORTED_SCOPES, type IdTokenAlg, type ProviderEndpoints, type Scope } from "./constants.js";
import { randomToken, s256, timingSafeEqual } from "./encoding.js";
import { ClaudeSignInError } from "./errors.js";
import { postJson, type Fetch } from "./http.js";
import { parseJwt, verifySignature } from "./jwt.js";
import { isLoopback, KeyStore } from "./keys.js";

export type ClientAuth =
  | { type: "secret"; secret: string }
  | { type: "assertion"; assertion: string | (() => string | Promise<string>) }
  | { type: "none" };

export interface ClaudeSignInConfig {
  clientId: string;
  redirectUri: string;
  clientAuth: ClientAuth;
  /** Default ["openid", "email"]. Must include "openid". */
  scopes?: Scope[];
  /** Default ["ES256"]. Add "RS256" only while switching your app's algorithm in the Claude Console. */
  idTokenAlgorithms?: IdTokenAlg[];
  /** Send the authorization values with a pushed authorization request instead of in the browser URL. */
  usePushedAuthorization?: boolean;
  /** Default 60. */
  clockSkewSeconds?: number;
  /** How long a started sign-in stays valid. Default 900 s. */
  pendingMaxAgeSeconds?: number;
  /** Test or future-proofing only: replaces Anthropic's endpoints. */
  provider?: ProviderEndpoints;
  fetch?: Fetch;
  now?: () => number;
}

/** What to keep with this browser's session between start and callback. Never put it in a URL. */
export interface PendingSignIn {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  createdAt: number;
  /** For "add Claude to my logged-in account": the account the sign-in was started for. */
  bind?: string;
}

export interface ClaudeTokens {
  idToken: string;
  accessToken: string;
  scope: string;
  /** Milliseconds since epoch. */
  expiresAt: number;
  refreshToken?: string;
  refreshTokenExpiresAt?: number;
}

export interface SignInResult {
  claims: ClaudeClaims;
  tokens: ClaudeTokens;
  bind?: string;
}

export type CallbackParams = URLSearchParams | Record<string, string | undefined>;

const get = (p: CallbackParams, k: string): string | undefined =>
  p instanceof URLSearchParams ? p.get(k) ?? undefined : typeof p[k] === "string" ? p[k] : undefined;
const has = (p: CallbackParams, k: string): boolean => (p instanceof URLSearchParams ? p.has(k) : p[k] !== undefined);

function validateConfig(c: ClaudeSignInConfig): void {
  const bad = (m: string): never => {
    throw new ClaudeSignInError("config_invalid", m);
  };
  if (!c || typeof c.clientId !== "string" || !c.clientId.trim()) bad("clientId is required");
  let u: URL | null = null;
  try {
    u = new URL(c.redirectUri);
  } catch {
    bad("redirectUri must be an absolute URL");
  }
  if (u!.hash) bad("redirectUri must not have a fragment");
  if (c.redirectUri.length > 2048) bad("redirectUri is longer than 2048 characters");
  if (u!.protocol !== "https:" && !isLoopback(c.redirectUri)) bad("redirectUri must use https (http only on localhost, 127.0.0.1 or [::1])");
  const scopes = c.scopes ?? ["openid", "email"];
  if (!scopes.includes("openid")) bad('scopes must include "openid"');
  for (const s of scopes) if (!(SUPPORTED_SCOPES as readonly string[]).includes(s)) bad(`unsupported scope ${s}`);
  const algs = c.idTokenAlgorithms ?? ["ES256"];
  if (!algs.length) bad("idTokenAlgorithms is empty");
  for (const a of algs) if (!(SUPPORTED_ID_TOKEN_ALGS as readonly string[]).includes(a)) bad(`unsupported algorithm ${a}`);
  const auth = c.clientAuth;
  if (!auth) bad("clientAuth is required");
  if (auth.type === "secret" && (typeof auth.secret !== "string" || !auth.secret)) bad("clientAuth.secret is empty");
  if (auth.type === "assertion" && typeof auth.assertion !== "string" && typeof auth.assertion !== "function") bad("clientAuth.assertion must be a string or function");
  if (!["secret", "assertion", "none"].includes(auth.type)) bad("clientAuth.type must be secret, assertion or none");
}

export interface ClaudeSignIn {
  startSignIn(opts?: { bind?: string }): Promise<{ url: string; pending: PendingSignIn }>;
  finishSignIn(pending: PendingSignIn | null | undefined, params: CallbackParams, opts?: { expectedBind?: string }): Promise<SignInResult>;
  refresh(refreshToken: string, opts?: { scope?: Scope[] }): Promise<{ claims: ClaudeClaims | null; tokens: Omit<ClaudeTokens, "idToken"> & { idToken?: string } }>;
  revoke(token: string): Promise<{ revokedConnectionIds: string[] }>;
  verifyIdToken(idToken: string, opts: { nonce?: string; fromRefresh: boolean }): Promise<ClaudeClaims>;
}

let warnedProvider = false;

export function createClaudeSignIn(config: ClaudeSignInConfig): ClaudeSignIn {
  validateConfig(config);
  const provider = config.provider ?? CLAUDE_PROVIDER;
  if (config.provider && !warnedProvider && (globalThis as { process?: { env?: Record<string, string> } }).process?.env?.NODE_ENV !== "test") {
    warnedProvider = true;
    console.warn("claude-signin: a custom provider is configured; Anthropic's endpoints are not in use.");
  }
  const fetchImpl: Fetch = config.fetch ?? ((...a) => fetch(...a));
  const now = config.now ?? Date.now;
  const scopes = config.scopes ?? ["openid", "email"];
  const algs = config.idTokenAlgorithms ?? ["ES256"];
  const skew = config.clockSkewSeconds ?? 60;
  const maxAgeMs = (config.pendingMaxAgeSeconds ?? 900) * 1000;
  const keys = new KeyStore(provider, fetchImpl, now);
  const refreshing = new Map<string, Promise<Awaited<ReturnType<ClaudeSignIn["refresh"]>>>>();

  async function clientAuthParams(): Promise<Record<string, string>> {
    const auth = config.clientAuth;
    if (auth.type === "secret") return { client_id: config.clientId, client_secret: auth.secret };
    if (auth.type === "assertion") {
      const jwt = (typeof auth.assertion === "function" ? await auth.assertion() : auth.assertion).trim();
      if (!jwt) throw new ClaudeSignInError("config_invalid", "client assertion is empty");
      return { client_id: config.clientId, client_assertion_type: JWT_BEARER, client_assertion: jwt };
    }
    return { client_id: config.clientId };
  }

  async function verifyIdToken(idToken: string, opts: { nonce?: string; fromRefresh: boolean }): Promise<ClaudeClaims> {
    const parts = parseJwt(idToken);
    const alg = parts.header.alg;
    if (typeof alg !== "string" || !(algs as string[]).includes(alg)) {
      throw new ClaudeSignInError("algorithm_not_allowed", String(alg));
    }
    const kid = parts.header.kid;
    if (typeof kid !== "string" || !kid) throw new ClaudeSignInError("token_malformed", "header has no kid");
    const jwk = await keys.keyFor(kid, alg as IdTokenAlg);
    await verifySignature(parts, jwk, alg as IdTokenAlg);
    return validateClaims(parts.payload, {
      issuer: provider.issuer,
      clientId: config.clientId,
      nowSeconds: Math.floor(now() / 1000),
      clockSkewSeconds: skew,
      ...(opts.nonce !== undefined ? { expectedNonce: opts.nonce } : {}),
      fromRefresh: opts.fromRefresh,
    });
  }

  function readTokens(body: Record<string, unknown>, requireIdToken: boolean) {
    if (typeof body.access_token !== "string" || typeof body.token_type !== "string" || body.token_type.toLowerCase() !== "bearer") {
      throw new ClaudeSignInError("unexpected_response", "token response lacks a Bearer access_token");
    }
    if (requireIdToken && typeof body.id_token !== "string") throw new ClaudeSignInError("unexpected_response", "token response has no id_token");
    const t = now();
    const expiresIn = typeof body.expires_in === "number" ? body.expires_in : 3600;
    return {
      ...(typeof body.id_token === "string" ? { idToken: body.id_token } : {}),
      accessToken: body.access_token,
      scope: typeof body.scope === "string" ? body.scope : "",
      expiresAt: t + expiresIn * 1000,
      ...(typeof body.refresh_token === "string" ? { refreshToken: body.refresh_token } : {}),
      ...(typeof body.refresh_token_expires_in === "number" ? { refreshTokenExpiresAt: t + body.refresh_token_expires_in * 1000 } : {}),
    };
  }

  return {
    verifyIdToken,

    async startSignIn(opts = {}) {
      const pending: PendingSignIn = {
        state: randomToken(32),
        nonce: randomToken(32),
        codeVerifier: randomToken(64),
        redirectUri: config.redirectUri,
        createdAt: now(),
        ...(opts.bind !== undefined ? { bind: opts.bind } : {}),
      };
      const values: Record<string, string> = {
        response_type: "code",
        client_id: config.clientId,
        redirect_uri: config.redirectUri,
        scope: scopes.join(" "),
        state: pending.state,
        nonce: pending.nonce,
        code_challenge: await s256(pending.codeVerifier),
        code_challenge_method: "S256",
      };
      let query: URLSearchParams;
      if (config.usePushedAuthorization) {
        const res = await postJson(fetchImpl, provider.parEndpoint, { ...values, ...(await clientAuthParams()) }, (s) => s === 201 || s === 200);
        if (typeof res.request_uri !== "string") throw new ClaudeSignInError("unexpected_response", "PAR response has no request_uri");
        query = new URLSearchParams({ client_id: config.clientId, request_uri: res.request_uri });
      } else {
        query = new URLSearchParams(values);
      }
      return { url: `${provider.authorizationEndpoint}?${query}`, pending };
    },

    async finishSignIn(pending, params, opts = {}) {
      if (!pending || typeof pending.state !== "string") throw new ClaudeSignInError("pending_missing");
      if (now() - pending.createdAt > maxAgeMs || pending.createdAt > now() + 60_000) throw new ClaudeSignInError("pending_expired");
      if (!timingSafeEqual(get(params, "state") ?? "", pending.state)) throw new ClaudeSignInError("state_mismatch");
      if (get(params, "iss") !== provider.issuer) throw new ClaudeSignInError("issuer_mismatch");
      if (has(params, "error")) {
        const oauthError = get(params, "error") ?? "unknown";
        const description = get(params, "error_description");
        throw new ClaudeSignInError("authorization_error", oauthError, { oauthError, ...(description ? { description } : {}) });
      }
      const code = get(params, "code");
      if (!code) throw new ClaudeSignInError("code_missing");
      if (pending.bind !== undefined || opts.expectedBind !== undefined) {
        if (pending.bind === undefined || opts.expectedBind === undefined || !timingSafeEqual(pending.bind, opts.expectedBind)) {
          throw new ClaudeSignInError("bind_mismatch", "the logged-in account changed since the sign-in started");
        }
      }
      const body = await postJson(fetchImpl, provider.tokenEndpoint, {
        grant_type: "authorization_code",
        code,
        code_verifier: pending.codeVerifier,
        redirect_uri: pending.redirectUri,
        ...(await clientAuthParams()),
      });
      const tokens = readTokens(body, true) as ClaudeTokens;
      const claims = await verifyIdToken(tokens.idToken, { nonce: pending.nonce, fromRefresh: false });
      return { claims, tokens, ...(pending.bind !== undefined ? { bind: pending.bind } : {}) };
    },

    refresh(refreshToken, opts = {}) {
      if (typeof refreshToken !== "string" || !refreshToken) return Promise.reject(new ClaudeSignInError("config_invalid", "refreshToken is empty"));
      const existing = refreshing.get(refreshToken);
      if (existing) return existing;
      const run = (async () => {
        try {
          const body = await postJson(fetchImpl, provider.tokenEndpoint, {
            grant_type: "refresh_token",
            refresh_token: refreshToken,
            ...(opts.scope ? { scope: opts.scope.join(" ") } : {}),
            ...(await clientAuthParams()),
          });
          const tokens = readTokens(body, false);
          const claims = tokens.idToken ? await verifyIdToken(tokens.idToken, { fromRefresh: true }) : null;
          return { claims, tokens };
        } catch (e) {
          if (e instanceof ClaudeSignInError && e.oauthError === "invalid_grant") {
            throw new ClaudeSignInError("reauthenticate", "refresh token expired or already used", { oauthError: "invalid_grant", status: e.status });
          }
          throw e;
        } finally {
          refreshing.delete(refreshToken);
        }
      })();
      refreshing.set(refreshToken, run);
      return run;
    },

    async revoke(token) {
      const body = await postJson(fetchImpl, provider.revocationEndpoint, { token, ...(await clientAuthParams()) });
      const ids = Array.isArray(body.revoked_connection_ids) ? body.revoked_connection_ids.filter((v): v is string => typeof v === "string") : [];
      return { revokedConnectionIds: ids };
    },
  };
}
