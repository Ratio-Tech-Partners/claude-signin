# claude-signin — production specification

Status: v0.1 implemented in this repository. Version 0.2 (auth-library adapters) is specified below and not built yet.
Sources: Anthropic "Sign in with Claude" docs (beta), read 2026-12-19:
[flow](https://platform.claude.com/docs/en/manage-claude/oauth-apps/sign-in-with-claude-flow),
[scopes, tokens and claims](https://platform.claude.com/docs/en/manage-claude/oauth-apps/sign-in-with-claude-scopes-tokens-and-claims),
[endpoints and parameters](https://platform.claude.com/docs/en/manage-claude/oauth-apps/endpoints-and-parameters).
Anthropic marks the service as beta: endpoints and behavior can change. Every protocol constant lives in `src/constants.ts` so a change is one edit plus a test.

## 1. Problem

Anthropic launched Sign in with Claude on 2026-12-16. It is OpenID Connect with several non-default rules that generic libraries get wrong by default:

| Rule (from Anthropic's docs) | What a generic OIDC setup does |
|---|---|
| ID tokens are **ES256** by default (OIDC's default is RS256) | Libraries pinned to RS256 reject the token, or are configured to "accept any algorithm in the discovery document" |
| Callback carries `iss=https://identity.anthropic.com/users` (RFC 9207), while every endpoint is on `auth.claude.com` | Most libraries never check `iss` on the callback |
| `sub` is **pairwise**: a different value per OAuth app, including test vs production apps | Developers key accounts on email, or reuse a test app's `sub` |
| `email_verified` is `true` or **absent, never `false`** | Code that checks `=== false` treats unverified addresses as verified |
| Account linking by email has precise rules: ASCII-only lowercasing, exact compare, log-in proof when unverified | Libraries auto-link on case-folded or normalized email: account takeover |
| A refresh returns an ID token with **no** `nonce`, `auth_time`, `email_verified`, `amr` | Code checks nonce on refresh and fails, or treats a changed email as verified |
| Each refresh token is single-use, with no grace period; send one refresh at a time | Concurrent refreshes log the user out |
| No HTTP Basic client auth; credentials only in the body | Libraries default to `client_secret_basic` |
| If you replace a library's token request, it may skip signature and claim checks (Anthropic names NextAuth.js v4) | Silent loss of every check |

`claude-signin` is a small, dependency-free TypeScript library that implements the flow correctly once, and exposes it to any framework.

## 2. Goals and non-goals

Goals
- G1. Every MUST in Anthropic's sign-in docs is enforced by code and covered by a test that fails if the check is removed.
- G2. Zero runtime dependencies. Web Crypto + `fetch` only, so it runs on Node 20+, Bun, Deno, Cloudflare Workers and Vercel Edge.
- G3. A five-minute path for web apps: two route handlers using standard `Request`/`Response`.
- G4. Correct account linking as a pure function the app calls with its own database lookups.
- G5. Readable errors with stable codes, so apps can show the right message (for example `access_denied` must not be shown as "you declined").

Non-goals (v0.1)
- Session management for the app. We hand back verified claims; the app starts its own session.
- Linked billing (`billing:attribution`). Different scopes and rules; separate package if demanded.
- Issuing client assertions. The app's identity provider issues them; we accept a string or an async function.

## 3. Public API (v0.1)

```ts
import { createClaudeSignIn } from "claude-signin";

const claude = createClaudeSignIn({
  clientId: "clid_…",
  redirectUri: "https://app.example.com/claude/callback",
  clientAuth: { type: "secret", secret: process.env.CLAUDE_CLIENT_SECRET! },
  // or { type: "assertion", assertion: () => readFile(process.env.CLIENT_ASSERTION_FILE!, "utf8") }
  // or { type: "none" }                       // public clients (desktop/CLI)
  scopes: ["openid", "email"],                 // default; "profile", "offline_access" optional
  idTokenAlgorithms: ["ES256"],                // default; ["ES256","RS256"] only during an algorithm switch
  usePushedAuthorization: false,               // PAR keeps values out of the browser URL
});

const { url, pending } = await claude.startSignIn();          // store `pending` with this browser session
const result = await claude.finishSignIn(pending, callbackQuery); // throws ClaudeSignInError
// result.claims: { sub, email?, emailVerified, name?, authTime?, amr? }
// result.tokens: { idToken, accessToken, refreshToken?, expiresAt, refreshTokenExpiresAt? }

const refreshed = await claude.refresh(refreshToken);         // single-flight per token
await claude.revoke(token);
```

Pure helpers:
- `emailsEqual(a, b)`: lowercases only A–Z, then exact compare (Anthropic rule).
- `resolveAccount(claims, lookup)`: returns `sign_in`, `link`, `require_login` or `create` per §6.
- `sealPending(pending, secret)` / `openPending(token, secret)`: AES-256-GCM sealed, expiring value for a `SameSite=Lax` cookie when the app has no server-side session store.

Web handlers (`claude-signin/web`):
```ts
const { login, callback } = createWebHandlers({
  signIn: claude,
  cookieSecret: process.env.CLAUDE_COOKIE_SECRET!,   // ≥ 32 bytes
  onSignIn: async ({ claims, tokens, request }) => Response.redirect("/app", 303),
  errorRedirect: "/login?error=claude",
});
// Next.js: export const GET = login;  (app/claude/login/route.ts)
```

## 4. Flow and enforced checks

### 4.1 Start
1. Generate `state` (32 bytes), `nonce` (32 bytes) and PKCE `code_verifier` (64 bytes → 86 chars, within 43–128) from Web Crypto.
2. `code_challenge = BASE64URL(SHA-256(verifier))`, method `S256` (the only supported method).
3. Standard request: authorization URL with `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`. Verifier never in the URL.
4. PAR (optional): POST the same values plus client auth to `/v1/oauth/par`; expect HTTP 201 with `request_uri`; URL then carries only `client_id` and `request_uri` (valid 600 s, single use).
5. `pending` = `{ state, nonce, codeVerifier, redirectUri, createdAt, bind? }`. `bind` carries the app's account ID for the "add Claude to a logged-in account" flow (§6.3).

### 4.2 Callback (order matters; each step is a test)
1. `pending` must exist and be younger than `pendingMaxAgeSeconds` (default 900): else `pending_missing` / `pending_expired`.
2. `state` must equal `pending.state`, compared in constant time: else `state_mismatch`. The lookup is by browser session, never by the incoming `state`.
3. `iss` must equal exactly `https://identity.anthropic.com/users` after URL decoding: else `issuer_mismatch`.
4. `error` present → `authorization_error` carrying `oauthError` and `description`. `access_denied` is documented as "declined or can't approve"; the error message says so.
5. `code` must be present: else `code_missing`.

### 4.3 Token exchange
- POST `https://auth.claude.com/v1/oauth/token`, JSON body: `grant_type=authorization_code`, `code`, `code_verifier`, `redirect_uri`, `client_id`, plus client auth (`client_secret`, or `client_assertion_type` + `client_assertion`, or nothing for public clients).
- Never HTTP Basic. Never credentials in a query string. `redirect: "error"` so credentials are never re-sent to another host. 10 s timeout.
- Response handling: 2xx JSON with string `id_token` and `token_type` Bearer → continue. JSON `{error}` → `oauth_error` (with `oauthError`). Non-JSON 429/5xx → `provider_unavailable`, `retryable: true`, `retryAfterSeconds` from `retry-after`. 501 → `endpoint_disabled`. Anything else → `unexpected_response`.

### 4.4 ID token validation
1. JWS compact form, three parts, header JSON with `alg` and `kid`. Reject `alg` not in `idTokenAlgorithms` (default `ES256` only), reject `none` and HMAC always.
2. Keys from `jwks_uri` of the discovery document (`https://identity.anthropic.com/users/.well-known/openid-configuration`). The discovery document's `issuer` must equal the expected issuer or the document is rejected.
3. Key selection: `kid` match and, if the key declares `alg`, it must equal the header's. Key type must fit the algorithm (EC P-256 for ES256, RSA ≥ 2048 bits for RS256). On no match, refetch JWKS once (at most every 30 s), then `key_not_found`.
4. Signature verified with Web Crypto (ECDSA P-256 / SHA-256, raw r‖s signature; RSASSA-PKCS1-v1_5 / SHA-256).
5. Claims: `iss` exact; `aud` equals `clientId` (or array containing it, then `azp` must equal `clientId`); `exp` in the future; `nbf` and `iat` not in the future, each with `clockSkewSeconds` (default 60); `sub` is a 1–255 character printable-ASCII string, treated opaque and case-sensitive.
6. Sign-in tokens: `nonce` must equal `pending.nonce` (constant time). Refresh tokens: `nonce` is not checked (absent by design).
7. Output: `emailVerified` is `true` only when the claim is literally `true`; absent → `false`. After a refresh, `emailVerified` is always `false`; see §6.2 for how the app compares stored addresses.

### 4.5 Refresh and revoke
- `refresh(refreshToken, { scope? })`: single in-flight request per refresh token inside the process (concurrent callers share one promise). On no response / 429 / 5xx the error is `retryable`; the caller retries with the **same** token after `retryAfterSeconds`. On `invalid_grant` the error code is `reauthenticate`.
- Multi-instance deployments must serialize refreshes per user (database row lock or a queue); documented in README with an example. The library cannot do this across processes.
- `revoke(token)`: POST `/v1/oauth/revoke` with `token` and client auth; returns `revokedConnectionIds`.

## 5. Configuration validation (fail at startup, not at first login)
- `clientId` non-empty; `redirectUri` absolute, HTTPS unless host is `localhost`, `127.0.0.1` or `[::1]`, no fragment, ≤ 2048 chars.
- `scopes` ⊆ {openid, email, profile, offline_access} and must include `openid`.
- `idTokenAlgorithms` ⊆ {ES256, RS256}, non-empty.
- `clientAuth.type = "secret"` requires a non-empty secret; `"assertion"` requires a string or function.
- `provider` override (endpoints/issuer) exists for tests and future endpoint changes; when set, a one-time console warning is printed unless `NODE_ENV=test`.

## 6. Account linking rules (`resolveAccount`)

### 6.1 Sign-in decision
Inputs: verified claims, and app callbacks `findBySub(sub)`, `findByEmail(email)` (case-insensitive DB query is fine; the helper re-compares).
1. Account with this `sub` → `{ action: "sign_in", account }`.
2. No `email` claim → `{ action: "create" }`.
3. Filter `findByEmail` results with `emailsEqual` (ASCII-only lowercase, exact compare; no dot or `+` stripping). None → `{ action: "create", mustPresentTerms: true }` (Linked Identity Terms §2: present privacy policy and terms before creating the account).
4. Match and `emailVerified === true` → `{ action: "link", account }`: store `sub` on it.
5. Match and not verified → `{ action: "require_login", account }`: the user must log in to that account once; on success store the `sub`.
6. More than one exact match → `{ action: "require_login" }` with all candidates; never pick one.

### 6.2 After refresh
The app stores, at each sign-in, the email and whether it was verified. After a refresh: same address → keep the stored verification; different address → treat as unverified. `compareRefreshedEmail(stored, refreshedClaims)` implements this.

### 6.3 Adding Claude to a logged-in account
`startSignIn({ bind: accountId })` stores the account ID in `pending`. Before `finishSignIn`, the app passes `expectedBind: currentSessionAccountId`; mismatch or missing session → `bind_mismatch` and the code is not exchanged. The app must start this flow from a CSRF-protected POST form and redirect with 302/303 (documented, not enforceable by the library).

## 7. Security requirements
- No logging of codes, verifiers, tokens, secrets or assertions by the library. Errors never include them.
- Constant-time comparison for `state` and `nonce`.
- Sealed pending cookie: AES-256-GCM, key from HKDF-SHA-256 over the app secret, 96-bit random IV, expiry inside the sealed payload; tampering → `pending_invalid`.
- Web handlers set the pending cookie `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=900`, and clear it on callback whatever the outcome. On error they redirect (303) so the code does not stay in the address bar.
- Desktop/CLI apps: README documents "complete the sign-in on the device that started it" and loopback redirect URIs (`http://localhost:*/callback`). The library refuses nothing here but the docs are explicit.

## 8. Quality gates
- TypeScript strict; `npm test` builds and runs node:test against `dist/`.
- Test suite runs a local fake provider (discovery, JWKS, token, PAR, revoke) signing real ES256 and RS256 tokens.
- Negative tests, one per check in §4.2–4.4 and §6. Removing any check must fail a test.
- CI on Node 20, 22 and 24. `npm pack --dry-run` in CI to prove the published file list.
- Release: tag `vX.Y.Z` → publish to npm with provenance (GitHub Actions OIDC). Not enabled until the owner approves publishing.

## 9. v0.2 — auth-library adapters (specified, not built)
Each adapter must be tested against the pinned library version before release, because Anthropic warns that replacing a library's token request can silently disable its checks.
- **Better Auth**: a `genericOAuth` provider helper (`claude({...})`) with `discoveryUrl`, `pkce: true`, ES256, and a `getUserInfo` that verifies the ID token with this library. Plus a plugin option that turns off email auto-linking unless §6 rules pass. Target: Better Auth community-plugins list.
- **Auth.js / NextAuth v5**: OIDC provider object with `checks: ["pkce","state","nonce"]`, `idToken: true`, `client.id_token_signed_response_alg: "ES256"`, `issuer` = identity issuer, and the RFC 9207 `iss` check (verify the library supports it; otherwise the adapter wraps the callback).
- **Express / Fastify / Hono**: thin wrappers over `claude-signin/web`.
- **Python** (`claude-signin` on PyPI, Authlib-based) and **Laravel Socialite** provider: separate repos after v0.2 adoption signal.

## 10. Distribution and maintenance
- License MIT. Name: `claude-signin` (npm and GitHub). README states "not affiliated with Anthropic".
- Launch: one example app per framework in `examples/`, a post that lists the nine pitfalls in §1, PRs to Better Auth's community list once v0.2 lands.
- Maintenance trigger: weekly CI job fetches the live discovery document and fails if any field in `src/constants.ts` differs.
