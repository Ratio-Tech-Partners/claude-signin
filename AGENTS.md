# Working on claude-signin

Zero runtime dependencies: Web Crypto and `fetch` only. Keep it that way so it runs on edge runtimes.

- `src/constants.ts`: every Anthropic protocol value. Change these only with a source link in the commit.
- `src/signin.ts`: start, callback checks, token exchange, refresh, revoke
- `src/jwt.ts`, `src/keys.ts`: JWS parsing, key selection, signature verification, discovery/JWKS cache
- `src/claims.ts`: ID token claim rules
- `src/linking.ts`: account-linking rules
- `src/pending.ts`, `src/web.ts`: sealed cookie and Request/Response handlers

`npm test` builds and runs the suite against a local fake provider that signs real ES256/RS256 tokens. Every check in SPEC.md §4 and §6 has a test that fails when the check is removed; keep it that way for new checks. Never log or put in an error message: codes, verifiers, nonces, secrets, assertions or tokens.
