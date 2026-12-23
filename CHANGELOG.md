# Changelog

## 0.1.1

- Packaging only; no change to the library's behaviour.
- Install instructions that work on npm 12, which refuses git and URL installs by default: download the release tarball, then install the file.
- The package no longer declares a `prepare` script (npm 12 reported it as a blocked install script). The build now runs on `prepack`.
- Website: landing page and PIN-gated dashboard (live protocol monitor, ID token inspector, configuration checker).

## 0.1.0

- Authorization code + PKCE (S256) sign-in, with optional pushed authorization requests.
- Callback checks in Anthropic's order: pending session, state, issuer (RFC 9207), error, code; plus account binding.
- ID token verification with Web Crypto: ES256 by default, RS256 opt-in, discovery issuer check, JWKS cache with refetch on unknown key.
- Claim rules: iss, aud/azp, exp, iat, nbf, nonce, pairwise sub, `email_verified` true-or-absent.
- Client authentication by secret, client assertion (string or async function) or none. Never HTTP Basic.
- Refresh with in-process single flight; `reauthenticate` on `invalid_grant`. Revocation.
- `resolveAccount`, `emailsEqual`, `compareRefreshedEmail` implementing Anthropic's linking rules.
- Sealed (AES-256-GCM) pending cookie and Request/Response handlers.
