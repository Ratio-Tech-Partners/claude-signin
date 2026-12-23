<h1 align="center">claude-signin</h1>

<p align="center"><strong>Sign in with Claude, done right.</strong><br>
Every check Anthropic's docs require, in one dependency-free library. Node, Bun, Deno, Workers, Edge.</p>

<p align="center">
  <a href="https://github.com/Ratio-Tech-Partners/claude-signin/actions/workflows/ci.yml"><img src="https://github.com/Ratio-Tech-Partners/claude-signin/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/dependencies-0-2ea043" alt="zero dependencies">
  <img src="https://img.shields.io/badge/license-MIT-2ea043" alt="MIT">
</p>

Anthropic opened **Sign in with Claude** on December 16, 2026. It's OpenID Connect, but with rules that generic OIDC setups get wrong by default:

1. ID tokens are **ES256**, not OIDC's default RS256.
2. The callback's `iss` (`identity.anthropic.com`) differs from the endpoint host (`auth.claude.com`), and must be checked.
3. `sub` is **different for every OAuth app**, including your test app.
4. `email_verified` is `true` or **absent, never `false`**.
5. Linking accounts by email has exact rules (ASCII-only lowercasing, no `+` or dot stripping, log-in proof when unverified).
6. Refreshed ID tokens have **no nonce and no `email_verified`**.
7. Each refresh token works **once**; concurrent refreshes log people out.
8. No HTTP Basic client auth.
9. Replacing an auth library's token request can silently turn off its checks (Anthropic names NextAuth.js v4).

`claude-signin` handles all nine, and every one is a test that fails if the check is removed.

<p align="center"><a href="https://claude-signin.zi1cc5.easypanel.host"><b>Website and live protocol monitor →</b></a></p>

## Install

```bash
curl -fsSLO https://github.com/Ratio-Tech-Partners/claude-signin/releases/download/v0.1.1/claude-signin-0.1.1.tgz
npm install ./claude-signin-0.1.1.tgz
```

> **Coming soon:** `npm install claude-signin` from the npm registry. Until then, download the prebuilt package from the GitHub release and install the file, as above. npm 12 refuses to install straight from a git repository or a URL unless you pass `--allow-git=all` or `--allow-remote=all`; a downloaded file works on every npm version.

Register an OAuth app in the [Claude Console](https://platform.claude.com/docs/en/manage-claude/oauth-apps/sign-in-with-claude-setup) (choose **Sign in with Claude for individuals**) and copy its client ID.

## Five-minute setup (any framework with `Request`/`Response`)

```ts
// lib/claude.ts
import { createClaudeSignIn, resolveAccount } from "claude-signin";
import { createWebHandlers } from "claude-signin/web";

export const claude = createClaudeSignIn({
  clientId: process.env.CLAUDE_CLIENT_ID!,
  redirectUri: "https://app.example.com/claude/callback",
  clientAuth: { type: "secret", secret: process.env.CLAUDE_CLIENT_SECRET! },
});

export const { login, callback } = createWebHandlers({
  signIn: claude,
  cookieSecret: process.env.CLAUDE_COOKIE_SECRET!, // openssl rand -base64 32
  errorRedirect: "/login",
  async onSignIn({ claims }) {
    const decision = await resolveAccount(claims, {
      findBySub: (sub) => db.user.findFirst({ where: { claudeSub: sub } }),
      findByEmail: (email) => db.user.findMany({ where: { email: { equals: email, mode: "insensitive" } } }),
      emailOf: (u) => u.email,
    });
    // decision.action: "sign_in" | "link" | "require_login" | "create"  (see below)
    return startYourSession(decision);
  },
});
```

```ts
// Next.js: app/claude/login/route.ts      → export { login as GET } from "@/lib/claude";
// Next.js: app/claude/callback/route.ts   → export { callback as GET } from "@/lib/claude";
// Hono:    app.get("/claude/login", (c) => login(c.req.raw));
```

## What `resolveAccount` tells you

| `action` | Do this |
|---|---|
| `sign_in` | An account already has this `sub`. Start your session. |
| `link` | One account has this exact address and Claude verified it. Store the `sub` on it, start your session. |
| `require_login` | An account has the address but it isn't verified (or several match). Ask the user to log in to it once, then store the `sub`. |
| `create` | No account. Show your privacy policy and terms first (Anthropic's Linked Identity Terms require it), then create one. |

Give every account another way to log in: some Claude Enterprise members can't approve sign-ins.

## Lower-level API

```ts
const { url, pending } = await claude.startSignIn();               // keep `pending` with this browser session
const { claims, tokens } = await claude.finishSignIn(pending, new URL(req.url).searchParams);
const next = await claude.refresh(tokens.refreshToken!);           // needs the offline_access scope
await claude.revoke(next.tokens.refreshToken!);
```

Options: `scopes` (`openid` required; `email`, `profile`, `offline_access`), `clientAuth` (`secret`, `assertion` with a string or async function, or `none` for desktop/CLI apps), `usePushedAuthorization`, `idTokenAlgorithms` (`["ES256"]`; add `"RS256"` only during an algorithm switch), `clockSkewSeconds`, `pendingMaxAgeSeconds`.

Errors are `ClaudeSignInError` with a stable `code`, `retryable`, `retryAfterSeconds`, and a `userMessage` you can show. `access_denied` is worded as "declined or can't approve", because Anthropic sends it for both.

## Refresh across several servers

One process never sends two refreshes for the same token. Several processes can, and the second one ends the session. Serialize refreshes per user, for example with a row lock:

```ts
await db.$transaction(async (tx) => {
  const row = await tx.$queryRaw`SELECT refresh_token FROM claude_links WHERE user_id = ${id} FOR UPDATE`;
  const { tokens } = await claude.refresh(row.refresh_token);
  await tx.claudeLink.update({ where: { userId: id }, data: { refreshToken: tokens.refreshToken } });
});
```

On `provider_unavailable`, retry with the **same** token after `retryAfterSeconds`. On `reauthenticate`, sign the person in again.

## Desktop and CLI apps

Complete the sign-in on the device that started it. Use a loopback redirect URI such as `http://localhost:*/callback` and `clientAuth: { type: "none" }`. Never receive the callback on your server and hand the result to a waiting app by polling: anyone could forward the link and be signed in as someone else.

## Status

Anthropic's sign-in is in **beta**. All protocol values live in `src/constants.ts`, and a weekly CI job compares them with the live discovery document. Better Auth and Auth.js adapters are next ([SPEC.md §9](SPEC.md)).

Not affiliated with or endorsed by Anthropic. "Claude" is a trademark of Anthropic, PBC.

## Website

`site/` is the project website: a landing page and a dashboard (live protocol monitor, ID token inspector, configuration checker) behind a PIN. Run it with `npm run build && DASHBOARD_PIN=… PUBLIC_ORIGIN=http://localhost:8080 npm run site`, or `docker build -t claude-signin-site .`. Share images and icons are rendered by `.github/workflows/brand.yml` from `site/brand/`.

MIT © Ratio Tech Partners
