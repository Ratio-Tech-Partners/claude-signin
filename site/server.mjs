// Landing page (public) and dashboard (behind a PIN) for claude-signin.
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createClaudeSignIn, ClaudeSignInError, CLAUDE_PROVIDER, DISCOVERY_URL, ISSUER } from "../dist/index.js";
import { KeyStore } from "../dist/keys.js";
import { createPinGate, sameOrigin, readForm, clientIp } from "./pin-gate.mjs";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const PUBLIC = join(HERE, "public");
const PKG = JSON.parse(readFileSync(join(HERE, "../package.json"), "utf8"));
const REPO = "https://github.com/Ratio-Tech-Partners/claude-signin";

export function createSite(env = process.env) {
  const origin = (env.PUBLIC_ORIGIN || "http://localhost:8080").replace(/\/+$/, "");
  const secure = origin.startsWith("https://");
  const gate = createPinGate({ pin: env.DASHBOARD_PIN, secret: env.SESSION_SECRET, secure, cookieName: "cs_dash" });
  const fetchImpl = env.__fetch ?? ((...a) => fetch(...a));
  const trustProxy = env.TRUST_PROXY !== "0";

  const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  const head = ({ title, description, path = "/", index = true }) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><meta name="description" content="${esc(description)}">
${index ? "" : '<meta name="robots" content="noindex,nofollow">'}
<link rel="canonical" href="${origin}${path}">
<meta property="og:type" content="website"><meta property="og:site_name" content="claude-signin">
<meta property="og:title" content="${esc(title)}"><meta property="og:description" content="${esc(description)}">
<meta property="og:url" content="${origin}${path}"><meta property="og:image" content="${origin}/og.png">
<meta property="og:image:width" content="1200"><meta property="og:image:height" content="630">
<meta property="og:image:alt" content="claude-signin: Sign in with Claude, done right">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${esc(title)}">
<meta name="twitter:description" content="${esc(description)}"><meta name="twitter:image" content="${origin}/og.png">
<link rel="icon" href="/favicon.ico" sizes="48x48"><link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png"><link rel="manifest" href="/site.webmanifest">
<meta name="theme-color" content="#1f1b16"><link rel="stylesheet" href="/style.css">
</head><body>`;

  const nav = (active) => `<header class="nav"><a class="brand" href="/"><img src="/favicon.svg" alt="" width="28" height="28">claude-signin</a>
<nav><a href="/#pitfalls">Why</a><a href="/#start">Get started</a><a href="${REPO}">GitHub</a><a class="${active === "dash" ? "on" : ""}" href="/dashboard">Dashboard</a></nav></header>`;

  const foot = `<footer><p>MIT · <a href="${REPO}">${REPO.replace("https://", "")}</a> · v${PKG.version}</p>
<p class="muted">Not affiliated with or endorsed by Anthropic. "Claude" is a trademark of Anthropic, PBC.</p></footer></body></html>`;

  const PITFALLS = [
    ["ES256, not RS256", "ID tokens are signed ES256 by default. Libraries pinned to RS256 reject them, or accept any algorithm the server lists."],
    ["Two hosts, one issuer", "Endpoints are on auth.claude.com but iss is identity.anthropic.com/users, and the callback's iss must be checked (RFC 9207)."],
    ["sub differs per app", "The user ID is pairwise: a different sub for every OAuth app, test and production included."],
    ["email_verified is true or absent", "Never false. Code that checks === false treats unverified addresses as verified."],
    ["Exact email linking", "ASCII-only lowercasing, no dot or + stripping, and a log-in proof when the address isn't verified."],
    ["Refreshes drop claims", "A refreshed ID token has no nonce and no email_verified. A changed address must be treated as unverified."],
    ["Refresh tokens work once", "Each refresh token is single-use with no grace period. Two concurrent refreshes log the user out."],
    ["No HTTP Basic", "Client credentials go in the request body only. Most libraries default to client_secret_basic."],
    ["Silent check loss", "Replacing a library's token request can switch off its signature and claim checks (Anthropic names NextAuth.js v4)."],
  ];

  function landing() {
    return `${head({ title: "claude-signin: Sign in with Claude, done right", description: "Every check Anthropic's Sign in with Claude docs require, in one zero-dependency TypeScript library for Node, Bun, Deno and edge runtimes." })}
${nav()}
<main>
<section class="hero"><p class="eyebrow">Open source · MIT · zero dependencies</p>
<h1>Sign in with Claude,<br><em>done right.</em></h1>
<p class="lede">Anthropic opened Sign in with Claude on December 16. It's OpenID Connect with nine rules generic setups get wrong. claude-signin enforces all nine, and every one has a test that fails if the check is removed.</p>
<p class="cta"><a class="btn" href="${REPO}">View on GitHub</a><a class="btn ghost" href="#start">Get started</a></p>
<ul class="facts"><li><b>33</b> tests, each check proven by removing it</li><li><b>0</b> runtime dependencies</li><li><b>5</b> runtimes: Node, Bun, Deno, Workers, Edge</li></ul></section>

<section id="pitfalls"><h2>Nine ways generic OIDC gets it wrong</h2><div class="grid">
${PITFALLS.map(([t, d], i) => `<article class="card"><span class="n">${i + 1}</span><h3>${esc(t)}</h3><p>${esc(d)}</p></article>`).join("")}
</div></section>

<section id="start"><h2>Two route handlers and you're done</h2>
<pre><code>import { createClaudeSignIn, resolveAccount } from "claude-signin";
import { createWebHandlers } from "claude-signin/web";

const claude = createClaudeSignIn({
  clientId: process.env.CLAUDE_CLIENT_ID,
  redirectUri: "https://app.example.com/claude/callback",
  clientAuth: { type: "secret", secret: process.env.CLAUDE_CLIENT_SECRET },
});

export const { login, callback } = createWebHandlers({
  signIn: claude,
  cookieSecret: process.env.CLAUDE_COOKIE_SECRET,
  errorRedirect: "/login",
  async onSignIn({ claims }) {
    const decision = await resolveAccount(claims, lookups); // sign_in | link | require_login | create
    return startYourSession(decision);
  },
});</code></pre>
<div class="install"><div><h3>Install</h3><pre><code>curl -fsSLO https://github.com/Ratio-Tech-Partners/claude-signin/releases/download/v0.1.1/claude-signin-0.1.1.tgz
npm install ./claude-signin-0.1.1.tgz</code></pre>
<p class="muted"><span class="pill">Coming soon</span> <code>npm install claude-signin</code> on the npm registry.</p></div>
<div><h3>Next up</h3><p>Adapters for Better Auth and Auth.js, then Python and Laravel. Anthropic's sign-in is in beta: a weekly job checks the live discovery document against the library's constants.</p></div></div>
</section>
</main>${foot}`;
  }

  // ---------- dashboard ----------

  let statusCache = null;
  async function liveStatus() {
    if (statusCache && Date.now() - statusCache.at < 5 * 60_000) return statusCache;
    const checks = [];
    let keys = [];
    try {
      const res = await fetchImpl(DISCOVERY_URL, { redirect: "error", signal: AbortSignal.timeout(10_000) });
      const d = await res.json();
      const want = { issuer: ISSUER, authorization_endpoint: CLAUDE_PROVIDER.authorizationEndpoint, token_endpoint: CLAUDE_PROVIDER.tokenEndpoint, pushed_authorization_request_endpoint: CLAUDE_PROVIDER.parEndpoint };
      for (const [k, v] of Object.entries(want)) checks.push({ name: k, ok: d[k] === undefined || d[k] === v, detail: d[k] ?? "not listed" });
      for (const [k, must] of [["code_challenge_methods_supported", "S256"], ["id_token_signing_alg_values_supported", "ES256"], ["token_endpoint_auth_methods_supported", "client_secret_post"]]) {
        checks.push({ name: `${k} lists ${must}`, ok: Array.isArray(d[k]) && d[k].includes(must), detail: Array.isArray(d[k]) ? d[k].join(", ") : "missing" });
      }
      checks.push({ name: "authorization_response_iss_parameter_supported", ok: d.authorization_response_iss_parameter_supported === true, detail: String(d.authorization_response_iss_parameter_supported) });
      const set = await (await fetchImpl(d.jwks_uri, { redirect: "error", signal: AbortSignal.timeout(10_000) })).json();
      const ks = new KeyStore(CLAUDE_PROVIDER, fetchImpl);
      for (const k of set.keys ?? []) {
        let usable = false;
        try {
          await ks.keyFor(k.kid, k.alg);
          usable = true;
        } catch {}
        keys.push({ kid: k.kid, alg: k.alg, kty: k.kty, curve: k.crv ?? (k.n ? `${Math.round((k.n.length * 6) / 8 / 128) * 1024}-bit` : ""), usable });
      }
    } catch (e) {
      checks.push({ name: "reach identity.anthropic.com", ok: false, detail: e.name });
    }
    statusCache = { at: Date.now(), checks, keys };
    return statusCache;
  }

  const decodePart = (seg) => {
    try {
      return JSON.stringify(JSON.parse(Buffer.from(seg, "base64url").toString("utf8")), null, 2);
    } catch {
      return "(not decodable)";
    }
  };

  async function inspectToken(f) {
    const token = String(f.token ?? "").trim();
    const clientId = String(f.clientId ?? "").trim();
    if (!token) return { error: "Paste an ID token." };
    const parts = token.split(".");
    const out = { header: decodePart(parts[0] ?? ""), payload: decodePart(parts[1] ?? "") };
    if (!clientId) return { ...out, verdict: { ok: false, text: "Enter your OAuth app's client ID to check the audience." } };
    try {
      const c = createClaudeSignIn({ clientId, redirectUri: "https://example.com/callback", clientAuth: { type: "none" }, idTokenAlgorithms: ["ES256", "RS256"], fetch: fetchImpl });
      const nonce = String(f.nonce ?? "").trim();
      const claims = await c.verifyIdToken(token, nonce ? { nonce, fromRefresh: false } : { fromRefresh: true });
      return { ...out, verdict: { ok: true, text: `Valid. sub ${claims.sub}${claims.email ? `, email ${claims.email} (${claims.emailVerified ? "verified" : "not verified"})` : ""}.${nonce ? "" : " Nonce not checked (none entered)."}` } };
    } catch (e) {
      return { ...out, verdict: { ok: false, text: e instanceof ClaudeSignInError ? `${e.code}: ${e.message}` : "Could not verify." } };
    }
  }

  async function checkConfig(f) {
    const scopes = String(f.scopes ?? "openid email").split(/[\s,]+/).filter(Boolean);
    try {
      const c = createClaudeSignIn({ clientId: String(f.clientId ?? "").trim(), redirectUri: String(f.redirectUri ?? "").trim(), clientAuth: { type: "none" }, scopes });
      const { url } = await c.startSignIn();
      return { ok: true, text: "Configuration is valid. Example authorization URL (fresh state, nonce and PKCE challenge):", url };
    } catch (e) {
      return { ok: false, text: e instanceof ClaudeSignInError ? e.message : "Invalid configuration." };
    }
  }

  async function dashboard(results = {}) {
    const s = await liveStatus();
    const allOk = s.checks.length > 0 && s.checks.every((c) => c.ok);
    const t = results.token;
    const cfg = results.config;
    return `${head({ title: "Dashboard · claude-signin", description: "Live protocol monitor and token inspector.", path: "/dashboard", index: false })}
${nav("dash")}<main class="dash">
<div class="dash-head"><h1>Dashboard</h1><form method="post" action="/logout"><button class="btn ghost small">Lock</button></form></div>

<section class="panel"><h2>Live protocol monitor <span class="badge ${allOk ? "ok" : "bad"}">${allOk ? "matches the library" : "drift detected"}</span></h2>
<p class="muted">Anthropic's live discovery document compared with <code>src/constants.ts</code>. Checked ${new Date(s.at).toISOString().replace("T", " ").slice(0, 16)} UTC, refreshed every 5 minutes.</p>
<table><thead><tr><th>Check</th><th>Live value</th><th></th></tr></thead><tbody>
${s.checks.map((c) => `<tr><td><code>${esc(c.name)}</code></td><td class="wrap">${esc(c.detail)}</td><td>${c.ok ? "✅" : "❌"}</td></tr>`).join("")}
</tbody></table>
<h3>Signing keys</h3><table><thead><tr><th>kid</th><th>alg</th><th>type</th><th>Usable by claude-signin</th></tr></thead><tbody>
${s.keys.map((k) => `<tr><td><code>${esc(k.kid)}</code></td><td>${esc(k.alg)}</td><td>${esc(k.kty)} ${esc(k.curve)}</td><td>${k.usable ? "✅" : "❌"}</td></tr>`).join("") || '<tr><td colspan="4">No keys fetched.</td></tr>'}
</tbody></table></section>

<section class="panel"><h2>ID token inspector</h2>
<p class="muted">Decodes a token and runs every check claude-signin runs: algorithm, live key, signature, issuer, audience, expiry, sub and (if entered) nonce. Nothing is stored or logged.</p>
<form method="post" action="/dashboard/token" class="stack">
<label>ID token<textarea name="token" rows="4" required spellcheck="false" autocomplete="off"></textarea></label>
<div class="row"><label>Client ID<input name="clientId" placeholder="clid_…" autocomplete="off"></label><label>Nonce (optional)<input name="nonce" autocomplete="off"></label></div>
<button class="btn">Inspect</button></form>
${t ? (t.error ? `<p class="result bad">${esc(t.error)}</p>` : `<p class="result ${t.verdict.ok ? "ok" : "bad"}">${esc(t.verdict.text)}</p><div class="row"><div><h3>Header</h3><pre><code>${esc(t.header)}</code></pre></div><div><h3>Payload</h3><pre><code>${esc(t.payload)}</code></pre></div></div>`) : ""}
</section>

<section class="panel"><h2>Configuration checker</h2>
<p class="muted">The same startup validation the library runs: redirect URI rules, scopes, client ID. Shows the authorization URL your app would send.</p>
<form method="post" action="/dashboard/config" class="stack"><div class="row">
<label>Client ID<input name="clientId" required placeholder="clid_…" autocomplete="off"></label>
<label>Redirect URI<input name="redirectUri" required placeholder="https://app.example.com/claude/callback"></label>
<label>Scopes<input name="scopes" value="openid email"></label></div><button class="btn">Check</button></form>
${cfg ? `<p class="result ${cfg.ok ? "ok" : "bad"}">${esc(cfg.text)}</p>${cfg.url ? `<pre><code class="wrap">${esc(cfg.url)}</code></pre>` : ""}` : ""}
</section></main>${foot}`;
  }

  function unlockPage(message = "", status = 200) {
    return [status, `${head({ title: "Unlock dashboard · claude-signin", description: "Enter the PIN to open the dashboard.", path: "/dashboard", index: false })}${nav("dash")}
<main class="unlock"><form method="post" action="/unlock" class="panel stack"><h1>Dashboard</h1><p class="muted">Enter the PIN to continue.</p>
<label>PIN<input name="pin" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="8" autocomplete="off" required autofocus></label>
<button class="btn">Unlock</button>${message ? `<p class="result bad" role="status">${esc(message)}</p>` : ""}</form></main>${foot}`];
  }

  // ---------- HTTP ----------

  const TYPES = { ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".webmanifest": "application/manifest+json", ".txt": "text/plain; charset=utf-8", ".js": "text/javascript; charset=utf-8" };
  const files = new Map();
  for (const f of ["style.css", "favicon.svg", "favicon.ico", "apple-touch-icon.png", "icon-192.png", "icon-512.png", "og.png", "site.webmanifest"]) {
    try {
      files.set(`/${f}`, readFileSync(join(PUBLIC, f)));
    } catch {}
  }
  const HEADERS = {
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "content-security-policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    ...(secure ? { "strict-transport-security": "max-age=31536000" } : {}),
  };
  const send = (res, status, body, type = "text/html; charset=utf-8", extra = {}) => {
    res.writeHead(status, { "content-type": type, ...HEADERS, ...extra });
    res.end(body);
  };

  async function handle(req, res) {
    const url = new URL(req.url, "http://x");
    const p = url.pathname;
    if (p === "/healthz") return send(res, 200, '{"ok":true}', "application/json");
    if (req.method === "GET" && files.has(p)) return send(res, 200, files.get(p), TYPES[extname(p)] ?? "application/octet-stream", { "cache-control": "public, max-age=86400" });
    if (p === "/robots.txt") return send(res, 200, `User-agent: *\nDisallow: /dashboard\nSitemap: ${origin}/sitemap.xml\n`, TYPES[".txt"]);
    if (p === "/sitemap.xml") return send(res, 200, `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${origin}/</loc></url></urlset>`, "application/xml");
    if (p === "/" && req.method === "GET") return send(res, 200, landing(), undefined, { "cache-control": "public, max-age=300" });

    const nocache = { "cache-control": "no-store" };
    if (p === "/unlock" && req.method === "POST") {
      if (!sameOrigin(req)) return send(res, 403, ...unlockPage("Open the dashboard directly and try again.", 403).slice(1), undefined, nocache);
      const f = await readForm(req, 1024);
      const r = gate.tryUnlock(clientIp(req, trustProxy), String(f.pin ?? ""));
      if (r.ok) return send(res, 303, "", "text/plain", { location: "/dashboard", "set-cookie": r.setCookie, ...nocache });
      const [, body] = unlockPage(r.message);
      return send(res, r.status, body, undefined, { ...nocache, ...(r.retryAfter ? { "retry-after": String(r.retryAfter) } : {}) });
    }
    if (p === "/logout" && req.method === "POST") return send(res, 303, "", "text/plain", { location: "/", "set-cookie": gate.clearCookie, ...nocache });

    if (p === "/dashboard" || p.startsWith("/dashboard/")) {
      if (!gate.isUnlocked(req)) {
        const [status, body] = unlockPage("", req.method === "GET" ? 200 : 401);
        return send(res, status, body, undefined, nocache);
      }
      if (req.method === "GET" && p === "/dashboard") return send(res, 200, await dashboard(), undefined, nocache);
      if (req.method === "POST" && (p === "/dashboard/token" || p === "/dashboard/config")) {
        if (!sameOrigin(req)) return send(res, 403, "Forbidden", "text/plain");
        const f = await readForm(req);
        const results = p === "/dashboard/token" ? { token: await inspectToken(f) } : { config: await checkConfig(f) };
        return send(res, 200, await dashboard(results), undefined, nocache);
      }
      return send(res, 404, "Not found", "text/plain");
    }
    return send(res, 404, `${head({ title: "Not found · claude-signin", description: "Page not found.", index: false })}${nav()}<main class="unlock"><div class="panel"><h1>Not found</h1><p><a href="/">Back to the home page</a></p></div></main>${foot}`, undefined);
  }

  return createServer((req, res) =>
    handle(req, res).catch((e) => {
      if ((e.status ?? 500) === 500) console.error("site:", e);
      if (!res.headersSent) send(res, e.status ?? 500, e.status ? e.message : "Internal error", "text/plain");
    }),
  );
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT || 8080);
  const server = createSite();
  server.listen(port, "0.0.0.0", () => console.log(`claude-signin site on :${port}`));
  const stop = () => server.close(() => process.exit(0));
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}
