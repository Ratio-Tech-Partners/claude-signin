import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { createSite } from "../site/server.mjs";

const discovery = {
  issuer: "https://identity.anthropic.com/users",
  authorization_endpoint: "https://auth.claude.com/oauth/authorize",
  token_endpoint: "https://auth.claude.com/v1/oauth/token",
  pushed_authorization_request_endpoint: "https://auth.claude.com/v1/oauth/par",
  jwks_uri: "https://identity.anthropic.com/users/jwks.json",
  code_challenge_methods_supported: ["S256"],
  id_token_signing_alg_values_supported: ["ES256", "RS256"],
  token_endpoint_auth_methods_supported: ["client_secret_post", "private_key_jwt"],
  authorization_response_iss_parameter_supported: true,
};
let jwk;
const fakeFetch = async (url) => {
  const body = String(url).endsWith("openid-configuration") ? discovery : { keys: [jwk] };
  return new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
};

let server, base;
before(async () => {
  const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  jwk = { ...(await crypto.subtle.exportKey("jwk", k.publicKey)), kid: "k1", alg: "ES256", use: "sig" };
  server = createSite({ PUBLIC_ORIGIN: "https://cs.example", DASHBOARD_PIN: "888", SESSION_SECRET: "x".repeat(40), TRUST_PROXY: "1", __fetch: fakeFetch });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const post = (path, fields, headers = {}) =>
  fetch(base + path, { method: "POST", redirect: "manual", headers: { "content-type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams(fields) });

test("landing page has share tags, icons and npm marked coming soon", async () => {
  const res = await fetch(base + "/");
  assert.equal(res.status, 200);
  const html = await res.text();
  for (const tag of ['property="og:image" content="https://cs.example/og.png"', 'name="twitter:card" content="summary_large_image"', 'rel="icon" href="/favicon.svg"', 'rel="apple-touch-icon"', 'rel="manifest"']) assert.ok(html.includes(tag), tag);
  assert.match(html, /Coming soon/);
  assert.match(await (await fetch(base + "/robots.txt")).text(), /Disallow: \/dashboard/);
  assert.equal((await fetch(base + "/site.webmanifest")).status, 200);
});

test("the dashboard is behind the PIN; wrong PINs are limited per address", async () => {
  const gated = await fetch(base + "/dashboard");
  assert.match(await gated.text(), /Enter the PIN/);
  assert.doesNotMatch(await (await fetch(base + "/dashboard")).text(), /protocol monitor/i);
  for (let i = 0; i < 5; i++) assert.equal((await post("/unlock", { pin: "111" }, { "x-forwarded-for": "9.9.9.9" })).status, 401);
  const locked = await post("/unlock", { pin: "888" }, { "x-forwarded-for": "9.9.9.9" });
  assert.equal(locked.status, 429, "locked out even with the right PIN");
  assert.equal((await post("/unlock", { pin: "888" }, { "x-forwarded-for": "1.1.1.1", origin: "https://evil.example" })).status, 403, "cross-site posts refused");
});

test("the right PIN opens the dashboard with a session cookie", async () => {
  const res = await post("/unlock", { pin: "888" }, { "x-forwarded-for": "2.2.2.2" });
  assert.equal(res.status, 303);
  const cookie = res.headers.get("set-cookie");
  assert.match(cookie, /^__Host-cs_dash=\d+\.[\w-]+; Path=\/; HttpOnly; SameSite=Strict; Secure; Max-Age=28800$/);
  const c = cookie.split(";")[0];
  const dash = await (await fetch(base + "/dashboard", { headers: { cookie: c } })).text();
  assert.match(dash, /Live protocol monitor/);
  assert.match(dash, /matches the library/);
  assert.match(dash, /k1/);
  const forged = await (await fetch(base + "/dashboard", { headers: { cookie: c.replace(/\.[\w-]+$/, ".forged") } })).text();
  assert.match(forged, /Enter the PIN/);

  const tok = await (await post("/dashboard/token", { token: "abc.def.ghi", clientId: "clid_x" }, { cookie: c })).text();
  assert.match(tok, /token_malformed/);
  const bad = await (await post("/dashboard/config", { clientId: "clid_x", redirectUri: "http://app.example/cb" }, { cookie: c })).text();
  assert.match(bad, /must use https/);
  const good = await (await post("/dashboard/config", { clientId: "clid_x", redirectUri: "https://app.example/cb" }, { cookie: c })).text();
  assert.match(good, /code_challenge_method=S256/);
});
