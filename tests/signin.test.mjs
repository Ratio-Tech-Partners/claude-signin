import assert from "node:assert/strict";
import { after, before, beforeEach, test } from "node:test";
import { ClaudeSignInError, createClaudeSignIn, openPending, sealPending } from "../dist/index.js";
import { startFakeProvider } from "./fake-provider.mjs";

let fake;
before(async () => (fake = await startFakeProvider()));
after(() => fake.close());
beforeEach(() => {
  fake.state.requests.length = 0;
  fake.state.tokenHandler = null;
  fake.state.discoveryIssuer = null;
  fake.state.jwks = [fake.esJwk, fake.rsJwk];
});

const make = (extra = {}) =>
  createClaudeSignIn({
    clientId: "clid_test",
    redirectUri: "https://app.example.com/claude/callback",
    clientAuth: { type: "secret", secret: "s3cret" },
    provider: fake.provider,
    ...extra,
  });

const code = (code_) => (err) => err instanceof ClaudeSignInError && err.code === code_;

async function begin(c = make()) {
  const { url, pending } = await c.startSignIn();
  fake.state.lastNonce = pending.nonce;
  return { url, pending, params: { state: pending.state, iss: fake.provider.issuer, code: "AUTH_CODE" } };
}

/** Make the token endpoint return a token built from these sign() options. */
function issue(opts, extraBody = {}) {
  fake.state.tokenHandler = async (body) => ({
    body: {
      access_token: "at",
      token_type: "Bearer",
      expires_in: 3600,
      scope: "openid email",
      id_token: await fake.sign({ nonce: body.grant_type === "authorization_code" ? fake.state.lastNonce : undefined, ...opts }),
      ...extraBody,
    },
  });
}

// ---------- configuration ----------

test("configuration is checked at startup", () => {
  const base = { clientId: "c", redirectUri: "https://a.example/cb", clientAuth: { type: "none" } };
  assert.throws(() => createClaudeSignIn({ ...base, redirectUri: "http://a.example/cb" }), code("config_invalid"));
  assert.doesNotThrow(() => createClaudeSignIn({ ...base, redirectUri: "http://localhost:4000/cb" }));
  assert.throws(() => createClaudeSignIn({ ...base, redirectUri: "https://a.example/cb#x" }), code("config_invalid"));
  assert.throws(() => createClaudeSignIn({ ...base, scopes: ["email"] }), code("config_invalid"));
  assert.throws(() => createClaudeSignIn({ ...base, scopes: ["openid", "billing:attribution"] }), code("config_invalid"));
  assert.throws(() => createClaudeSignIn({ ...base, idTokenAlgorithms: ["HS256"] }), code("config_invalid"));
  assert.throws(() => createClaudeSignIn({ ...base, clientAuth: { type: "secret", secret: "" } }), code("config_invalid"));
  assert.throws(() => createClaudeSignIn({ ...base, clientId: " " }), code("config_invalid"));
});

// ---------- start ----------

test("start builds an S256 authorization URL and keeps the verifier out of it", async () => {
  const { url, pending } = await begin();
  const u = new URL(url);
  assert.equal(u.origin + u.pathname, fake.provider.authorizationEndpoint);
  const q = u.searchParams;
  assert.equal(q.get("response_type"), "code");
  assert.equal(q.get("client_id"), "clid_test");
  assert.equal(q.get("scope"), "openid email");
  assert.equal(q.get("code_challenge_method"), "S256");
  assert.equal(q.get("state"), pending.state);
  assert.equal(q.get("nonce"), pending.nonce);
  assert.ok(!url.includes(pending.codeVerifier));
  assert.ok(pending.codeVerifier.length >= 43 && pending.codeVerifier.length <= 128);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(pending.codeVerifier));
  assert.equal(q.get("code_challenge"), Buffer.from(digest).toString("base64url"));
});

test("pushed authorization keeps every value but client_id out of the URL", async () => {
  const c = make({ usePushedAuthorization: true });
  const { url, pending } = await c.startSignIn();
  const q = new URL(url).searchParams;
  assert.deepEqual([...q.keys()].sort(), ["client_id", "request_uri"]);
  const par = fake.state.requests.find((r) => r.path === "/v1/oauth/par");
  assert.equal(par.body.state, pending.state);
  assert.equal(par.body.client_secret, "s3cret");
  assert.equal(par.headers.authorization, undefined);
});

// ---------- callback checks, in order ----------

test("a valid sign-in returns verified claims and tokens", async () => {
  const c = make();
  const { pending, params } = await begin(c);
  const r = await c.finishSignIn(pending, params);
  assert.equal(r.claims.sub, "pairwise-sub-123");
  assert.equal(r.claims.email, "Person@Example.com");
  assert.equal(r.claims.emailVerified, true);
  assert.deepEqual(r.claims.amr, ["fed"]);
  assert.equal(r.tokens.refreshToken, "rt2");
  const tok = fake.state.requests.find((x) => x.path === "/v1/oauth/token");
  assert.equal(tok.headers["content-type"], "application/json");
  assert.equal(tok.headers.authorization, undefined, "never HTTP Basic");
  assert.deepEqual(
    Object.keys(tok.body).sort(),
    ["client_id", "client_secret", "code", "code_verifier", "grant_type", "redirect_uri"].sort(),
  );
  assert.equal(tok.body.code_verifier, pending.codeVerifier);
});

test("no pending sign-in, or an expired one, is refused before anything else", async () => {
  const c = make();
  const { pending, params } = await begin(c);
  await assert.rejects(c.finishSignIn(null, params), code("pending_missing"));
  await assert.rejects(c.finishSignIn({ ...pending, createdAt: Date.now() - 16 * 60_000 }, params), code("pending_expired"));
});

test("state must match this browser's pending sign-in", async () => {
  const c = make();
  const { pending, params } = await begin(c);
  await assert.rejects(c.finishSignIn(pending, { ...params, state: "other" }), code("state_mismatch"));
  await assert.rejects(c.finishSignIn(pending, { ...params, state: undefined }), code("state_mismatch"));
  assert.equal(fake.state.requests.filter((r) => r.path === "/v1/oauth/token").length, 0, "no code exchange");
});

test("iss on the callback must be the identity issuer, exactly", async () => {
  const c = make();
  const { pending, params } = await begin(c);
  await assert.rejects(c.finishSignIn(pending, { ...params, iss: undefined }), code("issuer_mismatch"));
  await assert.rejects(c.finishSignIn(pending, { ...params, iss: fake.provider.issuer + "/" }), code("issuer_mismatch"));
});

test("an error on the redirect is reported without assuming the user declined", async () => {
  const c = make();
  const { pending, params } = await begin(c);
  await assert.rejects(
    c.finishSignIn(pending, { state: params.state, iss: params.iss, error: "access_denied", error_description: "x" }),
    (e) => e.code === "authorization_error" && e.oauthError === "access_denied" && /can't approve/.test(e.userMessage),
  );
});

test("a missing code is refused", async () => {
  const c = make();
  const { pending, params } = await begin(c);
  await assert.rejects(c.finishSignIn(pending, { ...params, code: undefined }), code("code_missing"));
});

test("account binding: the logged-in account must not change between start and callback", async () => {
  const c = make();
  const { pending } = await c.startSignIn({ bind: "acct_1" });
  fake.state.lastNonce = pending.nonce;
  const params = { state: pending.state, iss: fake.provider.issuer, code: "c" };
  await assert.rejects(c.finishSignIn(pending, params, { expectedBind: "acct_2" }), code("bind_mismatch"));
  await assert.rejects(c.finishSignIn(pending, params), code("bind_mismatch"));
  const ok = await c.finishSignIn(pending, params, { expectedBind: "acct_1" });
  assert.equal(ok.bind, "acct_1");
});

// ---------- client authentication ----------

test("client assertion: read fresh on every call, sent in the body", async () => {
  let n = 0;
  const c = make({ clientAuth: { type: "assertion", assertion: async () => `jwt-${++n}\n` } });
  for (let i = 0; i < 2; i++) {
    const { pending, params } = await begin(c);
    await c.finishSignIn(pending, params);
  }
  const bodies = fake.state.requests.filter((r) => r.path === "/v1/oauth/token").map((r) => r.body);
  assert.deepEqual(bodies.map((b) => b.client_assertion), ["jwt-1", "jwt-2"]);
  assert.equal(bodies[0].client_assertion_type, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  assert.equal(bodies[0].client_secret, undefined);
});

test("public clients send only client_id", async () => {
  const c = make({ clientAuth: { type: "none" }, redirectUri: "http://localhost:5555/callback" });
  const { pending, params } = await begin(c);
  await c.finishSignIn(pending, params);
  const body = fake.state.requests.find((r) => r.path === "/v1/oauth/token").body;
  assert.equal(body.client_secret, undefined);
  assert.equal(body.client_assertion, undefined);
  assert.equal(body.client_id, "clid_test");
});

// ---------- ID token validation ----------

async function rejectsWith(opts, expected, cfg = {}, extraBody = {}) {
  const c = make(cfg);
  const { pending, params } = await begin(c);
  issue(opts, extraBody);
  await assert.rejects(c.finishSignIn(pending, params), (e) => {
    assert.ok(e instanceof ClaudeSignInError, String(e));
    assert.equal(e.code, expected, e.message);
    return true;
  });
}

test("only the configured algorithm is accepted (ES256 by default)", async () => {
  await rejectsWith({ alg: "RS256" }, "algorithm_not_allowed");
  await rejectsWith({ alg: "none", header: { alg: "none" } }, "algorithm_not_allowed");
  await rejectsWith({ alg: "HS256", header: { alg: "HS256" } }, "algorithm_not_allowed", { idTokenAlgorithms: ["ES256", "RS256"] });
  const c = make({ idTokenAlgorithms: ["RS256"] });
  const { pending, params } = await begin(c);
  issue({ alg: "RS256" });
  assert.equal((await c.finishSignIn(pending, params)).claims.sub, "pairwise-sub-123");
});

test("a tampered signature is refused", async () => {
  await rejectsWith({ tamper: true }, "signature_invalid");
});

test("a key with the right kid but the wrong algorithm is never used", async () => {
  fake.state.jwks = [{ ...fake.rsJwk, kid: "es-1" }];
  await rejectsWith({}, "key_not_found");
});

test("an unknown kid triggers one JWKS refetch, so key rotation works", async () => {
  const c = make();
  const first = await begin(c);
  await c.finishSignIn(first.pending, first.params);
  const fetchesBefore = fake.state.jwksFetches;
  fake.state.jwks = [{ ...fake.esJwk, kid: "es-2" }, fake.esJwk];
  const second = await begin(c);
  issue({ kid: "es-2" });
  await c.finishSignIn(second.pending, second.params).catch(() => {});
  // Within the 30 s refetch floor the rotated key is not fetched yet; outside it, it is.
  const later = make({ now: () => Date.now() + 31_000 });
  const third = await begin(later);
  issue({ kid: "es-2" });
  assert.equal((await later.finishSignIn(third.pending, third.params)).claims.sub, "pairwise-sub-123");
  assert.ok(fake.state.jwksFetches > fetchesBefore);
});

test("issuer, audience and authorized party are checked", async () => {
  await rejectsWith({ claims: { iss: "https://evil.example/users" } }, "claim_invalid");
  await rejectsWith({ claims: { aud: "clid_other" } }, "claim_invalid");
  await rejectsWith({ claims: { aud: ["clid_test", "clid_other"] } }, "claim_invalid");
  const c = make();
  const { pending, params } = await begin(c);
  issue({ claims: { aud: ["clid_test", "clid_other"], azp: "clid_test" } });
  assert.ok(await c.finishSignIn(pending, params));
});

test("time claims: expired, issued in the future, not yet valid", async () => {
  const now = Math.floor(Date.now() / 1000);
  await rejectsWith({ claims: { exp: now - 120 } }, "token_expired");
  await rejectsWith({ claims: { iat: now + 600 } }, "claim_invalid");
  await rejectsWith({ claims: { nbf: now + 600 } }, "claim_invalid");
  await rejectsWith({ claims: { exp: undefined } }, "claim_invalid");
});

test("the nonce must match the one sent for this sign-in", async () => {
  await rejectsWith({ nonce: "someone-elses" }, "nonce_mismatch");
  await rejectsWith({ nonce: undefined, claims: { nonce: undefined } }, "nonce_mismatch");
});

test("sub must be an opaque printable-ASCII string of at most 255 characters", async () => {
  await rejectsWith({ claims: { sub: "" } }, "claim_invalid");
  await rejectsWith({ claims: { sub: "x".repeat(256) } }, "claim_invalid");
  await rejectsWith({ claims: { sub: "has space" } }, "claim_invalid");
  await rejectsWith({ claims: { sub: 42 } }, "claim_invalid");
});

test("email_verified is true only when the claim is literally true", async () => {
  for (const [value, expected] of [[undefined, false], ["true", false], [1, false], [true, true]]) {
    const c = make();
    const { pending, params } = await begin(c);
    issue({ claims: { email_verified: value } });
    assert.equal((await c.finishSignIn(pending, params)).claims.emailVerified, expected, String(value));
  }
});

test("a discovery document with another issuer is refused", async () => {
  fake.state.discoveryIssuer = "https://evil.example/users";
  await rejectsWith({}, "discovery_invalid");
});

test("malformed tokens are refused", async () => {
  const c = make();
  const { pending, params } = await begin(c);
  fake.state.tokenHandler = () => ({ body: { access_token: "a", token_type: "Bearer", id_token: "not.a-jwt" } });
  await assert.rejects(c.finishSignIn(pending, params), code("token_malformed"));
  const b = await begin(c);
  fake.state.tokenHandler = () => ({ body: { access_token: "a", token_type: "Bearer" } });
  await assert.rejects(c.finishSignIn(b.pending, b.params), code("unexpected_response"));
});

// ---------- provider errors ----------

test("OAuth errors, outages and disabled endpoints map to distinct codes", async () => {
  const c = make();
  let b = await begin(c);
  fake.state.tokenHandler = () => ({ status: 400, body: { error: "invalid_grant", error_description: "code used" } });
  await assert.rejects(c.finishSignIn(b.pending, b.params), (e) => e.code === "oauth_error" && e.oauthError === "invalid_grant" && !e.retryable);
  b = await begin(c);
  fake.state.tokenHandler = () => ({ status: 503, body: "upstream down", headers: { "retry-after": "7" } });
  await assert.rejects(c.finishSignIn(b.pending, b.params), (e) => e.code === "provider_unavailable" && e.retryable && e.retryAfterSeconds === 7);
  b = await begin(c);
  fake.state.tokenHandler = () => ({ status: 501, body: "off" });
  await assert.rejects(c.finishSignIn(b.pending, b.params), code("endpoint_disabled"));
  b = await begin(c);
  fake.state.tokenHandler = () => ({ status: 418, body: "teapot" });
  await assert.rejects(c.finishSignIn(b.pending, b.params), code("unexpected_response"));
});

test("errors never contain codes, verifiers, secrets or tokens", async () => {
  const c = make();
  const { pending, params } = await begin(c);
  fake.state.tokenHandler = () => ({ status: 400, body: { error: "invalid_client" } });
  const err = await c.finishSignIn(pending, params).catch((e) => e);
  const text = `${err.message} ${JSON.stringify(err)}`;
  for (const secret of ["AUTH_CODE", pending.codeVerifier, "s3cret", pending.nonce]) assert.ok(!text.includes(secret), secret);
});

// ---------- refresh and revoke ----------

test("refresh: one request per token even when called concurrently; no nonce, email unverified", async () => {
  const c = make();
  let calls = 0;
  fake.state.tokenHandler = async () => {
    calls++;
    await new Promise((r) => setTimeout(r, 30));
    return { body: { access_token: "at2", token_type: "Bearer", expires_in: 3600, id_token: await fake.sign({}), refresh_token: "rt3" } };
  };
  const [a, b] = await Promise.all([c.refresh("rt2"), c.refresh("rt2")]);
  assert.equal(calls, 1);
  assert.equal(a, b);
  assert.equal(a.tokens.refreshToken, "rt3");
  assert.equal(a.claims.sub, "pairwise-sub-123");
  assert.equal(a.claims.emailVerified, false);
  const body = fake.state.requests.find((r) => r.body.grant_type === "refresh_token").body;
  assert.equal(body.refresh_token, "rt2");
  assert.equal(body.scope, undefined);
});

test("refresh with an expired or reused token asks for a new sign-in", async () => {
  const c = make();
  fake.state.tokenHandler = () => ({ status: 400, body: { error: "invalid_grant" } });
  await assert.rejects(c.refresh("old"), code("reauthenticate"));
});

test("revoke returns the ended connections", async () => {
  const c = make();
  assert.deepEqual(await c.revoke("rt"), { revokedConnectionIds: ["ocon_1"] });
  const r = fake.state.requests.find((x) => x.path === "/v1/oauth/revoke");
  assert.equal(r.body.token, "rt");
  assert.equal(r.body.client_secret, "s3cret");
});

// ---------- sealed pending cookie ----------

test("pending values are sealed: unreadable, tamper-evident, and need a 32-byte secret", async () => {
  const secret = "x".repeat(32);
  const { pending } = await make().startSignIn();
  const sealed = await sealPending(pending, secret);
  assert.ok(!sealed.includes(pending.codeVerifier) && !sealed.includes(pending.state));
  assert.deepEqual(await openPending(sealed, secret), pending);
  const flipped = sealed.slice(0, -2) + (sealed.endsWith("A") ? "BB" : "AA");
  await assert.rejects(openPending(flipped, secret), code("pending_invalid"));
  await assert.rejects(openPending(sealed, "y".repeat(32)), code("pending_invalid"));
  await assert.rejects(sealPending(pending, "short"), code("config_invalid"));
  assert.equal(await openPending(undefined, secret), null);
});
