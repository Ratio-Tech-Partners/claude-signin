import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { compareRefreshedEmail, createClaudeSignIn, emailsEqual, resolveAccount } from "../dist/index.js";
import { createWebHandlers } from "../dist/web.js";
import { startFakeProvider } from "./fake-provider.mjs";

test("emailsEqual lowercases only A-Z and compares whole addresses", () => {
  assert.ok(emailsEqual("Person@Example.COM", "person@example.com"));
  assert.ok(!emailsEqual("a.b@x.com", "ab@x.com"), "dots are significant");
  assert.ok(!emailsEqual("a+tag@x.com", "a@x.com"), "plus tags are significant");
  assert.ok(!emailsEqual("ÉMILE@x.com", "émile@x.com"), "no Unicode case folding");
  assert.ok(!emailsEqual("K@x.com", "\u212A@x.com"), "Kelvin sign is not K");
  assert.ok(!emailsEqual("", ""));
});

const claims = (over = {}) => ({ sub: "s1", email: "Ann@x.com", emailVerified: true, issuedAt: 0, expiresAt: 0, raw: {}, ...over });
const lookup = (accounts) => ({
  findBySub: async (sub) => accounts.find((a) => a.sub === sub) ?? null,
  findByEmail: async (email) => accounts.filter((a) => a.email.toLowerCase() === email.toLowerCase() || a.loose),
  emailOf: (a) => a.email,
});

test("resolveAccount follows Anthropic's linking rules", async () => {
  assert.equal((await resolveAccount(claims(), lookup([{ id: 1, sub: "s1", email: "z@z.com" }]))).action, "sign_in");
  assert.deepEqual(await resolveAccount(claims(), lookup([])), { action: "create", mustPresentTerms: true });
  assert.deepEqual(await resolveAccount(claims({ email: undefined }), lookup([{ id: 1, email: "ann@x.com" }])), { action: "create", mustPresentTerms: true });
  const linked = await resolveAccount(claims(), lookup([{ id: 1, email: "ann@x.com" }]));
  assert.equal(linked.action, "link");
  assert.equal(linked.account.id, 1);
  assert.equal((await resolveAccount(claims({ emailVerified: false }), lookup([{ id: 1, email: "ann@x.com" }]))).action, "require_login");
  const loose = await resolveAccount(claims(), lookup([{ id: 2, email: "an.n@x.com", loose: true }]));
  assert.equal(loose.action, "create", "a loose database match is re-checked exactly");
  const two = await resolveAccount(claims(), lookup([{ id: 1, email: "ann@x.com" }, { id: 2, email: "ANN@x.com" }]));
  assert.equal(two.action, "require_login");
  assert.equal(two.candidates.length, 2);
});

test("after a refresh, a changed address is treated as unverified", () => {
  assert.deepEqual(compareRefreshedEmail({ email: "a@x.com", verified: true }, { email: "A@x.com" }), { email: "a@x.com", verified: true, changed: false });
  assert.deepEqual(compareRefreshedEmail({ email: "a@x.com", verified: true }, { email: "b@x.com" }), { email: "b@x.com", verified: false, changed: true });
  assert.deepEqual(compareRefreshedEmail({ email: "a@x.com", verified: true }, {}), { email: "a@x.com", verified: true, changed: false });
});

// ---------- web handlers end to end ----------

let fake;
before(async () => (fake = await startFakeProvider()));
after(() => fake.close());

test("web handlers: login sets a sealed cookie, callback verifies and clears it", async () => {
  const signIn = createClaudeSignIn({
    clientId: "clid_test",
    redirectUri: "https://app.example.com/claude/callback",
    clientAuth: { type: "secret", secret: "s" },
    provider: fake.provider,
  });
  const seen = [];
  const { login, callback } = createWebHandlers({
    signIn,
    cookieSecret: "c".repeat(40),
    errorRedirect: "/login",
    onSignIn: ({ claims }) => {
      seen.push(claims.sub);
      return new Response(null, { status: 303, headers: { location: "/app" } });
    },
  });

  const res = await login(new Request("https://app.example.com/claude/login"));
  assert.equal(res.status, 302);
  const cookie = res.headers.get("set-cookie");
  assert.match(cookie, /^__Host-claude_signin=.+; Path=\/; HttpOnly; SameSite=Lax; Secure; Max-Age=900$/);
  const authUrl = new URL(res.headers.get("location"));
  fake.state.lastNonce = authUrl.searchParams.get("nonce");
  const cookieValue = cookie.split(";")[0];

  const cb = new URL("https://app.example.com/claude/callback");
  cb.searchParams.set("state", authUrl.searchParams.get("state"));
  cb.searchParams.set("iss", fake.provider.issuer);
  cb.searchParams.set("code", "c1");
  const done = await callback(new Request(cb, { headers: { cookie: cookieValue } }));
  assert.equal(done.status, 303);
  assert.equal(done.headers.get("location"), "/app");
  assert.match(done.headers.get("set-cookie"), /Max-Age=0/);
  assert.deepEqual(seen, ["pairwise-sub-123"]);

  // Replaying the callback without the cookie fails and never leaves the code in the address bar.
  const replay = await callback(new Request(cb));
  assert.equal(replay.status, 303);
  const loc = new URL(replay.headers.get("location"));
  assert.equal(loc.pathname, "/login");
  assert.equal(loc.searchParams.get("claude_error"), "pending_missing");
  assert.ok(!replay.headers.get("location").includes("c1"));

  // A tampered cookie fails too.
  const bad = await callback(new Request(cb, { headers: { cookie: cookieValue.slice(0, -3) + "AAA" } }));
  assert.equal(new URL(bad.headers.get("location")).searchParams.get("claude_error"), "pending_invalid");
});
