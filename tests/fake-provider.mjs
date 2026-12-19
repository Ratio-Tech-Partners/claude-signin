// A local stand-in for Anthropic's identity service: discovery, JWKS, token, PAR and revoke,
// signing real ES256 and RS256 ID tokens with keys generated per test run.
import { createServer } from "node:http";

const b64u = (buf) => Buffer.from(buf).toString("base64url");

export async function startFakeProvider() {
  const es = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const rs = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const esJwk = { ...(await crypto.subtle.exportKey("jwk", es.publicKey)), kid: "es-1", alg: "ES256", use: "sig" };
  const rsJwk = { ...(await crypto.subtle.exportKey("jwk", rs.publicKey)), kid: "rs-1", alg: "RS256", use: "sig" };
  for (const k of [esJwk, rsJwk]) {
    delete k.key_ops;
    delete k.ext;
  }

  const state = {
    requests: [],
    jwks: [esJwk, rsJwk],
    jwksFetches: 0,
    discoveryIssuer: null,
    /** Returns {status, body, headers} for the token endpoint; default issues a valid token. */
    tokenHandler: null,
    lastNonce: null,
  };

  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const c of req) raw += c;
    const url = new URL(req.url, "http://x");
    const body = raw && (req.headers["content-type"] || "").includes("json") ? JSON.parse(raw) : Object.fromEntries(new URLSearchParams(raw));
    state.requests.push({ method: req.method, path: url.pathname, headers: req.headers, body });
    const send = (status, obj, headers = {}) => {
      res.writeHead(status, { "content-type": typeof obj === "string" ? "text/plain" : "application/json", ...headers });
      res.end(typeof obj === "string" ? obj : JSON.stringify(obj));
    };
    if (url.pathname === "/users/.well-known/openid-configuration") {
      return send(200, { issuer: state.discoveryIssuer ?? provider.issuer, jwks_uri: `${base}/users/jwks.json` });
    }
    if (url.pathname === "/users/jwks.json") {
      state.jwksFetches++;
      return send(200, { keys: state.jwks });
    }
    if (url.pathname === "/v1/oauth/par") return send(201, { request_uri: "urn:ietf:params:oauth:request_uri:abc", expires_in: 600 });
    if (url.pathname === "/v1/oauth/revoke") return send(200, { revoked_connection_ids: ["ocon_1"] });
    if (url.pathname === "/v1/oauth/token") {
      if (state.tokenHandler) {
        const r = await state.tokenHandler(body);
        return send(r.status ?? 200, r.body, r.headers);
      }
      const idToken = await sign({ nonce: body.grant_type === "authorization_code" ? state.lastNonce : undefined });
      return send(200, { access_token: "at", token_type: "Bearer", expires_in: 3600, scope: "openid email", id_token: idToken, refresh_token: "rt2" });
    }
    send(404, { error: "not_found" });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const provider = {
    issuer: `${base}/users`,
    discoveryUrl: `${base}/users/.well-known/openid-configuration`,
    authorizationEndpoint: `${base}/oauth/authorize`,
    parEndpoint: `${base}/v1/oauth/par`,
    tokenEndpoint: `${base}/v1/oauth/token`,
    revocationEndpoint: `${base}/v1/oauth/revoke`,
  };

  /** Signs an ID token. Options override header/claims; `alg` picks the key. */
  async function sign({ alg = "ES256", kid, header = {}, claims = {}, nonce, tamper = false } = {}) {
    const now = Math.floor(Date.now() / 1000);
    const h = { alg, kid: kid ?? (alg === "RS256" ? "rs-1" : "es-1"), typ: "JWT", ...header };
    const p = {
      iss: provider.issuer,
      sub: "pairwise-sub-123",
      aud: "clid_test",
      iat: now,
      nbf: now,
      exp: now + 600,
      jti: "j1",
      auth_time: now - 5,
      email: "Person@Example.com",
      email_verified: true,
      amr: ["fed"],
      ...(nonce !== undefined ? { nonce } : {}),
      ...claims,
    };
    for (const [k, v] of Object.entries(p)) if (v === undefined) delete p[k];
    const input = `${b64u(JSON.stringify(h))}.${b64u(JSON.stringify(p))}`;
    let sig;
    if (alg === "ES256") sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, es.privateKey, new TextEncoder().encode(input));
    else if (alg === "RS256") sig = await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, rs.privateKey, new TextEncoder().encode(input));
    else sig = new Uint8Array(32);
    const bytes = new Uint8Array(sig);
    if (tamper) bytes[5] ^= 1;
    return `${input}.${b64u(bytes)}`;
  }

  return { provider, state, sign, close: () => new Promise((r) => server.close(r)), base, esJwk, rsJwk };
}
