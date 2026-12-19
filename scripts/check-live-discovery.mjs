// Weekly CI guard: fails when Anthropic's live discovery document differs from src/constants.ts.
import { CLAUDE_PROVIDER, DISCOVERY_URL, ISSUER } from "../dist/constants.js";

const res = await fetch(DISCOVERY_URL, { redirect: "error", signal: AbortSignal.timeout(15_000) });
if (!res.ok) {
  console.error(`discovery: HTTP ${res.status}`);
  process.exit(1);
}
const d = await res.json();
const expected = {
  issuer: ISSUER,
  authorization_endpoint: CLAUDE_PROVIDER.authorizationEndpoint,
  token_endpoint: CLAUDE_PROVIDER.tokenEndpoint,
  pushed_authorization_request_endpoint: CLAUDE_PROVIDER.parEndpoint,
};
let drift = 0;
for (const [k, v] of Object.entries(expected)) {
  if (d[k] !== undefined && d[k] !== v) {
    console.error(`drift: ${k} is ${JSON.stringify(d[k])}, expected ${JSON.stringify(v)}`);
    drift++;
  }
}
for (const [k, must] of [
  ["code_challenge_methods_supported", "S256"],
  ["id_token_signing_alg_values_supported", "ES256"],
  ["token_endpoint_auth_methods_supported", "client_secret_post"],
]) {
  if (!Array.isArray(d[k]) || !d[k].includes(must)) {
    console.error(`drift: ${k} no longer lists ${must}`);
    drift++;
  }
}
if (d.authorization_response_iss_parameter_supported !== true) {
  console.error("drift: authorization_response_iss_parameter_supported is not true");
  drift++;
}
console.log(drift ? `${drift} difference(s)` : "live discovery document matches");
process.exit(drift ? 1 : 0);
