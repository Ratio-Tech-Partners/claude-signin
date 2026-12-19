import type { IdTokenAlg } from "./constants.js";
import { base64urlDecode, fromUtf8, utf8 } from "./encoding.js";
import { ClaudeSignInError } from "./errors.js";

export interface JwtParts {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signingInput: Uint8Array;
  signature: Uint8Array;
}

export interface Jwk {
  kty?: string;
  kid?: string;
  alg?: string;
  use?: string;
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
}

function parseSegment(seg: string, what: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(fromUtf8(base64urlDecode(seg)));
  } catch {
    throw new ClaudeSignInError("token_malformed", `${what} is not base64url JSON`);
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new ClaudeSignInError("token_malformed", `${what} is not an object`);
  return value as Record<string, unknown>;
}

export function parseJwt(token: string): JwtParts {
  if (typeof token !== "string" || token.length > 16_384) throw new ClaudeSignInError("token_malformed", "not a string or too long");
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) throw new ClaudeSignInError("token_malformed", "expected three JWS segments");
  const [h, p, s] = parts as [string, string, string];
  let signature: Uint8Array;
  try {
    signature = base64urlDecode(s);
  } catch {
    throw new ClaudeSignInError("token_malformed", "signature is not base64url");
  }
  return { header: parseSegment(h, "header"), payload: parseSegment(p, "payload"), signingInput: utf8(`${h}.${p}`), signature };
}

/** Key type, curve and size must fit the algorithm; anything else is never used. */
export function keyFitsAlg(jwk: Jwk, alg: IdTokenAlg): boolean {
  if (jwk.use !== undefined && jwk.use !== "sig") return false;
  if (jwk.alg !== undefined && jwk.alg !== alg) return false;
  if (alg === "ES256") return jwk.kty === "EC" && jwk.crv === "P-256" && typeof jwk.x === "string" && typeof jwk.y === "string";
  if (jwk.kty !== "RSA" || typeof jwk.n !== "string" || typeof jwk.e !== "string") return false;
  try {
    return base64urlDecode(jwk.n).length * 8 >= 2048;
  } catch {
    return false;
  }
}

async function importKey(jwk: Jwk, alg: IdTokenAlg): Promise<CryptoKey> {
  const material: JsonWebKey =
    alg === "ES256"
      ? { kty: "EC", crv: "P-256", x: jwk.x as string, y: jwk.y as string, ext: true }
      : { kty: "RSA", n: jwk.n as string, e: jwk.e as string, ext: true };
  const params = alg === "ES256" ? { name: "ECDSA", namedCurve: "P-256" } : { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
  try {
    return await crypto.subtle.importKey("jwk", material, params, false, ["verify"]);
  } catch {
    throw new ClaudeSignInError("jwks_invalid", `key ${jwk.kid ?? "?"} could not be imported`);
  }
}

export async function verifySignature(parts: JwtParts, jwk: Jwk, alg: IdTokenAlg): Promise<void> {
  const key = await importKey(jwk, alg);
  if (alg === "ES256" && parts.signature.length !== 64) throw new ClaudeSignInError("signature_invalid", "ES256 signature must be 64 bytes (r||s)");
  const params = alg === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : { name: "RSASSA-PKCS1-v1_5" };
  const ok = await crypto.subtle.verify(params, key, parts.signature as BufferSource, parts.signingInput as BufferSource);
  if (!ok) throw new ClaudeSignInError("signature_invalid");
}
