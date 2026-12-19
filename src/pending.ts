import { base64urlDecode, base64urlEncode, fromUtf8, utf8 } from "./encoding.js";
import { ClaudeSignInError } from "./errors.js";
import type { PendingSignIn } from "./signin.js";

const VERSION = "v1";
const INFO = utf8("claude-signin pending v1");

async function keyFrom(secret: string): Promise<CryptoKey> {
  if (typeof secret !== "string" || utf8(secret).length < 32) {
    throw new ClaudeSignInError("config_invalid", "cookie secret must be at least 32 bytes");
  }
  const base = await crypto.subtle.importKey("raw", utf8(secret) as BufferSource, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32) as BufferSource, info: INFO as BufferSource },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Encrypts a pending sign-in for a cookie. The verifier and nonce are unreadable and tamper-evident. */
export async function sealPending(pending: PendingSignIn, secret: string): Promise<string> {
  const key = await keyFrom(secret);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource, additionalData: utf8(VERSION) as BufferSource }, key, utf8(JSON.stringify(pending)) as BufferSource);
  return `${VERSION}.${base64urlEncode(iv)}.${base64urlEncode(new Uint8Array(ct))}`;
}

export async function openPending(token: string | null | undefined, secret: string): Promise<PendingSignIn | null> {
  if (!token) return null;
  const key = await keyFrom(secret);
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== VERSION) throw new ClaudeSignInError("pending_invalid");
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64urlDecode(parts[1] as string) as BufferSource, additionalData: utf8(VERSION) as BufferSource },
      key,
      base64urlDecode(parts[2] as string) as BufferSource,
    );
    const p = JSON.parse(fromUtf8(new Uint8Array(pt))) as PendingSignIn;
    if (typeof p.state !== "string" || typeof p.nonce !== "string" || typeof p.codeVerifier !== "string" || typeof p.createdAt !== "number") {
      throw new Error("shape");
    }
    return p;
  } catch {
    throw new ClaudeSignInError("pending_invalid");
  }
}
