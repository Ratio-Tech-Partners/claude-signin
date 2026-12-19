// PIN gate for the dashboard: signed, expiring session cookie; per-IP and global attempt limits.
// The PIN comes from the environment (DASHBOARD_PIN), never from the repository.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const WINDOW_MS = 15 * 60_000;
const HOUR_MS = 60 * 60_000;

export function createPinGate({ pin, secret, cookieName = "dash_session", maxAgeSeconds = 8 * 3600, secure = true, perIpLimit = 5, globalPerHour = 30, now = Date.now }) {
  if (!/^[0-9]{3,8}$/.test(String(pin ?? ""))) throw new Error("DASHBOARD_PIN must be 3 to 8 digits");
  const key = secret && Buffer.byteLength(secret) >= 32 ? secret : randomBytes(32).toString("hex");
  const name = secure ? `__Host-${cookieName}` : cookieName;
  const failsByIp = new Map();
  let globalFails = [];

  const sign = (v) => createHmac("sha256", key).update(v).digest("base64url");
  const eq = (a, b) => {
    const x = Buffer.from(String(a));
    const y = Buffer.from(String(b));
    return x.length === y.length && timingSafeEqual(x, y);
  };
  const pinMac = (p) => createHmac("sha256", key).update(`pin:${p}`).digest();

  function readCookie(req) {
    for (const part of String(req.headers.cookie ?? "").split(";")) {
      const i = part.indexOf("=");
      if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
    }
    return null;
  }

  function isUnlocked(req) {
    const v = readCookie(req);
    if (!v) return false;
    const [exp, mac] = v.split(".");
    if (!exp || !mac || !eq(mac, sign(`s:${exp}`))) return false;
    return Number(exp) > now();
  }

  /** Returns { ok, status, message, setCookie?, retryAfter? }. */
  function tryUnlock(ip, attempt) {
    const t = now();
    globalFails = globalFails.filter((x) => t - x < HOUR_MS);
    const mine = (failsByIp.get(ip) ?? []).filter((x) => t - x < WINDOW_MS);
    if (mine.length >= perIpLimit) return { ok: false, status: 429, message: "Too many attempts. Try again in 15 minutes.", retryAfter: Math.ceil((mine[0] + WINDOW_MS - t) / 1000) };
    if (globalFails.length >= globalPerHour) return { ok: false, status: 429, message: "The dashboard is temporarily locked. Try again later.", retryAfter: Math.ceil((globalFails[0] + HOUR_MS - t) / 1000) };
    const good = typeof attempt === "string" && /^[0-9]{1,8}$/.test(attempt) && timingSafeEqual(pinMac(attempt), pinMac(pin));
    if (!good) {
      mine.push(t);
      failsByIp.set(ip, mine);
      globalFails.push(t);
      if (failsByIp.size > 10_000) failsByIp.clear();
      return { ok: false, status: 401, message: "Incorrect PIN." };
    }
    failsByIp.delete(ip);
    const exp = String(t + maxAgeSeconds * 1000);
    return { ok: true, status: 303, setCookie: `${name}=${exp}.${sign(`s:${exp}`)}; Path=/; HttpOnly; SameSite=Strict${secure ? "; Secure" : ""}; Max-Age=${maxAgeSeconds}` };
  }

  const clearCookie = `${name}=; Path=/; HttpOnly; SameSite=Strict${secure ? "; Secure" : ""}; Max-Age=0`;
  return { isUnlocked, tryUnlock, clearCookie };
}

/** Rejects cross-site form posts (login CSRF) without needing a token. */
export function sameOrigin(req) {
  const site = req.headers["sec-fetch-site"];
  if (site && site !== "same-origin" && site !== "none") return false;
  const origin = req.headers.origin;
  if (origin && origin !== "null") {
    try {
      return new URL(origin).host === req.headers.host;
    } catch {
      return false;
    }
  }
  return true;
}

export async function readForm(req, limit = 16_384) {
  let size = 0;
  const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw Object.assign(new Error("Request too large"), { status: 413 });
    chunks.push(c);
  }
  return Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString("utf8")));
}

export function clientIp(req, trustProxy) {
  if (trustProxy) {
    const xf = String(req.headers["x-forwarded-for"] ?? "").split(",")[0].trim();
    if (xf) return xf;
  }
  return req.socket.remoteAddress ?? "?";
}
