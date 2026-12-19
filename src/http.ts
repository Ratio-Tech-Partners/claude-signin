import { ClaudeSignInError } from "./errors.js";

export type Fetch = typeof fetch;
const TIMEOUT_MS = 10_000;

/** POSTs a JSON body and maps every failure shape Anthropic documents to a typed error. */
export async function postJson(
  fetchImpl: Fetch,
  url: string,
  body: Record<string, string>,
  expectStatus: (status: number) => boolean = (s) => s >= 200 && s < 300,
): Promise<Record<string, unknown>> {
  let res: Response;
  try {
    res = await fetchImpl(url, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(body),
    });
  } catch (e) {
    throw new ClaudeSignInError("provider_unavailable", `no response (${(e as Error).name})`, { retryable: true });
  }
  const text = await res.text().catch(() => "");
  let json: unknown = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  const obj = json && typeof json === "object" && !Array.isArray(json) ? (json as Record<string, unknown>) : null;

  if (expectStatus(res.status)) {
    if (!obj) throw new ClaudeSignInError("unexpected_response", `HTTP ${res.status} without a JSON object`, { status: res.status });
    return obj;
  }
  if (obj && typeof obj.error === "string") {
    const oauthError = obj.error;
    const description = typeof obj.error_description === "string" ? obj.error_description : undefined;
    throw new ClaudeSignInError("oauth_error", oauthError, {
      oauthError,
      description,
      status: res.status,
    });
  }
  if (res.status === 501) throw new ClaudeSignInError("endpoint_disabled", "HTTP 501", { status: 501 });
  if (res.status === 429 || res.status >= 500) {
    const ra = Number(res.headers.get("retry-after"));
    throw new ClaudeSignInError("provider_unavailable", `HTTP ${res.status}`, {
      status: res.status,
      retryable: true,
      ...(Number.isFinite(ra) && ra >= 0 ? { retryAfterSeconds: ra } : {}),
    });
  }
  throw new ClaudeSignInError("unexpected_response", `HTTP ${res.status}`, { status: res.status });
}

export async function getJson(fetchImpl: Fetch, url: string): Promise<unknown> {
  let res: Response;
  try {
    res = await fetchImpl(url, { redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS), headers: { accept: "application/json" } });
  } catch (e) {
    throw new ClaudeSignInError("provider_unavailable", `no response from ${new URL(url).host} (${(e as Error).name})`, { retryable: true });
  }
  if (!res.ok) {
    throw new ClaudeSignInError(res.status === 429 || res.status >= 500 ? "provider_unavailable" : "unexpected_response", `HTTP ${res.status} from ${new URL(url).host}`, {
      status: res.status,
      retryable: res.status === 429 || res.status >= 500,
    });
  }
  try {
    return await res.json();
  } catch {
    throw new ClaudeSignInError("unexpected_response", `invalid JSON from ${new URL(url).host}`);
  }
}
