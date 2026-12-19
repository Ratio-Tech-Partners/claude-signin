import { ClaudeSignInError } from "./errors.js";
import { openPending, sealPending } from "./pending.js";
import type { ClaudeSignIn, SignInResult } from "./signin.js";

export interface WebHandlerOptions {
  signIn: ClaudeSignIn;
  /** At least 32 bytes. Encrypts the pending sign-in cookie. */
  cookieSecret: string;
  /** Called with verified claims. Resolve the account (see resolveAccount) and start your own session. */
  onSignIn(input: SignInResult & { request: Request }): Promise<Response> | Response;
  /** Where to send the browser on failure. The error code is appended as ?claude_error=<code>. */
  errorRedirect: string;
  onError?(error: ClaudeSignInError, request: Request): Promise<Response> | Response;
  /** Default "claude_signin". Prefixed with __Host- when the cookie is Secure. */
  cookieName?: string;
  /** Default true. Set false only for plain-http localhost development. */
  secureCookie?: boolean;
  /** For "add Claude to my account": return the logged-in account ID, or undefined. */
  currentAccountId?(request: Request): Promise<string | undefined> | string | undefined;
}

function readCookie(request: Request, name: string): string | undefined {
  const header = request.headers.get("cookie") ?? "";
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return undefined;
}

export function createWebHandlers(o: WebHandlerOptions) {
  const secure = o.secureCookie ?? true;
  const name = secure ? `__Host-${o.cookieName ?? "claude_signin"}` : o.cookieName ?? "claude_signin";
  const attrs = `Path=/; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
  const clear = `${name}=; ${attrs}; Max-Age=0`;

  const redirect = (location: string, cookie: string) =>
    new Response(null, { status: 303, headers: { location, "set-cookie": cookie, "cache-control": "no-store" } });

  async function fail(error: unknown, request: Request): Promise<Response> {
    const e = error instanceof ClaudeSignInError ? error : new ClaudeSignInError("unexpected_response", "internal error");
    if (!(error instanceof ClaudeSignInError)) console.error("claude-signin: unexpected error in callback", error);
    const res = o.onError ? await o.onError(e, request) : null;
    if (res) {
      const h = new Headers(res.headers);
      h.append("set-cookie", clear);
      return new Response(res.body, { status: res.status, headers: h });
    }
    const url = new URL(o.errorRedirect, request.url);
    url.searchParams.set("claude_error", e.code);
    return redirect(url.toString(), clear);
  }

  return {
    /** GET (or POST from a CSRF-protected form for account binding): redirects to Claude. */
    async login(request: Request): Promise<Response> {
      try {
        const bind = request.method === "POST" && o.currentAccountId ? await o.currentAccountId(request) : undefined;
        const { url, pending } = await o.signIn.startSignIn(bind ? { bind } : {});
        const sealed = await sealPending(pending, o.cookieSecret);
        return new Response(null, {
          status: 302,
          headers: { location: url, "set-cookie": `${name}=${encodeURIComponent(sealed)}; ${attrs}; Max-Age=900`, "cache-control": "no-store" },
        });
      } catch (e) {
        return fail(e, request);
      }
    },

    /** GET on your registered redirect URI. */
    async callback(request: Request): Promise<Response> {
      try {
        const pending = await openPending(readCookie(request, name), o.cookieSecret);
        const params = new URL(request.url).searchParams;
        const expectedBind = pending?.bind !== undefined && o.currentAccountId ? await o.currentAccountId(request) : undefined;
        const result = await o.signIn.finishSignIn(pending, params, expectedBind !== undefined ? { expectedBind } : {});
        const res = await o.onSignIn({ ...result, request });
        const h = new Headers(res.headers);
        h.append("set-cookie", clear);
        return new Response(res.body, { status: res.status, headers: h });
      } catch (e) {
        return fail(e, request);
      }
    },
  };
}
