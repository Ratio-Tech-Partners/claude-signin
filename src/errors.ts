export type ClaudeSignInErrorCode =
  | "config_invalid"
  | "pending_missing"
  | "pending_expired"
  | "pending_invalid"
  | "state_mismatch"
  | "issuer_mismatch"
  | "authorization_error"
  | "code_missing"
  | "bind_mismatch"
  | "oauth_error"
  | "reauthenticate"
  | "provider_unavailable"
  | "endpoint_disabled"
  | "unexpected_response"
  | "discovery_invalid"
  | "jwks_invalid"
  | "key_not_found"
  | "token_malformed"
  | "algorithm_not_allowed"
  | "signature_invalid"
  | "claim_invalid"
  | "nonce_mismatch"
  | "token_expired";

const MESSAGES: Partial<Record<ClaudeSignInErrorCode, string>> = {
  authorization_error: "The sign-in with Claude did not complete.",
  state_mismatch: "The sign-in response does not belong to this browser session.",
  issuer_mismatch: "The sign-in response did not come from Claude's identity service.",
  pending_missing: "No sign-in was started in this browser session.",
  pending_expired: "The sign-in took too long. Start again.",
  reauthenticate: "The Claude sign-in has ended. Sign in again.",
  provider_unavailable: "Claude's sign-in service is unavailable. Try again shortly.",
};

export class ClaudeSignInError extends Error {
  readonly code: ClaudeSignInErrorCode;
  /** The OAuth `error` value, for `authorization_error` and `oauth_error`. */
  readonly oauthError?: string;
  readonly description?: string;
  readonly status?: number;
  readonly retryable: boolean;
  readonly retryAfterSeconds?: number;

  constructor(
    code: ClaudeSignInErrorCode,
    detail?: string,
    extra: { oauthError?: string; description?: string; status?: number; retryable?: boolean; retryAfterSeconds?: number } = {},
  ) {
    super(detail ? `${MESSAGES[code] ?? code}: ${detail}` : MESSAGES[code] ?? code);
    this.name = "ClaudeSignInError";
    this.code = code;
    this.oauthError = extra.oauthError;
    this.description = extra.description;
    this.status = extra.status;
    this.retryable = extra.retryable ?? false;
    this.retryAfterSeconds = extra.retryAfterSeconds;
  }

  /**
   * Text safe to show an end user. `access_denied` means "declined or can't approve" (for example,
   * some Claude Enterprise members), so it must not be shown as "you declined".
   */
  get userMessage(): string {
    if (this.oauthError === "access_denied") {
      return "Sign-in with Claude didn't complete. You may have declined, or your Claude account can't approve this app. Try another way to log in.";
    }
    return MESSAGES[this.code] ?? "Sign-in with Claude failed. Try again or use another way to log in.";
  }
}
