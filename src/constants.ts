/** Protocol constants from Anthropic's Sign in with Claude docs (beta), read 2026-12-19. */
export const ISSUER = "https://identity.anthropic.com/users";
export const DISCOVERY_URL = `${ISSUER}/.well-known/openid-configuration`;
export const AUTHORIZATION_ENDPOINT = "https://auth.claude.com/oauth/authorize";
export const PAR_ENDPOINT = "https://auth.claude.com/v1/oauth/par";
export const TOKEN_ENDPOINT = "https://auth.claude.com/v1/oauth/token";
export const REVOCATION_ENDPOINT = "https://auth.claude.com/v1/oauth/revoke";
export const JWKS_URI = `${ISSUER}/jwks.json`;

export const JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
export const SUPPORTED_SCOPES = ["openid", "email", "profile", "offline_access"] as const;
export const SUPPORTED_ID_TOKEN_ALGS = ["ES256", "RS256"] as const;

export type Scope = (typeof SUPPORTED_SCOPES)[number];
export type IdTokenAlg = (typeof SUPPORTED_ID_TOKEN_ALGS)[number];

export interface ProviderEndpoints {
  issuer: string;
  discoveryUrl: string;
  authorizationEndpoint: string;
  parEndpoint: string;
  tokenEndpoint: string;
  revocationEndpoint: string;
}

export const CLAUDE_PROVIDER: ProviderEndpoints = {
  issuer: ISSUER,
  discoveryUrl: DISCOVERY_URL,
  authorizationEndpoint: AUTHORIZATION_ENDPOINT,
  parEndpoint: PAR_ENDPOINT,
  tokenEndpoint: TOKEN_ENDPOINT,
  revocationEndpoint: REVOCATION_ENDPOINT,
};
