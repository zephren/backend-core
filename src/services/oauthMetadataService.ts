import crypto from "node:crypto";
import {
  InvalidTargetError,
  type OAuthError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { config } from "../config/env";
import { timingSafeEqualHex } from "../lib/crypto";

export const OAUTH_ACCESS_TOKEN_TTL_SECONDS = 3600;
export const OAUTH_REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
export const OAUTH_AUTH_CODE_TTL_SECONDS = 300;
export const OAUTH_DEFAULT_SCOPE = "mcp";
export const OAUTH_SUPPORTED_SCOPES = [OAUTH_DEFAULT_SCOPE] as const;
export const OAUTH_CSRF_COOKIE_NAME = "oauthCsrf";
export const OAUTH_CSRF_TTL_MS = 15 * 60 * 1000;

const OAUTH_ALLOWED_SCOPE_SET = new Set<string>(OAUTH_SUPPORTED_SCOPES);
// RFC 7636 S256 produces a 32-byte SHA-256 digest base64url-encoded without padding (43 chars)
const PKCE_CODE_CHALLENGE_REGEX = /^[A-Za-z0-9\-_]{43}$/;
// RFC 7636 §4.1 code_verifier must be 43 to 128 unreserved ASCII characters
const PKCE_CODE_VERIFIER_REGEX = /^[A-Za-z0-9\-._~]{43,128}$/;

/**
 * Returns the canonical MCP protected resource identifier for a given server base URL.
 */
export function getMcpResourceUrl(baseUrl: string): string {
  return `${baseUrl.replace(/\/+$/, "")}/mcp`;
}

/**
 * Validates an RFC 7636 S256 PKCE code_challenge (43 base64url characters, no padding).
 */
export function isValidPkceCodeChallenge(value: string): boolean {
  return PKCE_CODE_CHALLENGE_REGEX.test(value);
}

/**
 * Validates an RFC 7636 §4.1 PKCE code_verifier (43 to 128 unreserved characters).
 */
export function isValidPkceCodeVerifier(value: string): boolean {
  return PKCE_CODE_VERIFIER_REGEX.test(value);
}

/**
 * Verifies an RFC 7636 S256 PKCE code verifier against the stored code challenge.
 */
export function verifyPkceS256(
  codeVerifier: string,
  codeChallenge: string,
): boolean {
  const derived = crypto
    .createHash("sha256")
    .update(codeVerifier)
    .digest("base64url");
  return timingSafeEqualHex(derived, codeChallenge);
}

/**
 * Parses and validates a space-delimited OAuth scope string against the supported scope allowlist.
 * Defaults to [OAUTH_DEFAULT_SCOPE] when omitted or empty.
 */
export function parseAndValidateOAuthScopes(
  rawScope?: string,
): { ok: true; scopes: string[] } | { ok: false; invalidScopes: string[] } {
  const trimmed = rawScope?.trim() ?? "";
  if (!trimmed) {
    return { ok: true, scopes: [OAUTH_DEFAULT_SCOPE] };
  }

  const parsed = Array.from(new Set(trimmed.split(/\s+/).filter(Boolean)));
  const invalidScopes = parsed.filter(
    (scope) => !OAUTH_ALLOWED_SCOPE_SET.has(scope),
  );
  if (invalidScopes.length > 0) {
    return { ok: false, invalidScopes };
  }

  return { ok: true, scopes: parsed };
}

/**
 * Verifies that a persisted scope array is non-empty, contains only allowlisted scopes,
 * and includes the required scope.
 */
export function areOAuthScopesAllowed(
  scopes: unknown,
  requiredScope: string = OAUTH_DEFAULT_SCOPE,
): boolean {
  return (
    Array.isArray(scopes) &&
    scopes.length > 0 &&
    scopes.every(
      (scope) => typeof scope === "string" && OAUTH_ALLOWED_SCOPE_SET.has(scope),
    ) &&
    scopes.includes(requiredScope)
  );
}

/**
 * Validates an RFC 8707 resource indicator against the server's expected MCP resource URL.
 * Returns the canonical normalized resource URL on match, or null if invalid or mismatched.
 */
export function normalizeAndValidateOAuthResource(
  rawResource: string,
  expectedResource: string,
): string | null {
  const trimmed = rawResource.trim();
  if (!trimmed || trimmed.includes("#")) {
    return null;
  }

  try {
    const reqUrl = new URL(trimmed);
    const expUrl = new URL(expectedResource);

    if (
      (reqUrl.protocol !== "https:" && reqUrl.protocol !== "http:") ||
      reqUrl.username ||
      reqUrl.password ||
      reqUrl.search ||
      reqUrl.hash
    ) {
      return null;
    }

    const reqPath = reqUrl.pathname.replace(/\/+$/, "");
    const expPath = expUrl.pathname.replace(/\/+$/, "");

    if (reqUrl.origin !== expUrl.origin || reqPath !== expPath) {
      return null;
    }

    return `${expUrl.origin}${expPath}`;
  } catch {
    return null;
  }
}

/**
 * Resolves and validates an optional RFC 8707 resource indicator for token issuance/refresh
 * against the server's expected MCP resource URL and any resource bound to the grant.
 */
export function resolveValidatedTokenResource(
  requestedResource: string | undefined,
  grantResource: string | null,
  expectedResource: string | undefined,
): { ok: true; resource: string | null } | { ok: false; error: OAuthError } {
  let normalizedGrantResource: string | null = null;
  if (grantResource !== null) {
    if (!expectedResource) {
      return {
        ok: false,
        error: new InvalidTargetError(
          "Cannot validate grant resource indicator",
        ),
      };
    }
    normalizedGrantResource = normalizeAndValidateOAuthResource(
      grantResource,
      expectedResource,
    );
    if (!normalizedGrantResource) {
      return {
        ok: false,
        error: new InvalidTargetError(
          "Grant resource indicator is invalid for this server",
        ),
      };
    }
  }

  if (requestedResource !== undefined) {
    if (!expectedResource) {
      return {
        ok: false,
        error: new InvalidTargetError("Cannot validate resource indicator"),
      };
    }
    const normalizedRequested = normalizeAndValidateOAuthResource(
      requestedResource,
      expectedResource,
    );
    if (!normalizedRequested) {
      return {
        ok: false,
        error: new InvalidTargetError(
          "Invalid or unsupported resource indicator",
        ),
      };
    }
    if (
      normalizedGrantResource !== null &&
      normalizedRequested !== normalizedGrantResource
    ) {
      return {
        ok: false,
        error: new InvalidTargetError(
          "resource does not match authorization request",
        ),
      };
    }
    return { ok: true, resource: normalizedRequested };
  }

  return { ok: true, resource: normalizedGrantResource };
}

/**
 * Builds the signed HMAC proof string used for CSRF protection on the /authorize form,
 * bound to a per-browser HttpOnly CSRF cookie nonce so third parties cannot forge or
 * transplant /authorize CSRF tokens across browsers.
 */
export function createAuthorizeCsrfToken(
  clientId: string,
  redirectUri: string,
  browserNonce: string,
  issuedAtMs: number,
): string {
  const payload = `${clientId}\n${redirectUri}\n${browserNonce}\n${issuedAtMs}`;
  const sig = crypto
    .createHmac("sha256", config.cookieSecret)
    .update(payload)
    .digest("hex");
  return `${issuedAtMs}.${sig}`;
}

/**
 * Validates the HMAC CSRF proof submitted by the /authorize HTML consent form against
 * the caller's per-browser CSRF cookie nonce.
 */
export function verifyAuthorizeCsrfToken(
  token: string,
  clientId: string,
  redirectUri: string,
  browserNonce: string | undefined,
): boolean {
  if (!browserNonce || typeof browserNonce !== "string") {
    return false;
  }

  const parts = token.split(".");
  if (parts.length !== 2) {
    return false;
  }

  const issuedAtMs = Number(parts[0]);
  if (!Number.isFinite(issuedAtMs)) {
    return false;
  }

  // Expire consent form tokens after 15 minutes
  const ageMs = Date.now() - issuedAtMs;
  if (ageMs < 0 || ageMs > OAUTH_CSRF_TTL_MS) {
    return false;
  }

  const expected = createAuthorizeCsrfToken(
    clientId,
    redirectUri,
    browserNonce,
    issuedAtMs,
  );
  return timingSafeEqualHex(token, expected);
}

/**
 * Builds RFC 9728 OAuth Protected Resource Metadata for the MCP endpoint.
 */
export function buildProtectedResourceMetadata(
  baseUrl: string,
  resourceName = "MCP Server",
) {
  return {
    resource: getMcpResourceUrl(baseUrl),
    authorization_servers: [baseUrl],
    scopes_supported: [...OAUTH_SUPPORTED_SCOPES],
    resource_name: resourceName,
    bearer_methods_supported: ["header"],
  };
}

/**
 * Builds RFC 8414 OAuth 2.1 Authorization Server Metadata for MCP clients.
 */
export function buildAuthorizationServerMetadata(baseUrl: string) {
  return {
    issuer: baseUrl,
    authorization_endpoint: `${baseUrl}/authorize`,
    token_endpoint: `${baseUrl}/token`,
    revocation_endpoint: `${baseUrl}/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: [
      "client_secret_post",
      "client_secret_basic",
    ],
    revocation_endpoint_auth_methods_supported: [
      "client_secret_post",
      "client_secret_basic",
    ],
    scopes_supported: [...OAUTH_SUPPORTED_SCOPES],
  };
}
