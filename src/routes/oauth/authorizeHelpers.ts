import type { Request, Response } from "express";
import {
  InvalidClientError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  type OAuthError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { config } from "../../config/env";
import type { OAuthClient } from "../../db/schema";
import { generateCryptoId } from "../../lib/crypto";
import { getSelfRequestOrigin } from "../../lib/origin";
import {
  getOAuthClientById,
  isRedirectUriAllowed,
  verifyOAuthClientSecret,
} from "../../services/oauthClientService";
import {
  OAUTH_CSRF_COOKIE_NAME,
  OAUTH_CSRF_TTL_MS,
  isValidPkceCodeChallenge,
  normalizeAndValidateOAuthResource,
  parseAndValidateOAuthScopes,
} from "../../services/oauthMetadataService";
import type { ParsedAuthorizeRequest } from "./renderAuthorizeHtml";

const CSRF_NONCE_REGEX = /^[a-f0-9]{64}$/;

/**
 * Extracts HTTP Basic client credentials if present, falling back to POST body fields.
 */
export function extractClientCredentials(req: Request): {
  clientId?: string;
  clientSecret?: string;
  authMethod: "basic" | "post" | "none";
} {
  const authHeader = req.headers.authorization;
  if (authHeader && /^Basic\s+/i.test(authHeader)) {
    const encoded = authHeader.replace(/^Basic\s+/i, "").trim();
    try {
      const decoded = Buffer.from(encoded, "base64").toString("utf8");
      const separatorIdx = decoded.indexOf(":");
      if (separatorIdx !== -1) {
        const rawId = decoded.slice(0, separatorIdx);
        const rawSecret = decoded.slice(separatorIdx + 1);
        return {
          clientId: decodeURIComponent(rawId),
          clientSecret: decodeURIComponent(rawSecret),
          authMethod: "basic",
        };
      }
    } catch {
      // Ignore malformed Basic header so standard validation rejects cleanly
    }
  }

  const body = (req.body ?? {}) as Record<string, unknown>;
  const clientId =
    typeof body.client_id === "string" ? body.client_id : undefined;
  const clientSecret =
    typeof body.client_secret === "string" ? body.client_secret : undefined;
  return {
    clientId,
    clientSecret,
    authMethod: clientId || clientSecret ? "post" : "none",
  };
}

/**
 * Authenticates an OAuth client using either HTTP Basic auth or POST body credentials.
 */
export async function authenticateOAuthClient(
  req: Request,
): Promise<OAuthClient> {
  const { clientId, clientSecret } = extractClientCredentials(req);

  if (!clientId) {
    throw new InvalidRequestError("client_id is required");
  }

  const client = await getOAuthClientById(clientId);
  if (!client) {
    throw new InvalidClientError("Invalid client_id");
  }

  if (!clientSecret) {
    throw new InvalidClientError("client_secret is required");
  }

  if (!verifyOAuthClientSecret(client, clientSecret)) {
    throw new InvalidClientError("Invalid client_secret");
  }

  return client;
}

/**
 * Builds an OAuth error redirect URI per RFC 6749 §4.1.2.1.
 */
export function buildAuthorizeErrorRedirect(
  redirectUri: string,
  error: OAuthError,
  state?: string,
): string {
  const target = new URL(redirectUri);
  target.searchParams.set("error", error.errorCode);
  target.searchParams.set("error_description", error.message);
  if (state) {
    target.searchParams.set("state", state);
  }
  return target.href;
}

/**
 * Phase-1 and phase-2 validation for GET/POST /authorize parameters.
 */
export async function validateAuthorizeRequest(
  raw: Record<string, unknown>,
  expectedResource: string,
): Promise<
  | { ok: true; client: OAuthClient; params: ParsedAuthorizeRequest }
  | { ok: false; directError: OAuthError }
  | {
      ok: false;
      redirectError: { redirectUri: string; error: OAuthError; state?: string };
    }
> {
  const clientId = typeof raw.client_id === "string" ? raw.client_id.trim() : "";

  if (!clientId) {
    return {
      ok: false,
      directError: new InvalidRequestError("client_id is required"),
    };
  }

  if (raw.redirect_uri !== undefined && typeof raw.redirect_uri !== "string") {
    return {
      ok: false,
      directError: new InvalidRequestError("Invalid redirect_uri parameter"),
    };
  }

  const requestedRedirect =
    typeof raw.redirect_uri === "string" ? raw.redirect_uri.trim() : undefined;

  const client = await getOAuthClientById(clientId);
  if (!client) {
    return {
      ok: false,
      directError: new InvalidClientError("Invalid client_id"),
    };
  }

  let resolvedRedirectUri: string | undefined;
  if (requestedRedirect !== undefined) {
    if (!isRedirectUriAllowed(requestedRedirect, client.redirectUris)) {
      return {
        ok: false,
        directError: new InvalidRequestError("Unregistered redirect_uri"),
      };
    }
    resolvedRedirectUri = requestedRedirect;
  } else if (client.redirectUris.length === 1) {
    if (!isRedirectUriAllowed(client.redirectUris[0], client.redirectUris)) {
      return {
        ok: false,
        directError: new InvalidRequestError("Unregistered redirect_uri"),
      };
    }
    resolvedRedirectUri = client.redirectUris[0];
  } else {
    return {
      ok: false,
      directError: new InvalidRequestError(
        "redirect_uri is required when client does not have exactly one registered URI",
      ),
    };
  }

  if (raw.state !== undefined && typeof raw.state !== "string") {
    return {
      ok: false,
      redirectError: {
        redirectUri: resolvedRedirectUri,
        error: new InvalidRequestError("Invalid state parameter"),
      },
    };
  }

  const state = typeof raw.state === "string" ? raw.state : undefined;
  const responseType =
    typeof raw.response_type === "string" ? raw.response_type : "";
  if (responseType !== "code") {
    return {
      ok: false,
      redirectError: {
        redirectUri: resolvedRedirectUri,
        error: new InvalidRequestError("response_type must be 'code'"),
        state,
      },
    };
  }

  // OAuth 2.1 requires PKCE with S256 for all authorization code requests
  const codeChallenge =
    typeof raw.code_challenge === "string" ? raw.code_challenge.trim() : "";
  if (!isValidPkceCodeChallenge(codeChallenge)) {
    return {
      ok: false,
      redirectError: {
        redirectUri: resolvedRedirectUri,
        error: new InvalidRequestError(
          "code_challenge is required and must be a valid S256 PKCE challenge",
        ),
        state,
      },
    };
  }

  const codeChallengeMethod =
    typeof raw.code_challenge_method === "string"
      ? raw.code_challenge_method.trim()
      : "";
  if (codeChallengeMethod !== "S256") {
    return {
      ok: false,
      redirectError: {
        redirectUri: resolvedRedirectUri,
        error: new InvalidRequestError(
          "code_challenge_method is required and must be 'S256'",
        ),
        state,
      },
    };
  }

  if (raw.scope !== undefined && typeof raw.scope !== "string") {
    return {
      ok: false,
      redirectError: {
        redirectUri: resolvedRedirectUri,
        error: new InvalidRequestError("Invalid scope parameter"),
        state,
      },
    };
  }

  const parsedScopes = parseAndValidateOAuthScopes(
    typeof raw.scope === "string" ? raw.scope : undefined,
  );
  if (!parsedScopes.ok) {
    return {
      ok: false,
      redirectError: {
        redirectUri: resolvedRedirectUri,
        error: new InvalidScopeError(
          `Unsupported scope requested: ${parsedScopes.invalidScopes.join(", ")}`,
        ),
        state,
      },
    };
  }

  let resource: string | undefined;
  if (raw.resource !== undefined) {
    if (typeof raw.resource !== "string") {
      return {
        ok: false,
        redirectError: {
          redirectUri: resolvedRedirectUri,
          error: new InvalidTargetError("Invalid resource indicator"),
          state,
        },
      };
    }

    const validatedResource = normalizeAndValidateOAuthResource(
      raw.resource,
      expectedResource,
    );
    if (!validatedResource) {
      return {
        ok: false,
        redirectError: {
          redirectUri: resolvedRedirectUri,
          error: new InvalidTargetError(
            "Invalid or unsupported resource indicator",
          ),
          state,
        },
      };
    }
    resource = validatedResource;
  }

  return {
    ok: true,
    client,
    params: {
      clientId,
      redirectUri: resolvedRedirectUri,
      responseType,
      state,
      codeChallenge,
      codeChallengeMethod: "S256",
      scopes: parsedScopes.scopes,
      resource,
    },
  };
}

/**
 * Retrieves an existing per-browser CSRF nonce cookie for /authorize, or mints a new
 * HttpOnly SameSite=Lax cookie scoped to /authorize.
 */
export function ensureAuthorizeCsrfNonce(req: Request, res: Response): string {
  const existing = req.cookies?.[OAUTH_CSRF_COOKIE_NAME];
  if (typeof existing === "string" && CSRF_NONCE_REGEX.test(existing)) {
    return existing;
  }

  const nonce = generateCryptoId(32);
  res.cookie(OAUTH_CSRF_COOKIE_NAME, nonce, {
    httpOnly: true,
    secure: req.secure,
    sameSite: "lax",
    path: "/authorize",
    maxAge: OAUTH_CSRF_TTL_MS,
  });
  return nonce;
}

/**
 * Verifies that a browser-originated POST /authorize submission originates from the
 * backend's own origin (blocking cross-site form submissions).
 */
export function isSameOriginAuthorizePost(req: Request): boolean {
  const selfOrigin = getSelfRequestOrigin(req);
  const matchesSelf = (candidate: string) =>
    (selfOrigin !== null && candidate === selfOrigin) ||
    (config.publicUrl !== undefined && candidate === config.publicUrl);

  const secFetchSite =
    typeof req.headers["sec-fetch-site"] === "string"
      ? req.headers["sec-fetch-site"].trim().toLowerCase()
      : undefined;
  if (
    secFetchSite !== undefined &&
    secFetchSite !== "same-origin" &&
    secFetchSite !== "none"
  ) {
    return false;
  }

  const originHeader =
    typeof req.headers.origin === "string"
      ? req.headers.origin.trim()
      : undefined;
  if (originHeader !== undefined) {
    if (originHeader === "null") {
      // Browsers may scrub Origin to "null" on same-origin form POSTs (e.g. under privacy settings or
      // Referrer-Policy: no-referrer), while still sending browser-enforced Sec-Fetch-Site: same-origin.
      // Cross-site requests and sandboxed iframes send Sec-Fetch-Site: cross-site and remain blocked.
      return secFetchSite === "same-origin";
    }
    return matchesSelf(originHeader.replace(/\/+$/, ""));
  }

  const refererHeader =
    typeof req.headers.referer === "string"
      ? req.headers.referer.trim()
      : undefined;
  if (refererHeader !== undefined) {
    try {
      const refererOrigin = new URL(refererHeader).origin;
      return matchesSelf(refererOrigin);
    } catch {
      return false;
    }
  }

  return true;
}
