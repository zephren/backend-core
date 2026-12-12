import type { Request, Response, NextFunction } from "express";
import { getAuth } from "@clerk/express";
import { logger } from "@zephren/common/lib";
import type { User } from "../db/schema";
import { config, isClerkEnabled } from "../config/env";
import { resolveRequestBaseUrl } from "../lib/origin";
import { createDeferredRateLimiter } from "./rateLimit";
import {
  OAUTH_DEFAULT_SCOPE,
  getMcpResourceUrl,
} from "../services/oauthMetadataService";
import { findUserByOAuthAccessToken } from "../services/oauthTokenService";
import {
  findOrCreateUserByClerkId,
  findUserByClerkId,
  findUserBySecureId,
} from "../services/userService";

declare global {
  namespace Express {
    interface Request {
      user?: User;
      userIdentifier?: string;
      authMethod?: "clerk" | "secureId";
    }
  }
}

/**
 * Extracts user identifier from cookies (or fallback headers)
 */
export function extractIdentifier(req: Request): string | null {
  const cookieValue = req.cookies?.[config.cookieName];
  return typeof cookieValue === "string" && cookieValue.length > 0
    ? cookieValue
    : null;
}

/**
 * Extracts verified Clerk user ID from the signed HTTP-only session cookie
 * (used by EventSource SSE and browser-redirect OAuth flows).
 */
export function extractSignedClerkSession(req: Request): string | null {
  const cookieValue = req.signedCookies?.[config.clerkSessionCookieName];
  return typeof cookieValue === "string" && cookieValue.length > 0
    ? cookieValue
    : null;
}

/**
 * Authentication middleware that verifies either a Clerk session (Bearer JWT or signed session cookie)
 * or a Secret ID cookie, and loads the corresponding User from the database.
 */
export async function authMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    // 1. Check Clerk Bearer JWT / session parsed by clerkMiddleware
    if (isClerkEnabled()) {
      const clerkAuth = getAuth(req);
      if (clerkAuth?.userId) {
        const { user } = await findOrCreateUserByClerkId(clerkAuth.userId);
        req.user = user;
        req.userIdentifier = `clerk:${clerkAuth.userId}`;
        req.authMethod = "clerk";
        next();
        return;
      }
    }

    // 2. Check signed HTTP-only Clerk session cookie (for SSE /api/events and browser OAuth flows)
    const signedClerkUserId = extractSignedClerkSession(req);
    if (signedClerkUserId) {
      const user = await findUserByClerkId(signedClerkUserId);
      if (user) {
        req.user = user;
        req.userIdentifier = `clerk:${signedClerkUserId}`;
        req.authMethod = "clerk";
        next();
        return;
      }
    }

    // 3. Fall back to Secret ID cookie authentication
    const identifier = extractIdentifier(req);

    if (!identifier) {
      return res.status(401).json({
        success: false,
        error: "Authentication required: missing user identifier cookie",
      });
    }

    const user = await findUserBySecureId(identifier);
    if (!user) {
      return res.status(401).json({
        success: false,
        error: "Invalid user identifier",
      });
    }

    req.user = user;
    req.userIdentifier = identifier;
    req.authMethod = "secureId";
    next();
  } catch (error) {
    next(error);
  }
}

const mcpAuthFailureLimiter = createDeferredRateLimiter({
  name: "mcp:auth-failure",
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: "Too many failed MCP authentication attempts, please try again later.",
});

/**
 * Pre-auth middleware that blocks IPs with excessive recent Bearer authentication failures
 * on /mcp before touching OAuthToken or User database tables.
 */
export const mcpAuthFailureGuard = mcpAuthFailureLimiter.guard;

/**
 * Sends a 401 Bearer challenge advertising MCP OAuth protected resource metadata.
 */
function sendBearerUnauthorized(
  req: Request,
  res: Response,
  description: string,
) {
  const baseUrl = resolveRequestBaseUrl(req);
  const metadataUrl = `${baseUrl}/.well-known/oauth-protected-resource/mcp`;
  res.setHeader(
    "WWW-Authenticate",
    `Bearer error="invalid_token", error_description="${description.replace(/"/g, "'")}", resource_metadata="${metadataUrl}"`,
  );
  return res.status(401).json({
    success: false,
    error: "invalid_token",
    error_description: description,
  });
}

/**
 * Authentication middleware that verifies a Bearer token from the Authorization header
 * against either an issued OAuth 2.1 access token or the user's direct Secret ID,
 * and attaches the resolved user to the request.
 */
export async function bearerAuthMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const authHeader = req.headers.authorization;
    const match = authHeader?.match(/^Bearer\s+(.+)$/i);
    const token = match?.[1]?.trim();

    if (!token) {
      await mcpAuthFailureLimiter.record(req);
      logger.warn(
        "[MCP Auth] Rejected /mcp request: missing Bearer token",
        JSON.stringify({
          hasAuthorizationHeader: Boolean(authHeader),
          reqProtocol: req.protocol,
          xForwardedProto: req.get("x-forwarded-proto") ?? null,
          host: req.get("host") ?? null,
        }),
      );
      return sendBearerUnauthorized(
        req,
        res,
        "Authentication required: missing Bearer token",
      );
    }

    // Try OAuth access tokens first, then fall back to direct Secret ID Bearer auth
    const expectedResource = getMcpResourceUrl(resolveRequestBaseUrl(req));
    const user =
      (await findUserByOAuthAccessToken(token, {
        requiredScope: OAUTH_DEFAULT_SCOPE,
        expectedResource,
      })) ?? (await findUserBySecureId(token));

    if (!user) {
      await mcpAuthFailureLimiter.record(req);
      logger.warn(
        "[MCP Auth] Rejected /mcp request: invalid or expired Bearer token",
        JSON.stringify({
          tokenType: token.startsWith("mcp_at_")
            ? "oauth_access_token"
            : "secret_id_or_other",
          expectedResource,
          reqProtocol: req.protocol,
          xForwardedProto: req.get("x-forwarded-proto") ?? null,
          host: req.get("host") ?? null,
          publicUrlConfigured: Boolean(config.publicUrl),
        }),
      );
      return sendBearerUnauthorized(req, res, "Invalid or expired Bearer token");
    }

    req.user = user;
    req.userIdentifier = token;
    next();
  } catch (error) {
    next(error);
  }
}
