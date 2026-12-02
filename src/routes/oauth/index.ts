import express, { Router, type Request, type Response } from "express";
import cors from "cors";
import {
  AccessDeniedError,
  InvalidRequestError,
  InvalidTargetError,
  OAuthError,
  ServerError,
  UnsupportedGrantTypeError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { config, getCookieOptions } from "../../config/env";
import { resolveRequestBaseUrl } from "../../lib/origin";
import { createRateLimiter } from "../../middleware/rateLimit";
import {
  OAUTH_CSRF_COOKIE_NAME,
  buildAuthorizationServerMetadata,
  buildProtectedResourceMetadata,
  createAuthorizeCsrfToken,
  getMcpResourceUrl,
  verifyAuthorizeCsrfToken,
} from "../../services/oauthMetadataService";
import {
  createAuthorizationCode,
  exchangeAuthorizationCode,
  exchangeRefreshToken,
  revokeOAuthToken,
} from "../../services/oauthTokenService";
import { findUserBySecureId } from "../../services/userService";
import {
  authenticateOAuthClient,
  buildAuthorizeErrorRedirect,
  ensureAuthorizeCsrfNonce,
  isSameOriginAuthorizePost,
  validateAuthorizeRequest,
} from "./authorizeHelpers";
import { renderAuthorizeHtml } from "./renderAuthorizeHtml";

const OAUTH_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;

const formatOAuthRateLimitError = (message: string) => ({
  error: "temporarily_unavailable",
  error_description: message,
});

// Rate limiters protecting OAuth consent, code exchange, and revocation against brute force & DB load
const oauthAuthorizeRateLimiter = createRateLimiter({
  name: "oauth:authorize",
  windowMs: OAUTH_RATE_LIMIT_WINDOW_MS,
  max: 30,
  message: "Too many authorization requests, please try again later.",
  formatError: formatOAuthRateLimitError,
});

const oauthAuthorizeSubmitRateLimiter = createRateLimiter({
  name: "oauth:authorize-submit",
  windowMs: OAUTH_RATE_LIMIT_WINDOW_MS,
  max: 15,
  message: "Too many authorization attempts, please try again later.",
  formatError: formatOAuthRateLimitError,
});

const oauthTokenRateLimiter = createRateLimiter({
  name: "oauth:token",
  windowMs: OAUTH_RATE_LIMIT_WINDOW_MS,
  max: 30,
  message: "Too many token requests, please try again later.",
  formatError: formatOAuthRateLimitError,
});

const oauthRevokeRateLimiter = createRateLimiter({
  name: "oauth:revoke",
  windowMs: OAUTH_RATE_LIMIT_WINDOW_MS,
  max: 30,
  message: "Too many token revocation requests, please try again later.",
  formatError: formatOAuthRateLimitError,
});

/**
 * Builds the root Express router exposing MCP OAuth 2.1 metadata, authorization UI,
 * token exchange, and token revocation endpoints.
 */
export function createOAuthRouter(): Router {
  const router = Router();

  // Scope form-urlencoded parsing strictly to OAuth consent/token/revocation endpoints
  router.use(
    ["/authorize", "/token", "/revoke"],
    express.urlencoded({ extended: true, limit: "2mb" }),
  );

  // Allow any origin to discover metadata and exchange/revoke OAuth tokens
  router.use(["/.well-known", "/token", "/revoke"], cors());

  // Apply baseline rate limiting and strict consent-page CSP across /authorize GET/POST requests
  router.use("/authorize", (_req, res, next) => {
    // Allow only inline CSS for the server-rendered consent form while blocking scripts and framing.
    // Omit form-action so browsers allow the post-approval 302 redirect to the client's redirect_uri.
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; img-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    );
    next();
  });
  router.use("/authorize", oauthAuthorizeRateLimiter);

  // RFC 9728 Protected Resource Metadata (path-scoped & root fallback)
  const handleProtectedResourceMetadata = (req: Request, res: Response) => {
    const baseUrl = resolveRequestBaseUrl(req);
    res.status(200).json(buildProtectedResourceMetadata(baseUrl));
  };
  router.get(
    "/.well-known/oauth-protected-resource/mcp",
    handleProtectedResourceMetadata,
  );
  router.get(
    "/.well-known/oauth-protected-resource",
    handleProtectedResourceMetadata,
  );

  // RFC 8414 Authorization Server Metadata
  router.get("/.well-known/oauth-authorization-server", (req, res) => {
    const baseUrl = resolveRequestBaseUrl(req);
    res.status(200).json(buildAuthorizationServerMetadata(baseUrl));
  });

  // GET /authorize renders the consent & Secret ID login HTML form
  router.get("/authorize", async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const expectedResource = getMcpResourceUrl(resolveRequestBaseUrl(req));
    const validated = await validateAuthorizeRequest(
      req.query as Record<string, unknown>,
      expectedResource,
    );

    if (!validated.ok) {
      if ("redirectError" in validated) {
        const target = buildAuthorizeErrorRedirect(
          validated.redirectError.redirectUri,
          validated.redirectError.error,
          validated.redirectError.state,
        );
        res.redirect(302, target);
        return;
      }
      res.status(400).json(validated.directError.toResponseObject());
      return;
    }

    const cookieToken = req.cookies?.[config.cookieName];
    const signedInUser =
      typeof cookieToken === "string" && cookieToken.length > 0
        ? await findUserBySecureId(cookieToken)
        : null;

    const csrfNonce = ensureAuthorizeCsrfNonce(req, res);
    const csrfToken = createAuthorizeCsrfToken(
      validated.client.clientId,
      validated.params.redirectUri,
      csrfNonce,
      Date.now(),
    );

    res
      .status(200)
      .type("html")
      .send(
        renderAuthorizeHtml({
          client: validated.client,
          params: validated.params,
          csrfToken,
          signedInUsername: signedInUser?.username || undefined,
        }),
      );
  });

  // POST /authorize processes approval/denial and redirects back with an auth code
  router.post(
    "/authorize",
    oauthAuthorizeSubmitRateLimiter,
    async (req, res) => {
      res.setHeader("Cache-Control", "no-store");

      if (!isSameOriginAuthorizePost(req)) {
        res
          .status(403)
          .json(
            new AccessDeniedError(
              "Cross-origin authorization submission is not allowed",
            ).toResponseObject(),
          );
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const expectedResource = getMcpResourceUrl(resolveRequestBaseUrl(req));
      const validated = await validateAuthorizeRequest(body, expectedResource);

      if (!validated.ok) {
        if ("redirectError" in validated) {
          const target = buildAuthorizeErrorRedirect(
            validated.redirectError.redirectUri,
            validated.redirectError.error,
            validated.redirectError.state,
          );
          res.redirect(302, target);
          return;
        }
        res.status(400).json(validated.directError.toResponseObject());
        return;
      }

      const { client, params } = validated;
      const cookieToken = req.cookies?.[config.cookieName];
      const rawCsrfNonce = req.cookies?.[OAUTH_CSRF_COOKIE_NAME];
      const csrfNonce =
        typeof rawCsrfNonce === "string" ? rawCsrfNonce : undefined;
      const csrfToken =
        typeof body.csrf_token === "string" ? body.csrf_token : "";

      if (
        !verifyAuthorizeCsrfToken(
          csrfToken,
          client.clientId,
          params.redirectUri,
          csrfNonce,
        )
      ) {
        const signedInFromCookie =
          typeof cookieToken === "string" && cookieToken.length > 0
            ? await findUserBySecureId(cookieToken)
            : null;
        const freshNonce = ensureAuthorizeCsrfNonce(req, res);
        const freshCsrf = createAuthorizeCsrfToken(
          client.clientId,
          params.redirectUri,
          freshNonce,
          Date.now(),
        );
        res
          .status(400)
          .type("html")
          .send(
            renderAuthorizeHtml({
              client,
              params,
              csrfToken: freshCsrf,
              signedInUsername: signedInFromCookie?.username || undefined,
              errorMessage: "Authorization session expired. Please try again.",
            }),
          );
        return;
      }

      if (body.action === "deny") {
        const target = buildAuthorizeErrorRedirect(
          params.redirectUri,
          new AccessDeniedError("User denied authorization request"),
          params.state,
        );
        res.redirect(302, target);
        return;
      }

      const submittedSecretId =
        typeof body.secret_id === "string" ? body.secret_id.trim() : "";

      let authorizedUser = null;
      if (submittedSecretId) {
        authorizedUser = await findUserBySecureId(submittedSecretId);
        if (!authorizedUser) {
          const signedInFromCookie =
            typeof cookieToken === "string" && cookieToken.length > 0
              ? await findUserBySecureId(cookieToken)
              : null;
          const freshCsrf = createAuthorizeCsrfToken(
            client.clientId,
            params.redirectUri,
            csrfNonce!,
            Date.now(),
          );
          res
            .status(401)
            .type("html")
            .send(
              renderAuthorizeHtml({
                client,
                params,
                csrfToken: freshCsrf,
                signedInUsername: signedInFromCookie?.username || undefined,
                errorMessage:
                  "Invalid Secret ID. Check your Secret ID in Account settings.",
              }),
            );
          return;
        }
        // Persist valid Secret ID in session cookie for future OAuth prompts
        res.cookie(config.cookieName, submittedSecretId, getCookieOptions());
      } else if (typeof cookieToken === "string" && cookieToken.length > 0) {
        authorizedUser = await findUserBySecureId(cookieToken);
      }

      if (!authorizedUser) {
        const freshCsrf = createAuthorizeCsrfToken(
          client.clientId,
          params.redirectUri,
          csrfNonce!,
          Date.now(),
        );
        res
          .status(401)
          .type("html")
          .send(
            renderAuthorizeHtml({
              client,
              params,
              csrfToken: freshCsrf,
              errorMessage: "Please enter your Secret ID to continue.",
            }),
          );
        return;
      }

      const code = await createAuthorizationCode({
        clientId: client.clientId,
        userId: authorizedUser.id,
        redirectUri: params.redirectUri,
        codeChallenge: params.codeChallenge,
        scopes: params.scopes,
        resource: params.resource ?? null,
      });

      const redirectTarget = new URL(params.redirectUri);
      redirectTarget.searchParams.set("code", code);
      if (params.state) {
        redirectTarget.searchParams.set("state", params.state);
      }

      res.redirect(302, redirectTarget.href);
    },
  );

  // POST /token exchanges authorization codes and refresh tokens for Bearer access tokens
  router.post("/token", oauthTokenRateLimiter, async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    try {
      const client = await authenticateOAuthClient(req);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const expectedResource = getMcpResourceUrl(resolveRequestBaseUrl(req));
      const grantType =
        typeof body.grant_type === "string" ? body.grant_type : "";

      if (body.resource !== undefined && typeof body.resource !== "string") {
        throw new InvalidTargetError("Invalid resource indicator");
      }
      const resource =
        typeof body.resource === "string" ? body.resource : undefined;

      if (grantType === "authorization_code") {
        const code = typeof body.code === "string" ? body.code : "";
        if (!code) {
          throw new InvalidRequestError("code is required");
        }
        const codeVerifier =
          typeof body.code_verifier === "string"
            ? body.code_verifier
            : undefined;
        const redirectUri =
          typeof body.redirect_uri === "string" ? body.redirect_uri : undefined;

        const tokens = await exchangeAuthorizationCode({
          clientId: client.clientId,
          code,
          codeVerifier,
          redirectUri,
          resource,
          expectedResource,
        });
        res.status(200).json(tokens);
        return;
      }

      if (grantType === "refresh_token") {
        const refreshToken =
          typeof body.refresh_token === "string" ? body.refresh_token : "";
        if (!refreshToken) {
          throw new InvalidRequestError("refresh_token is required");
        }
        if (body.scope !== undefined && typeof body.scope !== "string") {
          throw new InvalidRequestError("Invalid scope parameter");
        }
        const scope = typeof body.scope === "string" ? body.scope : undefined;

        const tokens = await exchangeRefreshToken({
          clientId: client.clientId,
          refreshToken,
          scope,
          resource,
          expectedResource,
        });
        res.status(200).json(tokens);
        return;
      }

      throw new UnsupportedGrantTypeError(
        "Supported grant types are authorization_code and refresh_token",
      );
    } catch (error) {
      if (error instanceof OAuthError) {
        const status = error instanceof ServerError ? 500 : 400;
        res.status(status).json(error.toResponseObject());
        return;
      }
      res
        .status(500)
        .json(new ServerError("Internal Server Error").toResponseObject());
    }
  });

  // POST /revoke invalidates an access or refresh token for the authenticated client
  router.post("/revoke", oauthRevokeRateLimiter, async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    try {
      const client = await authenticateOAuthClient(req);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const token = typeof body.token === "string" ? body.token : "";
      if (!token) {
        throw new InvalidRequestError("token is required");
      }

      await revokeOAuthToken({ clientId: client.clientId, token });
      res.status(200).json({});
    } catch (error) {
      if (error instanceof OAuthError) {
        const status = error instanceof ServerError ? 500 : 400;
        res.status(status).json(error.toResponseObject());
        return;
      }
      res
        .status(500)
        .json(new ServerError("Internal Server Error").toResponseObject());
    }
  });

  return router;
}
