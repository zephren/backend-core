import type { Router } from "express";
import {
  authenticateSchema,
  generateSecureIdSchema,
  handleCreateAccount,
  handleLinkClerk,
  handleLocalSession,
  handleLogout,
  handleAuthenticate,
  handleMe,
  handleGenerateSecureId,
  handleUpdateUsername,
  updateUsernameSchema,
} from "./auth";
import { authMiddleware } from "../middleware/auth";
import { createRateLimiter, getClientIp } from "../middleware/rateLimit";
import { validate } from "../middleware/validate";
import { handleGetUserData } from "./userData";
import { handleEvents } from "./events";
import { handleGetMcpDocs } from "./docs";
import {
  createOAuthClientSchema,
  deleteOAuthClientSchema,
  handleCreateOAuthClient,
  handleDeleteOAuthClient,
  handleListOAuthClients,
  handleUpdateOAuthClient,
  updateOAuthClientSchema,
} from "./oauthClients";

const AUTH_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;

// Baseline rate limiter across all /api/auth/* endpoints to prevent endpoint flooding
const authGeneralRateLimiter = createRateLimiter({
  name: "auth:general",
  windowMs: AUTH_RATE_LIMIT_WINDOW_MS,
  max: 60,
  message: "Too many authentication requests, please try again later.",
});

// Strict rate limiters for unauthenticated account creation, login, and desktop bootstrap endpoints
const createAccountRateLimiter = createRateLimiter({
  name: "auth:create",
  windowMs: AUTH_RATE_LIMIT_WINDOW_MS,
  max: 10,
  message: "Too many account creation attempts, please try again later.",
});

const authenticateRateLimiter = createRateLimiter({
  name: "auth:authenticate",
  windowMs: AUTH_RATE_LIMIT_WINDOW_MS,
  max: 15,
  message: "Too many authentication attempts, please try again later.",
});

const localSessionRateLimiter = createRateLimiter({
  name: "auth:local-session",
  windowMs: AUTH_RATE_LIMIT_WINDOW_MS,
  max: 20,
  message: "Too many local session requests, please try again later.",
});

// Per-user rate limiter for OAuth 2.1 client registration and management
const oauthClientsRateLimiter = createRateLimiter({
  name: "auth:oauth-clients",
  windowMs: AUTH_RATE_LIMIT_WINDOW_MS,
  max: 30,
  message: "Too many OAuth client requests, please try again later.",
  keyGenerator: (req) =>
    req.user?.id ? `user:${req.user.id}` : getClientIp(req),
});

export function addBaseRoutes(router: Router) {
  // Authentication endpoints
  router.use("/auth", authGeneralRateLimiter);
  router.post("/auth/create", createAccountRateLimiter, handleCreateAccount);
  router.post(
    "/auth/local-session",
    localSessionRateLimiter,
    handleLocalSession,
  );
  router.get("/auth/me", authMiddleware, handleMe);
  router.post("/auth/link-clerk", handleLinkClerk);
  router.post("/auth/logout", handleLogout);
  router.post(
    "/auth/authenticate",
    authenticateRateLimiter,
    validate(authenticateSchema),
    handleAuthenticate,
  );
  router.post(
    "/auth/generate-id",
    authMiddleware,
    validate(generateSecureIdSchema),
    handleGenerateSecureId,
  );
  router.post(
    "/auth/username",
    authMiddleware,
    validate(updateUsernameSchema),
    handleUpdateUsername,
  );

  // Registered OAuth 2.1 client management endpoints
  router.use("/auth/oauth-clients", authMiddleware, oauthClientsRateLimiter);
  router.get("/auth/oauth-clients", handleListOAuthClients);
  router.post(
    "/auth/oauth-clients",
    validate(createOAuthClientSchema),
    handleCreateOAuthClient,
  );
  router.put(
    "/auth/oauth-clients/:clientId",
    validate(updateOAuthClientSchema),
    handleUpdateOAuthClient,
  );
  router.delete(
    "/auth/oauth-clients/:clientId",
    validate(deleteOAuthClientSchema),
    handleDeleteOAuthClient,
  );

  // User data endpoints
  router.get("/user/data", authMiddleware, handleGetUserData);

  // Server-Sent Events endpoint
  router.get("/events", authMiddleware, handleEvents);

  // Public documentation discovery endpoints
  router.get("/docs/mcp", handleGetMcpDocs);
}

export * from "./auth";
export * from "./userData";
export * from "./events";
export * from "./oauthClients";
export * from "./oauth";
export * from "./docs";
