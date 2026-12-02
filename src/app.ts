import fs from "node:fs";
import path from "node:path";
import express, { Router, type Express } from "express";
import cors from "cors";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import { clerkMiddleware } from "@clerk/express";
import { ELECTRON_BOOTSTRAP_HEADER, isElectron } from "@common/lib/electron";
import { logger } from "@logger";
import { config, getTrustProxy, isClerkEnabled } from "./config/env";
import { errorHandler } from "./middleware/errorHandler";
import { requestLogger } from "./middleware/requestLogger";
import { bearerAuthMiddleware, mcpAuthFailureGuard } from "./middleware/auth";
import { csrfProtectionMiddleware } from "./middleware/csrf";
import { getConfiguredAllowedOrigins, isAllowedOrigin } from "./lib/origin";
import { createRateLimiter } from "./middleware/rateLimit";
import { handleMcpMethodNotAllowed, mcpService } from "./services/mcpService";
import { addBaseRoutes, createOAuthRouter } from "./routes";

const mcpRateLimiter = createRateLimiter({
  name: "mcp:general",
  windowMs: 60 * 1000,
  max: 120,
  message: "Too many MCP requests, please try again later.",
});

/**
 * Creates and configures the Express application with security middleware,
 * CORS credentials support, and API routing.
 */
export function createApp(apiRouter?: any): Express {
  const app = express();

  // Only trust proxy forwarding headers from explicitly configured proxy hops/CIDRs (disabled in Electron/direct mode)
  app.set("trust proxy", getTrustProxy());

  // Warn in non-Electron production if PUBLIC_URL is unset so operators pin canonical OAuth/origin metadata
  if (
    config.environment === "production" &&
    !isElectron() &&
    !config.publicUrl
  ) {
    logger.warn(
      "PUBLIC_URL is not set in production; OAuth metadata and origin checks will fall back to validated Host headers",
    );
  }

  const hasUiDist = Boolean(
    config.uiDistPath && fs.existsSync(config.uiDistPath),
  );
  const connectSources = Array.from(
    new Set([
      "'self'",
      ...(config.publicUrl ? [config.publicUrl] : []),
      ...getConfiguredAllowedOrigins(),
    ]),
  );

  // Security headers with Content-Security-Policy enabled (SPA-aware when UI_DIST_PATH is served, strict otherwise)
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: hasUiDist
          ? {
              "default-src": ["'self'"],
              "script-src": ["'self'"],
              "style-src": [
                "'self'",
                "'unsafe-inline'",
                "https://fonts.googleapis.com",
              ],
              "font-src": ["'self'", "https://fonts.gstatic.com", "data:"],
              "img-src": ["'self'", "data:", "blob:"],
              "connect-src": connectSources,
              "object-src": ["'none'"],
              "base-uri": ["'self'"],
              "frame-ancestors": ["'none'"],
            }
          : {
              "default-src": ["'none'"],
              "object-src": ["'none'"],
              "base-uri": ["'none'"],
              "form-action": ["'none'"],
              "frame-ancestors": ["'none'"],
            },
      },
      crossOriginResourcePolicy: { policy: "cross-origin" },
      crossOriginEmbedderPolicy: false,
    }),
  );

  // CORS configuration enabling cookies and credential sharing for explicitly trusted origins
  app.use(
    cors((req, callback) => {
      callback(null, {
        origin: (origin, originCallback) => {
          // Allow requests without an Origin header (e.g. mobile apps, curl, server-to-server)
          if (origin === undefined) {
            return originCallback(null, true);
          }

          if (isAllowedOrigin(origin, req)) {
            return originCallback(null, true);
          }

          // Omit CORS headers for untrusted origins without throwing a 500; CSRF middleware handles 403s
          return originCallback(null, false);
        },
        credentials: true, // Required for the browser to send/receive cookies
        methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allowedHeaders: [
          "Accept",
          "Content-Type",
          "Authorization",
          "X-User-Id",
          "X-Identifier",
          "X-Requested-With",
          ELECTRON_BOOTSTRAP_HEADER,
          "Mcp-Session-Id",
          "MCP-Protocol-Version",
          // Sent automatically by fetch-based SSE clients (eventsource-client) when reconnecting
          "Last-Event-ID",
        ],
        // Cache CORS preflight responses so cross-origin POST requests avoid repeating OPTIONS every 5s
        maxAge: 86400,
      });
    }),
  );

  // Cookie parser with optional secret for signed cookies
  app.use(cookieParser(config.cookieSecret));

  // Attach Clerk request authentication parser in web mode so getAuth(req) can verify Bearer tokens
  if (isClerkEnabled()) {
    app.use(
      clerkMiddleware({
        publishableKey: config.clerkPublishableKey,
        secretKey: config.clerkSecretKey,
      }),
    );
  }

  // Trace incoming endpoint requests and their response status codes
  app.use(requestLogger);

  // JSON body parser for API and MCP requests (urlencoded is scoped strictly to OAuth routes)
  app.use(express.json({ limit: "2mb" }));

  // Root health check endpoint
  app.get("/health", (_req, res) => {
    res.status(200).json({ status: "ok", timestamp: new Date().toISOString() });
  });

  // OAuth 2.1 metadata, authorization UI, token exchange, and revocation endpoints for MCP
  app.use(createOAuthRouter());

  // Stateless Streamable HTTP MCP endpoint authenticated via OAuth token or Bearer secret ID
  app.post(
    "/mcp",
    mcpAuthFailureGuard,
    mcpRateLimiter,
    bearerAuthMiddleware,
    (req, res, next) => {
      void mcpService.handleMcpRequest(req, res, next);
    },
  );
  app.get("/mcp", handleMcpMethodNotAllowed);
  app.delete("/mcp", handleMcpMethodNotAllowed);

  // Mount API router with CSRF origin and non-simple header verification
  const router =
    apiRouter ??
    (() => {
      const r = Router();
      addBaseRoutes(r);
      return r;
    })();
  app.use("/api", csrfProtectionMiddleware, router);

  // Serve built ui-app static assets and SPA fallback when UI_DIST_PATH is configured (e.g. in Electron standalone mode)
  if (config.uiDistPath && fs.existsSync(config.uiDistPath)) {
    app.use(express.static(config.uiDistPath));

    app.use((req, res, next) => {
      if (
        req.method === "GET" &&
        !req.path.startsWith("/api") &&
        !req.path.startsWith("/mcp") &&
        !req.path.startsWith("/.well-known") &&
        !req.path.startsWith("/authorize") &&
        !req.path.startsWith("/token") &&
        !req.path.startsWith("/revoke")
      ) {
        res.sendFile(path.join(config.uiDistPath!, "index.html"));
        return;
      }
      next();
    });
  }

  // 404 Handler for undefined routes
  app.use((req, res) => {
    res.status(404).json({
      success: false,
      error: `Route not found: ${req.method} ${req.path}`,
    });
  });

  // Global centralized error handling middleware
  app.use(errorHandler);

  return app;
}
