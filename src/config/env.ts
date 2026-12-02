import path from "node:path";
import type { CookieOptions } from "express";
import { isElectron } from "@common/lib/electron";

if (!process.env.COOKIE_SECRET) {
  throw new Error("COOKIE_SECRET is not defined");
}

if (!process.env.RELATIVE_DB_PATH) {
  throw new Error("RELATIVE_DB_PATH is not defined");
}

const isTestEnv = process.env.ENVIRONMENT === "test";

// Require Clerk credentials on startup in web mode (fail fast);
// Electron and automated tests run without them. Local environment
// should also expect credentials
if (!isElectron() && !isTestEnv) {
  if (!process.env.CLERK_PUBLISHABLE_KEY?.trim()) {
    throw new Error("CLERK_PUBLISHABLE_KEY is not defined");
  }
  if (!process.env.CLERK_SECRET_KEY?.trim()) {
    throw new Error("CLERK_SECRET_KEY is not defined");
  }
}

const FALSEY_PROXY_VALUES = new Set(["false", "off", "0", "no"]);
const WILDCARD_PROXY_VALUES = new Set(["true", "yes", "*"]);
const EXPLICIT_LOCAL_ENVIRONMENTS = new Set(["development", "test"]);

/**
 * Validates and normalizes PUBLIC_URL as a plain http/https origin without path, credentials, query, or hash.
 */
function parsePublicUrl(raw?: string): string | undefined {
  const trimmed = raw?.trim();
  if (!trimmed) {
    return undefined;
  }

  const parsed = new URL(trimmed);
  if (
    (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
    parsed.username ||
    parsed.password ||
    (parsed.pathname && parsed.pathname !== "/") ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error(
      "PUBLIC_URL must be a plain http/https origin without credentials, path, query, or hash",
    );
  }

  return parsed.origin;
}

export const config = {
  port: Number(process.env.PORT),
  // Number of backend worker instances spawned by the load balancer (1 in Electron, defaults to 2 otherwise)
  backendInstances: isElectron()
    ? 1
    : Math.max(1, Number(process.env.BACKEND_INSTANCES) || 2),
  environment: process.env.ENVIRONMENT,
  dbPath: path.resolve(process.cwd(), process.env.RELATIVE_DB_PATH),
  cookieName: "secureId",
  clerkSessionCookieName: "clerkSession",
  cookieSecret: process.env.COOKIE_SECRET,
  clerkPublishableKey: process.env.CLERK_PUBLISHABLE_KEY?.trim() || undefined,
  clerkSecretKey: process.env.CLERK_SECRET_KEY?.trim() || undefined,
  corsOrigin: process.env.CORS_ORIGIN || undefined,
  // Optional canonical origin override for MCP OAuth 2.1 metadata and WWW-Authenticate challenges.
  // When unset, resolveRequestBaseUrl() derives it from req.protocol and validated Host (using Express
  // trust proxy when TRUST_PROXY is configured); recommended in production behind reverse proxies.
  publicUrl: parsePublicUrl(process.env.PUBLIC_URL),
  uiDistPath: process.env.UI_DIST_PATH
    ? path.resolve(process.cwd(), process.env.UI_DIST_PATH)
    : undefined,
};

/**
 * Returns true only when ENVIRONMENT explicitly indicates local development or automated tests.
 * Fails closed when ENVIRONMENT is unset, "production", or any unrecognized value.
 */
export function isLocalDevOrTestEnv(): boolean {
  return (
    typeof config.environment === "string" &&
    EXPLICIT_LOCAL_ENVIRONMENTS.has(config.environment.trim())
  );
}

/**
 * Returns true when Clerk authentication is enabled (non-Electron mode with both Clerk keys configured).
 */
export function isClerkEnabled(): boolean {
  return Boolean(
    !isElectron() && config.clerkPublishableKey && config.clerkSecretKey,
  );
}

/**
 * Resolves Express's `trust proxy` setting from `TRUST_PROXY`.
 * Always disabled in Electron and direct deployments (when unset) so clients cannot spoof X-Forwarded-For.
 * Accepts explicit proxy IPs, CIDRs, Express subnet names (e.g. `loopback`), or a positive hop count.
 */
export function getTrustProxy(): boolean | number | string[] {
  if (isElectron()) {
    return false;
  }

  const raw = process.env.TRUST_PROXY?.trim();
  if (!raw || FALSEY_PROXY_VALUES.has(raw.toLowerCase())) {
    return false;
  }

  // Reject blanket trust values that allow arbitrary X-Forwarded-For spoofing
  if (WILDCARD_PROXY_VALUES.has(raw.toLowerCase())) {
    throw new Error(
      "TRUST_PROXY cannot be 'true' or '*'; specify explicit proxy IPs, CIDRs, subnet names (e.g. 'loopback'), or a positive hop count",
    );
  }

  if (/^\d+$/.test(raw)) {
    const hops = Number(raw);
    return hops >= 1 ? hops : false;
  }

  const entries = raw
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);

  return entries.length > 0 ? entries : false;
}

/**
 * Returns the network interface host the HTTP server should bind to.
 * Binds strictly to IPv4 loopback in Electron so local data is never exposed on LAN/Wi-Fi.
 */
export function getBindHost(): string | undefined {
  return isElectron() ? "127.0.0.1" : undefined;
}

export function getCookieOptions(): CookieOptions {
  // Electron serves the UI and API over plain HTTP on localhost, so cookies cannot require HTTPS
  const runningInElectron = isElectron();

  return {
    httpOnly: true,
    secure: !runningInElectron,
    sameSite: runningInElectron ? "lax" : "none",
    path: "/",
    // 30 days expiration
    maxAge: 30 * 24 * 60 * 60 * 1000,
  };
}
