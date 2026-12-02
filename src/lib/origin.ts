import type { Request } from "express";
import { config, isLocalDevOrTestEnv } from "../config/env";

/**
 * Parses configured CORS_ORIGIN entries into normalized origin strings.
 * Ignores wildcard "*" entries since credentialed CORS requires explicit origins.
 */
export function getConfiguredAllowedOrigins(): string[] {
  if (!config.corsOrigin) {
    return [];
  }
  return config.corsOrigin
    .split(",")
    .map((entry) => entry.trim().replace(/\/+$/, ""))
    .filter((entry) => Boolean(entry) && entry !== "*");
}

/**
 * Checks whether an origin matches local development localhost / 127.0.0.1 / *.localhost patterns.
 */
export function isLocalDevOrigin(origin: string): boolean {
  return (
    /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin) ||
    /^https?:\/\/[a-z0-9-]+\.localhost(:\d+)?$/.test(origin)
  );
}

/**
 * Returns true only when localhost origins should be automatically permitted:
 * explicit local development/test modes.
 * Fails closed when ENVIRONMENT is unset, "production", or any unrecognized value
 * (including Electron production runs, which rely on same-origin and explicit CORS_ORIGIN).
 */
export function areLocalOriginsAllowed(): boolean {
  return isLocalDevOrTestEnv();
}

/**
 * Resolves and validates the backend request's own origin (scheme + host) for same-origin
 * comparisons and metadata URL generation, rejecting malformed or userinfo-bearing Host headers.
 */
export function getSelfRequestOrigin(req: Request): string | null {
  const rawHost = req.get("host")?.trim();
  if (!rawHost || /[\s/@?#\\]/.test(rawHost)) {
    return null;
  }

  try {
    const protocol = req.protocol === "https" ? "https" : "http";
    const parsed = new URL(`${protocol}://${rawHost}`);
    if (
      !parsed.hostname ||
      parsed.username ||
      parsed.password ||
      parsed.pathname !== "/" ||
      parsed.search ||
      parsed.hash
    ) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

/**
 * Resolves the canonical public origin for metadata URLs and WWW-Authenticate challenges.
 * Prefers configured PUBLIC_URL and otherwise validates the incoming Host header.
 */
export function resolveRequestBaseUrl(req: Request): string {
  if (config.publicUrl) {
    return config.publicUrl;
  }
  return getSelfRequestOrigin(req) || `http://localhost:${config.port || 3000}`;
}

/**
 * Checks whether an Origin header is permitted for CORS and cookie-authenticated API mutations.
 */
export function isAllowedOrigin(origin: string, req?: Request): boolean {
  const normalizedOrigin = origin.trim().replace(/\/+$/, "");
  if (!normalizedOrigin || normalizedOrigin === "null") {
    return false;
  }

  if (req) {
    const selfOrigin = getSelfRequestOrigin(req);
    if (selfOrigin && normalizedOrigin === selfOrigin) {
      return true;
    }
  }

  if (config.publicUrl && normalizedOrigin === config.publicUrl) {
    return true;
  }

  const allowedOrigins = getConfiguredAllowedOrigins();
  if (allowedOrigins.includes(normalizedOrigin)) {
    return true;
  }

  // Only allow wildcard localhost origins in explicit dev/test modes
  if (areLocalOriginsAllowed() && isLocalDevOrigin(normalizedOrigin)) {
    return true;
  }

  return false;
}
