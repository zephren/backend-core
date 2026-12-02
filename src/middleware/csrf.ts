import type { NextFunction, Request, Response } from "express";
import { isAllowedOrigin } from "../lib/origin";

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const JSON_CONTENT_TYPE_REGEX =
  /^application\/(?:[a-z0-9.+-]+\+)?json(?:\s*;|$)/i;

/**
 * Protects cookie-authenticated mutating /api endpoints against Cross-Site Request Forgery (CSRF).
 *
 * Enforces that any browser-originated mutating request (POST, PUT, PATCH, DELETE):
 * 1. Does not use form navigation or no-cors fetch modes.
 * 2. Comes from an allowed Origin (or Referer when Origin is absent), rejecting "null" or untrusted origins.
 * 3. Includes a CORS-non-simple request indicator (X-Requested-With header or application/json Content-Type)
 *    so simple cross-site HTML forms or no-cors requests cannot bypass preflight checks.
 */
export function csrfProtectionMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  if (!MUTATING_METHODS.has(req.method.toUpperCase())) {
    next();
    return;
  }

  const originHeader =
    typeof req.headers.origin === "string" ? req.headers.origin.trim() : undefined;
  const refererHeader =
    typeof req.headers.referer === "string" ? req.headers.referer.trim() : undefined;
  const secFetchSite =
    typeof req.headers["sec-fetch-site"] === "string"
      ? req.headers["sec-fetch-site"].trim().toLowerCase()
      : undefined;
  const secFetchMode =
    typeof req.headers["sec-fetch-mode"] === "string"
      ? req.headers["sec-fetch-mode"].trim().toLowerCase()
      : undefined;

  // HTML form navigations and no-cors fetches on /api mutations are always invalid/CSRF vectors
  if (secFetchMode === "navigate" || secFetchMode === "no-cors") {
    res.status(403).json({
      success: false,
      error: "Forbidden: invalid request mode for API mutation",
    });
    return;
  }

  if (originHeader !== undefined) {
    if (!isAllowedOrigin(originHeader, req)) {
      res.status(403).json({
        success: false,
        error: "Forbidden: untrusted request origin",
      });
      return;
    }
  } else if (refererHeader !== undefined) {
    let refererOrigin: string | null = null;
    try {
      refererOrigin = new URL(refererHeader).origin;
    } catch {
      refererOrigin = null;
    }

    if (!refererOrigin || !isAllowedOrigin(refererOrigin, req)) {
      res.status(403).json({
        success: false,
        error: "Forbidden: untrusted request referer",
      });
      return;
    }
  } else if (secFetchSite === "cross-site") {
    res.status(403).json({
      success: false,
      error: "Forbidden: cross-site request missing trusted origin",
    });
    return;
  }

  // Require a non-simple header on browser-originated mutations so CORS preflight cannot be bypassed
  const isBrowserRequest =
    originHeader !== undefined ||
    refererHeader !== undefined ||
    secFetchSite !== undefined;

  if (isBrowserRequest) {
    const requestedWith =
      typeof req.headers["x-requested-with"] === "string"
        ? req.headers["x-requested-with"].trim()
        : "";
    const contentType =
      typeof req.headers["content-type"] === "string"
        ? req.headers["content-type"].trim()
        : "";

    if (!requestedWith && !JSON_CONTENT_TYPE_REGEX.test(contentType)) {
      res.status(403).json({
        success: false,
        error:
          "Forbidden: browser API mutations require application/json or X-Requested-With",
      });
      return;
    }
  }

  next();
}
