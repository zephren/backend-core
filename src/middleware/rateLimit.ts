import type { NextFunction, Request, RequestHandler, Response } from "express";
import {
  getDataSource,
  isDbInitialized,
  RateLimitEntry as RateLimitEntryEntity,
} from "../db";

const DEFAULT_MAX_STORE_ENTRIES = 10_000;
const PRUNE_CHECK_INTERVAL = 256;

export interface RateLimitOptions {
  /** Optional stable identifier used to share counters across backend instances via SQLite. */
  name?: string;
  /** Time window duration in milliseconds. */
  windowMs: number;
  /** Maximum number of allowed requests per key within a window. */
  max: number;
  /** Error message included in 429 Too Many Requests responses. */
  message: string;
  /** Optional key extractor; defaults to the normalized client IP address. */
  keyGenerator?: (req: Request) => string;
  /** Optional custom JSON body formatter for 429 responses. */
  formatError?: (message: string) => Record<string, unknown>;
  /** Optional cap on in-memory store entries (defaults to 10,000). */
  maxEntries?: number;
}

interface RateLimitState {
  count: number;
  resetAt: number;
}

export interface DeferredRateLimiter {
  /** Middleware that blocks requests whose recorded counter has already reached `max`. */
  guard: RequestHandler;
  /** Increments the rate-limit counter for the request's key (e.g. after an auth failure). */
  record: (req: Request) => Promise<void>;
}

/**
 * Extracts and normalizes the client IP address from the Express request
 * (respecting `trust proxy` configuration on the Express app).
 */
export function getClientIp(req: Request): string {
  const rawIp = req.ip || req.socket?.remoteAddress || "unknown";
  // Normalize IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) so IPv4 and IPv6 loopback share a bucket
  return rawIp.startsWith("::ffff:") ? rawIp.slice(7) : rawIp;
}

/**
 * Removes expired entries from an in-memory store. When `evictUnblocked` is true and the store
 * is still at capacity, evicts only unblocked entries (`count <= max`) so attackers cannot
 * flood unique keys to clear active blocks.
 */
function pruneMemoryStore(
  store: Map<string, RateLimitState>,
  now: number,
  max: number,
  maxEntries: number,
  evictUnblocked: boolean,
): void {
  for (const [entryKey, entry] of store) {
    if (entry.resetAt <= now) {
      store.delete(entryKey);
    }
  }

  if (!evictUnblocked || store.size < maxEntries) {
    return;
  }

  for (const [entryKey, entry] of store) {
    if (store.size < maxEntries) {
      break;
    }
    // Preserve active blocks so unique-key flooding cannot unban rate-limited clients
    if (entry.count <= max) {
      store.delete(entryKey);
    }
  }
}

function applyRateLimitHeaders(
  res: Response,
  max: number,
  count: number,
  resetAt: number,
): void {
  const remaining = Math.max(0, max - count);
  const resetEpochSeconds = Math.ceil(resetAt / 1000);
  res.setHeader("X-RateLimit-Limit", String(max));
  res.setHeader("X-RateLimit-Remaining", String(remaining));
  res.setHeader("X-RateLimit-Reset", String(resetEpochSeconds));
}

function sendRateLimitExceeded(
  res: Response,
  formatError: (message: string) => Record<string, unknown>,
  message: string,
  resetAt: number,
  now: number,
): void {
  const retryAfterSeconds = Math.max(1, Math.ceil((resetAt - now) / 1000));
  res.setHeader("Retry-After", String(retryAfterSeconds));
  res.status(429).json(formatError(message));
}

/**
 * Builds an internal storage adapter backed by SQLite (when `name` is provided and DB is ready)
 * for cross-instance enforcement, falling back to a hardened per-app in-memory store.
 */
function createRateLimitStore(options: RateLimitOptions) {
  const {
    name,
    windowMs,
    max,
    keyGenerator = getClientIp,
    maxEntries = DEFAULT_MAX_STORE_ENTRIES,
  } = options;

  const storesByApp = new WeakMap<object, Map<string, RateLimitState>>();
  const fallbackStore = new Map<string, RateLimitState>();
  let opCount = 0;

  const canUseSharedDb = (): boolean => {
    if (!name || !isDbInitialized()) {
      return false;
    }
    return getDataSource().hasMetadata(RateLimitEntryEntity);
  };

  const getMemoryStore = (req: Request): Map<string, RateLimitState> => {
    const appInstance = req.app as object | undefined;
    if (!appInstance) {
      return fallbackStore;
    }

    let store = storesByApp.get(appInstance);
    if (!store) {
      store = new Map<string, RateLimitState>();
      storesByApp.set(appInstance, store);
    }
    return store;
  };

  const getScopedKey = (req: Request): string => {
    const key = keyGenerator(req);
    return name ? `${name}:${key}` : key;
  };

  const peek = async (
    req: Request,
    now: number,
  ): Promise<RateLimitState | null> => {
    if (canUseSharedDb()) {
      const scopedKey = getScopedKey(req);
      const rows = (await getDataSource().query(
        "SELECT count, reset_at AS resetAt FROM rate_limit_entries WHERE key = ?",
        [scopedKey],
      )) as Array<{ count: number; resetAt: number }>;

      const row = rows[0];
      if (!row || Number(row.resetAt) <= now) {
        return null;
      }
      return { count: Number(row.count), resetAt: Number(row.resetAt) };
    }

    const store = getMemoryStore(req);
    const entry = store.get(keyGenerator(req));
    if (!entry || entry.resetAt <= now) {
      return null;
    }
    return entry;
  };

  const increment = async (
    req: Request,
    now: number,
  ): Promise<RateLimitState> => {
    opCount += 1;

    if (canUseSharedDb()) {
      const ds = getDataSource();
      const scopedKey = getScopedKey(req);
      const nextResetAt = now + windowMs;

      if (opCount % PRUNE_CHECK_INTERVAL === 0) {
        // Delete only expired rows so active rate-limit blocks are never evicted early
        await ds.query("DELETE FROM rate_limit_entries WHERE reset_at <= ?", [
          now,
        ]);
      }

      const rows = (await ds.query(
        `INSERT INTO rate_limit_entries (key, count, reset_at)
         VALUES (?, 1, ?)
         ON CONFLICT(key) DO UPDATE SET
           count = CASE
             WHEN rate_limit_entries.reset_at <= ? THEN 1
             ELSE rate_limit_entries.count + 1
           END,
           reset_at = CASE
             WHEN rate_limit_entries.reset_at <= ? THEN ?
             ELSE rate_limit_entries.reset_at
           END
         RETURNING count, reset_at AS resetAt`,
        [scopedKey, nextResetAt, now, now, nextResetAt],
      )) as Array<{ count: number; resetAt: number }>;

      const row = rows[0];
      return {
        count: Number(row?.count ?? 1),
        resetAt: Number(row?.resetAt ?? nextResetAt),
      };
    }

    const store = getMemoryStore(req);
    const key = keyGenerator(req);
    let entry = store.get(key);
    const isNewKey = !entry || entry.resetAt <= now;

    if (isNewKey && store.size >= maxEntries) {
      pruneMemoryStore(store, now, max, maxEntries, true);
      entry = store.get(key);
    } else if (
      store.size > Math.min(1000, maxEntries) &&
      opCount % PRUNE_CHECK_INTERVAL === 0
    ) {
      pruneMemoryStore(store, now, max, maxEntries, false);
    }

    if (!entry || entry.resetAt <= now) {
      // Fail closed if the store is full of active blocks rather than evicting existing bans
      if (!entry && store.size >= maxEntries) {
        return { count: max + 1, resetAt: now + windowMs };
      }

      entry = {
        count: 1,
        resetAt: now + windowMs,
      };
      store.set(key, entry);
    } else {
      entry.count += 1;
    }

    return entry;
  };

  return { peek, increment };
}

/**
 * Creates a fixed-window rate-limiting middleware.
 * Uses the shared SQLite `rate_limit_entries` table when `name` is provided and the DB is
 * initialized (enforcing unified quotas across backend worker instances), and falls back to
 * an isolated per-Express-app in-memory store otherwise.
 */
export function createRateLimiter(options: RateLimitOptions): RequestHandler {
  const {
    max,
    message,
    formatError = (errorMessage: string) => ({
      success: false,
      error: errorMessage,
    }),
  } = options;

  const store = createRateLimitStore(options);

  return async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    // Never count CORS preflight checks against request quotas
    if (req.method === "OPTIONS") {
      next();
      return;
    }

    try {
      const now = Date.now();
      const entry = await store.increment(req, now);
      applyRateLimitHeaders(res, max, entry.count, entry.resetAt);

      if (entry.count > max) {
        sendRateLimitExceeded(res, formatError, message, entry.resetAt, now);
        return;
      }

      next();
    } catch (error) {
      next(error);
    }
  };
}

/**
 * Creates a two-phase rate limiter whose `guard` middleware checks existing failure counts
 * before expensive auth/DB work runs, while `record(req)` increments the counter only when
 * a failure actually occurs (e.g. invalid Bearer credentials).
 */
export function createDeferredRateLimiter(
  options: RateLimitOptions,
): DeferredRateLimiter {
  const {
    max,
    message,
    formatError = (errorMessage: string) => ({
      success: false,
      error: errorMessage,
    }),
  } = options;

  const store = createRateLimitStore(options);

  const guard: RequestHandler = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    if (req.method === "OPTIONS") {
      next();
      return;
    }

    try {
      const now = Date.now();
      const entry = await store.peek(req, now);
      if (entry && entry.count >= max) {
        applyRateLimitHeaders(res, max, entry.count, entry.resetAt);
        sendRateLimitExceeded(res, formatError, message, entry.resetAt, now);
        return;
      }

      next();
    } catch (error) {
      next(error);
    }
  };

  const record = async (req: Request): Promise<void> => {
    await store.increment(req, Date.now());
  };

  return { guard, record };
}
