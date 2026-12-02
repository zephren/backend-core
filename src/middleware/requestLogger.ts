import type { Request, Response, NextFunction } from "express";
import { logger } from "@zephren/common/lib";

/**
 * Express middleware that logs a trace entry (`<METHOD> <path> <statusCode>`)
 * whenever an endpoint is hit and its response status code is sent.
 * Skips background `/health` checks and CORS `OPTIONS` preflight requests.
 */
export function requestLogger(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const endpointPath = (req.originalUrl || req.url || req.path).split("?")[0];

  // Skip CORS preflight requests and periodic load-balancer health checks
  if (req.method === "OPTIONS" || endpointPath === "/health") {
    next();
    return;
  }

  let logged = false;

  const logRequest = (statusCode: number) => {
    if (logged) {
      return;
    }
    logged = true;
    logger.info(`${req.method} ${endpointPath} ${statusCode}`);
  };

  // Intercept writeHead so streaming endpoints (such as SSE /api/events) log as soon as headers are flushed
  const originalWriteHead = res.writeHead;
  res.writeHead = function (statusCode: number, ...args: any[]) {
    logRequest(typeof statusCode === "number" ? statusCode : res.statusCode);
    return (originalWriteHead as any).apply(this, [statusCode, ...args]);
  };

  // Fallback listener in case a response finishes without calling writeHead directly
  res.on("finish", () => {
    logRequest(res.statusCode);
  });

  next();
}
