import type { Request, Response, NextFunction } from "express";
import { logger } from "@zephren/common/lib";
import { isLocalDevOrTestEnv } from "../config/env";

export interface AppError extends Error {
  status?: number;
  statusCode?: number;
}

/**
 * Base HTTP error class with an explicit status code for centralized error handling.
 */
export class HttpError extends Error implements AppError {
  statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.name = new.target.name;
    this.statusCode = statusCode;
  }
}

export class BadRequestError extends HttpError {
  constructor(message: string) {
    super(400, message);
  }
}

export class UnauthorizedError extends HttpError {
  constructor(message: string) {
    super(401, message);
  }
}

export class ForbiddenError extends HttpError {
  constructor(message: string) {
    super(403, message);
  }
}

export class NotFoundError extends HttpError {
  constructor(message: string) {
    super(404, message);
  }
}

export class ConflictError extends HttpError {
  constructor(message: string) {
    super(409, message);
  }
}

export function errorHandler(
  err: AppError,
  _req: Request,
  res: Response,
  _next: NextFunction,
) {
  const statusCode = err.statusCode || err.status || 500;
  // Fail closed: only expose stack traces and raw 5xx messages in explicit dev/test modes
  const exposeDebugDetails = isLocalDevOrTestEnv();

  if (statusCode >= 500) {
    logger.error(err);
  }

  const isUnexpectedServerError =
    statusCode >= 500 && !(err instanceof HttpError);
  const errorMessage =
    isUnexpectedServerError && !exposeDebugDetails
      ? "Internal server error"
      : err.message || "Internal server error";

  res.status(statusCode).json({
    success: false,
    error: errorMessage,
    ...(exposeDebugDetails ? { stack: err.stack } : {}),
  });
}

/**
 * Handles known HttpError instances directly on the response so route handlers
 * work both inside Express and when invoked directly in unit tests, forwarding
 * unexpected errors to Express errorHandler.
 */
export function forwardRouteError(
  err: unknown,
  res: Response,
  next: NextFunction,
): void {
  if (err instanceof HttpError) {
    errorHandler(err, res.req, res, next);
    return;
  }
  next(err);
}
