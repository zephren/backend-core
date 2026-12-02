import type { NextFunction, Request, Response } from "express";
import type { ZodTypeAny } from "zod";

/**
 * Express middleware that validates incoming requests against a Zod schema.
 * The schema explicitly defines expected request properties (e.g. body, query, params).
 * No inference is performed: the schema definition specifies everything.
 * Responds with HTTP 400 Bad Request if validation fails.
 */
export function validate<T extends ZodTypeAny>(schema: T) {
  return (req: Request, res: Response, next: NextFunction) => {
    // Validate request parts directly against the schema
    const parseResult = schema.safeParse(req);

    if (!parseResult.success) {
      // Respond with HTTP 400 and the first validation error issue
      const firstIssue = parseResult.error.issues[0];

      return res.status(400).json({
        success: false,
        error: firstIssue?.message ?? "Validation failed",
        details: parseResult.error.issues,
      });
    }

    // Assign validated and sanitized values back to the request
    if (parseResult.data && typeof parseResult.data === "object") {
      if ("body" in parseResult.data) {
        req.body = parseResult.data.body;
      }

      if (
        "query" in parseResult.data &&
        typeof parseResult.data.query === "object" &&
        parseResult.data.query !== null
      ) {
        try {
          req.query = parseResult.data.query as any;
        } catch {
          Object.assign(req.query, parseResult.data.query);
        }
      }

      if (
        "params" in parseResult.data &&
        typeof parseResult.data.params === "object" &&
        parseResult.data.params !== null
      ) {
        try {
          req.params = parseResult.data.params as any;
        } catch {
          Object.assign(req.params, parseResult.data.params);
        }
      }
    }

    next();
  };
}
