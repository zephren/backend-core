import type { NextFunction, Request, Response } from "express";
import { resolveRequestBaseUrl } from "../lib/origin";
import { mcpService } from "../services/mcpService";

/**
 * Returns MCP server metadata, tool JSON schemas, OAuth 2.1 discovery endpoints,
 * and entity template schemas for ui-docs.
 * Relies on mcpService's cached introspection manifest so requests do not spin up
 * ephemeral McpServer/Client pairs per hit.
 */
export async function handleGetMcpDocs(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const baseUrl = resolveRequestBaseUrl(req);
    const manifest = await mcpService.introspectManifest(baseUrl);
    res.status(200).json({
      success: true,
      ...manifest,
    });
  } catch (error) {
    next(error);
  }
}
