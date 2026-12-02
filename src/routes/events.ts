import type { Request, Response } from "express";
import { sseService } from "../services/sseService";

/**
 * Handles incoming Server-Sent Events (SSE) connection requests.
 * Express route handler for GET /api/events.
 *
 * @param req - Express request
 * @param res - Express response
 */
export async function handleEvents(req: Request, res: Response): Promise<void> {
  await sseService.handleConnection(req, res);
}
