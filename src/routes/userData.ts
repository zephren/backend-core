import { type Request, type Response, type NextFunction } from "express";
import { userDataService } from "../services/userDataService";

/**
 * GET /api/user/data
 * Fetches user-level preferences and workspaces for the authenticated user.
 * Workspace entities are fetched per workspace via GET /api/workspaces/:workspaceId/entities.
 */
export async function handleGetUserData(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const userId = req.user!.id;
    const record = await userDataService.findUserData(userId);

    // Return user info omitting sensitive credentials/hashes (secureId) to align with /api/auth/me
    const basePayload = {
      success: true,
      user: {
        id: req.user!.id,
        username: req.user!.username,
      },
      data: record?.data,
      updatedAt: record?.updatedAt ?? req.user!.updatedAt,
    };

    const finalPayload = await userDataService.enrichResponse(
      userId,
      basePayload,
    );

    res.status(200).json(finalPayload);
  } catch (error) {
    next(error);
  }
}
