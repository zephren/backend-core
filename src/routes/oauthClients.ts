import type { Request, Response, NextFunction } from "express";
import { z } from "zod";
import {
  createOAuthClient,
  deleteOAuthClient,
  isValidRegisteredRedirectUri,
  listOAuthClients,
  updateOAuthClient,
} from "../services/oauthClientService";
import { forwardRouteError } from "../middleware/errorHandler";

const redirectUriSchema = z
  .string()
  .trim()
  .url("Each redirect URI must be a valid URL")
  .refine(isValidRegisteredRedirectUri, {
    message:
      "Redirect URIs must use http/https and any trailing path wildcard must include a non-root path prefix (e.g. https://host/r/*)",
  });

const oauthClientPayloadSchema = z.object({
  name: z
    .string({ error: "Application name is required" })
    .trim()
    .min(1, "Application name is required")
    .max(80, "Application name must be 80 characters or fewer"),
  redirectUris: z
    .array(redirectUriSchema, { error: "At least one redirect URI is required" })
    .min(1, "At least one redirect URI is required")
    .max(20, "Maximum of 20 redirect URIs per client"),
});

export const createOAuthClientSchema = z.object({
  body: oauthClientPayloadSchema,
});

export const updateOAuthClientSchema = z.object({
  params: z.object({
    clientId: z.string().trim().min(1, "Client ID is required"),
  }),
  body: oauthClientPayloadSchema,
});

export const deleteOAuthClientSchema = z.object({
  params: z.object({
    clientId: z.string().trim().min(1, "Client ID is required"),
  }),
});

/**
 * GET /api/auth/oauth-clients
 * Returns all OAuth 2.1 clients created by the authenticated user.
 */
export async function handleListOAuthClients(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const clients = await listOAuthClients(req.user!.id);
    res.status(200).json({
      success: true,
      clients,
    });
  } catch (error) {
    forwardRouteError(error, res, next);
  }
}

/**
 * POST /api/auth/oauth-clients
 * Generates a new OAuth client ID and one-time secret for the authenticated user.
 */
export async function handleCreateOAuthClient(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const { name, redirectUris } = req.body as z.infer<
      typeof oauthClientPayloadSchema
    >;
    const { client, clientSecret } = await createOAuthClient(req.user!.id, {
      name,
      redirectUris,
    });

    res.status(201).json({
      success: true,
      client,
      clientSecret,
    });
  } catch (error) {
    forwardRouteError(error, res, next);
  }
}

/**
 * PUT /api/auth/oauth-clients/:clientId
 * Updates the display name and allowed redirect URIs for a registered OAuth client.
 */
export async function handleUpdateOAuthClient(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const { clientId } = req.params as { clientId: string };
    const { name, redirectUris } = req.body as z.infer<
      typeof oauthClientPayloadSchema
    >;

    const client = await updateOAuthClient(req.user!.id, clientId, {
      name,
      redirectUris,
    });

    res.status(200).json({
      success: true,
      client,
    });
  } catch (error) {
    forwardRouteError(error, res, next);
  }
}

/**
 * DELETE /api/auth/oauth-clients/:clientId
 * Removes an OAuth client and revokes all tokens/codes associated with it.
 */
export async function handleDeleteOAuthClient(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const { clientId } = req.params as { clientId: string };
    await deleteOAuthClient(req.user!.id, clientId);

    res.status(200).json({
      success: true,
      message: "OAuth client deleted",
    });
  } catch (error) {
    forwardRouteError(error, res, next);
  }
}
