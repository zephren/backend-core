import type { Request, Response, NextFunction } from "express";
import { getAuth } from "@clerk/express";
import { z } from "zod";
import {
  ELECTRON_BOOTSTRAP_HEADER,
  ELECTRON_BOOTSTRAP_SECRET_ENV_VAR,
  isElectron,
} from "@common/lib/electron";
import { config, getCookieOptions, isClerkEnabled } from "../config/env";
import { getRepository } from "../db";
import { User } from "../db/schema";
import { hashSecureId, timingSafeEqualHex } from "../lib/crypto";
import {
  extractIdentifier,
  extractSignedClerkSession,
} from "../middleware/auth";
import { forwardRouteError } from "../middleware/errorHandler";
import { sseService } from "../services/sseService";
import { userDataService } from "../services/userDataService";
import {
  USERNAME_REGEX,
  createUser,
  findExistingLocalUser,
  findUserBySecureId,
  linkClerkUserToAccount,
  regenerateUserSecureId,
  updateUsername,
} from "../services/userService";

export const authenticateSchema = z.object({
  body: z.object({
    identifier: z
      .string({ error: "Identifier is required" })
      .min(1, "Identifier is required"),
  }),
});

export type AuthenticateInput = z.infer<typeof authenticateSchema>["body"];

export const updateUsernameSchema = z.object({
  body: z.object({
    username: z
      .string({ error: "Username is required" })
      .trim()
      .regex(
        USERNAME_REGEX,
        "Username must be 3-24 characters and contain only letters, numbers, underscores, or hyphens.",
      ),
  }),
});

export type UpdateUsernameInput = z.infer<typeof updateUsernameSchema>["body"];

export const generateSecureIdSchema = z.object({
  body: z
    .object({
      revokeOAuthTokens: z.boolean().optional(),
    })
    .optional(),
});

/**
 * Ensures baseline user data is initialized, refreshes the session cookie,
 * enriches the payload with workspaces, and sends the JSON response.
 */
async function sendAuthSessionResponse({
  res,
  userId,
  cookieToken,
  clerkUserId,
  userPayload,
  statusCode,
  message,
}: {
  res: Response;
  userId: number;
  cookieToken?: string;
  clerkUserId?: string | null;
  userPayload: Record<string, unknown>;
  statusCode: number;
  message?: string;
}) {
  const userData = await userDataService.getUserData(userId);
  await userDataService.updateUserData(userData);

  // Refresh the appropriate HTTP-only session cookie for the active auth method
  if (clerkUserId) {
    res.cookie(config.clerkSessionCookieName, clerkUserId, {
      ...getCookieOptions(),
      signed: true,
    });
  } else if (cookieToken) {
    res.cookie(config.cookieName, String(cookieToken), getCookieOptions());
  }

  const basePayload: Record<string, unknown> = {
    success: true,
    ...(message ? { message } : {}),
    user: userPayload,
    userData: userData?.data,
  };

  const finalPayload = await userDataService.enrichResponse(
    userId,
    basePayload,
  );
  res.status(statusCode).json(finalPayload);
}

/**
 * Verifies the per-launch Electron bootstrap secret sent by the desktop main process.
 */
function hasValidElectronBootstrapSecret(req: Request): boolean {
  const expectedBootstrapSecret =
    process.env[ELECTRON_BOOTSTRAP_SECRET_ENV_VAR]?.trim() ?? "";
  const providedHeader = req.headers[ELECTRON_BOOTSTRAP_HEADER.toLowerCase()];
  const providedBootstrapSecret =
    typeof providedHeader === "string" ? providedHeader.trim() : "";

  return Boolean(
    expectedBootstrapSecret &&
    providedBootstrapSecret &&
    timingSafeEqualHex(
      hashSecureId(providedBootstrapSecret),
      hashSecureId(expectedBootstrapSecret),
    ),
  );
}

/**
 * POST /api/auth/create
 * Creates a new account with cryptographically secure identifier(s),
 * sets the HTTP-only cookie, and returns the new identifier.
 */
export async function handleCreateAccount(
  _req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const user = await createUser();

    await sendAuthSessionResponse({
      res,
      userId: user.id,
      cookieToken: user.rawSecureId,
      statusCode: 201,
      message: "Account created successfully",
      userPayload: {
        id: user.id,
        username: user.username,
        secureId: user.rawSecureId,
        hasClerkAccount: false,
        createdAt: user.createdAt,
      },
    });
  } catch (error) {
    next(error);
  }
}

/**
 * POST /api/auth/local-session
 * Electron-only endpoint that ensures an active local session without manual sign-in:
 * resumes an existing cookie session, re-authenticates the existing local user in app.db
 * if the cookie is missing/expired, or creates a new local account if none exists yet.
 */
export async function handleLocalSession(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    if (!isElectron()) {
      return res.status(403).json({
        success: false,
        error: "Local session bootstrap is only available in Electron",
      });
    }

    // Require the per-launch bootstrap secret passed from Electron main so other local processes
    // or untrusted origins cannot claim or rotate the desktop user's session.
    if (!hasValidElectronBootstrapSecret(req)) {
      return res.status(401).json({
        success: false,
        error: "Invalid or missing Electron bootstrap secret",
      });
    }

    // Resume an already-valid session cookie if present
    const cookieToken = req.cookies?.[config.cookieName];
    if (typeof cookieToken === "string" && cookieToken.length > 0) {
      const cookieUser = await findUserBySecureId(cookieToken);
      if (cookieUser) {
        await sendAuthSessionResponse({
          res,
          userId: cookieUser.id,
          cookieToken,
          statusCode: 200,
          userPayload: {
            id: cookieUser.id,
            username: cookieUser.username,
            secureId: cookieToken,
            createdAt: cookieUser.createdAt,
            lastAuthenticationAt: cookieUser.lastAuthenticationAt,
          },
        });
        return;
      }
    }

    // Resume an existing local user in app.db when the cookie is absent or expired
    const existingUser = await findExistingLocalUser();
    if (existingUser) {
      const { rawSecureId, user: updatedUser } = await regenerateUserSecureId(
        existingUser.id,
        { revokeOAuthTokens: false },
      );
      updatedUser.lastAuthenticationAt = new Date();
      await getRepository(User).save(updatedUser);

      // Terminate any prior SSE sessions bound to the replaced secret ID
      sseService.closeSessionsByUserId(updatedUser.id);

      await sendAuthSessionResponse({
        res,
        userId: updatedUser.id,
        cookieToken: rawSecureId,
        statusCode: 200,
        message: "Local session resumed",
        userPayload: {
          id: updatedUser.id,
          username: updatedUser.username,
          secureId: rawSecureId,
          createdAt: updatedUser.createdAt,
          lastAuthenticationAt: updatedUser.lastAuthenticationAt,
        },
      });
      return;
    }

    // First launch with an empty database: create the local user automatically
    const newUser = await createUser();
    await sendAuthSessionResponse({
      res,
      userId: newUser.id,
      cookieToken: newUser.rawSecureId,
      statusCode: 201,
      message: "Account created successfully",
      userPayload: {
        id: newUser.id,
        username: newUser.username,
        secureId: newUser.rawSecureId,
        createdAt: newUser.createdAt,
      },
    });
  } catch (error) {
    next(error);
  }
}

/**
 * POST /api/auth/authenticate
 * User supplies their identifier. The backend verifies whether it exists.
 * Because the identifiers are generated with strong cryptography (e.g., 512-bit entropy),
 * it is safe to inform the user whether the identifier is valid.
 * Upon successful authentication, the cookie is set.
 */
export async function handleAuthenticate(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const { identifier } = req.body as AuthenticateInput;
    const user = await findUserBySecureId(identifier);

    if (!user) {
      return res.status(401).json({
        success: false,
        error: "Invalid identifier: no account found with this identifier",
      });
    }

    user.lastAuthenticationAt = new Date();
    await getRepository(User).save(user);

    await sendAuthSessionResponse({
      res,
      userId: user.id,
      cookieToken: identifier,
      statusCode: 200,
      message: "Authentication successful",
      userPayload: {
        id: user.id,
        username: user.username,
        secureId: identifier,
        hasClerkAccount: Boolean(user.clerkUserId),
        createdAt: user.createdAt,
        lastAuthenticationAt: user.lastAuthenticationAt,
      },
    });
  } catch (error) {
    next(error);
  }
}

/**
 * POST /api/auth/generate-id
 * Generates a new cryptographically secure secret ID for the authenticated user,
 * securely hashes it, persists the hash in the database, revokes active OAuth tokens/codes
 * by default (unless `revokeOAuthTokens: false` is passed), closes prior SSE sessions,
 * refreshes the session cookie, and returns the raw secret ID to the caller.
 */
export async function handleGenerateSecureId(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const userId = req.user!.id;
    const revokeOAuthTokens =
      typeof req.body?.revokeOAuthTokens === "boolean"
        ? req.body.revokeOAuthTokens
        : true;

    const { rawSecureId } = await regenerateUserSecureId(userId, {
      revokeOAuthTokens,
    });

    // Close all prior SSE sessions for this user so rotated credentials stop receiving events
    sseService.closeSessionsByUserId(userId);

    // Update the active session cookie with the new secret ID
    res.cookie(config.cookieName, String(rawSecureId), getCookieOptions());

    res.status(200).json({
      success: true,
      message: "New secret ID generated successfully",
      secureId: rawSecureId,
      oauthTokensRevoked: revokeOAuthTokens,
    });
  } catch (error) {
    next(error);
  }
}

/**
 * POST /api/auth/username
 * Updates the unique username for the authenticated user.
 */
export async function handleUpdateUsername(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const userId = req.user!.id;
    const { username } = req.body as UpdateUsernameInput;

    const updatedUser = await updateUsername(userId, username);

    // Broadcast username update to all connected tabs for this user
    sseService.sendToUser(
      userId,
      {
        type: "user:updated",
        user: {
          id: updatedUser.id,
          username: updatedUser.username,
        },
      },
      "user:updated",
    );

    res.status(200).json({
      success: true,
      message: "Username updated successfully",
      user: {
        id: updatedUser.id,
        username: updatedUser.username,
        hasClerkAccount: Boolean(updatedUser.clerkUserId),
        createdAt: updatedUser.createdAt,
        lastAuthenticationAt: updatedUser.lastAuthenticationAt,
      },
    });
  } catch (error) {
    forwardRouteError(error, res, next);
  }
}

/**
 * GET /api/auth/me
 * Checks the current session (Clerk or Secret ID cookie) and refreshes the HTTP-only session cookie.
 */
export async function handleMe(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    const isClerkSession = req.authMethod === "clerk" && req.user?.clerkUserId;
    await sendAuthSessionResponse({
      res,
      userId: req.user!.id,
      cookieToken: isClerkSession ? undefined : req.cookies[config.cookieName],
      clerkUserId: isClerkSession ? req.user!.clerkUserId : undefined,
      statusCode: 200,
      userPayload: {
        id: req.user!.id,
        username: req.user!.username,
        hasClerkAccount: Boolean(req.user!.clerkUserId),
        createdAt: req.user!.createdAt,
        lastAuthenticationAt: req.user!.lastAuthenticationAt,
      },
    });
  } catch (error) {
    next(error);
  }
}

/**
 * POST /api/auth/link-clerk
 * Links a newly authenticated Clerk user (verified via Bearer JWT) to the caller's
 * existing Secret ID account (verified via the HTTP-only secureId cookie).
 * Does not auto-provision a new user, preventing accidental duplicate accounts.
 */
export async function handleLinkClerk(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  try {
    if (!isClerkEnabled()) {
      return res.status(403).json({
        success: false,
        error: "Clerk authentication is not enabled",
      });
    }

    const clerkAuth = getAuth(req);
    const clerkUserId = clerkAuth?.userId;
    if (!clerkUserId) {
      return res.status(401).json({
        success: false,
        error: "Clerk authentication is required to link an account",
      });
    }

    const identifier = extractIdentifier(req);
    if (!identifier) {
      return res.status(401).json({
        success: false,
        error:
          "An active Secret ID session is required to link a Clerk account",
      });
    }

    const secretIdUser = await findUserBySecureId(identifier);
    if (!secretIdUser) {
      return res.status(401).json({
        success: false,
        error: "Invalid Secret ID session",
      });
    }

    const linkedUser = await linkClerkUserToAccount(
      secretIdUser.id,
      clerkUserId,
    );

    await sendAuthSessionResponse({
      res,
      userId: linkedUser.id,
      clerkUserId: linkedUser.clerkUserId,
      statusCode: 200,
      message: "Clerk account linked successfully",
      userPayload: {
        id: linkedUser.id,
        username: linkedUser.username,
        hasClerkAccount: true,
        createdAt: linkedUser.createdAt,
        lastAuthenticationAt: linkedUser.lastAuthenticationAt,
      },
    });
  } catch (error) {
    forwardRouteError(error, res, next);
  }
}

/**
 * POST /api/auth/logout
 * Closes active SSE sessions matching the caller's session identifier
 * and clears both Secret ID and Clerk session cookies.
 */
export function handleLogout(req: Request, res: Response) {
  const identifier = extractIdentifier(req);
  if (identifier) {
    sseService.closeSessionsByUserIdentifier(identifier);
  }

  const signedClerkUserId = extractSignedClerkSession(req);
  if (signedClerkUserId) {
    sseService.closeSessionsByUserIdentifier(`clerk:${signedClerkUserId}`);
  }

  const cookieOpts = {
    ...getCookieOptions(),
    maxAge: undefined,
  };

  res.clearCookie(config.cookieName, cookieOpts);
  res.clearCookie(config.clerkSessionCookieName, {
    ...cookieOpts,
    signed: true,
  });

  res.status(200).json({
    success: true,
    message: "Logged out successfully",
  });
}
