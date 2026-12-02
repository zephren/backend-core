import { IsNull } from "typeorm";
import { getDataSource, getRepository } from "../db";
import {
  OAuthAuthorizationCode,
  OAuthToken,
  User,
  UserData,
} from "../db/schema";
import {
  generateCryptoId,
  generateRandomUsername,
  hashSecureId,
} from "../lib/crypto";
import {
  BadRequestError,
  ConflictError,
  NotFoundError,
} from "../middleware/errorHandler";

export const USERNAME_REGEX = /^[a-zA-Z0-9_-]{3,24}$/;

export interface RegenerateUserSecureIdOptions {
  /**
   * When true (default), revokes all active OAuth tokens and deletes pending
   * OAuth authorization codes for the user so rotated credentials invalidate OAuth grants.
   */
  revokeOAuthTokens?: boolean;
}

/**
 * Generates a unique random 8-character alphanumeric username not yet used in the database.
 */
export async function generateUniqueUsername(): Promise<string> {
  for (let attempt = 0; attempt < 15; attempt++) {
    const candidate = generateRandomUsername(8);
    const existing = await findUserByUsername(candidate);
    if (!existing) {
      return candidate;
    }
  }
  return generateRandomUsername(12);
}

/**
 * Looks up a user by their username (case-insensitive).
 */
export async function findUserByUsername(
  username: string,
): Promise<User | null> {
  const trimmed = (username || "").trim();
  if (!trimmed) {
    return null;
  }

  const userRepo = getRepository(User);
  const user = await userRepo
    .createQueryBuilder("user")
    .where("LOWER(user.username) = LOWER(:username)", { username: trimmed })
    .getOne();

  return user ?? null;
}

/**
 * Validates and updates the username for an existing user.
 * Enforces 3-24 alphanumeric/underscore/hyphen characters and case-insensitive uniqueness.
 */
export async function updateUsername(
  userId: number,
  newUsername: string,
): Promise<User> {
  const trimmed = (newUsername || "").trim();
  if (!USERNAME_REGEX.test(trimmed)) {
    throw new BadRequestError(
      "Username must be 3-24 characters and contain only letters, numbers, underscores, or hyphens.",
    );
  }

  const userRepo = getRepository(User);
  const user = await userRepo.findOne({ where: { id: userId } });
  if (!user) {
    throw new NotFoundError("User not found");
  }

  const existing = await findUserByUsername(trimmed);
  if (existing && existing.id !== userId) {
    throw new BadRequestError("Username is already taken");
  }

  user.username = trimmed;
  user.updatedAt = new Date();
  await userRepo.save(user);

  return user;
}

/**
 * Looks up a user by their raw secret ID.
 * The raw secret ID is hashed with SHA-256 and matched against the database.
 */
export async function findUserBySecureId(
  secureId: string,
): Promise<User | null> {
  if (secureId === undefined || secureId === null) {
    throw new Error("Missing identifier");
  }

  if (!secureId) {
    return null;
  }

  const userRepo = getRepository(User);
  const hashedSecureId = hashSecureId(secureId);

  const user = await userRepo.findOne({
    where: { secureId: hashedSecureId },
  });

  if (user && !user.username) {
    user.username = await generateUniqueUsername();
    user.updatedAt = new Date();
    await userRepo.save(user);
  }

  return user ?? null;
}

/**
 * Looks up a user by their verified external Clerk user ID.
 */
export async function findUserByClerkId(
  clerkUserId: string,
): Promise<User | null> {
  const trimmed = (clerkUserId || "").trim();
  if (!trimmed) {
    return null;
  }

  const userRepo = getRepository(User);
  const user = await userRepo.findOne({
    where: { clerkUserId: trimmed },
  });

  if (user && !user.username) {
    user.username = await generateUniqueUsername();
    user.updatedAt = new Date();
    await userRepo.save(user);
  }

  return user ?? null;
}

/**
 * Finds an existing user linked to the given Clerk user ID,
 * or atomically provisions a new User + UserData record with a default random username.
 */
export async function findOrCreateUserByClerkId(
  clerkUserId: string,
): Promise<{ user: User; created: boolean }> {
  const trimmed = (clerkUserId || "").trim();
  if (!trimmed) {
    throw new Error("Missing Clerk user ID");
  }

  const existing = await findUserByClerkId(trimmed);
  if (existing) {
    return { user: existing, created: false };
  }

  const now = new Date();
  const rawSecureId = generateCryptoId(64);
  const hashedSecureId = hashSecureId(rawSecureId);
  const username = await generateUniqueUsername();

  try {
    const user = await getDataSource().transaction(async (manager) => {
      const userRepo = manager.getRepository(User);
      const dataRepo = manager.getRepository(UserData);

      const newUser = userRepo.create({
        secureId: hashedSecureId,
        clerkUserId: trimmed,
        username,
        createdAt: now,
        updatedAt: now,
        lastAuthenticationAt: now,
      });

      await userRepo.save(newUser);

      const initialRecord = dataRepo.create({
        userId: newUser.id,
        data: {},
        createdAt: now,
        updatedAt: now,
      });

      await dataRepo.save(initialRecord);
      return newUser;
    });

    return { user, created: true };
  } catch (error) {
    // Handle concurrent first-sign-in race condition by re-fetching the created user
    const concurrentUser = await findUserByClerkId(trimmed);
    if (concurrentUser) {
      return { user: concurrentUser, created: false };
    }
    throw error;
  }
}

/**
 * Links a verified Clerk user ID to an existing account (e.g. upgrading a Secret ID account).
 * Rejects with 409 Conflict if either the target user or the Clerk ID is already linked elsewhere.
 */
export async function linkClerkUserToAccount(
  userId: number,
  clerkUserId: string,
): Promise<User> {
  const trimmed = (clerkUserId || "").trim();
  if (!trimmed) {
    throw new BadRequestError("Missing Clerk user ID");
  }

  return getDataSource().transaction(async (manager) => {
    const userRepo = manager.getRepository(User);
    const user = await userRepo.findOne({ where: { id: userId } });
    if (!user) {
      throw new NotFoundError("User not found");
    }

    // Already linked to this exact Clerk user: treat as idempotent success
    if (user.clerkUserId === trimmed) {
      return user;
    }

    if (user.clerkUserId) {
      throw new ConflictError(
        "This account is already linked to a Clerk login.",
      );
    }

    const existingClerkOwner = await userRepo.findOne({
      where: { clerkUserId: trimmed },
    });
    if (existingClerkOwner && existingClerkOwner.id !== userId) {
      throw new ConflictError(
        "This Clerk account is already linked to another account.",
      );
    }

    const now = new Date();
    user.clerkUserId = trimmed;
    user.updatedAt = now;
    user.lastAuthenticationAt = now;
    await userRepo.save(user);

    return user;
  });
}

/**
 * Finds the most recently authenticated local user in the database, if any exists.
 * Used in single-account Electron mode to resume an existing user rather than creating duplicates.
 */
export async function findExistingLocalUser(): Promise<User | null> {
  const userRepo = getRepository(User);
  const users = await userRepo.find({
    order: {
      lastAuthenticationAt: "DESC",
      id: "ASC",
    },
    take: 1,
  });

  const user = users[0] ?? null;
  if (user && !user.username) {
    user.username = await generateUniqueUsername();
    user.updatedAt = new Date();
    await userRepo.save(user);
  }

  return user;
}

/**
 * Creates a new user with cryptographically secure identifiers and creates
 * their initial empty user_data record. The secret ID is securely hashed
 * before persisting to the database.
 */
export async function createUser() {
  const now = new Date();
  const rawSecureId = generateCryptoId(64);
  const hashedSecureId = hashSecureId(rawSecureId);
  const username = await generateUniqueUsername();

  // Create User and initial UserData atomically so neither is orphaned on failure
  const user = await getDataSource().transaction(async (manager) => {
    const userRepo = manager.getRepository(User);
    const dataRepo = manager.getRepository(UserData);

    const newUser = userRepo.create({
      secureId: hashedSecureId,
      username,
      createdAt: now,
      updatedAt: now,
      lastAuthenticationAt: now,
    });

    await userRepo.save(newUser);

    const initialRecord = dataRepo.create({
      userId: newUser.id,
      data: {},
      createdAt: now,
      updatedAt: now,
    });

    await dataRepo.save(initialRecord);
    return newUser;
  });

  return {
    id: user.id,
    username: user.username,
    secureId: hashedSecureId,
    rawSecureId,
    createdAt: now,
    updatedAt: now,
    data: {},
  };
}

/**
 * Generates a new secret ID for an existing user, securely hashes it,
 * updates the database record, and returns the new raw secret ID.
 * By default, also revokes active OAuth tokens and deletes pending OAuth authorization codes.
 */
export async function regenerateUserSecureId(
  userId: number,
  options: RegenerateUserSecureIdOptions = {},
): Promise<{ rawSecureId: string; user: User }> {
  const revokeOAuthTokens = options.revokeOAuthTokens ?? true;

  return getDataSource().transaction(async (manager) => {
    const userRepo = manager.getRepository(User);
    const user = await userRepo.findOne({ where: { id: userId } });
    if (!user) {
      throw new Error("User not found");
    }

    const now = new Date();
    const rawSecureId = generateCryptoId(64);
    const hashedSecureId = hashSecureId(rawSecureId);

    user.secureId = hashedSecureId;
    user.updatedAt = now;
    await userRepo.save(user);

    if (revokeOAuthTokens) {
      await manager
        .getRepository(OAuthToken)
        .update(
          { userId, revokedAt: IsNull() },
          { revokedAt: now, updatedAt: now },
        );
      await manager.getRepository(OAuthAuthorizationCode).delete({ userId });
    }

    return { rawSecureId, user };
  });
}
