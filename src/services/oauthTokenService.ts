import { IsNull, type Repository } from "typeorm";
import {
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  type OAuthError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { config } from "../config/env";
import { getDataSource, getRepository } from "../db";
import { OAuthAuthorizationCode, OAuthToken, User } from "../db/schema";
import { generateCryptoId, hashSecureId } from "../lib/crypto";
import {
  OAUTH_ACCESS_TOKEN_TTL_SECONDS,
  OAUTH_AUTH_CODE_TTL_SECONDS,
  OAUTH_DEFAULT_SCOPE,
  OAUTH_REFRESH_TOKEN_TTL_SECONDS,
  areOAuthScopesAllowed,
  getMcpResourceUrl,
  isValidPkceCodeChallenge,
  isValidPkceCodeVerifier,
  normalizeAndValidateOAuthResource,
  parseAndValidateOAuthScopes,
  resolveValidatedTokenResource,
  verifyPkceS256,
} from "./oauthMetadataService";

export interface IssuedOAuthTokensResponse {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  refresh_token: string;
  scope: string;
}

type TokenTransactionOutcome =
  | { ok: true; tokens: IssuedOAuthTokensResponse }
  | { ok: false; error: OAuthError };

/**
 * Revokes all active tokens in a refresh-token family (or the single token row
 * if it predates familyId) so detected token reuse invalidates the whole grant.
 */
async function revokeTokenFamily(
  tokenRepo: Repository<OAuthToken>,
  familyId: string | null,
  fallbackTokenId: string,
  now: Date,
): Promise<void> {
  if (familyId) {
    await tokenRepo.update(
      { familyId, revokedAt: IsNull() },
      { revokedAt: now, updatedAt: now },
    );
    return;
  }

  await tokenRepo.update(
    { id: fallbackTokenId, revokedAt: IsNull() },
    { revokedAt: now, updatedAt: now },
  );
}

/**
 * Issues a short-lived, single-use authorization code stored only as a SHA-256 hash.
 */
export async function createAuthorizationCode(input: {
  clientId: string;
  userId: number;
  redirectUri: string;
  codeChallenge: string;
  scopes: string[];
  resource?: string | null;
}): Promise<string> {
  if (!isValidPkceCodeChallenge(input.codeChallenge)) {
    throw new InvalidRequestError(
      "code_challenge must be a valid S256 PKCE challenge",
    );
  }
  if (!areOAuthScopesAllowed(input.scopes)) {
    throw new InvalidScopeError("Unsupported scope requested");
  }

  const rawCode = `mcp_code_${generateCryptoId(24)}`;
  const now = new Date();
  const expiresAt = new Date(
    now.getTime() + OAUTH_AUTH_CODE_TTL_SECONDS * 1000,
  );

  const repo = getRepository(OAuthAuthorizationCode);
  const record = repo.create({
    codeHash: hashSecureId(rawCode),
    clientId: input.clientId,
    userId: input.userId,
    redirectUri: input.redirectUri,
    codeChallenge: input.codeChallenge,
    scopes: Array.from(new Set(input.scopes)),
    resource: input.resource ?? null,
    expiresAt,
    createdAt: now,
  });

  await repo.save(record);
  return rawCode;
}

/**
 * Atomically exchanges a single-use authorization code for an access and refresh token pair.
 */
export async function exchangeAuthorizationCode(input: {
  clientId: string;
  code: string;
  codeVerifier?: string;
  redirectUri?: string;
  resource?: string;
  expectedResource?: string;
}): Promise<IssuedOAuthTokensResponse> {
  const codeHash = hashSecureId(input.code);
  const effectiveExpectedResource =
    input.expectedResource ??
    (config.publicUrl ? getMcpResourceUrl(config.publicUrl) : undefined);

  const outcome = await getDataSource().transaction(
    async (manager): Promise<TokenTransactionOutcome> => {
      const codeRepo = manager.getRepository(OAuthAuthorizationCode);
      const tokenRepo = manager.getRepository(OAuthToken);

      const record = await codeRepo.findOne({ where: { codeHash } });
      if (!record || record.clientId !== input.clientId) {
        return {
          ok: false,
          error: new InvalidGrantError("Invalid authorization code"),
        };
      }

      // Atomically consume the single-use code and verify a row was actually deleted
      const deleteResult = await codeRepo.delete({
        codeHash,
        clientId: input.clientId,
      });
      if (deleteResult.affected !== 1) {
        return {
          ok: false,
          error: new InvalidGrantError("Invalid authorization code"),
        };
      }

      if (record.expiresAt.getTime() <= Date.now()) {
        return {
          ok: false,
          error: new InvalidGrantError("Authorization code has expired"),
        };
      }

      if (!input.redirectUri) {
        return {
          ok: false,
          error: new InvalidRequestError("redirect_uri is required"),
        };
      }

      if (input.redirectUri !== record.redirectUri) {
        return {
          ok: false,
          error: new InvalidGrantError(
            "redirect_uri does not match authorization request",
          ),
        };
      }

      if (!record.codeChallenge) {
        return {
          ok: false,
          error: new InvalidGrantError(
            "Authorization code is missing PKCE code_challenge",
          ),
        };
      }

      if (!input.codeVerifier) {
        return {
          ok: false,
          error: new InvalidRequestError("code_verifier is required for PKCE"),
        };
      }

      if (!isValidPkceCodeVerifier(input.codeVerifier)) {
        return {
          ok: false,
          error: new InvalidRequestError(
            "code_verifier must be 43 to 128 unreserved characters per RFC 7636",
          ),
        };
      }

      if (!verifyPkceS256(input.codeVerifier, record.codeChallenge)) {
        return {
          ok: false,
          error: new InvalidGrantError(
            "code_verifier does not match code_challenge",
          ),
        };
      }

      if (!areOAuthScopesAllowed(record.scopes)) {
        return {
          ok: false,
          error: new InvalidScopeError(
            "Authorization code contains unsupported scope",
          ),
        };
      }

      const resourceResult = resolveValidatedTokenResource(
        input.resource,
        record.resource,
        effectiveExpectedResource,
      );
      if (!resourceResult.ok) {
        return resourceResult;
      }

      const now = new Date();
      const tokenId = generateCryptoId(16);
      const accessToken = `mcp_at_${generateCryptoId(32)}`;
      const refreshToken = `mcp_rt_${generateCryptoId(32)}`;
      const scopes = Array.from(new Set(record.scopes));

      const tokenRecord = tokenRepo.create({
        id: tokenId,
        familyId: tokenId,
        accessTokenHash: hashSecureId(accessToken),
        refreshTokenHash: hashSecureId(refreshToken),
        clientId: record.clientId,
        userId: record.userId,
        scopes,
        resource: resourceResult.resource,
        accessTokenExpiresAt: new Date(
          now.getTime() + OAUTH_ACCESS_TOKEN_TTL_SECONDS * 1000,
        ),
        refreshTokenExpiresAt: new Date(
          now.getTime() + OAUTH_REFRESH_TOKEN_TTL_SECONDS * 1000,
        ),
        revokedAt: null,
        createdAt: now,
        updatedAt: now,
      });

      await tokenRepo.save(tokenRecord);

      return {
        ok: true,
        tokens: {
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: OAUTH_ACCESS_TOKEN_TTL_SECONDS,
          refresh_token: refreshToken,
          scope: scopes.join(" "),
        },
      };
    },
  );

  if (!outcome.ok) {
    throw outcome.error;
  }

  return outcome.tokens;
}

/**
 * Rotates an active refresh token into a fresh access and refresh token pair,
 * revoking the entire token family if concurrent or repeated reuse is detected.
 */
export async function exchangeRefreshToken(input: {
  clientId: string;
  refreshToken: string;
  scope?: string;
  resource?: string;
  expectedResource?: string;
}): Promise<IssuedOAuthTokensResponse> {
  const refreshHash = hashSecureId(input.refreshToken);
  const effectiveExpectedResource =
    input.expectedResource ??
    (config.publicUrl ? getMcpResourceUrl(config.publicUrl) : undefined);

  const outcome = await getDataSource().transaction(
    async (manager): Promise<TokenTransactionOutcome> => {
      const tokenRepo = manager.getRepository(OAuthToken);
      const existing = await tokenRepo.findOne({
        where: {
          refreshTokenHash: refreshHash,
          clientId: input.clientId,
        },
      });

      if (!existing) {
        return {
          ok: false,
          error: new InvalidGrantError("Invalid or expired refresh token"),
        };
      }

      const now = new Date();
      const familyId = existing.familyId ?? existing.id;

      // Reuse of an already-rotated or revoked refresh token invalidates the entire family
      if (existing.revokedAt !== null) {
        await revokeTokenFamily(tokenRepo, familyId, existing.id, now);
        return {
          ok: false,
          error: new InvalidGrantError("Invalid or expired refresh token"),
        };
      }

      if (existing.refreshTokenExpiresAt.getTime() <= now.getTime()) {
        return {
          ok: false,
          error: new InvalidGrantError("Invalid or expired refresh token"),
        };
      }

      if (!areOAuthScopesAllowed(existing.scopes)) {
        return {
          ok: false,
          error: new InvalidScopeError("Token contains unsupported scope"),
        };
      }

      let nextScopes = Array.from(new Set(existing.scopes));
      if (input.scope !== undefined) {
        const parsedScope = parseAndValidateOAuthScopes(input.scope);
        if (
          !parsedScope.ok ||
          parsedScope.scopes.some((s) => !existing.scopes.includes(s))
        ) {
          return {
            ok: false,
            error: new InvalidScopeError(
              "Requested scope exceeds granted scope",
            ),
          };
        }
        nextScopes = parsedScope.scopes;
      }

      const resourceResult = resolveValidatedTokenResource(
        input.resource,
        existing.resource,
        effectiveExpectedResource,
      );
      if (!resourceResult.ok) {
        return resourceResult;
      }

      // Atomically claim the refresh token only if its hash and unrevoked state still match
      const updateResult = await tokenRepo.update(
        {
          id: existing.id,
          refreshTokenHash: refreshHash,
          revokedAt: IsNull(),
        },
        {
          revokedAt: now,
          updatedAt: now,
        },
      );

      if (updateResult.affected !== 1) {
        await revokeTokenFamily(tokenRepo, familyId, existing.id, now);
        return {
          ok: false,
          error: new InvalidGrantError("Invalid or expired refresh token"),
        };
      }

      const nextAccessToken = `mcp_at_${generateCryptoId(32)}`;
      const nextRefreshToken = `mcp_rt_${generateCryptoId(32)}`;

      const nextToken = tokenRepo.create({
        id: generateCryptoId(16),
        familyId,
        accessTokenHash: hashSecureId(nextAccessToken),
        refreshTokenHash: hashSecureId(nextRefreshToken),
        clientId: existing.clientId,
        userId: existing.userId,
        scopes: nextScopes,
        resource: resourceResult.resource,
        accessTokenExpiresAt: new Date(
          now.getTime() + OAUTH_ACCESS_TOKEN_TTL_SECONDS * 1000,
        ),
        refreshTokenExpiresAt: new Date(
          now.getTime() + OAUTH_REFRESH_TOKEN_TTL_SECONDS * 1000,
        ),
        revokedAt: null,
        createdAt: now,
        updatedAt: now,
      });

      await tokenRepo.save(nextToken);

      return {
        ok: true,
        tokens: {
          access_token: nextAccessToken,
          token_type: "Bearer",
          expires_in: OAUTH_ACCESS_TOKEN_TTL_SECONDS,
          refresh_token: nextRefreshToken,
          scope: nextScopes.join(" "),
        },
      };
    },
  );

  if (!outcome.ok) {
    throw outcome.error;
  }

  return outcome.tokens;
}

/**
 * Revokes an access or refresh token (and its family) belonging to the authenticated OAuth client.
 */
export async function revokeOAuthToken(input: {
  clientId: string;
  token: string;
}): Promise<void> {
  const tokenHash = hashSecureId(input.token);
  const tokenRepo = getRepository(OAuthToken);

  const match = await tokenRepo.findOne({
    where: [
      {
        accessTokenHash: tokenHash,
        clientId: input.clientId,
        revokedAt: IsNull(),
      },
      {
        refreshTokenHash: tokenHash,
        clientId: input.clientId,
        revokedAt: IsNull(),
      },
    ],
  });

  if (match) {
    await revokeTokenFamily(tokenRepo, match.familyId, match.id, new Date());
  }
}

/**
 * Resolves the active user associated with a valid, non-expired OAuth access token
 * after verifying the token's granted scopes and RFC 8707 resource binding.
 */
export async function findUserByOAuthAccessToken(
  token: string,
  options?: {
    requiredScope?: string;
    expectedResource?: string;
  },
): Promise<User | null> {
  if (!token) {
    return null;
  }

  const tokenHash = hashSecureId(token);
  const tokenRepo = getRepository(OAuthToken);
  const record = await tokenRepo.findOne({
    where: {
      accessTokenHash: tokenHash,
      revokedAt: IsNull(),
    },
  });

  if (!record || record.accessTokenExpiresAt.getTime() <= Date.now()) {
    return null;
  }

  const requiredScope = options?.requiredScope ?? OAUTH_DEFAULT_SCOPE;
  if (!areOAuthScopesAllowed(record.scopes, requiredScope)) {
    return null;
  }

  if (record.resource !== null) {
    const expectedResource =
      options?.expectedResource ??
      (config.publicUrl ? getMcpResourceUrl(config.publicUrl) : undefined);
    if (
      !expectedResource ||
      !normalizeAndValidateOAuthResource(record.resource, expectedResource)
    ) {
      return null;
    }
  }

  const user = await getRepository(User).findOne({
    where: { id: record.userId },
  });
  return user ?? null;
}
