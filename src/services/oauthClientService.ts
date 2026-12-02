import { redirectUriMatches } from "@modelcontextprotocol/sdk/server/auth/handlers/authorize.js";
import { getDataSource, getRepository } from "../db";
import {
  OAuthAuthorizationCode,
  OAuthClient,
  OAuthToken,
} from "../db/schema";
import {
  generateCryptoId,
  hashSecureId,
  timingSafeEqualHex,
} from "../lib/crypto";
import { NotFoundError } from "../middleware/errorHandler";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export interface PublicOAuthClient {
  clientId: string;
  name: string;
  redirectUris: string[];
  createdAt: Date;
  updatedAt: Date;
}

/**
 * Normalizes and deduplicates non-empty redirect URI strings.
 */
export function normalizeRedirectUris(uris: string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];

  for (const raw of uris) {
    const trimmed = raw.trim();
    if (!trimmed || seen.has(trimmed)) {
      continue;
    }
    seen.add(trimmed);
    result.push(trimmed);
  }

  return result;
}

/**
 * Strips the hashed client secret before serializing an OAuth client for API responses.
 */
export function formatPublicOAuthClient(
  client: OAuthClient,
): PublicOAuthClient {
  return {
    clientId: client.clientId,
    name: client.name,
    redirectUris: Array.isArray(client.redirectUris) ? client.redirectUris : [],
    createdAt: client.createdAt,
    updatedAt: client.updatedAt,
  };
}

/**
 * Lists all OAuth clients registered by the given user, newest first.
 */
export async function listOAuthClients(
  userId: number,
): Promise<PublicOAuthClient[]> {
  const repo = getRepository(OAuthClient);
  const clients = await repo.find({
    where: { userId },
    order: { createdAt: "DESC" },
  });
  return clients.map(formatPublicOAuthClient);
}

/**
 * Creates a new OAuth 2.1 client owned by the user and returns the one-time raw client secret.
 */
export async function createOAuthClient(
  userId: number,
  input: { name: string; redirectUris: string[] },
): Promise<{ client: PublicOAuthClient; clientSecret: string }> {
  const now = new Date();
  const clientId = `mcp_${generateCryptoId(16)}`;
  const clientSecret = `mcp_sec_${generateCryptoId(32)}`;
  const clientSecretHash = hashSecureId(clientSecret);

  const repo = getRepository(OAuthClient);
  const record = repo.create({
    clientId,
    userId,
    name: input.name.trim(),
    clientSecretHash,
    redirectUris: normalizeRedirectUris(input.redirectUris),
    createdAt: now,
    updatedAt: now,
  });

  await repo.save(record);

  return {
    client: formatPublicOAuthClient(record),
    clientSecret,
  };
}

/**
 * Updates an OAuth client's display name and registered redirect URIs.
 */
export async function updateOAuthClient(
  userId: number,
  clientId: string,
  input: { name: string; redirectUris: string[] },
): Promise<PublicOAuthClient> {
  const repo = getRepository(OAuthClient);
  const client = await repo.findOne({ where: { clientId, userId } });

  if (!client) {
    throw new NotFoundError("OAuth client not found");
  }

  client.name = input.name.trim();
  client.redirectUris = normalizeRedirectUris(input.redirectUris);
  client.updatedAt = new Date();
  await repo.save(client);

  return formatPublicOAuthClient(client);
}

/**
 * Deletes an OAuth client and revokes/removes all associated auth codes and tokens.
 */
export async function deleteOAuthClient(
  userId: number,
  clientId: string,
): Promise<void> {
  await getDataSource().transaction(async (manager) => {
    const clientRepo = manager.getRepository(OAuthClient);
    const client = await clientRepo.findOne({ where: { clientId, userId } });

    if (!client) {
      throw new NotFoundError("OAuth client not found");
    }

    await manager.getRepository(OAuthAuthorizationCode).delete({ clientId });
    await manager.getRepository(OAuthToken).delete({ clientId });
    await clientRepo.delete({ clientId, userId });
  });
}

/**
 * Loads an OAuth client record by client ID for protocol endpoints.
 */
export async function getOAuthClientById(
  clientId: string,
): Promise<OAuthClient | null> {
  const repo = getRepository(OAuthClient);
  const client = await repo.findOne({ where: { clientId } });
  return client ?? null;
}

/**
 * Verifies a plaintext client secret against the stored SHA-256 hash in constant time.
 */
export function verifyOAuthClientSecret(
  client: OAuthClient,
  clientSecret: string,
): boolean {
  const candidateHash = hashSecureId(clientSecret);
  return timingSafeEqualHex(candidateHash, client.clientSecretHash);
}

/**
 * Validates a redirect URI submitted during OAuth client registration or matching.
 * Requires http/https without userinfo or fragments, and restricts wildcards to a
 * single trailing `/*` after a non-root path prefix (e.g. https://host/r/*).
 */
export function isValidRegisteredRedirectUri(value: string): boolean {
  try {
    const parsed = new URL(value);
    if (
      (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
      parsed.username ||
      parsed.password ||
      parsed.hash
    ) {
      return false;
    }

    if (!value.includes("*")) {
      return true;
    }

    if (
      parsed.hostname.includes("*") ||
      parsed.search ||
      !parsed.pathname.endsWith("/*") ||
      parsed.pathname.indexOf("*") !== parsed.pathname.length - 1
    ) {
      return false;
    }

    // Disallow root-level path wildcards like https://host/* or https://host//*
    const prefix = parsed.pathname.slice(0, -1);
    return prefix.split("/").some(Boolean);
  } catch {
    return false;
  }
}

/**
 * Checks whether a requested redirect_uri matches any of the client's registered URIs.
 * Supports RFC 8252 loopback port flexibility via the MCP SDK matcher, plus non-root
 * trailing path wildcards (e.g. https://oauth-redirect.googleusercontent.com/r/*) while
 * keeping scheme, hostname, and port strictly pinned.
 */
export function isRedirectUriAllowed(
  requestedUri: string,
  registeredUris: string[],
): boolean {
  let reqUrl: URL;
  try {
    reqUrl = new URL(requestedUri);
    if (
      (reqUrl.protocol !== "https:" && reqUrl.protocol !== "http:") ||
      reqUrl.username ||
      reqUrl.password ||
      reqUrl.hash ||
      reqUrl.pathname.includes("*")
    ) {
      return false;
    }
  } catch {
    return false;
  }

  return registeredUris.some((registered) => {
    if (!registered.includes("*")) {
      return (
        isValidRegisteredRedirectUri(registered) &&
        redirectUriMatches(requestedUri, registered)
      );
    }

    if (!isValidRegisteredRedirectUri(registered) || reqUrl.search) {
      return false;
    }

    try {
      const regUrl = new URL(registered);

      if (
        reqUrl.protocol !== regUrl.protocol ||
        reqUrl.hostname !== regUrl.hostname
      ) {
        return false;
      }

      if (!LOOPBACK_HOSTS.has(regUrl.hostname) && reqUrl.port !== regUrl.port) {
        return false;
      }

      const prefix = regUrl.pathname.slice(0, -1);
      return (
        reqUrl.pathname.startsWith(prefix) &&
        reqUrl.pathname.length > prefix.length
      );
    } catch {
      return false;
    }
  });
}
