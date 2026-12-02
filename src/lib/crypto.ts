import crypto from "node:crypto";

/**
 * Generates a cryptographically secure random string.
 * Default 64 bytes yields a 128-character hex string (512 bits of entropy),
 * which makes IDs virtually impossible to guess.
 */
export function generateCryptoId(byteLength: number = 64): string {
  return crypto.randomBytes(byteLength).toString("hex");
}

/**
 * Computes a secure SHA-256 hash of a secret ID.
 * The raw secret token is hashed before storing in the database so that
 * the database never stores plaintext credentials.
 */
export function hashSecureId(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

/**
 * Compares two hex-encoded strings in constant time to prevent timing side channels.
 */
export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

const ALPHANUMERIC_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789";

/**
 * Generates a random alphanumeric string of the specified length (default 8).
 * Used for assigning initial default usernames to newly created accounts.
 */
export function generateRandomUsername(length: number = 8): string {
  const bytes = crypto.randomBytes(length);
  let result = "";
  for (let i = 0; i < length; i++) {
    result += ALPHANUMERIC_CHARS[bytes[i] % ALPHANUMERIC_CHARS.length];
  }
  return result;
}


