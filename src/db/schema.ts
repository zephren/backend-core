import {
  Entity,
  PrimaryGeneratedColumn,
  PrimaryColumn,
  Column,
  Index,
  BeforeInsert,
} from "typeorm";
import { generateRandomUsername } from "../lib/crypto";

/**
 * Users Entity
 * - id: Primary key, numeric auto-increment
 * - secureId: Crypto generated secure token with unique constraint
 * - username: Unique user handle (defaults to random 8-char alphanumeric string)
 * - created_at: ISO timestamp
 * - updated_at: ISO timestamp
 */
// Explicit table name prevents bundler class-name mangling (e.g. User -> User2) from changing the SQLite table
@Entity("user")
export class User {
  @PrimaryGeneratedColumn()
  id!: number;

  @Index("users_secureId_idx", { unique: true })
  @Column({ type: "text", unique: true })
  secureId!: string;

  @Index("users_clerkUserId_idx", { unique: true })
  @Column({ type: "text", unique: true, nullable: true, default: null })
  clerkUserId!: string | null;

  @Index("users_username_idx", { unique: true })
  @Column({ type: "text", unique: true, nullable: true })
  username!: string;

  @Column({ type: "datetime" })
  createdAt!: Date;

  @Column({ type: "datetime" })
  updatedAt!: Date;

  @Column({ type: "datetime" })
  lastAuthenticationAt!: Date;

  @BeforeInsert()
  ensureDefaultUsername() {
    if (!this.username) {
      this.username = generateRandomUsername(8);
    }
  }
}

/**
 * User Data Entity
 * Dedicated to user-level preferences (e.g. templateColors, templatePaths).
 * - userId: Foreign key to users.id
 * - data: JSON blob stored as text with transparent TypeORM simple-json parsing
 * - createdAt: ISO timestamp
 * - updatedAt: ISO timestamp
 */
@Entity("user_data")
export class UserData<TUserDataObject = any> {
  @PrimaryColumn()
  userId!: number;

  @Column({ type: "simple-json", default: "{}" })
  data!: TUserDataObject;

  @Column({ type: "datetime" })
  createdAt!: Date;

  @Column({ type: "datetime" })
  updatedAt!: Date;
}

export type NewUser = Partial<User> & { id?: number; secureId: string };
export type NewUserData = Partial<UserData> & {
  userId: number;
  data: Record<string, unknown>;
};

/**
 * OAuth 2.1 Client Entity
 * Stores pre-registered OAuth client applications authorized to request MCP access tokens.
 * Client secrets are stored exclusively as SHA-256 hashes.
 */
@Entity("o_auth_client")
export class OAuthClient {
  @PrimaryColumn({ type: "text" })
  clientId!: string;

  @Index("oauth_client_userId_idx")
  @Column({ type: "integer" })
  userId!: number;

  @Column({ type: "text" })
  name!: string;

  @Column({ type: "text" })
  clientSecretHash!: string;

  @Column({ type: "simple-json", default: "[]" })
  redirectUris!: string[];

  @Column({ type: "datetime" })
  createdAt!: Date;

  @Column({ type: "datetime" })
  updatedAt!: Date;
}

/**
 * Short-lived, single-use OAuth 2.1 authorization code bound to a client, user, and PKCE challenge.
 */
@Entity("o_auth_authorization_code")
export class OAuthAuthorizationCode {
  @PrimaryColumn({ type: "text" })
  codeHash!: string;

  @Index("oauth_auth_code_clientId_idx")
  @Column({ type: "text" })
  clientId!: string;

  @Column({ type: "integer" })
  userId!: number;

  @Column({ type: "text", nullable: true, default: null })
  codeChallenge!: string | null;

  @Column({ type: "text" })
  redirectUri!: string;

  @Column({ type: "simple-json", default: "[]" })
  scopes!: string[];

  @Column({ type: "text", nullable: true, default: null })
  resource!: string | null;

  @Column({ type: "datetime" })
  expiresAt!: Date;

  @Column({ type: "datetime" })
  createdAt!: Date;
}

/**
 * Issued OAuth 2.1 access and refresh token pair scoped to a single user and client.
 */
@Entity("o_auth_token")
export class OAuthToken {
  @PrimaryColumn({ type: "text" })
  id!: string;

  // Shared across all rotated refresh tokens originating from one authorization grant
  @Index("oauth_token_familyId_idx")
  @Column({ type: "text", nullable: true, default: null })
  familyId!: string | null;

  @Index("oauth_token_accessHash_idx", { unique: true })
  @Column({ type: "text" })
  accessTokenHash!: string;

  @Index("oauth_token_refreshHash_idx", { unique: true })
  @Column({ type: "text" })
  refreshTokenHash!: string;

  @Index("oauth_token_clientId_idx")
  @Column({ type: "text" })
  clientId!: string;

  @Index("oauth_token_userId_idx")
  @Column({ type: "integer" })
  userId!: number;

  @Column({ type: "simple-json", default: "[]" })
  scopes!: string[];

  @Column({ type: "text", nullable: true, default: null })
  resource!: string | null;

  @Column({ type: "datetime" })
  accessTokenExpiresAt!: Date;

  @Column({ type: "datetime" })
  refreshTokenExpiresAt!: Date;

  @Column({ type: "datetime", nullable: true, default: null })
  revokedAt!: Date | null;

  @Column({ type: "datetime" })
  createdAt!: Date;

  @Column({ type: "datetime" })
  updatedAt!: Date;
}

/**
 * Shared Fixed-Window Rate Limit Counter Entity
 * Persisted in SQLite so multiple backend worker instances enforce a unified quota per key.
 */
@Entity("rate_limit_entries")
export class RateLimitEntry {
  @PrimaryColumn({ type: "text" })
  key!: string;

  @Column({ type: "integer" })
  count!: number;

  @Index("rate_limit_entries_resetAt_idx")
  @Column({ name: "reset_at", type: "integer" })
  resetAt!: number;
}
