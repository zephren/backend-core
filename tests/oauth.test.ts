import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, beforeEach, afterEach } from "bun:test";
import type { Server } from "node:http";
import { Database } from "bun:sqlite";
import { DataSource } from "typeorm";
import { z } from "zod";
import { createApp } from "../src/app";
import {
  BunSqliteDriver,
  closeDb,
  getDataSource,
  initDb,
  OAuthAuthorizationCode,
  OAuthClient,
  OAuthToken,
  User,
  UserData,
} from "../src/db";
import {
  createMcpTextResult,
  mcpService,
} from "../src/services/mcpService";
import { findUserByOAuthAccessToken } from "../src/services/oauthTokenService";
import { userDataService } from "../src/services/userDataService";

/**
 * Generates an RFC 7636 PKCE verifier and S256 challenge pair for tests.
 */
function createPkcePair(): { verifier: string; challenge: string } {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto
    .createHash("sha256")
    .update(verifier)
    .digest("base64url");
  return { verifier, challenge };
}

/**
 * Extracts the CSRF token embedded in the server-rendered /authorize HTML form.
 */
function extractCsrfToken(html: string): string {
  const match = html.match(/name="csrf_token"\s+value="([^"]+)"/);
  if (!match) {
    throw new Error("Missing csrf_token in authorize HTML");
  }
  return match[1];
}

/**
 * Extracts the HttpOnly oauthCsrf cookie pair from a Response.
 */
function extractOAuthCsrfCookie(res: Response): string {
  const rawSetCookie = res.headers.get("set-cookie") ?? "";
  const match = rawSetCookie.match(/oauthCsrf=[^;]+/);
  if (!match) {
    throw new Error("Missing oauthCsrf cookie on /authorize response");
  }
  return match[0];
}

describe("MCP OAuth 2.1 Server & Client Management", () => {
  let server: Server;
  let baseUrl: string;

  beforeEach(async () => {
    userDataService.setUserDataUpdateFunction(async () => {});

    const sqlite = new Database(":memory:");
    await initDb({ sqlite });

    mcpService.setToolRegistrar((mcpServer, user) => {
      mcpServer.registerTool(
        "whoami",
        {
          description: "Returns the authenticated user info",
          inputSchema: {
            note: z.string().optional(),
          },
        },
        async ({ note }) =>
          createMcpTextResult({
            userId: user.id,
            username: user.username,
            note: note ?? null,
          }),
      );
    });

    const app = createApp();
    server = app.listen(0);
    const port = (server.address() as { port: number }).port;
    baseUrl = `http://localhost:${port}`;
  });

  afterEach(async () => {
    mcpService.setToolRegistrar(undefined);
    server.close();
    await closeDb();
  });

  async function createAccount(): Promise<{
    cookie: string;
    secureId: string;
    userId: number;
    username: string;
  }> {
    const res = await fetch(`${baseUrl}/api/auth/create`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    expect(res.status).toBe(201);
    const cookie = res.headers.get("set-cookie")?.split(";")[0] ?? "";
    const json = (await res.json()) as {
      user: { id: number; secureId: string; username: string };
    };
    return {
      cookie,
      secureId: json.user.secureId,
      userId: json.user.id,
      username: json.user.username,
    };
  }

  it("advertises RFC 9728 and RFC 8414 OAuth metadata and WWW-Authenticate challenges on /mcp", async () => {
    const unauthorizedRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(unauthorizedRes.status).toBe(401);
    const wwwAuth = unauthorizedRes.headers.get("www-authenticate") ?? "";
    expect(wwwAuth).toContain(
      `resource_metadata="${baseUrl}/.well-known/oauth-protected-resource/mcp"`,
    );

    const prmRes = await fetch(
      `${baseUrl}/.well-known/oauth-protected-resource/mcp`,
    );
    expect(prmRes.status).toBe(200);
    const prm = (await prmRes.json()) as {
      resource: string;
      authorization_servers: string[];
    };
    expect(prm.resource).toBe(`${baseUrl}/mcp`);
    expect(prm.authorization_servers).toEqual([baseUrl]);

    const asRes = await fetch(
      `${baseUrl}/.well-known/oauth-authorization-server`,
    );
    expect(asRes.status).toBe(200);
    const asMeta = (await asRes.json()) as {
      issuer: string;
      authorization_endpoint: string;
      token_endpoint: string;
      revocation_endpoint: string;
      code_challenge_methods_supported: string[];
      token_endpoint_auth_methods_supported: string[];
    };
    expect(asMeta.issuer).toBe(baseUrl);
    expect(asMeta.authorization_endpoint).toBe(`${baseUrl}/authorize`);
    expect(asMeta.token_endpoint).toBe(`${baseUrl}/token`);
    expect(asMeta.revocation_endpoint).toBe(`${baseUrl}/revoke`);
    expect(asMeta.code_challenge_methods_supported).toEqual(["S256"]);
    expect(asMeta.token_endpoint_auth_methods_supported).toContain(
      "client_secret_basic",
    );
    expect(asMeta.token_endpoint_auth_methods_supported).toContain(
      "client_secret_post",
    );
  });

  it("manages OAuth clients via CRUD endpoints with user isolation and one-time secret", async () => {
    const owner = await createAccount();
    const otherUser = await createAccount();

    // Unauthenticated listing is rejected
    const unauthRes = await fetch(`${baseUrl}/api/auth/oauth-clients`);
    expect(unauthRes.status).toBe(401);

    // Create client
    const createRes = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: owner.cookie,
      },
      body: JSON.stringify({
        name: "Gemini App",
        redirectUris: ["https://antigravity.google/oauth-callback"],
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      success: boolean;
      client: {
        clientId: string;
        name: string;
        redirectUris: string[];
        clientSecretHash?: string;
      };
      clientSecret: string;
    };
    expect(created.success).toBe(true);
    expect(created.client.name).toBe("Gemini App");
    expect(created.client.clientId).toMatch(/^mcp_/);
    expect(created.clientSecret).toMatch(/^mcp_sec_/);
    expect(created.client.clientSecretHash).toBeUndefined();

    // List clients returns metadata only (no secret)
    const listRes = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      headers: { Cookie: owner.cookie },
    });
    expect(listRes.status).toBe(200);
    const listed = (await listRes.json()) as {
      clients: Array<{ clientId: string; clientSecret?: string }>;
    };
    expect(listed.clients).toHaveLength(1);
    expect(listed.clients[0].clientId).toBe(created.client.clientId);
    expect(listed.clients[0].clientSecret).toBeUndefined();

    // Other user cannot update or delete owner's client
    const otherUpdate = await fetch(
      `${baseUrl}/api/auth/oauth-clients/${created.client.clientId}`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Cookie: otherUser.cookie,
        },
        body: JSON.stringify({
          name: "Hijacked",
          redirectUris: ["https://evil.example/cb"],
        }),
      },
    );
    expect(otherUpdate.status).toBe(404);

    // Owner updates redirect URIs
    const updateRes = await fetch(
      `${baseUrl}/api/auth/oauth-clients/${created.client.clientId}`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Cookie: owner.cookie,
        },
        body: JSON.stringify({
          name: "Gemini App Prod",
          redirectUris: [
            "https://antigravity.google/oauth-callback",
            "http://localhost/callback",
          ],
        }),
      },
    );
    expect(updateRes.status).toBe(200);
    const updated = (await updateRes.json()) as {
      client: { name: string; redirectUris: string[] };
    };
    expect(updated.client.name).toBe("Gemini App Prod");
    expect(updated.client.redirectUris).toHaveLength(2);

    // Owner deletes client
    const deleteRes = await fetch(
      `${baseUrl}/api/auth/oauth-clients/${created.client.clientId}`,
      {
        method: "DELETE",
        headers: { Cookie: owner.cookie },
      },
    );
    expect(deleteRes.status).toBe(200);

    const afterList = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      headers: { Cookie: owner.cookie },
    });
    const afterJson = (await afterList.json()) as { clients: unknown[] };
    expect(afterJson.clients).toHaveLength(0);
  });

  it("completes full OAuth 2.1 Authorization Code + PKCE flow, refresh rotation, /mcp calls, and revocation", async () => {
    const account = await createAccount();

    const clientCreate = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "Gemini Custom MCP",
        redirectUris: ["http://localhost/callback"],
      }),
    });
    const {
      client: { clientId },
      clientSecret,
    } = (await clientCreate.json()) as {
      client: { clientId: string };
      clientSecret: string;
    };

    const { verifier, challenge } = createPkcePair();
    // Loopback port flexibility per RFC 8252
    const redirectUri = "http://localhost:54321/callback";
    const state = "opaque-state-123";

    // Unregistered redirect_uri is rejected directly with 400
    const badRedirectRes = await fetch(
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent("https://unregistered.example/cb")}&code_challenge=${challenge}&code_challenge_method=S256`,
    );
    expect(badRedirectRes.status).toBe(400);

    // GET /authorize renders consent form (without cookie, prompts for Secret ID)
    const authUrl =
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}&state=${state}` +
      `&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&scope=mcp`;

    const authGet = await fetch(authUrl);
    expect(authGet.status).toBe(200);
    const html = await authGet.text();
    expect(html).toContain("Authorize Gemini Custom MCP");
    expect(html).toContain('name="secret_id"');
    const csrfToken = extractCsrfToken(html);
    const csrfCookie = extractOAuthCsrfCookie(authGet);

    // Submitting invalid Secret ID stays on page with 401
    const badSecretPost = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: csrfCookie,
      },
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        state,
        code_challenge: challenge,
        code_challenge_method: "S256",
        scope: "mcp",
        csrf_token: csrfToken,
        secret_id: "wrong-secret-id",
        action: "approve",
      }),
    });
    expect(badSecretPost.status).toBe(401);
    expect(await badSecretPost.text()).toContain("Invalid Secret ID");

    // Clicking Deny redirects back with error=access_denied
    const denyPost = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: csrfCookie,
      },
      redirect: "manual",
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        state,
        code_challenge: challenge,
        code_challenge_method: "S256",
        scope: "mcp",
        csrf_token: csrfToken,
        action: "deny",
      }),
    });
    expect(denyPost.status).toBe(302);
    const denyLocation = new URL(denyPost.headers.get("location")!);
    expect(denyLocation.searchParams.get("error")).toBe("access_denied");
    expect(denyLocation.searchParams.get("state")).toBe(state);

    // Approving with valid Secret ID issues a single-use authorization code
    const approvePost = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: csrfCookie,
      },
      redirect: "manual",
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        state,
        code_challenge: challenge,
        code_challenge_method: "S256",
        scope: "mcp",
        csrf_token: csrfToken,
        secret_id: account.secureId,
        action: "approve",
      }),
    });
    expect(approvePost.status).toBe(302);
    const approveLocation = new URL(approvePost.headers.get("location")!);
    const code = approveLocation.searchParams.get("code")!;
    expect(code).toMatch(/^mcp_code_/);
    expect(approveLocation.searchParams.get("state")).toBe(state);

    // Wrong code_verifier is rejected (and consumes the code cleanly)
    const badVerifierRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        code_verifier: "wrong-verifier",
        redirect_uri: redirectUri,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(badVerifierRes.status).toBe(400);

    // Second GET + POST using the session cookie (no secret_id field needed)
    const cookieAuthGet = await fetch(authUrl, {
      headers: { Cookie: account.cookie },
    });
    expect(cookieAuthGet.status).toBe(200);
    const cookieHtml = await cookieAuthGet.text();
    expect(cookieHtml).toContain(account.username);
    const cookieCsrf = extractCsrfToken(cookieHtml);
    const cookieAuthCsrfCookie = extractOAuthCsrfCookie(cookieAuthGet);

    const cookieApprove = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `${account.cookie}; ${cookieAuthCsrfCookie}`,
      },
      redirect: "manual",
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        state,
        code_challenge: challenge,
        code_challenge_method: "S256",
        scope: "mcp",
        csrf_token: cookieCsrf,
        action: "approve",
      }),
    });
    expect(cookieApprove.status).toBe(302);
    const code2 = new URL(
      cookieApprove.headers.get("location")!,
    ).searchParams.get("code")!;

    // Exchange authorization code using HTTP Basic Auth (client_secret_basic)
    const basicCreds = Buffer.from(
      `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`,
    ).toString("base64");

    const tokenRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${basicCreds}`,
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code2,
        code_verifier: verifier,
        redirect_uri: redirectUri,
      }),
    });
    expect(tokenRes.status).toBe(200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
      refresh_token: string;
      token_type: string;
      expires_in: number;
      scope: string;
    };
    expect(tokens.access_token).toMatch(/^mcp_at_/);
    expect(tokens.refresh_token).toMatch(/^mcp_rt_/);
    expect(tokens.token_type).toBe("Bearer");

    // Replaying single-use code is rejected
    const replayRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${basicCreds}`,
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code2,
        code_verifier: verifier,
        redirect_uri: redirectUri,
      }),
    });
    expect(replayRes.status).toBe(400);

    // Call /mcp with the issued OAuth Bearer access token
    const mcpCallRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${tokens.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "whoami", arguments: { note: "via-oauth" } },
      }),
    });
    expect(mcpCallRes.status).toBe(200);
    const mcpJson = (await mcpCallRes.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const whoami = JSON.parse(mcpJson.result.content[0].text) as {
      userId: number;
      username: string;
      note: string;
    };
    expect(whoami.userId).toBe(account.userId);
    expect(whoami.username).toBe(account.username);
    expect(whoami.note).toBe("via-oauth");

    // Refresh token rotation using client_secret_post
    const refreshRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(refreshRes.status).toBe(200);
    const refreshed = (await refreshRes.json()) as {
      access_token: string;
      refresh_token: string;
    };
    expect(refreshed.access_token).not.toBe(tokens.access_token);
    expect(refreshed.refresh_token).not.toBe(tokens.refresh_token);

    // Previous access token was rotated out
    const oldTokenMcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${tokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(oldTokenMcpRes.status).toBe(401);

    // Revoke refreshed token
    const revokeRes = await fetch(`${baseUrl}/revoke`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${basicCreds}`,
      },
      body: new URLSearchParams({
        token: refreshed.access_token,
      }),
    });
    expect(revokeRes.status).toBe(200);

    // Revoked token is rejected by /mcp
    const revokedMcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${refreshed.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    });
    expect(revokedMcpRes.status).toBe(401);
  });

  it("supports trailing path wildcards for Google redirect relays while rejecting host/prefix mismatches", async () => {
    const account = await createAccount();

    // Wildcard hostnames are rejected during client registration
    const badWildcardHost = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "Invalid Host Wildcard",
        redirectUris: ["https://*.googleusercontent.com/r/*"],
      }),
    });
    expect(badWildcardHost.status).toBe(400);

    // Trailing path wildcard registration succeeds
    const createRes = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "Gemini Connected App",
        redirectUris: [
          "https://oauth-redirect.googleusercontent.com/r/*",
          "https://oauth-redirect-sandbox.googleusercontent.com/r/*",
          "https://oauth-redirect-test.googleusercontent.com/r/*",
        ],
      }),
    });
    expect(createRes.status).toBe(201);
    const {
      client: { clientId },
    } = (await createRes.json()) as { client: { clientId: string } };

    const { challenge } = createPkcePair();

    // Matching wildcard redirect URI renders /authorize (and CSP does not restrict form-action)
    const allowedRes = await fetch(
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent("https://oauth-redirect.googleusercontent.com/r/test-app-id")}&code_challenge=${challenge}&code_challenge_method=S256`,
    );
    expect(allowedRes.status).toBe(200);
    expect(allowedRes.headers.get("content-security-policy")).not.toContain(
      "form-action",
    );

    // Different path on same host is rejected
    const wrongPathRes = await fetch(
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent("https://oauth-redirect.googleusercontent.com/other/test-app-id")}&code_challenge=${challenge}&code_challenge_method=S256`,
    );
    expect(wrongPathRes.status).toBe(400);

    // Different host with same path prefix is rejected
    const wrongHostRes = await fetch(
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent("https://evil.example/r/test-app-id")}&code_challenge=${challenge}&code_challenge_method=S256`,
    );
    expect(wrongHostRes.status).toBe(400);
  });

  it("blocks OAuth /authorize CSRF when csrf_token is missing oauthCsrf cookie, transplanted across browsers, or submitted cross-origin", async () => {
    const victim = await createAccount();
    const attacker = await createAccount();

    const createClientRes = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: attacker.cookie,
      },
      body: JSON.stringify({
        name: "Attacker Client",
        redirectUris: ["https://attacker.example/callback"],
      }),
    });
    const {
      client: { clientId },
    } = (await createClientRes.json()) as { client: { clientId: string } };

    const { challenge } = createPkcePair();
    const redirectUri = "https://attacker.example/callback";
    const authUrl =
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`;

    // Attacker fetches /authorize to obtain a csrf_token bound to the attacker's browser cookie
    const attackerGet = await fetch(authUrl);
    const attackerCsrfToken = extractCsrfToken(await attackerGet.text());

    // Victim has their own browser's oauthCsrf cookie (or none at all)
    const victimGet = await fetch(authUrl, {
      headers: { Cookie: victim.cookie },
    });
    const victimCsrfCookie = extractOAuthCsrfCookie(victimGet);

    // 1. Cross-site form POST without oauthCsrf cookie is rejected (no code issued)
    const missingCookiePost = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: victim.cookie,
      },
      redirect: "manual",
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        csrf_token: attackerCsrfToken,
        action: "approve",
      }),
    });
    expect(missingCookiePost.status).toBe(400);
    expect(missingCookiePost.headers.get("location")).toBeNull();

    // 2. Submitting attacker's csrf_token alongside victim's oauthCsrf cookie is rejected
    const transplantedTokenPost = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `${victim.cookie}; ${victimCsrfCookie}`,
      },
      redirect: "manual",
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        csrf_token: attackerCsrfToken,
        action: "approve",
      }),
    });
    expect(transplantedTokenPost.status).toBe(400);
    expect(transplantedTokenPost.headers.get("location")).toBeNull();

    // 3. Cross-origin / cross-site POST /authorize is blocked with 403
    const crossOriginPost = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `${victim.cookie}; ${victimCsrfCookie}`,
        Origin: "https://attacker.example",
        "Sec-Fetch-Site": "cross-site",
      },
      redirect: "manual",
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        csrf_token: attackerCsrfToken,
        action: "approve",
      }),
    });
    expect(crossOriginPost.status).toBe(403);
    expect(crossOriginPost.headers.get("location")).toBeNull();
  });

  it("sets Referrer-Policy: same-origin on /authorize and allows Origin: null only when Sec-Fetch-Site is same-origin", async () => {
    const account = await createAccount();

    const createClientRes = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "Null Origin Test Client",
        redirectUris: ["https://client.example/callback"],
      }),
    });
    const {
      client: { clientId },
    } = (await createClientRes.json()) as { client: { clientId: string } };

    const { challenge } = createPkcePair();
    const redirectUri = "https://client.example/callback";
    const authUrl =
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`;

    const getRes = await fetch(authUrl, {
      headers: { Cookie: account.cookie },
    });
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("referrer-policy")).toBe("same-origin");
    const csrfCookie = extractOAuthCsrfCookie(getRes);
    const csrfToken = extractCsrfToken(await getRes.text());

    const formBody = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      code_challenge: challenge,
      code_challenge_method: "S256",
      csrf_token: csrfToken,
      action: "approve",
    });

    // Origin: null without Sec-Fetch-Site: same-origin remains blocked
    const nullOriginNoSecFetch = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `${account.cookie}; ${csrfCookie}`,
        Origin: "null",
      },
      redirect: "manual",
      body: formBody,
    });
    expect(nullOriginNoSecFetch.status).toBe(403);

    // Origin: null with Sec-Fetch-Site: cross-site remains blocked
    const nullOriginCrossSite = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `${account.cookie}; ${csrfCookie}`,
        Origin: "null",
        "Sec-Fetch-Site": "cross-site",
      },
      redirect: "manual",
      body: formBody,
    });
    expect(nullOriginCrossSite.status).toBe(403);

    // Origin: null with browser-enforced Sec-Fetch-Site: same-origin succeeds
    const nullOriginSameOrigin = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `${account.cookie}; ${csrfCookie}`,
        Origin: "null",
        "Sec-Fetch-Site": "same-origin",
      },
      redirect: "manual",
      body: formBody,
    });
    expect(nullOriginSameOrigin.status).toBe(302);
    const location = new URL(nullOriginSameOrigin.headers.get("location")!);
    expect(location.origin + location.pathname).toBe(redirectUri);
    expect(location.searchParams.get("code")).toBeTruthy();
  });

  it("prevents concurrent authorization code replay and consumes codes on failed PKCE verification", async () => {
    const account = await createAccount();

    const clientCreate = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "Race Test Client",
        redirectUris: ["http://localhost/callback"],
      }),
    });
    const {
      client: { clientId },
      clientSecret,
    } = (await clientCreate.json()) as {
      client: { clientId: string };
      clientSecret: string;
    };

    const redirectUri = "http://localhost:54321/callback";

    async function issueAuthCode(challenge: string): Promise<string> {
      const authUrl =
        `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(challenge)}` +
        `&code_challenge_method=S256&scope=mcp`;
      const getRes = await fetch(authUrl, { headers: { Cookie: account.cookie } });
      const csrfToken = extractCsrfToken(await getRes.text());
      const csrfCookie = extractOAuthCsrfCookie(getRes);
      const postRes = await fetch(`${baseUrl}/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: `${account.cookie}; ${csrfCookie}`,
        },
        redirect: "manual",
        body: new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: "code",
          code_challenge: challenge,
          code_challenge_method: "S256",
          scope: "mcp",
          csrf_token: csrfToken,
          action: "approve",
        }),
      });
      return new URL(postRes.headers.get("location")!).searchParams.get("code")!;
    }

    // 1. Failed PKCE verification consumes the code so a subsequent valid verifier cannot redeem it
    const pkce1 = createPkcePair();
    const badAttemptCode = await issueAuthCode(pkce1.challenge);

    const badVerifierRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: badAttemptCode,
        code_verifier: "wrong-verifier",
        redirect_uri: redirectUri,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(badVerifierRes.status).toBe(400);

    const followUpValidRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: badAttemptCode,
        code_verifier: pkce1.verifier,
        redirect_uri: redirectUri,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(followUpValidRes.status).toBe(400);

    // 2. Concurrent POST /token requests with the same code issue at most one token pair
    const pkce2 = createPkcePair();
    const raceCode = await issueAuthCode(pkce2.challenge);

    const raceResponses = await Promise.all(
      Array.from({ length: 5 }, () =>
        fetch(`${baseUrl}/token`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code: raceCode,
            code_verifier: pkce2.verifier,
            redirect_uri: redirectUri,
            client_id: clientId,
            client_secret: clientSecret,
          }),
        }),
      ),
    );

    const successes = raceResponses.filter((r) => r.status === 200);
    const failures = raceResponses.filter((r) => r.status === 400);
    expect(successes).toHaveLength(1);
    expect(failures).toHaveLength(4);

    const issuedRows = await getDataSource()
      .getRepository(OAuthToken)
      .find({ where: { clientId } });
    expect(issuedRows).toHaveLength(1);
  });

  it("prevents concurrent and sequential refresh token reuse and revokes the token family", async () => {
    const account = await createAccount();

    const clientCreate = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "Refresh Race Client",
        redirectUris: ["http://localhost/callback"],
      }),
    });
    const {
      client: { clientId },
      clientSecret,
    } = (await clientCreate.json()) as {
      client: { clientId: string };
      clientSecret: string;
    };

    const redirectUri = "http://localhost:54321/callback";

    async function obtainInitialTokens() {
      const { verifier, challenge } = createPkcePair();
      const authUrl =
        `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(challenge)}` +
        `&code_challenge_method=S256&scope=mcp`;
      const getRes = await fetch(authUrl, { headers: { Cookie: account.cookie } });
      const csrfToken = extractCsrfToken(await getRes.text());
      const csrfCookie = extractOAuthCsrfCookie(getRes);
      const postRes = await fetch(`${baseUrl}/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: `${account.cookie}; ${csrfCookie}`,
        },
        redirect: "manual",
        body: new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: "code",
          code_challenge: challenge,
          code_challenge_method: "S256",
          scope: "mcp",
          csrf_token: csrfToken,
          action: "approve",
        }),
      });
      const code = new URL(postRes.headers.get("location")!).searchParams.get("code")!;

      const tokenRes = await fetch(`${baseUrl}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          code_verifier: verifier,
          redirect_uri: redirectUri,
          client_id: clientId,
          client_secret: clientSecret,
        }),
      });
      expect(tokenRes.status).toBe(200);
      return (await tokenRes.json()) as {
        access_token: string;
        refresh_token: string;
      };
    }

    // 1. Concurrent refresh token reuse: at most 1 succeeds and the token family is revoked
    const initialTokens = await obtainInitialTokens();
    const concurrentRefreshResponses = await Promise.all(
      Array.from({ length: 5 }, () =>
        fetch(`${baseUrl}/token`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "refresh_token",
            refresh_token: initialTokens.refresh_token,
            client_id: clientId,
            client_secret: clientSecret,
          }),
        }),
      ),
    );

    const refreshSuccesses = concurrentRefreshResponses.filter(
      (r) => r.status === 200,
    );
    const refreshFailures = concurrentRefreshResponses.filter(
      (r) => r.status === 400,
    );
    expect(refreshSuccesses).toHaveLength(1);
    expect(refreshFailures).toHaveLength(4);

    const winnerTokens = (await refreshSuccesses[0].json()) as {
      access_token: string;
      refresh_token: string;
    };

    // Concurrent replay must revoke the entire family (including the winner's tokens)
    const winnerMcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${winnerTokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(winnerMcpRes.status).toBe(401);

    const winnerRefreshRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: winnerTokens.refresh_token,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(winnerRefreshRes.status).toBe(400);

    // 2. Sequential replay of an older rotated refresh token revokes the active family
    const tokens1 = await obtainInitialTokens();
    const rot1Res = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tokens1.refresh_token,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(rot1Res.status).toBe(200);
    const tokens2 = (await rot1Res.json()) as {
      access_token: string;
      refresh_token: string;
    };

    const rot2Res = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tokens2.refresh_token,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(rot2Res.status).toBe(200);
    const tokens3 = (await rot2Res.json()) as {
      access_token: string;
      refresh_token: string;
    };

    // Replay the oldest refresh token (tokens1)
    const replayOldRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tokens1.refresh_token,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(replayOldRes.status).toBe(400);

    // Active tokens3 must now be revoked
    const activeMcpAfterReplay = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${tokens3.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(activeMcpAfterReplay.status).toBe(401);
  });

  it("serializes cross-process SQLite transactions with BEGIN IMMEDIATE and busy_timeout", async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "backend-core-oauth-tx-"));
    const dbPath = path.join(tempDir, "concurrent.sqlite");

    const ds1 = new DataSource({
      type: "better-sqlite3",
      database: dbPath,
      driver: BunSqliteDriver as any,
      entities: [User, UserData, OAuthClient, OAuthAuthorizationCode, OAuthToken],
      synchronize: true,
      logging: false,
      enableWAL: true,
    });

    try {
      await ds1.initialize();

      const now = new Date();
      await ds1.getRepository(OAuthAuthorizationCode).save({
        codeHash: "cross_proc_hash",
        clientId: "client_1",
        userId: 1,
        redirectUri: "http://localhost/cb",
        codeChallenge: null,
        scopes: ["mcp"],
        resource: null,
        expiresAt: new Date(now.getTime() + 60_000),
        createdAt: now,
      });

      const workerScript = `
        import "reflect-metadata";
        import { DataSource } from "typeorm";
        import {
          BunSqliteDriver,
          OAuthAuthorizationCode,
          OAuthClient,
          OAuthToken,
          User,
          UserData,
        } from "./src/db";

        const dbPath = process.env.TEST_DB_PATH;
        const ds = new DataSource({
          type: "better-sqlite3",
          database: dbPath,
          driver: BunSqliteDriver,
          entities: [User, UserData, OAuthClient, OAuthAuthorizationCode, OAuthToken],
          synchronize: false,
          logging: false,
          enableWAL: true,
        });
        await ds.initialize();
        const won = await ds.transaction(async (manager) => {
          const codeRepo = manager.getRepository(OAuthAuthorizationCode);
          const record = await codeRepo.findOne({ where: { codeHash: "cross_proc_hash" } });
          if (!record) return false;
          const del = await codeRepo.delete({ codeHash: "cross_proc_hash", clientId: "client_1" });
          return del.affected === 1;
        });
        await ds.destroy();
        console.log(JSON.stringify({ won }));
      `;

      // Hold an IMMEDIATE transaction in ds1 briefly while a second OS process tries to consume the same code
      const localAttempt = ds1.transaction(async (manager) => {
        const codeRepo = manager.getRepository(OAuthAuthorizationCode);
        const record = await codeRepo.findOne({
          where: { codeHash: "cross_proc_hash" },
        });
        if (!record) return false;
        await new Promise((resolve) => setTimeout(resolve, 100));
        const del = await codeRepo.delete({
          codeHash: "cross_proc_hash",
          clientId: "client_1",
        });
        return del.affected === 1;
      });

      const proc = Bun.spawn(["bun", "-e", workerScript], {
        cwd: process.cwd(),
        env: { ...process.env, TEST_DB_PATH: dbPath },
        stdout: "pipe",
        stderr: "pipe",
      });

      const [localWon, procExit, procStdout, procStderr] = await Promise.all([
        localAttempt,
        proc.exited,
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
      ]);

      expect(procExit).toBe(0);
      if (procStderr.trim()) {
        throw new Error(`Child process stderr: ${procStderr}`);
      }
      const { won: remoteWon } = JSON.parse(procStdout.trim()) as { won: boolean };

      expect([localWon, remoteWon].filter(Boolean)).toHaveLength(1);
    } finally {
      if (ds1.isInitialized) await ds1.destroy();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("revokes active OAuth tokens and pending authorization codes when Secret ID is rotated unless disabled", async () => {
    const account = await createAccount();

    // Register an OAuth client
    const clientCreate = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "Secret Rotation Test Client",
        redirectUris: ["http://localhost/callback"],
      }),
    });
    expect(clientCreate.status).toBe(201);
    const {
      client: { clientId },
      clientSecret,
    } = (await clientCreate.json()) as {
      client: { clientId: string };
      clientSecret: string;
    };

    const issueAuthCode = async () => {
      const pkce = createPkcePair();
      const authQuery = new URLSearchParams({
        response_type: "code",
        client_id: clientId,
        redirect_uri: "http://localhost/callback",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        state: "rot-state",
      });
      const getAuth = await fetch(`${baseUrl}/authorize?${authQuery.toString()}`, {
        headers: { Cookie: account.cookie },
      });
      expect(getAuth.status).toBe(200);
      const csrfToken = extractCsrfToken(await getAuth.text());
      const csrfCookie = extractOAuthCsrfCookie(getAuth);

      const postAuth = await fetch(`${baseUrl}/authorize`, {
        method: "POST",
        redirect: "manual",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: `${account.cookie}; ${csrfCookie}`,
        },
        body: new URLSearchParams({
          client_id: clientId,
          redirect_uri: "http://localhost/callback",
          response_type: "code",
          scope: "mcp",
          state: "rot-state",
          code_challenge: pkce.challenge,
          code_challenge_method: "S256",
          csrf_token: csrfToken,
          action: "approve",
        }),
      });
      expect(postAuth.status).toBe(302);
      const code = new URL(postAuth.headers.get("location")!).searchParams.get("code")!;
      return { code, verifier: pkce.verifier };
    };

    // 1. Issue an active token pair and a second pending (unredeemed) authorization code
    const firstGrant = await issueAuthCode();
    const tokenRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: clientId,
        client_secret: clientSecret,
        code: firstGrant.code,
        code_verifier: firstGrant.verifier,
        redirect_uri: "http://localhost/callback",
      }),
    });
    expect(tokenRes.status).toBe(200);
    const issuedTokens = (await tokenRes.json()) as {
      access_token: string;
      refresh_token: string;
    };

    const pendingGrant = await issueAuthCode();

    // Confirm the access token works prior to Secret ID rotation
    const mcpBefore = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${issuedTokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(mcpBefore.status).toBe(200);

    // 2. Rotate Secret ID via POST /api/auth/generate-id (defaults to revoking OAuth tokens/codes)
    const rotateRes = await fetch(`${baseUrl}/api/auth/generate-id`, {
      method: "POST",
      headers: { Cookie: account.cookie },
    });
    expect(rotateRes.status).toBe(200);
    const rotateJson = (await rotateRes.json()) as {
      secureId: string;
      oauthTokensRevoked: boolean;
    };
    expect(rotateJson.oauthTokensRevoked).toBe(true);
    const rotatedCookie = rotateRes.headers.get("set-cookie")?.split(";")[0] ?? "";

    // Previously issued access token must now be rejected on /mcp
    const mcpAfter = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${issuedTokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(mcpAfter.status).toBe(401);

    // Previously issued refresh token must now be rejected on /token
    const refreshAfter = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientId,
        client_secret: clientSecret,
        refresh_token: issuedTokens.refresh_token,
      }),
    });
    expect(refreshAfter.status).toBe(400);

    // Pending authorization code must also have been deleted
    const pendingExchangeAfter = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: clientId,
        client_secret: clientSecret,
        code: pendingGrant.code,
        code_verifier: pendingGrant.verifier,
        redirect_uri: "http://localhost/callback",
      }),
    });
    expect(pendingExchangeAfter.status).toBe(400);

    // 3. Re-authorize with the rotated cookie and verify `revokeOAuthTokens: false` preserves active tokens
    account.cookie = rotatedCookie;
    const secondGrant = await issueAuthCode();
    const secondTokenRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: clientId,
        client_secret: clientSecret,
        code: secondGrant.code,
        code_verifier: secondGrant.verifier,
        redirect_uri: "http://localhost/callback",
      }),
    });
    expect(secondTokenRes.status).toBe(200);
    const secondTokens = (await secondTokenRes.json()) as {
      access_token: string;
    };

    const optOutRotateRes = await fetch(`${baseUrl}/api/auth/generate-id`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: rotatedCookie,
      },
      body: JSON.stringify({ revokeOAuthTokens: false }),
    });
    expect(optOutRotateRes.status).toBe(200);
    const optOutJson = (await optOutRotateRes.json()) as {
      oauthTokensRevoked: boolean;
    };
    expect(optOutJson.oauthTokensRevoked).toBe(false);

    const mcpPreserved = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${secondTokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    });
    expect(mcpPreserved.status).toBe(200);
  });

  it("enforces mandatory PKCE S256 and RFC 7636 lengths/formats on /authorize and /token", async () => {
    const account = await createAccount();

    const clientCreate = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "PKCE Enforcement Client",
        redirectUris: ["http://localhost/callback"],
      }),
    });
    const {
      client: { clientId },
      clientSecret,
    } = (await clientCreate.json()) as {
      client: { clientId: string };
      clientSecret: string;
    };

    const redirectUri = "http://localhost:54321/callback";
    const pkce = createPkcePair();

    // 1. Omitting code_challenge on GET /authorize redirects with invalid_request
    const missingChallengeRes = await fetch(
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&state=s1`,
      { redirect: "manual" },
    );
    expect(missingChallengeRes.status).toBe(302);
    expect(
      new URL(missingChallengeRes.headers.get("location")!).searchParams.get(
        "error",
      ),
    ).toBe("invalid_request");

    // 2. Plain or missing code_challenge_method is rejected
    const plainMethodRes = await fetch(
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=plain`,
      { redirect: "manual" },
    );
    expect(plainMethodRes.status).toBe(302);
    expect(
      new URL(plainMethodRes.headers.get("location")!).searchParams.get("error"),
    ).toBe("invalid_request");

    // 3. Non-S256-length or invalid-character code_challenge is rejected
    const shortChallengeRes = await fetch(
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=too-short&code_challenge_method=S256`,
      { redirect: "manual" },
    );
    expect(shortChallengeRes.status).toBe(302);
    expect(
      new URL(shortChallengeRes.headers.get("location")!).searchParams.get(
        "error",
      ),
    ).toBe("invalid_request");

    // Helper to mint a valid code via POST /authorize
    const issueValidCode = async () => {
      const authUrl =
        `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}` +
        `&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256`;
      const getRes = await fetch(authUrl, { headers: { Cookie: account.cookie } });
      expect(getRes.status).toBe(200);
      const csrfToken = extractCsrfToken(await getRes.text());
      const csrfCookie = extractOAuthCsrfCookie(getRes);
      const postRes = await fetch(`${baseUrl}/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: `${account.cookie}; ${csrfCookie}`,
        },
        redirect: "manual",
        body: new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: "code",
          code_challenge: pkce.challenge,
          code_challenge_method: "S256",
          csrf_token: csrfToken,
          action: "approve",
        }),
      });
      return new URL(postRes.headers.get("location")!).searchParams.get("code")!;
    };

    // 4. Omitting code_verifier on POST /token is rejected
    const code1 = await issueValidCode();
    const missingVerifierRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code1,
        redirect_uri: redirectUri,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(missingVerifierRes.status).toBe(400);
    expect(((await missingVerifierRes.json()) as { error: string }).error).toBe(
      "invalid_request",
    );

    // 5. Overlong or invalid-charset code_verifier (>128 chars or invalid char) is rejected per RFC 7636
    const code2 = await issueValidCode();
    const overlongVerifierRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code2,
        code_verifier: "a".repeat(129),
        redirect_uri: redirectUri,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(overlongVerifierRes.status).toBe(400);

    // 6. Legacy DB authorization code with codeChallenge=null cannot be redeemed without PKCE
    const legacyCode = "mcp_code_legacy_without_pkce";
    const now = new Date();
    await getDataSource()
      .getRepository(OAuthAuthorizationCode)
      .save({
        codeHash: crypto.createHash("sha256").update(legacyCode).digest("hex"),
        clientId,
        userId: account.userId,
        redirectUri,
        codeChallenge: null,
        scopes: ["mcp"],
        resource: null,
        expiresAt: new Date(now.getTime() + 60_000),
        createdAt: now,
      });

    const legacyExchangeRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: legacyCode,
        code_verifier: pkce.verifier,
        redirect_uri: redirectUri,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(legacyExchangeRes.status).toBe(400);
  });

  it("requires redirect_uri on /token to match the authorization request", async () => {
    const account = await createAccount();

    const clientCreate = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "Redirect Binding Client",
        redirectUris: ["http://localhost/callback"],
      }),
    });
    const {
      client: { clientId },
      clientSecret,
    } = (await clientCreate.json()) as {
      client: { clientId: string };
      clientSecret: string;
    };

    const redirectUri = "http://localhost:54321/callback";
    const pkce = createPkcePair();

    const issueCode = async () => {
      const getRes = await fetch(
        `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256`,
        { headers: { Cookie: account.cookie } },
      );
      const csrfToken = extractCsrfToken(await getRes.text());
      const csrfCookie = extractOAuthCsrfCookie(getRes);
      const postRes = await fetch(`${baseUrl}/authorize`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: `${account.cookie}; ${csrfCookie}`,
        },
        redirect: "manual",
        body: new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: "code",
          code_challenge: pkce.challenge,
          code_challenge_method: "S256",
          csrf_token: csrfToken,
          action: "approve",
        }),
      });
      return new URL(postRes.headers.get("location")!).searchParams.get("code")!;
    };

    // Omitting redirect_uri on POST /token must be rejected
    const code1 = await issueCode();
    const omittedRedirectRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code1,
        code_verifier: pkce.verifier,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(omittedRedirectRes.status).toBe(400);
    expect(((await omittedRedirectRes.json()) as { error: string }).error).toBe(
      "invalid_request",
    );

    // Mismatched redirect_uri on POST /token must be rejected
    const code2 = await issueCode();
    const mismatchedRedirectRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code2,
        code_verifier: pkce.verifier,
        redirect_uri: "http://localhost:9999/callback",
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(mismatchedRedirectRes.status).toBe(400);
    expect(
      ((await mismatchedRedirectRes.json()) as { error: string }).error,
    ).toBe("invalid_grant");
  });

  it("disallows root-level and partial-segment redirect URI wildcards during registration and /authorize", async () => {
    const account = await createAccount();

    const invalidPatterns = [
      "https://example.com/*",
      "https://example.com//*",
      "https://example.com/r*",
      "https://example.com/r/*?foo=bar",
      "https://example.com/r/*#frag",
      "https://user:pass@example.com/r/*",
    ];

    for (const badUri of invalidPatterns) {
      const res = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: account.cookie,
        },
        body: JSON.stringify({
          name: "Bad Wildcard Client",
          redirectUris: [badUri],
        }),
      });
      expect(res.status).toBe(400);
    }

    // Even if a legacy root-level wildcard exists in DB, /authorize rejects it
    const now = new Date();
    const legacyClientId = "mcp_legacy_root_wildcard";
    await getDataSource()
      .getRepository(OAuthClient)
      .save({
        clientId: legacyClientId,
        userId: account.userId,
        name: "Legacy Root Wildcard",
        clientSecretHash: crypto
          .createHash("sha256")
          .update("secret")
          .digest("hex"),
        redirectUris: ["https://example.com/*"],
        createdAt: now,
        updatedAt: now,
      });

    const { challenge } = createPkcePair();
    const legacyAuthRes = await fetch(
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(legacyClientId)}&redirect_uri=${encodeURIComponent("https://example.com/any/path")}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`,
    );
    expect(legacyAuthRes.status).toBe(400);
  });

  it("validates OAuth scope and resource at issuance and /mcp verification", async () => {
    const account = await createAccount();

    const clientCreate = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "Scope & Resource Client",
        redirectUris: ["http://localhost/callback"],
      }),
    });
    const {
      client: { clientId },
      clientSecret,
    } = (await clientCreate.json()) as {
      client: { clientId: string };
      clientSecret: string;
    };

    const redirectUri = "http://localhost:54321/callback";
    const pkce = createPkcePair();
    const validResource = `${baseUrl}/mcp`;

    // 1. Unsupported scope on /authorize redirects with invalid_scope
    const badScopeRes = await fetch(
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256&scope=${encodeURIComponent("mcp admin")}`,
      { redirect: "manual" },
    );
    expect(badScopeRes.status).toBe(302);
    expect(
      new URL(badScopeRes.headers.get("location")!).searchParams.get("error"),
    ).toBe("invalid_scope");

    // 2. Foreign or malformed resource on /authorize redirects with invalid_target
    for (const badResource of [
      "https://evil.example/mcp",
      `${baseUrl}/other`,
      `${baseUrl}/mcp#fragment`,
      "not-a-url",
    ]) {
      const badResourceRes = await fetch(
        `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(pkce.challenge)}&code_challenge_method=S256&resource=${encodeURIComponent(badResource)}`,
        { redirect: "manual" },
      );
      expect(badResourceRes.status).toBe(302);
      expect(
        new URL(badResourceRes.headers.get("location")!).searchParams.get(
          "error",
        ),
      ).toBe("invalid_target");
    }

    // 3. Valid resource (${baseUrl}/mcp) succeeds end-to-end
    const authUrl =
      `${baseUrl}/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}` +
      `&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(pkce.challenge)}` +
      `&code_challenge_method=S256&scope=mcp&resource=${encodeURIComponent(validResource)}`;
    const getRes = await fetch(authUrl, { headers: { Cookie: account.cookie } });
    expect(getRes.status).toBe(200);
    const csrfToken = extractCsrfToken(await getRes.text());
    const csrfCookie = extractOAuthCsrfCookie(getRes);
    const postRes = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `${account.cookie}; ${csrfCookie}`,
      },
      redirect: "manual",
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        scope: "mcp",
        resource: validResource,
        csrf_token: csrfToken,
        action: "approve",
      }),
    });
    expect(postRes.status).toBe(302);
    const code = new URL(postRes.headers.get("location")!).searchParams.get(
      "code",
    )!;

    // Exchanging with a foreign resource on /token fails with invalid_target (and consumes code)
    const badTokenResourceRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        code_verifier: pkce.verifier,
        redirect_uri: redirectUri,
        resource: "https://other.example/mcp",
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(badTokenResourceRes.status).toBe(400);
    expect(
      ((await badTokenResourceRes.json()) as { error: string }).error,
    ).toBe("invalid_target");

    // Re-issue and exchange with valid resource
    const getRes2 = await fetch(authUrl, { headers: { Cookie: account.cookie } });
    const csrfToken2 = extractCsrfToken(await getRes2.text());
    const csrfCookie2 = extractOAuthCsrfCookie(getRes2);
    const postRes2 = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: `${account.cookie}; ${csrfCookie2}`,
      },
      redirect: "manual",
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        scope: "mcp",
        resource: validResource,
        csrf_token: csrfToken2,
        action: "approve",
      }),
    });
    const code2 = new URL(postRes2.headers.get("location")!).searchParams.get(
      "code",
    )!;

    const tokenRes = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code2,
        code_verifier: pkce.verifier,
        redirect_uri: redirectUri,
        resource: validResource,
        client_id: clientId,
        client_secret: clientSecret,
      }),
    });
    expect(tokenRes.status).toBe(200);
    const { access_token } = (await tokenRes.json()) as {
      access_token: string;
    };

    // Valid token works on /mcp
    const validMcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(validMcpRes.status).toBe(200);

    // Direct verification rejects mismatched resource
    expect(
      await findUserByOAuthAccessToken(access_token, {
        expectedResource: "https://other.example/mcp",
      }),
    ).toBeNull();
    expect(
      await findUserByOAuthAccessToken(access_token, {
        expectedResource: validResource,
      }),
    ).not.toBeNull();

    // 4. Tokens persisted with invalid scope or foreign resource are rejected at /mcp verification
    const now = new Date();
    const tokenRepo = getDataSource().getRepository(OAuthToken);

    const wrongScopeToken = "mcp_at_wrong_scope_token";
    await tokenRepo.save({
      id: "tok_wrong_scope",
      familyId: "tok_wrong_scope",
      accessTokenHash: crypto
        .createHash("sha256")
        .update(wrongScopeToken)
        .digest("hex"),
      refreshTokenHash: crypto
        .createHash("sha256")
        .update("mcp_rt_wrong_scope")
        .digest("hex"),
      clientId,
      userId: account.userId,
      scopes: ["read:only"],
      resource: validResource,
      accessTokenExpiresAt: new Date(now.getTime() + 60_000),
      refreshTokenExpiresAt: new Date(now.getTime() + 600_000),
      revokedAt: null,
      createdAt: now,
      updatedAt: now,
    });

    const wrongScopeMcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${wrongScopeToken}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(wrongScopeMcpRes.status).toBe(401);

    const wrongResourceToken = "mcp_at_wrong_resource_token";
    await tokenRepo.save({
      id: "tok_wrong_resource",
      familyId: "tok_wrong_resource",
      accessTokenHash: crypto
        .createHash("sha256")
        .update(wrongResourceToken)
        .digest("hex"),
      refreshTokenHash: crypto
        .createHash("sha256")
        .update("mcp_rt_wrong_resource")
        .digest("hex"),
      clientId,
      userId: account.userId,
      scopes: ["mcp"],
      resource: "https://other.example/mcp",
      accessTokenExpiresAt: new Date(now.getTime() + 60_000),
      refreshTokenExpiresAt: new Date(now.getTime() + 600_000),
      revokedAt: null,
      createdAt: now,
      updatedAt: now,
    });

    const wrongResourceMcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${wrongResourceToken}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    });
    expect(wrongResourceMcpRes.status).toBe(401);
  });

  it("sets strict consent-page CSP on /authorize and ignores malformed Host headers in OAuth metadata", async () => {
    const account = await createAccount();
    const createClientRes = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: account.cookie,
      },
      body: JSON.stringify({
        name: "CSP Check Client",
        redirectUris: ["http://127.0.0.1:4567/callback"],
      }),
    });
    expect(createClientRes.status).toBe(201);
    const { client } = (await createClientRes.json()) as {
      client: { clientId: string };
    };

    const { challenge } = createPkcePair();
    const authorizeUrl = new URL(`${baseUrl}/authorize`);
    authorizeUrl.searchParams.set("client_id", client.clientId);
    authorizeUrl.searchParams.set("redirect_uri", "http://127.0.0.1:4567/callback");
    authorizeUrl.searchParams.set("response_type", "code");
    authorizeUrl.searchParams.set("code_challenge", challenge);
    authorizeUrl.searchParams.set("code_challenge_method", "S256");

    const authPageRes = await fetch(authorizeUrl.href);
    expect(authPageRes.status).toBe(200);
    const csp = authPageRes.headers.get("content-security-policy") ?? "";
    expect(csp).toContain("script-src 'none'");
    expect(csp).toContain("style-src 'unsafe-inline'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).not.toContain("form-action");

    // Malformed Host headers with userinfo or paths must not be reflected in OAuth metadata
    const badHostRes = await fetch(
      `${baseUrl}/.well-known/oauth-authorization-server`,
      {
        headers: {
          Host: "user@evil.example/path",
        },
      },
    );
    expect(badHostRes.status).toBe(200);
    const metadata = (await badHostRes.json()) as { issuer: string };
    expect(metadata.issuer).not.toContain("evil.example");
  });

  it("uses generic MCP/OAuth defaults and applies custom mcpService.configure() branding", async () => {
    const account = await createAccount();

    // Default generic metadata when unconfigured
    const defaultMetaRes = await fetch(
      `${baseUrl}/.well-known/oauth-protected-resource/mcp`,
    );
    expect(defaultMetaRes.status).toBe(200);
    const defaultMeta = (await defaultMetaRes.json()) as {
      resource_name: string;
    };
    expect(defaultMeta.resource_name).toBe("MCP Server");

    const defaultInitRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${account.secureId}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "test-client", version: "1.0.0" },
        },
      }),
    });
    expect(defaultInitRes.status).toBe(200);
    const defaultInit = (await defaultInitRes.json()) as {
      result: { serverInfo: { name: string; version: string; icons?: unknown } };
    };
    expect(defaultInit.result.serverInfo.name).toBe("mcp-server");
    expect(defaultInit.result.serverInfo.icons).toBeUndefined();

    // Custom app branding via mcpService.configure()
    try {
      mcpService.configure({
        appName: "Acme",
        serverName: "acme-mcp",
        serverVersion: "2.3.4",
        iconSvg: '<svg xmlns="http://www.w3.org/2000/svg"></svg>',
        resourceName: "Acme MCP",
        consentDescription: "Grant Acme MCP access to your widgets.",
      });
      mcpService.setDocsExtrasProvider(() => ({
        customSchemas: [{ id: "widget" }],
      }));

      const customMetaRes = await fetch(
        `${baseUrl}/.well-known/oauth-protected-resource/mcp`,
      );
      const customMeta = (await customMetaRes.json()) as {
        resource_name: string;
      };
      expect(customMeta.resource_name).toBe("Acme MCP");

      const customInitRes = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${account.secureId}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "test-client", version: "1.0.0" },
          },
        }),
      });
      const customInit = (await customInitRes.json()) as {
        result: {
          serverInfo: {
            name: string;
            version: string;
            icons?: Array<{ src: string; mimeType: string; sizes: string[] }>;
          };
        };
      };
      expect(customInit.result.serverInfo.name).toBe("acme-mcp");
      expect(customInit.result.serverInfo.version).toBe("2.3.4");
      expect(customInit.result.serverInfo.icons?.[0]?.src).toMatch(
        /^data:image\/svg\+xml;base64,/,
      );

      const docsRes = await fetch(`${baseUrl}/api/docs/mcp`);
      expect(docsRes.status).toBe(200);
      const docs = (await docsRes.json()) as {
        server: { name: string; version: string };
        oauth: { protectedResource: { resource_name: string } };
        customSchemas: Array<{ id: string }>;
      };
      expect(docs.server.name).toBe("acme-mcp");
      expect(docs.oauth.protectedResource.resource_name).toBe("Acme MCP");
      expect(docs.customSchemas).toEqual([{ id: "widget" }]);
    } finally {
      mcpService.configure(undefined);
      mcpService.setDocsExtrasProvider(undefined);
    }
  });
});
