import { describe, it, expect, beforeEach, afterEach } from "bun:test";
import type { Server } from "node:http";
import { Router } from "express";
import { z } from "zod";
import { validate } from "../src/middleware/validate";
import { createApp } from "../src/app";
import { initDb, closeDb, getRepository } from "../src/db";
import { User } from "../src/db/schema";
import { config, getBindHost } from "../src/config/env";
import {
  ELECTRON_BOOTSTRAP_HEADER,
  ELECTRON_BOOTSTRAP_SECRET_ENV_VAR,
} from "@common/lib/electron";
import { hashSecureId } from "../src/lib/crypto";
import { sseService } from "../src/services/sseService";
import { setUserData, userDataService } from "../src/services/userDataService";
import { createEventSource } from "eventsource-client";
import { logger, formatLogTimestamp, formatLogPrefix } from "@logger";
import { Database } from "bun:sqlite";

describe("Backend API & Authentication", () => {
  let server: Server;
  let baseUrl: string;

  beforeEach(async () => {
    // Provide a default user data updater callback for backend-core test isolation
    userDataService.setUserDataUpdateFunction(async () => {});

    // Isolated in-memory SQLite database for each test
    const testSqlite = new Database(":memory:");
    await initDb({ sqlite: testSqlite });

    const app = createApp();
    server = app.listen(0);
    const port = (server.address() as { port: number }).port;
    baseUrl = `http://localhost:${port}`;
  });

  afterEach(async () => {
    sseService.closeAll();
    server.close();
    await closeDb();
  });

  describe("Health check", () => {
    it("should respond with ok on /health", async () => {
      const res = await fetch(`${baseUrl}/health`);
      expect(res.status).toBe(200);
      const json = (await res.json()) as { status: string; timestamp: string };
      expect(json.status).toBe("ok");
      expect(json.timestamp).toBeDefined();
    });
  });

  describe("Account Creation (/api/auth/create)", () => {
    it("should create a new account, return crypto identifiers, and set the auth cookie", async () => {
      const res = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });

      expect(res.status).toBe(201);
      const data = (await res.json()) as {
        success: boolean;
        user: { id: number; secureId: string; createdAt: string };
        userData: any;
      };

      expect(data.success).toBe(true);
      expect(data.user.id).toBeDefined();
      expect(typeof data.user.id).toBe("number");
      expect(data.user.secureId).toBeDefined();

      // Verify crypto secureId length (64 bytes = 128 hex chars)
      expect(data.user.secureId.length).toBe(128);

      // Verify Set-Cookie header is sent
      const setCookie = res.headers.get("set-cookie");
      expect(setCookie).toBeDefined();
      expect(setCookie).toContain(`${config.cookieName}=${data.user.secureId}`);
      expect(setCookie?.toLowerCase()).toContain("httponly");
      expect(setCookie?.toLowerCase()).toContain("samesite=none");
    });
  });

  describe("Account Authentication (/api/auth/authenticate)", () => {
    it("should reject an invalid identifier with 401", async () => {
      const res = await fetch(`${baseUrl}/api/auth/authenticate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          identifier: "non-existent-random-identifier-12345",
        }),
      });

      expect(res.status).toBe(401);
      const data = (await res.json()) as { success: boolean; error: string };
      expect(data.success).toBe(false);
      expect(data.error).toContain("Invalid identifier");
    });

    it("should reject missing identifier with 400", async () => {
      const res = await fetch(`${baseUrl}/api/auth/authenticate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });

      expect(res.status).toBe(400);
      const data = (await res.json()) as { success: boolean; error: string };
      expect(data.success).toBe(false);
    });

    it("should successfully authenticate an existing identifier and set cookie", async () => {
      // 1. First create an account
      const createRes = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const createData = (await createRes.json()) as {
        user: { id: number; secureId: string };
      };
      const identifier = createData.user.secureId;

      // 2. Now authenticate with the identifier
      const authRes = await fetch(`${baseUrl}/api/auth/authenticate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier }),
      });

      expect(authRes.status).toBe(200);
      const authData = (await authRes.json()) as {
        success: boolean;
        user: { id: number; secureId: string };
      };
      expect(authData.success).toBe(true);
      expect(authData.user.id).toBe(createData.user.id);
      expect(authData.user.secureId).toBe(identifier);

      // Verify Set-Cookie header on successful auth
      const setCookie = authRes.headers.get("set-cookie");
      expect(setCookie).toBeDefined();
      expect(setCookie).toContain(`${config.cookieName}=${identifier}`);
    });
  });

  describe("User Data Endpoints (/api/user/data)", () => {
    it("should reject unauthenticated request with 401", async () => {
      const res = await fetch(`${baseUrl}/api/user/data`);
      expect(res.status).toBe(401);
      const data = (await res.json()) as { success: boolean; error: string };
      expect(data.success).toBe(false);
      expect(data.error).toContain("Authentication required");
    });

    it("should fetch user data when valid cookie is provided", async () => {
      // 1. Create an account with initial data
      const initialPayload = { credits: 500, items: ["Sample Item"] };
      const createRes = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      const createData = (await createRes.json()) as {
        user: { id: number; secureId: string };
      };
      const identifier = createData.user.secureId;

      // Initialize user data in DB
      await setUserData(createData.user.id, initialPayload);

      // 2. Fetch user data using Cookie
      const dataRes = await fetch(`${baseUrl}/api/user/data`, {
        headers: {
          Cookie: `${config.cookieName}=${identifier}`,
        },
      });

      expect(dataRes.status).toBe(200);
      const resBody = (await dataRes.json()) as {
        success: boolean;
        data: typeof initialPayload;
        user: { id: number; secureId?: string };
      };
      expect(resBody.success).toBe(true);
      expect(resBody.user.id).toBe(createData.user.id);
      // /api/user/data should not return secureId once authenticated
      expect(resBody.user.secureId).toBeUndefined();
      expect(resBody.data.credits).toBe(500);
      expect(resBody.data.items).toEqual(["Sample Item"]);
    });

    it("should retrieve updated user data", async () => {
      // 1. Create account
      const createRes = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const { user } = (await createRes.json()) as {
        user: { id: number; secureId: string };
      };
      const identifier = user.secureId;

      // 2. Update user data
      const updatedPayload = {
        version: 10,
        settings: { notifications: true, theme: "dark" },
      };
      await setUserData(user.id, updatedPayload);

      // 3. Fetch again to verify persistence
      const getRes = await fetch(`${baseUrl}/api/user/data`, {
        headers: {
          Cookie: `${config.cookieName}=${identifier}`,
        },
      });
      expect(getRes.status).toBe(200);
      const getJson = (await getRes.json()) as {
        success: boolean;
        data: typeof updatedPayload;
      };
      expect(getJson.data).toEqual(updatedPayload);
    });
  });

  describe("Session & Logout (/api/auth/me & /api/auth/logout)", () => {
    it("should verify session with /api/auth/me using cookie", async () => {
      const createRes = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const { user } = (await createRes.json()) as {
        user: { id: number; secureId: string };
      };
      const identifier = user.secureId;

      const meRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: {
          Cookie: `${config.cookieName}=${identifier}`,
        },
      });
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        success: boolean;
        user: { id: number; secureId?: string };
      };
      expect(meJson.user.id).toBe(user.id);
      // /api/auth/me should not return secureId once authenticated
      expect(meJson.user.secureId).toBeUndefined();
    });

    it("should generate a new secret ID, securely hash it in the database, and update the session cookie", async () => {
      // 1. Create account
      const createRes = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const { user } = (await createRes.json()) as {
        user: { id: number; secureId: string };
      };
      const oldSecretId = user.secureId;

      // 2. Call /api/auth/generate-id
      const genRes = await fetch(`${baseUrl}/api/auth/generate-id`, {
        method: "POST",
        headers: {
          Cookie: `${config.cookieName}=${oldSecretId}`,
        },
      });
      expect(genRes.status).toBe(200);
      const genJson = (await genRes.json()) as {
        success: boolean;
        secureId: string;
      };
      expect(genJson.success).toBe(true);
      expect(genJson.secureId).toBeDefined();
      expect(genJson.secureId.length).toBe(128);
      expect(genJson.secureId).not.toBe(oldSecretId);

      const newSecretId = genJson.secureId;

      // 3. Verify session cookie was updated to the new secret ID
      const setCookie = genRes.headers.get("set-cookie");
      expect(setCookie).toBeDefined();
      expect(setCookie).toContain(`${config.cookieName}=${newSecretId}`);

      // 4. Verify old secret ID is no longer valid
      const oldAuthRes = await fetch(`${baseUrl}/api/auth/authenticate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: oldSecretId }),
      });
      expect(oldAuthRes.status).toBe(401);

      // 5. Verify new secret ID authenticates successfully
      const newAuthRes = await fetch(`${baseUrl}/api/auth/authenticate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: newSecretId }),
      });
      expect(newAuthRes.status).toBe(200);

      // 6. Verify /api/auth/me succeeds and does not return secureId
      const meRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: {
          Cookie: `${config.cookieName}=${newSecretId}`,
        },
      });
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: number; secureId?: string };
      };
      expect(meJson.user.secureId).toBeUndefined();

      // Verify database persists the SHA-256 hashed secret ID, never plaintext
      const userRepo = getRepository(User);
      const dbUser = await userRepo.findOne({ where: { id: user.id } });
      expect(dbUser?.secureId).toBe(hashSecureId(newSecretId));
    });

    it("should reject unauthenticated request to /api/auth/me with 401", async () => {
      const res = await fetch(`${baseUrl}/api/auth/me`);
      expect(res.status).toBe(401);
      const json = (await res.json()) as { success: boolean; error: string };
      expect(json.success).toBe(false);
      expect(json.error).toContain("Authentication required");
    });

    it("should reject invalid identifier cookie on /api/auth/me with 401", async () => {
      const res = await fetch(`${baseUrl}/api/auth/me`, {
        headers: {
          Cookie: `${config.cookieName}=invalid-secure-id-99999`,
        },
      });
      expect(res.status).toBe(401);
      const json = (await res.json()) as { success: boolean; error: string };
      expect(json.success).toBe(false);
      expect(json.error).toContain("Invalid user identifier");
    });

    it("should clear cookie on /api/auth/logout", async () => {
      const res = await fetch(`${baseUrl}/api/auth/logout`, {
        method: "POST",
      });
      expect(res.status).toBe(200);
      const setCookie = res.headers.get("set-cookie");
      expect(setCookie).toBeDefined();
      // Clearing a cookie sets Max-Age=0 or Expires in the past
      expect(
        setCookie?.includes("Max-Age=0") ||
          setCookie?.includes("Expires=Thu, 01 Jan 1970"),
      ).toBe(true);
    });

    it("should terminate active SSE stream on /api/auth/logout so logged-out client stops receiving events", async () => {
      const createRes = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      const { user } = (await createRes.json()) as {
        user: { id: number; secureId: string };
      };
      const cookie = `${config.cookieName}=${user.secureId}`;

      const received: any[] = [];
      let disconnected = false;
      const es = createEventSource({
        url: `${baseUrl}/api/events`,
        headers: { Cookie: cookie },
        onMessage: (msg) => {
          received.push(JSON.parse(msg.data));
        },
        onDisconnect: () => {
          disconnected = true;
          es.close();
        },
      });

      await new Promise<void>((resolve) => {
        const check = setInterval(() => {
          if (sseService.getSessionCount() === 1) {
            clearInterval(check);
            resolve();
          }
        }, 10);
      });

      // Logout with the active session cookie
      const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
        method: "POST",
        headers: { Cookie: cookie },
      });
      expect(logoutRes.status).toBe(200);

      // Active SSE session must be terminated immediately
      expect(sseService.getSessionCount()).toBe(0);

      // Wait briefly for client disconnect callback and ensure subsequent user events are not delivered
      await new Promise((r) => setTimeout(r, 80));
      expect(disconnected).toBe(true);

      sseService.sendToUser(
        user.id,
        { secret: "after-logout" },
        "entity:changed",
      );
      await new Promise((r) => setTimeout(r, 50));
      expect(received).toHaveLength(0);
      es.close();
    });

    it("should terminate active SSE streams when rotating Secret ID via /api/auth/generate-id", async () => {
      const createRes = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      const { user } = (await createRes.json()) as {
        user: { id: number; secureId: string };
      };
      const oldCookie = `${config.cookieName}=${user.secureId}`;

      const received: any[] = [];
      let disconnected = false;
      const es = createEventSource({
        url: `${baseUrl}/api/events`,
        headers: { Cookie: oldCookie },
        onMessage: (msg) => {
          received.push(JSON.parse(msg.data));
        },
        onDisconnect: () => {
          disconnected = true;
          es.close();
        },
      });

      await new Promise<void>((resolve) => {
        const check = setInterval(() => {
          if (sseService.getSessionCount() === 1) {
            clearInterval(check);
            resolve();
          }
        }, 10);
      });

      const genRes = await fetch(`${baseUrl}/api/auth/generate-id`, {
        method: "POST",
        headers: { Cookie: oldCookie },
      });
      expect(genRes.status).toBe(200);
      const genJson = (await genRes.json()) as {
        success: boolean;
        secureId: string;
        oauthTokensRevoked: boolean;
      };
      expect(genJson.oauthTokensRevoked).toBe(true);

      // Old SSE session must be closed immediately
      expect(sseService.getSessionCount()).toBe(0);
      await new Promise((r) => setTimeout(r, 80));
      expect(disconnected).toBe(true);

      // Old stream does not receive subsequent events, and reconnecting with old cookie is rejected
      sseService.sendToUser(
        user.id,
        { secret: "after-rotation" },
        "workspace:updated",
      );
      await new Promise((r) => setTimeout(r, 50));
      expect(received).toHaveLength(0);

      const staleReconnect = await fetch(`${baseUrl}/api/events`, {
        headers: { Cookie: oldCookie },
      });
      expect(staleReconnect.status).toBe(401);
      es.close();
    });
  });

  describe("UserDataService Integration", () => {
    it("should invoke registered userDataUpdateFunction during account creation", async () => {
      let functionInvoked = false;
      userDataService.setUserDataUpdateFunction(async (userData) => {
        functionInvoked = true;
        // Verify user data entity is passed to the injected updater function
        expect(userData.userId).toBeDefined();
      });

      const res = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });

      expect(res.status).toBe(201);
      expect(functionInvoked).toBe(true);
    });

    it("should invoke registered userDataUpdateFunction during authentication", async () => {
      // 1. Create account
      const createRes = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      const createData = (await createRes.json()) as {
        user: { id: number; secureId: string };
      };

      // 2. Track invocation during authentication
      let authInvoked = false;
      userDataService.setUserDataUpdateFunction(async (userData) => {
        authInvoked = true;
        expect(userData.userId).toBe(createData.user.id);
      });

      const authRes = await fetch(`${baseUrl}/api/auth/authenticate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: createData.user.secureId }),
      });

      expect(authRes.status).toBe(200);
      expect(authInvoked).toBe(true);
    });
  });

  describe("Router & Error Handling", () => {
    it("should return 404 for undefined routes", async () => {
      const res = await fetch(`${baseUrl}/api/non-existent-route`);
      expect(res.status).toBe(404);
      const json = (await res.json()) as { success: boolean; error: string };
      expect(json.success).toBe(false);
      expect(json.error).toContain("Route not found");
    });

    it("should support mounting custom apiRouter when passed to createApp", async () => {
      const customRouter = Router();
      customRouter.get("/custom-test", (_req, res) => {
        res.status(200).json({ ok: true, custom: true });
      });

      const customApp = createApp(customRouter);
      const customServer = customApp.listen(0);
      const customPort = (customServer.address() as { port: number }).port;

      try {
        const res = await fetch(
          `http://localhost:${customPort}/api/custom-test`,
        );
        expect(res.status).toBe(200);
        const json = (await res.json()) as { ok: boolean; custom: boolean };
        expect(json.custom).toBe(true);
      } finally {
        customServer.close();
      }
    });

    it("should validate request using zod schema specifying body and query", async () => {
      const customRouter = Router();
      const testSchema = z.object({
        body: z.object({
          name: z
            .string({ error: "Name is required" })
            .min(1, "Name is required"),
        }),
        query: z.object({
          tag: z
            .string({ error: "Tag query param is required" })
            .min(1, "Tag query param is required"),
        }),
      });

      customRouter.post("/validate-test", validate(testSchema), (req, res) => {
        res
          .status(200)
          .json({ success: true, body: req.body, query: req.query });
      });

      const customApp = createApp(customRouter);
      const customServer = customApp.listen(0);
      const customPort = (customServer.address() as { port: number }).port;

      try {
        // Missing name in body
        const badRes = await fetch(
          `http://localhost:${customPort}/api/validate-test?tag=sample`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({}),
          },
        );
        expect(badRes.status).toBe(400);
        const badJson = (await badRes.json()) as {
          success: boolean;
          error: string;
        };
        expect(badJson.success).toBe(false);
        expect(badJson.error).toBe("Name is required");

        // Missing tag in query
        const badQueryRes = await fetch(
          `http://localhost:${customPort}/api/validate-test`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name: "Alice" }),
          },
        );
        expect(badQueryRes.status).toBe(400);

        // Valid body and query
        const goodRes = await fetch(
          `http://localhost:${customPort}/api/validate-test?tag=sample`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name: "Alice" }),
          },
        );
        expect(goodRes.status).toBe(200);
        const goodJson = (await goodRes.json()) as {
          success: boolean;
          body: { name: string };
          query: { tag: string };
        };
        expect(goodJson.success).toBe(true);
        expect(goodJson.body.name).toBe("Alice");
        expect(goodJson.query.tag).toBe("sample");
      } finally {
        customServer.close();
      }
    });
  });

  describe("CORS Configuration", () => {
    it("should allow Last-Event-ID header in preflight responses for SSE reconnects", async () => {
      // Simulate browser CORS preflight when fetch-based SSE client reconnects with Last-Event-ID
      const res = await fetch(`${baseUrl}/api/events`, {
        method: "OPTIONS",
        headers: {
          Origin: "https://app.localhost",
          "Access-Control-Request-Method": "GET",
          "Access-Control-Request-Headers": "last-event-id",
        },
      });

      expect(res.status).toBe(204);
      expect(res.headers.get("access-control-allow-origin")).toBe(
        "https://app.localhost",
      );
      expect(res.headers.get("access-control-allow-credentials")).toBe("true");

      const allowHeaders =
        res.headers.get("access-control-allow-headers") || "";
      const normalizedHeaders = allowHeaders
        .split(",")
        .map((h) => h.trim().toLowerCase());
      expect(normalizedHeaders).toContain("last-event-id");
    });

    it("should block cross-site form/no-cors CSRF attempts and untrusted origins on /api mutations", async () => {
      const createRes = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      const cookie = createRes.headers.get("set-cookie")?.split(";")[0] ?? "";
      const { user } = (await createRes.json()) as {
        user: { username: string };
      };

      // 1. Cross-site HTML form POST with form-urlencoded body is rejected with 403
      const formCsrfRes = await fetch(`${baseUrl}/api/auth/username`, {
        method: "POST",
        headers: {
          Cookie: cookie,
          Origin: "https://evil.example",
          "Sec-Fetch-Site": "cross-site",
          "Sec-Fetch-Mode": "navigate",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ username: "hijacked_name" }),
      });
      expect(formCsrfRes.status).toBe(403);

      // 2. Simple no-cors fetch without X-Requested-With or application/json is rejected with 403
      const noCorsRes = await fetch(`${baseUrl}/api/auth/generate-id`, {
        method: "POST",
        headers: {
          Cookie: cookie,
          Origin: "https://app.localhost",
          "Sec-Fetch-Mode": "no-cors",
          "Content-Type": "text/plain",
        },
      });
      expect(noCorsRes.status).toBe(403);

      // 3. Trusted Origin without X-Requested-With or application/json (e.g. same-origin HTML form) is rejected with 403
      const simpleFormRes = await fetch(`${baseUrl}/api/auth/generate-id`, {
        method: "POST",
        headers: {
          Cookie: cookie,
          Origin: "https://app.localhost",
          "Content-Type": "application/x-www-form-urlencoded",
        },
      });
      expect(simpleFormRes.status).toBe(403);

      // 4. Sandboxed iframe Origin: null is rejected with 403
      const nullOriginRes = await fetch(`${baseUrl}/api/auth/generate-id`, {
        method: "POST",
        headers: {
          Cookie: cookie,
          Origin: "null",
          "X-Requested-With": "XMLHttpRequest",
        },
      });
      expect(nullOriginRes.status).toBe(403);

      // 5. Trusted Origin with X-Requested-With succeeds even with an empty POST body
      const validEmptyPost = await fetch(`${baseUrl}/api/auth/generate-id`, {
        method: "POST",
        headers: {
          Cookie: cookie,
          Origin: "https://app.localhost",
          "X-Requested-With": "XMLHttpRequest",
        },
      });
      expect(validEmptyPost.status).toBe(200);

      // Verify username was never altered by the blocked form attack
      const newCookie =
        validEmptyPost.headers.get("set-cookie")?.split(";")[0] ?? "";
      const meRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: newCookie },
      });
      const meJson = (await meRes.json()) as { user: { username: string } };
      expect(meJson.user.username).toBe(user.username);
    });

    describe("Fail-closed Origin Policy across Environments", () => {
      const originalenvironment = config.environment;
      const originalCorsOrigin = config.corsOrigin;
      const originalIsElectron = process.env.IS_ELECTRON;

      afterEach(() => {
        config.environment = originalenvironment;
        config.corsOrigin = originalCorsOrigin;
        if (originalIsElectron === undefined) {
          delete process.env.IS_ELECTRON;
        } else {
          process.env.IS_ELECTRON = originalIsElectron;
        }
      });

      it("should allow localhost origins in explicit development/test mode while rejecting arbitrary origins", async () => {
        config.environment = "development";
        config.corsOrigin = undefined;
        delete process.env.IS_ELECTRON;

        const localRes = await fetch(`${baseUrl}/api/auth/me`, {
          headers: { Origin: "http://localhost:5173" },
        });
        expect(localRes.headers.get("access-control-allow-origin")).toBe(
          "http://localhost:5173",
        );
        expect(localRes.headers.get("access-control-allow-credentials")).toBe(
          "true",
        );

        const evilRes = await fetch(`${baseUrl}/api/auth/me`, {
          headers: { Origin: "https://evil.example" },
        });
        expect(evilRes.headers.get("access-control-allow-origin")).toBeNull();
        expect(
          evilRes.headers.get("access-control-allow-credentials"),
        ).toBeNull();
      });

      it("should fail closed in production mode: allow only CORS_ORIGIN and block localhost/127.0.0.1/*.localhost", async () => {
        config.environment = "production";
        config.corsOrigin = "https://monudo.app/, https://docs.monudo.app";
        delete process.env.IS_ELECTRON;

        // Configured origin is permitted
        const allowedRes = await fetch(`${baseUrl}/api/auth/me`, {
          headers: { Origin: "https://monudo.app" },
        });
        expect(allowedRes.headers.get("access-control-allow-origin")).toBe(
          "https://monudo.app",
        );
        expect(allowedRes.headers.get("access-control-allow-credentials")).toBe(
          "true",
        );

        // Localhost, 127.0.0.1, *.localhost, and arbitrary origins must be denied CORS headers
        for (const blockedOrigin of [
          "http://localhost:3000",
          "http://127.0.0.1:5173",
          "https://app.localhost",
          "https://evil.example",
          "",
        ]) {
          const corsRes = await fetch(`${baseUrl}/api/auth/me`, {
            headers: { Origin: blockedOrigin },
          });
          expect(corsRes.headers.get("access-control-allow-origin")).toBeNull();
          expect(
            corsRes.headers.get("access-control-allow-credentials"),
          ).toBeNull();

          const csrfRes = await fetch(`${baseUrl}/api/auth/create`, {
            method: "POST",
            headers: {
              Origin: blockedOrigin,
              "Content-Type": "application/json",
            },
          });
          expect(csrfRes.status).toBe(403);
        }
      });

      it("should fail closed when ENVIRONMENT is unset or unrecognized", async () => {
        config.corsOrigin = "https://monudo.app";
        delete process.env.IS_ELECTRON;

        for (const envValue of [undefined, "", "staging"]) {
          config.environment = envValue;

          const localhostRes = await fetch(`${baseUrl}/api/auth/me`, {
            headers: { Origin: "http://localhost:5173" },
          });
          expect(
            localhostRes.headers.get("access-control-allow-origin"),
          ).toBeNull();

          const evilRes = await fetch(`${baseUrl}/api/auth/me`, {
            headers: { Origin: "https://evil.example" },
          });
          expect(evilRes.headers.get("access-control-allow-origin")).toBeNull();

          const configuredRes = await fetch(`${baseUrl}/api/auth/me`, {
            headers: { Origin: "https://monudo.app" },
          });
          expect(configuredRes.headers.get("access-control-allow-origin")).toBe(
            "https://monudo.app",
          );
        }
      });

      it("should allow same-origin and CORS_ORIGIN in Electron production mode while blocking arbitrary localhost and external origins", async () => {
        config.environment = "production";
        config.corsOrigin = "http://localhost:3001";
        process.env.IS_ELECTRON = "true";

        // Explicit CORS_ORIGIN (Electron's configured backendUrl) is permitted
        const electronLocalRes = await fetch(`${baseUrl}/api/auth/me`, {
          headers: { Origin: "http://localhost:3001" },
        });
        expect(
          electronLocalRes.headers.get("access-control-allow-origin"),
        ).toBe("http://localhost:3001");
        expect(
          electronLocalRes.headers.get("access-control-allow-credentials"),
        ).toBe("true");

        // Same-origin request to the backend's own host/port is permitted
        const sameOriginRes = await fetch(`${baseUrl}/api/auth/me`, {
          headers: { Origin: baseUrl },
        });
        expect(sameOriginRes.headers.get("access-control-allow-origin")).toBe(
          baseUrl,
        );

        // Arbitrary other localhost ports, *.localhost, and external origins must be blocked
        for (const blockedOrigin of [
          "http://localhost:9999",
          "http://127.0.0.1:9999",
          "http://evil.localhost:3000",
          "https://evil.example",
        ]) {
          const blockedCorsRes = await fetch(`${baseUrl}/api/auth/me`, {
            headers: { Origin: blockedOrigin },
          });
          expect(
            blockedCorsRes.headers.get("access-control-allow-origin"),
          ).toBeNull();

          const blockedCsrfRes = await fetch(
            `${baseUrl}/api/auth/local-session`,
            {
              method: "POST",
              headers: {
                Origin: blockedOrigin,
                "Content-Type": "application/json",
              },
            },
          );
          expect(blockedCsrfRes.status).toBe(403);
        }
      });
    });
  });

  describe("Electron Local Session (/api/auth/local-session) & Bind Host", () => {
    const originalIsElectron = process.env.IS_ELECTRON;
    const originalBootstrapSecret =
      process.env[ELECTRON_BOOTSTRAP_SECRET_ENV_VAR];

    afterEach(() => {
      if (originalIsElectron === undefined) {
        delete process.env.IS_ELECTRON;
      } else {
        process.env.IS_ELECTRON = originalIsElectron;
      }

      if (originalBootstrapSecret === undefined) {
        delete process.env[ELECTRON_BOOTSTRAP_SECRET_ENV_VAR];
      } else {
        process.env[ELECTRON_BOOTSTRAP_SECRET_ENV_VAR] =
          originalBootstrapSecret;
      }
    });

    it("should bind to 127.0.0.1 only when running in Electron", () => {
      delete process.env.IS_ELECTRON;
      expect(getBindHost()).toBeUndefined();

      process.env.IS_ELECTRON = "true";
      expect(getBindHost()).toBe("127.0.0.1");
    });

    it("should reject requests with 403 when not running in Electron", async () => {
      delete process.env.IS_ELECTRON;

      const res = await fetch(`${baseUrl}/api/auth/local-session`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });

      expect(res.status).toBe(403);
    });

    it("should reject requests with 401 when bootstrap secret is missing or invalid and never rotate the local user's secret", async () => {
      process.env.IS_ELECTRON = "true";
      const validSecret = "test-electron-bootstrap-secret-abc123";

      // 1. Fail closed when ELECTRON_BOOTSTRAP_SECRET is not configured on backend
      delete process.env[ELECTRON_BOOTSTRAP_SECRET_ENV_VAR];
      const unconfiguredRes = await fetch(`${baseUrl}/api/auth/local-session`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [ELECTRON_BOOTSTRAP_HEADER]: validSecret,
        },
      });
      expect(unconfiguredRes.status).toBe(401);

      // 2. Create a local user with the valid bootstrap secret
      process.env[ELECTRON_BOOTSTRAP_SECRET_ENV_VAR] = validSecret;
      const createRes = await fetch(`${baseUrl}/api/auth/local-session`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [ELECTRON_BOOTSTRAP_HEADER]: validSecret,
        },
      });
      expect(createRes.status).toBe(201);
      const legitimateCookie =
        createRes.headers.get("set-cookie")?.split(";")[0] ?? "";

      // 3. Attackers without the bootstrap secret or with a wrong secret must be rejected with 401
      const missingHeaderRes = await fetch(
        `${baseUrl}/api/auth/local-session`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
        },
      );
      expect(missingHeaderRes.status).toBe(401);

      const wrongSecretRes = await fetch(`${baseUrl}/api/auth/local-session`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [ELECTRON_BOOTSTRAP_HEADER]: "wrong-secret",
        },
      });
      expect(wrongSecretRes.status).toBe(401);

      // 4. Legitimate user's session cookie must still be valid (not rotated/invalidated)
      const meRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: legitimateCookie },
      });
      expect(meRes.status).toBe(200);
    });

    it("should auto-create an account when database is empty and resume it on subsequent calls with the bootstrap secret", async () => {
      process.env.IS_ELECTRON = "true";
      const validSecret = "test-electron-bootstrap-secret-xyz789";
      process.env[ELECTRON_BOOTSTRAP_SECRET_ENV_VAR] = validSecret;

      // First launch: empty database -> creates account and sets Electron HTTP cookie
      const firstRes = await fetch(`${baseUrl}/api/auth/local-session`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [ELECTRON_BOOTSTRAP_HEADER]: validSecret,
        },
      });

      expect(firstRes.status).toBe(201);
      const firstData = (await firstRes.json()) as {
        success: boolean;
        user: { id: number; username: string; secureId?: string };
      };
      expect(firstData.success).toBe(true);
      expect(firstData.user.id).toBeDefined();
      expect(typeof firstData.user.secureId).toBe("string");
      expect(firstData.user.secureId!.length).toBeGreaterThan(0);

      const setCookie = firstRes.headers.get("set-cookie") || "";
      expect(setCookie).toContain(`${config.cookieName}=`);
      expect(setCookie).toContain("SameSite=Lax");
      expect(setCookie).not.toContain("; Secure");

      const firstCookiePair = setCookie.split(";")[0];

      // Second launch without a cookie (e.g. expired cookie): resumes existing user instead of creating a duplicate
      const resumeRes = await fetch(`${baseUrl}/api/auth/local-session`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [ELECTRON_BOOTSTRAP_HEADER]: validSecret,
        },
      });

      expect(resumeRes.status).toBe(200);
      const resumeData = (await resumeRes.json()) as {
        success: boolean;
        user: { id: number; username: string; secureId?: string };
      };
      expect(resumeData.user.id).toBe(firstData.user.id);
      expect(resumeData.user.username).toBe(firstData.user.username);
      expect(typeof resumeData.user.secureId).toBe("string");
      expect(resumeData.user.secureId).not.toBe(firstData.user.secureId);

      const userCount = await getRepository(User).count();
      expect(userCount).toBe(1);

      // Call with a valid cookie resumes the same user and returns the active Secret ID
      const resumedCookiePair = (
        resumeRes.headers.get("set-cookie") || ""
      ).split(";")[0];
      expect(resumedCookiePair).not.toBe(firstCookiePair);

      const cookieResumeRes = await fetch(`${baseUrl}/api/auth/local-session`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: resumedCookiePair,
          [ELECTRON_BOOTSTRAP_HEADER]: validSecret,
        },
      });
      expect(cookieResumeRes.status).toBe(200);
      const cookieResumeData = (await cookieResumeRes.json()) as {
        user: { id: number; secureId?: string };
      };
      expect(cookieResumeData.user.id).toBe(firstData.user.id);
      expect(cookieResumeData.user.secureId).toBe(resumeData.user.secureId);

      const meRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: resumedCookiePair },
      });
      expect(meRes.status).toBe(200);
      const meData = (await meRes.json()) as {
        user: { id: number };
      };
      expect(meData.user.id).toBe(firstData.user.id);
    });
  });

  describe("Request Trace Logging & Logger Prefix", () => {
    it("should format fixed-length 23-character timestamp and prepend process identifier", () => {
      const sampleDate = new Date(2026, 10, 8, 9, 5, 3, 42);
      const ts = formatLogTimestamp(sampleDate);
      expect(ts).toBe("2026-11-08 09:05:03.042");
      expect(ts.length).toBe(23);

      const previousId = logger.getIdentifier();
      try {
        logger.setIdentifier("server-1");
        const prefix = formatLogPrefix(sampleDate);
        expect(prefix).toBe("[2026-11-08 09:05:03.042] [server-1]");
      } finally {
        logger.setIdentifier(previousId);
      }
    });

    it("should log method, stripped path, and status code for API requests while skipping /health and OPTIONS", async () => {
      const capturedLogs: string[] = [];
      const originalConsoleLog = console.log;
      const previousId = logger.getIdentifier();

      logger.setIdentifier("server-2");
      console.log = (...args: any[]) => {
        capturedLogs.push(args.join(" "));
      };

      try {
        // Should be skipped
        await fetch(`${baseUrl}/health`);
        await fetch(`${baseUrl}/api/auth/me`, {
          method: "OPTIONS",
          headers: {
            Origin: "https://app.localhost",
            "Access-Control-Request-Method": "GET",
          },
        });

        // Should be logged with query parameters stripped
        const res = await fetch(`${baseUrl}/api/auth/me?debug=1&foo=bar`);
        expect(res.status).toBe(401);
      } finally {
        console.log = originalConsoleLog;
        logger.setIdentifier(previousId);
      }

      expect(capturedLogs.length).toBe(1);
      expect(capturedLogs[0]).toMatch(
        /^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\] \[server-2\] GET \/api\/auth\/me 401$/,
      );
    });
  });

  describe("Security Hardening (CSP, Fail-Closed Errors, Host Validation)", () => {
    const originalenvironment = config.environment;

    afterEach(() => {
      config.environment = originalenvironment;
    });

    it("should emit strict Content-Security-Policy headers on API responses", async () => {
      const res = await fetch(`${baseUrl}/health`);
      const csp = res.headers.get("content-security-policy") ?? "";
      expect(csp).toContain("default-src 'none'");
      expect(csp).toContain("frame-ancestors 'none'");
      expect(csp).toContain("base-uri 'none'");
    });

    it("should hide stack traces and raw 500 messages when ENVIRONMENT is production or unset", async () => {
      const customRouter = Router();
      customRouter.get("/boom", () => {
        throw new Error("Sensitive sqlite internal detail");
      });

      const customApp = createApp(customRouter);
      const customServer = customApp.listen(0);
      const customPort = (customServer.address() as { port: number }).port;

      try {
        for (const envValue of ["production", undefined, "staging"]) {
          config.environment = envValue;
          const res = await fetch(`http://localhost:${customPort}/api/boom`);
          expect(res.status).toBe(500);
          const json = (await res.json()) as {
            success: boolean;
            error: string;
            stack?: string;
          };
          expect(json.success).toBe(false);
          expect(json.error).toBe("Internal server error");
          expect(json.stack).toBeUndefined();
        }

        config.environment = "test";
        const devRes = await fetch(`http://localhost:${customPort}/api/boom`);
        expect(devRes.status).toBe(500);
        const devJson = (await devRes.json()) as {
          error: string;
          stack?: string;
        };
        expect(devJson.error).toBe("Sensitive sqlite internal detail");
        expect(devJson.stack).toBeDefined();
      } finally {
        customServer.close();
      }
    });
  });
});
