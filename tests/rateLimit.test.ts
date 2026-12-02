import { describe, it, expect, beforeEach, afterEach } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Server } from "node:http";
import express from "express";
import { Database } from "bun:sqlite";
import { createApp } from "../src/app";
import { getTrustProxy } from "../src/config/env";
import { initDb, closeDb } from "../src/db";
import { createRateLimiter } from "../src/middleware/rateLimit";
import { userDataService } from "../src/services/userDataService";

describe("Rate Limiting Middleware & Endpoint Enforcement", () => {
  let server: Server;
  let baseUrl: string;

  beforeEach(async () => {
    userDataService.setUserDataUpdateFunction(async () => {});
    const testSqlite = new Database(":memory:");
    await initDb({ sqlite: testSqlite });

    const app = createApp();
    server = app.listen(0);
    const port = (server.address() as { port: number }).port;
    baseUrl = `http://localhost:${port}`;
  });

  afterEach(async () => {
    server.close();
    await closeDb();
  });

  it("enforces window limits, headers, OPTIONS bypass, window reset, and per-app isolation", async () => {
    const limiter = createRateLimiter({
      windowMs: 80,
      max: 2,
      message: "Too many test requests",
    });

    const appA = express();
    appA.use("/limited", limiter, (_req, res) => {
      res.status(200).json({ ok: true });
    });

    const appB = express();
    appB.use("/limited", limiter, (_req, res) => {
      res.status(200).json({ ok: true });
    });

    const serverA = appA.listen(0);
    const serverB = appB.listen(0);
    const urlA = `http://localhost:${(serverA.address() as { port: number }).port}`;
    const urlB = `http://localhost:${(serverB.address() as { port: number }).port}`;

    try {
      // OPTIONS preflight must not consume quota
      const optRes = await fetch(`${urlA}/limited`, { method: "OPTIONS" });
      expect(optRes.status).toBe(200);

      const r1 = await fetch(`${urlA}/limited`);
      expect(r1.status).toBe(200);
      expect(r1.headers.get("x-ratelimit-limit")).toBe("2");
      expect(r1.headers.get("x-ratelimit-remaining")).toBe("1");

      const r2 = await fetch(`${urlA}/limited`);
      expect(r2.status).toBe(200);
      expect(r2.headers.get("x-ratelimit-remaining")).toBe("0");

      const r3 = await fetch(`${urlA}/limited`);
      expect(r3.status).toBe(429);
      expect(r3.headers.get("retry-after")).toBe("1");
      const r3Json = (await r3.json()) as { success: boolean; error: string };
      expect(r3Json).toEqual({
        success: false,
        error: "Too many test requests",
      });

      // Separate Express app instance must have its own isolated store
      const rB = await fetch(`${urlB}/limited`);
      expect(rB.status).toBe(200);

      // Quota resets after windowMs elapses
      await new Promise((resolve) => setTimeout(resolve, 100));
      const rAfterReset = await fetch(`${urlA}/limited`);
      expect(rAfterReset.status).toBe(200);
    } finally {
      serverA.close();
      serverB.close();
    }
  });

  it("rate-limits POST /api/auth/create after 10 requests", async () => {
    for (let i = 0; i < 10; i++) {
      const res = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      expect(res.status).toBe(201);
    }

    const blocked = await fetch(`${baseUrl}/api/auth/create`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    expect(blocked.status).toBe(429);
    expect(blocked.headers.get("retry-after")).toBeDefined();
    const json = (await blocked.json()) as { success: boolean; error: string };
    expect(json.success).toBe(false);
    expect(json.error).toContain("Too many account creation attempts");
  });

  it("rate-limits POST /api/auth/authenticate after 15 requests", async () => {
    for (let i = 0; i < 15; i++) {
      const res = await fetch(`${baseUrl}/api/auth/authenticate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: `guess-${i}` }),
      });
      expect(res.status).toBe(401);
    }

    const blocked = await fetch(`${baseUrl}/api/auth/authenticate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "guess-16" }),
    });
    expect(blocked.status).toBe(429);
    const json = (await blocked.json()) as { success: boolean; error: string };
    expect(json.success).toBe(false);
    expect(json.error).toContain("Too many authentication attempts");
  });

  it("applies baseline rate limit across /api/auth/* routes", async () => {
    for (let i = 0; i < 60; i++) {
      const res = await fetch(`${baseUrl}/api/auth/me`);
      expect(res.status).toBe(401);
    }

    const blocked = await fetch(`${baseUrl}/api/auth/me`);
    expect(blocked.status).toBe(429);
    const json = (await blocked.json()) as { success: boolean; error: string };
    expect(json.success).toBe(false);
    expect(json.error).toContain("Too many authentication requests");
  });

  it("rate-limits POST /authorize and POST /token with OAuth error JSON", async () => {
    for (let i = 0; i < 15; i++) {
      const res = await fetch(`${baseUrl}/authorize`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ client_id: "missing-client" }),
      });
      expect(res.status).toBe(400);
    }

    const blockedAuthz = await fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: "missing-client" }),
    });
    expect(blockedAuthz.status).toBe(429);
    const authzJson = (await blockedAuthz.json()) as {
      error: string;
      error_description: string;
    };
    expect(authzJson.error).toBe("temporarily_unavailable");

    for (let i = 0; i < 30; i++) {
      const res = await fetch(`${baseUrl}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "authorization_code" }),
      });
      expect(res.status).toBe(400);
    }

    const blockedToken = await fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code" }),
    });
    expect(blockedToken.status).toBe(429);
    const tokenJson = (await blockedToken.json()) as {
      error: string;
      error_description: string;
    };
    expect(tokenJson.error).toBe("temporarily_unavailable");
  });

  it("ignores X-Forwarded-For spoofing by default and in Electron, and honors explicit TRUST_PROXY CIDRs/hops", async () => {
    const originalTrustProxy = process.env.TRUST_PROXY;
    const originalIsElectron = process.env.IS_ELECTRON;

    try {
      delete process.env.TRUST_PROXY;
      delete process.env.IS_ELECTRON;
      expect(getTrustProxy()).toBe(false);

      // Rotating X-Forwarded-For on a direct deployment must NOT bypass rate limits
      for (let i = 0; i < 15; i++) {
        const res = await fetch(`${baseUrl}/api/auth/authenticate`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Forwarded-For": `203.0.113.${i + 1}`,
          },
          body: JSON.stringify({ identifier: `spoof-${i}` }),
        });
        expect(res.status).toBe(401);
      }

      const blockedSpoof = await fetch(`${baseUrl}/api/auth/authenticate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": "198.51.100.99",
        },
        body: JSON.stringify({ identifier: "spoof-final" }),
      });
      expect(blockedSpoof.status).toBe(429);

      // Electron mode must keep trust proxy disabled even if TRUST_PROXY is set
      process.env.IS_ELECTRON = "true";
      process.env.TRUST_PROXY = "loopback";
      expect(getTrustProxy()).toBe(false);

      // Wildcard/blanket trust proxy values must be rejected
      delete process.env.IS_ELECTRON;
      process.env.TRUST_PROXY = "true";
      expect(() => getTrustProxy()).toThrow();
      process.env.TRUST_PROXY = "*";
      expect(() => getTrustProxy()).toThrow();

      // Explicit trusted proxy subnet (loopback) reads the rightmost untrusted hop from X-Forwarded-For
      process.env.TRUST_PROXY = "loopback";
      expect(getTrustProxy()).toEqual(["loopback"]);

      const proxiedApp = createApp();
      const proxiedServer = proxiedApp.listen(0);
      const proxiedUrl = `http://localhost:${(proxiedServer.address() as { port: number }).port}`;

      try {
        // Different real client IPs behind a trusted loopback proxy receive independent buckets,
        // while a client-forged leftmost IP is ignored when the proxy appends the real client IP
        for (let i = 0; i < 10; i++) {
          const res = await fetch(`${proxiedUrl}/api/auth/create`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-Forwarded-For": `1.1.1.${i}, 198.51.100.50`,
            },
          });
          expect(res.status).toBe(201);
        }

        const blockedClient = await fetch(`${proxiedUrl}/api/auth/create`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Forwarded-For": "9.9.9.9, 198.51.100.50",
          },
        });
        expect(blockedClient.status).toBe(429);
      } finally {
        proxiedServer.close();
      }
    } finally {
      if (originalTrustProxy === undefined) {
        delete process.env.TRUST_PROXY;
      } else {
        process.env.TRUST_PROXY = originalTrustProxy;
      }

      if (originalIsElectron === undefined) {
        delete process.env.IS_ELECTRON;
      } else {
        process.env.IS_ELECTRON = originalIsElectron;
      }
    }
  });

  it("prevents unique-key flooding from evicting active rate-limit blocks in memory", async () => {
    const limiter = createRateLimiter({
      windowMs: 60_000,
      max: 2,
      maxEntries: 5,
      message: "Blocked",
      keyGenerator: (req) => String(req.headers["x-test-key"] || "default"),
    });

    const app = express();
    app.use("/limited", limiter, (_req, res) => {
      res.status(200).json({ ok: true });
    });

    const testServer = app.listen(0);
    const url = `http://localhost:${(testServer.address() as { port: number }).port}`;

    try {
      // Trigger an active block on the victim key
      for (let i = 0; i < 2; i++) {
        const res = await fetch(`${url}/limited`, {
          headers: { "x-test-key": "victim" },
        });
        expect(res.status).toBe(200);
      }
      const victimBlocked = await fetch(`${url}/limited`, {
        headers: { "x-test-key": "victim" },
      });
      expect(victimBlocked.status).toBe(429);

      // Flood far more than maxEntries (5) unique 1-hit keys
      for (let i = 0; i < 20; i++) {
        const res = await fetch(`${url}/limited`, {
          headers: { "x-test-key": `attacker-${i}` },
        });
        expect(res.status).toBe(200);
      }

      // Victim's active block must remain intact
      const victimStillBlocked = await fetch(`${url}/limited`, {
        headers: { "x-test-key": "victim" },
      });
      expect(victimStillBlocked.status).toBe(429);

      // Fill all remaining slots with active blocks and verify new unknown keys fail closed
      for (let k = 0; k < 4; k++) {
        for (let hit = 0; hit < 3; hit++) {
          await fetch(`${url}/limited`, {
            headers: { "x-test-key": `banned-${k}` },
          });
        }
      }

      const failClosedRes = await fetch(`${url}/limited`, {
        headers: { "x-test-key": "new-overflow-key" },
      });
      expect(failClosedRes.status).toBe(429);
    } finally {
      testServer.close();
    }
  });

  it("shares rate-limit counters across separate backend processes via SQLite", async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "monudo-rl-multi-"));
    const dbPath = path.join(tempDir, "shared-rate-limit.db");

    await closeDb();
    await initDb({ dbPath });

    const localApp = createApp();
    const localServer = localApp.listen(0);
    const localUrl = `http://localhost:${(localServer.address() as { port: number }).port}`;

    const workerScript = `
      import { createApp } from "./packages/backend-core/src/app";
      import { initDb, closeDb } from "./packages/backend-core/src/db";
      import { userDataService } from "./packages/backend-core/src/services/userDataService";

      userDataService.setUserDataUpdateFunction(async () => {});
      await initDb({ dbPath: process.env.TEST_DB_PATH });
      const app = createApp();
      const server = app.listen(0);
      const port = server.address().port;
      console.log(JSON.stringify({ port }));

      process.on("SIGTERM", async () => {
        server.close();
        await closeDb();
        process.exit(0);
      });
    `;

    const workerProc = Bun.spawn(["bun", "-e", workerScript], {
      cwd: process.cwd(),
      env: { ...process.env, TEST_DB_PATH: dbPath },
      stdout: "pipe",
      stderr: "pipe",
    });

    try {
      const reader = workerProc.stdout.getReader();
      let stdoutBuf = "";
      while (!stdoutBuf.includes("\n")) {
        const { value, done } = await reader.read();
        if (done) break;
        stdoutBuf += new TextDecoder().decode(value);
      }
      reader.releaseLock();

      const { port: workerPort } = JSON.parse(stdoutBuf.trim()) as {
        port: number;
      };
      const workerUrl = `http://localhost:${workerPort}`;

      // Split 10 requests across two OS processes (6 -> local, 4 -> worker)
      for (let i = 0; i < 6; i++) {
        const res = await fetch(`${localUrl}/api/auth/create`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
        });
        expect(res.status).toBe(201);
      }

      for (let i = 0; i < 4; i++) {
        const res = await fetch(`${workerUrl}/api/auth/create`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
        });
        expect(res.status).toBe(201);
      }

      // The 11th request on either instance must hit the shared limit of 10
      const blockedOnWorker = await fetch(`${workerUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      expect(blockedOnWorker.status).toBe(429);

      const blockedOnLocal = await fetch(`${localUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      expect(blockedOnLocal.status).toBe(429);
    } finally {
      workerProc.kill("SIGTERM");
      await workerProc.exited;
      localServer.close();
      await closeDb();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("rate-limits POST /mcp against Bearer token brute force and sets rate-limit headers", async () => {
    const createRes = await fetch(`${baseUrl}/api/auth/create`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    expect(createRes.status).toBe(201);
    const {
      user: { secureId },
    } = (await createRes.json()) as { user: { secureId: string } };

    // Valid Bearer request succeeds and includes /mcp rate-limit headers
    const validRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${secureId}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(validRes.status).toBe(200);
    expect(validRes.headers.get("x-ratelimit-limit")).toBe("120");
    expect(validRes.headers.get("x-ratelimit-remaining")).toBe("119");

    // 20 invalid Bearer attempts get 401; 21st is blocked with 429 before auth DB lookups
    for (let i = 0; i < 20; i++) {
      const res = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer invalid-token-${i}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: i + 2, method: "tools/list" }),
      });
      expect(res.status).toBe(401);
    }

    const blockedMcp = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer invalid-token-21",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "tools/list" }),
    });
    expect(blockedMcp.status).toBe(429);
    expect(blockedMcp.headers.get("retry-after")).toBeDefined();
    const blockedJson = (await blockedMcp.json()) as {
      success: boolean;
      error: string;
    };
    expect(blockedJson.success).toBe(false);
    expect(blockedJson.error).toContain("Too many failed MCP authentication attempts");
  });

  it("rate-limits /api/auth/oauth-clients per authenticated user", async () => {
    const createUser = async () => {
      const res = await fetch(`${baseUrl}/api/auth/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      expect(res.status).toBe(201);
      return res.headers.get("set-cookie")?.split(";")[0] ?? "";
    };

    const user1Cookie = await createUser();
    const user2Cookie = await createUser();

    for (let i = 0; i < 30; i++) {
      const res = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
        headers: { Cookie: user1Cookie },
      });
      expect(res.status).toBe(200);
    }

    const blockedUser1 = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      headers: { Cookie: user1Cookie },
    });
    expect(blockedUser1.status).toBe(429);

    // A second user on the same IP still has an independent per-user quota
    const user2Res = await fetch(`${baseUrl}/api/auth/oauth-clients`, {
      headers: { Cookie: user2Cookie },
    });
    expect(user2Res.status).toBe(200);
  });
});
