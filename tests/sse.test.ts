import { describe, it, expect, beforeEach, afterEach } from "bun:test";
import express from "express";
import http from "node:http";
import { SseService, sseService } from "../src/services/sseService";
import { handleEvents } from "../src/routes/events";
import { createEventSource } from "eventsource-client";

describe("SseService (backend-core)", () => {
  let app: express.Express;
  let server: http.Server;
  let service: SseService;
  let serverPort = 0;

  beforeEach(async () => {
    service = new SseService();
    app = express();

    // Mount SSE route directly with service
    app.get("/api/events", async (req, res) => {
      // Allow passing a simulated userId and userIdentifier via query params for testing targeted delivery and revocation
      if (req.query.userId) {
        req.user = { id: Number(req.query.userId) } as any;
      }
      if (typeof req.query.identifier === "string") {
        req.userIdentifier = req.query.identifier;
      }
      await service.handleConnection(req, res);
    });

    server = app.listen(0);
    await new Promise<void>((resolve) => {
      server.on("listening", () => {
        serverPort = (server.address() as any).port;
        resolve();
      });
    });
  });

  afterEach(() => {
    service.closeAll();
    if (server) {
      server.close();
    }
  });

  it("should initialize with zero sessions", () => {
    expect(service.getSessionCount()).toBe(0);
    expect(service.getSessions()).toHaveLength(0);
    expect(service.getChannel()).toBeDefined();
  });

  it("should accept SSE client connections and track active sessions", async () => {
    const es = createEventSource({
      url: `http://localhost:${serverPort}/api/events`,
    });

    // Wait until server registers the session
    await new Promise<void>((resolve) => {
      const check = setInterval(() => {
        if (service.getSessionCount() === 1) {
          clearInterval(check);
          resolve();
        }
      }, 10);
    });

    expect(service.getSessionCount()).toBe(1);

    // Close client connection and verify session count decrements
    es.close();

    await new Promise<void>((resolve) => {
      const check = setInterval(() => {
        if (service.getSessionCount() === 0) {
          clearInterval(check);
          resolve();
        }
      }, 10);
    });

    expect(service.getSessionCount()).toBe(0);
  });

  it("should broadcast JSON objects to all connected clients", async () => {
    const receivedMessages: any[] = [];

    const es = createEventSource({
      url: `http://localhost:${serverPort}/api/events`,
      onMessage: (msg) => {
        if (msg.event === "app-announcement") {
          receivedMessages.push(JSON.parse(msg.data));
        }
      },
    });

    // Wait for connection
    await new Promise<void>((resolve) => {
      const check = setInterval(() => {
        if (service.getSessionCount() === 1) {
          clearInterval(check);
          resolve();
        }
      }, 10);
    });

    // Broadcast a JSON object payload
    const payload = {
      type: "system_update",
      title: "Maintenance Window",
      duration: 5000,
    };
    service.broadcast(payload, "app-announcement");

    // Wait for message arrival
    await new Promise<void>((resolve) => {
      const check = setInterval(() => {
        if (receivedMessages.length > 0) {
          clearInterval(check);
          resolve();
        }
      }, 10);
    });

    expect(receivedMessages).toHaveLength(1);
    expect(receivedMessages[0]).toEqual(payload);

    es.close();
  });

  it("should send JSON objects to a specific target user by userId", async () => {
    const user1Messages: any[] = [];
    const user2Messages: any[] = [];

    const es1 = createEventSource({
      url: `http://localhost:${serverPort}/api/events?userId=101`,
      onMessage: (msg) => {
        user1Messages.push(JSON.parse(msg.data));
      },
    });

    const es2 = createEventSource({
      url: `http://localhost:${serverPort}/api/events?userId=202`,
      onMessage: (msg) => {
        user2Messages.push(JSON.parse(msg.data));
      },
    });

    // Wait for both sessions
    await new Promise<void>((resolve) => {
      const check = setInterval(() => {
        if (service.getSessionCount() === 2) {
          clearInterval(check);
          resolve();
        }
      }, 10);
    });

    // Send targeted message to user 101 only
    service.sendToUser(101, { message: "Private notification ready" }, "private");

    // Wait briefly for delivery
    await new Promise((r) => setTimeout(r, 80));

    expect(user1Messages).toHaveLength(1);
    expect(user1Messages[0]).toEqual({ message: "Private notification ready" });
    expect(user2Messages).toHaveLength(0);

    es1.close();
    es2.close();
  });

  it("should export shared sseService singleton and route handler", () => {
    expect(sseService).toBeInstanceOf(SseService);
    expect(typeof handleEvents).toBe("function");
  });

  it("should close only sessions matching userIdentifier and stop event delivery", async () => {
    const token1Messages: any[] = [];
    const token2Messages: any[] = [];

    const es1 = createEventSource({
      url: `http://localhost:${serverPort}/api/events?userId=101&identifier=secret-a`,
      onMessage: (msg) => {
        token1Messages.push(JSON.parse(msg.data));
      },
    });
    const es2 = createEventSource({
      url: `http://localhost:${serverPort}/api/events?userId=101&identifier=secret-b`,
      onMessage: (msg) => {
        token2Messages.push(JSON.parse(msg.data));
      },
    });

    await new Promise<void>((resolve) => {
      const check = setInterval(() => {
        if (service.getSessionCount() === 2) {
          clearInterval(check);
          resolve();
        }
      }, 10);
    });

    const closedCount = service.closeSessionsByUserIdentifier("secret-a");
    expect(closedCount).toBe(1);
    expect(service.getSessionCount()).toBe(1);

    // Close es1 client so eventsource-client does not attempt automatic reconnection
    es1.close();

    service.sendToUser(101, { step: "after-logout" }, "entity:changed");
    await new Promise((r) => setTimeout(r, 80));

    expect(token1Messages).toHaveLength(0);
    expect(token2Messages).toEqual([{ step: "after-logout" }]);

    es2.close();
  });

  it("should close all sessions for a userId on Secret ID rotation", async () => {
    const user1Tab1Messages: any[] = [];
    const user1Tab2Messages: any[] = [];
    const user2Messages: any[] = [];

    const es1a = createEventSource({
      url: `http://localhost:${serverPort}/api/events?userId=101&identifier=secret-1`,
      onMessage: (msg) => {
        user1Tab1Messages.push(JSON.parse(msg.data));
      },
    });
    const es1b = createEventSource({
      url: `http://localhost:${serverPort}/api/events?userId=101&identifier=secret-1`,
      onMessage: (msg) => {
        user1Tab2Messages.push(JSON.parse(msg.data));
      },
    });
    const es2 = createEventSource({
      url: `http://localhost:${serverPort}/api/events?userId=202&identifier=secret-2`,
      onMessage: (msg) => {
        user2Messages.push(JSON.parse(msg.data));
      },
    });

    await new Promise<void>((resolve) => {
      const check = setInterval(() => {
        if (service.getSessionCount() === 3) {
          clearInterval(check);
          resolve();
        }
      }, 10);
    });

    const closedCount = service.closeSessionsByUserId(101);
    expect(closedCount).toBe(2);
    expect(service.getSessionCount()).toBe(1);

    es1a.close();
    es1b.close();

    service.sendToUsers([101, 202], { step: "after-rotate" }, "workspace:updated");
    await new Promise((r) => setTimeout(r, 80));

    expect(user1Tab1Messages).toHaveLength(0);
    expect(user1Tab2Messages).toHaveLength(0);
    expect(user2Messages).toEqual([{ step: "after-rotate" }]);

    es2.close();
  });
});
