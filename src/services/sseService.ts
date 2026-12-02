import type { Request, Response } from "express";
import {
  createSession,
  createChannel,
  type Session,
  type Channel,
} from "better-sse";
import { logger } from "@zephren/common/lib";
import { hashSecureId, timingSafeEqualHex } from "../lib/crypto";

/**
 * Custom metadata stored on each connected SSE session.
 */
export interface SseSessionState {
  userId?: number;
  userIdentifier?: string;
  connectedAt: Date;
  [key: string]: unknown;
}

/**
 * Service for managing Server-Sent Events (SSE) connections and pushing
 * real-time JSON objects from backend-core to connected clients.
 *
 * Uses `better-sse` under the hood to ensure full spec compliance, automatic
 * heartbeat keep-alives, connection cleanup, and channel broadcasting.
 */
export class SseService {
  /**
   * Primary channel for broadcasting events to all active sessions.
   */
  private channel: Channel<Record<string, unknown>, SseSessionState>;

  /**
   * Set of currently active SSE sessions for targeted delivery and introspection.
   */
  private sessions: Set<Session<SseSessionState>> = new Set();

  constructor() {
    // Initialize the broadcast channel from better-sse
    this.channel = createChannel<Record<string, unknown>, SseSessionState>();
  }

  /**
   * Handles an incoming SSE connection request from an Express route handler.
   * Creates an SSE session, extracts user information, registers
   * the session with the broadcast channel, and handles disconnection cleanup.
   *
   * @param req - Express request
   * @param res - Express response
   * @returns The created Session instance
   */
  async handleConnection(
    req: Request,
    res: Response,
  ): Promise<Session<SseSessionState>> {
    // Create spec-compliant SSE session using better-sse
    const session = await createSession<SseSessionState>(req, res, {
      state: {
        userId: req.user?.id,
        userIdentifier: req.userIdentifier,
        connectedAt: new Date(),
      },
    });

    // Register session with our broadcast channel and tracking set
    this.channel.register(session);
    this.sessions.add(session);

    logger.info(
      `SSE client connected (userId: ${session.state.userId ?? "anonymous"}, active: ${this.sessions.size})`,
    );

    // Clean up session tracking when the client disconnects
    session.on("disconnected", () => {
      this.sessions.delete(session);
      logger.info(
        `SSE client disconnected (userId: ${session.state.userId ?? "anonymous"}, active: ${this.sessions.size})`,
      );
    });

    return session;
  }

  /**
   * Sends a JSON object to all connected clients.
   *
   * @param data - The JSON object or data payload to send
   * @param eventName - Optional event type name (defaults to "message")
   */
  broadcast(data: unknown, eventName = "message"): void {
    this.channel.broadcast(data, eventName);
  }

  /**
   * Sends a JSON object to all sessions associated with a specific user.
   *
   * @param userId - Target user ID to match against session.state.userId
   * @param data - The JSON object or data payload to send
   * @param eventName - Optional event type name (defaults to "message")
   */
  sendToUser(
    userId: number | string,
    data: unknown,
    eventName = "message",
  ): void {
    const targetIdStr = String(userId);
    for (const session of this.sessions) {
      if (
        session.isConnected &&
        session.state.userId !== undefined &&
        String(session.state.userId) === targetIdStr
      ) {
        session.push(data, eventName);
      }
    }
  }

  /**
   * Sends a JSON object to all sessions associated with any of the specified users.
   * Useful for broadcasting workspace updates to the workspace owner and all collaborators.
   *
   * @param userIds - Array of target user IDs
   * @param data - The JSON object or data payload to send
   * @param eventName - Optional event type name (defaults to "message")
   */
  sendToUsers(
    userIds: Array<number | string>,
    data: unknown,
    eventName = "message",
  ): void {
    const seen = new Set<string>();
    for (const userId of userIds) {
      const key = String(userId);
      if (!seen.has(key)) {
        seen.add(key);
        this.sendToUser(userId, data, eventName);
      }
    }
  }

  /**
   * Sends a JSON object to a specific individual session.
   *
   * @param session - Target SSE session
   * @param data - The JSON object or data payload to send
   * @param eventName - Optional event type name (defaults to "message")
   */
  sendToSession(
    session: Session<SseSessionState>,
    data: unknown,
    eventName = "message",
  ): void {
    if (session.isConnected) {
      session.push(data, eventName);
    }
  }

  /**
   * Returns the count of currently active sessions.
   */
  getSessionCount(): number {
    return this.sessions.size;
  }

  /**
   * Returns a copy of the list of currently active sessions.
   */
  getSessions(): Session<SseSessionState>[] {
    return Array.from(this.sessions);
  }

  /**
   * Returns the underlying better-sse channel.
   */
  getChannel(): Channel<Record<string, unknown>, SseSessionState> {
    return this.channel;
  }

  /**
   * Deregisters and terminates a single SSE session cleanly.
   */
  private closeSession(session: Session<SseSessionState>): void {
    this.channel.deregister(session);
    this.sessions.delete(session);
    try {
      const res = (session as any).connection?.res;
      if (res && !res.writableEnded) {
        res.end();
      }
      // Abort the connection controller so better-sse clears keep-alive timers and marks the session disconnected
      const controller = (session as any).connection?.controller;
      if (controller && !controller.signal?.aborted) {
        controller.abort();
      }
    } catch (err) {
      logger.error("Error closing SSE session:", err);
    }
  }

  /**
   * Closes all active SSE sessions belonging to the specified user ID.
   * Used when rotating a Secret ID so prior streams cannot continue receiving events.
   *
   * @param userId - Target user ID to match against session.state.userId
   * @returns Number of sessions closed
   */
  closeSessionsByUserId(userId: number | string): number {
    const targetIdStr = String(userId);
    let closedCount = 0;

    for (const session of Array.from(this.sessions)) {
      if (
        session.state.userId !== undefined &&
        String(session.state.userId) === targetIdStr
      ) {
        this.closeSession(session);
        closedCount += 1;
      }
    }

    return closedCount;
  }

  /**
   * Closes all active SSE sessions authenticated with the specified user identifier.
   * Used on logout so logged-out streams cannot continue receiving events.
   *
   * @param userIdentifier - Raw session identifier to match against session.state.userIdentifier
   * @returns Number of sessions closed
   */
  closeSessionsByUserIdentifier(userIdentifier: string): number {
    if (!userIdentifier) {
      return 0;
    }

    const targetHash = hashSecureId(userIdentifier);
    let closedCount = 0;

    for (const session of Array.from(this.sessions)) {
      const sessionIdentifier = session.state.userIdentifier;
      if (
        typeof sessionIdentifier === "string" &&
        sessionIdentifier.length > 0 &&
        timingSafeEqualHex(hashSecureId(sessionIdentifier), targetHash)
      ) {
        this.closeSession(session);
        closedCount += 1;
      }
    }

    return closedCount;
  }

  /**
   * Closes all active sessions. Useful for graceful shutdown or test teardown.
   */
  closeAll(): void {
    for (const session of Array.from(this.sessions)) {
      this.closeSession(session);
    }
  }
}

/**
 * Singleton instance of SseService for backend-core.
 */
export const sseService = new SseService();
