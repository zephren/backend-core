/**
 * Real-time Server-Sent Events (SSE) data contract definitions.
 * @module types/events
 */

/**
 * Payload sent over SSE when a user updates their account profile (e.g. username).
 */
export interface UserUpdatedEventPayload {
  type: "user:updated";
  user: {
    id: number | string;
    username: string;
  };
}

/**
 * Base real-time SSE event payload emitted by backend-core or host applications.
 */
export type RealtimeEventPayload =
  | UserUpdatedEventPayload
  | {
      type: string;
      [key: string]: unknown;
    };
