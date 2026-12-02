import type { IEntityRecord } from "./entity";
import type { IWorkspace } from "./workspace";

/**
 * Real-time Server-Sent Events (SSE) data contract definitions.
 * @module types/events
 */

/**
 * Payload sent over SSE when an entity is created, modified, or deleted.
 */
export interface EntityChangedEventPayload {
  type: "entity:changed";
  action:
    | "save"
    | "delete"
    | "restore"
    | "permanent-delete"
    | "empty-trash";
  changedEntities?: IEntityRecord[];
  removedIds?: string[];
  entity?: IEntityRecord;
  id?: string;
  deletedIds?: string[];
  workspaceId: string;
}

/**
 * Payload sent over SSE when a workspace is created, updated, shared, or deleted.
 */
export interface WorkspaceEventPayload {
  type:
    | "workspace:created"
    | "workspace:updated"
    | "workspace:deleted"
    | "workspace:shared";
  workspace?: IWorkspace;
  workspaces?: IWorkspace[];
  workspaceId?: string;
}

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
 * Union of all real-time SSE application event payloads.
 */
export type RealtimeEventPayload =
  | EntityChangedEventPayload
  | WorkspaceEventPayload
  | UserUpdatedEventPayload;
