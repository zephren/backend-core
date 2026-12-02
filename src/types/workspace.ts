import type { TemplateColorConfig, TemplatePathConfig } from "./userData";

/**
 * Configurable settings for the Entity Editor view.
 */
export type IEditorViewSettings = {
  /** Template IDs hidden from the Entity Editor explorer tree */
  hiddenTemplates?: string[];
};

/**
 * Segmented settings per application view, keyed by view identifier.
 * Any view can store its own typed configuration slice under this map.
 */
export interface IWorkspaceViewSettings {
  editor?: IEditorViewSettings;
  [viewId: string]: Record<string, unknown> | undefined;
}

/**
 * Settings and preferences scoped to an individual workspace.
 */
export interface IWorkspaceSettings {
  templateColors?: TemplateColorConfig;
  templatePaths?: TemplatePathConfig;
  /** Optional default view tab ID to open when switching to this workspace */
  defaultView?: string | null;
  views?: IWorkspaceViewSettings;
}

/**
 * Status of a workspace share invitation.
 */
export type WorkspaceShareStatus = "pending" | "accepted";

/**
 * Coarse workspace or plugin access level.
 * Workspace-level access acts as the upper bound: "read" enforces read-only everywhere,
 * while "edit" allows future per-plugin restrictions to narrow access.
 */
export type WorkspaceAccessLevel = "read" | "edit";

/**
 * Standard entity mutation actions evaluated against workspace and plugin permissions.
 */
export type WorkspaceEntityAction = "create" | "edit" | "delete";

/**
 * Per-plugin permission overrides stored inside a collaborator's permissions object.
 */
export interface IPluginPermissionConfig {
  /** Optional plugin-scoped access level (can narrow workspace "edit" down to "read") */
  access?: WorkspaceAccessLevel;
  /** Optional fine-grained per-action overrides defined by the plugin */
  actions?: Record<string, boolean>;
}

/**
 * Structured permissions assigned to a collaborator on a shared workspace.
 */
export interface IWorkspacePermissions {
  /** Workspace-wide ceiling access level */
  workspace: WorkspaceAccessLevel;
  /** Optional per-plugin permission overrides keyed by plugin ID */
  plugins?: Record<string, IPluginPermissionConfig>;
}

/**
 * Declarative action descriptor a plugin can publish for fine-grained sharing controls.
 */
export interface PluginPermissionAction {
  id: string;
  label: string;
  description?: string;
  defaultAllowed?: boolean;
}

/**
 * Declarative permission schema a plugin can expose on its SharedPlugin descriptor.
 */
export interface PluginPermissionDefinition {
  pluginId: string;
  label: string;
  description?: string;
  supportsAccessLevel?: boolean;
  actions?: PluginPermissionAction[];
}

/**
 * Represents a user who has been invited or granted shared collaborator access to a workspace.
 */
export interface IWorkspaceSharedUser {
  userId: number;
  username: string;
  sharedAt: string;
  status?: WorkspaceShareStatus;
  permissions: IWorkspacePermissions;
}

/**
 * Represents a user workspace instance partition.
 */
export interface IWorkspace {
  id: string;
  userId: number;
  ownerUsername?: string;
  isOwner?: boolean;
  shareStatus?: WorkspaceShareStatus;
  /** Effective permissions for the current viewer of this workspace */
  permissions?: IWorkspacePermissions;
  sharedUsers?: IWorkspaceSharedUser[];
  name: string;
  settings: IWorkspaceSettings;
  deletedAt?: string | null;
  createdAt: string;
  updatedAt: string;
}


