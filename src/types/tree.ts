import type { IEntityRecord } from "./entity";

/**
 * Node contract for hierarchical file/directory tree representations.
 */
export interface ITreeNode {
  /**
   * Unique identifier for the node.
   * Folders use their normalized full path (e.g. "/" or "/Projects").
   * Entity files use their entity UUID.
   */
  id: string;

  /**
   * Human-readable label displayed in the tree.
   */
  name: string;

  /**
   * Normalized parent directory path where this item resides.
   */
  path: string;

  /**
   * Distinguishes folder directories from leaf entity records.
   */
  type: "folder" | "entity";

  /**
   * Predefined template identifier associated with this node.
   */
  templateId?: string;

  /**
   * The underlying workspace entity record instance, if available.
   */
  entity?: IEntityRecord;

  /**
   * Nested child folders and entities.
   */
  children: ITreeNode[];
}

