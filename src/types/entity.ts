/**
 * Property data types supported by the simplified EAV model.
 */
export type PropertyType =
  | "string"
  | "long_string"
  | "markdown"
  | "number"
  | "boolean"
  | "date"
  | "datetime"
  | "dropdown"
  | "association";

/**
 * Contract for an association between two entities stored as an array of { source, target }.
 * The order of the array represents the display and priority order.
 * Origin indicates whether the association was manually linked or automatically derived from editor mentions.
 */
export interface IEntityAssociation {
  source: string;
  target: string;
  origin?: "mention" | "manual";
}

/**
 * Dropdown select option contract.
 */
export interface IPropertyOption {
  value: string;
  label: string;
}

/**
 * Defines a single attribute property in an entity template.
 */
export interface ITemplateProperty {
  id: string;
  name: string;
  label: string;
  type: PropertyType;
  description?: string;
  isDisplayName?: boolean;
  defaultValue?: any;
  options?: IPropertyOption[];
  allowedTemplateIds?: string[];
  min_value?: number;
  max_value?: number;
  required?: boolean;
  collapsible?: boolean;
  defaultCollapsed?: boolean;
}

/**
 * Represents a predefined entity schema definition.
 */
export interface IEntityTemplate {
  id: string;
  name: string;
  description: string;
  icon: string;
  properties: ITemplateProperty[];
}

/**
 * Represents a saved entity record instance.
 */
export interface IEntityRecord {
  id: string;
  workspaceId: string;
  templateId: string;
  path?: string;
  data: Record<string, any>;
  deletedAt?: string | null;
  createdAt: string;
  updatedAt: string;
}

/**
 * Single entity search hit returned by cross-workspace entity search.
 */
export interface IUserEntitySearchHit {
  id: string;
  workspaceId: string;
  workspaceName: string;
  templateId: string;
  title: string;
  path: string;
  score: number;
  matchType: "id" | "title" | "path" | "content";
  snippet?: string;
  deletedAt: string | null;
  createdAt: string;
  updatedAt: string;
  data?: Record<string, any>;
}

/**
 * Paginated response payload for cross-workspace entity search.
 */
export interface ISearchUserEntitiesResult {
  total: number;
  count: number;
  hasMore: boolean;
  results: IUserEntitySearchHit[];
}

