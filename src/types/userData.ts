/**
 * Mapping of entity template IDs to color IDs (e.g. { task: "blue", note: "emerald" })
 */
export type TemplateColorConfig = Record<string, string>;

/**
 * Mapping of entity template IDs to default folder paths (e.g. { task: "/Tasks", project: "/Projects" })
 */
export type TemplatePathConfig = Record<string, string>;

export type UserProperties = {
  templateColors?: TemplateColorConfig;
  templatePaths?: TemplatePathConfig;
};

export type UserDataObject = {
  properties: UserProperties;
};
