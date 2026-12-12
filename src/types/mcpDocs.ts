/**
 * JSON Schema node representation returned by MCP tools/list introspection.
 */
export interface McpJsonSchema {
  type?: string | string[];
  description?: string;
  properties?: Record<string, McpJsonSchema>;
  required?: string[];
  items?: McpJsonSchema;
  additionalProperties?: boolean | McpJsonSchema;
  enum?: unknown[];
  default?: unknown;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  minItems?: number;
  maxItems?: number;
  format?: string;
  anyOf?: McpJsonSchema[];
  oneOf?: McpJsonSchema[];
  allOf?: McpJsonSchema[];
  [key: string]: unknown;
}

/**
 * Metadata describing a dynamically discovered MCP server instance.
 */
export interface McpDocsServerInfo {
  name: string;
  version: string;
  capabilities: Record<string, unknown>;
}

/**
 * Transport and authentication metadata for the MCP endpoint.
 */
export interface McpDocsTransportInfo {
  type: "streamable-http";
  endpoint: string;
  method: "POST";
  authMethods: Array<{
    id: string;
    label: string;
    headerFormat: string;
    description: string;
  }>;
}

/**
 * Live OAuth 2.1 metadata exposed for MCP clients.
 */
export interface McpDocsOAuthInfo {
  protectedResourceMetadataUrl: string;
  authorizationServerMetadataUrl: string;
  protectedResource: {
    resource: string;
    authorization_servers: string[];
    scopes_supported: string[];
    resource_name: string;
    bearer_methods_supported: string[];
  };
  authorizationServer: {
    issuer: string;
    authorization_endpoint: string;
    token_endpoint: string;
    revocation_endpoint: string;
    response_types_supported: string[];
    grant_types_supported: string[];
    code_challenge_methods_supported: string[];
    token_endpoint_auth_methods_supported: string[];
    revocation_endpoint_auth_methods_supported: string[];
    scopes_supported: string[];
  };
}

/**
 * Logical category grouping for registered MCP tools.
 */
export interface McpDocsCategory {
  id: string;
  label: string;
  description: string;
  toolNames: string[];
}

/**
 * Dynamically introspected MCP tool definition including its JSON Schema.
 */
export interface McpDocsTool {
  name: string;
  title?: string;
  description: string;
  categoryId: string;
  inputSchema: McpJsonSchema;
  outputSchema?: McpJsonSchema;
  annotations?: Record<string, unknown>;
}

/**
 * Dynamically introspected MCP resource definition (when exposed by server).
 */
export interface McpDocsResource {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
}

/**
 * Dynamically introspected MCP prompt definition (when exposed by server).
 */
export interface McpDocsPrompt {
  name: string;
  description?: string;
  arguments?: Array<{
    name: string;
    description?: string;
    required?: boolean;
  }>;
}

/**
 * Core dynamic MCP discovery payload served by GET /api/docs/mcp.
 */
export interface McpDocsBaseManifest {
  generatedAt: string;
  server: McpDocsServerInfo;
  transport: McpDocsTransportInfo;
  oauth: McpDocsOAuthInfo;
  categories: McpDocsCategory[];
  tools: McpDocsTool[];
  resources: McpDocsResource[];
  prompts: McpDocsPrompt[];
}

/**
 * Complete dynamic MCP discovery payload served by GET /api/docs/mcp,
 * including any additional application-specific schema fields supplied by McpDocsExtrasProvider.
 */
export type McpDocsManifest = McpDocsBaseManifest & Record<string, unknown>;
