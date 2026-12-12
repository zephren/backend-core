import type { NextFunction, Request, Response } from "express";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type {
  McpDocsBaseManifest,
  McpDocsCategory,
  McpDocsManifest,
  McpDocsPrompt,
  McpDocsResource,
  McpDocsTool,
  McpJsonSchema,
} from "../types";
import { logger } from "@zephren/common/lib";
import type { User } from "../db/schema";
import {
  buildAuthorizationServerMetadata,
  buildProtectedResourceMetadata,
} from "./oauthMetadataService";

const DEFAULT_MCP_SERVER_NAME = "mcp-server";
const DEFAULT_MCP_SERVER_VERSION = "0.1.0";
const DEFAULT_MCP_RESOURCE_NAME = "MCP Server";

/**
 * Application-specific branding and server metadata for MCP and OAuth 2.1 endpoints.
 */
export interface McpServiceConfig {
  /** Human-readable application name shown on OAuth consent pages (e.g. "Acme"). */
  appName?: string;
  /** MCP server identifier advertised during initialize (defaults to "mcp-server"). */
  serverName?: string;
  /** MCP server version advertised during initialize (defaults to "0.1.0"). */
  serverVersion?: string;
  /** Optional raw SVG markup embedded as a base64 data URI icon in MCP serverInfo. */
  iconSvg?: string;
  /** OAuth RFC 9728 protected resource_name and consent badge (defaults to "<appName> MCP" or "MCP Server"). */
  resourceName?: string;
  /** Description shown on the OAuth /authorize consent screen explaining what access is being requested. */
  consentDescription?: string;
}

/**
 * Callback invoked per authenticated MCP request to register application-specific tools
 * on the ephemeral stateless McpServer instance.
 */
export type McpToolRegistrar = (
  server: McpServer,
  user: User,
) => void | Promise<void>;

/**
 * Logical grouping descriptor for MCP tool registration and dynamic documentation discovery.
 */
export interface McpToolGroupDescriptor {
  id: string;
  label: string;
  description: string;
  register: McpToolRegistrar;
}

/**
 * Arbitrary application-specific schema context spread onto the MCP docs manifest.
 */
export type McpDocsExtras = Record<string, unknown>;

export type McpDocsExtrasProvider = () =>
  | McpDocsExtras
  | Promise<McpDocsExtras>;

/**
 * Formats an arbitrary JSON-serializable result into a standard MCP text tool response.
 */
export function createMcpTextResult(payload: unknown) {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(payload, null, 2),
      },
    ],
  };
}

/**
 * Express handler for unsupported HTTP methods (GET, DELETE) on the stateless /mcp endpoint.
 */
export function handleMcpMethodNotAllowed(req: Request, res: Response): void {
  logger.warn(
    "[MCP] Method not allowed on /mcp",
    JSON.stringify({ method: req.method }),
  );
  res.setHeader("Allow", "POST");
  res.status(405).json({
    jsonrpc: "2.0",
    error: {
      code: -32000,
      message: "Method not allowed.",
    },
    id: null,
  });
}

type CachedMcpIntrospection = Omit<McpDocsBaseManifest, "transport" | "oauth"> &
  Record<string, unknown>;

/**
 * Service managing stateless Streamable HTTP MCP requests and live schema introspection in backend-core.
 * Delegates tool registration to the host backend application via setToolRegistrar() or setToolGroups().
 */
export class McpService {
  private serviceConfig: McpServiceConfig = {};
  private toolRegistrar?: McpToolRegistrar;
  private toolGroups: McpToolGroupDescriptor[] = [];
  private docsExtrasProvider?: McpDocsExtrasProvider;
  private cachedIntrospection?: CachedMcpIntrospection;
  private manifestIntrospectionPromise?: Promise<CachedMcpIntrospection>;
  private manifestVersion = 0;

  /**
   * Configures application-specific MCP and OAuth branding metadata.
   * Passing undefined resets to generic defaults.
   */
  configure(config?: McpServiceConfig): void {
    this.serviceConfig = config ? { ...config } : {};
    this.invalidateManifestCache();
  }

  /**
   * Returns a shallow copy of the current MCP/OAuth branding configuration.
   */
  getConfig(): Readonly<McpServiceConfig> {
    return { ...this.serviceConfig };
  }

  /**
   * Resolves the OAuth protected resource_name from config, falling back to "<appName> MCP" or "MCP Server".
   */
  getResourceName(): string {
    if (this.serviceConfig.resourceName?.trim()) {
      return this.serviceConfig.resourceName.trim();
    }
    if (this.serviceConfig.appName?.trim()) {
      return `${this.serviceConfig.appName.trim()} MCP`;
    }
    return DEFAULT_MCP_RESOURCE_NAME;
  }

  /**
   * Builds the MCP serverInfo payload advertised during initialize, optionally embedding an SVG icon.
   */
  private getServerInfo() {
    const name =
      this.serviceConfig.serverName?.trim() || DEFAULT_MCP_SERVER_NAME;
    const version =
      this.serviceConfig.serverVersion?.trim() || DEFAULT_MCP_SERVER_VERSION;
    const iconSvg = this.serviceConfig.iconSvg?.trim();

    if (!iconSvg) {
      return { name, version };
    }

    const iconUri = `data:image/svg+xml;base64,${Buffer.from(
      iconSvg,
      "utf8",
    ).toString("base64")}`;

    return {
      name,
      version,
      icons: [
        {
          src: iconUri,
          mimeType: "image/svg+xml",
          sizes: ["any"],
        },
      ],
    };
  }

  /**
   * Clears the cached MCP docs introspection manifest so subsequent requests re-introspect
   * updated tool groups, registrars, or schema extras.
   */
  invalidateManifestCache(): void {
    this.manifestVersion += 1;
    this.cachedIntrospection = undefined;
    this.manifestIntrospectionPromise = undefined;
  }

  /**
   * Registers the callback responsible for attaching tools to each MCP server instance.
   */
  setToolRegistrar(registrar?: McpToolRegistrar): void {
    this.toolRegistrar = registrar;
    if (!registrar) {
      this.toolGroups = [];
    }
    this.invalidateManifestCache();
  }

  /**
   * Registers grouped tool registrars used both for live /mcp requests and dynamic docs discovery.
   */
  setToolGroups(groups: McpToolGroupDescriptor[]): void {
    this.toolGroups = groups;
    this.toolRegistrar =
      groups.length > 0
        ? async (server, user) => {
            for (const group of groups) {
              await group.register(server, user);
            }
          }
        : undefined;
    this.invalidateManifestCache();
  }

  /**
   * Registers an optional callback providing extra schema data (such as entity templates) for docs discovery.
   */
  setDocsExtrasProvider(provider?: McpDocsExtrasProvider): void {
    this.docsExtrasProvider = provider;
    this.invalidateManifestCache();
  }

  /**
   * Instantiates an ephemeral McpServer with shared server metadata and capabilities.
   */
  private createMcpServer(): McpServer {
    return new McpServer(this.getServerInfo(), {
      capabilities: {
        tools: {},
      },
    });
  }

  /**
   * Runs one in-memory McpServer/Client introspection pass to extract server capabilities,
   * tool/resource/prompt schemas, categories, and entity template metadata.
   */
  private async performManifestIntrospection(): Promise<CachedMcpIntrospection> {
    const server = this.createMcpServer();
    const toolCategoryByName = new Map<string, string>();
    const syntheticUser = { id: 0 } as User;

    if (this.toolGroups.length > 0) {
      let activeGroupId = "general";
      const originalRegisterTool = server.registerTool.bind(server);

      // Intercept tool registration briefly so each tool inherits its defining module's category ID
      server.registerTool = ((name: string, ...rest: unknown[]) => {
        toolCategoryByName.set(name, activeGroupId);
        return (originalRegisterTool as (...args: unknown[]) => unknown)(
          name,
          ...rest,
        );
      }) as typeof server.registerTool;

      try {
        for (const group of this.toolGroups) {
          activeGroupId = group.id;
          await group.register(server, syntheticUser);
        }
      } finally {
        server.registerTool = originalRegisterTool;
      }
    } else if (this.toolRegistrar) {
      await this.toolRegistrar(server, syntheticUser);
    }

    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const client = new Client(
      { name: "mcp-docs-introspector", version: "0.1.0" },
      { capabilities: {} },
    );

    try {
      await Promise.all([
        server.connect(serverTransport),
        client.connect(clientTransport),
      ]);

      const serverVersion = client.getServerVersion() ?? this.getServerInfo();
      const serverCapabilities = (client.getServerCapabilities() ??
        {}) as Record<string, unknown>;

      const toolsResult = await client.listTools();
      const tools: McpDocsTool[] = toolsResult.tools.map((tool) => ({
        name: tool.name,
        ...(tool.title ? { title: tool.title } : {}),
        description: tool.description ?? "",
        categoryId: toolCategoryByName.get(tool.name) ?? "general",
        inputSchema: (tool.inputSchema ?? {}) as McpJsonSchema,
        ...(tool.outputSchema
          ? { outputSchema: tool.outputSchema as McpJsonSchema }
          : {}),
        ...(tool.annotations
          ? { annotations: tool.annotations as Record<string, unknown> }
          : {}),
      }));

      let resources: McpDocsResource[] = [];
      if (serverCapabilities.resources) {
        const resourcesResult = await client.listResources();
        resources = resourcesResult.resources.map((resource) => ({
          uri: resource.uri,
          name: resource.name,
          ...(resource.description
            ? { description: resource.description }
            : {}),
          ...(resource.mimeType ? { mimeType: resource.mimeType } : {}),
        }));
      }

      let prompts: McpDocsPrompt[] = [];
      if (serverCapabilities.prompts) {
        const promptsResult = await client.listPrompts();
        prompts = promptsResult.prompts.map((prompt) => ({
          name: prompt.name,
          ...(prompt.description ? { description: prompt.description } : {}),
          ...(prompt.arguments ? { arguments: prompt.arguments } : {}),
        }));
      }

      const categoryMap = new Map<string, McpDocsCategory>();
      for (const group of this.toolGroups) {
        categoryMap.set(group.id, {
          id: group.id,
          label: group.label,
          description: group.description,
          toolNames: [],
        });
      }

      for (const tool of tools) {
        let category = categoryMap.get(tool.categoryId);
        if (!category) {
          category = {
            id: tool.categoryId,
            label: "General",
            description: "Registered MCP tools.",
            toolNames: [],
          };
          categoryMap.set(tool.categoryId, category);
        }
        category.toolNames.push(tool.name);
      }

      const categories = Array.from(categoryMap.values()).filter(
        (category) => category.toolNames.length > 0,
      );

      const extras = this.docsExtrasProvider
        ? await this.docsExtrasProvider()
        : {};

      return {
        ...extras,
        generatedAt: new Date().toISOString(),
        server: {
          name: serverVersion.name,
          version: serverVersion.version,
          capabilities: serverCapabilities,
        },
        categories,
        tools,
        resources,
        prompts,
      };
    } finally {
      await Promise.allSettled([
        client.close(),
        server.close(),
        clientTransport.close(),
        serverTransport.close(),
      ]);
    }
  }

  /**
   * Returns the cached MCP schema introspection (performing single-flight introspection on cold cache),
   * combined with request-scoped transport and OAuth metadata URLs for the caller's baseUrl.
   */
  async introspectManifest(baseUrl: string): Promise<McpDocsManifest> {
    const normalizedBaseUrl = baseUrl.replace(/\/+$/, "");

    let baseManifest = this.cachedIntrospection;
    if (!baseManifest) {
      if (!this.manifestIntrospectionPromise) {
        const version = this.manifestVersion;
        const pending = this.performManifestIntrospection()
          .then((result) => {
            if (this.manifestVersion === version) {
              this.cachedIntrospection = result;
            }
            return result;
          })
          .finally(() => {
            if (this.manifestIntrospectionPromise === pending) {
              this.manifestIntrospectionPromise = undefined;
            }
          });
        this.manifestIntrospectionPromise = pending;
      }

      baseManifest = await this.manifestIntrospectionPromise;
    }

    return {
      ...baseManifest,
      transport: {
        type: "streamable-http",
        endpoint: `${normalizedBaseUrl}/mcp`,
        method: "POST",
        authMethods: [
          {
            id: "oauth2",
            label: "OAuth 2.1 (Authorization Code + PKCE S256)",
            headerFormat: "Authorization: Bearer <access_token>",
            description:
              "Recommended for external AI clients and agents. Supports dynamic discovery via RFC 9728 / RFC 8414 and refresh tokens.",
          },
          {
            id: "secret-id",
            label: "Direct Secret ID Bearer Token",
            headerFormat: "Authorization: Bearer <secret_id>",
            description:
              "Direct programmatic access using your personal 128-character Secret ID from Account settings.",
          },
        ],
      },
      oauth: {
        protectedResourceMetadataUrl: `${normalizedBaseUrl}/.well-known/oauth-protected-resource/mcp`,
        authorizationServerMetadataUrl: `${normalizedBaseUrl}/.well-known/oauth-authorization-server`,
        protectedResource: buildProtectedResourceMetadata(
          normalizedBaseUrl,
          this.getResourceName(),
        ),
        authorizationServer:
          buildAuthorizationServerMetadata(normalizedBaseUrl),
      },
    };
  }

  /**
   * Handles incoming POST /mcp JSON-RPC requests in stateless Streamable HTTP mode.
   */
  async handleMcpRequest(
    req: Request,
    res: Response,
    _next: NextFunction,
  ): Promise<void> {
    if (!req.user) {
      res.status(401).json({
        success: false,
        error: "Authentication required: missing user context",
      });
      return;
    }

    // StreamableHTTPServerTransport strictly requires both application/json and text/event-stream
    // in the Accept header; normalize simpler client headers so standard JSON-RPC clients succeed.
    const acceptHeader = req.headers.accept || "";
    if (
      !acceptHeader.includes("application/json") ||
      !acceptHeader.includes("text/event-stream")
    ) {
      req.headers.accept = "application/json, text/event-stream";
    }

    // Extract non-sensitive JSON-RPC method/tool metadata for production diagnostics
    const rpcBody =
      req.body && typeof req.body === "object"
        ? (req.body as { method?: unknown; params?: { name?: unknown } })
        : undefined;
    const rpcMethod =
      typeof rpcBody?.method === "string" ? rpcBody.method : "unknown";
    const rpcToolName =
      rpcMethod === "tools/call" && typeof rpcBody?.params?.name === "string"
        ? rpcBody.params.name
        : undefined;

    logger.info(
      "[MCP] Handling request",
      JSON.stringify({
        userId: req.user.id,
        method: rpcMethod,
        ...(rpcToolName ? { toolName: rpcToolName } : {}),
      }),
    );

    const server = this.createMcpServer();

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });

    res.on("close", () => {
      void transport.close();
      void server.close();
    });

    try {
      if (this.toolRegistrar) {
        await this.toolRegistrar(server, req.user);
      }

      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (error) {
      logger.error(
        "[MCP] Error handling MCP request",
        JSON.stringify({
          userId: req.user.id,
          method: rpcMethod,
          ...(rpcToolName ? { toolName: rpcToolName } : {}),
        }),
        error,
      );
      void transport.close();
      void server.close();

      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: {
            code: -32603,
            message: "Internal server error",
          },
          id: null,
        });
      }
    }
  }
}

export const mcpService = new McpService();
