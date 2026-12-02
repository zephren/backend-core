import type { NextFunction, Request, Response } from "express";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type {
  IEntityTemplate,
  McpDocsCategory,
  McpDocsManifest,
  McpDocsPrompt,
  McpDocsResource,
  McpDocsTool,
  McpJsonSchema,
} from "../types";
import { logger } from "@zephren/common/lib";
import mcpIconSvg from "../assets/favicon.svg" with { type: "text" };
import type { User } from "../db/schema";
import {
  buildAuthorizationServerMetadata,
  buildProtectedResourceMetadata,
} from "./oauthMetadataService";

const MCP_SERVER_ICON_URI = `data:image/svg+xml;base64,${Buffer.from(
  mcpIconSvg,
  "utf8",
).toString("base64")}`;

// Metadata advertised to MCP clients during initialize, including the embedded SVG server icon.
const MCP_SERVER_INFO = {
  name: "monudo-mcp",
  version: "0.1.0",
  icons: [
    {
      src: MCP_SERVER_ICON_URI,
      mimeType: "image/svg+xml",
      sizes: ["any"],
    },
  ],
};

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
 * Additional application-specific schema context exposed in the MCP docs manifest.
 */
export interface McpDocsExtras {
  templates?: IEntityTemplate[];
  defaultTemplatePaths?: Record<string, string>;
}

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
export function handleMcpMethodNotAllowed(_req: Request, res: Response): void {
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

type CachedMcpIntrospection = Omit<McpDocsManifest, "transport" | "oauth">;

/**
 * Service managing stateless Streamable HTTP MCP requests and live schema introspection in backend-core.
 * Delegates tool registration to the host backend application via setToolRegistrar() or setToolGroups().
 */
export class McpService {
  private toolRegistrar?: McpToolRegistrar;
  private toolGroups: McpToolGroupDescriptor[] = [];
  private docsExtrasProvider?: McpDocsExtrasProvider;
  private cachedIntrospection?: CachedMcpIntrospection;
  private manifestIntrospectionPromise?: Promise<CachedMcpIntrospection>;
  private manifestVersion = 0;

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
    return new McpServer(MCP_SERVER_INFO, {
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
      { name: "monudo-docs-introspector", version: "0.1.0" },
      { capabilities: {} },
    );

    try {
      await Promise.all([
        server.connect(serverTransport),
        client.connect(clientTransport),
      ]);

      const serverVersion = client.getServerVersion() ?? MCP_SERVER_INFO;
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
        templates: extras.templates ?? [],
        defaultTemplatePaths: extras.defaultTemplatePaths ?? {},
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
        protectedResource: buildProtectedResourceMetadata(normalizedBaseUrl),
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
      logger.error("Error handling MCP request:", error);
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
