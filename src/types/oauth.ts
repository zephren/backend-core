/**
 * Public metadata for a registered OAuth 2.1 client used with the /mcp endpoint.
 * Client secrets are never returned after initial creation.
 */
export interface IOAuthClient {
  clientId: string;
  name: string;
  redirectUris: string[];
  createdAt: string | Date;
  updatedAt: string | Date;
}
