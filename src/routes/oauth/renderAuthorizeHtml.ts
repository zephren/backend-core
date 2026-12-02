import type { OAuthClient } from "../../db/schema";
import { OAUTH_DEFAULT_SCOPE } from "../../services/oauthMetadataService";

export interface ParsedAuthorizeRequest {
  clientId: string;
  redirectUri: string;
  responseType: string;
  state?: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  scopes: string[];
  resource?: string;
}

/**
 * Escapes untrusted text before interpolation into server-rendered HTML templates.
 */
function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Renders the grayscale HTML OAuth 2.1 consent and Secret ID authentication page.
 */
export function renderAuthorizeHtml(options: {
  client: OAuthClient;
  params: ParsedAuthorizeRequest;
  csrfToken: string;
  signedInUsername?: string;
  errorMessage?: string;
}): string {
  const { client, params, csrfToken, signedInUsername, errorMessage } = options;
  const scopeText =
    params.scopes.length > 0 ? params.scopes.join(" ") : OAUTH_DEFAULT_SCOPE;

  const hiddenInputs = [
    ["client_id", params.clientId],
    ["redirect_uri", params.redirectUri],
    ["response_type", params.responseType],
    ["scope", scopeText],
    ["csrf_token", csrfToken],
    ...(params.state ? [["state", params.state]] : []),
    ...(params.codeChallenge ? [["code_challenge", params.codeChallenge]] : []),
    ...(params.codeChallengeMethod
      ? [["code_challenge_method", params.codeChallengeMethod]]
      : []),
    ...(params.resource ? [["resource", params.resource]] : []),
  ]
    .map(
      ([name, val]) =>
        `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(val)}" />`,
    )
    .join("\n        ");

  const accountSection = signedInUsername
    ? `<div class="session-box">
          <div class="session-label">Signed in account</div>
          <div class="session-user">${escapeHtml(signedInUsername)}</div>
        </div>
        <details class="alt-secret">
          <summary>Sign in with a different Secret ID</summary>
          <div class="field">
            <label for="secret_id">Secret ID (optional override)</label>
            <input id="secret_id" name="secret_id" type="password" autocomplete="off" placeholder="Paste another Monudo Secret ID" />
          </div>
        </details>`
    : `<div class="field">
          <label for="secret_id">Monudo Secret ID</label>
          <input id="secret_id" name="secret_id" type="password" required autocomplete="off" placeholder="Paste your 128-character Secret ID from Monudo Account" />
          <p class="hint">Open Monudo &rarr; Account to copy your Secret ID.</p>
        </div>`;

  const errorBanner = errorMessage
    ? `<div class="error-banner" role="alert">${escapeHtml(errorMessage)}</div>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize ${escapeHtml(client.name)} &mdash; Monudo MCP</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #09090b;
      --card: #18181b;
      --border: #27272a;
      --text: #f4f4f5;
      --muted: #a1a1aa;
      --subtle: #71717a;
      --input-bg: #09090b;
      --primary-bg: #f4f4f5;
      --primary-text: #09090b;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .card {
      width: 100%;
      max-width: 440px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 28px;
      box-shadow: 0 20px 45px rgba(0, 0, 0, 0.45);
    }
    .badge {
      display: inline-block;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: var(--muted);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 3px 10px;
      margin-bottom: 12px;
    }
    h1 {
      margin: 0 0 8px;
      font-size: 20px;
      font-weight: 700;
      line-height: 1.3;
    }
    .subtitle {
      margin: 0 0 20px;
      font-size: 14px;
      color: var(--muted);
      line-height: 1.5;
    }
    .info-box, .session-box {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
      margin-bottom: 16px;
      font-size: 13px;
    }
    .info-row {
      display: flex;
      justify-content: space-between;
      gap: 12px;
      padding: 4px 0;
    }
    .info-label, .session-label {
      color: var(--subtle);
      font-size: 12px;
    }
    .info-value, .session-user {
      color: var(--text);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      word-break: break-all;
      text-align: right;
    }
    .session-user {
      text-align: left;
      margin-top: 4px;
      font-weight: 600;
    }
    .field {
      display: flex;
      flex-direction: column;
      gap: 6px;
      margin-bottom: 18px;
    }
    label {
      font-size: 13px;
      font-weight: 600;
      color: var(--muted);
    }
    input[type="password"], input[type="text"] {
      width: 100%;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--input-bg);
      color: var(--text);
      font-size: 13px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    .hint {
      margin: 2px 0 0;
      font-size: 12px;
      color: var(--subtle);
    }
    .alt-secret {
      margin-bottom: 18px;
      font-size: 13px;
      color: var(--muted);
    }
    .alt-secret summary {
      cursor: pointer;
      margin-bottom: 10px;
    }
    .error-banner {
      background: #27272a;
      border: 1px solid #52525b;
      color: var(--text);
      border-radius: 8px;
      padding: 10px 12px;
      font-size: 13px;
      margin-bottom: 16px;
    }
    .actions {
      display: flex;
      gap: 10px;
      justify-content: flex-end;
      margin-top: 8px;
    }
    button {
      padding: 9px 16px;
      border-radius: 8px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid var(--border);
    }
    .btn-deny {
      background: transparent;
      color: var(--muted);
    }
    .btn-deny:hover {
      background: #27272a;
      color: var(--text);
    }
    .btn-approve {
      background: var(--primary-bg);
      color: var(--primary-text);
      border-color: var(--primary-bg);
    }
    .btn-approve:hover {
      opacity: 0.9;
    }
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">Monudo MCP OAuth</div>
    <h1>Authorize ${escapeHtml(client.name)}</h1>
    <p class="subtitle">
      This application is requesting access to your Monudo workspaces, projects, tasks, notes, folders, and timelines via MCP.
    </p>
    ${errorBanner}
    <div class="info-box">
      <div class="info-row">
        <span class="info-label">Client ID</span>
        <span class="info-value">${escapeHtml(client.clientId)}</span>
      </div>
      <div class="info-row">
        <span class="info-label">Scope</span>
        <span class="info-value">${escapeHtml(scopeText)}</span>
      </div>
    </div>
    <form method="POST" action="/authorize">
      ${hiddenInputs}
      ${accountSection}
      <div class="actions">
        <button class="btn-deny" type="submit" name="action" value="deny" formnovalidate>Deny</button>
        <button class="btn-approve" type="submit" name="action" value="approve">${signedInUsername ? "Approve &amp; Connect" : "Sign In &amp; Authorize"}</button>
      </div>
    </form>
  </main>
</body>
</html>`;
}
