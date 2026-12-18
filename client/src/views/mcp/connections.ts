import { mcpConfiguration } from "@/bridge/mcp";

export const MCP_CLIENTS = [
  "claude",
  "codex",
  "opencode",
  "cursor",
  "other",
] as const;
export type McpClient = (typeof MCP_CLIENTS)[number];
export type OpenCodeVersion = "1" | "2";

export const MCP_CLIENT_PRESETS: { client: Exclude<McpClient, "other">; label: string }[] = [
  { client: "claude", label: "Claude Code" },
  { client: "codex", label: "Codex" },
  { client: "opencode", label: "OpenCode" },
  { client: "cursor", label: "Cursor" },
];

export function inferMcpClient(label: string): McpClient {
  const lower = label.toLocaleLowerCase();
  if (lower.includes("claude")) return "claude";
  if (lower.includes("codex")) return "codex";
  if (lower.includes("opencode") || lower.includes("open code")) return "opencode";
  if (lower.includes("cursor")) return "cursor";
  return "claude";
}

// Defaults to `<TOKEN>` unless a live one-time token is explicitly passed while
// the one-time token banner is visible on screen.
export function connectionSnippet(
  client: McpClient,
  endpoint: string,
  version: OpenCodeVersion = "1",
  token?: string,
): string {
  const bearer = token ? `Bearer ${token}` : "Bearer <TOKEN>";
  const headers = { Authorization: bearer };
  switch (client) {
    case "claude":
      // The endpoint comes from the native loopback listener (not a user label).
      return `claude mcp add --transport http --scope user UniSSH "${endpoint}" --header "Authorization: ${bearer}"`;
    case "codex":
      return `[mcp_servers.UniSSH]\nurl = ${JSON.stringify(endpoint)}\nhttp_headers = { Authorization = ${JSON.stringify(bearer)} }`;
    case "opencode": {
      const server = { type: "remote", url: endpoint, oauth: false, headers };
      return JSON.stringify(
        {
          $schema: "https://opencode.ai/config.json",
          mcp:
            version === "2"
              ? { servers: { UniSSH: server } }
              : { UniSSH: server },
        },
        null,
        2,
      );
    }
    case "cursor":
      return JSON.stringify(
        { mcpServers: { UniSSH: { url: endpoint, headers } } },
        null,
        2,
      );
    case "other":
      return mcpConfiguration(endpoint, token);
  }
}

export const CONNECTION_DOCS: Record<Exclude<McpClient, "other">, string> = {
  claude: "https://code.claude.com/docs/en/mcp",
  codex: "https://developers.openai.com/codex/mcp",
  opencode: "https://opencode.ai/docs/mcp-servers/",
  cursor: "https://cursor.com/docs/mcp",
};
