import { describe, expect, it } from "vitest";
import { connectionSnippet, inferMcpClient, MCP_CLIENTS } from "./connections";

const endpoint = "http://127.0.0.1:54321/mcp";

describe("MCP connection instructions", () => {
  it("uses the current endpoint and a replaceable token in every template", () => {
    for (const client of MCP_CLIENTS) {
      expect(connectionSnippet(client, endpoint)).toContain(endpoint);
      expect(connectionSnippet(client, endpoint)).toContain("Bearer <TOKEN>");
    }
  });

  it("interpolates an explicit one-time token when provided", () => {
    const token = "unissh_mcp_testToken123";
    for (const client of MCP_CLIENTS) {
      const snippet = connectionSnippet(client, endpoint, "1", token);
      expect(snippet).toContain(`Bearer ${token}`);
      expect(snippet).not.toContain("<TOKEN>");
    }
  });

  it("infers the matching client preset from integration label", () => {
    expect(inferMcpClient("Claude Code")).toBe("claude");
    expect(inferMcpClient("Codex CLI")).toBe("codex");
    expect(inferMcpClient("OpenCode")).toBe("opencode");
    expect(inferMcpClient("Cursor IDE")).toBe("cursor");
    expect(inferMcpClient("Custom Agent")).toBe("claude");
  });

  it("uses each client's HTTP configuration shape and disables OAuth for OpenCode", () => {
    const cursor = JSON.parse(connectionSnippet("cursor", endpoint));
    expect(cursor.mcpServers.UniSSH).toEqual({
      url: endpoint,
      headers: { Authorization: "Bearer <TOKEN>" },
    });
    const v1 = JSON.parse(connectionSnippet("opencode", endpoint, "1"));
    const v2 = JSON.parse(connectionSnippet("opencode", endpoint, "2"));
    expect(v1.mcp.UniSSH.oauth).toBe(false);
    expect(v1.mcp.UniSSH.type).toBe("remote");
    expect(v2.mcp.servers.UniSSH).toEqual(v1.mcp.UniSSH);
    expect(v2.mcp.UniSSH).toBeUndefined();
    expect(
      JSON.parse(connectionSnippet("other", endpoint)).mcpServers.UniSSH.type,
    ).toBe("http");
  });

  it("keeps Claude configuration in user scope and uses Codex's header field", () => {
    expect(connectionSnippet("claude", endpoint)).toContain("--scope user");
    expect(connectionSnippet("claude", endpoint)).toContain(
      '--header "Authorization: Bearer <TOKEN>"',
    );
    expect(connectionSnippet("codex", endpoint)).toContain(
      "[mcp_servers.UniSSH]\n",
    );
    expect(connectionSnippet("codex", endpoint)).toContain(
      'http_headers = { Authorization = "Bearer <TOKEN>" }',
    );
  });
});
