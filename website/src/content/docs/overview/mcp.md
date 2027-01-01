---
title: MCP server for AI agents
description: Connect Claude Code, Codex, Cursor, OpenCode, or any MCP client to saved SSH hosts through UniSSH's embedded loopback or stdio MCP server — with host-scoped grants, native command approval, and encrypted recordings, without exposing SSH private keys.
---

UniSSH includes an opt-in **Model Context Protocol (MCP)** server built directly into the desktop app and the command-line client (`unissh mcp`). It lets local AI coding agents — such as **Claude Code**, **OpenAI Codex**, **Cursor**, and **OpenCode** — run commands on explicitly granted SSH hosts **without ever receiving your SSH private keys, vault master password, or access to ungranted servers**.

There is no companion daemon, no cloud relay, and no agent to install on your remote servers. MCP is **disabled by default**.

## Why use UniSSH as an SSH MCP server

- **Zero credential exposure:** SSH private keys, certificates, and vault passwords stay inside the Rust core. MCP exposes only opaque target IDs and host aliases — never key material, vault notes, or ungranted hosts.
- **Explicit host-scoped grants:** You choose which saved hosts an integration can reach, optionally across vaults, with either a finite expiry (minutes, hours, or days) or no expiry.
- **Human-in-the-loop by default:** Every command asks for **Confirm in UniSSH** unless you explicitly opt a grant into **Trust application**. The review dialog shows the exact immutable command, `cwd`, `stdin`, and `env` with control characters escaped.
- **Verified host keys only:** MCP requires existing pinned host keys for both the target and every bastion in a `ProxyJump` chain. It cannot silently approve unknown or changed host keys.
- **Encrypted auditability:** When **Record sessions** is enabled on a host, authorized MCP runs are recorded as encrypted [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/) artifacts in your vault (with a `unissh_mcp` v1 metadata header), searchable and exportable as CAST, TXT, or JSON.
- **Immediate lock and suspend safety:** Locking the vault or suspending the machine stops active MCP work immediately. No command is replayed after unlock or restart.

## Quick setup

### Desktop app (Streamable HTTP on loopback)

Open **MCP** in the UniSSH desktop menu to enable the embedded listener at `http://127.0.0.1:<port>/mcp`:

1. Connect to your target hosts (and bastions) in UniSSH first so their host keys are verified and pinned.
2. Enable **MCP**. Port `0` chooses a free loopback port on first setup and saves it.
3. Add an integration (for example, `Claude Code`) and copy its bearer token — only its digest is stored. Rotating a token immediately revokes previous connections and permissions.
4. Grant access to selected saved hosts, choose an expiry, and select **Confirm in UniSSH** (default) or **Trust application**.
5. Expand **Connect your AI application** in the integration view to copy a client-specific config snippet, then replace `<TOKEN>` with your token.

Generic Streamable HTTP configuration (replace the port and `<TOKEN>`):

```json
{
  "mcpServers": {
    "UniSSH": {
      "type": "http",
      "url": "http://127.0.0.1:12345/mcp",
      "headers": {
        "Authorization": "Bearer <TOKEN>"
      }
    }
  }
}
```

### Client-specific configurations

Expand **Connect your AI application** inside an integration in UniSSH to copy a config already filled with your active loopback port, then replace `<TOKEN>` with that integration's bearer token. Merge file-based examples with existing settings rather than overwriting the file, and keep tokens outside version control.

#### Claude Code

Desktop Streamable HTTP:

```sh
claude mcp add --transport http --scope user UniSSH "http://127.0.0.1:12345/mcp" \
  --header "Authorization: Bearer <TOKEN>"
```

Or headless CLI over stdio (trusted grants only):

```sh
claude mcp add unissh -- unissh mcp
```

#### OpenAI Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.UniSSH]
url = "http://127.0.0.1:12345/mcp"
http_headers = { Authorization = "Bearer <TOKEN>" }
```

#### Cursor (`~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "UniSSH": {
      "url": "http://127.0.0.1:12345/mcp",
      "headers": {
        "Authorization": "Bearer <TOKEN>"
      }
    }
  }
}
```

#### OpenCode (1.x and 2.x)

OpenCode 1.x personal config:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "UniSSH": {
      "type": "remote",
      "url": "http://127.0.0.1:12345/mcp",
      "oauth": false,
      "headers": {
        "Authorization": "Bearer <TOKEN>"
      }
    }
  }
}
```

OpenCode 2.x personal config nests servers under `mcp.servers`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "UniSSH": {
        "type": "remote",
        "url": "http://127.0.0.1:12345/mcp",
        "oauth": false,
        "headers": {
          "Authorization": "Bearer <TOKEN>"
        }
      }
    }
  }
}
```

The loopback endpoint is local-device only — remote agents, containers, or WSL instances in a separate network namespace cannot reach it directly.

### Command-line server (`unissh mcp`)

For headless setups or AI clients that only launch stdio MCP servers, the [command-line client](../cli/) serves the exact same tool broker:

```sh
unissh mcp integrations add "Claude Code"
unissh mcp grants set "Claude Code" prod-web-01 --trusted --for 8h
claude mcp add unissh -- unissh mcp
```

- **stdio mode (`unissh mcp`)** runs **trusted grants only** (since the agent owns stdin/stdout, interactive approval and password/2FA prompts return `approval_unavailable`).
- **Loopback HTTP mode (`unissh mcp --http [--port N]`)** supports per-command terminal approval with the same exact-command review and two-minute approval timeout as the desktop app.

## Available MCP tools

| Tool | Purpose |
| --- | --- |
| `list_targets` | List opaque target IDs, aliases, vault name, group labels, and tags for the current grant (never exposes credentials or ungranted hosts) |
| `open_ssh_session` | Open a persistent non-PTY SSH connection (`wait_ms` up to 30,000 ms) |
| `list_ssh_sessions` | Inspect this integration's active explicit SSH sessions |
| `close_ssh_session` | Cancel active work and close an explicit SSH session |
| `run_command` | Execute an immutable command on an explicit session (`session_id`) or one-shot connection (`session_id: null`, `target_id`), with optional `cwd`, `stdin`, `env`, `timeout_ms`, and `wait_ms` |
| `get_command` | Poll execution state and read paginated `stdout`/`stderr` chunks (`utf8` or `base64` for binary/non-UTF-8 output) |
| `cancel_command` | Cancel a pending approval or close an active remote exec channel |
| `list_commands` | List retained commands (`run_id`, `request_key`, state, exit code, elapsed time) to recover after reconnect |
| `get_access_status` | Inspect approval mode, remaining grant duration, and configured limits (works even when locked or ungranted) |

### Example `run_command` call

One-shot execution with an explicit working directory, environment variable, stdin, and short synchronous wait:

```json
{
  "session_id": null,
  "target_id": "<target-id>",
  "command": "git status --short",
  "cwd": "/srv/app",
  "env": { "GIT_PAGER": "cat" },
  "request_key": "status-check-001",
  "wait_ms": 2000
}
```

- Commands run in independent non-PTY SSH `exec` channels; `cwd` and `env` apply only to that single invocation.
- Every mutating call takes a caller-chosen `request_key` for idempotency. Repeating the same `request_key` with different parameters returns `request_conflict`.
- Output chunks preserve separate `stdout` and `stderr` streams and handle arbitrary binary bytes cleanly via per-chunk `encoding: "utf8" | "base64"`.

## Security boundaries and honest limits

UniSSH documents what MCP protects and what it does **not** protect:

- **Not exposed via MCP:** no interactive PTY shells, no port forwarding, no SFTP file transfer, no local shell execution, no SSH key export, and no vault secret reveal.
- **No self-escalation:** MCP tools cannot unlock UniSSH, widen host grants, extend expiry, change confirmation mode, raise timeout/resource ceilings, or read/delete recordings.
- **Conservative invalidation:** Changes to vaults, identities, membership, or trusted host keys invalidate active work and require renewed consent.
- **Resource limits are user-controlled:** Per-grant limits (default: 4 concurrent connections, 8 in-flight commands, 128 history records, 1 MiB output per command, 10-minute command timeout ceiling) and global limits are configured natively in UniSSH.
- **Trusted local OS assumption:** Loopback HTTP assumes a trusted local user account; it is not a sandbox against local malware or prompt injection in the AI client.
- **Command output is not redacted:** An approved command that prints a secret from a remote host returns that output to the AI client, which may send it to an external model provider. Always review both the command and target host.

For the full protocol specification, limits, and recording schema, see [`docs/desktop-mcp.md`](https://github.com/goduni/unissh/blob/main/docs/desktop-mcp.md) in the repository, and read [Security & zero-knowledge model](../../architecture/zero-knowledge-model/) for UniSSH's broader threat model.
