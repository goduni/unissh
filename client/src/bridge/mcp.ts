import { invoke } from "@tauri-apps/api/core";

export type McpApprovalMode = "manual" | "trusted";

export interface McpTarget { vault_id: string; profile_id: string; label: string; host: string; port: number; user: string; tags?: string[]; groups?: string[] }
export interface McpVaultScope { vault_id: string; approval_mode?: McpApprovalMode | null }
export interface McpInvalidatedTarget { vault_id: string; profile_id: string; label: string; host: string; port: number; user: string; reason: "changed" | "removed" }
export interface McpInvalidatedVault { vault_id: string; reason: string }
export type McpAccessStatus = "active" | "partial" | "inactive";
export type McpInactiveReason = "expired" | "locked" | "targets_changed" | "targets_removed" | "revoked";
export interface McpSelection { targets: McpTarget[]; vaults: { id: string; name: string }[]; ticket: string }
export interface McpIntegration { id: string; label: string }
export interface McpSession { created_unix_ms?: number; connected_unix_ms?: number | null; connected_elapsed_ms?: number | null; target?: McpTarget; expires_at: number | null; idle_seconds: number; session_id: string; target_id: string; state: string; integration_id: string; error: string | null }
export interface McpRun { command_preview?: string; created_unix_ms?: number; started_unix_ms?: number | null; elapsed_ms?: number | null; exit_code?: number | null; recording?: { vault_id: string; recording_id: string; status: "recording" | "saved" | "failed" } | null; session_id: string | null; run_id: string; state: string; integration_id: string; error: string | null; command?: string; stdin?: string | null; env?: Record<string, string>; cwd?: string | null; target?: McpTarget; timeout_ms?: number; approval_remaining_seconds?: number }
/** Per-grant resource ceilings; mirrors `unissh_automation::GrantLimits`. */
export interface McpGrantLimits { max_connections: number; max_active_commands: number; retained_commands: number; retained_sessions: number; output_per_run_bytes: number }
/** Application-wide ceilings; mirrors `unissh_automation::BrokerLimits`. */
export interface McpAppLimits { max_connections: number; retained_commands: number; output_total_bytes: number }
export const DEFAULT_GRANT_LIMITS: McpGrantLimits = { max_connections: 4, max_active_commands: 8, retained_commands: 128, retained_sessions: 32, output_per_run_bytes: 1024 * 1024 };
export interface McpAccess {
  integration_id: string;
  remaining_seconds: number | null;
  approval_mode: McpApprovalMode;
  target_approval_modes?: Record<string, McpApprovalMode>;
  vault_scopes?: McpVaultScope[];
  max_timeout_ms: number;
  limits?: McpGrantLimits;
  targets: McpTarget[];
  status?: McpAccessStatus;
  inactive_reason?: McpInactiveReason | null;
  invalidated_targets?: McpInvalidatedTarget[];
  invalidated_vaults?: McpInvalidatedVault[];
}
export interface McpStatus {
  enabled: boolean; port: number; endpoint: string; error: string | null; integrations: McpIntegration[];
  activity: { saved_access?: McpAccess[]; grants: McpAccess[]; sessions: McpSession[]; runs: McpRun[] };
}
export const mcpStatus = () => invoke<McpStatus>("mcp_status");
export const mcpEnable = (enabled: boolean, port: number) => invoke<void>("mcp_set_enabled", { enabled, port });
export const mcpCreate = (label: string) => invoke<{ id: string; token: string }>("mcp_create_integration", { label });
export const mcpRotate = (id: string) => invoke<{ id: string; token: string }>("mcp_rotate_integration", { id });
export const mcpDelete = (id: string) => invoke<void>("mcp_delete_integration", { id });
export const mcpRename = (id: string, label: string) => invoke<void>("mcp_rename_integration", { id, label });
export const mcpTargets = () => invoke<McpSelection>("mcp_targets");
export const mcpGrant = (
  id: string,
  targets: McpTarget[],
  seconds: number | null,
  ticket: string,
  approvalMode: McpApprovalMode,
  maxTimeoutMs = 600000,
  limits: McpGrantLimits = DEFAULT_GRANT_LIMITS,
  targetApprovalModes?: Record<string, McpApprovalMode>,
  vaultScopes?: McpVaultScope[],
) =>
  invoke<void>("mcp_grant", {
    id,
    targets: targets.map(({ vault_id, profile_id }) => ({ vault_id, profile_id })),
    seconds,
    ticket,
    approvalMode,
    maxTimeoutMs,
    limits,
    targetApprovalModes:
      targetApprovalModes && Object.keys(targetApprovalModes).length
        ? targetApprovalModes
        : undefined,
    vaultScopes: vaultScopes?.length ? vaultScopes : undefined,
  });
export const mcpLimits = () => invoke<McpAppLimits>("mcp_limits");
export const mcpSetLimits = (limits: McpAppLimits) => invoke<void>("mcp_set_limits", { limits });
export const mcpRevoke = (id: string | null = null) => invoke<void>("mcp_revoke", { id });
export const mcpApprove = (runId: string, allowed: boolean) => invoke<void>("mcp_approve", { runId, allowed });
export const mcpApproveAndTrust = (runId: string) => invoke<void>("mcp_approve_and_trust", { runId });
export const mcpCloseSession = (sessionId: string) => invoke<void>("mcp_close_session", { sessionId });
export const mcpCancelCommand = (runId: string) => invoke<void>("mcp_cancel_command", { runId });

/**
 * JSON notation makes control characters and literal backslashes unambiguous;
 * DEL, C1, the bidi controls and the invisible format characters are escaped
 * too. Keep in step with `visible` (rust-core/crates/automation/src/approval.rs).
 */
export function visibleCommand(command: string): string {
  return JSON.stringify(command).replace(/[\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}
/** Defaults to `<TOKEN>` unless a live one-time token is explicitly supplied. */
export function mcpConfiguration(endpoint: string, token?: string): string {
  const bearer = token ? `Bearer ${token}` : "Bearer <TOKEN>";
  return JSON.stringify({ mcpServers: { UniSSH: { type: "http", url: endpoint, headers: { Authorization: bearer } } } }, null, 2);
}

export interface McpOutputChunk { cursor: string; stream: "stdout" | "stderr"; encoding: "utf8" | "base64"; data: string }
export interface McpCommandDetails {
  run_id: string; command: string; cwd: string | null; stdin: string | null; env: Record<string, string>;
  timeout_ms: number; state: string; error: string | null; exit_code: number | null;
  chunks: McpOutputChunk[]; next_cursor: string; has_more: boolean; truncated?: boolean; output_error?: string;
}
export const mcpInspectCommand = (integrationId: string, runId: string, outputCursor: string | null = null) =>
  invoke<McpCommandDetails>("mcp_inspect_command", { integrationId, runId, outputCursor });

export const mcpSearchCommands = (integrationId: string, query: string) =>
  invoke<string[]>("mcp_search_commands", { integrationId, query });
