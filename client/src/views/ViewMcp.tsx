import { useEffect, useRef, useState, type CSSProperties } from "react";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { openUrl } from "@tauri-apps/plugin-opener";
import { Btn, Field, Icon, Input } from "@/components/primitives";
import { usePalette } from "@/theme/ThemeProvider";
import { useTranslation, tDyn } from "@/i18n";
import { writeSecretToClipboard } from "@/bridge/clipboard";
import { apiErrorMessage } from "@/bridge/types";
import * as api from "@/bridge/mcp";
import { getRecording } from "@/bridge/api";
import { RecordingPlayer } from "@/components/RecordingPlayer";
import { refreshMcp, useMcp } from "@/store/mcp";
import { useApp } from "@/store/app";
import { McpActivity } from "./mcp/McpActivity";
import { MONO } from "@/theme/tokens";
import { McpAccessEditor, targetKey } from "./mcp/McpAccessEditor";
import { formatDuration } from "./mcp/duration";
import { McpConnectionGuide } from "./mcp/McpConnectionGuide";
import { inferMcpClient, MCP_CLIENT_PRESETS } from "./mcp/connections";
import { McpAgentLogo } from "./mcp/McpAgentLogo";
import { McpAppLimitsSettings } from "./mcp/McpLimits";
import "./mcp/mcp.css";

export function ViewMcp() {
  const p = usePalette();
  const { t, i18n } = useTranslation();
  const status = useMcp((s) => s.status);
  const failed = useMcp((s) => s.failed);
  const [recording, setRecording] = useState<{ cast: string; title: string } | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [label, setLabel] = useState("");
  const [renaming, setRenaming] = useState<{ id: string; value: string } | null>(null);
  const [port, setPort] = useState("");
  const [serverOptions, setServerOptions] = useState(false);
  const [token, setToken] = useState<{ id: string; value: string } | null>(
    null,
  );
  const [guideOpen, setGuideOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const [editor, setEditor] = useState<{
    id: string;
    selection: api.McpSelection;
  } | null>(null);
  const operation = useRef(false);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    void refreshMcp();
    return () => {
      alive.current = false;
    };
  }, []);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(null), 2500);
    return () => clearTimeout(timer);
  }, [copied]);
  async function act(f: () => Promise<unknown>) {
    if (!alive.current || operation.current) return;
    operation.current = true;
    setBusy(true);
    setErrorMessage(null);
    try {
      await f();
      if (alive.current) await refreshMcp();
    } catch (e) {
      if (alive.current) setErrorMessage(apiErrorMessage(e) || t("mcp.error"));
    } finally {
      operation.current = false;
      if (alive.current) setBusy(false);
    }
  }
  const integration =
    status?.integrations.find((i) => i.id === selected) ??
    status?.integrations[0];
  const grant = status?.activity.grants.find(
    (g) => g.integration_id === integration?.id,
  );
  const savedAccess = status?.activity.saved_access?.find(g => g.integration_id === integration?.id);
  const accessChoices = grant ?? savedAccess;
  const sessions =
    status?.activity.sessions.filter(
      (s) => s.integration_id === integration?.id,
    ) ?? [];
  const runs =
    status?.activity.runs.filter((r) => r.integration_id === integration?.id) ??
    [];
  const chosenPort = port === "" ? (status?.port ?? 0) : Number(port);
  const validPort =
    Number.isInteger(chosenPort) && chosenPort >= 0 && chosenPort <= 65535;
  const duration = (g: NonNullable<typeof grant>) =>
    g.remaining_seconds === null
      ? t("mcp.noExpiry")
      : t("mcp.remaining", {
          duration: formatDuration(g.remaining_seconds, i18n.language),
        });
  const copy = (kind: string, text: string, secret = false) =>
    void act(async () => {
      if (secret) await writeSecretToClipboard(text);
      else await writeText(text);
      if (alive.current) setCopied(kind);
    });
  const createIntegration = (rawName: string) => {
    const trimmed = rawName.trim();
    if (!trimmed || new TextEncoder().encode(trimmed).length > 120) return;
    void act(async () => {
      const result = await api.mcpCreate(trimmed);
      if (alive.current) {
        setSelected(result.id);
        setToken({ id: result.id, value: result.token });
        setGuideOpen(true);
        setLabel("");
        setAdding(false);
        setEditor(null);
      }
    });
  };
  const editAccess = () => {
    if (!integration) return;
    const id = integration.id;
    void act(async () => {
      const selection = await api.mcpTargets();
      if (alive.current) setEditor({ id, selection });
    });
  };
  const renewSavedAccess = () => {
    if (!integration || !savedAccess) return;
    // Never blindly 1-click re-approve hosts or vaults whose security/trust
    // settings changed: open the picker so the user reviews current targets.
    const hasChangedTargets =
      savedAccess.inactive_reason === "targets_changed" ||
      (savedAccess.invalidated_targets ?? []).some((item) => item.reason === "changed") ||
      (savedAccess.invalidated_vaults ?? []).length > 0;
    if (hasChangedTargets) {
      editAccess();
      return;
    }
    const id = integration.id;
    void act(async () => {
      const selection = await api.mcpTargets();
      const savedKeys = new Set(savedAccess.targets.map(targetKey));
      const availableTargets = selection.targets.filter((target) =>
        savedKeys.has(targetKey(target)),
      );
      const validVaultIds = new Set(selection.vaults.map((v) => v.id));
      const availableScopes = (savedAccess.vault_scopes ?? []).filter((s) =>
        validVaultIds.has(s.vault_id),
      );
      if (!availableTargets.length && !availableScopes.length) {
        if (alive.current) setEditor({ id, selection });
        return;
      }
      const nextSeconds =
        savedAccess.remaining_seconds === null
          ? null
          : savedAccess.remaining_seconds > 0
            ? savedAccess.remaining_seconds
            : 8 * 3600;
      await api.mcpGrant(
        id,
        availableTargets,
        nextSeconds,
        selection.ticket,
        savedAccess.approval_mode ?? "manual",
        savedAccess.max_timeout_ms ?? 600000,
        savedAccess.limits ?? api.DEFAULT_GRANT_LIMITS,
        savedAccess.target_approval_modes,
        availableScopes,
      );
      if (alive.current) setEditor(null);
    });
  };
  const saveGrant = (
    targets: api.McpTarget[],
    seconds: number | null,
    approvalMode: api.McpApprovalMode,
    maxTimeoutMs: number,
    limits: api.McpGrantLimits,
    targetApprovalModes: Record<string, api.McpApprovalMode>,
    vaultScopes: api.McpVaultScope[],
  ) => {
    if (!integration || !editor) return;
    const id = integration.id;
    const ticket = editor.selection.ticket;
    void act(async () => {
      try {
        await api.mcpGrant(
          id,
          targets,
          seconds,
          ticket,
          approvalMode,
          maxTimeoutMs,
          limits,
          targetApprovalModes,
          vaultScopes,
        );
        if (alive.current) setEditor(null);
      } catch (e) {
        const msg = apiErrorMessage(e);
        if (msg.toLowerCase().includes("changed") || msg.toLowerCase().includes("expired")) {
          try {
            const fresh = await api.mcpTargets();
            if (alive.current) setEditor({ id, selection: fresh });
          } catch {
            // Preserve the original grant error if refreshing targets also fails.
          }
        }
        throw e;
      }
    });
  };
  const submitRename = () => {
    if (!renaming) return;
    const trimmed = renaming.value.trim();
    if (!trimmed || new TextEncoder().encode(trimmed).length > 120) return;
    const { id } = renaming;
    void act(async () => {
      await api.mcpRename(id, trimmed);
      if (alive.current) setRenaming(null);
    });
  };
  const confirmChange = (rotate: boolean) => {
    if (!integration) return;
    const { id, label: name } = integration;
    useApp.getState().setConfirm({
      title: t(rotate ? "mcp.rotateTitle" : "mcp.deleteTitle", { name }),
      body: t(rotate ? "mcp.rotateBody" : "mcp.deleteBody"),
      danger: true,
      confirmLabel: t(rotate ? "mcp.rotate" : "common.delete"),
      onConfirm: () =>
        act(async () => {
          if (rotate) {
            const result = await api.mcpRotate(id);
            if (alive.current) {
              setSelected(result.id);
              setToken({ id: result.id, value: result.token });
              setGuideOpen(true);
            }
          } else {
            await api.mcpDelete(id);
            if (alive.current) {
              setToken(null);
              setSelected(null);
            }
          }
          if (alive.current) {
            setEditor(null);
            setRenaming(null);
          }
        }),
    });
  };
  const vaults = useApp((s) => s.vaults);
  const liveToken = token && integration && token.id === integration.id ? token.value : null;
  const accessStatus = savedAccess?.status;
  const inactiveReason = savedAccess?.inactive_reason;
  const invalidatedTargets = savedAccess?.invalidated_targets ?? [];
  const invalidatedVaults = savedAccess?.invalidated_vaults ?? [];
  const needsAttention =
    Boolean(status?.enabled) &&
    Boolean(savedAccess) &&
    (accessStatus === "inactive" || accessStatus === "partial" || !grant);
  const style = {
    "--mcp-bg": p.bg0,
    "--mcp-surface": p.bg1,
    "--mcp-hover": p.bg2,
    "--mcp-line": p.line,
    "--mcp-line-strong": p.line2,
    "--mcp-pressed": p.bg3,
    "--mcp-text": p.txt,
    "--mcp-muted": p.txt2,
    "--mcp-accent": p.accent,
    "--mcp-danger": p.red,
    "--mcp-warning": p.amber,
    "--mcp-success": p.green,
    "--mcp-accent-text": p.accentText,
    "--mcp-mono": MONO,
  } as CSSProperties;
  return (
    <div className="uh-view mcp-view" style={style}>
      <header className="mcp-heading">
        <div>
          <h1>{t("mcp.tab")}</h1>
          <p>{t("mcp.description")}</p>
        </div>
      </header>
      {!status ? (
        <div className="mcp-loading" role="status">
          <p>{t(failed ? "mcp.error" : "mcp.loading")}</p>
          {failed && (
            <Btn onClick={() => void refreshMcp()}>{t("common.refresh")}</Btn>
          )}
        </div>
      ) : (
        <>
          <section className="mcp-server" aria-label={t("mcp.server")}>
            <div className="mcp-server-info">
              <Icon name="link" size={20} />
              <div>
                <strong>
                  {t(status.enabled ? "mcp.listening" : "mcp.disabled")}
                </strong>
                <div className="mcp-meta">
                  {status.enabled ? (
                    <code>{status.endpoint}</code>
                  ) : (
                    t("mcp.startHint")
                  )}
                </div>
              </div>
            </div>
            <div className="mcp-actions">
              {status.enabled && (
                <Btn
                  variant="outline"
                  disabled={busy}
                  icon="copy"
                  onClick={() => copy("endpoint", status.endpoint)}
                >
                  {t(copied === "endpoint" ? "mcp.copied" : "mcp.copyEndpoint")}
                </Btn>
              )}
              <Btn
                variant="ghost"
                icon="sliders"
                aria-label={t("mcp.serverOptions")}
                aria-expanded={serverOptions}
                onClick={() => setServerOptions(!serverOptions)}
              />
              <Btn
                variant={status.enabled ? "outline" : "primary"}
                disabled={busy || (!status.enabled && !validPort)}
                onClick={() =>
                  void act(() =>
                    api.mcpEnable(
                      !status.enabled,
                      status.enabled ? status.port : chosenPort,
                    ),
                  )
                }
              >
                {t(status.enabled ? "mcp.disable" : "mcp.enable")}
              </Btn>
            </div>
          </section>
          {serverOptions && (
            <section className="mcp-server-options">
              <Field label={t("mcp.port")}>
                <Input
                  type="number"
                  value={port === "" ? String(status.port) : port}
                  onChange={setPort}
                />
              </Field>
              <p>{t("mcp.portHint")}</p>
              <p>{t("mcp.localOnly")}</p>
              <McpAppLimitsSettings />
            </section>
          )}
          {(errorMessage || failed || status.error) && (
            <div className="mcp-error" role="alert">
              {status.error ? tDyn(`mcp.${status.error}`) : (errorMessage ?? t("mcp.error"))}
            </div>
          )}
          <div className="mcp-workspace">
            <aside className="mcp-apps" aria-label={t("mcp.integrations")}>
              <div className="mcp-section-heading">
                <h2>{t("mcp.integrations")}</h2>
                <Btn
                  icon="plus"
                  variant="ghost"
                  aria-label={t("mcp.add")}
                  onClick={() => setAdding(true)}
                />
              </div>
              <nav className="mcp-app-list" aria-label={t("mcp.integrations")}>
                {status.integrations.map((i) => {
                  const access = status.activity.grants.find(
                    (g) => g.integration_id === i.id,
                  );
                  const saved = status.activity.saved_access?.find(
                    (g) => g.integration_id === i.id,
                  );
                  const subText = access
                    ? saved?.status === "partial"
                      ? saved.vault_scopes?.length
                        ? t("mcp.statusBadge.needsReview")
                        : t("mcp.partialSummary", {
                            active: access.targets.length,
                            total: saved.targets.length,
                          })
                      : duration(access)
                    : saved && status.enabled
                      ? t(
                          saved.inactive_reason === "expired"
                            ? "mcp.statusBadge.expired"
                            : "mcp.statusBadge.needsReview",
                        )
                      : t("mcp.noGrant");
                  return (
                    <button
                      key={i.id}
                      className="mcp-app"
                      aria-current={
                        i.id === integration?.id ? "page" : undefined
                      }
                      disabled={busy}
                      onClick={() => {
                        setSelected(i.id);
                        setEditor(null);
                        setRenaming(null);
                      }}
                    >
                      <Icon name="link" size={17} />
                      <span>
                        <strong>{i.label}</strong>
                        <small>{subText}</small>
                      </span>
                    </button>
                  );
                })}
              </nav>
              {adding || !status.integrations.length ? (
                <form
                  className="mcp-add"
                  onSubmit={(e) => {
                    e.preventDefault();
                    createIntegration(label);
                  }}
                >
                  <div className="mcp-presets" role="group" aria-label={t("mcp.quickPresets")}>
                    {MCP_CLIENT_PRESETS.map((preset) => (
                      <button
                        type="button"
                        key={preset.client}
                        className="mcp-chip"
                        disabled={busy}
                        onClick={() => createIntegration(preset.label)}
                      >
                        <McpAgentLogo client={preset.client} />
                        <span>{preset.label}</span>
                      </button>
                    ))}
                  </div>
                  <Field label={t("mcp.name")}>
                    <Input
                      autoFocus={adding}
                      value={label}
                      onChange={setLabel}
                      placeholder={t("mcp.nameExample")}
                    />
                  </Field>
                  <div className="mcp-actions">
                    <Btn
                      type="submit"
                      disabled={
                        busy ||
                        !label.trim() ||
                        new TextEncoder().encode(label.trim()).length > 120
                      }
                    >
                      {t("mcp.add")}
                    </Btn>
                    {!!status.integrations.length && (
                      <Btn
                        type="button"
                        variant="ghost"
                        onClick={() => setAdding(false)}
                      >
                        {t("common.cancel")}
                      </Btn>
                    )}
                  </div>
                </form>
              ) : (
                <p className="mcp-aside-hint">{t("mcp.appsHint")}</p>
              )}
              {!!(status.activity.grants.length || status.activity.saved_access?.length) && (
                <Btn
                  variant="ghost"
                  wrap
                  disabled={busy}
                  onClick={() =>
                    void act(async () => {
                      await api.mcpRevoke();
                      if (alive.current) setEditor(null);
                    })
                  }
                >
                  {t("mcp.revokeAll")}
                </Btn>
              )}
            </aside>
            <main className="mcp-detail">
              {!integration ? (
                <div className="mcp-empty">
                  <Icon name="link" size={28} />
                  <h2>{t("mcp.emptyTitle")}</h2>
                  <p>{t("mcp.empty")}</p>
                  <p>{t("mcp.tokenLifetime")}</p>
                </div>
              ) : (
                <>
                  <div className="mcp-detail-heading">
                    <div>
                      {renaming?.id === integration.id ? (
                        <form
                          className="mcp-rename-form"
                          aria-label={t("mcp.rename")}
                          onSubmit={(e) => {
                            e.preventDefault();
                            submitRename();
                          }}
                        >
                          <Input
                            autoFocus
                            value={renaming.value}
                            onChange={(value) => setRenaming({ id: integration.id, value })}
                            onKeyDown={(e) => {
                              if (e.key === "Escape") {
                                e.preventDefault();
                                setRenaming(null);
                              }
                            }}
                            placeholder={t("mcp.nameExample")}
                          />
                          <Btn
                            type="submit"
                            disabled={
                              busy ||
                              !renaming.value.trim() ||
                              new TextEncoder().encode(renaming.value.trim()).length > 120
                            }
                          >
                            {t("common.save")}
                          </Btn>
                          <Btn
                            type="button"
                            variant="ghost"
                            disabled={busy}
                            onClick={() => setRenaming(null)}
                          >
                            {t("common.cancel")}
                          </Btn>
                        </form>
                      ) : (
                        <div className="mcp-title-row">
                          <h2>{integration.label}</h2>
                          <Btn
                            variant="ghost"
                            icon="pencil"
                            disabled={busy}
                            aria-label={t("mcp.rename")}
                            onClick={() =>
                              setRenaming({ id: integration.id, value: integration.label })
                            }
                          />
                        </div>
                      )}
                      <p>{t("mcp.tokenLifetime")}</p>
                    </div>
                    <div className="mcp-actions">
                      <Btn
                        variant="ghost"
                        disabled={busy}
                        onClick={() => confirmChange(true)}
                      >
                        {t("mcp.rotate")}
                      </Btn>
                      <Btn
                        variant="ghost"
                        icon="trash"
                        disabled={busy}
                        aria-label={t("common.delete")}
                        onClick={() => confirmChange(false)}
                      />
                    </div>
                  </div>
                  {liveToken && (
                    <section
                      className="mcp-token"
                      aria-label={t("mcp.newToken")}
                    >
                      <strong>{t("mcp.newToken")}</strong>
                      <p>{t("mcp.tokenOnce")}</p>
                      <code>{liveToken}</code>
                      <div className="mcp-actions">
                        <Btn
                          icon="copy"
                          disabled={busy}
                          onClick={() => copy("token", liveToken, true)}
                        >
                          {t(
                            copied === "token" ? "mcp.copied" : "mcp.copyToken",
                          )}
                        </Btn>
                        <Btn variant="ghost" onClick={() => setToken(null)}>
                          {t("mcp.hideToken")}
                        </Btn>
                      </div>
                    </section>
                  )}
                  <section
                    className="mcp-section"
                    aria-label={t("mcp.hostAccess")}
                  >
                    <div className="mcp-section-heading">
                      <div>
                        <h3>{t("mcp.hostAccess")}</h3>
                        <p>{grant ? duration(grant) : t(savedAccess ? "mcp.savedAccessInactive" : "mcp.noGrant")}</p>
                        {grant && <p className="mcp-policy-summary"><span>{t(`mcp.approvalModes.${grant.approval_mode ?? "manual"}`)}</span> · {t("mcp.commandCeiling", { count: (grant.max_timeout_ms ?? 600000) / 60000 })}</p>}
                      </div>
                      <div className="mcp-actions">
                        <Btn
                          variant="outline"
                          disabled={busy}
                          onClick={editAccess}
                        >
                          {t(grant ? "mcp.editAccess" : "mcp.grant")}
                        </Btn>
                        {accessChoices && (
                          <Btn
                            variant="ghost"
                            disabled={busy}
                            onClick={() =>
                              void act(async () => {
                                await api.mcpRevoke(integration.id);
                                if (alive.current) setEditor(null);
                              })
                            }
                          >
                            {t("mcp.revoke")}
                          </Btn>
                        )}
                      </div>
                    </div>
                    {needsAttention && editor?.id !== integration.id && (
                      <div className="mcp-status-banner" role="status">
                        <div className="mcp-status-banner-body">
                          <strong>
                            {t(
                              inactiveReason
                                ? `mcp.reasons.${inactiveReason}`
                                : "mcp.savedAccessInactive",
                            )}
                          </strong>
                          {(!!invalidatedTargets.length || !!invalidatedVaults.length) && (
                            <ul className="mcp-invalidated-list">
                              {invalidatedVaults.map((item) => (
                                <li key={`vault:${item.vault_id}`}>
                                  <span>
                                    <strong>
                                      {vaults.find((v) => v.vaultId === item.vault_id)?.name ??
                                        item.vault_id}
                                    </strong>{" "}
                                    <span className="mcp-reason-tag">
                                      {t("mcp.vaultScopeBadge")}
                                    </span>
                                  </span>
                                  <span className="mcp-reason-tag changed">
                                    {t("mcp.targetReasons.changed")}
                                  </span>
                                </li>
                              ))}
                              {invalidatedTargets.map((item) => (
                                <li key={`${item.vault_id}:${item.profile_id}`}>
                                  <span>
                                    <strong>{item.label}</strong>{" "}
                                    <code>
                                      {item.user}@{item.host}:{item.port}
                                    </code>
                                  </span>
                                  <span className={`mcp-reason-tag ${item.reason}`}>
                                    {t(`mcp.targetReasons.${item.reason}`)}
                                  </span>
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                        <div className="mcp-actions">
                          <Btn disabled={busy} onClick={renewSavedAccess}>
                            {t(
                              inactiveReason === "expired"
                                ? "mcp.renewAccess"
                                : "mcp.reapproveAccess",
                            )}
                          </Btn>
                          <Btn variant="outline" disabled={busy} onClick={editAccess}>
                            {t("mcp.editAccess")}
                          </Btn>
                        </div>
                      </div>
                    )}
                    {editor?.id === integration.id ? (
                      <McpAccessEditor
                        key={editor.selection.ticket + editor.id}
                        selection={editor.selection}
                        initial={savedAccess?.targets ?? grant?.targets ?? []}
                        initialSeconds={
                          accessChoices?.remaining_seconds == null
                            ? null
                            : accessChoices.remaining_seconds > 0
                              ? accessChoices.remaining_seconds
                              : 8 * 3600
                        }
                        initialApprovalMode={accessChoices?.approval_mode ?? "manual"}
                        initialTargetApprovalModes={
                          savedAccess?.target_approval_modes ?? grant?.target_approval_modes
                        }
                        initialVaultScopes={
                          savedAccess?.vault_scopes ?? grant?.vault_scopes
                        }
                        initialMaxTimeoutMs={accessChoices?.max_timeout_ms ?? 600000}
                        initialLimits={accessChoices?.limits}
                        busy={busy}
                        onCancel={() => setEditor(null)}
                        onSave={saveGrant}
                      />
                    ) : grant ? (
                      <GrantedHosts
                        targets={grant.targets}
                        defaultMode={grant.approval_mode ?? "manual"}
                        targetModes={grant.target_approval_modes}
                        vaultScopes={grant.vault_scopes}
                      />
                    ) : (
                      <p className="mcp-hint">
                        {t(status.enabled ? "mcp.accessHint" : "mcp.startHint")}
                      </p>
                    )}
                  </section>
                  <McpActivity key={integration.id} integrationId={integration.id} sessions={sessions} runs={runs} busy={busy}
                    onClose={id => void act(() => api.mcpCloseSession(id))}
                    onCancel={id => void act(() => api.mcpCancelCommand(id))}
                    onRecording={run => void act(async () => {
                      if (!run.recording) return;
                      const cast = await getRecording(run.recording.vault_id, run.recording.recording_id);
                      if (alive.current) setRecording({ cast, title: run.target?.label ?? t("mcp.command") });
                    })}
                  />
                  <details
                    className="mcp-help"
                    open={guideOpen}
                    onToggle={(e) => setGuideOpen(e.currentTarget.open)}
                  >
                    <summary>{t("mcp.connectHelp")}</summary>
                    <McpConnectionGuide
                      key={integration.id}
                      endpoint={status.endpoint}
                      enabled={status.enabled}
                      token={liveToken}
                      initialClient={inferMcpClient(integration.label)}
                      busy={busy}
                      copied={copied}
                      onCopy={copy}
                      onOpenDocs={(url) => void act(() => openUrl(url))}
                    />
                  </details>
                </>
              )}
            </main>
          </div>
          <span className="mcp-feedback" role="status">
            {copied && t("mcp.copied")}
          </span>
        </>
      )}
      {recording && <RecordingPlayer cast={recording.cast} title={recording.title} onClose={() => setRecording(null)} />}
    </div>
  );
}

function GrantedHosts({
  targets,
  defaultMode,
  targetModes,
  vaultScopes,
}: {
  targets: api.McpTarget[];
  defaultMode: api.McpApprovalMode;
  targetModes?: Record<string, api.McpApprovalMode>;
  vaultScopes?: api.McpVaultScope[];
}) {
  const { t } = useTranslation();
  const vaults = useApp((s) => s.vaults);
  const scopedMap = new Map((vaultScopes ?? []).map((s) => [s.vault_id, s]));
  const vaultIds = [...new Set([...targets.map((tgt) => tgt.vault_id), ...scopedMap.keys()])];
  const hasMixedModes =
    Object.values(targetModes ?? {}).some((m) => m !== defaultMode) ||
    (vaultScopes ?? []).some((s) => s.approval_mode && s.approval_mode !== defaultMode);
  return (
    <div className="mcp-granted">
      {vaultIds.map((id) => {
        const scope = scopedMap.get(id);
        const vaultTargets = targets.filter((tgt) => tgt.vault_id === id);
        return (
          <div key={id} className="mcp-vault-group">
            <div className="mcp-vault-label">
              <Icon name="layers" size={16} />
              <strong>{vaults.find((v) => v.vaultId === id)?.name ?? id}</strong>
              {scope && (
                <span className="mcp-reason-tag">
                  {t("mcp.vaultScopeBadge")}
                </span>
              )}
              {scope?.approval_mode && hasMixedModes && (
                <span className={`mcp-reason-tag mode-${scope.approval_mode}`}>
                  {t(`mcp.modeShort.${scope.approval_mode}`)}
                </span>
              )}
            </div>
            {vaultTargets.map((target) => {
              const effective =
                targetModes?.[targetKey(target)] ?? scope?.approval_mode ?? defaultMode;
              return (
                <div className="mcp-host-row" key={target.profile_id}>
                  <div className="mcp-host">
                    <Icon name="server" size={16} />
                    <span>
                      <strong>{target.label}</strong>
                      <small>
                        {target.user}@{target.host}:{target.port}
                      </small>
                    </span>
                  </div>
                  {hasMixedModes && (
                    <span className={`mcp-reason-tag mode-${effective}`}>
                      {t(`mcp.modeShort.${effective}`)}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        );
      })}
    </div>
  );
}
