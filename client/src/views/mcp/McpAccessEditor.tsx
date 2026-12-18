import { useId, useMemo, useState } from "react";
import { Btn, Field, Icon, Input } from "@/components/primitives";
import { useTranslation } from "@/i18n";
import { useApp } from "@/store/app";
import {
  DEFAULT_GRANT_LIMITS,
  type McpApprovalMode,
  type McpGrantLimits,
  type McpSelection,
  type McpTarget,
  type McpVaultScope,
} from "@/bridge/mcp";

import { McpCommandLimit } from "./McpCommandLimit";
import { McpDurationPicker } from "./McpDurationPicker";
import { McpGrantLimitsEditor, validGrantLimits } from "./McpLimits";
import { durationSeconds, initialDuration } from "./duration";

export const targetKey = (target: McpTarget) =>
  JSON.stringify([target.vault_id, target.profile_id]);

export function McpAccessEditor({
  selection,
  initial,
  initialSeconds,
  initialApprovalMode,
  initialTargetApprovalModes,
  initialVaultScopes,
  initialMaxTimeoutMs = 600000,
  initialLimits = DEFAULT_GRANT_LIMITS,
  busy,
  onSave,
  onCancel,
}: {
  selection: McpSelection;
  initial: McpTarget[];
  initialSeconds: number | null;
  initialApprovalMode: McpApprovalMode;
  initialTargetApprovalModes?: Record<string, McpApprovalMode>;
  initialVaultScopes?: McpVaultScope[];
  initialMaxTimeoutMs?: number;
  initialLimits?: McpGrantLimits;
  busy: boolean;
  onSave: (
    targets: McpTarget[],
    seconds: number | null,
    approvalMode: McpApprovalMode,
    maxTimeoutMs: number,
    limits: McpGrantLimits,
    targetApprovalModes: Record<string, McpApprovalMode>,
    vaultScopes: McpVaultScope[],
  ) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const activeVaultId = useApp((s) => s.vaultId);
  const [vault, setVault] = useState(() => {
    const firstInitial = initial[0]?.vault_id ?? initialVaultScopes?.[0]?.vault_id;
    if (firstInitial && selection.vaults.some((v) => v.id === firstInitial)) return firstInitial;
    if (activeVaultId && selection.vaults.some((v) => v.id === activeVaultId)) return activeVaultId;
    return selection.vaults[0]?.id ?? "";
  });
  const [selected, setSelected] = useState(
    () => new Set(initial.map(targetKey)),
  );
  const [vaultScopes, setVaultScopes] = useState<McpVaultScope[]>(() => {
    const validVaults = new Set(selection.vaults.map((v) => v.id));
    return (initialVaultScopes ?? []).filter((s) => validVaults.has(s.vault_id));
  });
  const [targetModes, setTargetModes] = useState<Record<string, McpApprovalMode>>(
    () => ({ ...(initialTargetApprovalModes ?? {}) }),
  );
  const [search, setSearch] = useState("");
  const [approvalMode, setApprovalMode] = useState(initialApprovalMode);
  const [maxTimeoutMs, setMaxTimeoutMs] = useState(initialMaxTimeoutMs);
  const [limits, setLimits] = useState(initialLimits);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const validLimit = Number.isInteger(maxTimeoutMs / 60000) && maxTimeoutMs >= 60000 && maxTimeoutMs <= 86400000 && validGrantLimits(limits);
  const [duration, setDuration] = useState(() =>
    initialDuration(initialSeconds),
  );
  const seconds = durationSeconds(duration);
  const scopedVaultIds = useMemo(
    () => new Set(vaultScopes.map((s) => s.vault_id)),
    [vaultScopes],
  );
  // Explicit targets are only hosts outside dynamically scoped vaults; per-host
  // approval overrides inside scoped vaults travel in `targetApprovalModes`.
  const explicitChosen = useMemo(
    () =>
      selection.targets.filter(
        (target) =>
          !scopedVaultIds.has(target.vault_id) && selected.has(targetKey(target)),
      ),
    [selection.targets, scopedVaultIds, selected],
  );
  const effectiveChosen = useMemo(
    () =>
      selection.targets.filter(
        (target) =>
          scopedVaultIds.has(target.vault_id) || selected.has(targetKey(target)),
      ),
    [selection.targets, scopedVaultIds, selected],
  );
  const currentVaultScope = vaultScopes.find((s) => s.vault_id === vault);
  const vaultTargets = useMemo(
    () => selection.targets.filter((target) => target.vault_id === vault),
    [selection.targets, vault],
  );
  const groupBuckets = useMemo(() => {
    const map = new Map<string, Map<string, McpTarget>>();
    for (const target of vaultTargets) {
      const key = targetKey(target);
      for (const group of target.groups ?? []) {
        const bucket = map.get(group) ?? new Map<string, McpTarget>();
        bucket.set(key, target);
        map.set(group, bucket);
      }
    }
    return [...map.entries()]
      .map(([name, bucket]) => [name, [...bucket.values()]] as [string, McpTarget[]])
      .sort((a, b) => a[0].localeCompare(b[0]));
  }, [vaultTargets]);
  const tagBuckets = useMemo(() => {
    const map = new Map<string, Map<string, McpTarget>>();
    for (const target of vaultTargets) {
      const key = targetKey(target);
      for (const tag of target.tags ?? []) {
        const bucket = map.get(tag) ?? new Map<string, McpTarget>();
        bucket.set(key, target);
        map.set(tag, bucket);
      }
    }
    return [...map.entries()]
      .map(([tag, bucket]) => [tag, [...bucket.values()]] as [string, McpTarget[]])
      .sort((a, b) => a[0].localeCompare(b[0]));
  }, [vaultTargets]);
  const query = search.trim().toLocaleLowerCase();
  const visible = vaultTargets.filter((target) =>
    `${target.label} ${target.user} ${target.host} ${(target.groups ?? []).join(" ")} ${(target.tags ?? []).join(" ")}`
      .toLocaleLowerCase()
      .includes(query),
  );
  const setChecked = (targets: McpTarget[], checked: boolean) =>
    setSelected((previous) => {
      const next = new Set(previous);
      for (const target of targets) {
        if (checked) next.add(targetKey(target));
        else next.delete(targetKey(target));
      }
      return next;
    });
  const toggleVaultScope = (vaultId: string, enabled: boolean) => {
    setVaultScopes((prev) =>
      enabled
        ? [...prev.filter((s) => s.vault_id !== vaultId), { vault_id: vaultId }]
        : prev.filter((s) => s.vault_id !== vaultId),
    );
  };
  const setVaultScopeMode = (vaultId: string, mode: McpApprovalMode | null) => {
    setVaultScopes((prev) =>
      prev.map((s) =>
        s.vault_id === vaultId ? { ...s, approval_mode: mode ?? undefined } : s,
      ),
    );
  };
  const setHostMode = (key: string, mode: McpApprovalMode | "default") => {
    setTargetModes((prev) => {
      const next = { ...prev };
      if (mode === "default") delete next[key];
      else next[key] = mode;
      return next;
    });
  };
  const allChecked =
    visible.length > 0 &&
    visible.every((target) => selected.has(targetKey(target)));
  const hasAnyTrusted =
    approvalMode === "trusted" ||
    vaultScopes.some((s) => s.approval_mode === "trusted") ||
    effectiveChosen.some((tgt) => targetModes[targetKey(tgt)] === "trusted");
  const canSave =
    !busy &&
    validLimit &&
    (explicitChosen.length > 0 || vaultScopes.length > 0) &&
    vaultScopes.length <= 16 &&
    effectiveChosen.length <= 64 &&
    seconds !== undefined;
  return (
    <form
      className="mcp-access-editor"
      onSubmit={(e) => {
        e.preventDefault();
        if (!canSave) return;
        const cleanedModes: Record<string, McpApprovalMode> = {};
        for (const target of effectiveChosen) {
          const key = targetKey(target);
          const mode = targetModes[key];
          if (mode) cleanedModes[key] = mode;
        }
        onSave(
          explicitChosen,
          seconds,
          approvalMode,
          maxTimeoutMs,
          limits,
          cleanedModes,
          vaultScopes,
        );
      }}
    >
      <fieldset disabled={busy}>
        <div className="mcp-target-picker">
          <fieldset className="mcp-vault-picker">
            <legend className="mcp-field-label">{t("mcp.chooseVault")}</legend>
            <div className="mcp-vault-options">
              {selection.vaults.map((v, index) => {
                const count = selection.targets.filter(
                  (target) => target.vault_id === v.id,
                ).length;
                const isScoped = scopedVaultIds.has(v.id);
                const selectedCount = effectiveChosen.filter(
                  (target) => target.vault_id === v.id,
                ).length;
                return (
                  <label className="mcp-vault-option" key={v.id}>
                    <input
                      type="radio"
                      name={`${id}-vault`}
                      value={v.id}
                      autoFocus={v.id === vault || (!vault && index === 0)}
                      checked={vault === v.id}
                      onChange={() => {
                        setVault(v.id);
                        setSearch("");
                      }}
                    />
                    <span className="mcp-vault-row">
                      <Icon name="layers" size={18} />
                      <span className="mcp-vault-name">
                        <strong>{v.name}</strong>
                        <small>
                          {isScoped
                            ? t("mcp.vaultScopeBadge")
                            : t("count.hosts", { count })}
                        </small>
                      </span>
                      {(isScoped || !!selectedCount) && (
                        <span
                          className="mcp-vault-count"
                          aria-label={t("mcp.selectedHosts", {
                            hosts: t("count.hosts", { count: selectedCount }),
                          })}
                        >
                          <Icon name="check" size={12} />
                          {isScoped ? t("mcp.allShort") : selectedCount}
                        </span>
                      )}
                    </span>
                  </label>
                );
              })}
            </div>
            {!selection.vaults.length && <p>{t("mcp.noTargets")}</p>}
          </fieldset>
          {vault ? (
            <div className="mcp-host-picker">
              <div className="mcp-vault-scope-box">
                <label className="mcp-check">
                  <input
                    type="checkbox"
                    checked={Boolean(currentVaultScope)}
                    disabled={!currentVaultScope && vaultScopes.length >= 16}
                    onChange={(e) => toggleVaultScope(vault, e.target.checked)}
                  />
                  <span>
                    <strong>{t("mcp.vaultScopeToggle")}</strong>
                    <small>{t("mcp.vaultScopeHint")}</small>
                  </span>
                </label>
                {currentVaultScope && (
                  <select
                    className="mcp-mode-select"
                    aria-label={t("mcp.vaultScopeMode")}
                    value={currentVaultScope.approval_mode ?? "default"}
                    onChange={(e) => {
                      const val = e.target.value;
                      setVaultScopeMode(
                        vault,
                        val === "default" ? null : (val as McpApprovalMode),
                      );
                    }}
                  >
                    <option value="default">{t("mcp.modeShort.default")}</option>
                    <option value="manual">{t("mcp.modeShort.manual")}</option>
                    <option value="trusted">{t("mcp.modeShort.trusted")}</option>
                  </select>
                )}
              </div>
              <Field label={t("mcp.searchHosts")}>
                <Input
                  icon="search"
                  value={search}
                  onChange={setSearch}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") e.preventDefault();
                  }}
                  placeholder={t("mcp.searchPlaceholder")}
                />
              </Field>
              {!currentVaultScope && (groupBuckets.length > 0 || tagBuckets.length > 0) && (
                <div className="mcp-quick-chips" role="group" aria-label={t("mcp.quickSelect")}>
                  {groupBuckets.map(([name, targets]) => {
                    const active = targets.every((tgt) => selected.has(targetKey(tgt)));
                    return (
                      <button
                        type="button"
                        key={`g:${name}`}
                        className={`mcp-chip${active ? " active" : ""}`}
                        aria-pressed={active}
                        onClick={() => setChecked(targets, !active)}
                      >
                        <Icon name="folder" size={12} />
                        <span>{name}</span>
                        <small>{targets.length}</small>
                      </button>
                    );
                  })}
                  {tagBuckets.map(([tag, targets]) => {
                    const active = targets.every((tgt) => selected.has(targetKey(tgt)));
                    return (
                      <button
                        type="button"
                        key={`t:${tag}`}
                        className={`mcp-chip${active ? " active" : ""}`}
                        aria-pressed={active}
                        onClick={() => setChecked(targets, !active)}
                      >
                        <span>#{tag}</span>
                        <small>{targets.length}</small>
                      </button>
                    );
                  })}
                </div>
              )}
              {!currentVaultScope && !!visible.length && (
                <label className="mcp-check mcp-select-all">
                  <input
                    type="checkbox"
                    checked={allChecked}
                    onChange={(e) => setChecked(visible, e.target.checked)}
                  />
                  <span>{t("mcp.selectVisible")}</span>
                </label>
              )}
              <div className="mcp-host-options">
                {visible.map((target) => {
                  const key = targetKey(target);
                  const isCovered =
                    Boolean(currentVaultScope) || selected.has(key);
                  const override = targetModes[key];
                  return (
                    <div className="mcp-host-row" key={key}>
                      <label className="mcp-check mcp-host">
                        <input
                          type="checkbox"
                          checked={isCovered}
                          disabled={Boolean(currentVaultScope)}
                          onChange={(e) => setChecked([target], e.target.checked)}
                        />
                        <span>
                          <strong>{target.label}</strong>
                          <small>
                            {target.user}@{target.host}:{target.port}
                          </small>
                        </span>
                      </label>
                      {isCovered && (
                        <select
                          className={`mcp-mode-select${override ? ` mode-${override}` : ""}`}
                          aria-label={t("mcp.hostPolicyFor", { name: target.label })}
                          value={override ?? "default"}
                          onChange={(e) =>
                            setHostMode(
                              key,
                              e.target.value as McpApprovalMode | "default",
                            )
                          }
                        >
                          <option value="default">{t("mcp.modeShort.default")}</option>
                          <option value="manual">{t("mcp.modeShort.manual")}</option>
                          <option value="trusted">{t("mcp.modeShort.trusted")}</option>
                        </select>
                      )}
                    </div>
                  );
                })}
              </div>
              {!visible.length && (
                <p className="mcp-hint">
                  {t(query ? "mcp.noMatches" : "mcp.vaultEmpty")}
                </p>
              )}
            </div>
          ) : (
            <div className="mcp-picker-empty">
              <Icon name="layers" size={22} />
              <p>{t("mcp.chooseVaultPlaceholder")}</p>
            </div>
          )}
        </div>
        {(!!effectiveChosen.length || !!vaultScopes.length) && (
          <div className="mcp-selection-summary">
            <strong>
              {t("mcp.selectedHosts", {
                hosts: t("count.hosts", { count: effectiveChosen.length }),
              })}
            </strong>
            <div>
              {selection.vaults
                .filter(
                  (v) =>
                    scopedVaultIds.has(v.id) ||
                    effectiveChosen.some((target) => target.vault_id === v.id),
                )
                .map((v) => (
                  <span key={v.id}>
                    <Icon name="layers" size={14} />
                    {v.name} ·{" "}
                    {scopedVaultIds.has(v.id)
                      ? t("mcp.vaultScopeBadge")
                      : effectiveChosen.filter((target) => target.vault_id === v.id).length}
                  </span>
                ))}
            </div>
          </div>
        )}
        {effectiveChosen.length > 64 && (
          <p className="mcp-error" role="alert">
            {t("mcp.tooManyHosts")}
          </p>
        )}
        <fieldset className="mcp-approval-policy">
          <legend className="mcp-field-label">{t("mcp.approvalMode")}</legend>
          <div className="mcp-choice-group">
            {(["manual", "trusted"] as const).map((mode) => (
              <label className="mcp-choice" key={mode}>
                <input
                  type="radio"
                  name={`${id}-approval`}
                  checked={approvalMode === mode}
                  aria-describedby={`${id}-approval-hint`}
                  onChange={() => setApprovalMode(mode)}
                />
                <span>{t(`mcp.approvalModes.${mode}`)}</span>
              </label>
            ))}
          </div>
          <p id={`${id}-approval-hint`} className="mcp-policy-hint">
            {t(`mcp.approvalHints.${approvalMode}`)}
          </p>
        </fieldset>
        <McpDurationPicker value={duration} onChange={setDuration} />
        <details
          className="mcp-advanced-limits"
          open={advancedOpen || !validLimit}
          onToggle={(e) => setAdvancedOpen(e.currentTarget.open)}
        >
          <summary>{t("mcp.advancedLimits")}</summary>
          <div className="mcp-advanced-body">
            <McpCommandLimit value={maxTimeoutMs} onChange={setMaxTimeoutMs} />
            <McpGrantLimitsEditor value={limits} onChange={setLimits} />
          </div>
        </details>
        <p className="mcp-lifecycle-hint">{t("mcp.accessLifetime")}</p>
        <p className={`mcp-disclosure-note${hasAnyTrusted ? " trusted" : ""}`}>
          {t(hasAnyTrusted ? "mcp.trustedDisclosure" : "mcp.disclosure")}
        </p>
        <div className="mcp-actions">
          <Btn type="submit" disabled={!canSave}>
            {t(hasAnyTrusted ? "mcp.allowTrusted" : "mcp.allow")}
          </Btn>
          <Btn type="button" variant="ghost" disabled={busy} onClick={onCancel}>
            {t("common.cancel")}
          </Btn>
        </div>
      </fieldset>
    </form>
  );
}
