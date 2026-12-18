import { useId, useMemo, useState } from "react";
import { Btn, Field, Icon, Input } from "@/components/primitives";
import { useTranslation } from "@/i18n";
import { useApp } from "@/store/app";
import { DEFAULT_GRANT_LIMITS, type McpApprovalMode, type McpGrantLimits, type McpSelection, type McpTarget } from "@/bridge/mcp";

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
  initialMaxTimeoutMs?: number;
  initialLimits?: McpGrantLimits;
  busy: boolean;
  onSave: (targets: McpTarget[], seconds: number | null, approvalMode: McpApprovalMode, maxTimeoutMs: number, limits: McpGrantLimits) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const activeVaultId = useApp((s) => s.vaultId);
  const [vault, setVault] = useState(() => {
    const firstInitial = initial[0]?.vault_id;
    if (firstInitial && selection.vaults.some((v) => v.id === firstInitial)) return firstInitial;
    if (activeVaultId && selection.vaults.some((v) => v.id === activeVaultId)) return activeVaultId;
    return selection.vaults[0]?.id ?? "";
  });
  const [selected, setSelected] = useState(
    () => new Set(initial.map(targetKey)),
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
  const chosen = selection.targets.filter((target) =>
    selected.has(targetKey(target)),
  );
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
  const allChecked =
    visible.length > 0 &&
    visible.every((target) => selected.has(targetKey(target)));
  return (
    <form
      className="mcp-access-editor"
      onSubmit={(e) => {
        e.preventDefault();
        if (
          !busy &&
          validLimit &&
          chosen.length > 0 &&
          chosen.length <= 64 &&
          seconds !== undefined
        )
          onSave(chosen, seconds, approvalMode, maxTimeoutMs, limits);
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
                const selectedCount = chosen.filter(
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
                        <small>{t("count.hosts", { count })}</small>
                      </span>
                      {!!selectedCount && (
                        <span
                          className="mcp-vault-count"
                          aria-label={t("mcp.selectedHosts", {
                            hosts: t("count.hosts", { count: selectedCount }),
                          })}
                        >
                          <Icon name="check" size={12} />
                          {selectedCount}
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
              {(groupBuckets.length > 0 || tagBuckets.length > 0) && (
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
              {!!visible.length && (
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
                {visible.map((target) => (
                  <label className="mcp-check mcp-host" key={targetKey(target)}>
                    <input
                      type="checkbox"
                      checked={selected.has(targetKey(target))}
                      onChange={(e) => setChecked([target], e.target.checked)}
                    />
                    <span>
                      <strong>{target.label}</strong>
                      <small>
                        {target.user}@{target.host}:{target.port}
                      </small>
                    </span>
                  </label>
                ))}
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
        {!!chosen.length && (
          <div className="mcp-selection-summary">
            <strong>
              {t("mcp.selectedHosts", {
                hosts: t("count.hosts", { count: chosen.length }),
              })}
            </strong>
            <div>
              {selection.vaults
                .filter((v) =>
                  chosen.some((target) => target.vault_id === v.id),
                )
                .map((v) => (
                  <span key={v.id}>
                    <Icon name="layers" size={14} />
                    {v.name} ·{" "}
                    {chosen.filter((target) => target.vault_id === v.id).length}
                  </span>
                ))}
            </div>
          </div>
        )}
        {chosen.length > 64 && (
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
        <p className={`mcp-disclosure-note${approvalMode === "trusted" ? " trusted" : ""}`}>
          {t(approvalMode === "trusted" ? "mcp.trustedDisclosure" : "mcp.disclosure")}
        </p>
        <div className="mcp-actions">
          <Btn
            type="submit"
            disabled={
              busy ||
              !validLimit ||
              !chosen.length ||
              chosen.length > 64 ||
              seconds === undefined
            }
          >
            {t(approvalMode === "trusted" ? "mcp.allowTrusted" : "mcp.allow")}
          </Btn>
          <Btn type="button" variant="ghost" disabled={busy} onClick={onCancel}>
            {t("common.cancel")}
          </Btn>
        </div>
      </fieldset>
    </form>
  );
}
