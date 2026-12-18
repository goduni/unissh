//! Saved native consent, separate from live grants and SSH execution.
use super::*;

pub(super) fn target_key(vault_id: &str, profile_id: &str) -> String {
    serde_json::to_string(&(vault_id, profile_id))
        .unwrap_or_else(|_| format!("{vault_id}\0{profile_id}"))
}

/// A user's saved consent for one integration, persisted by the executor and
/// restored into a live grant after unlock when its targets are unchanged.
///
/// The serialized list of these (the `mcp.access.v1` meta value) is also
/// edited from outside this crate: `unissh-ffi`'s `automation::rehome_access`
/// rewrites `targets[].vault_id` in the stored JSON when a local vault is moved
/// to a server and changes id. It works on the raw JSON, not on this type, so
/// renaming `targets` or a target's `vault_id`, or nesting them differently,
/// must be mirrored there (its test: `moved_vault_keeps_the_hosts_picked_for_an_mcp_integration`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedAccess {
    integration_id: String,
    label: String,
    targets: Vec<TargetInfo>,
    fingerprint: Vec<u8>,
    expires_unix: Option<u64>,
    approval_mode: ApprovalMode,
    max_timeout_ms: u32,
    /// Omitted while default, so consent saved without custom limits keeps the
    /// form earlier releases read.
    #[serde(default, skip_serializing_if = "GrantLimits::is_default")]
    limits: GrantLimits,
    /// Stable opaque MCP `target_id`s per `(vault_id, profile_id)` so agent
    /// references survive lock/sleep/restart/re-grant without leaking internal IDs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    target_ids: BTreeMap<String, String>,
    /// Per-target security fingerprints keyed by `(vault_id, profile_id)`.
    /// When present, each target is validated independently instead of binding
    /// consent to a whole-database fingerprint.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    target_fingerprints: BTreeMap<String, Vec<u8>>,
    /// Optional per-target approval mode overrides keyed by `(vault_id, profile_id)`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    target_approval_modes: BTreeMap<String, ApprovalMode>,
    /// Optional dynamic vault-level scopes ("all hosts in vault X").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    vault_scopes: Vec<VaultScope>,
    /// Vault trust fingerprints for `vault_scopes`, keyed by `vault_id`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    vault_trust_fingerprints: BTreeMap<String, Vec<u8>>,
}

impl SavedAccess {
    pub(super) fn integration_id(&self) -> &str {
        &self.integration_id
    }

    /// Deterministic tag of the consent fields that govern an active grant.
    /// Used by `reconcile_revision` to detect cross-process consent edits or
    /// revocations without re-revoking on unrelated vault writes.
    pub(super) fn signature(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            self.approval_mode,
            self.max_timeout_ms,
            self.limits,
            self.expires_unix,
            &self.target_fingerprints,
            &self.target_approval_modes,
            &self.vault_scopes,
            &self.vault_trust_fingerprints,
        ))
        .unwrap_or_default()
    }
}

pub(super) fn vault_trust_matches(expected: Option<&Vec<u8>>, actual: &[u8]) -> bool {
    match expected {
        Some(fp) if fp.is_empty() && actual.is_empty() => true,
        Some(fp) => !fp.is_empty() && *fp == actual,
        None => false,
    }
}

fn collect_invalidated_targets(executor: &dyn Executor, consent: &SavedAccess) -> Vec<Value> {
    if consent.target_fingerprints.is_empty() && consent.vault_scopes.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for info in &consent.targets {
        let key = target_key(&info.vault_id, &info.profile_id);
        let expected = consent.target_fingerprints.get(&key);
        if let Some(reason) = target_invalidation(executor, info, expected) {
            out.push(json!({
                "vault_id": info.vault_id,
                "profile_id": info.profile_id,
                "label": info.label,
                "host": info.host,
                "port": info.port,
                "user": info.user,
                "reason": reason,
            }));
        }
    }
    out
}

fn collect_invalidated_vaults(executor: &dyn Executor, consent: &SavedAccess) -> Vec<Value> {
    let mut out = Vec::new();
    for scope in &consent.vault_scopes {
        let ok = executor
            .vault_trust_fingerprint(&scope.vault_id)
            .ok()
            .is_some_and(|fp| {
                vault_trust_matches(consent.vault_trust_fingerprints.get(&scope.vault_id), &fp)
            });
        if !ok {
            out.push(json!({
                "vault_id": scope.vault_id,
                "reason": "changed",
            }));
        }
    }
    out
}

fn fingerprint_matches(expected: Option<&Vec<u8>>, actual: &[u8]) -> bool {
    expected.is_some_and(|fp| !fp.is_empty() && *fp == actual)
}

fn target_invalidation(
    executor: &dyn Executor,
    info: &TargetInfo,
    expected: Option<&Vec<u8>>,
) -> Option<&'static str> {
    match executor.resolve(&info.vault_id, &info.profile_id) {
        Ok(target) if fingerprint_matches(expected, &target.fingerprint) => None,
        Ok(_) => Some("changed"),
        Err(_) => Some("removed"),
    }
}

pub(super) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn live_access_guard(
    owner: &str,
    target: &Target,
    effective_mode: ApprovalMode,
    max_timeout_ms: u32,
    limits: GrantLimits,
    expires_unix: Option<u64>,
    bound_vault_trust: Option<Vec<u8>>,
) -> AccessGuard {
    let owner = owner.to_owned();
    let vault_id = target.info.vault_id.clone();
    let key = target_key(&target.info.vault_id, &target.info.profile_id);
    let fingerprint = target.fingerprint.clone();
    Arc::new(move |raw: Option<&[u8]>| {
        let Some(bytes) = raw else {
            return false;
        };
        let Ok(saved) = serde_json::from_slice::<Vec<SavedAccess>>(bytes) else {
            return false;
        };
        let Some(consent) = saved.into_iter().find(|s| s.integration_id == owner) else {
            return false;
        };
        if consent
            .expires_unix
            .is_some_and(|until| until <= now_unix())
        {
            return false;
        }
        let matching_scope = consent.vault_scopes.iter().find(|s| s.vault_id == vault_id);
        let consent_mode = consent
            .target_approval_modes
            .get(&key)
            .copied()
            .or_else(|| matching_scope?.approval_mode)
            .unwrap_or(consent.approval_mode);
        let policy_tightened = (effective_mode == ApprovalMode::Trusted
            && consent_mode == ApprovalMode::Manual)
            || consent.max_timeout_ms < max_timeout_ms
            || consent.limits.max_connections < limits.max_connections
            || consent.limits.max_active_commands < limits.max_active_commands
            || consent.limits.retained_commands < limits.retained_commands
            || consent.limits.retained_sessions < limits.retained_sessions
            || consent.limits.output_per_run_bytes < limits.output_per_run_bytes
            || match (expires_unix, consent.expires_unix) {
                (None, Some(_)) => true,
                (Some(old_exp), Some(new_exp)) => new_exp < old_exp,
                (_, None) => false,
            };
        if policy_tightened {
            return false;
        }
        let is_explicit = consent
            .targets
            .iter()
            .any(|t| target_key(&t.vault_id, &t.profile_id) == key);
        if is_explicit {
            return if !fingerprint.is_empty() {
                fingerprint_matches(consent.target_fingerprints.get(&key), &fingerprint)
            } else {
                true
            };
        }
        matching_scope.is_some()
            && bound_vault_trust.as_ref().is_some_and(|bound| {
                vault_trust_matches(consent.vault_trust_fingerprints.get(&vault_id), bound)
            })
    })
}

impl Broker {
    /// Existing stable `target_id`s for `owner` from its live grant and saved
    /// consent, keyed by [`target_key`].
    pub(super) fn existing_target_ids(&self, owner: &str) -> BTreeMap<String, String> {
        let mut ids = BTreeMap::new();
        if let Ok(saved) = self.executor.load_access() {
            if let Some(consent) = saved.into_iter().find(|s| s.integration_id == owner) {
                ids.extend(consent.target_ids);
            }
        }
        if let Some(grant) = lock(&self.state).grants.get(owner) {
            for (tid, target) in &grant.targets {
                ids.insert(
                    target_key(&target.info.vault_id, &target.info.profile_id),
                    tid.clone(),
                );
            }
        }
        ids
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one parameter per persisted consent attribute; a params struct would duplicate SavedAccess"
    )]
    pub(super) fn save_grant(
        &self,
        owner: &str,
        label: &str,
        explicit_targets: &[TargetInfo],
        targets: &BTreeMap<String, Target>,
        expires_unix: Option<u64>,
        approval_mode: ApprovalMode,
        max_timeout_ms: u32,
        limits: GrantLimits,
        fingerprint: Vec<u8>,
        target_approval_modes: BTreeMap<String, ApprovalMode>,
        vault_scopes: Vec<VaultScope>,
        vault_trust_fingerprints: BTreeMap<String, Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let mut saved = self.executor.load_access()?;
        saved.retain(|s| s.integration_id != owner);
        if saved.len() >= GRANTS_TOTAL {
            return Err(ToolError::Busy);
        }
        let mut target_ids = BTreeMap::new();
        let mut target_fingerprints = BTreeMap::new();
        let explicit_keys: std::collections::BTreeSet<String> = explicit_targets
            .iter()
            .map(|t| target_key(&t.vault_id, &t.profile_id))
            .collect();
        for (tid, target) in targets {
            let key = target_key(&target.info.vault_id, &target.info.profile_id);
            target_ids.insert(key.clone(), tid.clone());
            if explicit_keys.contains(&key) && !target.fingerprint.is_empty() {
                target_fingerprints.insert(key, target.fingerprint.clone());
            }
        }
        let consent = SavedAccess {
            integration_id: owner.into(),
            label: label.into(),
            targets: explicit_targets.to_vec(),
            fingerprint,
            expires_unix,
            approval_mode,
            max_timeout_ms,
            limits,
            target_ids,
            target_fingerprints,
            target_approval_modes,
            vault_scopes,
            vault_trust_fingerprints,
        };
        let sig = consent.signature();
        saved.push(consent);
        self.executor.save_access(&saved)?;
        Ok(sig)
    }

    /// Explicit native revocation must remove consent before reporting success.
    pub fn forget_access(&self, owner: Option<&str>) -> Result<()> {
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.revocation_epoch.fetch_add(1, Ordering::SeqCst);
        self.revoke_inner(owner);
        let mut saved = self.executor.load_access()?;
        saved.retain(|s| owner.is_some_and(|o| s.integration_id != o));
        self.executor.save_access(&saved)
    }

    /// Native token rotation: revoke every live session/run/grant of `old_owner`,
    /// then re-attach its saved consent (if any) to `new_owner` so rotating a
    /// token never forces the user to re-pick all hosts from scratch.
    pub fn migrate_access(
        &self,
        old_owner: &str,
        new_owner: &str,
        new_label: Option<&str>,
    ) -> Result<()> {
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.revocation_epoch.fetch_add(1, Ordering::SeqCst);
        self.revoke_inner(Some(old_owner));
        let mut saved = self.executor.load_access()?;
        let mut changed = false;
        for consent in &mut saved {
            if consent.integration_id == old_owner {
                consent.integration_id = new_owner.into();
                if let Some(label) = new_label {
                    consent.label = label.into();
                }
                changed = true;
            }
        }
        if changed {
            self.executor.save_access(&saved)?;
        }
        *lock(&self.access_revision) = None;
        Ok(())
    }

    /// Native rename: updates the display label on live and saved access
    /// without interrupting sessions or changing permissions.
    pub fn rename_owner(&self, owner: &str, new_label: &str) -> Result<()> {
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(grant) = lock(&self.state).grants.get_mut(owner) {
            grant.label = new_label.into();
        }
        let mut saved = self.executor.load_access()?;
        let mut changed = false;
        for consent in &mut saved {
            if consent.integration_id == owner {
                consent.label = new_label.into();
                changed = true;
            }
        }
        if changed {
            self.executor.save_access(&saved)?;
        }
        Ok(())
    }

    /// Native promotion: switches an existing active grant and its saved
    /// consent to `Trusted` without tearing down live sessions. When the
    /// integration uses per-host or per-vault overrides, only the reviewed
    /// target is promoted so other hosts keep their configured policy.
    pub(super) fn promote_to_trusted(
        &self,
        owner: &str,
        expected_epoch: &str,
        target_id: Option<&str>,
        target_key_opt: Option<&str>,
    ) -> Result<()> {
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let live_has_overrides = {
            let state = lock(&self.state);
            let Some(grant) = state.grants.get(owner) else {
                return Err(ToolError::GrantExpired);
            };
            if grant.epoch != expected_epoch
                || grant.until.is_some_and(|until| Instant::now() >= until)
            {
                return Err(ToolError::GrantExpired);
            }
            let has = !grant.explicit_approval_modes.is_empty()
                || grant.vault_scopes.iter().any(|s| s.approval_mode.is_some());
            drop(state);
            has
        };
        let mut saved = self.executor.load_access()?;
        let mut new_sig = None;
        let mut consent_has_overrides = None;
        for consent in &mut saved {
            if consent.integration_id == owner {
                let has_overrides = !consent.target_approval_modes.is_empty()
                    || consent
                        .vault_scopes
                        .iter()
                        .any(|s| s.approval_mode.is_some());
                consent_has_overrides = Some(has_overrides);
                if has_overrides {
                    if let Some(key) = target_key_opt {
                        consent
                            .target_approval_modes
                            .insert(key.to_owned(), ApprovalMode::Trusted);
                    }
                } else {
                    consent.approval_mode = ApprovalMode::Trusted;
                }
                new_sig = Some(consent.signature());
            }
        }
        if new_sig.is_some() {
            self.executor.save_access(&saved)?;
        }
        let promote_single_target = consent_has_overrides.unwrap_or(live_has_overrides);
        let mut state = lock(&self.state);
        if let Some(grant) = state.grants.get_mut(owner) {
            if grant.epoch != expected_epoch {
                return Err(ToolError::GrantExpired);
            }
            if promote_single_target {
                if let Some(tid) = target_id {
                    grant
                        .target_approval_modes
                        .insert(tid.to_owned(), ApprovalMode::Trusted);
                }
                if let Some(key) = target_key_opt {
                    grant
                        .explicit_approval_modes
                        .insert(key.to_owned(), ApprovalMode::Trusted);
                }
            } else {
                grant.approval_mode = ApprovalMode::Trusted;
            }
            if let Some(sig) = new_sig {
                grant.consent_sig = sig;
            }
        }
        drop(state);
        Ok(())
    }

    /// Native lock/sleep/exit stops execution without deleting the user's choices.
    pub fn suspend(&self) {
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.suspended.store(true, Ordering::SeqCst);
        self.revocation_epoch.fetch_add(1, Ordering::SeqCst);
        self.revoke_inner(None);
        *lock(&self.access_revision) = None;
    }
    /// Called only by the native unlock/wake/listener lifecycle, never by MCP.
    pub fn resume(&self) {
        self.resume_if_current(self.lifecycle_epoch());
    }
    /// Current lock/revocation generation, to pass to [`Self::resume_if_current`].
    pub fn lifecycle_epoch(&self) -> u64 {
        self.revocation_epoch.load(Ordering::SeqCst)
    }
    /// A queued native wake/unlock cannot undo a newer lock or revocation.
    pub fn resume_if_current(&self, epoch: u64) {
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.lifecycle_epoch() != epoch {
            return;
        }
        self.suspended.store(false, Ordering::SeqCst);
        *lock(&self.access_revision) = None;
    }

    /// Native lifecycle only: whether a run of this broker was recorded, even one
    /// revoked since (revocation drops runs from [`Self::review`], not their
    /// recordings). A server that is shutting down syncs when this is true.
    pub fn made_recordings(&self) -> bool {
        self.recorded.load(Ordering::SeqCst)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "sequentially restores explicit per-target grants and dynamic vault scopes under one revision fence"
    )]
    pub(super) fn restore_access(&self) {
        if self.suspended.load(Ordering::SeqCst) {
            return;
        }
        let Ok(revision) = self.executor.revision() else {
            return;
        };
        if *lock(&self.access_revision) == Some(revision) {
            return;
        }
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.suspended.load(Ordering::SeqCst) {
            return;
        }
        let mut restored = lock(&self.access_revision);
        if *restored == Some(revision) {
            return;
        }
        let Ok(saved) = self.executor.load_access() else {
            return;
        };
        let Ok(fingerprint) = self.executor.access_fingerprint() else {
            return;
        };
        let mut grants = Vec::new();
        for consent in saved {
            if consent
                .expires_unix
                .is_some_and(|until| until <= now_unix())
                || (consent.targets.is_empty() && consent.vault_scopes.is_empty())
                || consent.targets.len() > 64
                || consent.vault_scopes.len() > 16
                || !(1..=86_400_000).contains(&consent.max_timeout_ms)
            {
                continue;
            }
            if !consent.limits.is_valid() {
                log::warn!(
                    "MCP saved access skipped: limits out of range, integration={}",
                    consent.integration_id
                );
                continue;
            }
            if lock(&self.state)
                .grants
                .contains_key(&consent.integration_id)
            {
                continue;
            }
            let per_target =
                !consent.target_fingerprints.is_empty() || !consent.vault_scopes.is_empty();
            if !per_target && consent.fingerprint != fingerprint {
                continue;
            }
            // Validate active vault scopes first so explicit targets inside a
            // scoped vault inherit the vault scope's approval_mode precedence.
            let mut active_vault_scopes = Vec::new();
            let mut active_vault_fps = BTreeMap::new();
            let mut active_vault_profiles = Vec::new();
            let mut scope_modes = BTreeMap::new();
            for scope in &consent.vault_scopes {
                let Ok(current_fp) = self.executor.vault_trust_fingerprint(&scope.vault_id) else {
                    continue;
                };
                if !vault_trust_matches(
                    consent.vault_trust_fingerprints.get(&scope.vault_id),
                    &current_fp,
                ) {
                    continue;
                }
                let Ok(profile_ids) = self.executor.list_vault_targets(&scope.vault_id) else {
                    continue;
                };
                if let Some(mode) = scope.approval_mode {
                    scope_modes.insert(scope.vault_id.clone(), mode);
                }
                active_vault_scopes.push(scope.clone());
                active_vault_fps.insert(scope.vault_id.clone(), current_fp);
                active_vault_profiles.push((scope.clone(), profile_ids));
            }
            let mut targets = BTreeMap::new();
            let mut target_approval_modes = BTreeMap::new();
            let mut explicit_target_keys = std::collections::BTreeSet::new();
            let mut seen_keys = std::collections::BTreeSet::new();
            for info in &consent.targets {
                let key = target_key(&info.vault_id, &info.profile_id);
                let tid = consent.target_ids.get(&key).cloned().unwrap_or_else(id);
                let resolved = self
                    .executor
                    .resolve(&info.vault_id, &info.profile_id)
                    .ok()
                    .filter(|t| t.revision == revision);
                match resolved {
                    Some(target)
                        if !per_target
                            || fingerprint_matches(
                                consent.target_fingerprints.get(&key),
                                &target.fingerprint,
                            ) =>
                    {
                        let effective = consent
                            .target_approval_modes
                            .get(&key)
                            .copied()
                            .or_else(|| scope_modes.get(&info.vault_id).copied());
                        if let Some(mode) = effective {
                            target_approval_modes.insert(tid.clone(), mode);
                        }
                        explicit_target_keys.insert(key.clone());
                        seen_keys.insert(key);
                        targets.insert(tid, target);
                    }
                    Some(_) => {
                        // Record invalidated explicit targets in `seen_keys` so a
                        // vault scope cannot silently re-admit them without review.
                        seen_keys.insert(key);
                    }
                    None if !per_target => {
                        targets.clear();
                        break;
                    }
                    None => {
                        seen_keys.insert(key);
                    }
                }
            }
            for (scope, profile_ids) in &active_vault_profiles {
                self.expand_vault_scope(
                    scope,
                    profile_ids,
                    revision,
                    &consent.target_ids,
                    None,
                    &consent.target_approval_modes,
                    &mut seen_keys,
                    &mut targets,
                    &mut target_approval_modes,
                );
            }
            if (targets.is_empty() && active_vault_scopes.is_empty())
                || (!per_target && targets.len() != consent.targets.len())
            {
                continue;
            }
            // Do not revive an expiry crossed while resolving targets.
            let until = match consent.expires_unix {
                Some(expiry) => match expiry.checked_sub(now_unix()).filter(|left| *left > 0) {
                    Some(left) => Some(Instant::now() + Duration::from_secs(left)),
                    None => continue,
                },
                None => None,
            };
            let consent_sig = consent.signature();
            let mut target_vault_trust = active_vault_fps.clone();
            for target in targets.values() {
                if !target_vault_trust.contains_key(&target.info.vault_id) {
                    if let Ok(fp) = self.executor.vault_trust_fingerprint(&target.info.vault_id) {
                        target_vault_trust.insert(target.info.vault_id.clone(), fp);
                    }
                }
            }
            grants.push((
                consent.integration_id,
                Grant {
                    max_timeout_ms: consent.max_timeout_ms,
                    approval_mode: consent.approval_mode,
                    target_approval_modes,
                    vault_scopes: active_vault_scopes,
                    vault_trust_fingerprints: active_vault_fps,
                    target_vault_trust,
                    explicit_target_keys,
                    explicit_approval_modes: consent.target_approval_modes,
                    limits: consent.limits,
                    slots: Limiter::new(consent.limits.max_connections),
                    epoch: id(),
                    label: consent.label,
                    revision,
                    until,
                    expires_unix: consent.expires_unix,
                    shared_deadline: Arc::new(Mutex::new(until)),
                    targets,
                    consent_sig,
                },
            ));
        }
        if self.executor.revision().ok() != Some(revision) {
            return;
        }
        {
            let mut state = lock(&self.state);
            for (owner, grant) in grants.into_iter().take(GRANTS_TOTAL) {
                state.grants.entry(owner).or_insert(grant);
            }
        }
        *restored = Some(revision);
    }

    /// Native editor only: saved choices are not evidence of active permission.
    /// Reports per-target invalidation details and why a saved consent is inactive
    /// or partially active so the UI can explain and offer a one-click re-approval.
    pub(super) fn saved_access_review(&self) -> Value {
        let saved = self.executor.load_access().unwrap_or_default();
        let suspended = self.suspended.load(Ordering::SeqCst);
        let unlocked_rev = self.executor.revision().ok();
        let global_fp = self.executor.access_fingerprint().ok();
        let active_summary: BTreeMap<String, (usize, usize)> = lock(&self.state)
            .grants
            .iter()
            .map(|(k, g)| (k.clone(), (g.targets.len(), g.vault_scopes.len())))
            .collect();
        let current_now = now_unix();

        json!(saved
            .into_iter()
            .map(|s| {
                let expired = s.expires_unix.is_some_and(|until| until <= current_now);
                let (active_count, active_vault_count) = active_summary
                    .get(&s.integration_id)
                    .copied()
                    .unwrap_or((0, 0));
                let has_active_grant = active_summary.contains_key(&s.integration_id);
                let active_check = unlocked_rev.is_some() && !suspended;
                let invalidated_targets = if active_check {
                    collect_invalidated_targets(self.executor.as_ref(), &s)
                } else {
                    Vec::new()
                };
                let invalidated_vaults = if active_check {
                    collect_invalidated_vaults(self.executor.as_ref(), &s)
                } else {
                    Vec::new()
                };
                let status = if !has_active_grant {
                    "inactive"
                } else if !invalidated_targets.is_empty()
                    || !invalidated_vaults.is_empty()
                    || active_vault_count < s.vault_scopes.len()
                    || (s.vault_scopes.is_empty() && active_count < s.targets.len())
                {
                    "partial"
                } else {
                    "active"
                };
                let has_changed_target = invalidated_targets
                    .iter()
                    .any(|t| t.get("reason").and_then(Value::as_str) == Some("changed"));
                let legacy_changed = active_check
                    && s.target_fingerprints.is_empty()
                    && s.vault_scopes.is_empty()
                    && global_fp.as_ref().is_some_and(|fp| *fp != s.fingerprint);
                let inactive_reason: Option<&'static str> = if status == "active" {
                    None
                } else if suspended || unlocked_rev.is_none() {
                    Some("locked")
                } else if has_changed_target || !invalidated_vaults.is_empty() || legacy_changed {
                    Some("targets_changed")
                } else if expired {
                    Some("expired")
                } else if !invalidated_targets.is_empty() {
                    Some("targets_removed")
                } else {
                    Some("revoked")
                };
                json!({
                    "integration_id": s.integration_id,
                    "targets": s.targets,
                    "remaining_seconds": s.expires_unix.map(|until| until.saturating_sub(current_now)),
                    "approval_mode": s.approval_mode,
                    "target_approval_modes": s.target_approval_modes,
                    "vault_scopes": s.vault_scopes,
                    "max_timeout_ms": s.max_timeout_ms,
                    "limits": s.limits,
                    "status": status,
                    "inactive_reason": inactive_reason,
                    "invalidated_targets": invalidated_targets,
                    "invalidated_vaults": invalidated_vaults,
                })
            })
            .collect::<Vec<_>>())
    }

    pub(super) fn persist_reconciled_target_ids(
        &self,
        owner: &str,
        expected_sig: &[u8],
        updated_ids: &BTreeMap<String, String>,
    ) {
        if updated_ids.is_empty() {
            return;
        }
        let Ok(mut saved) = self.executor.load_access() else {
            return;
        };
        let mut changed = false;
        for consent in &mut saved {
            if consent.integration_id == owner && consent.signature() == expected_sig {
                for (key, tid) in updated_ids {
                    if consent.target_ids.get(key) != Some(tid) {
                        consent.target_ids.insert(key.clone(), tid.clone());
                        changed = true;
                    }
                }
            }
        }
        if changed {
            if let Err(e) = self.executor.save_access(&saved) {
                log::warn!(
                    "mcp: persisting reconciled target_ids failed: {}",
                    e.message()
                );
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared vault-scope expansion helper used by grant_configured, restore_access, and reconcile_revision"
    )]
    pub(super) fn expand_vault_scope(
        &self,
        scope: &VaultScope,
        profile_ids: &[String],
        revision: [u64; 2],
        known_ids: &BTreeMap<String, String>,
        prev_fingerprints: Option<&BTreeMap<String, Vec<u8>>>,
        explicit_modes: &BTreeMap<String, ApprovalMode>,
        seen_keys: &mut std::collections::BTreeSet<String>,
        targets: &mut BTreeMap<String, Target>,
        target_approval_modes: &mut BTreeMap<String, ApprovalMode>,
    ) {
        for profile_id in profile_ids {
            if targets.len() >= 64 {
                break;
            }
            let key = target_key(&scope.vault_id, profile_id);
            if !seen_keys.insert(key.clone()) {
                continue;
            }
            let Ok(target) = self.executor.resolve(&scope.vault_id, profile_id) else {
                continue;
            };
            if target.revision != revision {
                continue;
            }
            // If an existing host in a dynamic vault scope changed its security
            // fingerprint (IP/user/key/proxy/known_hosts), mint a fresh target_id
            // so cached agent references fail closed instead of executing on the
            // re-pointed host silently.
            let reuse_id = prev_fingerprints.is_none_or(|fps| match fps.get(&key) {
                Some(prev) => !prev.is_empty() && *prev == target.fingerprint,
                None => true,
            });
            let tid = if reuse_id {
                known_ids.get(&key).cloned().unwrap_or_else(id)
            } else {
                id()
            };
            let effective = explicit_modes.get(&key).copied().or(scope.approval_mode);
            if let Some(mode) = effective {
                target_approval_modes.insert(tid.clone(), mode);
            }
            targets.insert(tid, target);
        }
    }
}
