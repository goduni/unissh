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
        ))
        .unwrap_or_default()
    }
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
    approval_mode: ApprovalMode,
    max_timeout_ms: u32,
    limits: GrantLimits,
    expires_unix: Option<u64>,
) -> AccessGuard {
    let owner = owner.to_owned();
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
        let policy_tightened = (approval_mode == ApprovalMode::Trusted
            && consent.approval_mode == ApprovalMode::Manual)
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
        if !fingerprint.is_empty() {
            fingerprint_matches(consent.target_fingerprints.get(&key), &fingerprint)
        } else {
            consent
                .targets
                .iter()
                .any(|t| target_key(&t.vault_id, &t.profile_id) == key)
        }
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
        targets: &BTreeMap<String, Target>,
        expires_unix: Option<u64>,
        approval_mode: ApprovalMode,
        max_timeout_ms: u32,
        limits: GrantLimits,
        fingerprint: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let mut saved = self.executor.load_access()?;
        saved.retain(|s| s.integration_id != owner);
        if saved.len() >= GRANTS_TOTAL {
            return Err(ToolError::Busy);
        }
        let mut target_ids = BTreeMap::new();
        let mut target_fingerprints = BTreeMap::new();
        for (tid, target) in targets {
            let key = target_key(&target.info.vault_id, &target.info.profile_id);
            target_ids.insert(key.clone(), tid.clone());
            if !target.fingerprint.is_empty() {
                target_fingerprints.insert(key, target.fingerprint.clone());
            }
        }
        let consent = SavedAccess {
            integration_id: owner.into(),
            label: label.into(),
            targets: targets.values().map(|t| t.info.clone()).collect(),
            fingerprint,
            expires_unix,
            approval_mode,
            max_timeout_ms,
            limits,
            target_ids,
            target_fingerprints,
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
    /// consent from `Manual` to `Trusted` without tearing down live sessions.
    pub(super) fn promote_to_trusted(&self, owner: &str, expected_epoch: &str) -> Result<()> {
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let still_live = lock(&self.state).grants.get(owner).is_some_and(|g| {
            g.epoch == expected_epoch && g.until.is_none_or(|until| Instant::now() < until)
        });
        if !still_live {
            return Err(ToolError::GrantExpired);
        }
        let mut saved = self.executor.load_access()?;
        let mut new_sig = None;
        for consent in &mut saved {
            if consent.integration_id == owner {
                consent.approval_mode = ApprovalMode::Trusted;
                new_sig = Some(consent.signature());
            }
        }
        if new_sig.is_some() {
            self.executor.save_access(&saved)?;
        }
        let mut state = lock(&self.state);
        if let Some(grant) = state.grants.get_mut(owner) {
            if grant.epoch != expected_epoch {
                return Err(ToolError::GrantExpired);
            }
            grant.approval_mode = ApprovalMode::Trusted;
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
                || consent.targets.is_empty()
                || consent.targets.len() > 64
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
            let per_target = !consent.target_fingerprints.is_empty();
            if !per_target && consent.fingerprint != fingerprint {
                continue;
            }
            let mut targets = BTreeMap::new();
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
                        targets.insert(tid, target);
                    }
                    Some(_) => {}
                    None if !per_target => {
                        targets.clear();
                        break;
                    }
                    None => {}
                }
            }
            if targets.is_empty() || (!per_target && targets.len() != consent.targets.len()) {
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
            grants.push((
                consent.integration_id,
                Grant {
                    max_timeout_ms: consent.max_timeout_ms,
                    approval_mode: consent.approval_mode,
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
        let active_counts: BTreeMap<String, usize> = lock(&self.state)
            .grants
            .iter()
            .map(|(k, g)| (k.clone(), g.targets.len()))
            .collect();
        let current_now = now_unix();

        json!(saved
            .into_iter()
            .map(|s| {
                let expired = s.expires_unix.is_some_and(|until| until <= current_now);
                let active_count = active_counts.get(&s.integration_id).copied().unwrap_or(0);
                let active_check = unlocked_rev.is_some() && !suspended;
                let mut invalidated_targets = Vec::new();
                if active_check && !s.target_fingerprints.is_empty() {
                    for info in &s.targets {
                        let key = target_key(&info.vault_id, &info.profile_id);
                        let expected = s.target_fingerprints.get(&key);
                        if let Some(reason) =
                            target_invalidation(self.executor.as_ref(), info, expected)
                        {
                            invalidated_targets.push(json!({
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
                }
                let status = if active_count == 0 {
                    "inactive"
                } else if active_count < s.targets.len() {
                    "partial"
                } else {
                    "active"
                };
                let has_changed_target = invalidated_targets
                    .iter()
                    .any(|t| t.get("reason").and_then(Value::as_str) == Some("changed"));
                let legacy_changed = active_check
                    && s.target_fingerprints.is_empty()
                    && global_fp.as_ref().is_some_and(|fp| *fp != s.fingerprint);
                let inactive_reason: Option<&'static str> = if status == "active" {
                    None
                } else if suspended || unlocked_rev.is_none() {
                    Some("locked")
                } else if has_changed_target || legacy_changed {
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
                    "max_timeout_ms": s.max_timeout_ms,
                    "limits": s.limits,
                    "status": status,
                    "inactive_reason": inactive_reason,
                    "invalidated_targets": invalidated_targets,
                })
            })
            .collect::<Vec<_>>())
    }
}
