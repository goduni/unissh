//! Native-only managed SSH connections. No generic Core dispatcher or secret DTOs.
use super::*;
use std::time::{Duration, Instant};

/// Immutable saved-target snapshot. Credential references remain private to Core.
#[derive(Clone)]
pub struct Target {
    /// Vault holding the host profile.
    pub vault_id: String,
    /// Host profile id inside the vault.
    pub profile_id: String,
    /// Vault display name.
    pub vault: String,
    /// Labels of the groups (and their ancestors) the profile belongs to.
    pub groups: Vec<String>,
    /// Profile tags.
    pub tags: Vec<String>,
    /// Profile display label.
    pub label: String,
    /// Destination host name or address.
    pub host: String,
    /// Destination SSH port.
    pub port: u16,
    /// Effective remote user name (username template applied).
    pub user: String,
    /// Automation revision the snapshot was taken at.
    pub revision: [u64; 2],
    /// Per-target security fingerprint (destination, auth, jumps, proxy,
    /// relevant known_hosts, and vault trust state). Unrelated edits elsewhere
    /// in the database leave this unchanged.
    pub fingerprint: Vec<u8>,
    /// Whether the profile asks for its sessions to be recorded.
    pub record_sessions: bool,
    auth: AuthMethod,
    prompt_password: bool,
    jumps: Vec<JumpHost>,
    proxy: Option<ProxyConfig>,
    deps: TargetDependencies,
    deps_hash: Vec<u8>,
}

impl Target {
    /// Live connection binding that keeps a session alive across unrelated
    /// database writes (notes, TOFU on other hosts, CLI sync) while still
    /// disconnecting immediately if this target's security dependencies change.
    pub fn connection_binding(&self) -> TargetBinding {
        TargetBinding {
            target_fingerprint: self.fingerprint.clone(),
            deps: self.deps.clone(),
            deps_hash: self.deps_hash.clone(),
            last_verified_revision: Arc::new(Mutex::new(self.revision)),
            access_guard: None,
            shared_deadline: None,
        }
    }
}

/// Exact storage rows that govern a single resolved target's security.
#[derive(Clone)]
struct TargetDependencies {
    vault_ids: Vec<Vec<u8>>,
    item_refs: Vec<(Vec<u8>, Vec<u8>)>,
    known_hosts: Vec<(String, u16)>,
    watch_account_state: bool,
}

impl TargetDependencies {
    fn storage_hash(&self, storage: &Storage) -> Result<Vec<u8>, FfiError> {
        use sha2::Digest;
        let mut digest = Sha256::new();
        digest.update(b"unissh.mcp-target-deps.v1");
        for vid in &self.vault_ids {
            let trust = storage
                .vault_trust_fingerprint(vid)
                .map_err(FfiError::other)?;
            hash_bytes(&mut digest, vid);
            hash_bytes(&mut digest, &trust);
        }
        for (vid, iid) in &self.item_refs {
            hash_bytes(&mut digest, vid);
            hash_bytes(&mut digest, iid);
            hash_item_record(
                &mut digest,
                storage
                    .get_item(vid, iid)
                    .map_err(FfiError::other)?
                    .as_ref(),
            );
        }
        for (host, port) in &self.known_hosts {
            hash_str(&mut digest, host);
            digest.update(port.to_be_bytes());
            match storage
                .get_known_host(host, *port)
                .map_err(FfiError::other)?
            {
                Some(key) => {
                    digest.update([1]);
                    hash_bytes(&mut digest, &key);
                }
                None => digest.update([0]),
            }
        }
        if self.watch_account_state {
            digest.update([1]);
            let mut states = storage.list_account_states().map_err(FfiError::other)?;
            states.sort_by(|a, b| a.author_pubkey.cmp(&b.author_pubkey));
            digest.update((states.len() as u64).to_be_bytes());
            for record in states {
                hash_bytes(&mut digest, &record.author_pubkey);
                digest.update(record.version.to_be_bytes());
                hash_bytes(&mut digest, &record.payload);
                hash_bytes(&mut digest, &record.signature);
            }
        } else {
            digest.update([0]);
        }
        Ok(digest.finalize().to_vec())
    }
}

/// Predicate verified against raw `mcp.access.v1` bytes whenever the automation
/// revision advances so cross-process revocations or rotations tear down live
/// connections immediately.
pub type AccessGuard = Arc<dyn Fn(Option<&[u8]>) -> bool + Send + Sync>;

/// Per-target live connection binding checked by [`ConnectionPolicy`].
#[derive(Clone)]
pub struct TargetBinding {
    target_fingerprint: Vec<u8>,
    deps: TargetDependencies,
    deps_hash: Vec<u8>,
    last_verified_revision: Arc<Mutex<[u64; 2]>>,
    access_guard: Option<AccessGuard>,
    shared_deadline: Option<Arc<Mutex<Option<Instant>>>>,
}

impl TargetBinding {
    /// Attaches a saved-access guard checked whenever `automation_revision` changes.
    #[must_use]
    pub fn with_access_guard(mut self, guard: AccessGuard) -> Self {
        self.access_guard = Some(guard);
        self
    }

    /// Attaches a live grant deadline updated in place on non-destructive extensions.
    #[must_use]
    pub fn with_shared_deadline(mut self, deadline: Arc<Mutex<Option<Instant>>>) -> Self {
        self.shared_deadline = Some(deadline);
        self
    }
}

/// A lifetime independent of the HTTP request that created it.
#[derive(Clone)]
pub struct ConnectionPolicy {
    /// Automation revision the connection is valid for; any change revokes it
    /// unless `target_binding` verifies the target's own security rows are unchanged.
    pub revision: [u64; 2],
    /// Cancels the connection and everything running on it.
    pub cancel: Arc<CancelToken>,
    /// Hard end of the connection's lifetime, if any.
    pub deadline: Option<Instant>,
    /// Optional per-target binding so unrelated writes do not tear down this session.
    pub target_binding: Option<TargetBinding>,
}

impl ConnectionPolicy {
    fn effective_deadline(&self) -> Option<Instant> {
        if let Some(shared) = self
            .target_binding
            .as_ref()
            .and_then(|binding| binding.shared_deadline.as_ref())
        {
            *lock_recover(shared)
        } else {
            self.deadline
        }
    }

    pub(super) fn check(&self, state: &CoreState) -> Result<(), FfiError> {
        if self.cancel.is_cancelled()
            || self
                .effective_deadline()
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(FfiError::Locked);
        }
        let current = state
            .storage
            .automation_revision()
            .map_err(FfiError::other)?;
        if let Some(binding) = &self.target_binding {
            let mut last = lock_recover(&binding.last_verified_revision);
            if *last == current {
                return Ok(());
            }
            if let Some(guard) = &binding.access_guard {
                let raw = state
                    .storage
                    .get_meta(ACCESS_KEY)
                    .map_err(FfiError::other)?;
                if !guard(raw.as_deref()) {
                    return Err(FfiError::Locked);
                }
            }
            let hash = binding.deps.storage_hash(&state.storage)?;
            if hash != binding.deps_hash {
                return Err(FfiError::Locked);
            }
            *last = current;
            drop(last);
            return Ok(());
        }
        if current != self.revision {
            return Err(FfiError::Locked);
        }
        Ok(())
    }

    pub(super) async fn invalidated(&self, state: &Arc<Mutex<Option<CoreState>>>) {
        loop {
            {
                let guard = lock_recover(state);
                if guard.as_ref().is_none_or(|st| self.check(st).is_err()) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Meta slot of the saved MCP consents (a JSON list owned by the automation
/// broker; see `automation_access_load`).
const ACCESS_KEY: &str = "mcp.access.v1";

/// Re-points the hosts selected for local MCP integrations at a vault that
/// changed id (a local vault moved to a server): each saved target names its
/// host as `(vault_id, profile_id)`, and the profile ids are unchanged. The
/// consents stay bound to the fingerprint of the vault data they were given
/// for, so the move — like any other vault change — leaves them paused until
/// the user confirms them again; this keeps the selection they confirm from
/// pointing at a vault that no longer exists. Edits the JSON in place, so
/// fields this code does not know survive. Run inside the move's transaction.
///
/// The layout edited here is not this crate's: it is `unissh_automation`'s
/// `SavedAccess` (a list of them, each with `targets[].vault_id`), which is
/// where the coupling is recorded — a change to that layout must change this.
pub(super) fn rehome_access(storage: &Storage, old: &str, new: &str) -> Result<(), FfiError> {
    let Some(bytes) = storage.get_meta(ACCESS_KEY)? else {
        return Ok(());
    };
    // A blob the broker itself could not read is not this operation's to fix,
    // and must not block the move.
    let Ok(mut saved) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        log::warn!(
            "MCP access: the saved selection is unreadable; a moved vault's hosts are not re-pointed"
        );
        return Ok(());
    };
    let mut changed = false;
    for consent in saved.as_array_mut().into_iter().flatten() {
        if let Some(targets) = consent.get_mut("targets").and_then(|v| v.as_array_mut()) {
            for target in targets {
                if let Some(vault_id) = target.get_mut("vault_id") {
                    if vault_id.as_str() == Some(old) {
                        *vault_id = new.into();
                        changed = true;
                    }
                }
            }
        }
        if let Some(map) = consent
            .get_mut("target_ids")
            .and_then(|v| v.as_object_mut())
        {
            if rekey_target_map(map, old, new) {
                changed = true;
            }
        }
        if let Some(map) = consent
            .get_mut("target_approval_modes")
            .and_then(|v| v.as_object_mut())
        {
            if rekey_target_map(map, old, new) {
                changed = true;
            }
        }
        if let Some(map) = consent
            .get_mut("target_fingerprints")
            .and_then(|v| v.as_object_mut())
        {
            // Drop stale fingerprints for the moved vault so moved targets cleanly
            // require user re-approval instead of leaving orphaned keys behind.
            let before = map.len();
            map.retain(|k, _| {
                serde_json::from_str::<(String, String)>(k).is_ok_and(|(v, _)| v != old)
            });
            if map.len() != before {
                changed = true;
            }
        }
        if let Some(scopes) = consent
            .get_mut("vault_scopes")
            .and_then(|v| v.as_array_mut())
        {
            for scope in scopes {
                if let Some(vault_id) = scope.get_mut("vault_id") {
                    if vault_id.as_str() == Some(old) {
                        *vault_id = new.into();
                        changed = true;
                    }
                }
            }
        }
        if let Some(map) = consent
            .get_mut("vault_trust_fingerprints")
            .and_then(|v| v.as_object_mut())
        {
            if map.remove(old).is_some() {
                changed = true;
            }
        }
    }
    if changed {
        let bytes = serde_json::to_vec(&saved).map_err(FfiError::other)?;
        storage.set_meta(ACCESS_KEY, &bytes)?;
    }
    Ok(())
}

fn rekey_target_map(
    map: &mut serde_json::Map<String, serde_json::Value>,
    old: &str,
    new: &str,
) -> bool {
    let mut updates = Vec::new();
    for key in map.keys() {
        if let Ok((vault_id, profile_id)) = serde_json::from_str::<(String, String)>(key) {
            if vault_id == old {
                if let Ok(next_key) = serde_json::to_string(&(new, profile_id)) {
                    updates.push((key.clone(), next_key));
                }
            }
        }
    }
    if updates.is_empty() {
        return false;
    }
    for (old_key, new_key) in updates {
        if let Some(val) = map.remove(&old_key) {
            map.insert(new_key, val);
        }
    }
    true
}

impl Core {
    /// Device-local permissions live inside SQLCipher and are never vault-synced.
    pub fn automation_access_load(&self) -> Result<Option<Vec<u8>>, FfiError> {
        self.with_state(|s| s.storage.get_meta(ACCESS_KEY).map_err(FfiError::other))
    }
    /// Stores the device-local MCP consent blob; errors when locked or the write fails.
    pub fn automation_access_save(&self, bytes: &[u8]) -> Result<(), FfiError> {
        self.with_state(|s| {
            s.storage
                .set_meta(ACCESS_KEY, bytes)
                .map_err(FfiError::other)
        })
    }
    /// Identity of the unlocked account that saved MCP consents are bound to; errors when locked.
    pub fn automation_access_fingerprint(&self) -> Result<Vec<u8>, FfiError> {
        self.with_state(|s| s.storage.automation_fingerprint().map_err(FfiError::other))
    }

    /// Trust fingerprint for one vault (membership, manifest, grants, epoch floor,
    /// trust anchor and pinned member keys); errors when locked.
    pub fn automation_vault_trust_fingerprint(&self, vault_id: &str) -> Result<Vec<u8>, FfiError> {
        self.with_state(|s| {
            let vid = resolve_vid(&s.storage, vault_id);
            s.storage
                .vault_trust_fingerprint(&vid)
                .map_err(FfiError::other)
        })
    }

    /// A lock/unlock or security-relevant local/synced write changes this snapshot.
    pub fn automation_revision(&self) -> Result<[u64; 2], FfiError> {
        self.with_state(|s| s.storage.automation_revision().map_err(FfiError::other))
    }

    /// Resolve the existing Personal anti-redirect contract without revealing a secret.
    /// A revision sandwich rejects changes during the existing multi-read resolver.
    pub fn automation_target(
        &self,
        vault_id: String,
        profile_id: String,
    ) -> Result<Target, FfiError> {
        let revision = self.automation_revision()?;
        let p = self.get_connection(vault_id.clone(), profile_id.clone())?;
        let vault = self
            .list_vaults()?
            .into_iter()
            .find(|v| v.vault_id == vault_id)
            .map(|v| v.name)
            .unwrap_or_default();
        let all_groups = self.list_groups(vault_id.clone())?;
        // Include ancestors and nested membership without exposing sibling inventory.
        let mut included = std::collections::BTreeSet::new();
        loop {
            let before = included.len();
            for group in &all_groups {
                if group
                    .member_ids
                    .iter()
                    .any(|id| id == &profile_id || included.contains(id))
                {
                    included.insert(group.group_id.clone());
                }
                if included.contains(&group.group_id) {
                    if let Some(parent) = &group.parent_id {
                        included.insert(parent.clone());
                    }
                }
            }
            if before == included.len() {
                break;
            }
        }
        let groups = all_groups
            .into_iter()
            .filter(|g| included.contains(&g.group_id))
            .map(|g| g.label)
            .collect();
        let resolved = self.resolve_profile(&vault_id, &p)?;
        let (fingerprint, deps, deps_hash) = self.with_state(|st| {
            compute_target_security(st, &vault_id, &profile_id, p.record_sessions, &resolved)
        })?;
        if self.automation_revision()? != revision {
            return Err(FfiError::Locked);
        }
        Ok(Target {
            vault_id,
            profile_id,
            vault,
            groups,
            tags: p.tags,
            label: p.label,
            host: resolved.host,
            port: resolved.port,
            user: resolved.user,
            revision,
            fingerprint,
            record_sessions: p.record_sessions,
            auth: resolved.auth,
            prompt_password: resolved.ask_password,
            jumps: resolved.jumps,
            proxy: resolved.proxy,
            deps,
            deps_hash,
        })
    }

    /// Called on a blocking worker. No PTY, startup snippets, agent forwarding or retries.
    pub fn automation_connect(
        &self,
        target: &Target,
        policy: ConnectionPolicy,
        prompter: Option<Arc<dyn AuthPrompter>>,
    ) -> Result<Arc<ManagedConnection>, FfiError> {
        match &policy.target_binding {
            Some(binding) if binding.target_fingerprint != target.fingerprint => {
                return Err(FfiError::Locked);
            }
            None if target.revision != policy.revision => {
                return Err(FfiError::Locked);
            }
            _ => {}
        }
        // Password prompting uses the trusted native prompter, never an MCP argument.
        let mut auth = if target.prompt_password {
            let [password] = prompter
                .as_ref()
                .and_then(|p| {
                    p.prompt(AuthPromptRequest {
                        host: target.host.clone(),
                        port: target.port,
                        user: target.user.clone(),
                        name: "SSH authentication".into(),
                        instruction: String::new(),
                        prompts: vec![AuthPromptField {
                            prompt: "Password".into(),
                            echo: false,
                        }],
                    })
                })
                .and_then(|answers| <[String; 1]>::try_from(answers).ok())
                .ok_or(FfiError::InvalidCredentials)?;
            AuthMethod::Password { password }
        } else {
            target.auth.clone()
        };
        let result = connect_with_policy(
            &self.state,
            &self.rt,
            &Arc::new(Mutex::new(prompter)),
            &self.approver,
            &self.own_system_agent,
            &auth,
            &target.jumps,
            target.proxy.as_ref(),
            target.host.clone(),
            target.port,
            target.user.clone(),
            false,
            Some(&policy),
        );
        if let AuthMethod::Password { password } = &mut auth {
            zeroize::Zeroize::zeroize(password);
        }
        let client = result?;
        let connection = Arc::new(ManagedConnection {
            client: Arc::new(client),
            state: self.state.clone(),
            rt: self.rt.clone(),
            policy,
            admission: Mutex::new(()),
        });
        if !connection.is_valid() {
            connection.close();
            return Err(FfiError::Locked);
        }
        // A weak monitor cannot keep the connection alive; revokes even if the UI stalls.
        let weak = Arc::downgrade(&connection);
        self.rt.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let Some(connection) = weak.upgrade() else {
                    break;
                };
                // The monitor runs on the SSH runtime. Never block one of its
                // workers on Core's mutex while an admitted exec awaits that runtime.
                let valid = match connection.state.try_lock() {
                    Ok(state) => {
                        !connection.client.is_closed()
                            && state
                                .as_ref()
                                .is_some_and(|s| connection.policy.check(s).is_ok())
                    }
                    Err(std::sync::TryLockError::WouldBlock) => continue,
                    Err(std::sync::TryLockError::Poisoned(_)) => false,
                };
                if !valid {
                    connection.policy.cancel.cancel();
                    // The cancel above already fences the connection.
                    best_effort(
                        tokio::time::timeout(
                            Duration::from_secs(2),
                            connection.client.disconnect(),
                        )
                        .await,
                    );
                    break;
                }
            }
        });
        Ok(connection)
    }
}

/// Persistent connection; each command opens an independent channel.
pub struct ManagedConnection {
    client: Arc<SshClient>,
    state: Arc<Mutex<Option<CoreState>>>,
    rt: Arc<tokio::runtime::Runtime>,
    policy: ConnectionPolicy,
    admission: Mutex<()>,
}

impl ManagedConnection {
    /// Whether the connection is open and its policy (revision, cancel, deadline) still holds.
    pub fn is_valid(&self) -> bool {
        let state = lock_recover(&self.state);
        !self.client.is_closed() && state.as_ref().is_some_and(|s| self.policy.check(s).is_ok())
    }

    /// Serializes final exec dispatch with close and Core writes. The bounded send
    /// does not perform authentication and cannot call a signer/UI under the lock.
    pub fn exec(
        &self,
        command: &str,
        observer: Arc<dyn ExecObserver>,
        command_cancel: Arc<CancelToken>,
        deadline: Instant,
    ) -> Result<Arc<ManagedExec>, FfiError> {
        self.exec_with_input(command, None, observer, command_cancel, deadline)
    }

    /// [`Self::exec`] with optional stdin, sent before EOF; errors when the policy no
    /// longer holds, the command was cancelled or past `deadline`, or dispatch fails.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the admission and state guards must cover the policy check and the dispatch atomically"
    )]
    #[expect(
        clippy::map_err_ignore,
        reason = "FfiError is a uniffi contract; adding a source field changes the generated bindings"
    )]
    pub fn exec_with_input(
        &self,
        command: &str,
        stdin: Option<&str>,
        observer: Arc<dyn ExecObserver>,
        command_cancel: Arc<CancelToken>,
        deadline: Instant,
    ) -> Result<Arc<ManagedExec>, FfiError> {
        let _admission = lock_recover(&self.admission);
        let state = lock_recover(&self.state);
        self.policy.check(state.as_ref().ok_or(FfiError::Locked)?)?;
        if command_cancel.is_cancelled() || Instant::now() >= deadline {
            return Err(FfiError::Locked);
        }
        let result = self.rt.block_on(async {
            let dispatch = async {
                let handle = self.client.exec_stream(command, Arc::new(ExecSinkBridge(observer))).await?;
                if let Some(input) = stdin { handle.write_stdin(input.as_bytes()).await?; }
                handle.close_stdin().await?;
                Ok::<_, unissh_ssh_transport::TransportError>(handle)
            };
            let cancellation = async {
                loop {
                    if command_cancel.is_cancelled() || self.policy.cancel.is_cancelled() { break; }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                biased;
                _ = cancellation => Err(FfiError::ssh("command dispatch outcome unknown")),
                result = tokio::time::timeout(
                    Duration::from_secs(5).min(self.policy.effective_deadline().map_or(deadline, |until| until.min(deadline)).saturating_duration_since(Instant::now())), dispatch
                ) => result.map_err(|_| FfiError::ssh("command dispatch outcome unknown"))?.map_err(map_transport_err),
            }
        });
        let handle = match result {
            Ok(handle) => handle,
            Err(error) => {
                // An interrupted dispatch may already have reached the peer. Close
                // this transport and never retry or continue on an ambiguous channel.
                self.policy.cancel.cancel();
                return Err(error);
            }
        };
        Ok(Arc::new(ManagedExec {
            handle,
            rt: self.rt.clone(),
        }))
    }

    /// Cancellation is visible immediately; return only after any admitted dispatch.
    pub fn close(&self) {
        self.policy.cancel.cancel();
        let _admission = lock_recover(&self.admission);
        // The cancel above already fences the connection.
        best_effort(self.rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), self.client.disconnect()).await
        }));
    }
}

impl Drop for ManagedConnection {
    fn drop(&mut self) {
        self.policy.cancel.cancel();
        let client = self.client.clone();
        self.rt.spawn(async move {
            // Dropping: the connection is already cancelled.
            best_effort(tokio::time::timeout(Duration::from_secs(2), client.disconnect()).await);
        });
    }
}

/// A command started on a [`ManagedConnection`].
pub struct ManagedExec {
    handle: ExecHandle,
    rt: Arc<tokio::runtime::Runtime>,
}
impl ManagedExec {
    /// Whether the remote command has exited.
    pub fn has_exited(&self) -> bool {
        self.handle.has_exited()
    }
    /// Closes the command's channel, waiting at most two seconds.
    pub fn close(&self) {
        // A close that times out leaves the channel to the connection's own teardown.
        best_effort(self.rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), self.handle.close()).await
        }));
    }
}

fn hash_bytes(digest: &mut Sha256, bytes: &[u8]) {
    use sha2::Digest;
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

fn hash_str(digest: &mut Sha256, s: &str) {
    hash_bytes(digest, s.as_bytes());
}

fn hash_item_record(digest: &mut Sha256, record: Option<&unissh_storage::ItemRecord>) {
    use sha2::Digest;
    match record {
        None => digest.update([0]),
        Some(it) => {
            digest.update([1]);
            digest.update(it.item_type.to_be_bytes());
            digest.update(it.version.to_be_bytes());
            digest.update([u8::from(it.tombstone)]);
            digest.update(it.key_epoch.to_be_bytes());
            hash_bytes(digest, &it.content_blob);
            hash_bytes(digest, &it.wrapped_item_key);
            hash_bytes(digest, &it.signature);
            hash_bytes(digest, &it.author_pubkey);
        }
    }
}

fn collect_auth(
    state: &CoreState,
    auth: &AuthMethod,
    digest: &mut Sha256,
    vault_ids: &mut std::collections::BTreeSet<Vec<u8>>,
    item_refs: &mut std::collections::BTreeSet<(Vec<u8>, Vec<u8>)>,
) -> Result<(), FfiError> {
    use sha2::Digest;
    match auth {
        AuthMethod::Agent {
            vault_id,
            key_item_id,
        } => {
            digest.update([1]);
            hash_str(digest, vault_id);
            hash_str(digest, key_item_id);
            let vid = resolve_vid(&state.storage, vault_id);
            let iid = key_item_id.as_bytes().to_vec();
            hash_item_record(
                digest,
                state
                    .storage
                    .get_item(&vid, &iid)
                    .map_err(FfiError::other)?
                    .as_ref(),
            );
            // Attached SSH user certificate (`<key_item_id>.cert`) is loaded by
            // `load_key_into_agent` and governs principals/extensions/CA trust.
            let cert_iid = cert_item_id(key_item_id).into_bytes();
            hash_item_record(
                digest,
                state
                    .storage
                    .get_item(&vid, &cert_iid)
                    .map_err(FfiError::other)?
                    .as_ref(),
            );
            vault_ids.insert(vid.clone());
            item_refs.insert((vid.clone(), iid));
            item_refs.insert((vid, cert_iid));
        }
        AuthMethod::VaultPassword {
            vault_id,
            password_item_id,
        } => {
            digest.update([2]);
            hash_str(digest, vault_id);
            hash_str(digest, password_item_id);
            let vid = resolve_vid(&state.storage, vault_id);
            let iid = password_item_id.as_bytes().to_vec();
            hash_item_record(
                digest,
                state
                    .storage
                    .get_item(&vid, &iid)
                    .map_err(FfiError::other)?
                    .as_ref(),
            );
            vault_ids.insert(vid.clone());
            item_refs.insert((vid, iid));
        }
        AuthMethod::SystemAgent { public_key } => {
            digest.update([3]);
            hash_str(digest, public_key);
        }
        AuthMethod::Password { .. } => {
            digest.update([4]);
        }
    }
    Ok(())
}

fn hash_proxy(
    state: &CoreState,
    proxy: Option<&ProxyConfig>,
    digest: &mut Sha256,
    vault_ids: &mut std::collections::BTreeSet<Vec<u8>>,
    item_refs: &mut std::collections::BTreeSet<(Vec<u8>, Vec<u8>)>,
) -> Result<(), FfiError> {
    use sha2::Digest;
    match proxy {
        None => digest.update([0]),
        Some(proxy) => {
            digest.update([1]);
            let kind_tag: u8 = match proxy.kind {
                ProxyKind::Http => 1,
                ProxyKind::Socks4 => 2,
                ProxyKind::Socks5 => 3,
            };
            digest.update([kind_tag]);
            hash_str(digest, &proxy.host);
            digest.update(proxy.port.to_be_bytes());
            match &proxy.username {
                None => digest.update([0]),
                Some(u) => {
                    digest.update([1]);
                    hash_str(digest, u);
                }
            }
            match &proxy.password {
                None => digest.update([0]),
                Some(ProxyPassword::Vault {
                    vault_id: pv,
                    password_item_id,
                }) => {
                    digest.update([1]);
                    hash_str(digest, pv);
                    hash_str(digest, password_item_id);
                    let vid = resolve_vid(&state.storage, pv);
                    let iid = password_item_id.as_bytes().to_vec();
                    hash_item_record(
                        digest,
                        state
                            .storage
                            .get_item(&vid, &iid)
                            .map_err(FfiError::other)?
                            .as_ref(),
                    );
                    vault_ids.insert(vid.clone());
                    item_refs.insert((vid, iid));
                }
                Some(ProxyPassword::Inline { .. }) => digest.update([2]),
            }
        }
    }
    Ok(())
}

/// Computes both the persisted per-target security fingerprint and the live
/// storage dependency binding for a resolved automation target.
fn compute_target_security(
    state: &CoreState,
    vault_id: &str,
    profile_id: &str,
    record_sessions: bool,
    resolved: &ResolvedConnection,
) -> Result<(Vec<u8>, TargetDependencies, Vec<u8>), FfiError> {
    use sha2::Digest;
    let mut digest = Sha256::new();
    digest.update(b"unissh.mcp-target.v1");
    hash_str(&mut digest, vault_id);
    hash_str(&mut digest, profile_id);
    hash_str(&mut digest, &resolved.host);
    digest.update(resolved.port.to_be_bytes());
    hash_str(&mut digest, &resolved.user);
    digest.update([u8::from(resolved.ask_password), u8::from(record_sessions)]);

    let mut vault_ids = std::collections::BTreeSet::new();
    let mut item_refs = std::collections::BTreeSet::new();
    let mut known_hosts = std::collections::BTreeSet::new();

    let own_vid = resolve_vid(&state.storage, vault_id);
    vault_ids.insert(own_vid.clone());
    item_refs.insert((own_vid, profile_id.as_bytes().to_vec()));
    known_hosts.insert((resolved.host.clone(), resolved.port));

    // Track Personal identity binding + identity items for live connections so
    // unbinding or editing the identity drops active sessions immediately.
    let is_personal = matches!(resolved.profile.auth, ProfileAuth::Personal);
    if is_personal {
        if let Some(personal_vault_id) =
            binding_vault_in(state, vault_id, &resolved.profile.uid, false)?
        {
            let personal_vid = resolve_vid(&state.storage, &personal_vault_id);
            let bind_iid = binding_item_id(vault_id, &resolved.profile.uid).into_bytes();
            vault_ids.insert(personal_vid.clone());
            item_refs.insert((personal_vid.clone(), bind_iid));
            if let Some(binding) =
                binding_in(state, &personal_vault_id, vault_id, &resolved.profile.uid)?
            {
                item_refs.insert((personal_vid, binding.identity_item_id.into_bytes()));
            }
        }
    }
    let watch_account_state = is_personal || resolved.profile.user.is_empty();

    collect_auth(
        state,
        &resolved.auth,
        &mut digest,
        &mut vault_ids,
        &mut item_refs,
    )?;

    let mut first_hop_proxy: Option<ProxyConfig> = None;
    digest.update((resolved.jumps.len() as u64).to_be_bytes());
    for (idx, jump) in resolved.jumps.iter().enumerate() {
        if let Some(hop_ref) = &jump.hop_ref {
            digest.update([1]);
            hash_str(&mut digest, &hop_ref.vault_id);
            hash_str(&mut digest, &hop_ref.profile_uid);
            let hop = resolve_profile_by_uid(state, &hop_ref.vault_id, &hop_ref.profile_uid)?;
            if idx == 0 {
                first_hop_proxy = hop.proxy.clone();
            }
            let hop_vid = resolve_vid(&state.storage, &hop_ref.vault_id);
            vault_ids.insert(hop_vid.clone());
            item_refs.insert((hop_vid, hop.profile_id.as_bytes().to_vec()));
            hash_str(&mut digest, &hop.host);
            digest.update(hop.port.to_be_bytes());
            hash_str(&mut digest, &hop.user);
            known_hosts.insert((hop.host.clone(), hop.port));
            let hop_auth = profile_auth_to_method(&hop_ref.vault_id, hop.auth);
            collect_auth(
                state,
                &hop_auth,
                &mut digest,
                &mut vault_ids,
                &mut item_refs,
            )?;
        } else {
            digest.update([0]);
            hash_str(&mut digest, &jump.host);
            digest.update(jump.port.to_be_bytes());
            hash_str(&mut digest, &jump.user);
            known_hosts.insert((jump.host.clone(), jump.port));
            collect_auth(
                state,
                &jump.auth,
                &mut digest,
                &mut vault_ids,
                &mut item_refs,
            )?;
        }
    }

    // Match `connect_with_options`: target's own proxy wins, falling back to hop #1's proxy.
    let effective_proxy = resolved.proxy.as_ref().or(first_hop_proxy.as_ref());
    hash_proxy(
        state,
        effective_proxy,
        &mut digest,
        &mut vault_ids,
        &mut item_refs,
    )?;

    for (host, port) in &known_hosts {
        hash_str(&mut digest, host);
        digest.update(port.to_be_bytes());
        match state
            .storage
            .get_known_host(host, *port)
            .map_err(FfiError::other)?
        {
            Some(key) => {
                digest.update([1]);
                hash_bytes(&mut digest, &key);
            }
            None => digest.update([0]),
        }
    }
    for vid in &vault_ids {
        let trust = state
            .storage
            .vault_trust_fingerprint(vid)
            .map_err(FfiError::other)?;
        hash_bytes(&mut digest, vid);
        hash_bytes(&mut digest, &trust);
    }

    let deps = TargetDependencies {
        vault_ids: vault_ids.into_iter().collect(),
        item_refs: item_refs.into_iter().collect(),
        known_hosts: known_hosts.into_iter().collect(),
        watch_account_state,
    };
    let deps_hash = deps.storage_hash(&state.storage)?;
    Ok((digest.finalize().to_vec(), deps, deps_hash))
}
