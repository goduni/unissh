//! Native authorization broker. HTTP callers cannot grant access or approve commands.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    any::Any,
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, RwLock, Weak,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use unissh_mcp::{
    contract::{RunCommand, ToolError, ToolRequest},
    Backend, BackendResult, IntegrationId,
};
use zeroize::Zeroizing;

mod access;
mod approval;
#[cfg(feature = "core")]
pub mod core;
mod limits;
pub mod logind;
mod output;
pub use access::SavedAccess;
pub use approval::{visible, PendingApproval};
pub use limits::{load_limits, save_limits, BrokerLimits, GrantLimits};
use limits::{Limiter, Slot};
mod working_directory;

/// Result of a broker operation; errors are the fixed MCP wire errors.
pub type Result<T> = std::result::Result<T, ToolError>;
/// Shared cancellation flag: set once, observed by every party of a session or run.
pub type Cancel = Arc<AtomicBool>;
fn cancelled(c: &Cancel) -> bool {
    c.load(Ordering::SeqCst)
}
fn cancel(c: &Cancel) {
    c.store(true, Ordering::SeqCst);
}
fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
/// What indexing a missing key of a JSON value yields, without the panicking `Index`.
static NULL: Value = Value::Null;
/// Reads `key` of a JSON object, or `null` when the key or the object is absent.
fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value.get(key).unwrap_or(&NULL)
}
/// Sets `key` on a JSON object; the broker only calls it on objects it built itself.
fn set_field(value: &mut Value, key: &str, field: Value) {
    if let Value::Object(fields) = value {
        fields.insert(key.to_owned(), field);
    }
}
/// Milliseconds of `elapsed` for JSON, saturating instead of truncating.
fn millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}
/// The snake_case wire code of an error (`ToolError` serializes to a plain string).
fn error_code(error: ToolError) -> String {
    serde_json::to_value(error)
        .ok()
        .and_then(|code| code.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Display and audit description of a granted target; never contains credentials.
#[derive(Clone, Serialize, Deserialize)]
pub struct TargetInfo {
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
    /// Remote user name.
    pub user: String,
}

/// A resolved target: its description, the vault revision it was resolved at,
/// its per-target security fingerprint, and the executor's opaque connection payload.
#[derive(Clone)]
pub struct Target {
    /// What the native UI and the audit log show.
    pub info: TargetInfo,
    /// Vault revision at resolution; a later mutation invalidates the grant
    /// unless per-target fingerprints confirm this target is unchanged.
    pub revision: [u64; 2],
    /// Per-target security fingerprint (empty for legacy executors that bind to
    /// whole-database `access_fingerprint()`).
    pub fingerprint: Vec<u8>,
    /// Executor-specific connection data, opaque to the broker.
    pub payload: Arc<dyn Any + Send + Sync>,
}

/// Receiver of a running command's output.
pub trait Output: Send + Sync {
    /// Delivers a chunk of stdout (`stderr == false`) or stderr output.
    fn data(&self, stderr: bool, bytes: Vec<u8>);
    /// Reports the command's exit; `None` when the remote side sent no status.
    fn exited(&self, code: Option<u32>);
}
/// Handle of a started remote command.
pub trait Command: Send + Sync {
    /// Closes the command's channel.
    fn close(&self);
}
/// A live SSH connection owned by the broker.
pub trait Connection: Send + Sync {
    /// Starts `command` with optional stdin, streaming output to `sink`; errors when
    /// the channel cannot be opened or the run is cancelled or past `deadline`.
    fn exec(
        &self,
        command: &str,
        stdin: Option<&str>,
        sink: Arc<dyn Output>,
        cancel: Cancel,
        deadline: Instant,
    ) -> Result<Arc<dyn Command>>;
    /// Whether the connection is still usable.
    fn valid(&self) -> bool;
    /// Closes the connection.
    fn close(&self);
}
/// A native recording remains independent of output retention and HTTP polling.
pub trait Recording: Send + Sync {
    /// Appends a chunk of stdout or stderr output.
    fn data(&self, stderr: bool, bytes: &[u8]);
    /// Records the command's exit status.
    fn exited(&self, code: Option<u32>);
    /// Seals the recording with the run's final outcome.
    fn finish(&self, outcome: &str);
    /// Summary of the recording for the native review UI.
    fn review(&self) -> Value;
}
/// The native side of the broker: vault access, persistence and SSH execution.
pub trait Executor: Send + Sync + 'static {
    /// Loads the saved consents; errors when the store cannot be read.
    fn load_access(&self) -> Result<Vec<SavedAccess>> {
        Ok(Vec::new())
    }
    /// Persists the saved consents; errors when the store cannot be written.
    fn save_access(&self, _access: &[SavedAccess]) -> Result<()> {
        Ok(())
    }
    /// Identity of the unlocked account that saved consents are bound to; errors when locked.
    fn access_fingerprint(&self) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
    /// Lists host profile IDs currently inside `vault_id` for dynamic vault-level scopes.
    fn list_vault_targets(&self, _vault_id: &str) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    /// Trust fingerprint for one vault (membership, manifest, trust anchor, epoch floor).
    /// Non-empty when supported so dynamic vault scopes pause if vault trust changes.
    fn vault_trust_fingerprint(&self, _vault_id: &str) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
    /// Starts a native recording of a run, or `None` when recording is off; errors
    /// when a required recording cannot be created.
    #[expect(
        clippy::too_many_arguments,
        reason = "one parameter per audited run attribute; a params struct would duplicate Run"
    )]
    fn record(
        &self,
        _target: &Target,
        _run_id: &str,
        _application: &str,
        _command: &str,
        _cwd: Option<&str>,
        _stdin: Option<&str>,
        _env: &BTreeMap<String, String>,
    ) -> Result<Option<Arc<dyn Recording>>> {
        Ok(None)
    }
    /// Current vault revision; errors when the vault is locked.
    fn revision(&self) -> Result<[u64; 2]>;
    /// Resolves a host profile to a target; errors when it is missing or locked.
    fn resolve(&self, vault: &str, profile: &str) -> Result<Target>;
    /// Opens an SSH connection to `target`; errors on authentication, host-key or
    /// transport failure, cancellation or an elapsed deadline.
    fn connect(
        &self,
        target: &Target,
        cancel: Cancel,
        deadline: Option<Instant>,
        attribution: &str,
    ) -> Result<Arc<dyn Connection>>;

    /// Opens an SSH connection bound to a saved-access guard and optional shared
    /// grant deadline. Default implementation delegates to [`Self::connect`].
    fn connect_bound(
        &self,
        target: &Target,
        cancel: Cancel,
        deadline: Option<Instant>,
        attribution: &str,
        _binding: ConnectBinding,
    ) -> Result<Arc<dyn Connection>> {
        self.connect(target, cancel, deadline, attribution)
    }
}

/// Predicate checked against raw `mcp.access.v1` bytes on revision bumps so
/// cross-process revocations or rotations drop live SSH connections immediately.
pub type AccessGuard = Arc<dyn Fn(Option<&[u8]>) -> bool + Send + Sync>;

/// Optional live binding passed to [`Executor::connect_bound`].
#[derive(Default)]
pub struct ConnectBinding {
    /// Verifies that the owning integration's persisted consent still authorizes this target.
    pub access_guard: Option<AccessGuard>,
    /// Shared grant deadline updated in place on non-destructive expiry extensions.
    pub shared_deadline: Option<Arc<Mutex<Option<Instant>>>>,
}

struct LiveConnection {
    inner: Arc<dyn Connection>,
    _slot: Slot,
    _owner_slot: Slot,
}
/// How commands under a grant are approved.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Every command waits for the user's confirmation in the native UI.
    #[default]
    Manual,
    /// The user trusts the application: commands start without confirmation.
    Trusted,
}

/// Dynamic vault-level grant scope: covers all hosts inside `vault_id`
/// (up to the per-integration target cap) while that vault's trust state is unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultScope {
    /// Vault identifier.
    pub vault_id: String,
    /// Optional command approval override for hosts in this vault; defaults to the grant's mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_mode: Option<ApprovalMode>,
}

/// Configuration for issuing an integration grant via [`Broker::grant_configured`].
#[derive(Clone, Debug)]
pub struct GrantOptions {
    /// Default command approval mode for targets without an override.
    pub approval_mode: ApprovalMode,
    /// Maximum runtime per command in milliseconds (1..=86_400_000).
    pub max_timeout_ms: u32,
    /// Per-grant connection, command, and output ceilings.
    pub limits: GrantLimits,
    /// Optional per-host approval mode overrides keyed by `(vault_id, profile_id)`.
    pub target_approval_modes: BTreeMap<(String, String), ApprovalMode>,
    /// Optional dynamic vault scopes ("all hosts in vault X").
    pub vault_scopes: Vec<VaultScope>,
}

impl Default for GrantOptions {
    fn default() -> Self {
        Self {
            approval_mode: ApprovalMode::Manual,
            max_timeout_ms: 600_000,
            limits: GrantLimits::default(),
            target_approval_modes: BTreeMap::new(),
            vault_scopes: Vec::new(),
        }
    }
}

struct Grant {
    max_timeout_ms: u32,
    approval_mode: ApprovalMode,
    /// Effective per-target approval mode overrides keyed by MCP `target_id`.
    target_approval_modes: BTreeMap<String, ApprovalMode>,
    /// Dynamic vault scopes and their verified trust fingerprints.
    vault_scopes: Vec<VaultScope>,
    vault_trust_fingerprints: BTreeMap<String, Vec<u8>>,
    /// Vault trust fingerprints for all live targets (explicit and scoped) so
    /// switching an explicit target to a dynamic vault scope preserves live sessions.
    target_vault_trust: BTreeMap<String, Vec<u8>>,
    /// Explicit `(vault_id, profile_id)` keys individually chosen by the user.
    explicit_target_keys: std::collections::BTreeSet<String>,
    /// Persisted per-target approval overrides keyed by [`access::target_key`].
    explicit_approval_modes: BTreeMap<String, ApprovalMode>,
    limits: GrantLimits,
    slots: Arc<Limiter>,
    epoch: String,
    label: String,
    revision: [u64; 2],
    until: Option<Instant>,
    expires_unix: Option<u64>,
    shared_deadline: Arc<Mutex<Option<Instant>>>,
    targets: BTreeMap<String, Target>,
    consent_sig: Vec<u8>,
}

impl Grant {
    fn approval_mode_for(&self, target_id: &str) -> ApprovalMode {
        self.target_approval_modes
            .get(target_id)
            .copied()
            .unwrap_or(self.approval_mode)
    }
}
struct Session {
    created_unix_ms: u64,
    connected_at: Option<Instant>,
    connected_unix_ms: Option<u64>,
    owner: String,
    epoch: String,
    target: String,
    request_key: String,
    state: &'static str,
    error: Option<ToolError>,
    cancel: Cancel,
    connection: Option<Arc<LiveConnection>>,
    idle: Instant,
    expires_at: Option<u64>,
}
struct Run {
    created_unix_ms: u64,
    started_unix_ms: Option<u64>,
    id: String,
    owner: String,
    epoch: String,
    target: String,
    session: Option<String>,
    key: String,
    command: Zeroizing<String>,
    stdin: Option<Zeroizing<String>>,
    env: Environment,
    cwd: Option<Zeroizing<String>>,
    timeout_ms: u32,
    state: &'static str,
    error: Option<ToolError>,
    cancel: Cancel,
    approval_until: Instant,
    finished_at: Option<Instant>,
    started_at: Option<Instant>,
    exit_code: Option<u32>,
    recording: Option<Arc<dyn Recording>>,
    output: output::OutputBuffer,
    bytes: usize,
    truncated: bool,
    /// A worker thread still has to seal this run's recording with its outcome;
    /// until then the record must not be evicted, even once finished.
    worker: bool,
}
#[derive(Default)]
struct State {
    grants: BTreeMap<String, Grant>,
    sessions: BTreeMap<String, Session>,
    runs: BTreeMap<String, Run>,
    retained_bytes: usize,
}

/// Fixed protocol limits; resource ceilings are [`GrantLimits`] and [`BrokerLimits`],
/// shared by persistent and one-shot paths.
const PAGE_BYTES: usize = 64 * 1024;
const GRANTS_TOTAL: usize = 32;
/// Default wait budget for `open_ssh_session` and `run_command` when callers
/// omit `wait_ms`, so typical SSH connects and short commands finish in one tool
/// call without extra polling (explicit `wait_ms: 0` still returns immediately).
const DEFAULT_WAIT_MS: u32 = 10_000;

struct TargetCheck {
    tid: String,
    vault_id: String,
    profile_id: String,
    fingerprint: Vec<u8>,
    explicit: bool,
}

struct ReconcileSnapshot {
    consent_sig: Vec<u8>,
    targets: Vec<TargetCheck>,
    vault_scopes: Vec<VaultScope>,
    vault_trust_fingerprints: BTreeMap<String, Vec<u8>>,
    explicit_approval_modes: BTreeMap<String, ApprovalMode>,
}

/// The native authorization broker: owns grants, SSH sessions and command runs.
pub struct Broker {
    weak: Weak<Self>,
    executor: Arc<dyn Executor>,
    state: Mutex<State>,
    limits: Mutex<BrokerLimits>,
    slots: Arc<Limiter>,
    admission: RwLock<()>,
    revocation_epoch: AtomicU64,
    suspended: AtomicBool,
    /// Whether a native approver can answer manual grants' commands.
    manual_approval: AtomicBool,
    /// Whether any run since start was recorded (there may be something to sync).
    recorded: AtomicBool,
    access_revision: Mutex<Option<[u64; 2]>>,
}

impl Broker {
    /// Creates a broker over `executor` and starts its background expiry sweep.
    pub fn new(executor: Arc<dyn Executor>) -> Arc<Self> {
        let broker = Arc::new_cyclic(|weak| Self {
            weak: weak.clone(),
            executor,
            state: Mutex::new(State::default()),
            limits: Mutex::new(BrokerLimits::default()),
            slots: Limiter::new(BrokerLimits::default().max_connections),
            admission: RwLock::new(()),
            revocation_epoch: AtomicU64::new(0),
            suspended: AtomicBool::new(false),
            manual_approval: AtomicBool::new(true),
            recorded: AtomicBool::new(false),
            access_revision: Mutex::new(None),
        });
        let weak = Arc::downgrade(&broker);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(100));
            let Some(broker) = weak.upgrade() else {
                break;
            };
            broker.sweep();
        });
        broker
    }

    /// A timed-out transport can leave a blocking native prompt behind. Signal
    /// its cancellation before publishing a failed session/run or releasing slots.
    fn connect(
        &self,
        target: &Target,
        stop: Cancel,
        deadline: Option<Instant>,
        attribution: &str,
        binding: ConnectBinding,
    ) -> Result<Arc<dyn Connection>> {
        let result =
            self.executor
                .connect_bound(target, stop.clone(), deadline, attribution, binding);
        if result.is_err() {
            cancel(&stop);
        }
        result
    }

    /// Native picker revision, not an authorization credential. A later lock,
    /// revoke or target mutation invalidates an already displayed grant form.
    #[expect(
        clippy::map_err_ignore,
        reason = "ToolError is the fixed MCP wire error set and carries no source by design"
    )]
    pub fn grant_ticket(&self) -> Result<String> {
        let generation = self.revocation_epoch.load(Ordering::SeqCst);
        let revision = self.executor.revision()?;
        serde_json::to_string(&(generation, revision)).map_err(|_| ToolError::GrantExpired)
    }

    /// Validates that `previous_ticket` stayed current across a single expected
    /// native `suspend()`/`resume()` cycle (for example, auto-starting the local
    /// MCP server during grant submission) and returns the updated ticket.
    #[expect(
        clippy::map_err_ignore,
        reason = "ToolError is the fixed MCP wire error set and carries no source by design"
    )]
    pub fn advance_ticket_after_suspend(&self, previous_ticket: &str) -> Result<String> {
        let (prev_gen, prev_rev): (u64, [u64; 2]) =
            serde_json::from_str(previous_ticket).map_err(|_| ToolError::GrantExpired)?;
        let expected_gen = prev_gen.checked_add(1).ok_or(ToolError::GrantExpired)?;
        let current_gen = self.revocation_epoch.load(Ordering::SeqCst);
        let current_rev = self.executor.revision()?;
        if current_gen != expected_gen || current_rev != prev_rev {
            return Err(ToolError::GrantExpired);
        }
        serde_json::to_string(&(current_gen, current_rev)).map_err(|_| ToolError::GrantExpired)
    }

    /// Trusted native API only. Granting again replaces, rather than widens, a grant.
    pub fn grant(
        &self,
        owner: &str,
        label: String,
        targets: Vec<(String, String)>,
        seconds: impl Into<Option<u32>>,
    ) -> Result<()> {
        let ticket = self.grant_ticket()?;
        self.grant_with_ticket(owner, label, targets, seconds, &ticket)
    }

    /// Grants with manual approval against a previously issued ticket; errors when the
    /// ticket is stale or the targets cannot be resolved.
    pub fn grant_with_ticket(
        &self,
        owner: &str,
        label: String,
        targets: Vec<(String, String)>,
        seconds: impl Into<Option<u32>>,
        ticket: &str,
    ) -> Result<()> {
        self.grant_with_policy(
            owner,
            label,
            targets,
            seconds.into(),
            ticket,
            ApprovalMode::Manual,
        )
    }

    /// Only the trusted native grant UI may choose a command approval policy.
    pub fn grant_with_policy(
        &self,
        owner: &str,
        label: String,
        targets: Vec<(String, String)>,
        seconds: Option<u32>,
        ticket: &str,
        approval_mode: ApprovalMode,
    ) -> Result<()> {
        self.grant_with_limits(
            owner,
            label,
            targets,
            seconds,
            ticket,
            approval_mode,
            600_000,
            GrantLimits::default(),
        )
    }

    /// Grants with an explicit approval policy, timeout ceiling and resource limits;
    /// errors when the limits are out of range, the ticket is stale or a target
    /// cannot be resolved.
    #[expect(
        clippy::too_many_arguments,
        reason = "signature mirrors the native grant UI contract; a params struct would be an API change"
    )]
    pub fn grant_with_limits(
        &self,
        owner: &str,
        label: String,
        targets: Vec<(String, String)>,
        seconds: Option<u32>,
        ticket: &str,
        approval_mode: ApprovalMode,
        max_timeout_ms: u32,
        limits: GrantLimits,
    ) -> Result<()> {
        self.grant_configured(
            owner,
            label,
            targets,
            seconds,
            ticket,
            GrantOptions {
                approval_mode,
                max_timeout_ms,
                limits,
                target_approval_modes: BTreeMap::new(),
                vault_scopes: Vec::new(),
            },
        )
    }

    /// Grants with full configuration: default approval mode, per-host approval
    /// overrides, dynamic vault scopes, timeout ceiling and resource limits.
    #[expect(
        clippy::map_err_ignore,
        reason = "ToolError is the fixed MCP wire error set and carries no source by design"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "validates ticket, resolves explicit targets and vault scopes, persists consent and publishes grant atomically"
    )]
    pub fn grant_configured(
        &self,
        owner: &str,
        label: String,
        targets: Vec<(String, String)>,
        seconds: Option<u32>,
        ticket: &str,
        options: GrantOptions,
    ) -> Result<()> {
        let GrantOptions {
            approval_mode,
            max_timeout_ms,
            limits,
            target_approval_modes: raw_target_modes,
            vault_scopes: raw_vault_scopes,
        } = options;
        if !(1..=86_400_000).contains(&max_timeout_ms) {
            return Err(ToolError::TimeoutLimit);
        }
        let mut vault_scopes = Vec::new();
        let mut seen_vaults = std::collections::BTreeSet::new();
        for scope in raw_vault_scopes {
            if !scope.vault_id.is_empty() && seen_vaults.insert(scope.vault_id.clone()) {
                vault_scopes.push(scope);
            }
        }
        if !limits.is_valid()
            || owner.is_empty()
            || (targets.is_empty() && vault_scopes.is_empty())
            || targets.len() > 64
            || vault_scopes.len() > 16
            || seconds == Some(0)
        {
            return Err(ToolError::TargetUnavailable);
        }
        let (generation, revision): (u64, [u64; 2]) =
            serde_json::from_str(ticket).map_err(|_| ToolError::GrantExpired)?;
        if self.revocation_epoch.load(Ordering::SeqCst) != generation
            || self.executor.revision()? != revision
        {
            return Err(ToolError::GrantExpired);
        }
        let fingerprint = self.executor.access_fingerprint()?;
        let existing_ids = self.existing_target_ids(owner);
        let scope_modes: BTreeMap<String, ApprovalMode> = vault_scopes
            .iter()
            .filter_map(|s| s.approval_mode.map(|m| (s.vault_id.clone(), m)))
            .collect();
        let raw_explicit_modes: BTreeMap<String, ApprovalMode> = raw_target_modes
            .into_iter()
            .map(|((v, p), m)| (access::target_key(&v, &p), m))
            .collect();
        let mut resolved = BTreeMap::new();
        let mut resolved_modes = BTreeMap::new();
        let mut explicit_infos = Vec::new();
        let mut explicit_target_keys = std::collections::BTreeSet::new();
        let mut seen_keys = std::collections::BTreeSet::new();
        for (vault, profile) in targets {
            let key = access::target_key(&vault, &profile);
            if !seen_keys.insert(key.clone()) {
                continue;
            }
            let target = self.executor.resolve(&vault, &profile)?;
            if target.revision != revision {
                return Err(ToolError::GrantExpired);
            }
            let tid = existing_ids.get(&key).cloned().unwrap_or_else(id);
            let effective = raw_explicit_modes
                .get(&key)
                .copied()
                .or_else(|| scope_modes.get(&vault).copied());
            if let Some(mode) = effective {
                resolved_modes.insert(tid.clone(), mode);
            }
            explicit_infos.push(target.info.clone());
            explicit_target_keys.insert(key);
            resolved.insert(tid, target);
        }
        // Keep only overrides targeting explicitly selected hosts or scoped vaults.
        let explicit_modes: BTreeMap<String, ApprovalMode> = raw_explicit_modes
            .into_iter()
            .filter(|(key, _)| {
                explicit_target_keys.contains(key)
                    || serde_json::from_str::<(String, String)>(key)
                        .is_ok_and(|(v, _)| seen_vaults.contains(&v))
            })
            .collect();
        let mut vault_trust_fingerprints = BTreeMap::new();
        for scope in &vault_scopes {
            let trust_fp = self.executor.vault_trust_fingerprint(&scope.vault_id)?;
            let profile_ids = self.executor.list_vault_targets(&scope.vault_id)?;
            vault_trust_fingerprints.insert(scope.vault_id.clone(), trust_fp);
            self.expand_vault_scope(
                scope,
                &profile_ids,
                revision,
                &existing_ids,
                None,
                &explicit_modes,
                &mut seen_keys,
                &mut resolved,
                &mut resolved_modes,
            );
        }
        let mut target_vault_trust = vault_trust_fingerprints.clone();
        for target in resolved.values() {
            if !target_vault_trust.contains_key(&target.info.vault_id) {
                if let Ok(fp) = self.executor.vault_trust_fingerprint(&target.info.vault_id) {
                    target_vault_trust.insert(target.info.vault_id.clone(), fp);
                }
            }
        }
        if self.executor.revision()? != revision {
            return Err(ToolError::GrantExpired);
        }
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.revocation_epoch.load(Ordering::SeqCst) != generation {
            return Err(ToolError::GrantExpired);
        }
        if self.suspended.load(Ordering::SeqCst) {
            return Err(ToolError::Locked);
        }
        {
            let state = lock(&self.state);
            if state.grants.len() >= GRANTS_TOTAL && !state.grants.contains_key(owner) {
                return Err(ToolError::Busy);
            }
        }
        let expires_unix = seconds.map(|s| access::now_unix() + u64::from(s));
        let consent_sig = self.save_grant(
            owner,
            &label,
            &explicit_infos,
            &resolved,
            expires_unix,
            approval_mode,
            max_timeout_ms,
            limits,
            fingerprint,
            explicit_modes.clone(),
            vault_scopes.clone(),
            vault_trust_fingerprints.clone(),
        )?;
        let until = seconds.map(|seconds| Instant::now() + Duration::from_secs(seconds.into()));
        let policy_tightened = {
            let state = lock(&self.state);
            match state.grants.get(owner) {
                None => true,
                Some(old) => {
                    let expiry_shortened = match (old.expires_unix, expires_unix) {
                        (None, Some(_)) => true,
                        (Some(old_exp), Some(new_exp)) => new_exp < old_exp,
                        (_, None) => false,
                    };
                    let any_target_tightened = old.targets.keys().any(|tid| {
                        let was_trusted = old.approval_mode_for(tid) == ApprovalMode::Trusted;
                        let now_manual = resolved.contains_key(tid)
                            && resolved_modes.get(tid).copied().unwrap_or(approval_mode)
                                == ApprovalMode::Manual;
                        was_trusted && now_manual
                    });
                    let any_empty_scope_tightened = old.vault_scopes.iter().any(|old_scope| {
                        let has_live_targets = old
                            .targets
                            .values()
                            .any(|t| t.info.vault_id == old_scope.vault_id);
                        let was_trusted = old_scope.approval_mode.unwrap_or(old.approval_mode)
                            == ApprovalMode::Trusted;
                        let now_manual = vault_scopes
                            .iter()
                            .find(|s| s.vault_id == old_scope.vault_id)
                            .is_some_and(|s| {
                                s.approval_mode.unwrap_or(approval_mode) == ApprovalMode::Manual
                            });
                        !has_live_targets && was_trusted && now_manual
                    });
                    old.targets.values().any(|t| t.fingerprint.is_empty())
                        || expiry_shortened
                        || any_target_tightened
                        || any_empty_scope_tightened
                        || (old.approval_mode == ApprovalMode::Trusted
                            && approval_mode == ApprovalMode::Manual
                            && resolved_modes.is_empty())
                        || max_timeout_ms < old.max_timeout_ms
                        || limits.max_connections < old.limits.max_connections
                        || limits.max_active_commands < old.limits.max_active_commands
                        || limits.retained_commands < old.limits.retained_commands
                        || limits.retained_sessions < old.limits.retained_sessions
                        || limits.output_per_run_bytes < old.limits.output_per_run_bytes
                }
            }
        };
        if policy_tightened {
            self.revoke_inner(Some(owner));
            lock(&self.state).grants.insert(
                owner.into(),
                Grant {
                    max_timeout_ms,
                    approval_mode,
                    target_approval_modes: resolved_modes,
                    vault_scopes,
                    vault_trust_fingerprints,
                    target_vault_trust,
                    explicit_target_keys,
                    explicit_approval_modes: explicit_modes,
                    limits,
                    slots: Limiter::new(limits.max_connections),
                    epoch: id(),
                    label,
                    revision,
                    until,
                    expires_unix,
                    shared_deadline: Arc::new(Mutex::new(until)),
                    targets: resolved,
                    consent_sig,
                },
            );
        } else {
            self.update_grant_in_place(
                owner,
                label,
                resolved,
                resolved_modes,
                vault_scopes,
                vault_trust_fingerprints,
                target_vault_trust,
                explicit_target_keys,
                explicit_modes,
                until,
                expires_unix,
                revision,
                approval_mode,
                max_timeout_ms,
                limits,
                consent_sig,
            );
        }
        *lock(&self.access_revision) = Some(revision);
        log::info!("MCP grant issued: integration={owner}, ttl_seconds={seconds:?}, approval_mode={approval_mode:?}, limits={limits:?}");
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors grant fields updated in place under a single state lock"
    )]
    fn update_grant_in_place(
        &self,
        owner: &str,
        label: String,
        resolved: BTreeMap<String, Target>,
        target_approval_modes: BTreeMap<String, ApprovalMode>,
        vault_scopes: Vec<VaultScope>,
        vault_trust_fingerprints: BTreeMap<String, Vec<u8>>,
        target_vault_trust: BTreeMap<String, Vec<u8>>,
        explicit_target_keys: std::collections::BTreeSet<String>,
        explicit_approval_modes: BTreeMap<String, ApprovalMode>,
        until: Option<Instant>,
        expires_unix: Option<u64>,
        revision: [u64; 2],
        approval_mode: ApprovalMode,
        max_timeout_ms: u32,
        limits: GrantLimits,
        consent_sig: Vec<u8>,
    ) {
        // Non-destructive update: preserve live sessions and command history
        // for targets that remain unchanged; close only removed/changed ones.
        let mut close = Vec::new();
        let mut state = lock(&self.state);
        let mut dropped_targets = std::collections::BTreeSet::new();
        if let Some(old) = state.grants.get(owner) {
            for (tid, old_target) in &old.targets {
                let unchanged = resolved.get(tid).is_some_and(|new_target| {
                    !old_target.fingerprint.is_empty()
                        && old_target.fingerprint == new_target.fingerprint
                });
                if !unchanged {
                    dropped_targets.insert(tid.clone());
                }
            }
        }
        if !dropped_targets.is_empty() {
            self.revocation_epoch.fetch_add(1, Ordering::SeqCst);
            state.sessions.retain(|_, s| {
                if s.owner != owner || !dropped_targets.contains(&s.target) {
                    return true;
                }
                cancel(&s.cancel);
                if let Some(c) = s.connection.take() {
                    close.push(c);
                }
                false
            });
            state.runs.retain(|_, r| {
                if r.owner == owner && dropped_targets.contains(&r.target) {
                    cancel(&r.cancel);
                    false
                } else {
                    true
                }
            });
            state.retained_bytes = state.runs.values().map(|r| r.bytes).sum();
        }
        for s in state.sessions.values_mut() {
            if s.owner == owner {
                s.expires_at = expires_unix;
            }
        }
        if let Some(grant) = state.grants.get_mut(owner) {
            grant.max_timeout_ms = max_timeout_ms;
            grant.approval_mode = approval_mode;
            grant.target_approval_modes = target_approval_modes;
            grant.vault_scopes = vault_scopes;
            grant.vault_trust_fingerprints = vault_trust_fingerprints;
            grant.target_vault_trust = target_vault_trust;
            grant.explicit_target_keys = explicit_target_keys;
            grant.explicit_approval_modes = explicit_approval_modes;
            grant.limits = limits;
            grant.slots.set_capacity(limits.max_connections);
            grant.label = label;
            grant.revision = revision;
            grant.until = until;
            grant.expires_unix = expires_unix;
            *lock(&grant.shared_deadline) = until;
            grant.targets = resolved;
            grant.consent_sig = consent_sig;
        }
        drop(state);
        for connection in close {
            std::thread::spawn(move || connection.inner.close());
        }
    }

    /// Application-wide limits currently in force.
    pub fn limits(&self) -> BrokerLimits {
        *lock(&self.limits)
    }

    /// Native settings only. Applies new application-wide limits at once: a lower
    /// connection ceiling refuses new connections without closing open ones, and
    /// a lower record ceiling drops the oldest finished command records; errors
    /// when a value is out of range.
    pub fn set_limits(&self, limits: BrokerLimits) -> Result<()> {
        if !limits.is_valid() {
            return Err(ToolError::TargetUnavailable);
        }
        let mut current = lock(&self.limits);
        *current = limits;
        self.slots.set_capacity(limits.max_connections);
        drop(current);
        lock(&self.state).trim(&limits);
        log::info!("MCP limits changed: limits={limits:?}");
        Ok(())
    }

    /// Invalidate live admission/output; saved consent is retained. Native explicit
    /// revocation uses `forget_access`. Cleanup runs without the state lock.
    pub fn revoke(&self, owner: Option<&str>) {
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.revocation_epoch.fetch_add(1, Ordering::SeqCst);
        self.revoke_inner(owner);
    }

    fn revoke_inner(&self, owner: Option<&str>) {
        let mut state = lock(&self.state);
        let matches = |s: &str| owner.is_none_or(|o| o == s);
        let revoked = state.grants.keys().filter(|o| matches(o)).count();
        state.grants.retain(|o, _| !matches(o));
        if revoked > 0 {
            log::info!("MCP access revoked: grant_count={revoked}");
        }
        let mut close = Vec::new();
        state.sessions.retain(|_, s| {
            if !matches(&s.owner) {
                return true;
            }
            cancel(&s.cancel);
            if let Some(c) = s.connection.take() {
                close.push(c);
            }
            false
        });
        state.runs.retain(|_, r| {
            if matches(&r.owner) {
                cancel(&r.cancel);
                false
            } else {
                true
            }
        });
        state.retained_bytes = state.runs.values().map(|r| r.bytes).sum();
        drop(state);
        for connection in close {
            std::thread::spawn(move || connection.inner.close());
        }
    }

    fn revoke_expired(&self, owner: &str, epoch: &str) {
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The sweep's revision/owner list may predate a concurrent native grant.
        // Recheck both identity and expiry under the same gate as grant publication.
        let revision = self.executor.revision().ok();
        let expired = lock(&self.state).grants.get(owner).is_some_and(|g| {
            g.epoch == epoch
                && (g.until.is_some_and(|until| Instant::now() >= until)
                    || Some(g.revision) != revision)
        });
        if expired {
            self.revocation_epoch.fetch_add(1, Ordering::SeqCst);
            self.revoke_inner(Some(owner));
        }
    }

    /// When `automation_revision` advances, re-verify grants that carry per-target
    /// fingerprints instead of revoking everything. Unchanged targets keep their
    /// live sessions and runs; only changed/deleted targets are dropped.
    /// Also checks persisted saved access so cross-process revocations or edits
    /// (e.g. `unissh mcp grants rm` from another process) take effect immediately.
    #[expect(
        clippy::too_many_lines,
        reason = "reconciles cross-process consent, explicit targets, dynamic vault scopes and session teardown in one pass"
    )]
    fn reconcile_revision(&self, owner: &str, epoch: &str, revision: [u64; 2]) {
        let snapshot: Option<ReconcileSnapshot> = {
            let state = lock(&self.state);
            state.grants.get(owner).and_then(|g| {
                if g.epoch != epoch || g.revision == revision {
                    return None;
                }
                if g.targets.values().any(|t| t.fingerprint.is_empty()) {
                    return None;
                }
                Some(ReconcileSnapshot {
                    consent_sig: g.consent_sig.clone(),
                    targets: g
                        .targets
                        .iter()
                        .map(|(tid, t)| TargetCheck {
                            tid: tid.clone(),
                            vault_id: t.info.vault_id.clone(),
                            profile_id: t.info.profile_id.clone(),
                            fingerprint: t.fingerprint.clone(),
                            explicit: g.explicit_target_keys.contains(&access::target_key(
                                &t.info.vault_id,
                                &t.info.profile_id,
                            )),
                        })
                        .collect(),
                    vault_scopes: g.vault_scopes.clone(),
                    vault_trust_fingerprints: g.vault_trust_fingerprints.clone(),
                    explicit_approval_modes: g.explicit_approval_modes.clone(),
                })
            })
        };
        let Some(snapshot) = snapshot else {
            self.revoke_expired(owner, epoch);
            return;
        };
        let consent_matches = self.executor.load_access().ok().is_some_and(|saved| {
            saved
                .iter()
                .find(|s| s.integration_id() == owner)
                .is_some_and(|s| s.signature() == snapshot.consent_sig)
        });
        if !consent_matches {
            self.revoke_expired(owner, epoch);
            *lock(&self.access_revision) = None;
            return;
        }
        let mut kept = BTreeMap::new();
        let mut kept_modes = BTreeMap::new();
        let mut dropped = std::collections::BTreeSet::new();
        let mut seen_keys = std::collections::BTreeSet::new();
        let mut known_ids = BTreeMap::new();
        let mut prev_fingerprints = BTreeMap::new();
        for item in &snapshot.targets {
            let key = access::target_key(&item.vault_id, &item.profile_id);
            known_ids.insert(key.clone(), item.tid.clone());
            prev_fingerprints.insert(key, item.fingerprint.clone());
        }
        let mut active_vault_scopes = Vec::new();
        let mut active_vault_profiles = Vec::new();
        let mut scope_modes = BTreeMap::new();
        for scope in &snapshot.vault_scopes {
            let Ok(current_fp) = self.executor.vault_trust_fingerprint(&scope.vault_id) else {
                continue;
            };
            if !access::vault_trust_matches(
                snapshot.vault_trust_fingerprints.get(&scope.vault_id),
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
            active_vault_profiles.push((scope.clone(), profile_ids));
        }
        for item in &snapshot.targets {
            if !item.explicit {
                continue;
            }
            let key = access::target_key(&item.vault_id, &item.profile_id);
            match self.executor.resolve(&item.vault_id, &item.profile_id) {
                Ok(target)
                    if target.revision == revision && target.fingerprint == item.fingerprint =>
                {
                    let effective = snapshot
                        .explicit_approval_modes
                        .get(&key)
                        .copied()
                        .or_else(|| scope_modes.get(&item.vault_id).copied());
                    if let Some(mode) = effective {
                        kept_modes.insert(item.tid.clone(), mode);
                    }
                    seen_keys.insert(key);
                    kept.insert(item.tid.clone(), target);
                }
                _ => {
                    // Block `expand_vault_scope` from silently re-admitting an
                    // invalidated explicit target until the user re-approves it.
                    seen_keys.insert(key);
                    dropped.insert(item.tid.clone());
                }
            }
        }
        for (scope, profile_ids) in &active_vault_profiles {
            self.expand_vault_scope(
                scope,
                profile_ids,
                revision,
                &known_ids,
                Some(&prev_fingerprints),
                &snapshot.explicit_approval_modes,
                &mut seen_keys,
                &mut kept,
                &mut kept_modes,
            );
        }
        // Any previously-live non-explicit target that disappeared or changed security
        // fingerprint must drop its live sessions/runs.
        for item in &snapshot.targets {
            if item.explicit {
                continue;
            }
            let key = access::target_key(&item.vault_id, &item.profile_id);
            let still_same = kept.get(&item.tid).is_some_and(|t| {
                prev_fingerprints
                    .get(&key)
                    .is_some_and(|fp| !fp.is_empty() && *fp == t.fingerprint)
            });
            if !still_same {
                dropped.insert(item.tid.clone());
            }
        }
        let mut updated_target_ids = BTreeMap::new();
        for (tid, target) in &kept {
            let key = access::target_key(&target.info.vault_id, &target.info.profile_id);
            if known_ids.get(&key) != Some(tid) {
                updated_target_ids.insert(key, tid.clone());
            }
        }
        let _admission = self
            .admission
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.executor.revision().ok() != Some(revision) {
            return;
        }
        if kept.is_empty() && active_vault_scopes.is_empty() {
            let matches = lock(&self.state)
                .grants
                .get(owner)
                .is_some_and(|g| g.epoch == epoch);
            if matches {
                self.revocation_epoch.fetch_add(1, Ordering::SeqCst);
                self.revoke_inner(Some(owner));
            }
            return;
        }
        if !updated_target_ids.is_empty() {
            self.persist_reconciled_target_ids(owner, &snapshot.consent_sig, &updated_target_ids);
        }
        let mut target_vault_trust = snapshot.vault_trust_fingerprints.clone();
        for target in kept.values() {
            if !target_vault_trust.contains_key(&target.info.vault_id) {
                if let Ok(fp) = self.executor.vault_trust_fingerprint(&target.info.vault_id) {
                    target_vault_trust.insert(target.info.vault_id.clone(), fp);
                }
            }
        }
        let mut close = Vec::new();
        let mut state = lock(&self.state);
        if state
            .grants
            .get(owner)
            .is_none_or(|g| g.epoch != epoch || g.until.is_some_and(|u| Instant::now() >= u))
        {
            return;
        }
        if let Some(grant) = state.grants.get_mut(owner) {
            grant.revision = revision;
            grant.targets = kept;
            grant.target_approval_modes = kept_modes;
            grant.vault_scopes = active_vault_scopes;
            grant.target_vault_trust = target_vault_trust;
        }
        if !dropped.is_empty() {
            self.revocation_epoch.fetch_add(1, Ordering::SeqCst);
            state.sessions.retain(|_, s| {
                if s.owner != owner || !dropped.contains(&s.target) {
                    return true;
                }
                cancel(&s.cancel);
                if let Some(c) = s.connection.take() {
                    close.push(c);
                }
                false
            });
            state.runs.retain(|_, r| {
                if r.owner == owner && dropped.contains(&r.target) && r.finished_at.is_none() {
                    cancel(&r.cancel);
                    false
                } else {
                    true
                }
            });
            state.retained_bytes = state.runs.values().map(|r| r.bytes).sum();
        }
        drop(state);
        for connection in close {
            std::thread::spawn(move || connection.inner.close());
        }
    }

    fn sweep(&self) {
        let revision = self.executor.revision().ok();
        let now = Instant::now();
        let stale: Vec<_> = lock(&self.state)
            .grants
            .iter()
            .filter_map(|(o, g)| {
                let time_expired = g.until.is_some_and(|until| now >= until);
                let rev_changed = Some(g.revision) != revision;
                (time_expired || rev_changed).then(|| (o.clone(), g.epoch.clone(), time_expired))
            })
            .collect();
        for (owner, epoch, time_expired) in stale {
            if time_expired {
                self.revoke_expired(&owner, &epoch);
            } else if let Some(rev) = revision {
                self.reconcile_revision(&owner, &epoch, rev);
            } else {
                self.revoke_expired(&owner, &epoch);
            }
        }
        self.restore_access();
        // Never call Core while holding the broker state: exec callbacks acquire
        // this mutex while Core serializes dispatch with vault mutation.
        #[expect(
            clippy::needless_collect,
            reason = "collecting releases the state lock before `valid()` calls into Core"
        )]
        let connections: Vec<_> = lock(&self.state)
            .sessions
            .iter()
            .filter_map(|(id, s)| s.connection.clone().map(|c| (id.clone(), c)))
            .collect();
        let invalid: Vec<_> = connections
            .into_iter()
            .filter(|(_, c)| !c.inner.valid())
            .collect();
        let mut state = lock(&self.state);
        for run in state.runs.values_mut() {
            if run.state == "awaiting_approval" && now >= run.approval_until {
                finish(run, "denied", Some(ToolError::ApprovalExpired));
            }
        }
        let active: Vec<_> = state
            .runs
            .values()
            .filter(|r| r.finished_at.is_none())
            .filter_map(|r| r.session.clone())
            .collect();
        let mut close = Vec::new();
        for (sid, session) in &mut state.sessions {
            if session.state == "ready"
                && !active.contains(sid)
                && now.duration_since(session.idle) >= Duration::from_secs(300)
            {
                cancel(&session.cancel);
                session.state = "closed";
                if let Some(c) = session.connection.take() {
                    close.push(c);
                }
            }
            if invalid.iter().any(|(id, c)| {
                id == sid
                    && session
                        .connection
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, c))
            }) {
                cancel(&session.cancel);
                session.state = "closed";
                session.error = Some(ToolError::ConnectionLost);
                if let Some(c) = session.connection.take() {
                    close.push(c);
                }
            }
        }
        state.retained_bytes = state.runs.values().map(|r| r.bytes).sum();
        drop(state);
        for connection in close {
            std::thread::spawn(move || connection.inner.close());
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "sequential protocol dispatch; splitting hides the state machine"
    )]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the state guard must cover the grant check and the tool's state change atomically"
    )]
    fn request(self: &Arc<Self>, owner: String, request: ToolRequest) -> Result<Value> {
        self.sweep();
        if let ToolRequest::GetAccessStatus(r) = &request {
            if r.cursor.is_some() {
                return Err(ToolError::TargetUnavailable);
            }
            let revision = self.executor.revision();
            let state = lock(&self.state);
            let grant = state.grants.get(&owner).filter(|g| {
                revision.as_ref().is_ok_and(|r| *r == g.revision)
                    && g.until.is_none_or(|d| Instant::now() < d)
            });
            let error = revision
                .err()
                .or_else(|| grant.is_none().then_some(ToolError::GrantRequired));
            let max = grant.map_or(600_000, |g| g.max_timeout_ms);
            let limits = grant.map_or_else(GrantLimits::default, |g| g.limits);
            return Ok(
                json!({"status": error.map_or_else(|| "ready".to_owned(), error_code),
                "message": error.map_or("Access is ready.", ToolError::message),
                "approval_mode": grant.map(|g| g.approval_mode),
                "remaining_seconds": grant.and_then(|g| g.expires_unix).map(|until| until.saturating_sub(access::now_unix())),
                "limits": {"max_timeout_ms": max, "default_timeout_ms": 120_000_u32.min(max), "max_connections": limits.max_connections, "max_active_commands": limits.max_active_commands, "max_retained_commands": limits.retained_commands, "max_session_records": limits.retained_sessions,
                    "output_per_run_bytes":limits.output_per_run_bytes,"output_page_bytes":PAGE_BYTES,
                    "output_retention_seconds":null, "idle_session_seconds":300, "stdin_bytes":32768, "env_bytes":16384}}),
            );
        }
        // Authentication alone never unlocks Core or creates a grant.
        let revision = self.executor.revision()?;
        let _admission = matches!(
            &request,
            ToolRequest::CloseSession(_) | ToolRequest::CancelCommand(_)
        )
        .then(|| {
            self.admission
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        let mut state = lock(&self.state);
        let grant = state.grants.get(&owner).ok_or(ToolError::GrantRequired)?;
        if grant.revision != revision || grant.until.is_some_and(|until| Instant::now() >= until) {
            return Err(ToolError::GrantExpired);
        }
        let epoch = grant.epoch.clone();
        match request {
            // Answered before the grant gate above; kept total without a panic.
            ToolRequest::GetAccessStatus(_) => Err(ToolError::TargetUnavailable),
            ToolRequest::ListCommands(r) => {
                if r.cursor.is_some() {
                    return Err(ToolError::TargetUnavailable);
                }
                Ok(
                    json!({"commands": state.runs.iter().filter(|(_, r)| r.owner == owner).map(|(id,r)| {
                    let mut value = run_json(id,r);
                    set_field(&mut value, "request_key", json!(r.key));
                    set_field(&mut value, "command_preview", json!(r.command.chars().take(256).collect::<String>()));
                    set_field(&mut value, "exit_code", json!(r.exit_code));
                    set_field(&mut value, "elapsed_ms", json!(r.started_at.map_or(0, |start| millis(r.finished_at.unwrap_or_else(Instant::now).saturating_duration_since(start)))));
                    value
                }).collect::<Vec<_>>()}),
                )
            }
            ToolRequest::ListTargets(r) => {
                if r.cursor.is_some() {
                    return Err(ToolError::TargetUnavailable);
                }
                Ok(
                    json!({"targets":grant.targets.iter().map(|(id,t)| json!({"target_id":id,"alias":t.info.label,"available":true,"approval_mode":grant.approval_mode_for(id),"vault":t.info.vault,"groups":t.info.groups,"tags":t.info.tags})).collect::<Vec<_>>()}),
                )
            }
            ToolRequest::ListSessions(r) => {
                if r.cursor.is_some() {
                    return Err(ToolError::SessionClosed);
                }
                Ok(
                    json!({"sessions":state.sessions.iter().filter(|(_,s)|s.owner==owner).map(|(id,s)|session_json(id,s)).collect::<Vec<_>>()}),
                )
            }
            ToolRequest::OpenSession(r) => {
                if let Some(req_key) = &r.request_key {
                    if let Some((sid, s)) = state.sessions.iter().find(|(_, s)| {
                        s.owner == owner && s.epoch == epoch && s.request_key == *req_key
                    }) {
                        return if s.target == r.target_id {
                            Ok(session_json(sid, s))
                        } else {
                            Err(ToolError::RequestConflict)
                        };
                    }
                }
                let request_key = r.request_key.unwrap_or_else(id);
                let limits = grant.limits;
                if state
                    .sessions
                    .values()
                    .filter(|s| s.owner == owner && matches!(s.state, "connecting" | "ready"))
                    .count()
                    >= usize::try_from(limits.max_connections).unwrap_or(usize::MAX)
                {
                    return Err(ToolError::Busy);
                }
                let target = grant
                    .targets
                    .get(&r.target_id)
                    .cloned()
                    .ok_or(ToolError::TargetUnavailable)?;
                let deadline = grant.until;
                let expires_at = grant.expires_unix;
                let attribution = grant.label.clone();
                let connect_binding = ConnectBinding {
                    access_guard: Some(access::live_access_guard(
                        &owner,
                        &target,
                        grant.approval_mode_for(&r.target_id),
                        grant.max_timeout_ms,
                        grant.limits,
                        grant.expires_unix,
                        grant
                            .target_vault_trust
                            .get(&target.info.vault_id)
                            .or_else(|| grant.vault_trust_fingerprints.get(&target.info.vault_id))
                            .cloned(),
                    )),
                    shared_deadline: Some(grant.shared_deadline.clone()),
                };
                let owner_slot = grant.slots.try_acquire().ok_or(ToolError::Busy)?;
                let permit = self.slots.try_acquire().ok_or(ToolError::Busy)?;
                if !state.admit_session(&owner, limits.retained_sessions) {
                    return Err(ToolError::Busy);
                }
                let sid = id();
                let stop = Arc::new(AtomicBool::new(false));
                let session = Session {
                    created_unix_ms: unix_ms(),
                    connected_at: None,
                    connected_unix_ms: None,
                    owner: owner.clone(),
                    epoch,
                    target: r.target_id,
                    request_key,
                    state: "connecting",
                    error: None,
                    cancel: stop.clone(),
                    connection: None,
                    idle: Instant::now(),
                    expires_at,
                };
                let result = session_json(&sid, &session);
                state.sessions.insert(sid.clone(), session);
                let broker = self.clone();
                std::thread::spawn(move || {
                    let connection = broker.connect(
                        &target,
                        stop.clone(),
                        deadline,
                        &attribution,
                        connect_binding,
                    );
                    let mut state = lock(&broker.state);
                    if let Some(s) = state
                        .sessions
                        .get_mut(&sid)
                        .filter(|s| s.state == "connecting")
                    {
                        match connection {
                            Ok(c) if !cancelled(&s.cancel) => {
                                s.connection = Some(Arc::new(LiveConnection {
                                    inner: c,
                                    _slot: permit,
                                    _owner_slot: owner_slot,
                                }));
                                s.state = "ready";
                                s.connected_at = Some(Instant::now());
                                s.connected_unix_ms = Some(unix_ms());
                                s.idle = Instant::now();
                            }
                            Ok(c) => {
                                s.state = "closed";
                                s.error = Some(ToolError::GrantExpired);
                                drop(state);
                                c.close();
                            }
                            Err(e) => {
                                s.state = "closed";
                                s.error = Some(e);
                            }
                        }
                    } else if let Ok(c) = connection {
                        drop(state);
                        c.close();
                    }
                });
                Ok(result)
            }
            ToolRequest::CloseSession(r) => {
                let session = state
                    .sessions
                    .get_mut(&r.session_id)
                    .filter(|s| s.owner == owner)
                    .ok_or(ToolError::SessionClosed)?;
                cancel(&session.cancel);
                session.state = "closed";
                let connection = session.connection.take();
                let result = session_json(&r.session_id, session);
                // Use the requested ID, not a run's own identifier.
                for run in state
                    .runs
                    .values_mut()
                    .filter(|run| run.owner == owner && run.session.as_ref() == Some(&r.session_id))
                {
                    cancel(&run.cancel);
                    if matches!(run.state, "awaiting_approval" | "queued") {
                        finish(run, "cancelled", None);
                    }
                }
                drop(state);
                if let Some(c) = connection {
                    std::thread::spawn(move || c.inner.close());
                }
                Ok(result)
            }
            ToolRequest::RunCommand(r) => {
                let (session, target_id, command, key, timeout_ms, cwd, stdin, env) = match r {
                    RunCommand::Existing(r) => {
                        let s = state
                            .sessions
                            .get(&r.session_id)
                            .filter(|s| s.owner == owner)
                            .ok_or(ToolError::SessionClosed)?;
                        (
                            Some(r.session_id),
                            s.target.clone(),
                            r.command,
                            r.request_key,
                            r.timeout_ms
                                .unwrap_or_else(|| 120_000.min(grant.max_timeout_ms)),
                            r.cwd,
                            r.stdin,
                            r.env,
                        )
                    }
                    RunCommand::OneShot(r) => (
                        None,
                        r.target_id,
                        r.command,
                        r.request_key,
                        r.timeout_ms
                            .unwrap_or_else(|| 120_000.min(grant.max_timeout_ms)),
                        r.cwd,
                        r.stdin,
                        r.env,
                    ),
                };
                if timeout_ms > grant.max_timeout_ms {
                    return Err(ToolError::TimeoutLimit);
                }
                if let Some(req_key) = &key {
                    if let Some((rid, r)) = state
                        .runs
                        .iter()
                        .find(|(_, r)| r.owner == owner && r.epoch == epoch && r.key == *req_key)
                    {
                        return if r.session == session
                            && r.target == target_id
                            && *r.command == command
                            && r.stdin.as_ref().map(|v| v.as_str()) == stdin.as_deref()
                            && *r.env == env
                            && r.timeout_ms == timeout_ms
                            && r.cwd.as_ref().map(|v| v.as_str()) == cwd.as_deref()
                        {
                            output::page(rid, r, None)
                        } else {
                            Err(ToolError::RequestConflict)
                        };
                    }
                }
                let key = key.unwrap_or_else(id);
                if !grant.targets.contains_key(&target_id) {
                    return Err(ToolError::TargetUnavailable);
                }
                if let Some(sid) = &session {
                    if state.sessions.get(sid).is_none_or(|s| s.state != "ready") {
                        return Err(ToolError::SessionNotReady);
                    }
                    if state
                        .runs
                        .values()
                        .any(|r| r.session.as_ref() == Some(sid) && r.finished_at.is_none())
                    {
                        return Err(ToolError::Busy);
                    }
                }
                if state
                    .runs
                    .values()
                    .filter(|r| r.owner == owner && r.finished_at.is_none())
                    .count()
                    >= usize::try_from(grant.limits.max_active_commands).unwrap_or(usize::MAX)
                {
                    return Err(ToolError::Busy);
                }
                let approval_mode = grant.approval_mode_for(&target_id);
                if approval_mode == ApprovalMode::Manual
                    && !self.manual_approval.load(Ordering::SeqCst)
                {
                    return Err(ToolError::ApprovalUnavailable);
                }
                let retained = grant.limits.retained_commands;
                if !state.admit_run(&owner, retained, self.limits().retained_commands) {
                    return Err(ToolError::Busy);
                }
                let rid = id();
                state.runs.insert(
                    rid.clone(),
                    Run {
                        created_unix_ms: unix_ms(),
                        started_unix_ms: None,
                        id: rid.clone(),
                        owner: owner.clone(),
                        epoch,
                        target: target_id,
                        session,
                        key,
                        command: Zeroizing::new(command),
                        stdin: stdin.map(Zeroizing::new),
                        env: Environment(env),
                        cwd: cwd.map(Zeroizing::new),
                        timeout_ms,
                        state: if approval_mode == ApprovalMode::Manual {
                            "awaiting_approval"
                        } else {
                            "queued"
                        },
                        error: None,
                        cancel: Arc::new(AtomicBool::new(false)),
                        approval_until: Instant::now() + Duration::from_secs(120),
                        finished_at: None,
                        started_at: None,
                        exit_code: None,
                        recording: None,
                        output: output::OutputBuffer::default(),
                        bytes: 0,
                        truncated: false,
                        worker: false,
                    },
                );
                drop(state);
                if approval_mode == ApprovalMode::Trusted {
                    if let Err(error) = self.start_run(&rid, true, ApprovalMode::Trusted) {
                        if let Some(run) = lock(&self.state)
                            .runs
                            .get_mut(&rid)
                            .filter(|run| run.finished_at.is_none())
                        {
                            finish(run, "failed", Some(error));
                        }
                        return Err(error);
                    }
                }
                self.request(
                    owner,
                    ToolRequest::GetCommand(unissh_mcp::contract::GetCommand {
                        run_id: rid,
                        output_cursor: None,
                        wait_ms: None,
                    }),
                )
            }
            ToolRequest::GetCommand(r) => {
                let run = state
                    .runs
                    .get(&r.run_id)
                    .filter(|r| r.owner == owner)
                    .ok_or(ToolError::OutcomeUnknown)?;
                output::page(&r.run_id, run, r.output_cursor.as_deref())
            }
            ToolRequest::CancelCommand(r) => {
                let run = state
                    .runs
                    .get_mut(&r.run_id)
                    .filter(|r| r.owner == owner)
                    .ok_or(ToolError::OutcomeUnknown)?;
                if run.finished_at.is_none() {
                    cancel(&run.cancel);
                    if matches!(run.state, "awaiting_approval" | "queued") {
                        finish(run, "cancelled", None);
                    } else {
                        run.state = "cancelling";
                    }
                }
                Ok(run_json(&r.run_id, run))
            }
        }
    }

    /// Native UI sees exact immutable command and resolved destination; MCP never approves.
    pub fn close_session(self: &Arc<Self>, id: &str) -> Result<Value> {
        let owner = lock(&self.state)
            .sessions
            .get(id)
            .map(|s| s.owner.clone())
            .ok_or(ToolError::SessionClosed)?;
        self.request(
            owner,
            ToolRequest::CloseSession(unissh_mcp::contract::CloseSession {
                session_id: id.into(),
            }),
        )
    }

    /// Cancels a run from the native UI on behalf of its owner; errors when the run is unknown.
    pub fn cancel_command(self: &Arc<Self>, id: &str) -> Result<Value> {
        let owner = lock(&self.state)
            .runs
            .get(id)
            .map(|r| r.owner.clone())
            .ok_or(ToolError::OutcomeUnknown)?;
        self.request(
            owner,
            ToolRequest::CancelCommand(unissh_mcp::contract::CancelCommand { run_id: id.into() }),
        )
    }

    /// Snapshot of saved consents, live grants, sessions and runs for the native review UI.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the guard must cover grants, sessions and runs so the review snapshot is one consistent state"
    )]
    pub fn review(&self) -> Value {
        self.sweep();
        let saved_access = self.saved_access_review();
        let state = lock(&self.state);
        let target_of = |owner: &str, target: &str| {
            state
                .grants
                .get(owner)
                .and_then(|g| g.targets.get(target))
                .map_or(Value::Null, |t| json!(&t.info))
        };
        let grants = state.grants.iter().map(|(owner, g)| {
            json!({
                "integration_id": owner,
                "label": g.label,
                "approval_mode": g.approval_mode,
                "target_approval_modes": &g.explicit_approval_modes,
                "vault_scopes": g.vault_scopes,
                "max_timeout_ms": g.max_timeout_ms,
                "limits": g.limits,
                "remaining_seconds": g.expires_unix.map(|until| until.saturating_sub(access::now_unix())),
                "targets": g.targets.values().map(|t| &t.info).collect::<Vec<_>>()
            })
        });
        let sessions = state.sessions.iter().map(|(id, s)| {
            let mut v = session_json(id, s);
            set_field(&mut v, "created_unix_ms", json!(s.created_unix_ms));
            set_field(&mut v, "connected_unix_ms", json!(s.connected_unix_ms));
            set_field(
                &mut v,
                "connected_elapsed_ms",
                json!(s
                    .connected_at
                    .filter(|_| s.state == "ready")
                    .map(|at| millis(at.elapsed()))),
            );
            set_field(&mut v, "integration_id", json!(s.owner));
            set_field(&mut v, "target", target_of(&s.owner, &s.target));
            set_field(
                &mut v,
                "idle_seconds",
                json!(Duration::from_secs(300)
                    .saturating_sub(s.idle.elapsed())
                    .as_secs()),
            );
            v
        });
        let runs = state.runs.iter().map(|(id, r)| {
            let mut v = native_run_json(id, r);
            set_field(&mut v, "integration_id", json!(r.owner));
            set_field(
                &mut v,
                "recording",
                r.recording.as_ref().map_or(Value::Null, |r| r.review()),
            );
            set_field(&mut v, "target", target_of(&r.owner, &r.target));
            if r.state == "awaiting_approval" {
                set_field(&mut v, "stdin", json!(r.stdin.as_ref().map(|s| s.as_str())));
                set_field(&mut v, "env", json!(&*r.env));
                set_field(&mut v, "cwd", json!(r.cwd.as_ref().map(|cwd| cwd.as_str())));
                set_field(&mut v, "command", json!(&*r.command));
                set_field(&mut v, "timeout_ms", json!(r.timeout_ms));
                set_field(
                    &mut v,
                    "approval_remaining_seconds",
                    json!(r
                        .approval_until
                        .saturating_duration_since(Instant::now())
                        .as_secs()),
                );
            }
            v
        });
        json!({
            "saved_access": saved_access,
            "grants": grants.collect::<Vec<_>>(),
            "sessions": sessions.collect::<Vec<_>>(),
            "runs": runs.collect::<Vec<_>>()
        })
    }

    /// Native-only search over full commands and target context, without
    /// copying command bodies or output into every desktop status poll.
    pub fn search_commands(&self, owner: &str, query: &str) -> Result<Vec<String>> {
        if query.chars().count() > 512 {
            return Err(ToolError::Busy);
        }
        self.sweep();
        let revision = self.executor.revision()?;
        let _admission = self
            .admission
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = lock(&self.state);
        let grant = state.grants.get(owner).ok_or(ToolError::GrantRequired)?;
        if grant.revision != revision || grant.until.is_some_and(|until| Instant::now() >= until) {
            return Err(ToolError::GrantExpired);
        }
        let query = query.to_lowercase();
        let terms: Vec<_> = query.split_whitespace().collect();
        Ok(state
            .runs
            .iter()
            .filter(|(_, run)| {
                if run.owner != owner || run.epoch != grant.epoch {
                    return false;
                }
                let Some(target) = grant.targets.get(&run.target) else {
                    return false;
                };
                let address = format!(
                    "{}@{}:{}",
                    target.info.user, target.info.host, target.info.port
                );
                let fields: [&str; 6] = [
                    &run.command,
                    run.cwd.as_ref().map_or("", |s| s.as_str()),
                    &target.info.label,
                    &target.info.host,
                    &target.info.user,
                    &address,
                ];
                let fields: Vec<_> = fields
                    .iter()
                    .map(|s| Zeroizing::new(s.to_lowercase()))
                    .collect();
                terms
                    .iter()
                    .all(|term| fields.iter().any(|field| field.contains(*term)))
            })
            .map(|(id, _)| id.clone())
            .collect())
    }

    /// Trusted desktop inspector. Reads the same bounded buffer as MCP without
    /// opening SSH or depending on optional persistent session recording.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the guard must cover the grant check and the run read atomically"
    )]
    pub fn inspect_command(
        &self,
        owner: &str,
        run_id: &str,
        cursor: Option<&str>,
    ) -> Result<Value> {
        self.sweep();
        let revision = self.executor.revision()?;
        let _admission = self
            .admission
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = lock(&self.state);
        let grant = state.grants.get(owner).ok_or(ToolError::GrantRequired)?;
        if grant.revision != revision || grant.until.is_some_and(|until| Instant::now() >= until) {
            return Err(ToolError::GrantExpired);
        }
        let run = state
            .runs
            .get(run_id)
            .filter(|r| r.owner == owner && r.epoch == grant.epoch)
            .ok_or(ToolError::OutcomeUnknown)?;
        let mut value = match output::page(run_id, run, cursor) {
            Ok(value) => value,
            Err(ToolError::OutputExpired) => {
                json!({"chunks":[],"next_cursor":"0","output_error":"output_expired"})
            }
            Err(e) => return Err(e),
        };
        let has_more = field(&value, "output_error").is_null()
            && run
                .output
                .has_more(field(&value, "next_cursor").as_str().unwrap_or("0"));
        set_field(&mut value, "has_more", json!(has_more));
        set_field(&mut value, "command", json!(&*run.command));
        set_field(
            &mut value,
            "cwd",
            json!(run.cwd.as_deref().map(String::as_str)),
        );
        set_field(
            &mut value,
            "stdin",
            json!(run.stdin.as_deref().map(String::as_str)),
        );
        set_field(&mut value, "env", json!(&*run.env));
        set_field(&mut value, "timeout_ms", json!(run.timeout_ms));
        set_field(&mut value, "state", json!(run.state));
        set_field(&mut value, "error", json!(run.error));
        set_field(&mut value, "run_id", json!(run_id));
        set_field(&mut value, "exit_code", json!(run.exit_code));
        Ok(value)
    }

    /// Records the user's decision on a run awaiting manual approval and starts it when
    /// allowed; errors when the approval has expired or the grant no longer covers it.
    pub fn approve(self: &Arc<Self>, run_id: &str, allowed: bool) -> Result<()> {
        self.start_run(run_id, allowed, ApprovalMode::Manual)
    }

    /// Native-only shortcut: approves the reviewed command and switches the
    /// integration's grant (or this host's override when per-host policies are
    /// configured) to `Trusted` so subsequent commands run without prompts.
    pub fn trust_and_approve(self: &Arc<Self>, run_id: &str) -> Result<()> {
        let (owner, epoch, target_id, target_key_opt) = {
            let state = lock(&self.state);
            let run = state.runs.get(run_id).ok_or(ToolError::ApprovalExpired)?;
            let owner = run.owner.clone();
            let epoch = run.epoch.clone();
            let target_id = run.target.clone();
            let key = state
                .grants
                .get(&owner)
                .and_then(|g| g.targets.get(&target_id))
                .map(|t| access::target_key(&t.info.vault_id, &t.info.profile_id));
            drop(state);
            (owner, epoch, target_id, key)
        };
        self.approve(run_id, true)?;
        self.promote_to_trusted(&owner, &epoch, Some(&target_id), target_key_opt.as_deref())?;
        log::info!("MCP grant promoted to trusted via approval: integration={owner}");
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "sequential authorize-connect-exec-publish steps; splitting hides the state machine"
    )]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "connection leases and the state guard must span the authorization and the run's publication"
    )]
    fn start_run(self: &Arc<Self>, run_id: &str, allowed: bool, mode: ApprovalMode) -> Result<()> {
        self.sweep();
        let mut state = lock(&self.state);
        let run = state.runs.get(run_id).ok_or(ToolError::ApprovalExpired)?;
        if run.state
            != if mode == ApprovalMode::Manual {
                "awaiting_approval"
            } else {
                "queued"
            }
            || cancelled(&run.cancel)
            || Instant::now() >= run.approval_until
        {
            return Err(ToolError::ApprovalExpired);
        }
        if !allowed {
            finish(
                state
                    .runs
                    .get_mut(run_id)
                    .ok_or(ToolError::ApprovalExpired)?,
                "denied",
                Some(ToolError::ApprovalDenied),
            );
            return Ok(());
        }
        let grant = state
            .grants
            .get(&run.owner)
            .filter(|g| g.epoch == run.epoch && g.until.is_none_or(|until| Instant::now() < until))
            .ok_or(ToolError::GrantExpired)?;
        if mode == ApprovalMode::Trusted
            && grant.approval_mode_for(&run.target) != ApprovalMode::Trusted
        {
            return Err(ToolError::ApprovalDenied);
        }
        let target = grant
            .targets
            .get(&run.target)
            .cloned()
            .ok_or(ToolError::TargetUnavailable)?;
        let runtime_deadline = Instant::now() + Duration::from_millis(run.timeout_ms.into());
        let deadline = grant
            .until
            .map_or(runtime_deadline, |until| until.min(runtime_deadline));
        let attribution = grant.label.clone();
        let connect_binding = ConnectBinding {
            access_guard: Some(access::live_access_guard(
                &run.owner,
                &target,
                grant.approval_mode_for(&run.target),
                grant.max_timeout_ms,
                grant.limits,
                grant.expires_unix,
                grant
                    .vault_trust_fingerprints
                    .get(&target.info.vault_id)
                    .cloned(),
            )),
            shared_deadline: None,
        };
        let (connection, slot) = if let Some(sid) = &run.session {
            let s = state
                .sessions
                .get(sid)
                .filter(|s| s.state == "ready" && !cancelled(&s.cancel))
                .ok_or(ToolError::SessionClosed)?;
            (
                Some(s.connection.clone().ok_or(ToolError::SessionNotReady)?),
                None,
            )
        } else {
            (
                None,
                Some((
                    self.slots.try_acquire().ok_or(ToolError::Busy)?,
                    grant.slots.try_acquire().ok_or(ToolError::Busy)?,
                )),
            )
        };
        log::info!(
            "MCP run authorized: integration_id={}, target_id={}, run_id={run_id}, approval_mode={mode:?}",
            run.owner,
            run.target
        );
        let original_command = run.command.clone();
        let cwd = run.cwd.clone();
        let stdin = run.stdin.clone();
        let env = run.env.clone();
        let stop = run.cancel.clone();
        let command = working_directory::with_env(
            &run.command,
            run.cwd.as_ref().map(|cwd| cwd.as_str()),
            &run.env,
        );
        let rid = run_id.to_owned();
        let run = state
            .runs
            .get_mut(run_id)
            .ok_or(ToolError::ApprovalExpired)?;
        run.state = if connection.is_none() {
            "connecting"
        } else {
            "running"
        };
        run.started_at = Some(Instant::now());
        run.started_unix_ms = Some(unix_ms());
        run.worker = true;
        let broker = self.clone();
        std::thread::spawn(move || {
            // Core state must never be acquired while holding broker state:
            // an exec callback may be waiting to publish output to the broker.
            let recording = match broker.executor.record(
                &target,
                &rid,
                &attribution,
                &original_command,
                cwd.as_ref().map(|cwd| cwd.as_str()),
                stdin.as_ref().map(|s| s.as_str()),
                &env,
            ) {
                Ok(recording) => recording,
                Err(error) => {
                    if let Some(run) = lock(&broker.state).runs.get_mut(&rid) {
                        finish(run, "failed", Some(error));
                        run.worker = false;
                    }
                    return;
                }
            };
            if recording.is_some() {
                broker.recorded.store(true, Ordering::SeqCst);
            }
            if let Some(run) = lock(&broker.state).runs.get_mut(&rid) {
                run.recording = recording.clone();
            }
            let implicit = connection.is_none();
            let connection = match (connection, slot) {
                (Some(c), _) => Ok(c),
                (None, Some((slot, owner_slot))) => broker
                    .connect(
                        &target,
                        stop.clone(),
                        Some(deadline),
                        &attribution,
                        connect_binding,
                    )
                    .map(|c| {
                        Arc::new(LiveConnection {
                            inner: c,
                            _slot: slot,
                            _owner_slot: owner_slot,
                        })
                    }),
                // A one-shot run always reserves its slots above; without them there
                // is nothing to connect with.
                (None, None) => Err(ToolError::OutcomeUnknown),
            };
            let result = (|| -> Result<()> {
                let c = connection.as_ref().map_err(|e| *e)?;
                // Revocation's cancel flag precedes cleanup. Core adds a final gate
                // under its state lock, including target revision and connection lease.
                if cancelled(&stop) || Instant::now() >= deadline {
                    return Err(ToolError::GrantExpired);
                }
                let admission = broker
                    .admission
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if cancelled(&stop) || Instant::now() >= deadline {
                    return Err(ToolError::GrantExpired);
                }
                if let Some(run) = lock(&broker.state).runs.get_mut(&rid) {
                    run.state = "running";
                }
                let handle = c.inner.exec(
                    &command,
                    stdin.as_ref().map(|s| s.as_str()),
                    Arc::new(RunSink {
                        recording: recording.clone(),
                        broker: Arc::downgrade(&broker),
                        run: rid.clone(),
                    }),
                    stop.clone(),
                    deadline,
                )?;
                drop(admission);
                loop {
                    if cancelled(&stop) || Instant::now() >= deadline || !c.inner.valid() {
                        handle.close();
                        return Err(ToolError::OutcomeUnknown);
                    }
                    if lock(&broker.state)
                        .runs
                        .get(&rid)
                        .is_none_or(|r| r.finished_at.is_some())
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(())
            })();
            if implicit {
                if let Ok(c) = &connection {
                    c.inner.close();
                }
            }
            let mut state = lock(&broker.state);
            let mut outcome = if cancelled(&stop) {
                "cancelled"
            } else {
                "failed"
            };
            if let Some(run) = state.runs.get_mut(&rid) {
                if run.finished_at.is_none() {
                    finish(
                        run,
                        if cancelled(&stop) && (connection.is_ok() || run.state == "cancelling") {
                            "cancelled"
                        } else {
                            "failed"
                        },
                        result.err().or(Some(ToolError::OutcomeUnknown)),
                    );
                }
                outcome = run.state;
                run.worker = false;
                if let Some(sid) = run.session.clone() {
                    if let Some(s) = state.sessions.get_mut(&sid) {
                        s.idle = Instant::now();
                    }
                }
            }
            drop(state);
            if let Some(recording) = recording {
                recording.finish(outcome);
            }
        });
        Ok(())
    }
}

/// What an MCP call with `wait_ms` keeps polling for after the first answer.
enum Wait {
    Session,
    Run,
    Output(unissh_mcp::contract::GetCommand),
}

impl Backend for Broker {
    #[expect(
        clippy::map_err_ignore,
        reason = "ToolError is the fixed MCP wire error set and carries no source by design"
    )]
    fn call(&self, integration: IntegrationId, request: ToolRequest) -> BackendResult<'_> {
        let broker = self.weak.upgrade();
        Box::pin(async move {
            let broker = broker.ok_or(ToolError::GrantExpired)?;
            let (wait, ms) = match &request {
                ToolRequest::OpenSession(r) => (
                    Some(Wait::Session),
                    Some(r.wait_ms.unwrap_or(DEFAULT_WAIT_MS)),
                ),
                ToolRequest::RunCommand(RunCommand::Existing(r)) => {
                    (Some(Wait::Run), Some(r.wait_ms.unwrap_or(DEFAULT_WAIT_MS)))
                }
                ToolRequest::RunCommand(RunCommand::OneShot(r)) => {
                    (Some(Wait::Run), Some(r.wait_ms.unwrap_or(DEFAULT_WAIT_MS)))
                }
                ToolRequest::GetCommand(r) => (Some(Wait::Output(r.clone())), r.wait_ms),
                ToolRequest::GetAccessStatus(_)
                | ToolRequest::ListCommands(_)
                | ToolRequest::ListTargets(_)
                | ToolRequest::ListSessions(_)
                | ToolRequest::CloseSession(_)
                | ToolRequest::CancelCommand(_) => (None, None),
            };
            let until = tokio::time::Instant::now() + Duration::from_millis(ms.unwrap_or(0).into());
            let call_broker = broker.clone();
            let owner = integration.0;
            let call_owner = owner.clone();
            let first =
                tokio::task::spawn_blocking(move || call_broker.request(call_owner, request))
                    .await
                    .map_err(|_| ToolError::OutcomeUnknown)??;
            let Some(wait) = wait.filter(|_| ms.unwrap_or(0) > 0) else {
                return Ok(first);
            };
            let done = |result: &Value| {
                matches!(
                    field(result, "state").as_str(),
                    Some("completed" | "failed" | "cancelled" | "denied")
                )
            };
            match &wait {
                Wait::Session if field(&first, "state") != "connecting" => return Ok(first),
                Wait::Run if field(&first, "state") == "awaiting_approval" || done(&first) => {
                    return Ok(first)
                }
                Wait::Output(_)
                    if field(&first, "chunks")
                        .as_array()
                        .is_some_and(|c| !c.is_empty())
                        || done(&first) =>
                {
                    return Ok(first)
                }
                Wait::Session | Wait::Run | Wait::Output(_) => {}
            }
            loop {
                tokio::time::sleep_until(
                    until.min(tokio::time::Instant::now() + Duration::from_millis(20)),
                )
                .await;
                let b = broker.clone();
                let o = owner.clone();
                let poll = match &wait {
                    Wait::Session => ToolRequest::ListSessions(unissh_mcp::contract::ListRequest {
                        cursor: None,
                    }),
                    Wait::Run => ToolRequest::GetCommand(unissh_mcp::contract::GetCommand {
                        run_id: field(&first, "run_id")
                            .as_str()
                            .ok_or(ToolError::OutcomeUnknown)?
                            .into(),
                        output_cursor: None,
                        wait_ms: None,
                    }),
                    Wait::Output(poll) => ToolRequest::GetCommand(poll.clone()),
                };
                let mut result = tokio::task::spawn_blocking(move || b.request(o, poll))
                    .await
                    .map_err(|_| ToolError::OutcomeUnknown)??;
                let ready = match &wait {
                    Wait::Session => {
                        result = field(&result, "sessions")
                            .as_array()
                            .and_then(|sessions| {
                                sessions
                                    .iter()
                                    .find(|s| field(s, "session_id") == field(&first, "session_id"))
                            })
                            .cloned()
                            .ok_or(ToolError::SessionClosed)?;
                        field(&result, "state") != "connecting"
                    }
                    Wait::Run => done(&result),
                    Wait::Output(_) => result != first,
                };
                if ready || tokio::time::Instant::now() >= until {
                    return Ok(result);
                }
            }
        })
    }
}

fn finish(run: &mut Run, state: &'static str, error: Option<ToolError>) {
    log::info!(
        "MCP run finished: run_id={}, outcome={}, retained_bytes={}, truncated={}",
        run.id,
        state,
        run.bytes,
        run.truncated
    );
    run.state = state;
    run.error = error;
    run.output.flush();
    run.finished_at = Some(Instant::now());
}
fn unix_ms() -> u64 {
    millis(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
    )
}
fn native_run_json(id: &str, run: &Run) -> Value {
    let mut value = run_json(id, run);
    set_field(
        &mut value,
        "command_preview",
        json!(run.command.chars().take(256).collect::<String>()),
    );
    set_field(
        &mut value,
        "cwd",
        json!(run.cwd.as_deref().map(String::as_str)),
    );
    set_field(&mut value, "created_unix_ms", json!(run.created_unix_ms));
    set_field(&mut value, "started_unix_ms", json!(run.started_unix_ms));
    set_field(
        &mut value,
        "elapsed_ms",
        json!(run.started_at.map(|at| millis(
            run.finished_at
                .unwrap_or_else(Instant::now)
                .saturating_duration_since(at)
        ))),
    );
    set_field(&mut value, "exit_code", json!(run.exit_code));
    value
}
fn session_json(id: &str, s: &Session) -> Value {
    json!({"session_id":id,"target_id":s.target,"state":s.state,"error":s.error,"expires_at":s.expires_at})
}
fn run_json(id: &str, r: &Run) -> Value {
    json!({"run_id":id,"session_id":r.session,"target_id":r.target,"state":r.state,"error":r.error})
}

struct RunSink {
    recording: Option<Arc<dyn Recording>>,
    broker: Weak<Broker>,
    run: String,
}
impl Output for RunSink {
    fn data(&self, stderr: bool, bytes: Vec<u8>) {
        if let Some(recording) = &self.recording {
            recording.data(stderr, &bytes);
        }
        let Some(b) = self.broker.upgrade() else {
            return;
        };
        let total = b.limits().output_total_bytes;
        let mut state = lock(&b.state);
        let Some(wanted) = state
            .runs
            .get(&self.run)
            .filter(|r| !cancelled(&r.cancel) && r.finished_at.is_none())
            .and_then(|r| {
                state
                    .grants
                    .get(&r.owner)
                    .filter(|g| {
                        g.epoch == r.epoch && g.until.is_none_or(|until| Instant::now() < until)
                    })
                    .map(|g| {
                        usize::try_from(g.limits.output_per_run_bytes)
                            .unwrap_or(usize::MAX)
                            .saturating_sub(r.bytes)
                            .min(bytes.len())
                    })
            })
        else {
            return;
        };
        let owner = state
            .runs
            .get(&self.run)
            .map(|r| r.owner.clone())
            .unwrap_or_default();
        let remaining = state.output_room(&owner, wanted, total);
        let Some(run) = state
            .runs
            .get_mut(&self.run)
            .filter(|r| !cancelled(&r.cancel) && r.finished_at.is_none())
        else {
            return;
        };
        let kept = wanted.min(remaining);
        let Some(kept_bytes) = bytes.get(..kept) else {
            return;
        };
        let saved = run.output.push(stderr, kept_bytes);
        run.bytes += saved;
        run.truncated |= saved < bytes.len();
        state.retained_bytes += saved;
    }
    fn exited(&self, code: Option<u32>) {
        if let Some(recording) = &self.recording {
            recording.exited(code);
        }
        let Some(b) = self.broker.upgrade() else {
            return;
        };
        let mut state = lock(&b.state);
        if let Some(r) = state
            .runs
            .get_mut(&self.run)
            .filter(|r| !cancelled(&r.cancel) && r.finished_at.is_none())
        {
            r.exit_code = code;
            finish(
                r,
                if code.is_some() {
                    "completed"
                } else {
                    "failed"
                },
                if code.is_some() {
                    None
                } else {
                    Some(ToolError::OutcomeUnknown)
                },
            );
        }
    }
}

/// BTreeMap keys cannot be mutated in place; wipe every secret value before drop.
#[derive(Clone)]
struct Environment(BTreeMap<String, String>);
impl std::ops::Deref for Environment {
    type Target = BTreeMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Environment {
    fn zeroize(&mut self) {
        for value in self.0.values_mut() {
            zeroize::Zeroize::zeroize(value);
        }
        self.0.clear();
    }
}
impl Drop for Environment {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod deadlines {
    use super::*;
    struct ExecutorFixture;
    impl Executor for ExecutorFixture {
        fn revision(&self) -> Result<[u64; 2]> {
            Ok([1, 0])
        }
        fn resolve(&self, v: &str, p: &str) -> Result<Target> {
            Ok(Target {
                info: TargetInfo {
                    vault_id: v.into(),
                    profile_id: p.into(),
                    vault: "Test vault".into(),
                    groups: vec![],
                    tags: vec![],
                    label: "fixture".into(),
                    host: "localhost".into(),
                    port: 22,
                    user: "fixture".into(),
                },
                revision: [1, 0],
                fingerprint: Vec::new(),
                payload: Arc::new(()),
            })
        }
        fn connect(
            &self,
            _: &Target,
            _: Cancel,
            _: Option<Instant>,
            _: &str,
        ) -> Result<Arc<dyn Connection>> {
            Err(ToolError::TargetUnavailable)
        }
    }
    fn pending() -> (Arc<Broker>, String) {
        let b = Broker::new(Arc::new(ExecutorFixture));
        b.grant("a", "a".into(), vec![("v".into(), "p".into())], 30)
            .unwrap();
        let target = lock(&b.state).grants["a"]
            .targets
            .keys()
            .next()
            .unwrap()
            .clone();
        let request = unissh_mcp::contract::parse(
            "run_command",
            json!({"session_id":null,"target_id":target,"command":"true","request_key":"k"})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        let run = b.request("a".into(), request).unwrap()["run_id"]
            .as_str()
            .unwrap()
            .to_owned();
        (b, run)
    }
    #[test]
    fn native_approval_deadline_cannot_be_extended_by_polling() {
        let (b, rid) = pending();
        lock(&b.state).runs.get_mut(&rid).unwrap().approval_until =
            Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(b.approve(&rid, true), Err(ToolError::ApprovalExpired));
        assert_eq!(b.review()["runs"][0]["state"], "denied");
    }
    #[test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the guard deliberately spans both mutations of the run"
    )]
    fn output_survives_elapsed_time_and_preserves_cursors_until_revocation() {
        let (b, rid) = pending();
        let sink = RunSink {
            recording: None,
            broker: Arc::downgrade(&b),
            run: rid.clone(),
        };
        sink.data(false, b"retained output".to_vec());
        {
            let mut state = lock(&b.state);
            let run = state.runs.get_mut(&rid).unwrap();
            finish(run, "failed", Some(ToolError::OutcomeUnknown));
            run.finished_at = Some(
                Instant::now()
                    .checked_sub(Duration::from_secs(24 * 3600))
                    .unwrap(),
            );
        }
        let details = b.inspect_command("a", &rid, None).unwrap();
        assert_eq!(details["error"], "outcome_unknown");
        assert_eq!(details["chunks"][0]["data"], "retained output");
        assert!(details["output_error"].is_null());
        let cursor = details["next_cursor"].as_str();
        sink.data(false, b"late callback".to_vec());
        assert_eq!(
            b.inspect_command("a", &rid, cursor).unwrap()["chunks"],
            json!([])
        );
        assert_eq!(lock(&b.state).retained_bytes, 15);
        b.revoke(Some("a"));
        assert_eq!(lock(&b.state).retained_bytes, 0);
        assert_eq!(
            b.inspect_command("a", &rid, None),
            Err(ToolError::GrantRequired)
        );
    }
    #[test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the guard deliberately spans the whole eviction scenario"
    )]
    fn a_finished_run_stays_until_its_worker_has_sealed_the_recording() {
        let (b, rid) = pending();
        let mut state = lock(&b.state);
        let run = state.runs.get_mut(&rid).unwrap();
        finish(run, "completed", None);
        run.worker = true;
        assert!(!state.admit_run("a", 1, 256));
        assert!(state.runs.contains_key(&rid));
        state.runs.get_mut(&rid).unwrap().worker = false;
        assert!(state.admit_run("a", 1, 256));
        assert!(state.runs.is_empty());
    }
    #[test]
    fn expired_lease_drops_output_before_housekeeping_runs() {
        let (b, rid) = pending();
        lock(&b.state).grants.get_mut("a").unwrap().until =
            Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
        RunSink {
            recording: None,
            broker: Arc::downgrade(&b),
            run: rid.clone(),
        }
        .data(false, vec![1, 2, 3]);
        assert_eq!(lock(&b.state).retained_bytes, 0);
        assert_eq!(b.approve(&rid, true), Err(ToolError::ApprovalExpired));
        assert!(b.review()["grants"].as_array().unwrap().is_empty());
    }
    #[test]
    fn stale_expiry_work_cannot_revoke_replaced_or_currently_valid_grants() {
        let b = Broker::new(Arc::new(ExecutorFixture));
        b.grant("a", "old".into(), vec![("v".into(), "p".into())], 30)
            .unwrap();
        let old_epoch = lock(&b.state).grants["a"].epoch.clone();
        b.grant(
            "a",
            "replacement".into(),
            vec![("v".into(), "p".into())],
            None,
        )
        .unwrap();
        b.revoke_expired("a", &old_epoch);
        let current = lock(&b.state).grants["a"].epoch.clone();
        // Also handle a stale revision read followed by a snapshot of the new grant.
        b.revoke_expired("a", &current);
        assert_eq!(b.review()["grants"][0]["label"], "replacement");
        // Genuine expiration is still enforced by that same admission path.
        lock(&b.state).grants.get_mut("a").unwrap().until =
            Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
        b.revoke_expired("a", &current);
        assert!(b.review()["grants"].as_array().unwrap().is_empty());
    }
}
