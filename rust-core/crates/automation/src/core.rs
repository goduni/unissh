//! Adapter to the existing Core. Credentials and signing stay below this boundary.
use super::*;
use unissh_ffi::{
    automation::{ConnectionPolicy, ManagedConnection, ManagedExec},
    AuthPrompter, CancelToken, Core, ExecObserver, FfiError,
};

/// Creates the native authentication prompter used while a broker connection is opened.
pub trait PromptFactory: Send + Sync {
    /// Returns a prompter attributed to `attribution` that gives up when `cancel` is
    /// set or `deadline` passes.
    fn for_connection(
        &self,
        attribution: &str,
        cancel: Cancel,
        deadline: Instant,
    ) -> Arc<dyn AuthPrompter>;
    /// Whether anyone can answer these prompts. A host that asks for an answer
    /// (a typed password, a one-time code) when nobody can give one fails with
    /// `approval_unavailable` rather than as an unavailable target.
    fn can_ask(&self) -> bool {
        true
    }
}

/// A connection's prompter that notes whether the host asked anything.
struct Noting {
    inner: Arc<dyn AuthPrompter>,
    asked: AtomicBool,
}
impl AuthPrompter for Noting {
    fn prompt(&self, request: unissh_ffi::AuthPromptRequest) -> Option<Vec<String>> {
        self.asked.store(true, Ordering::SeqCst);
        self.inner.prompt(request)
    }
}

/// [`Executor`] backed by the application's [`Core`].
pub struct CoreExecutor {
    /// The application's core facade.
    pub core: Arc<Core>,
    /// Source of native authentication prompts for broker connections.
    pub prompts: Arc<dyn PromptFactory>,
}
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "every other core failure deliberately collapses to TargetUnavailable; raw core errors never cross the MCP boundary"
)]
fn error(e: FfiError) -> ToolError {
    match e {
        FfiError::Locked => ToolError::Locked,
        FfiError::HostUntrusted => ToolError::HostUntrusted,
        FfiError::HostKeyMismatch { .. } => ToolError::HostChanged,
        _ => ToolError::TargetUnavailable,
    }
}
#[expect(
    clippy::map_err_ignore,
    reason = "ToolError is the fixed MCP wire error set and carries no source by design"
)]
impl Executor for CoreExecutor {
    fn load_access(&self) -> Result<Vec<SavedAccess>> {
        self.core
            .automation_access_load()
            .map_err(error)?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| ToolError::TargetUnavailable))
            .transpose()
            .map(Option::unwrap_or_default)
    }
    fn save_access(&self, access: &[SavedAccess]) -> Result<()> {
        let bytes = serde_json::to_vec(access).map_err(|_| ToolError::TargetUnavailable)?;
        self.core.automation_access_save(&bytes).map_err(error)
    }
    fn access_fingerprint(&self) -> Result<Vec<u8>> {
        self.core.automation_access_fingerprint().map_err(error)
    }
    fn list_vault_targets(&self, vault_id: &str) -> Result<Vec<String>> {
        let profiles = self
            .core
            .list_connections(vault_id.to_owned())
            .map_err(error)?;
        Ok(profiles.into_iter().map(|p| p.profile_id).collect())
    }
    fn vault_trust_fingerprint(&self, vault_id: &str) -> Result<Vec<u8>> {
        self.core
            .automation_vault_trust_fingerprint(vault_id)
            .map_err(error)
    }
    fn record(
        &self,
        target: &Target,
        run_id: &str,
        application: &str,
        command: &str,
        cwd: Option<&str>,
        stdin: Option<&str>,
        env: &BTreeMap<String, String>,
    ) -> Result<Option<Arc<dyn Recording>>> {
        let target = target
            .payload
            .downcast_ref::<unissh_ffi::automation::Target>()
            .ok_or(ToolError::TargetUnavailable)?;
        self.core
            .automation_recording_with_input(target, run_id, application, command, cwd, stdin, env)
            .map(|r| r.map(|r| -> Arc<dyn Recording> { r }))
            .map_err(error)
    }
    fn revision(&self) -> Result<[u64; 2]> {
        self.core.automation_revision().map_err(error)
    }
    fn resolve(&self, vault: &str, profile: &str) -> Result<Target> {
        let t = self
            .core
            .automation_target(vault.into(), profile.into())
            .map_err(error)?;
        Ok(Target {
            info: TargetInfo {
                vault_id: t.vault_id.clone(),
                profile_id: t.profile_id.clone(),
                vault: t.vault.clone(),
                groups: t.groups.clone(),
                tags: t.tags.clone(),
                label: t.label.clone(),
                host: t.host.clone(),
                port: t.port,
                user: t.user.clone(),
            },
            revision: t.revision,
            fingerprint: t.fingerprint.clone(),
            payload: Arc::new(t),
        })
    }
    fn connect(
        &self,
        target: &Target,
        cancel: Cancel,
        deadline: Option<Instant>,
        attribution: &str,
    ) -> Result<Arc<dyn Connection>> {
        self.connect_bound(
            target,
            cancel,
            deadline,
            attribution,
            ConnectBinding::default(),
        )
    }
    fn connect_bound(
        &self,
        target: &Target,
        cancel: Cancel,
        deadline: Option<Instant>,
        attribution: &str,
        binding: ConnectBinding,
    ) -> Result<Arc<dyn Connection>> {
        let target = target
            .payload
            .downcast_ref::<unissh_ffi::automation::Target>()
            .ok_or(ToolError::TargetUnavailable)?;
        let prompt = Arc::new(Noting {
            inner: self.prompts.for_connection(
                attribution,
                cancel.clone(),
                deadline.map_or_else(
                    || Instant::now() + Duration::from_secs(330),
                    |until| until.min(Instant::now() + Duration::from_secs(330)),
                ),
            ),
            asked: AtomicBool::new(false),
        });
        let prompter: Arc<dyn AuthPrompter> = prompt.clone();
        let mut target_binding = target.connection_binding();
        if let Some(guard) = binding.access_guard {
            target_binding = target_binding.with_access_guard(guard);
        }
        if let Some(shared_deadline) = binding.shared_deadline {
            target_binding = target_binding.with_shared_deadline(shared_deadline);
        }
        self.core
            .automation_connect(
                target,
                ConnectionPolicy {
                    revision: target.revision,
                    cancel: CancelToken::from_shared(cancel),
                    deadline,
                    target_binding: Some(target_binding),
                },
                Some(prompter),
            )
            .map(|c| -> Arc<dyn Connection> { Arc::new(CoreConnection(c)) })
            .map_err(|e| {
                if prompt.asked.load(Ordering::SeqCst) && !self.prompts.can_ask() {
                    ToolError::ApprovalUnavailable
                } else {
                    error(e)
                }
            })
    }
}
struct CoreConnection(Arc<ManagedConnection>);
#[expect(
    clippy::map_err_ignore,
    reason = "ToolError is the fixed MCP wire error set and carries no source by design"
)]
impl Connection for CoreConnection {
    fn exec(
        &self,
        command: &str,
        stdin: Option<&str>,
        sink: Arc<dyn Output>,
        cancel: Cancel,
        deadline: Instant,
    ) -> Result<Arc<dyn Command>> {
        self.0
            .exec_with_input(
                command,
                stdin,
                Arc::new(Sink(sink)),
                CancelToken::from_shared(cancel),
                deadline,
            )
            .map(|c| -> Arc<dyn Command> { Arc::new(CoreCommand(c)) })
            .map_err(|_| ToolError::OutcomeUnknown)
    }
    fn valid(&self) -> bool {
        self.0.is_valid()
    }
    fn close(&self) {
        self.0.close();
    }
}
struct CoreCommand(Arc<ManagedExec>);
impl Command for CoreCommand {
    fn close(&self) {
        self.0.close();
    }
}
struct Sink(Arc<dyn Output>);
impl ExecObserver for Sink {
    fn on_stdout(&self, data: Vec<u8>) {
        self.0.data(false, data);
    }
    fn on_stderr(&self, data: Vec<u8>) {
        self.0.data(true, data);
    }
    fn on_exit(&self, code: i32) {
        self.0.exited(u32::try_from(code).ok());
    }
}

impl Recording for unissh_ffi::automation_recording::CommandRecording {
    fn data(&self, stderr: bool, bytes: &[u8]) {
        self.data(stderr, bytes);
    }
    fn exited(&self, code: Option<u32>) {
        self.exited(code);
    }
    fn finish(&self, outcome: &str) {
        self.finish(outcome);
    }
    fn review(&self) -> Value {
        json!({"vault_id": self.vault_id, "recording_id": self.recording_id, "status": self.status()})
    }
}
