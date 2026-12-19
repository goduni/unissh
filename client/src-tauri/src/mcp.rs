//! Trusted desktop control plane. None of these commands is an MCP tool.
use crate::{
    error::{ApiError, ApiResult},
    observers::AppPrompter,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::{atomic::Ordering, Arc, Mutex},
    time::Instant,
};
use tauri::{Manager, State};
use unissh_automation::{
    core::{CoreExecutor, PromptFactory},
    load_limits, save_limits, ApprovalMode, Broker, BrokerLimits, Cancel, GrantLimits,
    GrantOptions, VaultScope,
};
use unissh_ffi::{AuthPromptRequest, AuthPrompter, Core};
use unissh_mcp::{credentials::Credentials, CancellationToken, LocalServer};

struct Prompts(Arc<AppPrompter>);
struct AttributedPrompt {
    inner: Arc<AppPrompter>,
    label: String,
    cancel: Cancel,
    deadline: Instant,
}
impl PromptFactory for Prompts {
    fn for_connection(
        &self,
        label: &str,
        cancel: Cancel,
        deadline: Instant,
    ) -> Arc<dyn AuthPrompter> {
        Arc::new(AttributedPrompt {
            inner: self.0.clone(),
            label: label.into(),
            cancel,
            deadline,
        })
    }
}
impl AuthPrompter for AttributedPrompt {
    fn prompt(&self, mut request: AuthPromptRequest) -> Option<Vec<String>> {
        request.name = format!("MCP · {} · {}", self.label, request.name);
        self.inner.prompt_until(
            request,
            || self.cancel.load(Ordering::SeqCst),
            self.deadline,
        )
    }
}
struct Running {
    stop: CancellationToken,
    task: tauri::async_runtime::JoinHandle<()>,
    port: u16,
}
pub struct Controller {
    pub broker: Arc<Broker>,
    core: Arc<Core>,
    credentials: Option<Arc<Credentials>>,
    limits_path: PathBuf,
    running: tokio::sync::Mutex<Option<Running>>,
    error: Mutex<Option<&'static str>>,
}
impl Controller {
    pub fn new(core: Arc<Core>, prompts: Arc<AppPrompter>, path: PathBuf) -> Arc<Self> {
        // Kept beside `mcp.json`, outside its versioned credential format, so
        // that file stays readable by releases without configurable limits.
        let limits_path = path.with_file_name("mcp-limits.json");
        let credentials = Credentials::load(path).ok().map(Arc::new);
        let error = credentials.is_none().then_some("configuration_invalid");
        let broker = Broker::new(Arc::new(CoreExecutor {
            core: core.clone(),
            prompts: Arc::new(Prompts(prompts)),
        }));
        broker.suspend();
        if let Some(limits) = load_limits(&limits_path) {
            if broker.set_limits(limits).is_err() {
                log::warn!("mcp: saved limits are out of range; using the defaults");
            }
        }
        Arc::new(Self {
            broker,
            core,
            credentials,
            limits_path,
            running: tokio::sync::Mutex::new(None),
            error: Mutex::new(error),
        })
    }
    fn credentials(&self) -> ApiResult<Arc<Credentials>> {
        self.credentials.clone().ok_or_else(|| {
            ApiError::other("Local MCP configuration is invalid; access is disabled.")
        })
    }
    pub fn resume(self: &Arc<Self>) {
        let Some(store) = &self.credentials else {
            return;
        };
        let (enabled, port) = store.settings();
        if enabled {
            let this = self.clone();
            tauri::async_runtime::spawn(async move {
                // Nothing awaits this boot-time resume; the failure is already
                // recorded in `error` for mcp_status, and logged here.
                if let Err(e) = this.enable(true, port).await {
                    log::warn!("mcp: resuming the local server failed: {e:?}");
                }
            });
        }
    }
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the `running` guard serialises the whole stop/bind/start sequence against concurrent enable calls"
    )]
    async fn enable(self: &Arc<Self>, enabled: bool, port: u16) -> ApiResult<()> {
        let mut running = self.running.lock().await;
        let broker = self.broker.clone();
        tauri::async_runtime::spawn_blocking(move || broker.suspend()).await?;
        let resume_epoch = self.broker.lifecycle_epoch();
        if let Some(mut old) = running.take() {
            old.stop.cancel();
            if tokio::time::timeout(std::time::Duration::from_secs(2), &mut old.task)
                .await
                .is_err()
            {
                old.task.abort();
                // Awaited only to know it is gone; after abort() an error
                // (cancelled) is the expected outcome.
                if let Err(e) = old.task.await {
                    log::debug!("mcp: stopped listener task ended with: {e}");
                }
            }
        }
        let store = self.credentials()?;
        if !enabled {
            store
                .set_enabled(false, port)
                .map_err(|e| ApiError::other(format!("Cannot save MCP settings: {e}")))?;
            *self.error_slot()? = None;
            return Ok(());
        }
        let server = match LocalServer::bind(port, store.clone(), self.broker.clone()).await {
            Ok(server) => server,
            Err(e) => {
                log::warn!("mcp: binding port {port} failed: {e}");
                *self.error_slot()? = Some("port_unavailable");
                return Err(ApiError::other(
                    "MCP port is unavailable. Choose another local port.",
                ));
            }
        };
        let port = server
            .local_addr()
            .map_err(|e| ApiError::other(format!("MCP listener failed: {e}")))?
            .port();
        store
            .set_enabled(true, port)
            .map_err(|e| ApiError::other(format!("Cannot save MCP settings: {e}")))?;
        let stop = CancellationToken::new();
        let token = stop.clone();
        let weak = Arc::downgrade(self);
        let task = tauri::async_runtime::spawn(async move {
            if server.serve(token).await.is_err() {
                if let Some(this) = weak.upgrade() {
                    // A background task cannot return the error; the slot holds
                    // only a status tag, so recovering a poisoned lock is safe.
                    *this
                        .error
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some("listener_failed");
                    this.broker.suspend();
                }
            }
        });
        *running = Some(Running { stop, task, port });
        // Served only over an open vault, like `resume_access`: at boot the
        // vault is still locked, and the first unlock resumes the broker. A
        // lock that lands after this check has revoked since `resume_epoch`
        // was read, or will once the core is locked (`commands::lock` revokes
        // on both sides of it), so the resume below never outlives it.
        let core = self.core.clone();
        let unlocked = tauri::async_runtime::spawn_blocking(move || core.is_unlocked())
            .await
            .unwrap_or(false);
        if unlocked && !crate::system_lock::is_screen_locked() {
            self.broker.resume_if_current(resume_epoch);
        }
        *self.error_slot()? = None;
        Ok(())
    }
    /// The status-tag slot, with a poisoned lock surfaced as an error to the UI.
    fn error_slot(&self) -> ApiResult<std::sync::MutexGuard<'_, Option<&'static str>>> {
        self.error.lock().map_err(|e| {
            ApiError::other(format!(
                "internal error: MCP status is unavailable ({e}); restart UniSSH"
            ))
        })
    }
    /// Called natively before screen lock/suspend/exit, independent of the webview.
    pub fn revoke(&self) {
        self.broker.suspend();
    }
    async fn status(self: &Arc<Self>) -> ApiResult<Value> {
        let running = self.running.lock().await;
        let port = running
            .as_ref()
            .map(|r| r.port)
            .or_else(|| self.credentials.as_ref().map(|c| c.settings().1))
            .unwrap_or(0);
        let online = running
            .as_ref()
            .is_some_and(|r| !r.task.inner().is_finished());
        drop(running);
        let integrations = self
            .credentials
            .as_ref()
            .map(|c| c.list())
            .unwrap_or_default();
        let error = *self.error_slot()?;
        let broker = self.broker.clone();
        let review = tauri::async_runtime::spawn_blocking(move || broker.review()).await?;
        Ok(
            json!({"enabled":online,"port":port,"endpoint":format!("http://127.0.0.1:{port}/mcp"),"error":error,"integrations":integrations,"activity":review}),
        )
    }
}

pub fn revoke(app: &tauri::AppHandle) {
    if let Some(controller) = app.try_state::<Arc<Controller>>() {
        controller.revoke();
    }
}

pub fn resume_access(app: &tauri::AppHandle) {
    if let Some(controller) = app.try_state::<Arc<Controller>>() {
        let controller = controller.inner().clone();
        let epoch = controller.broker.lifecycle_epoch();
        tauri::async_runtime::spawn(async move {
            // Only over an open vault: this is also called on a screen unlock
            // and a wake, where the vault may well still be locked.
            let core = controller.core.clone();
            let unlocked = tauri::async_runtime::spawn_blocking(move || core.is_unlocked())
                .await
                .unwrap_or(false);
            if !unlocked {
                return;
            }
            let running = controller.running.lock().await;
            if running
                .as_ref()
                .is_some_and(|r| !r.task.inner().is_finished())
                && !crate::system_lock::is_screen_locked()
            {
                controller.broker.resume_if_current(epoch);
            }
        });
    }
}

#[tauri::command]
pub async fn mcp_status(state: State<'_, Arc<Controller>>) -> ApiResult<Value> {
    state.inner().status().await
}
#[tauri::command]
pub async fn mcp_set_enabled(
    state: State<'_, Arc<Controller>>,
    enabled: bool,
    port: u16,
) -> ApiResult<()> {
    state.inner().enable(enabled, port).await
}
#[tauri::command]
pub async fn mcp_create_integration(
    state: State<'_, Arc<Controller>>,
    label: String,
) -> ApiResult<Value> {
    let _serial = state.running.lock().await;
    let store = state.credentials()?;
    let (id, token) = store
        .create(label)
        .map_err(|e| ApiError::other(format!("Cannot create MCP integration: {e}")))?;
    Ok(json!({"id":id,"token":token}))
}
#[tauri::command]
pub async fn mcp_rotate_integration(
    state: State<'_, Arc<Controller>>,
    id: String,
) -> ApiResult<Value> {
    let _serial = state.running.lock().await;
    // Verify the vault/core is unlocked before mutating credentials so rotating
    // while locked never orphans saved access under the old integration ID.
    let core = state.core.clone();
    tauri::async_runtime::spawn_blocking(move || core.automation_revision())
        .await?
        .map_err(|e| {
            log::debug!("mcp: rotate requires unlocked core: {e}");
            ApiError::other("Unlock UniSSH before rotating an MCP token.")
        })?;
    let old = id.clone();
    // End live sessions and runs on the old identity before rotating, then
    // migrate saved host selection to the new identity so rotating a token
    // never discards the user's chosen hosts.
    let broker = state.broker.clone();
    let revoke_old = old.clone();
    tauri::async_runtime::spawn_blocking(move || broker.revoke(Some(&revoke_old))).await?;
    let (new_id, token) = state
        .credentials()?
        .rotate(&id)
        .map_err(|e| ApiError::other(format!("Cannot rotate MCP token: {e}")))?;
    let broker = state.broker.clone();
    let migrated_id = new_id.clone();
    if let Err(e) = tauri::async_runtime::spawn_blocking(move || {
        broker.migrate_access(&old, &migrated_id, None)
    })
    .await?
    {
        log::warn!(
            "mcp: migrating saved access after rotate failed: {}",
            e.message()
        );
    }
    Ok(json!({"id":new_id,"token":token}))
}
#[tauri::command]
pub async fn mcp_delete_integration(
    state: State<'_, Arc<Controller>>,
    id: String,
) -> ApiResult<()> {
    let _serial = state.running.lock().await;
    let broker = state.broker.clone();
    let old = id.clone();
    tauri::async_runtime::spawn_blocking(move || broker.forget_access(Some(&old)))
        .await?
        .map_err(|e| ApiError::other(e.message()))?;
    state
        .credentials()?
        .delete(&id)
        .map_err(|e| ApiError::other(format!("Cannot remove MCP integration: {e}")))
}
#[tauri::command]
pub async fn mcp_rename_integration(
    state: State<'_, Arc<Controller>>,
    id: String,
    label: String,
) -> ApiResult<()> {
    let trimmed = label.trim().to_owned();
    let _serial = state.running.lock().await;
    state
        .credentials()?
        .rename(&id, trimmed.clone())
        .map_err(|e| ApiError::other(format!("Cannot rename MCP integration: {e}")))?;
    let broker = state.broker.clone();
    if let Err(e) =
        tauri::async_runtime::spawn_blocking(move || broker.rename_owner(&id, &trimmed)).await?
    {
        log::warn!(
            "mcp: updating renamed integration label failed: {}",
            e.message()
        );
    }
    Ok(())
}
#[derive(Deserialize)]
pub struct TargetRef {
    vault_id: String,
    profile_id: String,
    #[serde(default)]
    approval_mode: Option<ApprovalMode>,
}
#[tauri::command]
#[expect(
    clippy::significant_drop_tightening,
    reason = "the `running` guard keeps MCP from being disabled while the grant is recorded"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "one parameter per field of the native grant form; the IPC argument names are the frontend contract"
)]
pub async fn mcp_grant(
    state: State<'_, Arc<Controller>>,
    id: String,
    targets: Vec<TargetRef>,
    seconds: Option<u32>,
    ticket: String,
    approval_mode: Option<ApprovalMode>,
    max_timeout_ms: Option<u32>,
    limits: Option<GrantLimits>,
    target_approval_modes: Option<std::collections::BTreeMap<String, ApprovalMode>>,
    vault_scopes: Option<Vec<VaultScope>>,
) -> ApiResult<()> {
    let limits = limits.unwrap_or_default();
    if !limits.is_valid() {
        return Err(ApiError::other("MCP access limits are out of range."));
    }
    let vault_scopes = vault_scopes.unwrap_or_default();
    if (targets.is_empty() && vault_scopes.is_empty())
        || targets.len() > 64
        || vault_scopes.len() > 16
        || seconds == Some(0)
    {
        return Err(ApiError::other(
            "Select at least one host or vault scope (up to 64 hosts / 16 vaults).",
        ));
    }
    let record = state
        .credentials()?
        .list()
        .into_iter()
        .find(|i| i.id == id)
        .ok_or_else(|| ApiError::other("Integration is unavailable."))?;
    let needs_start = state
        .running
        .lock()
        .await
        .as_ref()
        .is_none_or(|r| r.task.inner().is_finished());
    let ticket = if needs_start {
        let broker = state.broker.clone();
        let before = tauri::async_runtime::spawn_blocking(move || broker.grant_ticket())
            .await?
            .map_err(|e| ApiError::other(e.message()))?;
        if before != ticket {
            return Err(ApiError::other("Hosts changed. Select them again."));
        }
        let port = state.credentials()?.settings().1;
        state.inner().enable(true, port).await?;
        let broker = state.broker.clone();
        let before_for_check = before;
        tauri::async_runtime::spawn_blocking(move || {
            broker.advance_ticket_after_suspend(&before_for_check)
        })
        .await?
        .map_err(|e| {
            log::debug!(
                "mcp: picker ticket invalidated during auto-start: {}",
                e.message()
            );
            ApiError::other("Hosts changed. Select them again.")
        })?
    } else {
        ticket
    };
    let serial = state.running.lock().await;
    if serial.as_ref().is_none_or(|r| r.task.inner().is_finished()) {
        return Err(ApiError::other("Enable local MCP first."));
    }
    let broker = state.broker.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut resolved_target_modes = std::collections::BTreeMap::new();
        if let Some(modes) = target_approval_modes {
            for (raw_key, mode) in modes {
                if let Ok((vault_id, profile_id)) =
                    serde_json::from_str::<(String, String)>(&raw_key)
                {
                    resolved_target_modes.insert((vault_id, profile_id), mode);
                }
            }
        }
        let mut target_pairs = Vec::with_capacity(targets.len());
        for t in targets {
            if let Some(mode) = t.approval_mode {
                resolved_target_modes.insert((t.vault_id.clone(), t.profile_id.clone()), mode);
            }
            target_pairs.push((t.vault_id, t.profile_id));
        }
        broker.grant_configured(
            &id,
            record.label,
            target_pairs,
            seconds,
            &ticket,
            GrantOptions {
                approval_mode: approval_mode.unwrap_or_default(),
                max_timeout_ms: max_timeout_ms.unwrap_or(600_000),
                limits,
                target_approval_modes: resolved_target_modes,
                vault_scopes,
            },
        )
    })
    .await?
    .map_err(|e| ApiError::other(e.message()))
}
#[tauri::command]
pub fn mcp_limits(state: State<'_, Arc<Controller>>) -> BrokerLimits {
    state.broker.limits()
}
#[tauri::command]
pub async fn mcp_set_limits(
    state: State<'_, Arc<Controller>>,
    limits: BrokerLimits,
) -> ApiResult<()> {
    if !limits.is_valid() {
        return Err(ApiError::other("MCP limits are out of range."));
    }
    let _serial = state.running.lock().await;
    let broker = state.broker.clone();
    let path = state.limits_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        save_limits(&path, &limits)
            .map_err(|e| ApiError::other(format!("Cannot save MCP limits: {e}")))?;
        broker
            .set_limits(limits)
            .map_err(|e| ApiError::other(e.message()))
    })
    .await?
}
#[tauri::command]
pub async fn mcp_revoke(state: State<'_, Arc<Controller>>, id: Option<String>) -> ApiResult<()> {
    let _serial = state.running.lock().await;
    let broker = state.broker.clone();
    tauri::async_runtime::spawn_blocking(move || broker.forget_access(id.as_deref()))
        .await?
        .map_err(|e| ApiError::other(e.message()))?;
    Ok(())
}
#[tauri::command]
pub async fn mcp_approve(
    state: State<'_, Arc<Controller>>,
    run_id: String,
    allowed: bool,
) -> ApiResult<()> {
    let broker = state.broker.clone();
    tauri::async_runtime::spawn_blocking(move || broker.approve(&run_id, allowed))
        .await?
        .map_err(|e| ApiError::other(e.message()))
}
#[tauri::command]
pub async fn mcp_approve_and_trust(
    state: State<'_, Arc<Controller>>,
    run_id: String,
) -> ApiResult<()> {
    let broker = state.broker.clone();
    tauri::async_runtime::spawn_blocking(move || broker.trust_and_approve(&run_id))
        .await?
        .map_err(|e| ApiError::other(e.message()))
}
#[tauri::command]
pub async fn mcp_targets(state: State<'_, Arc<Controller>>) -> ApiResult<Value> {
    let core = state.core.clone();
    let broker = state.broker.clone();
    tauri::async_runtime::spawn_blocking(move||{
        let ticket = broker.grant_ticket().map_err(|e| ApiError::other(e.message()))?;
        let mut targets=Vec::new();
        let mut vaults=Vec::new();
        for vault in core.list_vaults()? {
            vaults.push(json!({"id":vault.vault_id,"name":vault.name}));
            let all_groups = core.list_groups(vault.vault_id.clone()).unwrap_or_default();
            for p in core.list_connections(vault.vault_id.clone())? {
                let groups: Vec<String> = all_groups
                    .iter()
                    .filter(|g| g.member_ids.iter().any(|m| m == &p.profile_id))
                    .map(|g| g.label.clone())
                    .collect();
                targets.push(json!({"vault_id":vault.vault_id,"profile_id":p.profile_id,"label":p.label,"host":p.host,"port":p.port,"user":p.user,"tags":p.tags,"groups":groups}));
            }
        }
        if broker.grant_ticket().map_err(|e| ApiError::other(e.message()))? != ticket {
            return Err(ApiError::other("Hosts changed. Select them again."));
        }
        Ok(json!({"targets":targets,"vaults":vaults,"ticket":ticket}))
    }).await?
}

#[tauri::command]
pub async fn mcp_close_session(
    state: State<'_, Arc<Controller>>,
    session_id: String,
) -> ApiResult<Value> {
    let broker = state.broker.clone();
    tauri::async_runtime::spawn_blocking(move || broker.close_session(&session_id))
        .await?
        .map_err(|e| ApiError::other(e.message()))
}
#[tauri::command]
pub async fn mcp_cancel_command(
    state: State<'_, Arc<Controller>>,
    run_id: String,
) -> ApiResult<Value> {
    let broker = state.broker.clone();
    tauri::async_runtime::spawn_blocking(move || broker.cancel_command(&run_id))
        .await?
        .map_err(|e| ApiError::other(e.message()))
}

#[tauri::command]
pub async fn mcp_inspect_command(
    state: State<'_, Arc<Controller>>,
    integration_id: String,
    run_id: String,
    output_cursor: Option<String>,
) -> ApiResult<Value> {
    let broker = state.broker.clone();
    tauri::async_runtime::spawn_blocking(move || {
        broker.inspect_command(&integration_id, &run_id, output_cursor.as_deref())
    })
    .await?
    .map_err(|e| ApiError::other(e.message()))
}

#[tauri::command]
pub async fn mcp_search_commands(
    state: State<'_, Arc<Controller>>,
    integration_id: String,
    query: String,
) -> ApiResult<Vec<String>> {
    let broker = state.broker.clone();
    tauri::async_runtime::spawn_blocking(move || broker.search_commands(&integration_id, &query))
        .await?
        .map_err(|e| ApiError::other(e.message()))
}
