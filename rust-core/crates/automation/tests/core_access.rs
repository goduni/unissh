//! Saved native consent restored through the real Core adapter (needs the `core` feature).
// Items carry the cfg instead of the crate so this doc survives a build without the feature.
#![cfg_attr(
    feature = "core",
    expect(
        clippy::panic,
        reason = "integration-test helpers; allow-*-in-tests covers only #[test] fns and cfg(test) modules"
    )
)]

#[cfg(feature = "core")]
use std::{sync::Arc, time::Instant};
#[cfg(feature = "core")]
use unissh_automation::{
    core::{CoreExecutor, PromptFactory},
    ApprovalMode, Broker, Cancel, GrantLimits,
};
#[cfg(feature = "core")]
use unissh_ffi::{AuthPrompter, ConnectionProfile, Core, ProfileAuth};

#[cfg(feature = "core")]
struct NoPrompts;
#[cfg(feature = "core")]
impl PromptFactory for NoPrompts {
    fn for_connection(&self, _: &str, _: Cancel, _: Instant) -> Arc<dyn AuthPrompter> {
        panic!("Restoring consent must not connect or request credentials")
    }
}
#[cfg(feature = "core")]
fn broker(core: Arc<Core>) -> Arc<Broker> {
    Broker::new(Arc::new(CoreExecutor {
        core,
        prompts: Arc::new(NoPrompts),
    }))
}
#[cfg(feature = "core")]
#[test]
fn encrypted_native_consent_restores_only_unchanged_targets_and_is_revocable() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db").to_str().unwrap().to_owned();
    let keyset = dir.path().join("keyset").to_str().unwrap().to_owned();
    let core = Core::new(db.clone(), keyset.clone());
    let kit = core.create_account(None).unwrap();
    core.create_vault("v".into(), "Vault".into()).unwrap();
    core.save_connection(
        "v".into(),
        ConnectionProfile {
            profile_id: "h".into(),
            uid: String::new(),
            label: "Host".into(),
            host: "example".into(),
            port: 22,
            user: "user".into(),
            auth: ProfileAuth::PromptPassword,
            proxy: None,
            username_template: None,
            jumps: vec![],
            tags: vec![],
            startup_snippet_ids: vec![],
            record_sessions: false,
            agent_forward: false,
            color: None,
            icon: None,
        },
    )
    .unwrap();
    let b = broker(core.clone());
    b.grant_with_limits(
        "agent",
        "Agent".into(),
        vec![("v".into(), "h".into())],
        Some(3600),
        &b.grant_ticket().unwrap(),
        ApprovalMode::Trusted,
        3_600_000,
        GrantLimits::default(),
    )
    .unwrap();
    b.suspend();
    core.lock();
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
    drop(b);
    drop(core);
    let core = Core::new(db, keyset);
    let b = broker(core.clone());
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
    core.unlock(None, kit).unwrap();
    let review = b.review();
    assert_eq!(review["grants"][0]["approval_mode"], "trusted");
    assert!(review["grants"][0]["remaining_seconds"].as_u64().unwrap() <= 3600);
    assert_eq!(review["grants"][0]["targets"][0]["profile_id"], "h");
    let mut profile = core.get_connection("v".into(), "h".into()).unwrap();
    profile.host = "redirected.example".into();
    core.save_connection("v".into(), profile).unwrap();
    let review = b.review();
    assert!(review["grants"].as_array().unwrap().is_empty());
    assert_eq!(review["saved_access"][0]["targets"][0]["host"], "example");
    b.forget_access(Some("agent")).unwrap();
    b.suspend();
    b.resume();
    assert!(b.review()["saved_access"].as_array().unwrap().is_empty());
}

#[cfg(feature = "core")]
fn make_profile(id: &str, label: &str, host: &str) -> ConnectionProfile {
    ConnectionProfile {
        profile_id: id.into(),
        uid: String::new(),
        label: label.into(),
        host: host.into(),
        port: 22,
        user: "deploy".into(),
        auth: ProfileAuth::PromptPassword,
        proxy: None,
        username_template: None,
        jumps: vec![],
        tags: vec![],
        startup_snippet_ids: vec![],
        record_sessions: false,
        agent_forward: false,
        color: None,
        icon: None,
    }
}

#[cfg(feature = "core")]
fn list_target_id(broker: &Arc<Broker>, owner: &str, alias: &str) -> Option<String> {
    use unissh_mcp::{contract::parse, Backend, IntegrationId};
    let req = parse("list_targets", serde_json::Map::new()).ok()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let value = rt
        .block_on(broker.call(IntegrationId(owner.into()), req))
        .ok()?;
    value
        .get("targets")?
        .as_array()?
        .iter()
        .find(|t| t.get("alias").and_then(serde_json::Value::as_str) == Some(alias))
        .and_then(|t| t.get("target_id"))
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
}

#[cfg(feature = "core")]
#[test]
fn unrelated_mutations_preserve_grants_and_stable_target_ids() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db").to_str().unwrap().to_owned();
    let keyset = dir.path().join("keyset").to_str().unwrap().to_owned();
    let core = Core::new(db.clone(), keyset.clone());
    let kit = core.create_account(None).unwrap();
    core.create_vault("v".into(), "Vault".into()).unwrap();
    core.save_connection("v".into(), make_profile("h1", "Web 1", "web1.example"))
        .unwrap();
    core.save_connection("v".into(), make_profile("h2", "Web 2", "web2.example"))
        .unwrap();
    let b = broker(core.clone());
    b.grant_with_limits(
        "agent",
        "Agent".into(),
        vec![("v".into(), "h1".into()), ("v".into(), "h2".into())],
        Some(3600),
        &b.grant_ticket().unwrap(),
        ApprovalMode::Trusted,
        600_000,
        GrantLimits::default(),
    )
    .unwrap();
    let tid1 = list_target_id(&b, "agent", "Web 1").unwrap();
    let tid2 = list_target_id(&b, "agent", "Web 2").unwrap();

    // Unrelated mutations: note, another host, and cosmetic-only edit on h1.
    core.save_note("v".into(), "note-1".into(), "hello".into())
        .unwrap();
    core.save_connection("v".into(), make_profile("h3", "Unrelated", "h3.example"))
        .unwrap();
    let mut cosmetic = core.get_connection("v".into(), "h1".into()).unwrap();
    cosmetic.label = "Web 1 Renamed".into();
    cosmetic.color = Some("coral".into());
    core.save_connection("v".into(), cosmetic).unwrap();

    let after = b.review();
    assert_eq!(after["grants"].as_array().unwrap().len(), 1);
    assert_eq!(
        list_target_id(&b, "agent", "Web 1 Renamed").as_deref(),
        Some(tid1.as_str())
    );
    assert_eq!(
        list_target_id(&b, "agent", "Web 2").as_deref(),
        Some(tid2.as_str())
    );
    assert_eq!(after["saved_access"][0]["status"], "active");
    assert!(after["saved_access"][0]["inactive_reason"].is_null());
    assert!(after["saved_access"][0]["invalidated_targets"]
        .as_array()
        .unwrap()
        .is_empty());

    // Restart + unlock restores both targets with identical target_ids.
    b.suspend();
    core.lock();
    drop(b);
    drop(core);
    let core = Core::new(db, keyset);
    let b = broker(core.clone());
    core.unlock(None, kit).unwrap();
    assert_eq!(
        list_target_id(&b, "agent", "Web 1 Renamed").as_deref(),
        Some(tid1.as_str())
    );
    assert_eq!(
        list_target_id(&b, "agent", "Web 2").as_deref(),
        Some(tid2.as_str())
    );
}

#[cfg(feature = "core")]
#[test]
fn partial_invalidation_keeps_unchanged_targets_and_reports_exact_reasons() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db").to_str().unwrap().to_owned();
    let keyset = dir.path().join("keyset").to_str().unwrap().to_owned();
    let core = Core::new(db, keyset);
    core.create_account(None).unwrap();
    core.create_vault("v".into(), "Vault".into()).unwrap();
    core.save_connection("v".into(), make_profile("h1", "Web 1", "web1.example"))
        .unwrap();
    core.save_connection("v".into(), make_profile("h2", "Web 2", "web2.example"))
        .unwrap();
    let b = broker(core.clone());
    b.grant_with_limits(
        "agent",
        "Agent".into(),
        vec![("v".into(), "h1".into()), ("v".into(), "h2".into())],
        Some(3600),
        &b.grant_ticket().unwrap(),
        ApprovalMode::Trusted,
        600_000,
        GrantLimits::default(),
    )
    .unwrap();
    let tid1 = list_target_id(&b, "agent", "Web 1").unwrap();

    // Redirect h2: only h2 drops, h1 stays active with the same target_id.
    let mut h2 = core.get_connection("v".into(), "h2".into()).unwrap();
    h2.host = "redirected.example".into();
    core.save_connection("v".into(), h2).unwrap();

    let partial = b.review();
    assert_eq!(partial["grants"][0]["targets"].as_array().unwrap().len(), 1);
    assert_eq!(
        list_target_id(&b, "agent", "Web 1").as_deref(),
        Some(tid1.as_str())
    );
    assert_eq!(partial["saved_access"][0]["status"], "partial");
    assert_eq!(
        partial["saved_access"][0]["inactive_reason"],
        "targets_changed"
    );
    let invalid = partial["saved_access"][0]["invalidated_targets"]
        .as_array()
        .unwrap();
    assert_eq!(invalid.len(), 1);
    assert_eq!(invalid[0]["profile_id"], "h2");
    assert_eq!(invalid[0]["reason"], "changed");

    // Delete h1: now all targets are invalidated and reasons distinguish removed vs changed.
    core.delete_connection("v".into(), "h1".into()).unwrap();
    let inactive = b.review();
    assert!(inactive["grants"].as_array().unwrap().is_empty());
    assert_eq!(inactive["saved_access"][0]["status"], "inactive");
    let invalid = inactive["saved_access"][0]["invalidated_targets"]
        .as_array()
        .unwrap();
    assert_eq!(invalid.len(), 2);
    assert!(invalid
        .iter()
        .any(|t| t["profile_id"] == "h1" && t["reason"] == "removed"));
    assert!(invalid
        .iter()
        .any(|t| t["profile_id"] == "h2" && t["reason"] == "changed"));
}

#[cfg(feature = "core")]
#[test]
fn cross_process_revocation_and_rotation_migration_are_observed() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db").to_str().unwrap().to_owned();
    let keyset = dir.path().join("keyset").to_str().unwrap().to_owned();
    let core1 = Core::new(db.clone(), keyset.clone());
    let kit = core1.create_account(None).unwrap();
    core1.create_vault("v".into(), "Vault".into()).unwrap();
    core1
        .save_connection("v".into(), make_profile("h1", "Web 1", "web1.example"))
        .unwrap();
    let b1 = broker(core1);
    b1.grant_with_limits(
        "agent-v1",
        "Agent".into(),
        vec![("v".into(), "h1".into())],
        Some(3600),
        &b1.grant_ticket().unwrap(),
        ApprovalMode::Trusted,
        600_000,
        GrantLimits::default(),
    )
    .unwrap();
    let tid = list_target_id(&b1, "agent-v1", "Web 1").unwrap();

    // Rotate migration preserves saved target + stable target_id under new owner.
    b1.migrate_access("agent-v1", "agent-v2", None).unwrap();
    let migrated = b1.review();
    assert_eq!(migrated["grants"].as_array().unwrap().len(), 1);
    assert_eq!(migrated["grants"][0]["integration_id"], "agent-v2");
    assert_eq!(
        list_target_id(&b1, "agent-v2", "Web 1").as_deref(),
        Some(tid.as_str())
    );

    // Separate Core instance (simulating another CLI process) revoking access.
    let core2 = Core::new(db, keyset);
    core2.unlock(None, kit).unwrap();
    let b2 = broker(core2);
    b2.forget_access(Some("agent-v2")).unwrap();

    // First broker sees the cross-process revocation via SQLite data_version.
    let after_remote_revoke = b1.review();
    assert!(after_remote_revoke["grants"].as_array().unwrap().is_empty());
    assert!(after_remote_revoke["saved_access"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[cfg(feature = "core")]
#[test]
fn first_hop_bastion_proxy_change_invalidates_target_grant() {
    use unissh_ffi::{AuthMethod, HopRef, JumpHost, ProxyConfig, ProxyKind};

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db").to_str().unwrap().to_owned();
    let keyset = dir.path().join("keyset").to_str().unwrap().to_owned();
    let core = Core::new(db, keyset);
    let _kit = core.create_account(None).unwrap();
    core.create_vault("v".into(), "Vault".into()).unwrap();

    let mut bastion = make_profile("bastion", "Bastion", "bastion.example");
    bastion.uid = "uid-bastion".into();
    core.save_connection("v".into(), bastion.clone()).unwrap();

    let mut target = make_profile("app", "App", "app.internal");
    target.jumps.push(JumpHost {
        host: String::new(),
        port: 22,
        user: String::new(),
        auth: AuthMethod::Password {
            password: String::new(),
        },
        hop_ref: Some(HopRef {
            vault_id: "v".into(),
            profile_uid: "uid-bastion".into(),
        }),
    });
    core.save_connection("v".into(), target).unwrap();

    let b = broker(core.clone());
    b.grant_with_limits(
        "agent",
        "Agent".into(),
        vec![("v".into(), "app".into())],
        Some(3600),
        &b.grant_ticket().unwrap(),
        ApprovalMode::Trusted,
        600_000,
        GrantLimits::default(),
    )
    .unwrap();
    assert_eq!(b.review()["grants"].as_array().unwrap().len(), 1);

    // Adding a proxy to the referenced first-hop bastion must change app's fingerprint
    // and invalidate its MCP grant.
    bastion.proxy = Some(ProxyConfig {
        kind: ProxyKind::Socks5,
        host: "proxy.example".into(),
        port: 1080,
        username: None,
        password: None,
    });
    core.save_connection("v".into(), bastion).unwrap();

    let after = b.review();
    assert!(after["grants"].as_array().unwrap().is_empty());
    assert_eq!(after["saved_access"][0]["status"], "inactive");
    assert_eq!(
        after["saved_access"][0]["inactive_reason"],
        "targets_changed"
    );
}

#[cfg(feature = "core")]
#[test]
fn dynamic_vault_scope_and_per_host_modes_track_new_hosts_and_restore() {
    use std::collections::BTreeMap;
    use unissh_automation::{GrantOptions, VaultScope};

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db").to_str().unwrap().to_owned();
    let keyset = dir.path().join("keyset").to_str().unwrap().to_owned();
    let core = Core::new(db.clone(), keyset.clone());
    let kit = core.create_account(None).unwrap();
    core.create_vault("dev".into(), "Dev".into()).unwrap();
    core.create_vault("prod".into(), "Prod".into()).unwrap();
    core.save_connection("dev".into(), make_profile("d1", "Dev 1", "d1.example"))
        .unwrap();
    core.save_connection("prod".into(), make_profile("p1", "Prod 1", "p1.example"))
        .unwrap();

    let b = broker(core.clone());
    let mut modes = BTreeMap::new();
    modes.insert(("prod".into(), "p1".into()), ApprovalMode::Manual);
    b.grant_configured(
        "agent",
        "Claude Code".into(),
        vec![("prod".into(), "p1".into())],
        Some(3600),
        &b.grant_ticket().unwrap(),
        GrantOptions {
            approval_mode: ApprovalMode::Manual,
            target_approval_modes: modes,
            vault_scopes: vec![VaultScope {
                vault_id: "dev".into(),
                approval_mode: Some(ApprovalMode::Trusted),
            }],
            ..GrantOptions::default()
        },
    )
    .unwrap();

    let tid_d1 = list_target_id(&b, "agent", "Dev 1").unwrap();
    let tid_p1 = list_target_id(&b, "agent", "Prod 1").unwrap();

    // `review()` must export only explicit per-host overrides, not vault-expanded ones.
    let initial_review = b.review();
    let exported_modes = initial_review["grants"][0]["target_approval_modes"]
        .as_object()
        .unwrap();
    assert_eq!(exported_modes.len(), 1);
    assert!(exported_modes.contains_key("[\"prod\",\"p1\"]"));
    assert!(!exported_modes.contains_key("[\"dev\",\"d1\"]"));

    // Add a new host to the scoped `dev` vault: it appears automatically while
    // existing target_ids remain stable.
    core.save_connection("dev".into(), make_profile("d2", "Dev 2", "d2.example"))
        .unwrap();
    let review = b.review();
    assert_eq!(review["grants"][0]["targets"].as_array().unwrap().len(), 3);
    assert_eq!(
        list_target_id(&b, "agent", "Dev 1").as_deref(),
        Some(tid_d1.as_str())
    );
    assert_eq!(
        list_target_id(&b, "agent", "Prod 1").as_deref(),
        Some(tid_p1.as_str())
    );
    let tid_d2 = list_target_id(&b, "agent", "Dev 2").unwrap();

    // Mutating an existing scoped host's destination rotates its target_id so
    // cached agent references fail closed instead of silently hitting the new host.
    let mut d2_changed = core.get_connection("dev".into(), "d2".into()).unwrap();
    d2_changed.host = "d2-repointed.example".into();
    core.save_connection("dev".into(), d2_changed).unwrap();
    let tid_d2_after = list_target_id(&b, "agent", "Dev 2").unwrap();
    assert_ne!(tid_d2_after, tid_d2);
    assert_eq!(
        list_target_id(&b, "agent", "Dev 1").as_deref(),
        Some(tid_d1.as_str())
    );

    // Restart + unlock restores both the dynamic vault scope (including d2) and prod/p1,
    // and keeps the rotated target_id for d2 instead of resurrecting the invalidated old one.
    b.suspend();
    core.lock();
    drop(b);
    drop(core);
    let core = Core::new(db, keyset);
    let b = broker(core.clone());
    core.unlock(None, kit).unwrap();
    let restored = b.review();
    assert_eq!(
        restored["grants"][0]["targets"].as_array().unwrap().len(),
        3
    );
    assert_eq!(
        list_target_id(&b, "agent", "Dev 1").as_deref(),
        Some(tid_d1.as_str())
    );
    assert_eq!(
        list_target_id(&b, "agent", "Prod 1").as_deref(),
        Some(tid_p1.as_str())
    );
    assert_eq!(
        list_target_id(&b, "agent", "Dev 2").as_deref(),
        Some(tid_d2_after.as_str())
    );
}

#[cfg(feature = "core")]
#[test]
fn expired_grant_with_changed_target_reports_targets_changed_not_expired() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db").to_str().unwrap().to_owned();
    let keyset = dir.path().join("keyset").to_str().unwrap().to_owned();
    let core = Core::new(db, keyset);
    let _kit = core.create_account(None).unwrap();
    core.create_vault("v".into(), "Vault".into()).unwrap();
    core.save_connection("v".into(), make_profile("h1", "Web 1", "web1.example"))
        .unwrap();

    let b = broker(core.clone());
    b.grant_with_limits(
        "agent",
        "Agent".into(),
        vec![("v".into(), "h1".into())],
        Some(1),
        &b.grant_ticket().unwrap(),
        ApprovalMode::Trusted,
        600_000,
        GrantLimits::default(),
    )
    .unwrap();

    // Wait for the 1s grant to expire, then mutate h1 while expired.
    std::thread::sleep(std::time::Duration::from_millis(1200));
    let mut h1 = core.get_connection("v".into(), "h1".into()).unwrap();
    h1.host = "repointed.example".into();
    core.save_connection("v".into(), h1).unwrap();

    let review = b.review();
    assert!(review["grants"].as_array().unwrap().is_empty());
    assert_eq!(review["saved_access"][0]["status"], "inactive");
    assert_eq!(
        review["saved_access"][0]["inactive_reason"],
        "targets_changed"
    );
    assert_eq!(
        review["saved_access"][0]["invalidated_targets"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
