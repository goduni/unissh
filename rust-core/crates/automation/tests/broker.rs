//! Broker authorization, approval, session and output behaviour against a counting fake executor.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::unwrap_in_result,
    reason = "integration-test helpers; allow-*-in-tests covers only #[test] fns and cfg(test) modules"
)]
#![expect(
    clippy::significant_drop_tightening,
    reason = "each test keeps its broker alive to the end so the background sweep runs during every assertion"
)]

use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use unissh_automation::*;
use unissh_mcp::{
    contract::{parse, ToolError},
    Backend, IntegrationId,
};

#[derive(Default)]
struct Fake {
    revision: AtomicU64,
    connects: Arc<AtomicUsize>,
    execs: Arc<AtomicUsize>,
    closes: Arc<AtomicUsize>,
    command_closes: Arc<AtomicUsize>,
}
struct Conn {
    command_closes: Arc<AtomicUsize>,
    execs: Arc<AtomicUsize>,
    closes: Arc<AtomicUsize>,
    closed: std::sync::atomic::AtomicBool,
}
struct Cmd(Arc<AtomicUsize>);
impl Command for Cmd {
    fn close(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
impl Connection for Conn {
    fn exec(
        &self,
        command: &str,
        _stdin: Option<&str>,
        sink: Arc<dyn Output>,
        _: Cancel,
        _: Instant,
    ) -> Result<Arc<dyn Command>> {
        self.execs.fetch_add(1, Ordering::SeqCst);
        if command == "split-text" {
            sink.data(false, b"hello \xf0\x9f".to_vec());
            sink.data(true, b"warning \xe2".to_vec());
            sink.data(false, b"\x8c\x8d\n".to_vec());
            sink.data(true, b"\x82\xac\n".to_vec());
            sink.exited(Some(0));
            return Ok(Arc::new(Cmd(self.command_closes.clone())));
        }
        sink.data(
            false,
            if command == "large" {
                vec![b'x'; 2 * 1024 * 1024]
            } else {
                b"\xe2\x82\xac\0".to_vec()
            },
        );
        if command != "hold" {
            sink.exited(if command == "unknown-exit" {
                None
            } else if command == "nonzero" {
                Some(7)
            } else {
                Some(0)
            });
        }
        Ok(Arc::new(Cmd(self.command_closes.clone())))
    }
    fn valid(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
    }
    fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.closes.fetch_add(1, Ordering::SeqCst);
        }
    }
}
impl Executor for Fake {
    fn revision(&self) -> Result<[u64; 2]> {
        Ok([1, self.revision.load(Ordering::SeqCst)])
    }
    fn resolve(&self, vault: &str, profile: &str) -> Result<Target> {
        Ok(Target {
            info: TargetInfo {
                vault: "Test vault".into(),
                groups: vec![],
                tags: vec![],
                vault_id: vault.into(),
                profile_id: profile.into(),
                label: "test".into(),
                host: "localhost".into(),
                port: 22,
                user: "test".into(),
            },
            revision: self.revision()?,
            fingerprint: Vec::new(),
            payload: Arc::new(()),
        })
    }
    fn connect(
        &self,
        _: &Target,
        stop: Cancel,
        _: Option<Instant>,
        _: &str,
    ) -> Result<Arc<dyn Connection>> {
        if stop.load(Ordering::SeqCst) {
            return Err(ToolError::GrantExpired);
        }
        self.connects.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(Conn {
            command_closes: self.command_closes.clone(),
            execs: self.execs.clone(),
            closes: self.closes.clone(),
            closed: false.into(),
        }))
    }
}
async fn call(b: &Broker, owner: &str, name: &str, args: Value) -> Result<Value> {
    b.call(
        IntegrationId(owner.into()),
        parse(name, args.as_object().unwrap().clone()).unwrap_or_else(|_| panic!("test arguments")),
    )
    .await
}
async fn target(b: &Broker, owner: &str) -> String {
    b.grant(owner, owner.into(), vec![("v".into(), "p".into())], 30)
        .unwrap();
    call(b, owner, "list_targets", json!({})).await.unwrap()["targets"][0]["target_id"]
        .as_str()
        .unwrap()
        .into()
}
async fn wait(b: &Broker, owner: &str, rid: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let r = call(b, owner, "get_command", json!({"run_id":rid}))
                .await
                .unwrap();
            if r["state"] == "completed" || r["state"] == "failed" {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn approval_and_request_key_prevent_unapproved_or_duplicate_execution() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = target(&b, "a").await;
    let args = json!({"session_id":null,"target_id":t,"command":"pwd","request_key":"k"});
    let r = call(&b, "a", "run_command", args.clone()).await.unwrap();
    let rid = r["run_id"].as_str().unwrap();
    assert_eq!(fake.execs.load(Ordering::SeqCst), 0);
    assert_eq!(
        call(&b, "a", "run_command", args.clone()).await.unwrap()["run_id"],
        rid
    );
    assert_eq!(
        call(
            &b,
            "a",
            "run_command",
            json!({"session_id":null,"target_id":t,"command":"other","request_key":"k"})
        )
        .await
        .unwrap_err(),
        ToolError::RequestConflict
    );
    b.approve(rid, true).unwrap();
    let r = wait(&b, "a", rid).await;
    assert_eq!(r["chunks"][0]["data"], "4oKsAA==");
    assert_eq!(
        call(&b, "a", "run_command", args).await.unwrap()["run_id"],
        rid
    );
    assert_eq!(fake.execs.load(Ordering::SeqCst), 1);
    assert_eq!(
        b.approve(rid, true).unwrap_err(),
        ToolError::ApprovalExpired
    );
}

#[tokio::test]
async fn persistent_commands_reuse_connection_and_one_shots_close_theirs() {
    let f = Arc::new(Fake::default());
    let b = Broker::new(f.clone());
    let t = target(&b, "a").await;
    let opened = call(
        &b,
        "a",
        "open_ssh_session",
        json!({"target_id":t,"request_key":"open"}),
    )
    .await
    .unwrap();
    let sid = opened["session_id"].as_str().unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let s = call(&b, "a", "list_ssh_sessions", json!({})).await.unwrap();
            if s["sessions"][0]["state"] == "ready" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    for k in ["1", "2"] {
        let r = call(
            &b,
            "a",
            "run_command",
            json!({"session_id":sid,"command":"pwd","request_key":k}),
        )
        .await
        .unwrap();
        let rid = r["run_id"].as_str().unwrap();
        b.approve(rid, true).unwrap();
        wait(&b, "a", rid).await;
    }
    assert_eq!(f.connects.load(Ordering::SeqCst), 1);
    for k in ["3", "4"] {
        let r = call(
            &b,
            "a",
            "run_command",
            json!({"session_id":null,"target_id":t,"command":"pwd","request_key":k}),
        )
        .await
        .unwrap();
        let rid = r["run_id"].as_str().unwrap();
        b.approve(rid, true).unwrap();
        wait(&b, "a", rid).await;
    }
    call(&b, "a", "close_ssh_session", json!({"session_id":sid}))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while f.closes.load(Ordering::SeqCst) != 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(f.connects.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn foreign_ids_stale_approval_and_revision_changes_are_denied() {
    let f = Arc::new(Fake::default());
    let b = Broker::new(f.clone());
    let t = target(&b, "a").await;
    target(&b, "b").await;
    let r = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"pwd","request_key":"k"}),
    )
    .await
    .unwrap();
    let rid = r["run_id"].as_str().unwrap();
    assert_eq!(
        call(&b, "b", "get_command", json!({"run_id":rid}))
            .await
            .unwrap_err(),
        ToolError::OutcomeUnknown
    );
    assert_eq!(
        call(&b, "b", "cancel_command", json!({"run_id":rid}))
            .await
            .unwrap_err(),
        ToolError::OutcomeUnknown
    );
    f.revision.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        b.approve(rid, true).unwrap_err(),
        ToolError::ApprovalExpired
    );
    assert_eq!(
        call(&b, "a", "list_targets", json!({})).await.unwrap_err(),
        ToolError::GrantRequired
    );
    assert_eq!(f.execs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn output_is_capped_and_pages_have_stable_cursors() {
    let f = Arc::new(Fake::default());
    let b = Broker::new(f);
    let t = target(&b, "a").await;
    let r = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"large","request_key":"k"}),
    )
    .await
    .unwrap();
    let rid = r["run_id"].as_str().unwrap();
    b.approve(rid, true).unwrap();
    let r = wait(&b, "a", rid).await;
    assert_eq!(r["truncated"], true);
    assert_eq!(r["chunks"].as_array().unwrap().len(), 4);
    let again = call(
        &b,
        "a",
        "get_command",
        json!({"run_id":rid,"output_cursor":"0"}),
    )
    .await
    .unwrap();
    assert_eq!(r, again);
    assert_eq!(
        call(
            &b,
            "a",
            "get_command",
            json!({"run_id":rid,"output_cursor":"9999"})
        )
        .await
        .unwrap_err(),
        ToolError::OutputExpired
    );
    b.revoke(None);
    assert_eq!(
        call(&b, "a", "get_command", json!({"run_id":rid}))
            .await
            .unwrap_err(),
        ToolError::GrantRequired
    );
}

struct Delayed {
    fake: Arc<Fake>,
    entered: std::sync::atomic::AtomicBool,
    release: std::sync::atomic::AtomicBool,
    resolve: bool,
}
impl Delayed {
    fn pause(&self) {
        self.entered.store(true, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(3);
        while !self.release.load(Ordering::SeqCst) {
            assert!(Instant::now() < until, "test barrier timed out");
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
impl Executor for Delayed {
    fn revision(&self) -> Result<[u64; 2]> {
        self.fake.revision()
    }
    fn resolve(&self, v: &str, p: &str) -> Result<Target> {
        if self.resolve {
            self.pause();
        }
        self.fake.resolve(v, p)
    }
    fn connect(
        &self,
        _: &Target,
        _: Cancel,
        _: Option<Instant>,
        _: &str,
    ) -> Result<Arc<dyn Connection>> {
        self.pause(); // Deliberately ignore cancellation to simulate a late auth reply.
        self.fake.connects.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(Conn {
            command_closes: self.fake.command_closes.clone(),
            execs: self.fake.execs.clone(),
            closes: self.fake.closes.clone(),
            closed: false.into(),
        }))
    }
}
async fn entered(d: &Delayed) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !d.entered.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn revoke_during_connect_discards_late_connection_and_cannot_execute() {
    for explicit in [true, false] {
        let d = Arc::new(Delayed {
            fake: Arc::new(Fake::default()),
            entered: false.into(),
            release: false.into(),
            resolve: false,
        });
        let b = Broker::new(d.clone());
        let t = target(&b, "a").await;
        if explicit {
            call(
                &b,
                "a",
                "open_ssh_session",
                json!({"target_id":t,"request_key":"open","wait_ms":0}),
            )
            .await
            .unwrap();
        } else {
            let r = call(
                &b,
                "a",
                "run_command",
                json!({"session_id":null,"target_id":t,"command":"pwd","request_key":"run"}),
            )
            .await
            .unwrap();
            b.approve(r["run_id"].as_str().unwrap(), true).unwrap();
        }
        entered(&d).await;
        b.revoke(None);
        d.release.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(2), async {
            while d.fake.closes.load(Ordering::SeqCst) != 1 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(d.fake.execs.load(Ordering::SeqCst), 0);
        assert!(b.review()["sessions"].as_array().unwrap().is_empty());
        assert!(b.review()["runs"].as_array().unwrap().is_empty());
    }
}

#[tokio::test]
async fn grant_preparation_cannot_publish_after_native_revocation() {
    let d = Arc::new(Delayed {
        fake: Arc::new(Fake::default()),
        entered: false.into(),
        release: false.into(),
        resolve: true,
    });
    let b = Broker::new(d.clone());
    let worker = b.clone();
    let task = std::thread::spawn(move || {
        worker.grant("a", "a".into(), vec![("v".into(), "p".into())], 30)
    });
    entered(&d).await;
    b.revoke(None);
    d.release.store(true, Ordering::SeqCst);
    assert_eq!(task.join().unwrap().unwrap_err(), ToolError::GrantExpired);
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn get_command_wait_is_bounded_and_does_not_approve() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = target(&b, "a").await;
    let r = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"pwd","request_key":"run"}),
    )
    .await
    .unwrap();
    let start = Instant::now();
    let pending = call(
        &b,
        "a",
        "get_command",
        json!({"run_id":r["run_id"],"wait_ms":60}),
    )
    .await
    .unwrap();
    assert!(start.elapsed() >= Duration::from_millis(60));
    assert_eq!(pending["state"], "awaiting_approval");
    assert_eq!(fake.execs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn displayed_grant_selection_is_invalid_after_revoke_or_target_edit() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let selected = b.grant_ticket().unwrap();
    b.revoke(None);
    assert_eq!(
        b.grant_with_ticket(
            "a",
            "a".into(),
            vec![("v".into(), "p".into())],
            30,
            &selected
        ),
        Err(ToolError::GrantExpired)
    );
    let selected = b.grant_ticket().unwrap();
    fake.revision.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        b.grant_with_ticket(
            "a",
            "a".into(),
            vec![("v".into(), "p".into())],
            30,
            &selected
        ),
        Err(ToolError::GrantExpired)
    );
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn physical_connection_limits_cover_cancelling_and_other_owners() {
    let d = Arc::new(Delayed {
        fake: Arc::new(Fake::default()),
        entered: false.into(),
        release: false.into(),
        resolve: false,
    });
    let b = Broker::new(d.clone());
    for owner in ["a", "b"] {
        let target = target(&b, owner).await;
        for n in 0..4 {
            call(
                &b,
                owner,
                "open_ssh_session",
                json!({"target_id":target,"request_key":n.to_string(),"wait_ms":0}),
            )
            .await
            .unwrap();
        }
        assert_eq!(
            call(
                &b,
                owner,
                "open_ssh_session",
                json!({"target_id":target,"request_key":"overflow"})
            )
            .await,
            Err(ToolError::Busy)
        );
    }
    let t = target(&b, "c").await;
    b.revoke(Some("a"));
    // Cancelling a connect doesn't free a physical slot before its worker cleans up.
    assert_eq!(
        call(
            &b,
            "c",
            "open_ssh_session",
            json!({"target_id":t,"request_key":"overflow"})
        )
        .await,
        Err(ToolError::Busy)
    );
    b.revoke(None);
    d.release.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(2), async {
        while d.fake.closes.load(Ordering::SeqCst) != 8 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelling_a_run_preserves_only_explicit_connections() {
    for explicit in [true, false] {
        let fake = Arc::new(Fake::default());
        let b = Broker::new(fake.clone());
        let t = target(&b, "a").await;
        let session = if explicit {
            let s = call(
                &b,
                "a",
                "open_ssh_session",
                json!({"target_id":t,"request_key":"open"}),
            )
            .await
            .unwrap()["session_id"]
                .clone();
            tokio::time::timeout(Duration::from_secs(2), async {
                while call(&b, "a", "list_ssh_sessions", json!({})).await.unwrap()["sessions"][0]
                    ["state"]
                    != "ready"
                {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
            s
        } else {
            Value::Null
        };
        let mut args = json!({"session_id":session,"command":"hold","request_key":"run"});
        if !explicit {
            args["target_id"] = json!(t);
        }
        let rid = call(&b, "a", "run_command", args).await.unwrap()["run_id"].clone();
        b.approve(rid.as_str().unwrap(), true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while fake.execs.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        call(&b, "a", "cancel_command", json!({"run_id":rid}))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while call(&b, "a", "get_command", json!({"run_id":rid}))
                .await
                .unwrap()["state"]
                != "cancelled"
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(fake.command_closes.load(Ordering::SeqCst), 1);
        assert_eq!(fake.closes.load(Ordering::SeqCst), usize::from(!explicit));
        if explicit {
            assert_eq!(
                call(&b, "a", "list_ssh_sessions", json!({})).await.unwrap()["sessions"][0]
                    ["state"],
                "ready"
            );
        }
        b.revoke(None);
    }
}

#[derive(Default)]
struct FailedConnect {
    prompt_cancel: std::sync::Mutex<Option<Cancel>>,
}
impl Executor for FailedConnect {
    fn revision(&self) -> Result<[u64; 2]> {
        Ok([1, 0])
    }
    fn resolve(&self, vault: &str, profile: &str) -> Result<Target> {
        Fake::default().resolve(vault, profile)
    }
    fn connect(
        &self,
        _: &Target,
        stop: Cancel,
        _: Option<Instant>,
        _: &str,
    ) -> Result<Arc<dyn Connection>> {
        // A timed-out SSH future leaves the blocking prompter holding this flag.
        *self.prompt_cancel.lock().unwrap() = Some(stop);
        Err(ToolError::TargetUnavailable)
    }
}

#[tokio::test]
async fn failed_connections_cancel_native_prompts_in_both_modes() {
    for explicit in [true, false] {
        let executor = Arc::new(FailedConnect::default());
        let broker = Broker::new(executor.clone());
        let target_id = target(&broker, "a").await;
        if explicit {
            call(
                &broker,
                "a",
                "open_ssh_session",
                json!({"target_id":target_id,"request_key":"open"}),
            )
            .await
            .unwrap();
        } else {
            let run = call(&broker, "a", "run_command", json!({"session_id":null,"target_id":target_id,"command":"true","request_key":"run"})).await.unwrap();
            broker
                .approve(run["run_id"].as_str().unwrap(), true)
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let review = broker.review();
                let done = if explicit {
                    review["sessions"][0]["state"] == "closed"
                } else {
                    review["runs"][0]["state"] == "failed"
                };
                if done {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            executor
                .prompt_cancel
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .load(Ordering::SeqCst),
            "the closed operation must dismiss its orphaned native prompt"
        );
    }
}

#[tokio::test]
async fn custom_grant_duration_accepts_long_leases_without_becoming_unbounded() {
    let b = Broker::new(Arc::new(Fake::default()));
    for seconds in [1, 1801, 3600, 86400, 604800, u32::MAX] {
        b.grant("a", "a".into(), vec![("v".into(), "p".into())], seconds)
            .unwrap();
        let remaining = b.review()["grants"][0]["remaining_seconds"]
            .as_u64()
            .unwrap();
        assert!(remaining <= u64::from(seconds));
        assert!(remaining >= u64::from(seconds) - 1);
    }
    // Zero is invalid and must not replace the existing authorization.
    assert_eq!(
        b.grant("a", "a".into(), vec![("v".into(), "p".into())], 0),
        Err(ToolError::TargetUnavailable)
    );
    let targets = call(&b, "a", "list_targets", json!({})).await.unwrap();
    let target = targets["targets"][0]["target_id"].as_str().unwrap();
    let session = call(
        &b,
        "a",
        "open_ssh_session",
        json!({"target_id":target,"request_key":"long"}),
    )
    .await
    .unwrap();
    assert!(session["expires_at"].as_u64().unwrap() > u64::from(u32::MAX));
    b.revoke(Some("a"));
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
    assert_eq!(
        call(&b, "a", "list_targets", json!({})).await,
        Err(ToolError::GrantRequired)
    );
}

#[tokio::test]
async fn unbounded_grant_keeps_command_limits_and_explicit_revocation() {
    let f = Arc::new(Fake::default());
    let b = Broker::new(f.clone());
    b.grant("a", "a".into(), vec![("v".into(), "p".into())], None)
        .unwrap();
    assert!(b.review()["grants"][0]["remaining_seconds"].is_null());
    let targets = call(&b, "a", "list_targets", json!({})).await.unwrap();
    let target = targets["targets"][0]["target_id"].as_str().unwrap();
    let session = call(
        &b,
        "a",
        "open_ssh_session",
        json!({"target_id":target,"request_key":"open"}),
    )
    .await
    .unwrap();
    assert!(session["expires_at"].is_null());
    let run = call(&b, "a", "run_command", json!({"target_id":target,"session_id":null,"request_key":"run","command":"hold","timeout_ms":30})).await.unwrap();
    let rid = run["run_id"].as_str().unwrap();
    assert_eq!(run["state"], "awaiting_approval");
    assert_eq!(f.execs.load(Ordering::SeqCst), 0);
    b.approve(rid, true).unwrap();
    let done = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let r = call(&b, "a", "get_command", json!({"run_id":rid}))
                .await
                .unwrap();
            if r["state"] != "running" && r["state"] != "connecting" {
                break r;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_ne!(done["state"], "completed");
    assert_eq!(b.review()["grants"].as_array().unwrap().len(), 1);
    b.revoke(Some("a"));
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
    assert_eq!(
        call(&b, "a", "list_targets", json!({})).await,
        Err(ToolError::GrantRequired)
    );
}

#[tokio::test]
async fn unbounded_grant_still_requires_new_consent_after_vault_mutation() {
    let f = Arc::new(Fake::default());
    let b = Broker::new(f.clone());
    b.grant("a", "a".into(), vec![("v".into(), "p".into())], None)
        .unwrap();
    f.revision.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        call(&b, "a", "list_targets", json!({})).await,
        Err(ToolError::GrantRequired)
    );
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
}

async fn trusted_target(b: &Broker, owner: &str) -> String {
    let ticket = b.grant_ticket().unwrap();
    b.grant_with_policy(
        owner,
        owner.into(),
        vec![("v".into(), "p".into())],
        None,
        &ticket,
        ApprovalMode::Trusted,
    )
    .unwrap();
    call(b, owner, "list_targets", json!({})).await.unwrap()["targets"][0]["target_id"]
        .as_str()
        .unwrap()
        .into()
}

#[tokio::test]
async fn trusted_commands_wait_return_readable_output_and_deduplicate() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = trusted_target(&b, "a").await;
    assert_eq!(b.review()["grants"][0]["approval_mode"], "trusted");
    let args = json!({"session_id":null,"target_id":t,"command":"split-text","request_key":"k","wait_ms":1000});
    let r = call(&b, "a", "run_command", args.clone()).await.unwrap();
    assert_eq!(r["state"], "completed");
    assert_eq!(r["exit_code"], 0);
    let chunks = r["chunks"].as_array().unwrap();
    assert!(chunks.iter().all(|c| c["encoding"] == "utf8"));
    for (stream, text) in [("stdout", "hello 🌍\n"), ("stderr", "warning €\n")] {
        assert_eq!(
            chunks
                .iter()
                .filter(|c| c["stream"] == stream)
                .map(|c| c["data"].as_str().unwrap())
                .collect::<String>(),
            text
        );
    }
    let mut retry = args.clone();
    retry["wait_ms"] = json!(0);
    assert_eq!(
        call(&b, "a", "run_command", retry).await.unwrap()["run_id"],
        r["run_id"]
    );
    assert_eq!(fake.execs.load(Ordering::SeqCst), 1);
    let next = call(
        &b,
        "a",
        "get_command",
        json!({"run_id":r["run_id"],"output_cursor":r["next_cursor"]}),
    )
    .await
    .unwrap();
    assert!(next["chunks"].as_array().unwrap().is_empty());
    assert_eq!(
        call(&b, "other", "get_command", json!({"run_id":r["run_id"]}))
            .await
            .unwrap_err(),
        ToolError::GrantRequired
    );
}

#[tokio::test]
async fn open_wait_returns_ready_and_trusted_persistent_execution_reuses_connection() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = trusted_target(&b, "a").await;
    let open = json!({"target_id":t,"request_key":"open","wait_ms":1000});
    let session = call(&b, "a", "open_ssh_session", open.clone())
        .await
        .unwrap();
    assert_eq!(session["state"], "ready");
    assert_eq!(
        call(&b, "a", "open_ssh_session", open).await.unwrap()["session_id"],
        session["session_id"]
    );
    for key in ["one", "two"] {
        let r = call(&b, "a", "run_command", json!({"session_id":session["session_id"],"command":"pwd","request_key":key,"wait_ms":1000})).await.unwrap();
        assert_eq!(r["state"], "completed");
        assert_eq!(r["chunks"][0]["encoding"], "base64"); // NUL marks this fixture as binary.
    }
    assert_eq!(fake.connects.load(Ordering::SeqCst), 1);
    assert_eq!(fake.execs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn cwd_is_reviewed_and_bound_to_submission_while_wait_never_approves() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = target(&b, "a").await;
    let mut args = json!({"session_id":null,"target_id":t,"command":"pwd","cwd":"/srv/a ' $HOME","request_key":"k","wait_ms":30000});
    let r = tokio::time::timeout(
        Duration::from_secs(1),
        call(&b, "a", "run_command", args.clone()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(r["state"], "awaiting_approval");
    assert_eq!(b.review()["runs"][0]["cwd"], args["cwd"]);
    assert_eq!(b.review()["runs"][0]["command"], "pwd");
    args["cwd"] = json!("/srv/other");
    assert_eq!(
        call(&b, "a", "run_command", args).await.unwrap_err(),
        ToolError::RequestConflict
    );
    assert_eq!(fake.execs.load(Ordering::SeqCst), 0);
    b.revoke(Some("a"));
    assert_eq!(
        b.approve(r["run_id"].as_str().unwrap(), true).unwrap_err(),
        ToolError::ApprovalExpired
    );
}

#[tokio::test]
async fn trusted_wait_is_bounded_and_revocation_interrupts_waiting() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = trusted_target(&b, "a").await;
    let start = Instant::now();
    let r = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"hold","request_key":"hold","wait_ms":60}),
    )
    .await
    .unwrap();
    assert!(start.elapsed() >= Duration::from_millis(60));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(r["state"], "running");
    let other = b.clone();
    let retry = tokio::spawn(async move {
        call(&other, "a", "run_command", json!({"session_id":null,"target_id":t,"command":"hold","request_key":"hold","wait_ms":30000})).await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    b.revoke(Some("a"));
    assert!(tokio::time::timeout(Duration::from_secs(1), retry)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert_eq!(fake.execs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn replacing_trusted_access_with_manual_revokes_old_runs_and_defaults_remain_manual() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = trusted_target(&b, "a").await;
    let old = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"hold","request_key":"old","wait_ms":30}),
    )
    .await
    .unwrap();
    let t = target(&b, "a").await;
    assert_eq!(b.review()["grants"][0]["approval_mode"], "manual");
    assert_eq!(
        call(&b, "a", "get_command", json!({"run_id":old["run_id"]}))
            .await
            .unwrap_err(),
        ToolError::OutcomeUnknown
    );
    let new = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"pwd","request_key":"new","wait_ms":1000}),
    )
    .await
    .unwrap();
    assert_eq!(new["state"], "awaiting_approval");
    assert_eq!(fake.execs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn revoking_trusted_access_during_connection_prevents_execution_after_late_auth() {
    let fake = Arc::new(Fake::default());
    let delayed = Arc::new(Delayed {
        fake: fake.clone(),
        entered: false.into(),
        release: false.into(),
        resolve: false,
    });
    let b = Broker::new(delayed.clone());
    let t = trusted_target(&b, "a").await;
    let run = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"pwd","request_key":"late","wait_ms":0}),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !delayed.entered.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    b.revoke(Some("a"));
    delayed.release.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(1), async {
        while fake.closes.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fake.execs.load(Ordering::SeqCst), 0);
    assert!(
        call(&b, "a", "get_command", json!({"run_id":run["run_id"]}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn waiting_for_open_is_bounded_and_does_not_reopen_or_survive_revocation() {
    let fake = Arc::new(Fake::default());
    let delayed = Arc::new(Delayed {
        fake: fake.clone(),
        entered: false.into(),
        release: false.into(),
        resolve: false,
    });
    let b = Broker::new(delayed.clone());
    let t = target(&b, "a").await;
    let args = json!({"target_id":t,"request_key":"open","wait_ms":50});
    let start = Instant::now();
    let s = call(&b, "a", "open_ssh_session", args.clone())
        .await
        .unwrap();
    assert_eq!(s["state"], "connecting");
    assert!(start.elapsed() >= Duration::from_millis(50));
    let other = b.clone();
    let mut retry = args;
    retry["wait_ms"] = json!(30000);
    let wait = tokio::spawn(async move { call(&other, "a", "open_ssh_session", retry).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    b.revoke(Some("a"));
    delayed.release.store(true, Ordering::SeqCst);
    assert!(tokio::time::timeout(Duration::from_secs(1), wait)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert_eq!(fake.execs.load(Ordering::SeqCst), 0);
}

#[derive(Default)]
struct Capture {
    bytes: AtomicUsize,
    finishes: AtomicUsize,
    outcome: std::sync::Mutex<String>,
}
impl Recording for Capture {
    fn data(&self, _: bool, bytes: &[u8]) {
        self.bytes.fetch_add(bytes.len(), Ordering::SeqCst);
    }
    fn exited(&self, _: Option<u32>) {}
    fn finish(&self, outcome: &str) {
        *self.outcome.lock().unwrap() = outcome.into();
        self.finishes.fetch_add(1, Ordering::SeqCst);
    }
    fn review(&self) -> Value {
        json!({"status": "saved"})
    }
}
#[derive(Default)]
struct RecordingExecutor {
    fake: Fake,
    captures: std::sync::Mutex<Vec<Arc<Capture>>>,
}
impl Executor for RecordingExecutor {
    fn revision(&self) -> Result<[u64; 2]> {
        self.fake.revision()
    }
    fn resolve(&self, v: &str, p: &str) -> Result<Target> {
        self.fake.resolve(v, p)
    }
    fn connect(
        &self,
        t: &Target,
        c: Cancel,
        d: Option<Instant>,
        a: &str,
    ) -> Result<Arc<dyn Connection>> {
        self.fake.connect(t, c, d, a)
    }
    fn record(
        &self,
        _: &Target,
        _: &str,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: Option<&str>,
        _: &std::collections::BTreeMap<String, String>,
    ) -> Result<Option<Arc<dyn Recording>>> {
        let c = Arc::new(Capture::default());
        self.captures.lock().unwrap().push(c.clone());
        Ok(Some(c))
    }
}
#[tokio::test]
async fn recordings_capture_before_output_limits_and_finalize_without_polling() {
    let executor = Arc::new(RecordingExecutor::default());
    let b = Broker::new(executor.clone());
    let t = target(&b, "a").await;
    let args = json!({"session_id":null,"target_id":t,"command":"large","request_key":"record"});
    let run = call(&b, "a", "run_command", args.clone()).await.unwrap();
    assert!(executor.captures.lock().unwrap().is_empty());
    b.approve(run["run_id"].as_str().unwrap(), true).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if executor
                .captures
                .lock()
                .unwrap()
                .first()
                .is_some_and(|c| c.finishes.load(Ordering::SeqCst) == 1)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    call(&b, "a", "run_command", args).await.unwrap();
    let captures = executor.captures.lock().unwrap();
    assert_eq!(captures.len(), 1);
    assert_eq!(captures[0].bytes.load(Ordering::SeqCst), 2 * 1024 * 1024);
    assert_eq!(*captures[0].outcome.lock().unwrap(), "completed");
    assert_eq!(b.review()["runs"][0]["recording"]["status"], "saved");
}
/// Revocation drops the run but seals its recording, and the broker still knows
/// a recording was made: what a shutting-down server decides its last sync on.
#[tokio::test]
async fn revocation_removes_output_but_finalizes_the_recording() {
    let executor = Arc::new(RecordingExecutor::default());
    let b = Broker::new(executor.clone());
    let t = target(&b, "a").await;
    let run = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"hold","request_key":"hold-record"}),
    )
    .await
    .unwrap();
    assert!(!b.made_recordings());
    b.approve(run["run_id"].as_str().unwrap(), true).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while executor.fake.execs.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    b.revoke(Some("a"));
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if executor.captures.lock().unwrap()[0]
                .finishes
                .load(Ordering::SeqCst)
                == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        *executor.captures.lock().unwrap()[0].outcome.lock().unwrap(),
        "cancelled"
    );
    assert!(b.review()["runs"].as_array().unwrap().is_empty());
    // The run is gone from the review, but the recording still has to sync.
    assert!(b.made_recordings());
}

#[tokio::test]
async fn access_status_discovery_and_input_dedup_are_caller_scoped() {
    let b = Broker::new(Arc::new(Fake::default()));
    let missing = call(&b, "a", "get_access_status", json!({})).await.unwrap();
    assert_eq!(missing["status"], "grant_required");
    let missing: unissh_mcp::contract::AccessStatusResult =
        serde_json::from_value(missing).unwrap();
    assert_eq!(missing.limits.output_retention_seconds, None);
    let target = target(&b, "a").await;
    let ready = call(&b, "a", "get_access_status", json!({})).await.unwrap();
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["limits"]["max_timeout_ms"], 600000);
    assert_eq!(ready["limits"]["output_retention_seconds"], Value::Null);
    let status: unissh_mcp::contract::AccessStatusResult = serde_json::from_value(ready).unwrap();
    assert_eq!(status.limits.output_retention_seconds, None);
    let args = json!({"session_id":null,"target_id":target,"command":"cat","request_key":"input", "stdin":"hello", "env":{"VALUE":"literal"}});
    let run = call(&b, "a", "run_command", args.clone()).await.unwrap();
    for field in ["stdin", "env"] {
        let mut changed = args.clone();
        changed[field] = if field == "stdin" {
            json!("other")
        } else {
            json!({"VALUE":"other"})
        };
        assert_eq!(
            call(&b, "a", "run_command", changed).await.unwrap_err(),
            ToolError::RequestConflict
        );
    }
    let review = b.review();
    assert_eq!(review["runs"][0]["stdin"], "hello");
    assert_eq!(review["runs"][0]["env"]["VALUE"], "literal");
    let listed = call(&b, "a", "list_commands", json!({})).await.unwrap();
    assert_eq!(listed["commands"][0]["run_id"], run["run_id"]);
    assert_eq!(listed["commands"][0]["request_key"], "input");
    assert!(listed["commands"][0].get("stdin").is_none());
    target_for_other(&b).await;
    assert_eq!(
        call(&b, "other", "list_commands", json!({})).await.unwrap()["commands"],
        json!([])
    );
    b.revoke(Some("a"));
    assert_eq!(
        call(&b, "a", "get_access_status", json!({})).await.unwrap()["status"],
        "grant_required"
    );
    assert!(call(&b, "a", "list_commands", json!({})).await.is_err());
}

async fn target_for_other(b: &Arc<Broker>) {
    target(b, "other").await;
}

#[tokio::test]
async fn only_native_grant_can_raise_command_timeout() {
    let b = Broker::new(Arc::new(Fake::default()));
    let target = target(&b, "a").await;
    assert_eq!(call(&b,"a","run_command",json!({"session_id":null,"target_id":target,"command":"true","request_key":"long","timeout_ms":600001})).await.unwrap_err(), ToolError::TimeoutLimit);
    let ticket = b.grant_ticket().unwrap();
    b.grant_with_limits(
        "a",
        "Agent".into(),
        vec![("v".into(), "p".into())],
        None,
        &ticket,
        ApprovalMode::Manual,
        3600000,
        GrantLimits::default(),
    )
    .unwrap();
    let targets = call(&b, "a", "list_targets", json!({})).await.unwrap();
    let target = &targets["targets"][0]["target_id"];
    assert_eq!(
        call(&b, "a", "get_access_status", json!({})).await.unwrap()["limits"]["max_timeout_ms"],
        3600000
    );
    assert!(call(&b,"a","run_command",json!({"session_id":null,"target_id":target,"command":"true","request_key":"long","timeout_ms":3600000})).await.is_ok());
}

#[derive(Default)]
struct DurableFake {
    inner: Fake,
    saved: std::sync::Mutex<Vec<SavedAccess>>,
    fingerprint: AtomicU64,
    locked: std::sync::atomic::AtomicBool,
}
impl Executor for DurableFake {
    fn revision(&self) -> Result<[u64; 2]> {
        if self.locked.load(Ordering::SeqCst) {
            Err(ToolError::Locked)
        } else {
            self.inner.revision()
        }
    }
    fn resolve(&self, vault: &str, profile: &str) -> Result<Target> {
        self.inner.resolve(vault, profile)
    }
    fn connect(
        &self,
        target: &Target,
        cancel: Cancel,
        deadline: Option<Instant>,
        attribution: &str,
    ) -> Result<Arc<dyn Connection>> {
        self.inner.connect(target, cancel, deadline, attribution)
    }
    fn load_access(&self) -> Result<Vec<SavedAccess>> {
        self.revision()?;
        Ok(self.saved.lock().unwrap().clone())
    }
    fn save_access(&self, access: &[SavedAccess]) -> Result<()> {
        *self.saved.lock().unwrap() = access.to_vec();
        Ok(())
    }
    fn access_fingerprint(&self) -> Result<Vec<u8>> {
        Ok(self
            .fingerprint
            .load(Ordering::SeqCst)
            .to_be_bytes()
            .to_vec())
    }
}
#[test]
fn saved_access_survives_restart_and_suspend_without_replaying_work() {
    let e = Arc::new(DurableFake::default());
    let b = Broker::new(e.clone());
    b.grant_with_limits(
        "a",
        "Agent".into(),
        vec![("v".into(), "h".into())],
        None,
        &b.grant_ticket().unwrap(),
        ApprovalMode::Trusted,
        3_600_000,
        GrantLimits::default(),
    )
    .unwrap();
    b.suspend();
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
    assert_eq!(
        b.review()["saved_access"][0]["targets"][0]["profile_id"],
        "h"
    );
    b.resume();
    assert_eq!(b.review()["grants"][0]["approval_mode"], "trusted");
    drop(b);
    e.inner.revision.fetch_add(1, Ordering::SeqCst);
    let restarted = Broker::new(e.clone());
    assert_eq!(restarted.review()["grants"][0]["max_timeout_ms"], 3_600_000);
    assert!(restarted.review()["runs"].as_array().unwrap().is_empty());
    assert!(restarted.review()["sessions"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(e.inner.connects.load(Ordering::SeqCst), 0);
    restarted.forget_access(Some("a")).unwrap();
    restarted.suspend();
    restarted.resume();
    assert!(restarted.review()["grants"].as_array().unwrap().is_empty());
    assert!(e.saved.lock().unwrap().is_empty());
}
#[test]
fn saved_access_fails_closed_on_lock_and_changed_security_data() {
    let e = Arc::new(DurableFake::default());
    let b = Broker::new(e.clone());
    b.grant("a", "Agent".into(), vec![("v".into(), "h".into())], None)
        .unwrap();
    e.locked.store(true, Ordering::SeqCst);
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
    e.locked.store(false, Ordering::SeqCst);
    e.inner.revision.fetch_add(1, Ordering::SeqCst);
    assert_eq!(b.review()["grants"].as_array().unwrap().len(), 1);
    e.fingerprint.fetch_add(1, Ordering::SeqCst);
    e.inner.revision.fetch_add(1, Ordering::SeqCst);
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
    assert_eq!(
        b.review()["saved_access"][0]["targets"][0]["profile_id"],
        "h"
    );
    b.suspend();
    b.resume();
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
}
#[test]
fn saved_access_does_not_restart_expiry_and_revoke_all_is_persistent() {
    let e = Arc::new(DurableFake::default());
    let b = Broker::new(e.clone());
    b.grant(
        "a",
        "Agent".into(),
        vec![("v".into(), "h".into())],
        Some(3600),
    )
    .unwrap();
    b.grant("b", "Agent".into(), vec![("v".into(), "h".into())], None)
        .unwrap();
    let mut saved = serde_json::to_value(e.saved.lock().unwrap().clone()).unwrap();
    saved[0]["expires_unix"] = json!(1);
    *e.saved.lock().unwrap() = serde_json::from_value(saved).unwrap();
    drop(b);
    let restarted = Broker::new(e.clone());
    let grants = restarted.review()["grants"].as_array().unwrap().clone();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["integration_id"], "b");
    restarted.forget_access(None).unwrap();
    restarted.suspend();
    restarted.resume();
    assert!(restarted.review()["grants"].as_array().unwrap().is_empty());
    assert!(e.saved.lock().unwrap().is_empty());
}

#[test]
fn queued_unlock_cannot_undo_a_newer_lock() {
    let e = Arc::new(DurableFake::default());
    let b = Broker::new(e);
    b.grant("a", "Agent".into(), vec![("v".into(), "h".into())], None)
        .unwrap();
    b.suspend();
    let queued = b.lifecycle_epoch();
    b.suspend();
    b.resume_if_current(queued);
    assert!(b.review()["grants"].as_array().unwrap().is_empty());
    b.resume();
    assert_eq!(b.review()["grants"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn native_activity_reads_unrecorded_output_and_checks_owner_and_epoch() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = target(&b, "a").await;
    target(&b, "b").await;
    let submitted = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"split-text","request_key":"native"}),
    )
    .await
    .unwrap();
    let rid = submitted["run_id"].as_str().unwrap();
    let pending = b.review()["runs"][0].clone();
    assert_eq!(pending["command_preview"], "split-text");
    assert!(pending["created_unix_ms"].as_u64().unwrap() > 0);
    assert!(pending["started_unix_ms"].is_null());
    assert!(pending["elapsed_ms"].is_null());
    assert_eq!(
        b.inspect_command("b", rid, None),
        Err(ToolError::OutcomeUnknown)
    );
    b.approve(rid, true).unwrap();
    wait(&b, "a", rid).await;
    let details = b.inspect_command("a", rid, None).unwrap();
    assert_eq!(details["command"], "split-text");
    assert_eq!(details["exit_code"], 0);
    assert!(!details["chunks"].as_array().unwrap().is_empty());
    assert_eq!(details["has_more"], false);
    assert_eq!(
        b.inspect_command("a", rid, details["next_cursor"].as_str())
            .unwrap()["chunks"],
        json!([])
    );
    let review = b.review()["runs"][0].clone();
    assert!(review["recording"].is_null());
    assert!(
        review["started_unix_ms"].as_u64().unwrap() >= pending["created_unix_ms"].as_u64().unwrap()
    );
    assert!(review["elapsed_ms"].is_u64());
    assert_eq!(review["exit_code"], 0);
    assert_eq!(fake.connects.load(Ordering::SeqCst), 1);
    assert_eq!(fake.execs.load(Ordering::SeqCst), 1);
    // A new grant cannot read the previous grant's buffers, even for the same owner.
    target(&b, "a").await;
    assert_eq!(
        b.inspect_command("a", rid, None),
        Err(ToolError::OutcomeUnknown)
    );
    b.revoke(Some("a"));
    assert_eq!(
        b.inspect_command("a", rid, None),
        Err(ToolError::GrantRequired)
    );
    target(&b, "a").await;
    fake.revision.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        b.inspect_command("a", rid, None),
        Err(ToolError::GrantRequired)
    );
}

#[tokio::test]
async fn native_activity_pages_retained_output_and_reports_nonzero_and_unknown_exit() {
    let b = Broker::new(Arc::new(Fake::default()));
    let t = target(&b, "a").await;
    for (command, exit) in [
        ("nonzero", json!(7)),
        ("unknown-exit", Value::Null),
        ("large", json!(0)),
    ] {
        let run = call(
            &b,
            "a",
            "run_command",
            json!({"session_id":null,"target_id":t,"command":command,"request_key":command}),
        )
        .await
        .unwrap();
        let rid = run["run_id"].as_str().unwrap();
        b.approve(rid, true).unwrap();
        wait(&b, "a", rid).await;
        let mut details = b.inspect_command("a", rid, None).unwrap();
        assert_eq!(
            details["state"],
            if command == "unknown-exit" {
                "failed"
            } else {
                "completed"
            }
        );
        assert_eq!(details["exit_code"], exit);
        let review = b.review();
        assert_eq!(
            review["runs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["run_id"] == rid)
                .unwrap()["exit_code"],
            exit
        );
        if command == "large" {
            assert_eq!(details["truncated"], true);
            assert_eq!(details["has_more"], true);
            let mut bytes = 0;
            loop {
                bytes += details["chunks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c["data"].as_str().unwrap().len())
                    .sum::<usize>();
                if details["has_more"] == false {
                    break;
                }
                let cursor = details["next_cursor"].as_str().unwrap();
                let next = b.inspect_command("a", rid, Some(cursor)).unwrap();
                assert_ne!(details["next_cursor"], next["next_cursor"]);
                details = next;
            }
            assert_eq!(bytes, 1024 * 1024);
        }
    }
}

#[tokio::test]
async fn native_search_matches_full_commands_and_host_context_without_executing_or_leaking_inputs()
{
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = target(&b, "a").await;
    let other = target(&b, "b").await;
    let command = format!("{} ПрИвЕт [prod]", "x".repeat(300));
    let run = call(&b, "a", "run_command", json!({"session_id":null,"target_id":t,"command":command,"cwd":"/srv/reports","stdin":"hidden-stdin","env":{"PRIVATE":"hidden-value"},"request_key":"search"})).await.unwrap();
    let rid = run["run_id"].as_str().unwrap().to_owned();
    call(&b, "b", "run_command", json!({"session_id":null,"target_id":other,"command":"other app only","request_key":"search"})).await.unwrap();
    for query in [
        "ПРИВЕТ",
        " localhost  REPORTS привет ",
        "test@localhost:22",
        "[prod]",
        "",
    ] {
        assert_eq!(
            b.search_commands("a", query).unwrap(),
            vec![rid.clone()],
            "query {query}"
        );
    }
    for query in [
        "hidden-stdin",
        "hidden-value",
        "PRIVATE",
        "other app only",
        "missing",
    ] {
        assert!(b.search_commands("a", query).unwrap().is_empty());
    }
    assert!(b.search_commands("b", "привет").unwrap().is_empty());
    assert_eq!(
        b.search_commands("a", &"x".repeat(513)),
        Err(ToolError::Busy)
    );
    assert_eq!(fake.connects.load(Ordering::SeqCst), 0);
    assert_eq!(fake.execs.load(Ordering::SeqCst), 0);
    b.approve(&rid, false).unwrap();
    assert_eq!(b.search_commands("a", "привет").unwrap(), vec![rid]);
    b.revoke(Some("a"));
    assert_eq!(
        b.search_commands("a", "привет"),
        Err(ToolError::GrantRequired)
    );
    target(&b, "a").await;
    assert!(b.search_commands("a", "привет").unwrap().is_empty());
    fake.revision.fetch_add(1, Ordering::SeqCst);
    assert_eq!(b.search_commands("a", ""), Err(ToolError::GrantRequired));
}

async fn limited_target(
    b: &Broker,
    owner: &str,
    mode: ApprovalMode,
    limits: GrantLimits,
) -> String {
    b.grant_with_limits(
        owner,
        owner.into(),
        vec![("v".into(), "p".into())],
        None,
        &b.grant_ticket().unwrap(),
        mode,
        600_000,
        limits,
    )
    .unwrap();
    call(b, owner, "list_targets", json!({})).await.unwrap()["targets"][0]["target_id"]
        .as_str()
        .unwrap()
        .into()
}
async fn run(b: &Broker, owner: &str, target: &str, command: &str, key: &str) -> Result<Value> {
    call(b, owner, "run_command", json!({"session_id":null,"target_id":target,"command":command,"request_key":key,"wait_ms":1000})).await
}
fn listed_keys(commands: &Value) -> Vec<String> {
    let mut keys: Vec<_> = commands["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["request_key"].as_str().unwrap().to_owned())
        .collect();
    keys.sort();
    keys
}

#[tokio::test]
async fn finished_command_records_make_room_instead_of_refusing_work() {
    let b = Broker::new(Arc::new(Fake::default()));
    let limits = GrantLimits {
        max_active_commands: 2,
        retained_commands: 2,
        ..GrantLimits::default()
    };
    let t = limited_target(&b, "a", ApprovalMode::Trusted, limits).await;
    for key in ["1", "2", "3", "4"] {
        assert_eq!(
            run(&b, "a", &t, "ok", key).await.unwrap()["state"],
            "completed"
        );
    }
    let listed = call(&b, "a", "list_commands", json!({})).await.unwrap();
    assert_eq!(listed_keys(&listed), ["3", "4"]);
    let status = call(&b, "a", "get_access_status", json!({})).await.unwrap();
    assert_eq!(status["limits"]["max_retained_commands"], 2);
}

#[tokio::test]
async fn history_must_hold_the_work_that_can_be_in_flight() {
    let b = Broker::new(Arc::new(Fake::default()));
    let grant = |limits| {
        b.grant_with_limits(
            "a",
            "a".into(),
            vec![("v".into(), "p".into())],
            None,
            &b.grant_ticket().unwrap(),
            ApprovalMode::Manual,
            600_000,
            limits,
        )
    };
    for limits in [
        GrantLimits {
            retained_commands: 7,
            ..GrantLimits::default()
        },
        GrantLimits {
            retained_sessions: 3,
            ..GrantLimits::default()
        },
        GrantLimits {
            output_per_run_bytes: 1024 * 1024 + 1,
            ..GrantLimits::default()
        },
    ] {
        assert_eq!(
            grant(limits),
            Err(ToolError::TargetUnavailable),
            "{limits:?}"
        );
    }
    let t = limited_target(
        &b,
        "a",
        ApprovalMode::Manual,
        GrantLimits {
            max_active_commands: 1,
            retained_commands: 1,
            ..GrantLimits::default()
        },
    )
    .await;
    let pending = run(&b, "a", &t, "ok", "pending").await.unwrap();
    assert_eq!(pending["state"], "awaiting_approval");
    assert_eq!(run(&b, "a", &t, "ok", "next").await, Err(ToolError::Busy));
    b.approve(pending["run_id"].as_str().unwrap(), false)
        .unwrap();
    assert_eq!(
        run(&b, "a", &t, "ok", "next").await.unwrap()["state"],
        "awaiting_approval"
    );
    let listed = call(&b, "a", "list_commands", json!({})).await.unwrap();
    assert_eq!(listed_keys(&listed), ["next"]);
}

#[tokio::test]
async fn application_record_limit_prefers_the_callers_own_history_and_applies_at_once() {
    let b = Broker::new(Arc::new(Fake::default()));
    let a = limited_target(&b, "a", ApprovalMode::Trusted, GrantLimits::default()).await;
    let other = limited_target(&b, "b", ApprovalMode::Trusted, GrantLimits::default()).await;
    run(&b, "b", &other, "ok", "b0").await.unwrap();
    for n in 0..17 {
        run(&b, "a", &a, "ok", &format!("a{n:02}")).await.unwrap();
    }
    b.set_limits(BrokerLimits {
        retained_commands: 16,
        ..BrokerLimits::default()
    })
    .unwrap();
    assert_eq!(b.limits().retained_commands, 16);
    // Lowering the limit drops the oldest finished records of anyone: "b0" and "a00".
    let listed = call(&b, "b", "list_commands", json!({})).await.unwrap();
    assert!(listed_keys(&listed).is_empty());
    let listed = call(&b, "a", "list_commands", json!({})).await.unwrap();
    assert_eq!(listed_keys(&listed).first().unwrap(), "a01");
    run(&b, "b", &other, "ok", "b1").await.unwrap();
    // The caller had nothing of its own to drop, so the oldest overall went.
    let listed = call(&b, "a", "list_commands", json!({})).await.unwrap();
    assert_eq!(listed_keys(&listed).first().unwrap(), "a02");
    run(&b, "b", &other, "ok", "b2").await.unwrap();
    // Now it drops its own oldest record instead of another integration's.
    let listed = call(&b, "b", "list_commands", json!({})).await.unwrap();
    assert_eq!(listed_keys(&listed), ["b2"]);
    let listed = call(&b, "a", "list_commands", json!({})).await.unwrap();
    assert_eq!(listed_keys(&listed).first().unwrap(), "a02");
    assert_eq!(
        b.set_limits(BrokerLimits {
            retained_commands: 15,
            ..BrokerLimits::default()
        }),
        Err(ToolError::TargetUnavailable)
    );
    assert_eq!(b.limits().retained_commands, 16);
}

#[tokio::test]
async fn retained_output_displaces_finished_output_instead_of_truncating_new_runs() {
    let b = Broker::new(Arc::new(Fake::default()));
    b.set_limits(BrokerLimits {
        output_total_bytes: 3 * 1024 * 1024,
        ..BrokerLimits::default()
    })
    .unwrap();
    let limits = GrantLimits {
        output_per_run_bytes: 2 * 1024 * 1024,
        ..GrantLimits::default()
    };
    let t = limited_target(&b, "a", ApprovalMode::Trusted, limits).await;
    let first = run(&b, "a", &t, "large", "first").await.unwrap();
    assert_eq!(first["truncated"], false);
    let second = run(&b, "a", &t, "large", "second").await.unwrap();
    assert_eq!(second["truncated"], false);
    let listed = call(&b, "a", "list_commands", json!({})).await.unwrap();
    assert_eq!(listed_keys(&listed), ["second"]);
}

#[tokio::test]
async fn connection_and_session_limits_follow_the_grant() {
    let b = Broker::new(Arc::new(Fake::default()));
    let limits = GrantLimits {
        max_connections: 1,
        retained_sessions: 1,
        ..GrantLimits::default()
    };
    let t = limited_target(&b, "a", ApprovalMode::Trusted, limits).await;
    let open = |key: &'static str| {
        call(
            &b,
            "a",
            "open_ssh_session",
            json!({"target_id":t,"request_key":key,"wait_ms":1000}),
        )
    };
    let first = open("1").await.unwrap();
    assert_eq!(first["state"], "ready");
    assert_eq!(open("2").await, Err(ToolError::Busy));
    assert_eq!(
        run(&b, "a", &t, "ok", "one-shot").await,
        Err(ToolError::Busy)
    );
    b.close_session(first["session_id"].as_str().unwrap())
        .unwrap();
    // The closed session is displaced rather than holding the only record; its
    // connection slot frees once the background close has run.
    tokio::time::timeout(Duration::from_secs(2), async {
        while open("3").await.is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let sessions = call(&b, "a", "list_ssh_sessions", json!({})).await.unwrap();
    assert_eq!(sessions["sessions"].as_array().unwrap().len(), 1);
    let status = call(&b, "a", "get_access_status", json!({})).await.unwrap();
    assert_eq!(status["limits"]["max_connections"], 1);
    assert_eq!(status["limits"]["max_session_records"], 1);
}

#[tokio::test]
async fn application_connection_limit_changes_without_dropping_open_connections() {
    let b = Broker::new(Arc::new(Fake::default()));
    let t = limited_target(&b, "a", ApprovalMode::Trusted, GrantLimits::default()).await;
    let open = |key: &'static str| {
        call(
            &b,
            "a",
            "open_ssh_session",
            json!({"target_id":t,"request_key":key,"wait_ms":1000}),
        )
    };
    assert_eq!(open("1").await.unwrap()["state"], "ready");
    assert_eq!(open("2").await.unwrap()["state"], "ready");
    b.set_limits(BrokerLimits {
        max_connections: 1,
        ..BrokerLimits::default()
    })
    .unwrap();
    assert_eq!(open("3").await, Err(ToolError::Busy));
    let sessions = call(&b, "a", "list_ssh_sessions", json!({})).await.unwrap();
    let ready = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["state"] == "ready")
        .count();
    assert_eq!(ready, 2);
    b.set_limits(BrokerLimits::default()).unwrap();
    assert_eq!(open("3").await.unwrap()["state"], "ready");
}

#[test]
fn saved_access_keeps_custom_limits_and_the_old_form_for_defaults() {
    let e = Arc::new(DurableFake::default());
    let b = Broker::new(e.clone());
    let grant = |limits| {
        b.grant_with_limits(
            "a",
            "Agent".into(),
            vec![("v".into(), "h".into())],
            None,
            &b.grant_ticket().unwrap(),
            ApprovalMode::Manual,
            600_000,
            limits,
        )
    };
    grant(GrantLimits::default()).unwrap();
    let saved = serde_json::to_value(&e.saved.lock().unwrap()[0]).unwrap();
    assert!(saved.get("limits").is_none(), "{saved}");
    let custom = GrantLimits {
        max_connections: 2,
        max_active_commands: 3,
        retained_commands: 500,
        retained_sessions: 40,
        output_per_run_bytes: 4 * 1024 * 1024,
    };
    grant(custom).unwrap();
    assert_eq!(
        grant(GrantLimits {
            max_connections: 0,
            ..custom
        }),
        Err(ToolError::TargetUnavailable)
    );
    drop(b);
    e.inner.revision.fetch_add(1, Ordering::SeqCst);
    let restarted = Broker::new(e);
    let review = restarted.review();
    assert_eq!(review["grants"][0]["limits"]["retained_commands"], 500);
    assert_eq!(review["saved_access"][0]["limits"]["max_connections"], 2);
    let old: SavedAccess = serde_json::from_value(saved).unwrap();
    assert!(serde_json::to_value(&old).unwrap().get("limits").is_none());
}

/// A server without anyone to ask (the CLI without a terminal) refuses a manual
/// grant's command at submission, with a code saying why, and records nothing;
/// a trusted grant needs no approver and still runs.
#[tokio::test]
async fn manual_commands_are_refused_when_nobody_can_approve() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    b.set_manual_approval_available(false);
    let t = target(&b, "a").await;
    assert_eq!(
        call(
            &b,
            "a",
            "run_command",
            json!({"session_id":null,"target_id":t,"command":"pwd","request_key":"k"})
        )
        .await
        .unwrap_err(),
        ToolError::ApprovalUnavailable
    );
    assert!(b.review()["runs"].as_array().unwrap().is_empty());
    let t = trusted_target(&b, "b").await;
    assert_eq!(
        run(&b, "b", &t, "ok", "k").await.unwrap()["state"],
        "completed"
    );
    assert_eq!(fake.execs.load(Ordering::SeqCst), 1);
}

/// An approver that cannot ask just now ends the waiting command with
/// `approval_unavailable`, not a denial, and runs nothing; a second call finds
/// nothing waiting.
#[tokio::test]
async fn a_command_nobody_could_be_asked_about_fails_as_approval_unavailable() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = target(&b, "a").await;
    let submitted = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"pwd","request_key":"k"}),
    )
    .await
    .unwrap();
    let rid = submitted["run_id"].as_str().unwrap();
    b.approval_unavailable(rid).unwrap();
    assert!(!b.is_pending(rid));
    let r = call(&b, "a", "get_command", json!({"run_id":rid}))
        .await
        .unwrap();
    assert_eq!(r["state"], "failed");
    assert_eq!(r["error"], json!(ToolError::ApprovalUnavailable));
    assert_eq!(b.approval_unavailable(rid), Err(ToolError::ApprovalExpired));
    assert_eq!(b.approve(rid, true), Err(ToolError::ApprovalExpired));
    assert_eq!(fake.execs.load(Ordering::SeqCst), 0);
}

/// A native approver outside the desktop sees the exact command, inputs,
/// destination and application, and a request the agent cancels drops out
/// (of the list, and of the cheap check a question polls).
#[tokio::test]
async fn pending_approvals_show_the_exact_request_until_it_is_withdrawn() {
    let b = Broker::new(Arc::new(Fake::default()));
    let t = target(&b, "a").await;
    let submitted = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":null,"target_id":t,"command":"rm -rf x\n\u{1b}[2K","cwd":"/srv",
            "stdin":"in","env":{"MODE":"prod"},"timeout_ms":5000,"request_key":"k"}),
    )
    .await
    .unwrap();
    let pending = b.pending_approvals();
    let [p] = pending.as_slice() else {
        panic!("one pending approval");
    };
    assert_eq!(p.run_id, submitted["run_id"].as_str().unwrap());
    assert_eq!(
        (p.integration_id.as_str(), p.application.as_str()),
        ("a", "a")
    );
    assert_eq!(p.target.host, "localhost");
    assert_eq!(p.command.as_str(), "rm -rf x\n\u{1b}[2K");
    assert_eq!(p.cwd.as_deref().map(String::as_str), Some("/srv"));
    assert_eq!(p.stdin.as_deref().map(String::as_str), Some("in"));
    assert_eq!(p.env.len(), 1);
    assert_eq!(p.timeout_ms, 5000);
    assert!(p.expires_in > Duration::from_secs(100));
    assert!(b.is_pending(&p.run_id));
    call(&b, "a", "cancel_command", json!({"run_id":p.run_id}))
        .await
        .unwrap();
    assert!(b.pending_approvals().is_empty());
    assert!(!b.is_pending(&p.run_id));
}

/// Optional `request_key`, omitted `session_id` on one-shot `run_command`, and
/// default `wait_ms` allow a trusted one-shot command to finish in a single call.
#[tokio::test]
async fn ergonomic_one_shot_runs_without_request_key_session_id_or_wait_ms() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = trusted_target(&b, "a").await;
    let res = call(
        &b,
        "a",
        "run_command",
        json!({"target_id":t,"command":"split-text"}),
    )
    .await
    .unwrap();
    assert_eq!(res["state"], "completed");
    assert_eq!(res["exit_code"], 0);
    assert!(!res["chunks"].as_array().unwrap().is_empty());
    assert_eq!(fake.execs.load(Ordering::SeqCst), 1);

    // Omitting request_key on open_ssh_session also works and defaults to waiting until ready.
    let sess = call(&b, "a", "open_ssh_session", json!({"target_id":t}))
        .await
        .unwrap();
    assert_eq!(sess["state"], "ready");
    let sid = sess["session_id"].as_str().unwrap();
    let res2 = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":sid,"command":"id"}),
    )
    .await
    .unwrap();
    assert_eq!(res2["state"], "completed");
    assert_eq!(fake.execs.load(Ordering::SeqCst), 2);
}

/// Non-destructive re-grant keeps live sessions and command history on unchanged
/// targets while closing removed targets.
#[tokio::test]
async fn non_destructive_grant_update_preserves_unchanged_sessions_and_history() {
    struct Fingerprinted(Fake);
    impl Executor for Fingerprinted {
        fn revision(&self) -> Result<[u64; 2]> {
            self.0.revision()
        }
        fn resolve(&self, vault: &str, profile: &str) -> Result<Target> {
            let mut t = self.0.resolve(vault, profile)?;
            t.info.label = profile.into();
            t.fingerprint = format!("{vault}:{profile}").into_bytes();
            Ok(t)
        }
        fn connect(
            &self,
            t: &Target,
            s: Cancel,
            d: Option<Instant>,
            a: &str,
        ) -> Result<Arc<dyn Connection>> {
            self.0.connect(t, s, d, a)
        }
    }

    let exec = Arc::new(Fingerprinted(Fake::default()));
    let b = Broker::new(exec.clone());
    let ticket = b.grant_ticket().unwrap();
    b.grant_with_policy(
        "a",
        "Agent".into(),
        vec![("v".into(), "h1".into()), ("v".into(), "h2".into())],
        Some(600),
        &ticket,
        ApprovalMode::Trusted,
    )
    .unwrap();
    let list = call(&b, "a", "list_targets", json!({})).await.unwrap();
    let targets = list["targets"].as_array().unwrap();
    let t1 = targets.iter().find(|t| t["alias"] == "h1").unwrap()["target_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let t2 = targets.iter().find(|t| t["alias"] == "h2").unwrap()["target_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Open sessions on both targets and run a command on the first one.
    let s1 = call(&b, "a", "open_ssh_session", json!({"target_id":t1}))
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let s2 = call(&b, "a", "open_ssh_session", json!({"target_id":t2}))
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r1 = call(
        &b,
        "a",
        "run_command",
        json!({"session_id":s1,"command":"uname"}),
    )
    .await
    .unwrap();
    assert_eq!(r1["state"], "completed");

    // Re-grant keeping h1, dropping h2, adding h3 (policy not tightened).
    let ticket = b.grant_ticket().unwrap();
    b.grant_with_policy(
        "a",
        "Agent".into(),
        vec![("v".into(), "h1".into()), ("v".into(), "h3".into())],
        Some(3600),
        &ticket,
        ApprovalMode::Trusted,
    )
    .unwrap();

    // Session s1 and its completed command history survived; s2 was closed.
    let sessions = call(&b, "a", "list_ssh_sessions", json!({})).await.unwrap();
    let sids: Vec<_> = sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["session_id"].as_str().unwrap())
        .collect();
    assert!(sids.contains(&s1.as_str()), "unchanged session survived");
    assert!(
        !sids.contains(&s2.as_str()),
        "removed target session closed"
    );
    let got = call(&b, "a", "get_command", json!({"run_id":r1["run_id"]}))
        .await
        .unwrap();
    assert_eq!(got["state"], "completed");

    // Shortening expiry tightens policy and revokes live sessions.
    let ticket = b.grant_ticket().unwrap();
    b.grant_with_policy(
        "a",
        "Agent".into(),
        vec![("v".into(), "h1".into()), ("v".into(), "h3".into())],
        Some(120),
        &ticket,
        ApprovalMode::Trusted,
    )
    .unwrap();
    let sessions_after_shorten = call(&b, "a", "list_ssh_sessions", json!({})).await.unwrap();
    assert!(sessions_after_shorten["sessions"]
        .as_array()
        .unwrap()
        .is_empty());
}

/// Promoting a `Manual` grant to `Trusted` via non-destructive re-grant still
/// allows explicit native approval of runs already waiting in `awaiting_approval`,
/// and duplicate `(vault, profile)` entries are deduplicated.
#[tokio::test]
async fn manual_to_trusted_upgrade_unblocks_pending_approval_and_deduplicates_targets() {
    struct Fingerprinted(Fake);
    impl Executor for Fingerprinted {
        fn revision(&self) -> Result<[u64; 2]> {
            self.0.revision()
        }
        fn resolve(&self, vault: &str, profile: &str) -> Result<Target> {
            let mut t = self.0.resolve(vault, profile)?;
            t.info.label = profile.into();
            t.fingerprint = format!("{vault}:{profile}").into_bytes();
            Ok(t)
        }
        fn connect(
            &self,
            t: &Target,
            s: Cancel,
            d: Option<Instant>,
            a: &str,
        ) -> Result<Arc<dyn Connection>> {
            self.0.connect(t, s, d, a)
        }
    }

    let exec = Arc::new(Fingerprinted(Fake::default()));
    let b = Broker::new(exec.clone());
    let ticket = b.grant_ticket().unwrap();
    b.grant_with_policy(
        "a",
        "Agent".into(),
        vec![("v".into(), "h1".into()), ("v".into(), "h1".into())],
        Some(600),
        &ticket,
        ApprovalMode::Manual,
    )
    .unwrap();
    let list = call(&b, "a", "list_targets", json!({})).await.unwrap();
    assert_eq!(list["targets"].as_array().unwrap().len(), 1);
    let tid = list["targets"][0]["target_id"].as_str().unwrap().to_owned();

    let pending = call(
        &b,
        "a",
        "run_command",
        json!({"target_id": tid, "command": "pwd"}),
    )
    .await
    .unwrap();
    assert_eq!(pending["state"], "awaiting_approval");
    let rid = pending["run_id"].as_str().unwrap();

    // Upgrade Manual -> Trusted in place.
    let ticket = b.grant_ticket().unwrap();
    b.grant_with_policy(
        "a",
        "Agent".into(),
        vec![("v".into(), "h1".into())],
        Some(3600),
        &ticket,
        ApprovalMode::Trusted,
    )
    .unwrap();

    // The already-queued manual approval must still be approvable.
    b.approve(rid, true).unwrap();
    wait(&b, "a", rid).await;
    assert_eq!(exec.0.execs.load(Ordering::SeqCst), 1);
}

/// Native `trust_and_approve` approves the pending command and promotes the
/// grant to `Trusted` so follow-up commands run immediately without prompts.
#[tokio::test]
async fn trust_and_approve_promotes_manual_grant_and_rename_preserves_access() {
    let fake = Arc::new(Fake::default());
    let b = Broker::new(fake.clone());
    let t = target(&b, "a").await;
    let first = call(
        &b,
        "a",
        "run_command",
        json!({"target_id":t,"command":"pwd"}),
    )
    .await
    .unwrap();
    let queued = call(
        &b,
        "a",
        "run_command",
        json!({"target_id":t,"command":"whoami"}),
    )
    .await
    .unwrap();
    assert_eq!(first["state"], "awaiting_approval");
    assert_eq!(queued["state"], "awaiting_approval");
    let rid = first["run_id"].as_str().unwrap();
    let rid2 = queued["run_id"].as_str().unwrap();
    b.trust_and_approve(rid).unwrap();
    wait(&b, "a", rid).await;
    assert_eq!(b.review()["grants"][0]["approval_mode"], "trusted");

    // Another command already queued in `awaiting_approval` must still be approvable.
    b.approve(rid2, true).unwrap();
    wait(&b, "a", rid2).await;
    assert_eq!(fake.execs.load(Ordering::SeqCst), 2);

    // Subsequent command executes immediately without manual approval.
    let second = call(
        &b,
        "a",
        "run_command",
        json!({"target_id":t,"command":"id"}),
    )
    .await
    .unwrap();
    assert_eq!(second["state"], "completed");
    assert_eq!(fake.execs.load(Ordering::SeqCst), 3);

    // Renaming updates label non-destructively.
    b.rename_owner("a", "Claude Code").unwrap();
    assert_eq!(b.review()["grants"][0]["label"], "Claude Code");

    // Ticket advancement across one expected suspend succeeds, and rejects extra revocations.
    let before = b.grant_ticket().unwrap();
    b.suspend();
    b.resume();
    assert!(b.advance_ticket_after_suspend(&before).is_ok());
    b.revoke(None);
    assert!(b.advance_ticket_after_suspend(&before).is_err());
}

/// One integration can combine `Trusted` dev hosts and `Manual` prod hosts via
/// per-target approval overrides; `list_targets` exposes each host's effective mode.
#[tokio::test]
async fn per_host_approval_modes_mix_trusted_and_manual_in_one_integration() {
    struct Named(Fake);
    impl Executor for Named {
        fn revision(&self) -> Result<[u64; 2]> {
            self.0.revision()
        }
        fn resolve(&self, vault: &str, profile: &str) -> Result<Target> {
            let mut t = self.0.resolve(vault, profile)?;
            t.info.label = profile.into();
            t.fingerprint = format!("{vault}:{profile}").into_bytes();
            Ok(t)
        }
        fn connect(
            &self,
            t: &Target,
            s: Cancel,
            d: Option<Instant>,
            a: &str,
        ) -> Result<Arc<dyn Connection>> {
            self.0.connect(t, s, d, a)
        }
    }

    let exec = Arc::new(Named(Fake::default()));
    let b = Broker::new(exec.clone());
    let ticket = b.grant_ticket().unwrap();
    let mut modes = std::collections::BTreeMap::new();
    modes.insert(("v".into(), "dev".into()), ApprovalMode::Trusted);
    modes.insert(("v".into(), "prod".into()), ApprovalMode::Manual);
    b.grant_configured(
        "a",
        "Claude Code".into(),
        vec![("v".into(), "dev".into()), ("v".into(), "prod".into())],
        Some(600),
        &ticket,
        GrantOptions {
            approval_mode: ApprovalMode::Manual,
            target_approval_modes: modes,
            ..GrantOptions::default()
        },
    )
    .unwrap();

    let list = call(&b, "a", "list_targets", json!({})).await.unwrap();
    let targets = list["targets"].as_array().unwrap();
    let dev = targets.iter().find(|t| t["alias"] == "dev").unwrap();
    let prod = targets.iter().find(|t| t["alias"] == "prod").unwrap();
    assert_eq!(dev["approval_mode"], "trusted");
    assert_eq!(prod["approval_mode"], "manual");

    let dev_tid = dev["target_id"].as_str().unwrap();
    let prod_tid = prod["target_id"].as_str().unwrap();

    // Dev runs immediately without confirmation.
    let r_dev = call(
        &b,
        "a",
        "run_command",
        json!({"target_id": dev_tid, "command": "pwd"}),
    )
    .await
    .unwrap();
    assert_eq!(r_dev["state"], "completed");
    assert_eq!(exec.0.execs.load(Ordering::SeqCst), 1);

    // Prod waits for native manual approval.
    let r_prod = call(
        &b,
        "a",
        "run_command",
        json!({"target_id": prod_tid, "command": "pwd"}),
    )
    .await
    .unwrap();
    assert_eq!(r_prod["state"], "awaiting_approval");
    assert_eq!(exec.0.execs.load(Ordering::SeqCst), 1);

    // Approving prod runs it.
    let prod_rid = r_prod["run_id"].as_str().unwrap();
    b.approve(prod_rid, true).unwrap();
    wait(&b, "a", prod_rid).await;
    assert_eq!(exec.0.execs.load(Ordering::SeqCst), 2);

    // Tightening dev from Trusted -> Manual must revoke existing sessions.
    let s_dev = call(&b, "a", "open_ssh_session", json!({"target_id": dev_tid}))
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!s_dev.is_empty());
    let ticket = b.grant_ticket().unwrap();
    let mut tightened_modes = std::collections::BTreeMap::new();
    tightened_modes.insert(("v".into(), "prod".into()), ApprovalMode::Manual);
    b.grant_configured(
        "a",
        "Claude Code".into(),
        vec![("v".into(), "dev".into()), ("v".into(), "prod".into())],
        Some(600),
        &ticket,
        GrantOptions {
            approval_mode: ApprovalMode::Manual,
            target_approval_modes: tightened_modes,
            ..GrantOptions::default()
        },
    )
    .unwrap();
    let sessions = call(&b, "a", "list_ssh_sessions", json!({})).await.unwrap();
    assert!(sessions["sessions"].as_array().unwrap().is_empty());
}

/// Explicit target inside a `Manual` vault scope inherits the vault's `Manual`
/// policy even when the integration default is `Trusted`, and `trust_and_approve`
/// with per-host overrides survives subsequent revision reconciliation.
#[tokio::test]
async fn vault_scope_mode_precedence_and_trust_and_approve_survive_reconcile() {
    use unissh_automation::VaultScope;

    struct ScopedFake {
        inner: Fake,
        saved: std::sync::Mutex<Vec<SavedAccess>>,
    }
    impl Executor for ScopedFake {
        fn load_access(&self) -> Result<Vec<SavedAccess>> {
            Ok(self.saved.lock().unwrap().clone())
        }
        fn save_access(&self, access: &[SavedAccess]) -> Result<()> {
            *self.saved.lock().unwrap() = access.to_vec();
            Ok(())
        }
        fn revision(&self) -> Result<[u64; 2]> {
            self.inner.revision()
        }
        fn resolve(&self, vault: &str, profile: &str) -> Result<Target> {
            let mut t = self.inner.resolve(vault, profile)?;
            t.info.label = profile.into();
            t.fingerprint = format!("{vault}:{profile}").into_bytes();
            Ok(t)
        }
        fn list_vault_targets(&self, vault_id: &str) -> Result<Vec<String>> {
            if vault_id == "prod" {
                Ok(vec!["db1".into(), "db2".into()])
            } else {
                Ok(Vec::new())
            }
        }
        fn vault_trust_fingerprint(&self, vault_id: &str) -> Result<Vec<u8>> {
            Ok(format!("trust:{vault_id}").into_bytes())
        }
        fn connect(
            &self,
            t: &Target,
            s: Cancel,
            d: Option<Instant>,
            a: &str,
        ) -> Result<Arc<dyn Connection>> {
            self.inner.connect(t, s, d, a)
        }
    }

    let exec = Arc::new(ScopedFake {
        inner: Fake::default(),
        saved: std::sync::Mutex::new(Vec::new()),
    });
    let b = Broker::new(exec.clone());
    let ticket = b.grant_ticket().unwrap();
    // Default is Trusted, prod vault scope is Manual, and ("prod", "db1") is also passed explicitly.
    b.grant_configured(
        "a",
        "Agent".into(),
        vec![("prod".into(), "db1".into())],
        Some(600),
        &ticket,
        GrantOptions {
            approval_mode: ApprovalMode::Trusted,
            vault_scopes: vec![VaultScope {
                vault_id: "prod".into(),
                approval_mode: Some(ApprovalMode::Manual),
            }],
            ..GrantOptions::default()
        },
    )
    .unwrap();

    let list = call(&b, "a", "list_targets", json!({})).await.unwrap();
    let targets = list["targets"].as_array().unwrap();
    let db1 = targets.iter().find(|t| t["alias"] == "db1").unwrap();
    let db2 = targets.iter().find(|t| t["alias"] == "db2").unwrap();
    // Both db1 and db2 must inherit the prod vault scope's Manual mode.
    assert_eq!(db1["approval_mode"], "manual");
    assert_eq!(db2["approval_mode"], "manual");

    let db1_tid = db1["target_id"].as_str().unwrap().to_owned();
    let db2_tid = db2["target_id"].as_str().unwrap().to_owned();

    // Promote only db1 via trust_and_approve; db2 must stay Manual.
    let pending = call(
        &b,
        "a",
        "run_command",
        json!({"target_id": db1_tid, "command": "pwd"}),
    )
    .await
    .unwrap();
    assert_eq!(pending["state"], "awaiting_approval");
    b.trust_and_approve(pending["run_id"].as_str().unwrap())
        .unwrap();
    wait(&b, "a", pending["run_id"].as_str().unwrap()).await;

    // Bump DB revision to force `reconcile_revision`: db1 must stay Trusted and db2 must stay Manual.
    exec.inner.revision.fetch_add(1, Ordering::SeqCst);
    let after = call(&b, "a", "list_targets", json!({})).await.unwrap();
    let after_targets = after["targets"].as_array().unwrap();
    assert_eq!(
        after_targets
            .iter()
            .find(|t| t["target_id"] == db1_tid)
            .unwrap()["approval_mode"],
        "trusted"
    );
    assert_eq!(
        after_targets
            .iter()
            .find(|t| t["target_id"] == db2_tid)
            .unwrap()["approval_mode"],
        "manual"
    );
}
