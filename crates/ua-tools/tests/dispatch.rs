//! The dispatch family through the governed registry path: the run state
//! machine, fencing, identity binding, cancellation, lease expiry and real
//! harness spawns (unix only).

use std::time::Duration;

use serde_json::{Value, json};
use ua_core::config::HarnessConfig;
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::families::dispatch::{executor, reap_expired_leases};
use ua_tools::{Hub, Registry, builtin_registry};

struct H {
    hub: Hub,
    reg: Registry,
    dir: tempfile::TempDir,
}

fn harness(argv: &[&str], timeout_s: u64) -> HarnessConfig {
    HarnessConfig {
        argv: argv.iter().map(|s| s.to_string()).collect(),
        timeout_s,
        ..HarnessConfig::default()
    }
}

impl H {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(f: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into()];
        cfg.harnesses.insert("env".into(), harness(&["/usr/bin/env"], 20));
        cfg.harnesses
            .insert("echo".into(), harness(&["/bin/sh", "-c", "echo ok; echo \"$1\"", "sh", "{prompt}"], 20));
        cfg.harnesses.insert("exit3".into(), harness(&["/bin/sh", "-c", "echo bad >&2; exit 3"], 20));
        cfg.harnesses.insert("sleep".into(), harness(&["/bin/sh", "-c", "exec sleep 30"], 60));
        cfg.harnesses.insert(
            "hang".into(),
            harness(&["/bin/sh", "-c", "sleep 30 & echo $! > grandchild.pid; wait"], 1),
        );
        let mut noisy = harness(&["/bin/sh", "-c", "yes | head -c 10000"], 20);
        noisy.output_cap_bytes = 100;
        cfg.harnesses.insert("noisy".into(), noisy);
        f(&mut cfg);
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) failed: {e}"),
        }
    }

    async fn err(&self, who: &Caller, tool: &str, args: Value) -> UaError {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => panic!("{tool}({args}) should fail, got {v}"),
            Err(e) => e,
        }
    }

    /// Call an always-gated tool: park it, approve it as the operator, retry.
    async fn gated(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        let parked = self.call(who, tool, args.clone()).await.unwrap_err();
        let UaError::ApprovalRequired { approval_id, .. } = parked else {
            panic!("expected an approval: {parked}")
        };
        self.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        self.call(who, tool, args).await
    }

    async fn task(&self) -> i64 {
        let id =
            self.ok(&lead(), "task_add", json!({ "title": "Port the widget" })).await["id"].as_i64().unwrap();
        let wt = self.dir.path().join(format!("wt-{id}"));
        std::fs::create_dir_all(&wt).unwrap();
        self.sql(&format!("UPDATE tasks SET worktree_path = '{}' WHERE id = {id}", wt.display()));
        id
    }

    async fn dispatch(&self, task_id: i64, harness: Option<&str>) -> Value {
        let mut args = json!({ "task_id": task_id, "agent": "agent-1" });
        if let Some(h) = harness {
            args["harness"] = json!(h);
        }
        self.gated(&agent("agent-1"), "dispatch_task", args).await.unwrap()
    }

    /// The approval row for `id`, payload parsed.
    fn approval_payload(&self, id: i64) -> Value {
        let text = self.scalar(&format!("SELECT payload FROM approvals WHERE id = {id}"));
        serde_json::from_str(text.as_str().unwrap()).unwrap()
    }

    /// The payloads of the `agent.approval.refused` events, oldest first.
    fn refused(&self) -> Vec<Value> {
        self.hub
            .db()
            .read(|c| {
                ua_store::ledger::query(
                    c,
                    &ua_store::ledger::EventQuery {
                        channels: Some(vec!["agent.approval.refused".into()]),
                        ..Default::default()
                    },
                )
            })
            .unwrap()
            .into_iter()
            .map(|e| e.payload)
            .collect()
    }

    fn sql(&self, stmt: &str) {
        let stmt = stmt.to_string();
        self.hub
            .db()
            .write(move |tx| {
                tx.execute_batch(&stmt)?;
                Ok(())
            })
            .unwrap();
    }

    fn scalar(&self, q: &str) -> Value {
        let q = q.to_string();
        self.hub
            .db()
            .read(move |c| {
                Ok(c.query_row(&q, [], |r| {
                    Ok(match r.get_ref(0)? {
                        rusqlite::types::ValueRef::Null => Value::Null,
                        rusqlite::types::ValueRef::Integer(n) => json!(n),
                        rusqlite::types::ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                        other => json!(format!("{other:?}")),
                    })
                })?)
            })
            .unwrap()
    }

    async fn receipt(&self, run_id: &str) -> Value {
        self.ok(&human(), "dispatch_delivery_receipt", json!({ "run_id": run_id })).await
    }

    /// Poll the receipt until `done` holds (at most 20 s).
    async fn wait_for(&self, run_id: &str, done: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..200 {
            let r = self.receipt(run_id).await;
            if done(&r) {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("run {run_id} never reached the expected state: {}", self.receipt(run_id).await);
    }

    fn log(&self, receipt: &Value) -> String {
        std::fs::read_to_string(receipt["log_path"].as_str().unwrap()).unwrap()
    }
}

fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn lead() -> Caller {
    agent("lead-1")
}

fn human() -> Caller {
    Caller { kind: ActorKind::Human, profile: Profile::Operator, enforce_profile: false, ..agent("operator") }
}

fn reason(e: &UaError) -> String {
    match e {
        UaError::Denied { reason_code, .. } => reason_code.clone(),
        other => other.to_string(),
    }
}

fn states(receipt: &Value) -> Vec<String> {
    receipt["transitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["state"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn dispatch_task_is_always_gated_and_records_a_stub_run() {
    let h = H::new();
    let tid = h.task().await;
    let args = json!({ "task_id": tid, "agent": "agent-1" });
    let parked = h.err(&agent("agent-1"), "dispatch_task", args.clone()).await;
    assert_eq!(parked.code(), "approval_required");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM dispatch_runs"), json!(0), "nothing runs before approval");

    let run = h.dispatch(tid, None).await;
    assert_eq!(run["ok"], true);
    assert_eq!(run["state"], "launched");
    assert_eq!(run["stub"], true);
    assert_eq!(run["fence"], 1);
    let rid = run["run_id"].as_str().unwrap();
    assert!(rid.starts_with(&format!("run-{tid}-")), "{rid}");

    assert_eq!(h.scalar(&format!("SELECT claimed_by FROM tasks WHERE id = {tid}")), "agent-1");
    assert_eq!(h.scalar(&format!("SELECT current_run_id FROM tasks WHERE id = {tid}")), json!(rid));
    let r = h.receipt(rid).await;
    assert_eq!(states(&r), ["claimed", "launched"]);
    assert_eq!(r["approval_outcome"], "approved");
    assert!(r["approval_id"].is_i64(), "the consumed approval is linked to the run: {r}");
    assert_eq!(r["lease"]["active"], true);
    assert_eq!(r["terminal"], false);

    // One live run per task, refused before any approval is requested.
    let dup = h.err(&agent("agent-2"), "dispatch_task", json!({ "task_id": tid, "agent": "agent-2" })).await;
    assert!(dup.to_string().contains("task_claimed") || dup.to_string().contains("already_claimed"), "{dup}");

    // An unknown harness is refused.
    let tid2 = h.task().await;
    let bad = h
        .err(
            &agent("agent-1"),
            "dispatch_task",
            json!({ "task_id": tid2, "agent": "agent-1", "harness": "nope" }),
        )
        .await;
    assert_eq!(bad.code(), "invalid_argument");

    let list = h.ok(&human(), "dispatch_delivery_receipts_list", json!({ "task_id": tid })).await;
    assert_eq!(list["count"], 1);
    assert_eq!(list["terminal_count"], 0);
}

#[tokio::test]
async fn report_self_is_bound_to_the_run_agent() {
    let h = H::new();
    let tid = h.task().await;
    let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();

    let wrong = h
        .err(
            &agent("agent-2"),
            "dispatch_report_self",
            json!({ "state": "finished", "run_id": rid, "evidence": "abc" }),
        )
        .await;
    assert_eq!(reason(&wrong), "identity_mismatch");

    let anon = Caller::local("agent-1", Transport::Mcp);
    let e = h
        .err(&anon, "dispatch_report_self", json!({ "state": "finished", "run_id": rid, "evidence": "x" }))
        .await;
    assert_eq!(reason(&e), "unauthenticated");

    let me = agent("agent-1");
    let e = h.err(&me, "dispatch_report_self", json!({ "state": "finished", "run_id": rid })).await;
    assert_eq!(e.code(), "invalid_argument", "finished needs evidence");
    let e = h.err(&me, "dispatch_report_self", json!({ "state": "running", "run_id": rid })).await;
    assert_eq!(e.code(), "invalid_argument", "only finished, failed or blocked");
    let e = h.err(&me, "dispatch_report_self", json!({ "state": "failed", "run_id": "run-404" })).await;
    assert_eq!(e.code(), "not_found");

    let done = h
        .ok(
            &me,
            "dispatch_report_self",
            json!({ "state": "finished", "run_id": rid, "evidence": "commit 0123abc", "usage": { "tokens": 42 } }),
        )
        .await;
    assert_eq!(done["ok"], true, "{done}");
    assert_eq!(h.scalar(&format!("SELECT status FROM tasks WHERE id = {tid}")), "done");
    assert_eq!(h.scalar(&format!("SELECT evidence_ref FROM tasks WHERE id = {tid}")), "commit 0123abc");
    assert_eq!(h.scalar(&format!("SELECT current_run_id FROM tasks WHERE id = {tid}")), Value::Null);

    let r = h.receipt(&rid).await;
    assert_eq!(r["run_state"], "finished");
    assert_eq!(r["terminal"], true);
    assert_eq!(r["final_task_state"], "done");
    assert_eq!(r["usage"]["tokens"], 42);
    let receipts = r["receipts"].as_array().unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["source"], "self_report");
    assert_eq!(receipts[0]["reported_by"], "agent-1");
    assert_eq!(receipts[0]["receipt_hash"].as_str().unwrap().len(), 64);

    // A duplicate report is information, not a second edge.
    let again = h.ok(&me, "dispatch_report_self", json!({ "state": "failed", "run_id": rid })).await;
    assert_eq!(again["ok"], false);
    assert_eq!(again["outcome"]["reason"], "already_terminal");
}

#[tokio::test]
async fn illegal_transitions_are_refused() {
    let h = H::new();
    let tid = h.task().await;
    let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();
    let me = agent("agent-1");

    // A live run cannot be resumed.
    let e = h.err(&me, "dispatch_resume", json!({ "run_id": rid })).await;
    assert!(e.to_string().contains("already_active"), "{e}");

    h.ok(
        &me,
        "dispatch_report_self",
        json!({ "state": "blocked", "run_id": rid, "failure_reason": "needs input" }),
    )
    .await;
    // blocked is terminal for reports and cancels...
    let r = h
        .ok(&me, "dispatch_report_self", json!({ "state": "finished", "run_id": rid, "evidence": "x" }))
        .await;
    assert_eq!(r["outcome"]["reason"], "already_terminal");
    let c = h.ok(&me, "dispatch_cancel", json!({ "run_id": rid })).await;
    assert_eq!(c["ok"], false);
    assert_eq!(c["reason"], "already_terminal");
    // ...and not resumable.
    let e = h.err(&me, "dispatch_resume", json!({ "run_id": rid })).await;
    assert!(e.to_string().contains("unresumable_state_blocked"), "{e}");

    // A finished run never moves again.
    let tid2 = h.task().await;
    let rid2 = h.dispatch(tid2, None).await["run_id"].as_str().unwrap().to_string();
    h.ok(&me, "dispatch_report_self", json!({ "state": "finished", "run_id": rid2, "evidence": "pr/1" }))
        .await;
    let e = h.err(&me, "dispatch_resume", json!({ "run_id": rid2 })).await;
    assert!(e.to_string().contains("terminal_finished"), "{e}");
    assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid2}'")), "finished");

    // The operator-only tools refuse other profiles at the gateway...
    let e = h.err(&me, "dispatch_confirm_cancellation", json!({ "run_id": rid })).await;
    assert_eq!(reason(&e), "profile_denied");
    // ...and the operator profile alone is not an operator: a human is.
    for tool in ["dispatch_confirm_cancellation", "dispatch_retry_cancellation"] {
        let e = h.err(&operator_agent("ops-1"), tool, json!({ "run_id": rid })).await;
        assert_eq!(reason(&e), "operator_authorization_required", "{tool}");
    }
    // An operator can close out a blocked run, never a finished one.
    let e = h.err(&human(), "dispatch_confirm_cancellation", json!({ "run_id": rid2 })).await;
    assert!(e.to_string().contains("not_reconcilable"), "{e}");
}

#[tokio::test]
async fn cancel_confirm_and_resume_under_a_new_fence() {
    let h = H::new();
    let tid = h.task().await;
    let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();
    let me = agent("agent-1");

    // A pid this hub did not start, still alive: it must not be signalled,
    // and cessation cannot be confirmed.
    let foreign = std::process::id();
    h.sql(&format!("UPDATE dispatch_runs SET pid = {foreign} WHERE run_id = '{rid}'"));
    let e = h.err(&agent("agent-2"), "dispatch_cancel", json!({ "run_id": rid })).await;
    assert_eq!(reason(&e), "identity_mismatch");
    let c = h.ok(&me, "dispatch_cancel", json!({ "run_id": rid, "reason": "wrong branch" })).await;
    assert_eq!(c["ok"], true, "{c}");
    assert_eq!(c["state"], "cancelled");
    assert_eq!(c["termination"], "not_ours");
    assert_eq!(c["cessation"], "unknown");

    // Unconfirmed cessation keeps the slot and blocks a resume.
    let e = h.err(&me, "dispatch_resume", json!({ "run_id": rid })).await;
    assert!(e.to_string().contains("cessation_unconfirmed"), "{e}");
    let e = h.err(&me, "dispatch_task", json!({ "task_id": tid, "agent": "agent-1" })).await;
    assert!(e.to_string().contains("already_claimed"), "{e}");
    let again = h.ok(&me, "dispatch_cancel", json!({ "run_id": rid })).await;
    assert_eq!(again["reason"], "already_terminal");

    // The operator retries (still not ours), then confirms.
    let retry = h.ok(&human(), "dispatch_retry_cancellation", json!({ "run_id": rid })).await;
    assert_eq!(retry["cessation"], "unknown");
    let ok = h
        .ok(&human(), "dispatch_confirm_cancellation", json!({ "run_id": rid, "note": "host rebuilt" }))
        .await;
    assert_eq!(ok["cessation"], "confirmed");
    let e = h.err(&human(), "dispatch_confirm_cancellation", json!({ "run_id": rid })).await;
    assert!(e.to_string().contains("not_reconcilable"), "a confirmed cancellation is final: {e}");

    let resumed = h.gated(&me, "dispatch_resume", json!({ "run_id": rid })).await.unwrap();
    assert_eq!(resumed["ok"], true, "{resumed}");
    assert_eq!(resumed["fence"], 2);
    assert_eq!(resumed["state"], "launched");
    assert_eq!(h.scalar(&format!("SELECT attempt FROM dispatch_runs WHERE run_id = '{rid}'")), 2);
    assert_eq!(h.scalar(&format!("SELECT pid FROM dispatch_runs WHERE run_id = '{rid}'")), Value::Null);

    // A report from the first attempt is fenced off.
    let stale = h
        .ok(
            &me,
            "dispatch_report_self",
            json!({ "state": "finished", "run_id": rid, "evidence": "old", "fence": 1 }),
        )
        .await;
    assert_eq!(stale["ok"], false);
    assert_eq!(stale["outcome"]["reason"], "stale_fence");
    let fresh = h
        .ok(
            &me,
            "dispatch_report_self",
            json!({ "state": "finished", "run_id": rid, "evidence": "new", "fence": 2 }),
        )
        .await;
    assert_eq!(fresh["ok"], true, "{fresh}");

    let r = h.receipt(&rid).await;
    assert_eq!(
        states(&r),
        [
            "claimed",
            "launched",
            "cancel_requested",
            "cancelled",
            "cancelled",
            "cancelled",
            "resumed",
            "launched",
            "finished"
        ]
    );
    let sources: Vec<&str> =
        r["receipts"].as_array().unwrap().iter().map(|x| x["source"].as_str().unwrap()).collect();
    assert_eq!(sources, ["cancel", "operator", "operator", "self_report"]);
    assert_eq!(r["retry_count"], 1);
}

#[tokio::test]
async fn lease_expiry_hands_a_run_back() {
    let h = H::new();
    let me = agent("agent-1");

    let tid = h.task().await;
    let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();
    let untouched = reap_expired_leases(&h.hub).unwrap();
    assert!(untouched["reclaimed"].as_array().unwrap().is_empty(), "a live lease is left alone");

    h.sql(&format!(
        "UPDATE dispatch_runs SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = '{rid}'"
    ));
    let swept = reap_expired_leases(&h.hub).unwrap();
    assert_eq!(swept["reclaimed"][0]["run_id"], json!(rid), "{swept}");
    assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid}'")), "retryable");
    assert_eq!(
        h.scalar(&format!("SELECT failure_reason FROM dispatch_runs WHERE run_id = '{rid}'")),
        "lease_expired"
    );
    assert_eq!(h.scalar(&format!("SELECT current_run_id FROM tasks WHERE id = {tid}")), Value::Null);

    // A late report from the expired attempt is refused; a resume takes over.
    let late =
        h.ok(&me, "dispatch_report_self", json!({ "state": "failed", "run_id": rid, "fence": 0 })).await;
    assert_eq!(late["outcome"]["reason"], "stale_fence");
    let resumed = h.gated(&me, "dispatch_resume", json!({ "run_id": rid })).await.unwrap();
    assert_eq!(resumed["fence"], 2);

    // An expired run whose recorded pid is alive but not ours fails with an
    // unknown outcome, which a resume refuses.
    let tid2 = h.task().await;
    let rid2 = h.dispatch(tid2, None).await["run_id"].as_str().unwrap().to_string();
    h.sql(&format!(
        "UPDATE dispatch_runs SET pid = {}, lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = '{rid2}'",
        std::process::id()
    ));
    let swept = reap_expired_leases(&h.hub).unwrap();
    assert_eq!(swept["failed"][0]["run_id"], json!(rid2), "{swept}");
    let e = h.err(&me, "dispatch_resume", json!({ "run_id": rid2 })).await;
    assert!(e.to_string().contains("outcome_unknown"), "{e}");

    // An unfinished cancellation is reconciled first, never reclaimed.
    let tid3 = h.task().await;
    let rid3 = h.dispatch(tid3, None).await["run_id"].as_str().unwrap().to_string();
    h.sql(&format!(
        "UPDATE dispatch_runs SET termination_outcome = 'requested', lease_expires_at = '2000-01-01T00:00:00+00:00' \
         WHERE run_id = '{rid3}'"
    ));
    let swept = reap_expired_leases(&h.hub).unwrap();
    assert_eq!(swept["reconciled"][0]["run_id"], json!(rid3), "{swept}");
    assert_eq!(swept["reconciled"][0]["cessation"], "confirmed");
    assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid3}'")), "cancelled");
}

/// While a run's outcome is unknown its task takes no new dispatch. An
/// operator's recorded confirmation is the way out; the run stays failed.
#[tokio::test]
async fn an_unknown_outcome_blocks_a_new_dispatch_until_an_operator_resolves_it() {
    let h = H::new();
    let me = agent("agent-1");
    let tid = h.task().await;
    let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();
    // The recorded pid is alive and cannot be identified: nobody can tell.
    h.sql(&format!(
        "UPDATE dispatch_runs SET pid = {}, lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = '{rid}'",
        std::process::id()
    ));
    let swept = reap_expired_leases(&h.hub).unwrap();
    assert_eq!(swept["failed"][0]["run_id"], json!(rid), "{swept}");

    let args = json!({ "task_id": tid, "agent": "agent-1" });
    let e = h.err(&me, "dispatch_task", args.clone()).await;
    assert_eq!(e.code(), "conflict", "{e}");
    for part in ["outcome_unknown", rid.as_str(), "dispatch_confirm_cancellation"] {
        assert!(e.to_string().contains(part), "the refusal names {part}: {e}");
    }

    // A retry cannot prove anything here, so it changes nothing.
    let r = h.ok(&human(), "dispatch_retry_cancellation", json!({ "run_id": rid })).await;
    assert_eq!(r["cessation"], "unknown", "{r}");
    h.err(&me, "dispatch_task", args.clone()).await;

    // Only an operator resolves it, with a note that is recorded.
    let confirm = json!({ "run_id": rid, "note": "checked the host, nothing runs" });
    h.err(&me, "dispatch_confirm_cancellation", confirm.clone()).await;
    let c = h.ok(&human(), "dispatch_confirm_cancellation", confirm.clone()).await;
    assert_eq!(c["cessation"], "confirmed", "{c}");
    assert_eq!(c["state"], "failed", "the run keeps its outcome: {c}");
    assert_eq!(
        h.scalar(&format!("SELECT failure_reason FROM dispatch_runs WHERE run_id = '{rid}'")),
        "lease_expired_outcome_unknown"
    );
    assert_eq!(
        h.scalar("SELECT COUNT(*) FROM event_log WHERE payload LIKE '%checked the host, nothing runs%'"),
        json!(1)
    );
    h.err(&human(), "dispatch_confirm_cancellation", confirm).await;

    let next = h.dispatch(tid, None).await;
    assert_eq!(next["ok"], true, "{next}");
    assert_ne!(next["run_id"], json!(rid));
}

fn operator_agent(label: &str) -> Caller {
    // An operator-profile agent session that does not enforce profiles (the
    // shipped operator allowlist hides dispatch_task and dispatch_cancel).
    Caller { profile: Profile::Operator, enforce_profile: false, ..agent(label) }
}

#[tokio::test]
async fn the_approval_binds_the_resolved_workdir_argv_and_prompt() {
    let h = H::new();
    let me = agent("agent-1");
    let tid = h.task().await;
    let args = json!({ "task_id": tid, "agent": "agent-1", "harness": "echo" });

    let parked = h.err(&me, "dispatch_task", args.clone()).await;
    let UaError::ApprovalRequired { approval_id, .. } = parked else { panic!("{parked}") };
    let p = h.approval_payload(approval_id);
    let wt = std::fs::canonicalize(h.dir.path().join(format!("wt-{tid}"))).unwrap();
    assert_eq!(p["workdir"], json!(wt.display().to_string()), "{p}");
    assert_eq!(p["argv"][0], "/bin/sh");
    assert_eq!(p["prompt_source"], "task");
    assert_eq!(p["prompt_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(p["timeout_s"], 20, "the wall-clock limit is bound: {p}");
    assert_eq!(p["output_cap_bytes"], 1024 * 1024, "{p}");
    // The approver sees the prompt the hub built from the task.
    let preview = p["prompt_text"].as_str().unwrap();
    assert!(preview.starts_with(&format!("Task #{tid}: Port the widget")), "{p}");
    assert!(preview.contains("dispatch_report_self"), "{p}");
    assert_eq!(p["prompt_bytes"], json!(preview.len()), "a short prompt is shown whole");
    assert!(p["run_id"].as_str().unwrap().starts_with(&format!("run-{tid}-")));
    assert!(p.get("passes_token_of").is_none(), "no token is passed: {p}");
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;

    // The task changes after the approval: the default prompt no longer
    // hashes to what was approved, so the pass is refused.
    h.sql(&format!("UPDATE tasks SET notes = 'also delete the backups' WHERE id = {tid}"));
    let e = h.err(&me, "dispatch_task", args.clone()).await;
    assert_eq!(reason(&e), "approval_binding_changed", "{e}");
    assert!(e.to_string().contains("prompt_sha256"), "{e}");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM dispatch_runs"), json!(0), "nothing ran");
    // The refusal is ledgered with the pass it no longer matches.
    let refused = h.refused();
    let r = refused.last().expect("a binding_changed refusal event");
    assert_eq!(
        (r["reason"].as_str(), r["approval_id"].as_i64()),
        (Some("binding_changed"), Some(approval_id)),
        "{r}"
    );
    assert_eq!((r["tool"].as_str(), r["task_id"].as_i64()), (Some("dispatch_task"), Some(tid)), "{r}");
    assert_eq!(r["changed_fields"], json!(["prompt_sha256", "prompt_bytes", "prompt_text"]), "{r}");
    assert_ne!(r["approved_payload_sha256"], r["presented_payload_sha256"], "{r}");
    assert!(!r.to_string().contains("backups"), "no payload content: {r}");
    assert_eq!(
        h.scalar(&format!("SELECT status FROM approvals WHERE id = {approval_id}")),
        "approved",
        "the stale pass is not consumed"
    );

    // A moved worktree is caught the same way.
    let tid2 = h.task().await;
    let args2 = json!({ "task_id": tid2, "agent": "agent-1", "harness": "echo" });
    let UaError::ApprovalRequired { approval_id: a2, .. } = h.err(&me, "dispatch_task", args2.clone()).await
    else {
        panic!()
    };
    h.ok(&human(), "approval_resolve", json!({ "id": a2, "decision": "approve" })).await;
    let other = h.dir.path().join("elsewhere");
    std::fs::create_dir_all(&other).unwrap();
    h.sql(&format!("UPDATE tasks SET worktree_path = '{}' WHERE id = {tid2}", other.display()));
    let e = h.err(&me, "dispatch_task", args2).await;
    assert!(e.to_string().contains("workdir"), "{e}");

    // Approving the request for the current values lets the call run,
    // linked to that approval.
    let current = h.scalar(&format!(
        "SELECT id FROM approvals WHERE status = 'pending' AND json_extract(payload, '$.task_id') = {tid}"
    ));
    h.ok(&human(), "approval_resolve", json!({ "id": current, "decision": "approve" })).await;
    let run = h.ok(&me, "dispatch_task", args).await;
    assert_eq!(run["ok"], true, "{run}");
    let rid = run["run_id"].as_str().unwrap().to_string();
    let r = h.wait_for(&rid, |r| r["terminal"] == true).await;
    assert_eq!(r["approval_outcome"], "approved");
    let linked = r["approval_id"].as_i64().unwrap();
    assert_eq!(h.approval_payload(linked)["run_id"], json!(rid));
    assert_eq!(
        h.scalar(&format!("SELECT prompt_sha256 FROM dispatch_runs WHERE run_id = '{rid}'")),
        h.approval_payload(linked)["prompt_sha256"]
    );
}

#[tokio::test]
async fn a_task_prompt_and_an_args_prompt_are_both_shown_whole() {
    let h = H::new();
    let me = agent("agent-1");
    let tid = h.task().await;
    h.sql(&format!("UPDATE tasks SET notes = '{}' WHERE id = {tid}", "\u{e9}".repeat(3000)));
    let args = json!({ "task_id": tid, "agent": "agent-1" });
    let UaError::ApprovalRequired { approval_id, .. } = h.err(&me, "dispatch_task", args).await else {
        panic!()
    };
    let p = h.approval_payload(approval_id);
    let text = p["prompt_text"].as_str().unwrap();
    assert!(text.contains(&"\u{e9}".repeat(3000)), "nothing is cut from the approver's view: {p}");
    assert_eq!(p["prompt_bytes"], json!(text.len()), "{p}");
    assert!(p.get("prompt").is_none());

    let tid2 = h.task().await;
    let args = json!({ "task_id": tid2, "agent": "agent-1", "prompt": "do the thing" });
    let UaError::ApprovalRequired { approval_id, .. } = h.err(&me, "dispatch_task", args).await else {
        panic!()
    };
    let p = h.approval_payload(approval_id);
    assert_eq!(p["prompt"], "do the thing");
    assert_eq!(p["prompt_source"], "args");
    assert!(p.get("prompt_text").is_none() && p.get("prompt_bytes").is_none(), "{p}");
}

/// The stale-pass check reads only unexpired passes, and only the latest
/// few, inside the write transaction.
#[tokio::test]
async fn stale_pass_detection_is_bounded() {
    let h = H::new();
    let me = agent("agent-1");
    let tid = h.task().await;
    let args = json!({ "task_id": tid, "agent": "agent-1" });
    let UaError::ApprovalRequired { approval_id, .. } = h.err(&me, "dispatch_task", args.clone()).await
    else {
        panic!()
    };
    h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    h.sql(&format!("UPDATE tasks SET notes = 'changed' WHERE id = {tid}"));
    let e = h.err(&me, "dispatch_task", args.clone()).await;
    assert_eq!(reason(&e), "approval_binding_changed", "{e}");

    // Fifty newer passes for other calls push it out of the scan.
    let now = ua_core::time::now();
    let rows: Vec<String> = (0..50)
        .map(|i| {
            format!(
                "INSERT INTO approvals (tool, payload, requested_by, status, created_at, updated_at, resolved_at) \
                 VALUES ('dispatch_task', '{{\"task_id\":{}}}', 'agent-1', 'approved', '{now}', '{now}', '{now}');",
                10_000 + i
            )
        })
        .collect();
    h.sql(&rows.join("\n"));
    let e = h.err(&me, "dispatch_task", args.clone()).await;
    assert!(matches!(e, UaError::ApprovalRequired { .. }), "{e}");
    h.sql("DELETE FROM approvals WHERE json_extract(payload, '$.task_id') >= 10000");
    let e = h.err(&me, "dispatch_task", args.clone()).await;
    assert_eq!(reason(&e), "approval_binding_changed", "{e}");

    // An expired pass is not reported either.
    h.sql(&format!(
        "UPDATE approvals SET resolved_at = '2000-01-01T00:00:00+00:00' WHERE id = {approval_id}"
    ));
    let e = h.err(&me, "dispatch_task", args).await;
    assert!(matches!(e, UaError::ApprovalRequired { .. }), "{e}");
}

#[tokio::test]
async fn a_receipt_without_a_linked_approval_is_unlinked() {
    let h = H::new();
    let tid = h.task().await;
    let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();
    assert_eq!(h.receipt(&rid).await["approval_outcome"], "approved");
    h.sql(&format!("UPDATE approvals SET run_id = NULL WHERE run_id = '{rid}'"));
    let r = h.receipt(&rid).await;
    assert_eq!(r["approval_outcome"], "unlinked", "{r}");
    assert_eq!(r["approval_id"], Value::Null);
    assert_eq!(r["policy_outcome"], "approved", "the claim itself happened");
}

#[tokio::test]
async fn dispatch_task_checks_the_caller_against_the_agent() {
    let h = H::with(|c| {
        let mut h = harness(&["/usr/bin/env"], 20);
        h.pass_agent_token = true;
        c.harnesses.insert("tokened".into(), h);
    });
    let tid = h.task().await;
    let args = json!({ "task_id": tid, "agent": "agent-1" });

    let anon = Caller::local("agent-1", Transport::Mcp);
    assert_eq!(reason(&h.err(&anon, "dispatch_task", args.clone()).await), "unauthenticated");
    // Another developer cannot dispatch work in agent-1's name.
    assert_eq!(reason(&h.err(&lead(), "dispatch_task", args.clone()).await), "identity_mismatch");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals"), json!(0), "a refused caller requests nothing");

    // The agent itself and a human may; the operator profile grants nothing.
    for who in [agent("agent-1"), Caller { label: "lead-human".into(), ..human() }] {
        let e = h.err(&who, "dispatch_task", args.clone()).await;
        assert_eq!(e.code(), "approval_required", "{}: {e}", who.label);
    }
    assert_eq!(
        reason(&h.err(&operator_agent("ops-1"), "dispatch_task", args.clone()).await),
        "identity_mismatch"
    );
    // Nor an unattended routine running under the human's label.
    let routine = Caller { kind: ActorKind::Agent, ..human() };
    assert_eq!(reason(&h.err(&routine, "dispatch_task", args.clone()).await), "identity_mismatch");

    // A harness that passes a run credential says so on the approval.
    let tid2 = h.task().await;
    let e = h
        .err(
            &agent("agent-1"),
            "dispatch_task",
            json!({ "task_id": tid2, "agent": "agent-1", "harness": "tokened" }),
        )
        .await;
    let UaError::ApprovalRequired { approval_id, .. } = e else { panic!("{e}") };
    let payload = h.approval_payload(approval_id);
    assert_eq!(payload["passes_session_credential_of"], "agent-1");
    assert!(payload.get("passes_token_of").is_none(), "{payload}");
}

#[tokio::test]
async fn a_workdir_inside_the_hub_home_is_refused() {
    let h = H::new();
    let tid = h.task().await;
    let inside = h.hub.cfg().home.join("projects").join("x");
    std::fs::create_dir_all(&inside).unwrap();
    h.sql(&format!("UPDATE tasks SET worktree_path = '{}' WHERE id = {tid}", inside.display()));
    let e = h
        .err(
            &agent("agent-1"),
            "dispatch_task",
            json!({ "task_id": tid, "agent": "agent-1", "harness": "echo" }),
        )
        .await;
    assert_eq!(e.code(), "invalid_argument");
    assert!(e.to_string().contains("hub home"), "{e}");
}

#[cfg(unix)]
mod spawn {
    use super::*;

    #[tokio::test]
    async fn a_harness_runs_with_a_scrubbed_environment() {
        let h = H::with(|c| c.agent_tokens = Some("agent-1:tok-agent-one".to_string().into()));
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some(), "the test process carries cargo variables");
        let tid = h.task().await;
        let run = h.dispatch(tid, Some("env")).await;
        assert_eq!(run["ok"], true, "{run}");
        assert_eq!(run["spawned"], true);
        let rid = run["run_id"].as_str().unwrap().to_string();

        let r = h.wait_for(&rid, |r| r["terminal"] == true).await;
        assert_eq!(r["run_state"], "finished", "{r}");
        assert_eq!(r["exit"]["code"], 0);
        assert_eq!(r["final_task_state"], "done");
        assert_eq!(r["receipts"][0]["source"], "supervisor");
        assert!(r["evidence_ref"].as_str().unwrap().starts_with("run-log:"));

        let log = h.log(&r);
        let names: Vec<&str> =
            log.lines().skip(1).filter_map(|l| l.split_once('=').map(|(k, _)| k)).collect();
        let mut allowed: Vec<&str> = executor::SAFE_ENV.to_vec();
        allowed.extend(executor::BINDING_ENV);
        for n in &names {
            assert!(allowed.contains(n), "{n} reached the child");
        }
        assert!(log.contains(&format!("UA_DISPATCH_RUN_ID={rid}")));
        assert!(log.contains("UA_DISPATCH_FENCE=1"));
        assert!(log.contains("UA_AGENT_LABEL=agent-1"));
        assert!(!log.contains("CARGO_MANIFEST_DIR"));
        assert!(!log.contains("tok-agent-one"), "the agent token is passed only when the harness opts in");
    }

    #[tokio::test]
    async fn exit_codes_and_output_are_captured() {
        let h = H::new();
        let me = agent("agent-1");
        let tid = h.task().await;
        let args =
            json!({ "task_id": tid, "agent": "agent-1", "harness": "echo", "prompt": "a; rm -rf / && b" });
        let run = h.gated(&me, "dispatch_task", args).await.unwrap();
        let r = h.wait_for(run["run_id"].as_str().unwrap(), |r| r["terminal"] == true).await;
        assert_eq!(r["run_state"], "finished");
        let log = h.log(&r);
        assert!(log.contains("ok\n"), "{log}");
        assert!(log.contains("a; rm -rf / && b\n"), "the prompt is one literal argument: {log}");

        let tid = h.task().await;
        let rid = h.dispatch(tid, Some("exit3")).await["run_id"].as_str().unwrap().to_string();
        let r = h.wait_for(&rid, |r| r["terminal"] == true).await;
        assert_eq!(r["run_state"], "failed");
        assert_eq!(r["exit"]["code"], 3);
        assert_eq!(r["failure_reason"], "exit_code:3");
        assert!(h.log(&r).contains("bad"), "stderr is logged");
        assert_eq!(r["final_task_state"], "doing", "a failed run does not close the task");
        // The supervisor's report is final: a late self-report is refused.
        let late = h
            .ok(&me, "dispatch_report_self", json!({ "state": "finished", "run_id": rid, "evidence": "x" }))
            .await;
        assert_eq!(late["outcome"]["reason"], "already_terminal");

        let tid = h.task().await;
        let rid = h.dispatch(tid, Some("noisy")).await["run_id"].as_str().unwrap().to_string();
        let r = h.wait_for(&rid, |r| r["terminal"] == true).await;
        assert_eq!(r["exit"]["output_bytes"], 10000);
        assert_eq!(r["exit"]["output_truncated"], true);
        let body = h.log(&r);
        let header = body.lines().next().unwrap().len() + 1;
        assert_eq!(body.len() - header, 100, "the log keeps exactly the cap");
    }

    #[tokio::test]
    async fn a_timeout_kills_the_whole_process_group() {
        let h = H::new();
        let tid = h.task().await;
        let started = std::time::Instant::now();
        let rid = h.dispatch(tid, Some("hang")).await["run_id"].as_str().unwrap().to_string();
        let r = h.wait_for(&rid, |r| r["terminal"] == true).await;
        assert!(started.elapsed() < Duration::from_secs(15), "took {:?}", started.elapsed());
        assert_eq!(r["run_state"], "failed");
        assert_eq!(r["failure_reason"], "timeout_after_1s");
        assert_eq!(r["exit"]["timed_out"], true);
        assert_eq!(r["exit"]["signal"], 9);

        let pidfile = h.dir.path().join(format!("wt-{tid}")).join("grandchild.pid");
        let grandchild: i64 = std::fs::read_to_string(pidfile).unwrap().trim().parse().unwrap();
        let mut alive = true;
        for _ in 0..50 {
            alive = executor::pid_is_alive(Some(grandchild));
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!alive, "the backgrounded grandchild {grandchild} survived the timeout");
    }

    #[tokio::test]
    async fn cancel_stops_a_running_harness_and_resume_relaunches_it() {
        let h = H::new();
        let me = agent("agent-1");
        let tid = h.task().await;
        let run = h.dispatch(tid, Some("sleep")).await;
        assert_eq!(run["state"], "running", "{run}");
        let rid = run["run_id"].as_str().unwrap().to_string();
        let pid = run["pid"].as_i64().unwrap();
        assert!(executor::supervises(&rid, 1));

        let c = h.ok(&me, "dispatch_cancel", json!({ "run_id": rid })).await;
        assert_eq!(c["termination"], "killed", "{c}");
        assert_eq!(c["cessation"], "confirmed");
        let r = h.wait_for(&rid, |r| r["exit"]["signal"].is_i64()).await;
        assert_eq!(r["run_state"], "cancelled", "the supervisor's exit report does not overwrite the cancel");
        assert_eq!(r["exit"]["signal"], 9);
        assert!(!executor::pid_is_alive(Some(pid)));
        assert!(!executor::supervises(&rid, 1));

        let resumed = h.gated(&me, "dispatch_resume", json!({ "run_id": rid })).await.unwrap();
        assert_eq!(resumed["state"], "running", "{resumed}");
        assert_eq!(resumed["fence"], 2);
        let pid2 = resumed["pid"].as_i64().unwrap();
        assert_ne!(pid, pid2);
        let log = std::fs::read_to_string(resumed["log_path"].as_str().unwrap()).unwrap();
        assert!(log.contains("fence 1") && log.contains("fence 2"), "both attempts share the run log: {log}");

        // Clean up the second attempt.
        let c = h.ok(&me, "dispatch_cancel", json!({ "run_id": rid })).await;
        assert_eq!(c["cessation"], "confirmed");
        h.wait_for(&rid, |r| r["exit"]["signal"].is_i64()).await;
    }

    /// A failed `exit3` run, then a resume of it under the same database with
    /// the harness edited by `edit` (a restart with a new config file). The
    /// refusal must come before any resume approval is requested.
    async fn resume_after_edit(edit: impl FnOnce(&mut HarnessConfig)) -> (H, String, UaError) {
        let h = H::new();
        let tid = h.task().await;
        let rid = h.dispatch(tid, Some("exit3")).await["run_id"].as_str().unwrap().to_string();
        assert_eq!(h.wait_for(&rid, |r| r["terminal"] == true).await["run_state"], "failed");
        let mut cfg = h.hub.cfg().clone();
        edit(cfg.harnesses.get_mut("exit3").unwrap());
        let changed = Hub::new(cfg, h.hub.db().clone());
        let e = h
            .reg
            .call(&changed, &agent("agent-1"), "dispatch_resume", json!({ "run_id": rid }))
            .await
            .unwrap_err();
        assert_eq!(reason(&e), "approval_binding_changed", "refused, not parked: {e}");
        assert_eq!(
            h.scalar("SELECT COUNT(*) FROM approvals WHERE tool = 'dispatch_resume'"),
            json!(0),
            "no approval is requested for a resume bound to fail"
        );
        assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid}'")), "failed");
        assert_eq!(h.scalar(&format!("SELECT fence FROM dispatch_runs WHERE run_id = '{rid}'")), json!(1));
        (h, rid, e)
    }

    /// A resume relaunches under the hub's current config, so it must not run
    /// a harness whose argv or env allowlist differ from what the run's
    /// approval bound, and its own approval shows what will run.
    #[tokio::test]
    async fn a_resume_refuses_a_harness_changed_since_the_approval() {
        let (h, rid, e) = resume_after_edit(|hc| {
            hc.argv = vec!["/bin/sh".into(), "-c".into(), "echo something else".into()];
            hc.env_allowlist = vec!["EXTRA_SECRET".into()];
        })
        .await;
        assert!(e.to_string().contains("argv") && e.to_string().contains("env_allowlist"), "{e}");

        // Under the config the run was approved for, the approval shows the
        // binding and the attempt it resumes, and the resume goes ahead.
        let me = agent("agent-1");
        let parked = h.err(&me, "dispatch_resume", json!({ "run_id": rid })).await;
        let UaError::ApprovalRequired { approval_id, .. } = parked else { panic!("{parked}") };
        let p = h.approval_payload(approval_id);
        assert_eq!(p["run_id"], json!(rid), "{p}");
        assert_eq!(p["from_fence"], 1, "{p}");
        assert_eq!(p["harness"], "exit3", "{p}");
        assert_eq!(p["argv"][0], "/bin/sh", "{p}");
        assert_eq!(p["env_allowlist"], json!([]), "{p}");
        assert_eq!(p["timeout_s"], 20, "{p}");
        assert_eq!(p["output_cap_bytes"], 1024 * 1024, "{p}");
        assert!(p["workdir"].is_string(), "{p}");
        assert_eq!(p["prompt_sha256"].as_str().unwrap().len(), 64, "{p}");
        h.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        let resumed = h.ok(&me, "dispatch_resume", json!({ "run_id": rid })).await;
        assert_eq!(resumed["fence"], 2, "{resumed}");
        assert_eq!(
            h.scalar(&format!("SELECT run_id FROM approvals WHERE id = {approval_id}")),
            json!(rid),
            "the consumed pass is linked to the run"
        );
        h.wait_for(&rid, |r| r["terminal"] == true).await;
    }

    #[tokio::test]
    async fn a_resume_refuses_a_raised_timeout() {
        let (_h, _rid, e) = resume_after_edit(|hc| hc.timeout_s = 86_400).await;
        assert!(e.to_string().contains("timeout_s") && !e.to_string().contains("argv"), "{e}");
        let (_h, _rid, e) = resume_after_edit(|hc| hc.output_cap_bytes = 1 << 30).await;
        assert!(e.to_string().contains("output_cap_bytes"), "{e}");
    }

    /// A run approved before the limits were bound has no `timeout_s` in its
    /// approval: the approver never saw it, so the resume is refused.
    #[tokio::test]
    async fn a_resume_refuses_an_approval_without_the_limits() {
        let h = H::new();
        let tid = h.task().await;
        let rid = h.dispatch(tid, Some("exit3")).await["run_id"].as_str().unwrap().to_string();
        h.wait_for(&rid, |r| r["terminal"] == true).await;
        h.sql(&format!(
            "UPDATE approvals SET payload = json_remove(payload, '$.timeout_s', '$.output_cap_bytes') \
             WHERE tool = 'dispatch_task' AND run_id = '{rid}'"
        ));
        let e = h.err(&agent("agent-1"), "dispatch_resume", json!({ "run_id": rid })).await;
        assert_eq!(reason(&e), "approval_binding_changed", "{e}");
        assert!(e.to_string().contains("timeout_s, output_cap_bytes"), "{e}");
        // Refused inside the resume's write, which rolls back; the event stays.
        let refused = h.refused();
        let r = refused.last().expect("a binding_changed refusal event");
        assert_eq!(
            (r["reason"].as_str(), r["tool"].as_str()),
            (Some("binding_changed"), Some("dispatch_resume")),
            "{r}"
        );
        assert_eq!(r["changed_fields"], json!(["timeout_s", "output_cap_bytes"]), "{r}");
    }

    #[tokio::test]
    async fn an_operator_cancels_another_agents_running_harness() {
        let h = H::new();
        let tid = h.task().await;
        let run = h.dispatch(tid, Some("sleep")).await;
        assert_eq!(run["state"], "running", "{run}");
        let rid = run["run_id"].as_str().unwrap().to_string();
        let pid = run["pid"].as_i64().unwrap();

        let e = h.err(&agent("agent-2"), "dispatch_cancel", json!({ "run_id": rid })).await;
        assert_eq!(reason(&e), "identity_mismatch", "a peer still cannot cancel it");

        // The operator profile grants nothing: an operator-profile agent is a peer.
        let e = h.err(&operator_agent("ops-1"), "dispatch_cancel", json!({ "run_id": rid })).await;
        assert_eq!(reason(&e), "identity_mismatch");

        let c = h.ok(&human(), "dispatch_cancel", json!({ "run_id": rid, "reason": "runaway" })).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["termination"], "killed");
        assert_eq!(c["cessation"], "confirmed");
        assert_eq!(c["cancelled_by"], "operator");
        let r = h.wait_for(&rid, |r| r["exit"]["signal"].is_i64()).await;
        assert_eq!(r["run_state"], "cancelled");
        assert_eq!(r["cancelled_by"], "operator");
        assert!(r["receipts"].as_array().unwrap().iter().any(|x| x["reported_by"] == "operator"));
        assert!(!executor::pid_is_alive(Some(pid)));

        // A human can cancel too.
        let tid2 = h.task().await;
        let rid2 = h.dispatch(tid2, Some("sleep")).await["run_id"].as_str().unwrap().to_string();
        let c = h.ok(&human(), "dispatch_cancel", json!({ "run_id": rid2 })).await;
        assert_eq!(c["cessation"], "confirmed", "{c}");
        assert_eq!(c["cancelled_by"], "operator");
        h.wait_for(&rid2, |r| r["exit"]["signal"].is_i64()).await;
    }

    #[tokio::test]
    async fn run_logs_are_private_and_a_missing_program_is_a_config_failure() {
        use std::os::unix::fs::PermissionsExt;
        let h = H::with(|c| {
            c.harnesses.insert("missing".into(), harness(&["/nonexistent/agent-cli", "{prompt}"], 5));
        });
        let tid = h.task().await;
        let rid = h.dispatch(tid, Some("echo")).await["run_id"].as_str().unwrap().to_string();
        let r = h.wait_for(&rid, |r| r["terminal"] == true).await;
        let log = std::path::PathBuf::from(r["log_path"].as_str().unwrap());
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&log), 0o600);
        assert_eq!(mode(log.parent().unwrap()), 0o700);

        let tid = h.task().await;
        let run = h.dispatch(tid, Some("missing")).await;
        assert_eq!(run["ok"], false, "{run}");
        assert_eq!(run["reason"], "launch_failed");
        let rid = run["run_id"].as_str().unwrap();
        assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid}'")), "failed");
        assert_eq!(
            h.scalar(&format!("SELECT failure_class FROM dispatch_runs WHERE run_id = '{rid}'")),
            "config"
        );
    }

    /// A process group standing in for a harness an earlier hub process
    /// launched: `/bin/sh -c script` leads a new group. A thread reaps the
    /// leader when it exits, as init does once that hub is gone. Returns the
    /// leader's pid and start time, its stdin, and its stdout lines.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn spawn_group(
        script: &str,
    ) -> (i64, i64, std::process::ChildStdin, std::io::Lines<std::io::BufReader<std::process::ChildStdout>>)
    {
        use std::io::BufRead;
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = i64::from(child.id());
        let start = executor::proc_identity(pid).expect("the leader is running").start_time;
        let stdin = child.stdin.take().unwrap();
        let lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        (pid, start, stdin, lines)
    }

    /// Point a stub run at a recorded child and its supervising hub process,
    /// and let its lease run out.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn record_child(h: &H, rid: &str, pid: i64, start: i64, supervisor: (i64, i64)) {
        h.sql(&format!(
            "UPDATE dispatch_runs SET pid = {pid}, pgid = {pid}, pid_start_time = {start}, \
             supervisor_pid = {}, supervisor_start_time = {}, \
             lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = '{rid}'",
            supervisor.0, supervisor.1
        ));
    }

    /// A supervisor identity that is proven gone: this process's pid with a
    /// start time it never had (the pid was reused).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn gone_supervisor() -> (i64, i64) {
        (i64::from(std::process::id()), 1)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn wait_dead(pid: i64) -> bool {
        for _ in 0..50 {
            if !executor::pid_is_alive(Some(pid)) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    /// The launch records what the orphan proof needs: the child's pid,
    /// group and start time, and the supervising hub process.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn a_launch_records_the_child_identity() {
        let h = H::new();
        let tid = h.task().await;
        let run = h.dispatch(tid, Some("sleep")).await;
        let rid = run["run_id"].as_str().unwrap().to_string();
        let pid = run["pid"].as_i64().unwrap();
        let col = |c: &str| h.scalar(&format!("SELECT {c} FROM dispatch_runs WHERE run_id = '{rid}'"));
        assert_eq!(col("pgid"), json!(pid));
        assert_eq!(col("pid_start_time"), json!(executor::proc_identity(pid).unwrap().start_time));
        assert_eq!(col("supervisor_pid"), json!(std::process::id()));
        assert_eq!(col("supervisor_start_time"), json!(executor::own_identity().unwrap().1));
        let c = h.ok(&agent("agent-1"), "dispatch_cancel", json!({ "run_id": rid })).await;
        assert_eq!(c["termination"], "killed");
        h.wait_for(&rid, |r| r["exit"]["signal"].is_i64()).await;
    }

    /// A restarted hub finds a run whose child is still running: it proves
    /// the pid is its orphan (start time and group match, the supervisor is
    /// gone), kills the group and hands the run back.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn the_restart_sweep_kills_a_proven_orphan() {
        let h = H::new();
        let tid = h.task().await;
        let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();
        let (pid, start, _stdin, _out) = spawn_group("exec sleep 30");
        record_child(&h, &rid, pid, start, gone_supervisor());
        assert!(!executor::supervises(&rid, 1));

        let swept = reap_expired_leases(&h.hub).unwrap();
        assert_eq!(swept["reclaimed"][0]["run_id"], json!(rid), "{swept}");
        assert_eq!(swept["reclaimed"][0]["termination"], "killed_orphan");
        assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid}'")), "retryable");
        assert_eq!(
            h.scalar(&format!("SELECT failure_reason FROM dispatch_runs WHERE run_id = '{rid}'")),
            "lease_expired_orphan_killed"
        );
        assert!(wait_dead(pid).await, "the orphan {pid} survived the sweep");

        // Cessation is proven, so the run can be resumed.
        let resumed = h.gated(&agent("agent-1"), "dispatch_resume", json!({ "run_id": rid })).await.unwrap();
        assert_eq!(resumed["fence"], 2, "{resumed}");
    }

    /// The sweep reads its list once, then judges the runs one by one. A
    /// lease renewed in between wins: that run is neither killed nor ended.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn a_lease_renewed_during_the_sweep_wins() {
        let h = H::new();
        let mut runs = Vec::new();
        for _ in 0..2 {
            let tid = h.task().await;
            let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();
            let (pid, start, stdin, out) = spawn_group("exec sleep 30");
            record_child(&h, &rid, pid, start, gone_supervisor());
            runs.push((rid, pid, stdin, out));
        }
        // Ending the first run renews the other one, which is still on the
        // sweep's list as lapsed.
        h.sql(
            "CREATE TRIGGER renew_others AFTER UPDATE OF state ON dispatch_runs WHEN NEW.state = 'retryable' \
             BEGIN UPDATE dispatch_runs SET lease_expires_at = '2099-01-01T00:00:00+00:00' \
             WHERE run_id <> NEW.run_id; END",
        );
        let swept = reap_expired_leases(&h.hub).unwrap();
        let reclaimed = swept["reclaimed"].as_array().unwrap();
        assert_eq!(reclaimed.len(), 1, "only one lease was still lapsed: {swept}");
        let (rid, pid, ..) = runs.iter().find(|r| reclaimed[0]["run_id"] != json!(r.0)).unwrap();
        assert_eq!(h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid}'")), "launched");
        assert!(executor::pid_is_alive(Some(*pid)), "the renewed run's process was killed");

        h.sql("DROP TRIGGER renew_others");
        let c = h.ok(&agent("agent-1"), "dispatch_cancel", json!({ "run_id": rid })).await;
        assert_eq!(c["cessation"], "confirmed", "{c}");
    }

    /// A run that reported its own failure is over, but its process is not:
    /// the task takes no second one, and the supervisor stops the first.
    #[tokio::test]
    async fn a_run_that_reported_itself_over_has_its_process_stopped() {
        let h = H::with(|c| c.dispatch_lease_seconds = 6);
        let me = agent("agent-1");
        let tid = h.task().await;
        let run = h.dispatch(tid, Some("sleep")).await;
        let rid = run["run_id"].as_str().unwrap().to_string();
        let pid = run["pid"].as_i64();
        h.ok(&me, "dispatch_report_self", json!({ "state": "failed", "run_id": rid })).await;
        assert!(executor::pid_is_alive(pid), "the child outlives its report");

        let e = h.err(&me, "dispatch_resume", json!({ "run_id": rid })).await;
        assert!(e.to_string().contains("process_alive"), "{e}");
        let e = h.err(&me, "dispatch_task", json!({ "task_id": tid, "agent": "agent-1" })).await;
        assert!(e.to_string().contains("process_alive"), "{e}");

        let r = h.wait_for(&rid, |r| r["exit"]["signal"].is_i64()).await;
        assert_eq!(r["run_state"], "failed", "the report stands: {r}");
        assert!(!executor::pid_is_alive(pid));
        let resumed = h.gated(&me, "dispatch_resume", json!({ "run_id": rid })).await.unwrap();
        assert_eq!(resumed["fence"], 2, "{resumed}");
        h.ok(&me, "dispatch_cancel", json!({ "run_id": rid })).await;
    }

    /// An operator need not wait for the supervisor's next renewals.
    #[tokio::test]
    async fn an_operator_stops_a_process_that_outlived_its_report() {
        for state in ["failed", "blocked"] {
            let h = H::new();
            let me = agent("agent-1");
            let tid = h.task().await;
            let run = h.dispatch(tid, Some("sleep")).await;
            let rid = run["run_id"].as_str().unwrap().to_string();
            h.ok(&me, "dispatch_report_self", json!({ "state": state, "run_id": rid })).await;
            let reason =
                format!("SELECT COALESCE(failure_reason, '') FROM dispatch_runs WHERE run_id = '{rid}'");
            let reported = h.scalar(&reason);
            let r = h.ok(&human(), "dispatch_retry_cancellation", json!({ "run_id": rid })).await;
            assert_eq!((&r["termination"], &r["cessation"]), (&json!("killed"), &json!("confirmed")), "{r}");
            let r = h.wait_for(&rid, |r| r["exit"]["signal"].is_i64()).await;
            assert_eq!(r["run_state"], state, "the report stands: {r}");
            assert_eq!(h.scalar(&reason), reported, "{state}: the reported reason was overwritten");
            assert_eq!(h.dispatch(tid, None).await["ok"], true);
        }
    }

    /// A supervisor whose run moved on without it (a newer fence, or handed
    /// back) stops its child at the next renewal and records no outcome.
    #[tokio::test]
    async fn a_supervisor_that_lost_its_run_stops_the_child() {
        for (change, state) in [("fence = fence + 1", "running"), ("state = 'retryable'", "retryable")] {
            let h = H::with(|c| c.dispatch_lease_seconds = 3);
            let tid = h.task().await;
            let run = h.dispatch(tid, Some("sleep")).await;
            let rid = run["run_id"].as_str().unwrap().to_string();
            let pid = run["pid"].as_i64().unwrap();
            h.sql(&format!("UPDATE dispatch_runs SET {change} WHERE run_id = '{rid}'"));
            let mut dead = false;
            for _ in 0..100 {
                if !executor::pid_is_alive(Some(pid)) && !executor::supervises(&rid, 1) {
                    dead = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(dead, "{change}: the child of a lost run still runs");
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(
                h.scalar(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid}'")),
                state,
                "{change}: the old supervisor recorded an outcome"
            );
        }
    }

    /// The recorded leader exited but a child it forked still holds the
    /// group: the run is not reported stopped. Without proof that the
    /// supervising hub is gone nothing is signalled and the outcome is
    /// unknown; with it, the group is killed.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn a_group_outliving_its_leader_is_not_already_gone() {
        let h = H::new();
        let (pid, start, stdin, mut out) =
            spawn_group("sleep 30 </dev/null >/dev/null 2>&1 & echo $!; read x; exit 0");
        let member: i64 = out.next().unwrap().unwrap().trim().parse().unwrap();
        drop(stdin);
        assert!(wait_dead(pid).await, "the leader {pid} did not exit");
        assert!(executor::pid_is_alive(Some(member)));

        // The supervisor is still alive (here: the group member itself).
        let tid = h.task().await;
        let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();
        let live_sup = (member, executor::proc_identity(member).unwrap().start_time);
        record_child(&h, &rid, pid, start, live_sup);
        let swept = reap_expired_leases(&h.hub).unwrap();
        assert_eq!(swept["failed"][0]["run_id"], json!(rid), "{swept}");
        assert_eq!(swept["failed"][0]["termination"], "not_ours");
        assert_eq!(
            h.scalar(&format!("SELECT failure_reason FROM dispatch_runs WHERE run_id = '{rid}'")),
            "lease_expired_outcome_unknown"
        );
        assert!(executor::pid_is_alive(Some(member)), "nothing was signalled");

        // The supervisor is proven gone: the group is killed.
        let tid2 = h.task().await;
        let rid2 = h.dispatch(tid2, None).await["run_id"].as_str().unwrap().to_string();
        record_child(&h, &rid2, pid, start, gone_supervisor());
        let swept = reap_expired_leases(&h.hub).unwrap();
        assert_eq!(swept["reclaimed"][0]["run_id"], json!(rid2), "{swept}");
        assert_eq!(swept["reclaimed"][0]["termination"], "killed_orphan");
        assert!(wait_dead(member).await, "the group member {member} survived the sweep");

        // Once the group is empty the run is already gone.
        let tid3 = h.task().await;
        let rid3 = h.dispatch(tid3, None).await["run_id"].as_str().unwrap().to_string();
        record_child(&h, &rid3, pid, start, gone_supervisor());
        let swept = reap_expired_leases(&h.hub).unwrap();
        assert_eq!(swept["reclaimed"][0]["termination"], "already_gone", "{swept}");
    }

    /// A pid whose start time does not match the record was reused: the
    /// recorded child is gone, and nothing is signalled.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn a_reused_pid_is_gone_not_ours() {
        let h = H::new();
        let tid = h.task().await;
        let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();
        let me = std::process::id();
        h.sql(&format!(
            "UPDATE dispatch_runs SET pid = {me}, pgid = {me}, pid_start_time = 1, supervisor_pid = 1, \
             supervisor_start_time = 1 WHERE run_id = '{rid}'"
        ));
        let c = h.ok(&agent("agent-1"), "dispatch_cancel", json!({ "run_id": rid })).await;
        assert_eq!(c["termination"], "already_gone", "{c}");
        assert_eq!(c["cessation"], "confirmed");
    }

    #[tokio::test]
    async fn run_logs_and_quota_tails_redact_credentials_shapes_and_pem_keys() {
        let h = H::with(|c| {
            c.session_credentials_enabled = true;
            // Script emits the minted uas_ credential, a split GitHub token, a
            // Bearer token, a multi-line PEM private key, normal lines, and a
            // quota-matching stderr line carrying a secret.
            let script = r#"
printf 'start-ok\n'
printf 'cred=%s\n' "$UA_AGENT_BEARER_TOKEN"
printf 'gh=ghp_'
printf '1234567890abcdefghijklmnopqrstuvwxyzABCD\n'
printf 'Authorization: Bearer AbCdEfGhIjKlMnOpQrStUvWxYz012345\n'
printf 'keep-placeholder: Bearer <token>\n'
printf '%s\n' '-----BEGIN RSA PRIVATE KEY-----'
printf '%s\n' 'MIIEowIBAAKCAQEAt0pS3cr3tK3yB0dyLineOne'
printf '%s\n' 'MIIEowIBAAKCAQEAt0pS3cr3tK3yB0dyLineTwo'
printf '%s\n' '-----END RSA PRIVATE KEY-----'
printf 'after-pem-ok\n'
printf 'rate limit exceeded with Bearer ZxCvBnMlKjHgFdSaQwErTyUiOp987654\n' >&2
exit 1
"#;
            let mut hcfg = harness(&["/bin/sh", "-c", script], 10);
            hcfg.pass_agent_token = true;
            hcfg.provider_account = Some("leaky-acct".into());
            hcfg.quota_patterns = vec!["rate limit exceeded".into()];
            c.harnesses.insert("leaky".into(), hcfg);
        });
        h.ok(
            &human(),
            "provider_account_register",
            json!({ "provider": "openai", "label": "leaky-acct", "billing": "api" }),
        )
        .await;
        let tid = h.task().await;
        let rid = h.dispatch(tid, Some("leaky")).await["run_id"].as_str().unwrap().to_string();
        let r = h.wait_for(&rid, |r| r["terminal"] == true).await;
        assert_eq!(r["run_state"], "failed", "{r}");
        assert_eq!(r["exit"]["output_truncated"], false, "redaction must not falsely mark truncated: {r}");

        let log = h.log(&r);
        assert!(log.contains("start-ok"), "{log}");
        assert!(log.contains("after-pem-ok"), "{log}");
        assert!(log.contains("keep-placeholder: Bearer <token>"), "{log}");
        assert!(log.contains("[REDACTED_SECRET]"), "{log}");
        assert!(log.contains("[REDACTED_PRIVATE_KEY]"), "{log}");
        assert!(!log.contains("uas_"), "minted session credential leaked to run log: {log}");
        assert!(!log.contains("ghp_1234567890"), "GitHub token leaked to run log: {log}");
        assert!(!log.contains("AbCdEfGhIjKlMnOp"), "Bearer token leaked to run log: {log}");
        assert!(!log.contains("ZxCvBnMlKjHgFdSa"), "stderr Bearer token leaked to run log: {log}");
        assert!(!log.contains("t0pS3cr3tK3yB0dy"), "PEM key body leaked to run log: {log}");

        // The stderr quota_signal persisted in the rate_limited_observed
        // ledger event must also be redacted.
        let ev_payload =
            h.scalar("SELECT payload FROM event_log WHERE payload LIKE '%rate_limited_observed%'");
        let ev_json: Value = serde_json::from_str(ev_payload.as_str().unwrap()).unwrap();
        let quota_line = ev_json["signal"]["line"].as_str().unwrap_or("");
        assert!(quota_line.contains("rate limit exceeded"), "{ev_json}");
        assert!(quota_line.contains("[REDACTED_SECRET]"), "{ev_json}");
        assert!(
            !ev_payload.as_str().unwrap().contains("ZxCvBnMlKjHgFdSa"),
            "stderr secret leaked to ledger: {ev_json}"
        );

        // Direct unit check for exact allowlisted secret + single-line PEM.
        let custom = secrecy::SecretString::from("my-custom-allowlisted-secret-99".to_string());
        let mut in_pem = false;
        let scrubbed = executor::redact_log_text(
            "val=my-custom-allowlisted-secret-99\n-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----\nstill-ok\n",
            &[custom],
            &mut in_pem,
        );
        assert!(!in_pem);
        assert!(!scrubbed.contains("my-custom-allowlisted-secret-99"), "{scrubbed}");
        assert!(!scrubbed.contains("abc"), "{scrubbed}");
        assert!(scrubbed.contains("val=[REDACTED_SECRET]"), "{scrubbed}");
        assert!(scrubbed.contains("[REDACTED_PRIVATE_KEY]"), "{scrubbed}");
        assert!(scrubbed.contains("still-ok"), "{scrubbed}");

        // Unterminated PEM header fails safe: subsequent lines stay redacted.
        let mut unterminated = false;
        let p1 = executor::redact_log_text(
            "-----BEGIN RSA PRIVATE KEY-----\nsecret-body-line\n\nstill-body\n",
            &[],
            &mut unterminated,
        );
        assert!(unterminated, "unterminated PEM header must keep in_pem=true");
        assert!(!p1.contains("secret-body-line") && !p1.contains("still-body"), "{p1}");
        assert!(p1.contains("[REDACTED_PRIVATE_KEY]"), "{p1}");

        // Assert the drain overlap comfortably exceeds a minted uas_ credential length.
        let minted_sample = format!("uas_{}", "a".repeat(64));
        assert!(
            executor::DRAIN_OVERLAP_BYTES > minted_sample.len() + 128,
            "DRAIN_OVERLAP_BYTES must exceed minted token length with margin"
        );
    }

    #[tokio::test]
    async fn long_newline_free_line_redacts_secrets_straddling_forced_flush_boundary() {
        // Construct a single >64 KiB line with NO newline until EOF, placing a
        // ghp_ token directly across the first (DRAIN_MAX_LINE_BYTES -
        // DRAIN_OVERLAP_BYTES) cut (32256) and a `Bearer <token>` directly
        // across a second forced-flush cut (~64512).
        let h = H::with(|c| {
            let pairs1 = (executor::DRAIN_MAX_LINE_BYTES - executor::DRAIN_OVERLAP_BYTES - 10) / 2;
            let pairs2 = (executor::DRAIN_MAX_LINE_BYTES - executor::DRAIN_OVERLAP_BYTES - 60) / 2;
            let script = format!(
                r#"awk 'BEGIN {{ for (i = 0; i < {pairs1}; i++) printf "x "; printf "ghp_%s ", "9876543210abcdefghijklmnopqrstuvwxyzABCD"; for (i = 0; i < {pairs2}; i++) printf "y "; printf "Bearer %s ", "QwErTyUiOpAsDfGhJkLzXcVbNm1234567890"; for (i = 0; i < 300; i++) printf "z "; printf "tail-ok" }}'"#
            );
            c.harnesses.insert("longline".into(), harness(&["/bin/sh", "-c", &script], 10));
        });
        let tid = h.task().await;
        let rid = h.dispatch(tid, Some("longline")).await["run_id"].as_str().unwrap().to_string();
        let r = h.wait_for(&rid, |r| r["terminal"] == true).await;
        assert_eq!(r["run_state"], "finished", "{r}");

        let log = h.log(&r);
        assert!(
            log.contains("tail-ok"),
            "trailing text after forced flush should survive: len={}",
            log.len()
        );
        assert!(log.contains("[REDACTED_SECRET]"), "tokens straddling 32 KiB cut must be redacted");
        assert!(
            !log.contains("ghp_9876543210") && !log.contains("9876543210abcdef"),
            "ghp_ token straddling forced-flush boundary leaked into run log"
        );
        assert!(!log.contains("QwErTyUiOpAsDfGh"), "Bearer token in >32 KiB single line leaked into run log");
    }

    #[tokio::test]
    async fn reaper_prunes_expired_run_logs_and_spares_live_recent_symlinks_and_other_files() {
        use std::time::{Duration, SystemTime};

        let h = H::with(|c| {
            c.dispatch_log_retention_days = 7;
        });
        let runs_dir = h.hub.cfg().home.join("runs");
        std::fs::create_dir_all(&runs_dir).unwrap();

        let ten_days_ago = SystemTime::now() - Duration::from_secs(10 * 86_400);
        let one_day_ago = SystemTime::now() - Duration::from_secs(86_400);

        let write_aged = |path: &std::path::Path, content: &str, mtime: SystemTime| {
            std::fs::write(path, content).unwrap();
            std::fs::OpenOptions::new().write(true).open(path).unwrap().set_modified(mtime).unwrap();
        };

        // 1. Expired finished run log -> must be pruned.
        let expired = runs_dir.join("dr-expired-finished.log");
        write_aged(&expired, "old log\n", ten_days_ago);

        // 2. Recent finished run log -> must be kept.
        let recent = runs_dir.join("dr-recent-finished.log");
        write_aged(&recent, "fresh log\n", one_day_ago);

        // 3. Expired log belonging to a currently-running run -> must be kept.
        let tid = h.task().await;
        let live_rid = h.dispatch(tid, Some("sleep")).await["run_id"].as_str().unwrap().to_string();
        let live_log = runs_dir.join(format!("{live_rid}.log"));
        assert!(live_log.exists());
        std::fs::OpenOptions::new().write(true).open(&live_log).unwrap().set_modified(ten_days_ago).unwrap();

        // 4. Symlink named *.log pointing outside runs/ -> must be skipped, target untouched.
        let outside = h.dir.path().join("outside-target.log");
        write_aged(&outside, "do not touch\n", ten_days_ago);
        let link = runs_dir.join("dr-symlink.log");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        // 5. Non-.log file older than cutoff -> must be kept.
        let other = runs_dir.join("notes.txt");
        write_aged(&other, "keep me\n", ten_days_ago);

        let swept = reap_expired_leases(&h.hub).unwrap();
        assert_eq!(swept["pruned_logs"], json!(1), "{swept}");
        assert!(!expired.exists(), "expired finished log should be pruned");
        assert!(recent.exists(), "recent log should remain");
        assert!(live_log.exists(), "live run log must never be pruned");
        assert!(link.symlink_metadata().is_ok(), "symlink should not be removed");
        assert!(outside.exists(), "symlink target must never be removed");
        assert!(other.exists(), "non-.log file must not be pruned");

        // Clean up the live sleep run.
        let _ = h.ok(&human(), "dispatch_cancel", json!({ "run_id": live_rid })).await;
        h.wait_for(&live_rid, |r| r["exit"]["signal"].is_i64()).await;

        // With dispatch_log_retention_days = 0, pruning is disabled.
        let mut disabled_cfg = h.hub.cfg().clone();
        disabled_cfg.dispatch_log_retention_days = 0;
        let disabled_hub = Hub::new(disabled_cfg, h.hub.db().clone());
        let expired2 = runs_dir.join("dr-expired-disabled.log");
        write_aged(&expired2, "keep when disabled\n", ten_days_ago);
        let swept2 = reap_expired_leases(&disabled_hub).unwrap();
        assert_eq!(swept2["pruned_logs"], json!(0), "{swept2}");
        assert!(expired2.exists(), "retention_days=0 must not prune logs");
    }
}

/// A local harness is a process on the hub, the default organization's:
/// another organization's caller is refused (`org_unsupported`) before the
/// harness is looked up and before the `worktree_path` it recorded through
/// `task_claim` is resolved, with one answer whatever that path is (an
/// existing directory, a missing one, the hub home) and whatever harness it
/// names. No approval is parked and no run is minted. A recorded path stays
/// inert data in its own organization: every tool that would treat it as a
/// path on the hub refuses another organization first.
#[tokio::test]
async fn a_local_harness_refuses_another_organization_before_its_worktree() {
    let h = H::new();
    h.sql(
        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) VALUES \
         ('org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
    );
    let b = Caller { org_id: "org-b".into(), ..agent("agent-1") };
    let real = h.dir.path().join("wt-org-b");
    std::fs::create_dir_all(&real).unwrap();
    let home = h.hub.cfg().home.clone();
    let mut answers = Vec::new();
    for path in [real.clone(), h.dir.path().join("missing"), home] {
        let id = h.ok(&b, "task_add", json!({ "title": "Port the widget" })).await["id"].as_i64().unwrap();
        // The claim records the absolute path as given: data in org-b.
        let claimed = h
            .ok(
                &b,
                "task_claim",
                json!({ "id": id, "agent": "agent-1", "worktree_path": path.display().to_string() }),
            )
            .await;
        assert_eq!(claimed["claimed"], true, "{claimed}");
        for harness in ["env", "no-such-harness"] {
            let e = h
                .err(&b, "dispatch_task", json!({ "task_id": id, "agent": "agent-1", "harness": harness }))
                .await;
            assert_eq!(reason(&e), "org_unsupported", "{path:?} {harness}: {e}");
            answers.push(e.to_string());
        }
    }
    assert!(answers.windows(2).all(|w| w[0] == w[1]), "{answers:?}");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM approvals"), json!(0), "no approval was parked");
    assert_eq!(h.scalar("SELECT COUNT(*) FROM dispatch_runs"), json!(0), "no run was minted");
    assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0, "nothing ran in the recorded worktree");

    // The default organization's dispatch of a harness still parks its
    // approval, so the refusal above is the organization's.
    let id = h.task().await;
    let e = h
        .err(
            &agent("agent-1"),
            "dispatch_task",
            json!({ "task_id": id, "agent": "agent-1", "harness": "env" }),
        )
        .await;
    assert!(matches!(e, UaError::ApprovalRequired { .. }), "{e}");
}

/// Slice I7c, ruling 3 of the I7c read: a dispatch run is keyed by the label
/// it recorded, and its agent id (`dispatch_runs.agent_id`) only narrows
/// that match. After its agent is renamed by SQL and a new agent registers
/// the old label, the new holder (a different id) can neither report on nor
/// cancel the run, nor take over a task the renamed agent claimed; the
/// renamed agent is refused under its new label too. Nothing is admitted.
#[tokio::test]
async fn a_run_is_refused_not_passed_to_the_labels_next_holder_after_a_rename() {
    use ua_core::PrincipalKind;
    let h = H::new();
    let verified = |label: &str, id: &str| Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(id.into()),
        ..agent(label)
    };
    h.ok(&agent("agent-1"), "agent_heartbeat", json!({})).await;
    let x = h.scalar("SELECT agent_id FROM agents WHERE label = 'agent-1'").as_str().unwrap().to_string();
    let tid = h.task().await;
    let rid = h.dispatch(tid, None).await["run_id"].as_str().unwrap().to_string();
    assert_eq!(h.scalar(&format!("SELECT agent_id FROM dispatch_runs WHERE run_id = '{rid}'")), json!(x));
    let held = h.task().await;
    h.ok(&agent("agent-1"), "task_claim", json!({ "id": held })).await;

    h.sql(&format!("UPDATE agents SET label = 'agent-9' WHERE agent_id = '{x}'"));
    let second = Caller { session_key: Some("s2".into()), ..agent("agent-1") };
    h.ok(&second, "agent_heartbeat", json!({})).await;
    let y = h.scalar("SELECT agent_id FROM agents WHERE label = 'agent-1'").as_str().unwrap().to_string();
    assert_ne!(x, y);

    let report = json!({ "state": "finished", "run_id": rid, "evidence": "abc" });
    for who in [verified("agent-1", &y), verified("agent-9", &x)] {
        let e = h.err(&who, "dispatch_report_self", report.clone()).await;
        assert_eq!(reason(&e), "identity_mismatch", "{}: {e}", who.label);
    }
    let e = h.err(&verified("agent-1", &y), "dispatch_cancel", json!({ "run_id": rid })).await;
    assert_eq!(reason(&e), "identity_mismatch", "{e}");
    let e = h.err(&human(), "dispatch_task", json!({ "task_id": held, "agent": "agent-1" })).await;
    assert!(e.to_string().contains("task_claimed"), "{e}");
    assert_eq!(h.receipt(&rid).await["run_state"], "launched", "the run is untouched");
}
