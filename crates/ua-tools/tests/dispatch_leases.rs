//! Lease invariants of docs/dispatch-leases.md that no other test file
//! proves: who renews a run lease, that the fence and not the clock decides
//! an outcome, what a task claim's generation counts, and what a workflow
//! executor may do with and without its lease.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::families::dispatch::reap_expired_leases;
use ua_tools::{Hub, Registry, builtin_registry};

const PAST: &str = "2000-01-01T00:00:00+00:00";
const FUTURE: &str = "2099-01-01T00:00:00+00:00";

/// Creates a task, then notes it.
const TWO_STEP: &str = "\
inputs: [title]
steps:
  - name: make
    tool: task_add
    args: { title: \"{{ inputs.title }}\" }
  - name: note
    tool: task_update
    args: { id: \"{{ steps.make.id }}\", append_note: made }
";

struct H {
    hub: Hub,
    reg: Registry,
    dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(tweak: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into()];
        tweak(&mut cfg);
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), dir }
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.reg.call(&self.hub, who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) failed: {e}"),
        }
    }

    /// Call an always-gated tool: park it, approve it as the operator, retry.
    async fn gated(&self, who: &Caller, tool: &str, args: Value) -> Value {
        let parked = self.reg.call(&self.hub, who, tool, args.clone()).await.unwrap_err();
        let UaError::ApprovalRequired { approval_id, .. } = parked else {
            panic!("expected an approval: {parked}")
        };
        self.ok(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        self.ok(who, tool, args).await
    }

    async fn task(&self) -> i64 {
        let id = self.ok(&agent("builder-1"), "task_add", json!({ "title": "Port the widget" })).await["id"]
            .as_i64()
            .unwrap();
        let wt = self.dir.path().join(format!("wt-{id}"));
        std::fs::create_dir_all(&wt).unwrap();
        self.sql(&format!("UPDATE tasks SET worktree_path = '{}' WHERE id = {id}", wt.display()));
        id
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

    fn text(&self, q: &str) -> String {
        let q = format!("SELECT CAST(({q}) AS TEXT)");
        self.hub
            .db()
            .read(move |c| Ok(c.query_row(&q, [], |r| r.get::<_, Option<String>>(0))?))
            .unwrap()
            .unwrap_or_default()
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
    }
}

fn human() -> Caller {
    Caller { kind: ActorKind::Human, profile: Profile::Operator, enforce_profile: false, ..agent("operator") }
}

/// A lapsed lease refuses nothing by itself. The last fence may report until a
/// sweep fails the run, a resume raises the fence, or another run takes the
/// task; a run handed back as `retryable` still takes that report.
#[tokio::test]
async fn a_lapsed_lease_alone_does_not_refuse_the_last_fence() {
    let h = H::new();
    let me = agent("builder-1");
    let args = |tid: i64| json!({ "task_id": tid, "agent": "builder-1" });
    let lapse = |rid: &str| {
        h.sql(&format!("UPDATE dispatch_runs SET lease_expires_at = '{PAST}' WHERE run_id = '{rid}'"))
    };
    let state = |rid: &str| h.text(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid}'"));
    let report = async |rid: &str| {
        let args = json!({ "run_id": rid, "state": "finished", "evidence": "pr/1", "fence": 1 });
        h.ok(&me, "dispatch_report_self", args).await
    };

    // Lapsed, not swept yet.
    let run = h.gated(&me, "dispatch_task", args(h.task().await)).await;
    let rid = run["run_id"].as_str().unwrap();
    lapse(rid);
    assert_eq!(report(rid).await["ok"], true);

    // Swept to `retryable`: the work may have landed, so it still counts.
    let run = h.gated(&me, "dispatch_task", args(h.task().await)).await;
    let rid = run["run_id"].as_str().unwrap();
    lapse(rid);
    reap_expired_leases(&h.hub).unwrap();
    assert_eq!(state(rid), "retryable");
    assert_eq!(report(rid).await["ok"], true);
    assert_eq!(state(rid), "finished");

    // Swept, then another run took the task.
    let tid = h.task().await;
    let run = h.gated(&me, "dispatch_task", args(tid)).await;
    let rid = run["run_id"].as_str().unwrap();
    lapse(rid);
    reap_expired_leases(&h.hub).unwrap();
    let next = h.gated(&me, "dispatch_task", args(tid)).await;
    let r = report(rid).await;
    assert_eq!(r["outcome"]["reason"], "superseded_run", "{r}");
    assert_eq!(state(next["run_id"].as_str().unwrap()), "launched", "the new run is untouched");

    // Swept with the outcome unknown (a live process that is not ours).
    let run = h.gated(&me, "dispatch_task", args(h.task().await)).await;
    let rid = run["run_id"].as_str().unwrap();
    h.sql(&format!("UPDATE dispatch_runs SET pid = {} WHERE run_id = '{rid}'", std::process::id()));
    lapse(rid);
    reap_expired_leases(&h.hub).unwrap();
    assert_eq!(state(rid), "failed");
    let r = report(rid).await;
    assert_eq!(r["outcome"]["reason"], "already_terminal", "{r}");
}

#[tokio::test]
async fn a_task_claim_generation_counts_owners_not_renewals() {
    let h = H::new();
    let (b1, b2) = (agent("builder-1"), agent("builder-2"));
    let tid = h.task().await;
    let generation = || {
        h.text(&format!("SELECT ownership_generation FROM tasks WHERE id = {tid}")).parse::<i64>().unwrap()
    };
    let start = generation();

    h.ok(&b1, "task_claim", json!({ "id": tid })).await;
    assert_eq!(generation(), start + 1);
    let renewed = h.ok(&b1, "task_claim", json!({ "id": tid })).await;
    assert_eq!(renewed["renewal"], true);
    assert_eq!(generation(), start + 1, "a renewal keeps the generation");
    let refused = h.ok(&b2, "task_claim", json!({ "id": tid })).await;
    assert_eq!(refused["claimed"], false);
    assert_eq!(generation(), start + 1, "a refused claim changes nothing");

    h.sql(&format!("UPDATE tasks SET lock_expires_at = '{PAST}' WHERE id = {tid}"));
    let taken = h.ok(&b2, "task_claim", json!({ "id": tid })).await;
    assert_eq!(taken["claimed_by"], "builder-2");
    assert_eq!(generation(), start + 2, "a takeover is a new generation");
}

#[tokio::test]
async fn a_workflow_run_has_one_executor_until_its_lease_lapses() {
    let h = H::new();
    let b = agent("builder-1");
    write_def(&h, "one-read", "steps:\n  - name: list\n    tool: task_list\n    args: { status: open }\n");
    let run = h.ok(&b, "workflow_run", json!({ "name": "one-read" })).await;
    let rid = run["run_id"].as_str().unwrap().to_string();

    // What a stopped executor leaves: no checkpoint and a lease it still holds.
    h.sql(&format!(
        "DELETE FROM workflow_checkpoints WHERE run_id = '{rid}'; \
         UPDATE workflow_runs SET status = 'running', lease_token = 'other', lease_expires_at = '{FUTURE}', \
         completed_at = NULL WHERE run_id = '{rid}'"
    ));
    let resume = json!({ "name": "one-read", "run_id": rid, "resume": true });
    let busy = h.ok(&b, "workflow_run", resume.clone()).await;
    assert_eq!(busy["status"], "conflict", "{busy}");
    assert_eq!(busy["code"], "resume_in_flight", "{busy}");
    assert_eq!(h.text(&format!("SELECT lease_token FROM workflow_runs WHERE run_id = '{rid}'")), "other");

    h.sql(&format!("UPDATE workflow_runs SET lease_expires_at = '{PAST}' WHERE run_id = '{rid}'"));
    let done = h.ok(&b, "workflow_run", resume).await;
    assert_eq!(done["status"], "done", "{done}");
}

/// The step's own effect stands (docs/dispatch-leases.md, known gaps); only
/// the record of it is fenced.
#[tokio::test]
async fn a_workflow_executor_that_lost_its_lease_records_nothing() {
    let h = H::new();
    let b = agent("builder-1");
    write_def(&h, "make-and-note", TWO_STEP);
    // Another executor takes the run over while the first step is running.
    h.sql(
        "CREATE TRIGGER take_over AFTER INSERT ON tasks BEGIN \
         UPDATE workflow_runs SET lease_token = 'other'; END",
    );
    let out =
        h.ok(&b, "workflow_run", json!({ "name": "make-and-note", "inputs": { "title": "Once" } })).await;
    assert_eq!(out["status"], "conflict", "{out}");
    assert_eq!(out["code"], "lease_lost", "{out}");
    assert_eq!(h.text("SELECT COUNT(*) FROM workflow_checkpoints"), "0");
    assert_eq!(h.text("SELECT lease_token FROM workflow_runs"), "other", "the new holder keeps the run");
    assert_eq!(h.text("SELECT COALESCE(notes, '') FROM tasks"), "", "the second step never started");
}

fn write_def(h: &H, name: &str, yaml: &str) {
    let dir = h.dir.path().join("home").join("workflows");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{name}.yaml")), yaml).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn the_supervisor_keeps_a_running_lease_alive() {
    use std::time::Duration;
    use ua_core::config::HarnessConfig;

    let h = H::with(|cfg| {
        cfg.dispatch_lease_seconds = 3;
        cfg.harnesses.insert(
            "sleep".into(),
            HarnessConfig {
                argv: vec!["/bin/sh".into(), "-c".into(), "exec sleep 60".into()],
                timeout_s: 60,
                ..HarnessConfig::default()
            },
        );
    });
    let me = agent("builder-1");
    let tid = h.task().await;
    let args = json!({ "task_id": tid, "agent": "builder-1", "harness": "sleep" });
    let run = h.gated(&me, "dispatch_task", args).await;
    let rid = run["run_id"].as_str().unwrap().to_string();
    let lease = || h.text(&format!("SELECT lease_expires_at FROM dispatch_runs WHERE run_id = '{rid}'"));

    // The supervisor renews on its own timer, a third of the lease.
    h.sql(&format!("UPDATE dispatch_runs SET lease_expires_at = '{PAST}' WHERE run_id = '{rid}'"));
    for _ in 0..100 {
        if lease() != PAST {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_ne!(lease(), PAST, "the supervisor never renewed the lease");

    // A sweep that finds the lease lapsed renews it too: the child is ours.
    h.sql(&format!("UPDATE dispatch_runs SET lease_expires_at = '{PAST}' WHERE run_id = '{rid}'"));
    let swept = reap_expired_leases(&h.hub).unwrap();
    assert_eq!(swept["reclaimed"], json!([]), "{swept}");
    assert_eq!(swept["failed"], json!([]), "{swept}");
    assert_eq!(h.text(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid}'")), "running");
    assert_ne!(lease(), PAST);

    let c = h.ok(&me, "dispatch_cancel", json!({ "run_id": rid })).await;
    assert_eq!(c["cessation"], "confirmed", "{c}");
}
