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
        oauth: None,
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

/// G4 failing-first regression (#3208): a state-changing step whose executor
/// lost its lease after mutating state must never produce a duplicate side
/// effect on resume — non-idempotent tools block with `step_outcome_unknown`
/// (L40) and idempotent tools replay with the same deterministic key (L42).
#[tokio::test]
async fn g4_state_changing_step_never_runs_twice_after_lease_loss() {
    let h = H::new();
    let b = agent("builder-1");

    // 1. Non-idempotent state-changing tool (`plan_create`) must block with
    //    `step_outcome_unknown` instead of creating a second plan.
    write_def(
        &h,
        "create-plan",
        "steps:\n  - name: make_plan\n    tool: plan_create\n    args: { goal: \"Once\", steps: [\"one\"] }\n",
    );
    h.sql(&format!(
        "CREATE TRIGGER take_over_plan AFTER INSERT ON plans BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{PAST}'; END"
    ));
    let first = h.ok(&b, "workflow_run", json!({ "name": "create-plan" })).await;
    assert_eq!(first["status"], "conflict", "{first}");
    assert_eq!(first["code"], "lease_lost", "{first}");
    assert_eq!(h.text("SELECT COUNT(*) FROM plans"), "1");
    assert_eq!(h.text("SELECT COUNT(*) FROM workflow_checkpoints"), "0");
    h.sql("DROP TRIGGER take_over_plan");

    let rid = first["run_id"].as_str().unwrap();
    let resumed =
        h.ok(&b, "workflow_run", json!({ "name": "create-plan", "run_id": rid, "resume": true })).await;
    assert_eq!(resumed["status"], "indeterminate", "{resumed}");
    assert_eq!(resumed["code"], "step_outcome_unknown", "{resumed}");
    assert_eq!(
        h.text("SELECT COUNT(*) FROM plans"),
        "1",
        "non-idempotent step must not create a second plan"
    );

    // 2. Idempotent state-changing tool (`task_add`) replays deterministically
    //    and creates only one task.
    write_def(&h, "make-and-note", TWO_STEP);
    h.sql(&format!(
        "CREATE TRIGGER take_over_task AFTER INSERT ON tasks BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{PAST}'; END"
    ));
    let first_t =
        h.ok(&b, "workflow_run", json!({ "name": "make-and-note", "inputs": { "title": "Once" } })).await;
    assert_eq!(first_t["status"], "conflict", "{first_t}");
    assert_eq!(first_t["code"], "lease_lost", "{first_t}");
    assert_eq!(h.text("SELECT COUNT(*) FROM tasks"), "1");
    h.sql("DROP TRIGGER take_over_task");

    let tid_run = first_t["run_id"].as_str().unwrap();
    let resumed_t =
        h.ok(&b, "workflow_run", json!({ "name": "make-and-note", "run_id": tid_run, "resume": true })).await;
    assert_eq!(resumed_t["status"], "done", "{resumed_t}");
    assert_eq!(h.text("SELECT COUNT(*) FROM tasks"), "1", "idempotent replay must not create a second task");
}

/// L40: a non-idempotent state-changing step interrupted by crash/lease loss
/// OR settled `indeterminate` (tool error) blocks resume with
/// `step_outcome_unknown` and never auto-replays until reconciled; `langgraph_*`
/// forwards `report.code == "step_outcome_unknown"`.
#[tokio::test]
async fn l40_non_idempotent_crash_or_indeterminate_blocks_resume_until_reconciled() {
    let h = H::new();
    let b = agent("builder-1");

    // 1. Crash / lease loss leaves an unsettled `started` attempt -> resume
    //    transitions it to `outcome_unknown` and repeated resumes keep blocking.
    write_def(
        &h,
        "create-plan",
        "steps:\n  - name: make_plan\n    tool: plan_create\n    args: { goal: \"Once\", steps: [\"one\"] }\n",
    );
    h.sql(&format!(
        "CREATE TRIGGER take_over_l40 AFTER INSERT ON plans BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{PAST}'; END"
    ));
    let first = h.ok(&b, "workflow_run", json!({ "name": "create-plan" })).await;
    assert_eq!(first["code"], "lease_lost", "{first}");
    h.sql("DROP TRIGGER take_over_l40");
    let rid = first["run_id"].as_str().unwrap().to_string();

    let r1 = h.ok(&b, "workflow_run", json!({ "name": "create-plan", "run_id": rid, "resume": true })).await;
    assert_eq!(r1["status"], "indeterminate", "{r1}");
    assert_eq!(r1["code"], "step_outcome_unknown", "{r1}");
    assert_eq!(
        h.text(&format!("SELECT status FROM workflow_step_attempts WHERE run_id = '{rid}'")),
        "outcome_unknown"
    );
    let r2 = h.ok(&b, "workflow_run", json!({ "name": "create-plan", "run_id": rid, "resume": true })).await;
    assert_eq!(r2["status"], "indeterminate", "{r2}");
    assert_eq!(r2["code"], "step_outcome_unknown", "{r2}");
    assert_eq!(h.text("SELECT COUNT(*) FROM plans"), "1");

    // 2. Non-idempotent tool error settles `indeterminate` -> resume must also
    //    block with `step_outcome_unknown` rather than re-running.
    write_def(
        &h,
        "bad-plan-update",
        "steps:\n  - name: upd\n    tool: plan_update\n    args: { plan_id: \"missing-plan\", status: \"done\" }\n",
    );
    let err_run = h.ok(&b, "workflow_run", json!({ "name": "bad-plan-update" })).await;
    assert_eq!(err_run["status"], "indeterminate", "{err_run}");
    let err_rid = err_run["run_id"].as_str().unwrap().to_string();
    assert_eq!(
        h.text(&format!("SELECT status FROM workflow_step_attempts WHERE run_id = '{err_rid}'")),
        "indeterminate"
    );
    let blocked = h
        .ok(&b, "workflow_run", json!({ "name": "bad-plan-update", "run_id": err_rid, "resume": true }))
        .await;
    assert_eq!(blocked["status"], "indeterminate", "{blocked}");
    assert_eq!(blocked["code"], "step_outcome_unknown", "{blocked}");
    assert_eq!(
        h.text(&format!("SELECT COUNT(*) FROM workflow_step_attempts WHERE run_id = '{err_rid}'")),
        "1",
        "no second attempt should be started before reconciliation"
    );

    // 3. `langgraph_progress_note` forwards `report.code == "step_outcome_unknown"`
    //    when its step has an open `outcome_unknown` attempt.
    let task_id = h.ok(&b, "task_add", json!({ "title": "LG code forward" })).await["id"].as_i64().unwrap();
    h.ok(&b, "task_claim", json!({ "id": task_id })).await;
    let digest = "a".repeat(64);
    let lg =
        h.ok(&b, "langgraph_progress_note", json!({ "task_id": task_id, "output_digest": digest })).await;
    let lg_rid = lg["run_id"].as_str().unwrap().to_string();
    h.sql(&format!(
        "INSERT INTO workflow_step_attempts \
         (org_id, run_id, step_name, iteration, attempt, tool, state_changing, lease_token, \
          idempotency_key, args_digest, status, started_at) \
         VALUES ('default', '{lg_rid}', 'note', 0, 1, 'task_update', 1, 'tok', \
          NULL, 'mismatch', 'outcome_unknown', '2026-01-01T00:00:00+00:00')"
    ));
    let lg_resumed = h
        .ok(
            &b,
            "langgraph_progress_note",
            json!({ "task_id": task_id, "output_digest": digest, "run_id": lg_rid }),
        )
        .await;
    assert_eq!(lg_resumed["status"], "failed", "{lg_resumed}");
    assert_eq!(lg_resumed["code"], "step_outcome_unknown", "{lg_resumed}");
}

/// L41: `workflow_step_reconcile` covers `done`, `failed`, and `not_run`
/// outcomes, enforces owner/org-operator authority, profile gates, live-lease
/// refusal, and terminal-failure precedence (Slice 1 seeded-skip half).
#[tokio::test]
async fn l41_workflow_step_reconcile_outcomes_authority_and_terminal_precedence() {
    let h = H::new();
    let owner = agent("builder-1");
    let other = agent("builder-2");
    let reviewer = Caller { profile: Profile::Reviewer, ..agent("rev-1") };
    let anon = Caller { kind: ActorKind::Anonymous, enforce_profile: false, ..agent("anon") };

    // A) Reconcile `done` with output unblocks dependent step; rejects `output`
    //    for non-`done` outcomes; enforces authority, profile, and live lease.
    write_def(
        &h,
        "plan-then-task",
        r#"
steps:
  - name: make_plan
    tool: plan_create
    args: { goal: "Ship", steps: ["one"] }
  - name: note_task
    tool: task_add
    args: { title: "Plan {{ steps.make_plan.plan_id }}" }
"#,
    );
    h.sql(&format!(
        "CREATE TRIGGER take_over_a AFTER INSERT ON plans BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{FUTURE}'; END"
    ));
    let r = h.ok(&owner, "workflow_run", json!({ "name": "plan-then-task" })).await;
    assert_eq!(r["code"], "lease_lost", "{r}");
    h.sql("DROP TRIGGER take_over_a");
    let rid = r["run_id"].as_str().unwrap().to_string();

    // Anonymous refused `identity_required`.
    let e = h
        .reg
        .call(
            &h.hub,
            &anon,
            "workflow_step_reconcile",
            json!({ "run_id": rid, "step_name": "make_plan", "outcome": "done", "note": "checked" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("identity_required"), "{e:?}");

    // Reviewer profile denied.
    let e = h
        .reg
        .call(
            &h.hub,
            &reviewer,
            "workflow_step_reconcile",
            json!({ "run_id": rid, "step_name": "make_plan", "outcome": "done", "note": "checked" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("profile_denied"), "{e:?}");

    // Non-owner developer refused `not_run_owner`.
    let e = h
        .reg
        .call(
            &h.hub,
            &other,
            "workflow_step_reconcile",
            json!({ "run_id": rid, "step_name": "make_plan", "outcome": "done", "note": "checked" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("not_run_owner"), "{e:?}");

    // `output` refused for `failed` and `not_run`.
    let e = h
        .reg
        .call(
            &h.hub,
            &owner,
            "workflow_step_reconcile",
            json!({ "run_id": rid, "step_name": "make_plan", "outcome": "failed", "note": "nope", "output": {} }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), "invalid_argument", "{e:?}");

    // Live lease refused `resume_in_flight`.
    let e = h
        .reg
        .call(
            &h.hub,
            &owner,
            "workflow_step_reconcile",
            json!({ "run_id": rid, "step_name": "make_plan", "outcome": "done", "note": "checked" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("resume_in_flight"), "{e:?}");

    // Expire lease -> org operator (Operator profile, NOT the run owner) reconciles `done` directly from `started`!
    h.sql(&format!("UPDATE workflow_runs SET lease_expires_at = '{PAST}' WHERE run_id = '{rid}'"));
    let op = Caller { enforce_profile: true, ..human() };
    let rec = h
        .ok(
            &op,
            "workflow_step_reconcile",
            json!({
                "run_id": rid,
                "step_name": "make_plan",
                "outcome": "done",
                "note": "verified plan exists on host",
                "output": { "plan_id": "plan-42" }
            }),
        )
        .await;
    assert_eq!(rec["outcome"], "done", "{rec}");
    assert_eq!(rec["previous_status"], "started", "{rec}");
    assert!(rec["checkpoint_seq"].as_i64().is_some(), "{rec}");

    // Calling reconcile again with no open attempt is refused `not_reconcilable`.
    let e = h
        .reg
        .call(
            &h.hub,
            &owner,
            "workflow_step_reconcile",
            json!({ "run_id": rid, "step_name": "make_plan", "outcome": "done", "note": "again" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("not_reconcilable"), "{e:?}");

    // Resume now skips `make_plan` and runs `note_task` with reconciled output.
    let done = h
        .ok(&owner, "workflow_run", json!({ "name": "plan-then-task", "run_id": rid, "resume": true }))
        .await;
    assert_eq!(done["status"], "done", "{done}");
    assert_eq!(h.text("SELECT COUNT(*) FROM plans"), "1");
    assert_eq!(h.text("SELECT title FROM tasks ORDER BY id DESC LIMIT 1"), "Plan plan-42");

    // B) Reconcile `not_run` inserts no checkpoint and lets next resume run attempt 2.
    write_def(
        &h,
        "bad-upd-not-run",
        "steps:\n  - name: make_plan\n    tool: plan_create\n    args: { goal: \"Retry\", steps: [\"one\"] }\n",
    );
    h.sql(&format!(
        "CREATE TRIGGER take_over_b AFTER INSERT ON plans BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{PAST}'; END"
    ));
    let r_b = h.ok(&owner, "workflow_run", json!({ "name": "bad-upd-not-run" })).await;
    h.sql("DROP TRIGGER take_over_b");
    let rid_b = r_b["run_id"].as_str().unwrap().to_string();
    let rec_nr = h
        .ok(
            &owner,
            "workflow_step_reconcile",
            json!({ "run_id": rid_b, "step_name": "make_plan", "outcome": "not_run", "note": "verified no effect" }),
        )
        .await;
    assert_eq!(rec_nr["checkpoint_seq"], Value::Null, "{rec_nr}");
    let done_b = h
        .ok(&owner, "workflow_run", json!({ "name": "bad-upd-not-run", "run_id": rid_b, "resume": true }))
        .await;
    assert_eq!(done_b["status"], "done", "{done_b}");
    assert_eq!(
        h.text(&format!("SELECT MAX(attempt) FROM workflow_step_attempts WHERE run_id = '{rid_b}'")),
        "2"
    );

    // C) Reconcile `failed` is terminal: on `on_failure: stop` resume stops
    //    `failed` without retrying; on `on_failure: continue` resume finishes
    //    independent branch and still ends `failed`.
    write_def(
        &h,
        "stop-on-fail",
        "steps:\n  - name: upd\n    tool: plan_update\n    args: { plan_id: \"missing\", status: \"done\" }\n  - name: after\n    tool: task_add\n    args: { title: \"Should not run\" }\n",
    );
    let r_c = h.ok(&owner, "workflow_run", json!({ "name": "stop-on-fail" })).await;
    let rid_c = r_c["run_id"].as_str().unwrap().to_string();
    h.ok(
        &owner,
        "workflow_step_reconcile",
        json!({ "run_id": rid_c, "step_name": "upd", "outcome": "failed", "note": "confirmed failed" }),
    )
    .await;
    let res_c = h
        .ok(&owner, "workflow_run", json!({ "name": "stop-on-fail", "run_id": rid_c, "resume": true }))
        .await;
    assert_eq!(res_c["status"], "failed", "{res_c}");
    assert_eq!(
        h.text(&format!("SELECT COUNT(*) FROM workflow_step_attempts WHERE run_id = '{rid_c}'")),
        "1",
        "reconciled failed step must never be retried"
    );

    // D) Terminal-failure precedence (Slice 1 seeded-skip half): once a
    //    downstream skip row exists on a direct dependent of `bad`, reconcile
    //    refuses `done` and `not_run` with `conflict` and accepts only `failed`.
    write_def(
        &h,
        "terminal-prec",
        r#"
steps:
  - { name: start, tool: task_list }
  - name: bad
    tool: plan_update
    needs: [start]
    on_failure: continue
    args: { plan_id: "missing", status: "done" }
  - { name: dep, tool: task_add, needs: [bad], args: { title: "dep" } }
  - { name: indep, tool: task_add, needs: [start], args: { title: "indep-after-reconcile" } }
"#,
    );
    let r_d = h.ok(&owner, "workflow_run", json!({ "name": "terminal-prec" })).await;
    assert_eq!(r_d["status"], "indeterminate", "{r_d}");
    let rid_d = r_d["run_id"].as_str().unwrap().to_string();
    // Slice 2 persists the downstream skip row automatically.
    assert_eq!(
        h.text(&format!(
            "SELECT reason FROM workflow_node_skips WHERE run_id = '{rid_d}' AND step_name = 'dep'"
        )),
        "need_failed"
    );
    for bad_outcome in ["done", "not_run"] {
        let e = h
            .reg
            .call(
                &h.hub,
                &owner,
                "workflow_step_reconcile",
                json!({ "run_id": rid_d, "step_name": "bad", "outcome": bad_outcome, "note": "try" }),
            )
            .await
            .unwrap_err();
        assert_eq!(e.code(), "conflict", "outcome={bad_outcome}: {e:?}");
    }
    let rec_d = h
        .ok(
            &owner,
            "workflow_step_reconcile",
            json!({ "run_id": rid_d, "step_name": "bad", "outcome": "failed", "note": "terminal" }),
        )
        .await;
    assert_eq!(rec_d["outcome"], "failed", "{rec_d}");
    let res_d = h
        .ok(&owner, "workflow_run", json!({ "name": "terminal-prec", "run_id": rid_d, "resume": true }))
        .await;
    assert_eq!(res_d["status"], "failed", "{res_d}");
}

/// L42: all four idempotent tools (`task_add`, `task_update`, `delegate`,
/// `memory_save`) replay deterministically with one effect, fall back to
/// `step_outcome_unknown` when `args_digest` changes, and skip Case A replay
/// when terminal-failure precedence applies (Slice 1 seeded-skip half).
#[tokio::test]
async fn l42_idempotent_tools_replay_deterministically_and_respect_digest_and_terminal_precedence() {
    let h = H::new();
    let b = agent("builder-1");
    let worker = agent("worker-1");
    // Register `worker-1` for `delegate`.
    h.ok(&worker, "agent_heartbeat", json!({})).await;

    // 1. `memory_save` interrupted after write -> Case A supersedes attempt 1
    //    and replays with identical key -> 1 memory note total.
    write_def(
        &h,
        "save-mem",
        "steps:\n  - name: mem\n    tool: memory_save\n    args: { title: \"Once\", content: \"Body\" }\n",
    );
    h.sql(&format!(
        "CREATE TRIGGER take_over_mem AFTER INSERT ON memory BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{PAST}'; END"
    ));
    let m1 = h.ok(&b, "workflow_run", json!({ "name": "save-mem" })).await;
    assert_eq!(m1["code"], "lease_lost", "{m1}");
    h.sql("DROP TRIGGER take_over_mem");
    let m_rid = m1["run_id"].as_str().unwrap().to_string();
    let m2 = h.ok(&b, "workflow_run", json!({ "name": "save-mem", "run_id": m_rid, "resume": true })).await;
    assert_eq!(m2["status"], "done", "{m2}");
    assert_eq!(h.text("SELECT COUNT(*) FROM memory"), "1");
    assert_eq!(
        h.text(&format!(
            "SELECT status FROM workflow_step_attempts WHERE run_id = '{m_rid}' AND attempt = 1"
        )),
        "superseded"
    );
    assert_eq!(
        h.text(&format!(
            "SELECT status FROM workflow_step_attempts WHERE run_id = '{m_rid}' AND attempt = 2"
        )),
        "done"
    );

    // 2. `delegate` interrupted after write -> Case A replays -> 1 delegation total.
    write_def(
        &h,
        "do-delegate",
        "steps:\n  - name: del\n    tool: delegate\n    args:\n      to_agent: \"worker-1\"\n      task_spec: |\n        ### Objective\n        Add CSV export.\n        ### Scope\n        - src/report.rs\n        ### Definition of Done\n        - Exporting a two-row report returns a CSV header and two lines\n        ### TDD Constraints\n        - Stub: none\n        ### Boundaries\n        - Do not change the report schema\n",
    );
    h.sql(&format!(
        "CREATE TRIGGER take_over_del AFTER INSERT ON delegations BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{PAST}'; END"
    ));
    let d1 = h.ok(&b, "workflow_run", json!({ "name": "do-delegate" })).await;
    assert_eq!(d1["code"], "lease_lost", "{d1}");
    h.sql("DROP TRIGGER take_over_del");
    let d_rid = d1["run_id"].as_str().unwrap().to_string();
    let d2 =
        h.ok(&b, "workflow_run", json!({ "name": "do-delegate", "run_id": d_rid, "resume": true })).await;
    assert_eq!(d2["status"], "done", "{d2}");
    assert_eq!(h.text("SELECT COUNT(*) FROM delegations"), "1");

    // 3. `task_update` interrupted after write -> Case A replays -> note appended once.
    let target = h.ok(&b, "task_add", json!({ "title": "Target" })).await["id"].as_i64().unwrap();
    write_def(
        &h,
        "upd-task",
        &format!(
            "steps:\n  - name: upd\n    tool: task_update\n    args: {{ id: {target}, append_note: \"once-only\" }}\n"
        ),
    );
    h.sql(&format!(
        "CREATE TRIGGER take_over_upd AFTER UPDATE OF notes ON tasks BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{PAST}'; END"
    ));
    let u1 = h.ok(&b, "workflow_run", json!({ "name": "upd-task" })).await;
    assert_eq!(u1["code"], "lease_lost", "{u1}");
    h.sql("DROP TRIGGER take_over_upd");
    let u_rid = u1["run_id"].as_str().unwrap().to_string();
    let u2 = h.ok(&b, "workflow_run", json!({ "name": "upd-task", "run_id": u_rid, "resume": true })).await;
    assert_eq!(u2["status"], "done", "{u2}");
    let notes = h.text(&format!("SELECT notes FROM tasks WHERE id = {target}"));
    assert_eq!(notes.matches("once-only").count(), 1, "notes: {notes}");

    // 4. `args_digest` mismatch falls back to Case B (`step_outcome_unknown`)
    //    instead of replaying silently.
    write_def(&h, "add-one", "steps:\n  - name: make\n    tool: task_add\n    args: { title: \"Digest\" }\n");
    h.sql(&format!(
        "CREATE TRIGGER take_over_dig AFTER INSERT ON tasks BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{PAST}'; END"
    ));
    let dig1 = h.ok(&b, "workflow_run", json!({ "name": "add-one" })).await;
    assert_eq!(dig1["code"], "lease_lost", "{dig1}");
    h.sql("DROP TRIGGER take_over_dig");
    let dig_rid = dig1["run_id"].as_str().unwrap().to_string();
    h.sql(&format!(
        "UPDATE workflow_step_attempts SET args_digest = 'different-digest' WHERE run_id = '{dig_rid}'"
    ));
    let dig2 =
        h.ok(&b, "workflow_run", json!({ "name": "add-one", "run_id": dig_rid, "resume": true })).await;
    assert_eq!(dig2["status"], "indeterminate", "{dig2}");
    assert_eq!(dig2["code"], "step_outcome_unknown", "{dig2}");

    // 5. Terminal-failure precedence (Slice 1 seeded-skip half): an idempotent
    //    `on_failure: continue` step settled `indeterminate` with a downstream
    //    skip row skips Case A replay, lets remaining independent branch finish,
    //    and keeps the run `indeterminate`.
    write_def(
        &h,
        "idem-terminal",
        r#"
steps:
  - { name: start, tool: task_list }
  - name: bad_idem
    tool: task_update
    needs: [start]
    on_failure: continue
    args: { id: 99999, append_note: "never-replay" }
  - { name: dep, tool: task_add, needs: [bad_idem], args: { title: "dep" } }
  - { name: indep, tool: task_add, needs: [start], args: { title: "indep-still-runs" } }
"#,
    );
    // Run with a trigger that interrupts `indep`? Simpler: run once so `bad_idem`
    // settles `indeterminate` and `indep` finishes, then delete `indep`'s
    // checkpoint and seed `dep`'s skip row to verify resume finishes `indep`
    // without replaying `bad_idem`, and still ends `indeterminate`.
    let tp1 = h.ok(&b, "workflow_run", json!({ "name": "idem-terminal" })).await;
    assert_eq!(tp1["status"], "indeterminate", "{tp1}");
    let tp_rid = tp1["run_id"].as_str().unwrap().to_string();
    assert_eq!(
        h.text(&format!(
            "SELECT reason FROM workflow_node_skips WHERE run_id = '{tp_rid}' AND step_name = 'dep'"
        )),
        "need_failed"
    );
    h.sql(&format!(
        "DELETE FROM workflow_checkpoints WHERE run_id = '{tp_rid}' AND step_name = 'indep'; \
         DELETE FROM workflow_step_attempts WHERE run_id = '{tp_rid}' AND step_name = 'indep'"
    ));
    let tp2 =
        h.ok(&b, "workflow_run", json!({ "name": "idem-terminal", "run_id": tp_rid, "resume": true })).await;
    assert_eq!(tp2["status"], "indeterminate", "{tp2}");
    assert_eq!(
        h.text(&format!(
            "SELECT COUNT(*) FROM workflow_step_attempts WHERE run_id = '{tp_rid}' AND step_name = 'bad_idem'"
        )),
        "1",
        "terminal failure must skip Case A replay on bad_idem"
    );
    assert_eq!(
        h.text(&format!(
            "SELECT status FROM workflow_checkpoints WHERE run_id = '{tp_rid}' AND step_name = 'indep'"
        )),
        "done",
        "independent branch must still finish"
    );
}

/// Natural (non-seeded) C3c Slice 2 + G4 L41 & L42 end-to-end tests:
/// 1. L41: `bad_mut` (`on_failure: continue`) settles `indeterminate`, naturally
///    persisting `dep`'s `need_failed` skip and running `rollback` (`when: failed`)
///    without any manual SQL seeding. Reconciling `bad_mut` as `done` or `not_run`
///    is refused with `conflict`, while `failed` succeeds. Also verifies that a
///    crashed mid-attempt compensating step (row in `workflow_step_attempts`, 0
///    rows in `workflow_checkpoints`) locks `bad_mut` to `outcome = 'failed'` only.
/// 2. L42: `bad_idem` (`task_update` on missing task, `on_failure: continue`)
///    settles `indeterminate`, naturally persisting `dep`'s `need_failed` skip
///    before `gated_indep` parks on approval. After approval and resume,
///    `bad_idem` skips Case A replay (still 1 attempt), `gated_indep` completes,
///    and the run ends `indeterminate`.
#[tokio::test]
async fn c3c_slice2_natural_l41_and_l42_terminal_precedence() {
    // --- Part 1: Natural L41 with compensating `when: failed` + persisted skip ---
    let h = H::new();
    let b = agent("builder-1");
    write_def(
        &h,
        "natural-l41",
        r#"
steps:
  - { name: start, tool: task_list }
  - name: bad_mut
    tool: plan_create
    needs: [start]
    on_failure: continue
    args: { goal: "", steps: [] }
  - { name: dep, tool: task_add, needs: [bad_mut], args: { title: dep-never } }
  - name: rollback
    tool: task_add
    needs: [bad_mut]
    when: { step: bad_mut, is: failed }
    args: { title: rollback-ran }
"#,
    );
    let r1 = h.ok(&b, "workflow_run", json!({ "name": "natural-l41" })).await;
    assert_eq!(r1["status"], "indeterminate", "{r1}");
    let rid1 = r1["run_id"].as_str().unwrap().to_string();
    assert_eq!(r1["skips"][0]["name"], "dep", "{r1}");
    assert_eq!(r1["skips"][0]["reason"], "need_failed", "{r1}");
    assert_eq!(
        h.text(&format!(
            "SELECT status FROM workflow_checkpoints WHERE run_id = '{rid1}' AND step_name = 'rollback'"
        )),
        "done",
        "compensating rollback step must run naturally on indeterminate upstream"
    );
    for bad_outcome in ["done", "not_run"] {
        let e = h
            .reg
            .call(
                &h.hub,
                &b,
                "workflow_step_reconcile",
                json!({ "run_id": rid1, "step_name": "bad_mut", "outcome": bad_outcome, "note": "should fail" }),
            )
            .await
            .unwrap_err();
        assert_eq!(e.code(), "conflict", "expected conflict for {bad_outcome}: {e:?}");
    }
    let rec_fail = h
        .ok(
            &b,
            "workflow_step_reconcile",
            json!({ "run_id": rid1, "step_name": "bad_mut", "outcome": "failed", "note": "confirmed failed" }),
        )
        .await;
    assert_eq!(rec_fail["outcome"], "failed", "{rec_fail}");

    // --- Part 1b: Crashed mid-attempt compensating step (attempt row only, 0 checkpoints) ---
    write_def(
        &h,
        "natural-l41-crashed-comp",
        r#"
steps:
  - { name: start, tool: task_list }
  - name: bad_mut
    tool: plan_create
    needs: [start]
    on_failure: continue
    args: { goal: "", steps: [] }
  - name: rollback
    tool: plan_create
    needs: [bad_mut]
    when: { step: bad_mut, is: failed }
    args: { goal: "Rollback", steps: ["undo"] }
"#,
    );
    h.sql(&format!(
        "CREATE TRIGGER crash_rollback AFTER INSERT ON plans BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{PAST}'; END"
    ));
    let rc = h.ok(&b, "workflow_run", json!({ "name": "natural-l41-crashed-comp" })).await;
    assert_eq!(rc["code"], "lease_lost", "{rc}");
    h.sql("DROP TRIGGER crash_rollback");
    let ridc = rc["run_id"].as_str().unwrap().to_string();
    assert_eq!(
        h.text(&format!(
            "SELECT COUNT(*) FROM workflow_checkpoints WHERE run_id = '{ridc}' AND step_name = 'rollback'"
        )),
        "0",
        "L30: crashed compensating step wrote 0 checkpoints"
    );
    assert_eq!(
        h.text(&format!(
            "SELECT status FROM workflow_step_attempts WHERE run_id = '{ridc}' AND step_name = 'rollback'"
        )),
        "started",
        "crashed compensating step left an open started attempt"
    );
    // Because `rollback` has an attempt row, `bad_mut` is already locked to `outcome = "failed"`.
    let e = h
        .reg
        .call(
            &h.hub,
            &b,
            "workflow_step_reconcile",
            json!({ "run_id": ridc, "step_name": "bad_mut", "outcome": "done", "note": "must refuse" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), "conflict", "mid-attempt compensating step must lock upstream reconcile: {e:?}");

    // --- Part 2: Natural L42 (zero SQL seeding) ---
    let h2 = H::with(|cfg| cfg.approval_tools = vec!["task_add".into()]);
    let b2 = agent("builder-1");
    let op2 = human();
    write_def(
        &h2,
        "natural-l42",
        r#"
steps:
  - { name: start, tool: task_list }
  - name: bad_idem
    tool: task_update
    needs: [start]
    on_failure: continue
    args: { id: 99999, append_note: "never-replay" }
  - { name: dep, tool: task_list, needs: [bad_idem] }
  - { name: gated_indep, tool: task_add, needs: [start], args: { title: indep-natural } }
"#,
    );
    let p1 = h2.ok(&b2, "workflow_run", json!({ "name": "natural-l42" })).await;
    assert_eq!(p1["status"], "pending-approval", "{p1}");
    let rid2 = p1["run_id"].as_str().unwrap().to_string();
    let aid2 = p1["approval_id"].as_i64().unwrap();
    assert_eq!(
        p1["skips"][0]["name"], "dep",
        "dep must naturally persist need_failed before gate parks: {p1}"
    );
    assert_eq!(p1["skips"][0]["reason"], "need_failed", "{p1}");

    h2.ok(&op2, "approval_resolve", json!({ "id": aid2, "decision": "approve" })).await;
    let p2 =
        h2.ok(&b2, "workflow_run", json!({ "name": "natural-l42", "run_id": rid2, "resume": true })).await;
    assert_eq!(p2["status"], "indeterminate", "{p2}");
    assert_eq!(
        h2.text(&format!(
            "SELECT COUNT(*) FROM workflow_step_attempts WHERE run_id = '{rid2}' AND step_name = 'bad_idem'"
        )),
        "1",
        "natural terminal failure must skip Case A replay on bad_idem"
    );
    assert_eq!(
        h2.text(&format!(
            "SELECT status FROM workflow_checkpoints WHERE run_id = '{rid2}' AND step_name = 'gated_indep' \
             ORDER BY seq DESC LIMIT 1"
        )),
        "done",
        "independent branch must complete on resume"
    );
}

/// L43 + two-organization isolation: a lease-losing executor writes 0
/// `workflow_checkpoints` rows (L30) while leaving 1 open `'started'` row in
/// `workflow_step_attempts`; foreign-org reconcile answers `not_found`, same-org
/// triggers reject cross-org rows, and `agent.workflow.step_reconciled` lands
/// strictly in the run's own organization ledger.
#[tokio::test]
async fn l43_lease_loss_leaves_open_started_attempt_and_two_org_isolation() {
    let h = H::new();
    h.sql(
        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
         VALUES ('org-b', 'org-b', 'Org B', '[\"developer\",\"operator\"]', '2026-01-01T00:00:00+00:00')",
    );
    let org_a = agent("builder-a");
    let org_b = Caller { org_id: "org-b".into(), ..agent("builder-b") };

    write_def(
        &h,
        "org-plan",
        "steps:\n  - name: make_plan\n    tool: plan_create\n    args: { goal: \"OrgB\", steps: [\"one\"] }\n",
    );
    h.sql(&format!(
        "CREATE TRIGGER take_over_org AFTER INSERT ON plans BEGIN \
         UPDATE workflow_runs SET lease_token = 'other', lease_expires_at = '{PAST}'; END"
    ));
    let r = h.ok(&org_b, "workflow_run", json!({ "name": "org-plan" })).await;
    assert_eq!(r["code"], "lease_lost", "{r}");
    h.sql("DROP TRIGGER take_over_org");
    let rid = r["run_id"].as_str().unwrap().to_string();

    // L43: 0 checkpoints (L30), 1 open `started` attempt in org-b.
    assert_eq!(h.text(&format!("SELECT COUNT(*) FROM workflow_checkpoints WHERE run_id = '{rid}'")), "0");
    assert_eq!(
        h.text(&format!("SELECT org_id || ':' || status FROM workflow_step_attempts WHERE run_id = '{rid}'")),
        "org-b:started"
    );

    // Foreign-org caller gets `not_found` (zero existence oracle).
    let e = h
        .reg
        .call(
            &h.hub,
            &org_a,
            "workflow_step_reconcile",
            json!({ "run_id": rid, "step_name": "make_plan", "outcome": "done", "note": "cross-org" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), "not_found", "{e:?}");

    // Cross-org triggers refuse mismatched `org_id` rows on both new tables.
    let skip_err = h.hub.db().write({
        let rid = rid.clone();
        move |tx| {
            tx.execute(
                "INSERT INTO workflow_node_skips (run_id, org_id, step_name, iteration, reason, created_at) \
                 VALUES (?1, 'default', 'make_plan', 0, 'condition', '2026-01-01T00:00:00+00:00')",
                [rid],
            )?;
            Ok(())
        }
    });
    assert!(skip_err.is_err(), "cross-org skip insert must fail");
    let att_err = h.hub.db().write({
        let rid = rid.clone();
        move |tx| {
            tx.execute(
                "INSERT INTO workflow_step_attempts \
                 (org_id, run_id, step_name, iteration, attempt, tool, state_changing, lease_token, \
                  args_digest, status, started_at) \
                 VALUES ('default', ?1, 'other', 0, 1, 'plan_create', 1, 't', 'd', 'done', '2026-01-01T00:00:00+00:00')",
                [rid],
            )?;
            Ok(())
        }
    });
    assert!(att_err.is_err(), "cross-org attempt insert must fail");

    // Org B owner reconciles cleanly -> ledger event lands strictly in `org-b`.
    let rec = h
        .ok(
            &org_b,
            "workflow_step_reconcile",
            json!({ "run_id": rid, "step_name": "make_plan", "outcome": "done", "note": "verified in org-b" }),
        )
        .await;
    assert_eq!(rec["outcome"], "done", "{rec}");
    assert_eq!(
        h.text(
            "SELECT COUNT(*) FROM event_log WHERE org_id = 'org-b' AND channel = 'agent.workflow.step_reconciled'"
        ),
        "1"
    );
    assert_eq!(
        h.text("SELECT COUNT(*) FROM event_log WHERE org_id = 'default' AND channel LIKE 'agent.workflow.%'"),
        "0",
        "zero org-b workflow events may leak into default org"
    );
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
