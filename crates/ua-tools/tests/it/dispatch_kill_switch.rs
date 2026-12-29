//! Integration tests for the persistent dispatch kill switch (`dispatch_kill_switch`,
//! task #2977):
//!
//! 1. Consulted at every step: `dispatch_task`, `dispatch_resume`, `dispatch_report_self`,
//!    `executor::launch` / `launch_stub`, `reaper::reap_expired_leases`, and node queue
//!    enqueue / claim / heartbeat.
//! 2. Halt is a terminal state (`state = "cancelled"`) with `failure_reason = "dispatch_halted"`
//!    and `failure_class = "halt"`, never a silent drop.
//! 3. Scoped per org with an explicit hub-wide global switch, each recorded in the
//!    ledger (`agent.dispatch.kill_switch`) in the same transaction with actor and reason.
//! 4. DB-backed (`dispatch_halts`), operator-only, never behind the approval gate
//!    (`.never_gated()`), and nothing it stops can disable it.
//! 5. Distinct `dispatch_halted` / `halt` classification so the reaper never treats a
//!    halt as a crash or retries it as `retryable`.

use std::time::Duration;

use serde_json::{Value, json};
use ua_core::config::HarnessConfig;
use ua_core::names::PrincipalKind;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_tools::families::dispatch::reap_expired_leases;
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";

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

    fn single_org() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into()];
        cfg.lifecycle_operators = Some(vec!["fleet-bot".into()]);
        let hub = Hub::in_memory(cfg).unwrap();
        Self { hub, reg: builtin_registry(), dir }
    }

    fn with(f: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into()];
        cfg.lifecycle_operators = Some(vec!["fleet-bot".into()]);
        let mut sleep_h = harness(&["/bin/sh", "-c", "exec sleep 30"], 60);
        sleep_h.pass_agent_token = true;
        cfg.harnesses.insert("sleep".into(), sleep_h);
        f(&mut cfg);
        let hub = Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                     VALUES (?1, ?1, 'Org B', 'active', '[\"developer\",\"operator\",\"coordinator\"]', \
                             '2026-01-01T00:00:00+00:00')",
                    [ORG_B],
                )?;
                Ok(())
            })
            .unwrap();
        Self { hub, reg: builtin_registry(), dir }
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

    async fn gated(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        let parked = self.call(who, tool, args.clone()).await.unwrap_err();
        let UaError::ApprovalRequired { approval_id, .. } = parked else {
            panic!("expected an approval: {parked}")
        };
        let approver = human_in(&who.org_id);
        self.ok(&approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        self.call(who, tool, args).await
    }

    async fn task_in(&self, org: &str) -> i64 {
        let who = Caller { org_id: org.into(), ..agent("lead") };
        let id =
            self.ok(&who, "task_add", json!({ "title": "Kill switch task" })).await["id"].as_i64().unwrap();
        let wt = self.dir.path().join(format!("wt-{org}-{id}"));
        std::fs::create_dir_all(&wt).unwrap();
        self.sql(&format!("UPDATE tasks SET worktree_path = '{}' WHERE id = {id}", wt.display()));
        id
    }

    fn sql(&self, stmt: &str) {
        self.hub
            .db()
            .write(|tx| {
                tx.execute_batch(stmt)?;
                Ok(())
            })
            .unwrap();
    }

    fn text(&self, query: &str) -> Option<String> {
        self.hub
            .db()
            .read(|c| {
                use rusqlite::OptionalExtension;
                Ok(c.query_row(query, [], |r| r.get::<_, Option<String>>(0)).optional()?.flatten())
            })
            .unwrap()
    }

    fn count(&self, query: &str) -> i64 {
        self.hub.db().read(|c| Ok(c.query_row(query, [], |r| r.get::<_, i64>(0))?)).unwrap()
    }
}

fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn human() -> Caller {
    human_in(DEFAULT_ORG)
}

fn human_in(org: &str) -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: Some(format!("op-{org}")),
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

#[tokio::test]
async fn authority_and_never_gated_safety() {
    // Even when `dispatch_kill_switch` is listed in `approval_tools`, an
    // operator must be able to pull and clear it without parking an approval.
    let h = H::with(|cfg| {
        cfg.approval_tools.push("dispatch_kill_switch".into());
    });

    // Agents, lifecycle operators, and anonymous callers cannot halt or clear.
    let dev = agent("agent-1");
    let e = h.err(&dev, "dispatch_kill_switch", json!({ "action": "halt", "reason": "attempt" })).await;
    assert_eq!(reason(&e), "profile_denied", "developer profile hides dispatch_kill_switch");

    // Even with enforce_profile = false (or coordinator profile), an agent is
    // refused by operator authority.
    let coord_agent = Caller { profile: Profile::Coordinator, enforce_profile: false, ..agent("agent-1") };
    let e =
        h.err(&coord_agent, "dispatch_kill_switch", json!({ "action": "halt", "reason": "attempt" })).await;
    assert_eq!(reason(&e), "operator_authorization_required");

    let lifecycle = Caller { profile: Profile::Coordinator, enforce_profile: false, ..agent("fleet-bot") };
    let e = h.err(&lifecycle, "dispatch_kill_switch", json!({ "action": "halt", "reason": "attempt" })).await;
    assert_eq!(reason(&e), "operator_authorization_required");

    let anon = Caller { kind: ActorKind::Anonymous, enforce_profile: false, ..agent("anon") };
    let e = h.err(&anon, "dispatch_kill_switch", json!({ "action": "halt", "reason": "attempt" })).await;
    assert_eq!(reason(&e), "auth_required_multi_org");
    // On a single-org hub, the tool's own gate still refuses anonymous callers `unauthenticated`.
    let single = H::single_org();
    let e = single.err(&anon, "dispatch_kill_switch", json!({ "action": "halt", "reason": "attempt" })).await;
    assert_eq!(reason(&e), "unauthenticated");

    // Hub operator engages global halt immediately — no ApprovalRequired even
    // though `approval_tools` names `dispatch_kill_switch`.
    let out = h
        .ok(
            &human(),
            "dispatch_kill_switch",
            json!({ "action": "halt", "scope": "global", "reason": "emergency drill" }),
        )
        .await;
    assert_eq!(out["ok"], true);
    assert_eq!(out["halted"], true);
    assert_eq!(out["scope"], "global");
    assert_eq!(h.count("SELECT COUNT(*) FROM approvals"), 0, "never parks an approval");

    // An agent cannot clear the kill switch either.
    let e = h
        .err(
            &coord_agent,
            "dispatch_kill_switch",
            json!({ "action": "clear", "scope": "global", "reason": "agent bypass" }),
        )
        .await;
    assert_eq!(reason(&e), "operator_authorization_required");

    // A non-default org caller cannot toggle the global switch.
    let org_b_human = human_in(ORG_B);
    let e = h
        .err(
            &org_b_human,
            "dispatch_kill_switch",
            json!({ "action": "clear", "scope": "global", "reason": "cross org" }),
        )
        .await;
    assert_eq!(reason(&e), "operator_authorization_required");

    // Hub operator clears it immediately.
    let cleared = h
        .ok(
            &human(),
            "dispatch_kill_switch",
            json!({ "action": "clear", "scope": "global", "reason": "drill over" }),
        )
        .await;
    assert_eq!(cleared["ok"], true);
    assert_eq!(cleared["halted"], false);
}

#[tokio::test]
async fn org_and_global_scoping_and_atomic_ledger() {
    let h = H::new();
    let task_def = h.task_in(DEFAULT_ORG).await;
    let task_b = h.task_in(ORG_B).await;
    let ag_def = agent("agent-1");
    let ag_b = Caller { org_id: ORG_B.into(), ..agent("agent-b") };

    // Halt org-b only.
    let halt_b = h
        .ok(
            &human(),
            "dispatch_kill_switch",
            json!({ "action": "halt", "scope": "org", "org_id": ORG_B, "reason": "org-b freeze" }),
        )
        .await;
    assert_eq!(halt_b["scope"], "org");
    assert_eq!(halt_b["org_id"], ORG_B);
    assert!(halt_b["event_ulid"].as_str().is_some_and(|s| !s.is_empty()));

    // Verify ledger event landed in org-b (NOT default) with who and why.
    assert_eq!(
        h.count(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.dispatch.kill_switch' AND org_id = 'org-b'"
        ),
        1
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.dispatch.kill_switch' AND org_id = 'default'"),
        0
    );
    let ev_b: Value = serde_json::from_str(
        &h.text(
            "SELECT payload FROM event_log WHERE channel = 'agent.dispatch.kill_switch' AND org_id = 'org-b'",
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(ev_b["scope"], "org");
    assert_eq!(ev_b["org_id"], ORG_B);
    assert!(ev_b.get("actor").is_none(), "unverified caller does not stamp payload.actor: {ev_b}");
    assert_eq!(
        h.text("SELECT originator FROM event_log WHERE channel = 'agent.dispatch.kill_switch' AND org_id = 'org-b'")
            .as_deref(),
        Some("operator")
    );
    assert_eq!(ev_b["reason"], "org-b freeze");
    assert_eq!(ev_b["action"], "halt");

    // org-b dispatch is refused with `dispatch_halted` BEFORE parking any approval.
    let e = h.err(&ag_b, "dispatch_task", json!({ "task_id": task_b, "agent": "agent-b" })).await;
    assert_eq!(reason(&e), "dispatch_halted");
    assert_eq!(h.count("SELECT COUNT(*) FROM approvals WHERE org_id = 'org-b'"), 0);

    // default org is unaffected and dispatches normally (stub run).
    let run_def =
        h.gated(&ag_def, "dispatch_task", json!({ "task_id": task_def, "agent": "agent-1" })).await.unwrap();
    assert_eq!(run_def["ok"], true);
    assert_eq!(run_def["state"], "launched");

    // Now engage global halt: stops default's live run and records a global
    // ledger event in `default`.
    let halt_g = h
        .ok(
            &human(),
            "dispatch_kill_switch",
            json!({ "action": "halt", "scope": "global", "reason": "hub maintenance" }),
        )
        .await;
    assert_eq!(halt_g["ok"], true);
    assert_eq!(halt_g["partial"], false);
    assert_eq!(halt_g["runs_halted"], 1);
    assert_eq!(halt_g["runs_failed"], 0);
    assert_eq!(halt_g["scope"], "global");
    assert_eq!(halt_g["org_id"], Value::Null);
    assert_eq!(halt_g["halted_runs"].as_array().unwrap().len(), 1);
    assert_eq!(halt_g["halted_runs"][0]["run_id"], run_def["run_id"]);
    assert_eq!(halt_g["halted_runs"][0]["state"], "cancelled");
    assert_eq!(halt_g["halted_runs"][0]["failure_reason"], "dispatch_halted");
    assert_eq!(halt_g["halted_runs"][0]["failure_class"], "halt");

    let ev_g: Value = serde_json::from_str(
        &h.text("SELECT payload FROM event_log WHERE channel = 'agent.dispatch.kill_switch' AND org_id = 'default'")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ev_g["scope"], "global");
    assert_eq!(ev_g["org_id"], Value::Null);
    assert!(ev_g.get("actor").is_none(), "unverified caller does not stamp payload.actor: {ev_g}");
    assert_eq!(
        h.text("SELECT originator FROM event_log WHERE channel = 'agent.dispatch.kill_switch' AND org_id = 'default'")
            .as_deref(),
        Some("operator")
    );
    assert_eq!(ev_g["reason"], "hub maintenance");

    // Both default and org-b are blocked while global is engaged.
    let task_def2 = h.task_in(DEFAULT_ORG).await;
    let e = h.err(&ag_def, "dispatch_task", json!({ "task_id": task_def2, "agent": "agent-1" })).await;
    assert_eq!(reason(&e), "dispatch_halted");

    // Clearing global lifts default while org-b remains halted.
    h.ok(
        &human(),
        "dispatch_kill_switch",
        json!({ "action": "clear", "scope": "global", "reason": "maintenance complete" }),
    )
    .await;

    let st_def = h.ok(&human(), "dispatch_kill_switch", json!({ "action": "status" })).await;
    assert_eq!(st_def["halted"], false);
    assert_eq!(st_def["active_orgs"].as_array().unwrap().len(), 1);
    assert_eq!(st_def["active_orgs"][0]["org_id"], ORG_B);

    let e = h.err(&ag_b, "dispatch_task", json!({ "task_id": task_b, "agent": "agent-b" })).await;
    assert_eq!(reason(&e), "dispatch_halted");
}

#[cfg(unix)]
#[tokio::test]
async fn halt_terminates_live_child_revokes_credential_and_blocks_resume_and_self_report() {
    let h = H::with(|cfg| {
        cfg.session_credentials_enabled = true;
    });
    let tid = h.task_in(DEFAULT_ORG).await;
    let ag = agent("agent-1");

    let run = h
        .gated(&ag, "dispatch_task", json!({ "task_id": tid, "agent": "agent-1", "harness": "sleep" }))
        .await
        .unwrap();
    let run_id = run["run_id"].as_str().unwrap().to_string();
    assert_eq!(run["state"], "running");
    assert_eq!(run["spawned"], true);
    let pid = run["pid"].as_i64().unwrap() as i32;

    // Verify a live session credential was minted for this run.
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM session_credentials WHERE run_id = '{run_id}' AND revoked_at IS NULL"
        )),
        1,
        "run credential minted"
    );

    // Pull the kill switch!
    let halt = h
        .ok(
            &human(),
            "dispatch_kill_switch",
            json!({ "action": "halt", "scope": "org", "reason": "stop runaway child" }),
        )
        .await;
    assert_eq!(halt["ok"], true);
    assert_eq!(halt["halted_runs"].as_array().unwrap().len(), 1);
    assert_eq!(halt["halted_runs"][0]["state"], "cancelled");
    assert_eq!(halt["halted_runs"][0]["cessation"], "confirmed");
    assert_eq!(halt["halted_runs"][0]["failure_reason"], "dispatch_halted");
    assert_eq!(halt["halted_runs"][0]["failure_class"], "halt");

    // Delivery receipt confirms terminal state + distinct halt classification.
    let receipt = h.ok(&ag, "dispatch_delivery_receipt", json!({ "run_id": run_id })).await;
    assert_eq!(receipt["run_state"], "cancelled");
    assert_eq!(receipt["terminal"], true);
    assert_eq!(receipt["failure_reason"], "dispatch_halted");
    assert_eq!(receipt["failure_class"], "halt");
    assert_eq!(receipt["termination_outcome"], "confirmed");

    // Run credential is immediately revoked with reason `dispatch_halted`.
    assert_eq!(
        h.text(&format!("SELECT revoke_reason FROM session_credentials WHERE run_id = '{run_id}'"))
            .as_deref(),
        Some("dispatch_halted")
    );

    // Give the kernel a brief moment to reap the killed child process.
    let mut dead = false;
    for _ in 0..30 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(dead, "halted child pid {pid} should be dead");

    // Self-report and resume are both refused with `dispatch_halted` while halted.
    let e = h
        .err(
            &ag,
            "dispatch_report_self",
            json!({ "run_id": run_id, "state": "finished", "evidence": "commit:abc" }),
        )
        .await;
    assert_eq!(reason(&e), "dispatch_halted");

    let e = h.err(&ag, "dispatch_resume", json!({ "run_id": run_id })).await;
    assert_eq!(reason(&e), "dispatch_halted");

    // After clearing the kill switch, `dispatch_resume` proceeds to its normal
    // approval gate (no longer refused by `dispatch_halted`).
    h.ok(
        &human(),
        "dispatch_kill_switch",
        json!({ "action": "clear", "scope": "org", "reason": "safe to resume" }),
    )
    .await;
    let parked = h.call(&ag, "dispatch_resume", json!({ "run_id": run_id })).await.unwrap_err();
    assert!(matches!(parked, UaError::ApprovalRequired { .. }), "expected approval gate, got {parked}");
}

#[tokio::test]
async fn reaper_never_retries_halted_runs_and_halts_live_runs_under_active_switch() {
    let h = H::new();
    let ag = agent("agent-1");

    // Run 1: unfinished halt cancellation (simulates hub crash between intent
    // and finalization). Reaper must preserve `dispatch_halted` / `halt`.
    let tid1 = h.task_in(DEFAULT_ORG).await;
    let run1 = h.gated(&ag, "dispatch_task", json!({ "task_id": tid1, "agent": "agent-1" })).await.unwrap();
    let rid1 = run1["run_id"].as_str().unwrap().to_string();
    h.sql(&format!(
        "UPDATE dispatch_runs SET termination_outcome = 'requested', failure_reason = 'dispatch_halted', \
         failure_class = 'halt' WHERE run_id = '{rid1}'"
    ));

    // Run 2: live run whose lease ALSO expired while the kill switch is engaged
    // in the database. Reaper must halt it (`cancelled`, `dispatch_halted`,
    // `halt`) — NEVER reclaim it as `retryable`.
    let tid2 = h.task_in(DEFAULT_ORG).await;
    let run2 = h.gated(&ag, "dispatch_task", json!({ "task_id": tid2, "agent": "agent-1" })).await.unwrap();
    let rid2 = run2["run_id"].as_str().unwrap().to_string();
    h.sql(&format!(
        "UPDATE dispatch_runs SET lease_expires_at = '2020-01-01T00:00:00+00:00' WHERE run_id = '{rid2}'"
    ));
    h.sql(
        "INSERT INTO dispatch_halts (scope, org_id, halted, reason, actor, updated_at) \
         VALUES ('default', 'default', 1, 'reaper check', 'operator', '2026-01-01T00:00:00+00:00')",
    );

    let sweep = reap_expired_leases(&h.hub).unwrap();
    assert_eq!(sweep["reclaimed"].as_array().unwrap().len(), 0, "halted run must never become retryable");
    assert_eq!(sweep["failed"].as_array().unwrap().len(), 0);
    assert_eq!(sweep["reconciled"].as_array().unwrap().len(), 1);
    assert_eq!(sweep["halted"].as_array().unwrap().len(), 1);
    assert_eq!(sweep["halted"][0]["run_id"], rid2);
    assert_eq!(sweep["halted"][0]["failure_reason"], "dispatch_halted");
    assert_eq!(sweep["halted"][0]["failure_class"], "halt");

    for rid in [&rid1, &rid2] {
        let receipt = h.ok(&ag, "dispatch_delivery_receipt", json!({ "run_id": rid })).await;
        assert_eq!(receipt["run_state"], "cancelled", "{rid}");
        assert_eq!(receipt["terminal"], true, "{rid}");
        assert_eq!(receipt["failure_reason"], "dispatch_halted", "{rid}");
        assert_eq!(receipt["failure_class"], "halt", "{rid}");
        assert_eq!(receipt["termination_outcome"], "confirmed", "{rid}");
    }
}

#[tokio::test]
async fn node_queue_blocks_dispatch_claim_and_relays_cancel_on_heartbeat() {
    let h = H::with(|cfg| {
        cfg.node_require_acceptance = false;
    });
    let ag = agent("node-agent");
    // Register node owned by node-agent.
    h.ok(
        &ag,
        "node_register",
        json!({
            "node": "worker-1",
            "facts": {
                "backends": ["codex"],
                "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
                "node_features": []
            }
        }),
    )
    .await;
    h.ok(&ag, "node_heartbeat", json!({ "node": "worker-1" })).await;

    // 1. While halted, `node_dispatch` is refused with `dispatch_halted` (unparked).
    h.ok(
        &human(),
        "dispatch_kill_switch",
        json!({ "action": "halt", "scope": "org", "reason": "node pause" }),
    )
    .await;
    let e = h
        .err(
            &ag,
            "node_dispatch",
            json!({
                "node": "worker-1",
                "backend": "codex",
                "prompt": "do work",
                "cwd": "/srv/work"
            }),
        )
        .await;
    assert_eq!(reason(&e), "dispatch_halted");

    // 2. Lift halt, enqueue two items, claim the first, then engage halt in DB:
    //    - node_claim refuses to claim the second queued item;
    //    - node_heartbeat flags the claimed item for cancellation and relays it.
    h.ok(
        &human(),
        "dispatch_kill_switch",
        json!({ "action": "clear", "scope": "org", "reason": "resume node" }),
    )
    .await;
    let item1 = h
        .gated(
            &ag,
            "node_dispatch",
            json!({
                "node": "worker-1",
                "backend": "codex",
                "prompt": "first item",
                "cwd": "/srv/work"
            }),
        )
        .await
        .unwrap();
    let item1_id = item1["item_id"].as_str().unwrap().to_string();
    let _item2 = h
        .gated(
            &ag,
            "node_dispatch",
            json!({
                "node": "worker-1",
                "backend": "codex",
                "prompt": "second item",
                "cwd": "/srv/work"
            }),
        )
        .await
        .unwrap();

    // Node claims item1 before halt.
    let claimed = h.ok(&ag, "node_claim", json!({ "node": "worker-1" })).await;
    assert_eq!(claimed["item"]["item_id"], item1_id);

    // Flip halt in DB (simulating race where item2 is still queued and item1 is running).
    h.sql(
        "UPDATE dispatch_halts SET halted = 1, reason = 'mid-flight halt', actor = 'operator', \
         updated_at = '2026-01-01T00:00:05+00:00' WHERE scope = 'default'",
    );

    // Claiming returns nothing while halted.
    let claim2 = h.ok(&ag, "node_claim", json!({ "node": "worker-1" })).await;
    assert_eq!(claim2["item"], Value::Null, "halted queue must not hand out queued items");

    // Heartbeat with item1 running immediately flags and returns item1 in cancel.
    let hb = h
        .ok(
            &ag,
            "node_heartbeat",
            json!({
                "node": "worker-1",
                "running": item1_id
            }),
        )
        .await;
    let cancels = hb["cancel"].as_array().unwrap();
    assert!(
        cancels.iter().any(|v| v.as_str() == Some(item1_id.as_str())),
        "heartbeat must relay cancel for running item while halted: {hb}"
    );
}

#[tokio::test]
async fn kill_switch_collects_per_run_halt_errors_and_halts_remaining_runs() {
    let h = H::new();
    let task_b = h.task_in(ORG_B).await;
    let task_def = h.task_in(DEFAULT_ORG).await;
    let ag_def = agent("agent-1");

    // Seed a live run in Org B with an earlier `created_at` so `live_run_ids_in_scope`
    // (ordered by `created_at, rowid`) yields Org B's run BEFORE default's run.
    let run_b_id = "run-b-suspended-0001";
    h.sql(&format!(
        "INSERT INTO dispatch_runs (org_id, run_id, task_id, agent_label, state, actor, created_at, updated_at) \
         VALUES ('{ORG_B}', '{run_b_id}', {task_b}, 'agent-b', 'running', 'lead', \
                 '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');"
    ));
    let run_def =
        h.gated(&ag_def, "dispatch_task", json!({ "task_id": task_def, "agent": "agent-1" })).await.unwrap();
    let run_def_id = run_def["run_id"].as_str().unwrap().to_string();
    assert_eq!(run_def["state"], "launched");

    // Suspend Org B while its run is still live so `halt_run` on `run_b_id` returns
    // `Err(organization_suspended)` when the global kill switch runs.
    h.sql("UPDATE orgs SET status = 'suspended' WHERE id = 'org-b'");

    let out = h
        .ok(
            &human(),
            "dispatch_kill_switch",
            json!({ "action": "halt", "scope": "global", "reason": "global stop despite suspended org run" }),
        )
        .await;
    // Top-level signal must reflect partial failure (`ok: false`, `partial: true`,
    // `runs_failed: 1`, `runs_halted: 1`) while still showing the committed switch
    // state (`halted: true`, `changed: true`, `event_ulid` present).
    assert_eq!(out["ok"], false, "partial halt must not report top-level ok: true: {out}");
    assert_eq!(out["partial"], true, "{out}");
    assert_eq!(out["runs_halted"], 1, "{out}");
    assert_eq!(out["runs_failed"], 1, "{out}");
    assert_eq!(out["halted"], true);
    assert_eq!(out["changed"], true);
    assert!(out["event_ulid"].as_str().is_some_and(|s| !s.is_empty()), "{out}");
    assert_eq!(out["scope"], "global");

    let halted_runs = out["halted_runs"].as_array().unwrap();
    assert_eq!(halted_runs.len(), 2, "must report both runs: {out}");

    let b_entry = halted_runs
        .iter()
        .find(|r| r["run_id"].as_str() == Some(run_b_id))
        .expect("errored run must appear in halted_runs");
    assert_eq!(b_entry["ok"], false, "{b_entry}");
    assert_eq!(b_entry["org_id"], ORG_B, "{b_entry}");
    assert_eq!(b_entry["error_code"], "denied", "{b_entry}");
    assert_eq!(b_entry["reason_code"], "organization_suspended", "{b_entry}");
    assert!(
        b_entry["error"].as_str().is_some_and(|s| s.contains("suspended")),
        "expected suspended error on {b_entry}"
    );

    let def_entry = halted_runs
        .iter()
        .find(|r| r["run_id"].as_str() == Some(run_def_id.as_str()))
        .expect("remaining run must still be halted and reported");
    assert_eq!(def_entry["ok"], true, "{def_entry}");
    assert_eq!(def_entry["state"], "cancelled", "{def_entry}");
    assert_eq!(def_entry["failure_reason"], "dispatch_halted", "{def_entry}");
    assert_eq!(def_entry["failure_class"], "halt", "{def_entry}");

    // Confirm in SQLite that the second run was halted immediately instead of staying live.
    assert_eq!(
        h.text(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{run_def_id}'")).as_deref(),
        Some("cancelled")
    );
    assert_eq!(
        h.text(&format!("SELECT failure_reason FROM dispatch_runs WHERE run_id = '{run_def_id}'")).as_deref(),
        Some("dispatch_halted")
    );
}

const B_OWNER: &str = "0190a5b2-0000-7000-8000-00000000b0a1";
const B_ADMIN: &str = "0190a5b2-0000-7000-8000-00000000b0a2";

/// A person's Control Center session for `user`, named `label`, in `org`.
fn person_in(org: &str, label: &str, user: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Person,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some(format!("{label}-ui")),
        transport: Transport::Ui,
        org_id: org.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user.into()),
        oauth: None,
    }
}

impl H {
    fn member(&self, org: &str, user: &str, name: &str, role: &str) {
        self.sql(&format!(
            "INSERT INTO users (id, created_at) VALUES ('{user}', '2026-01-01T00:00:00+00:00'); \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('{org}', '{user}', '{name}', '{role}', 'operator', '2026-01-01T00:00:00+00:00')"
        ));
    }
}

/// Owner decision of 2026-12-16 (#3110): an organization's owner holds
/// Operator inside that organization, so it can pull and lift its own org's
/// switch. Hub-wide authority stays in the default organization: the global
/// switch and another organization's switch stay refused, and so does every
/// other role of the organization. The membership is re-read on each call.
#[tokio::test]
async fn org_owner_toggles_its_own_org_switch_and_nothing_wider() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.member(ORG_B, B_ADMIN, "b-admin", "org_admin");
    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    let admin = person_in(ORG_B, "b-admin", B_ADMIN);
    let halt = |reason: &str| json!({ "action": "halt", "reason": reason });

    let out = h.ok(&owner, "dispatch_kill_switch", halt("owner stop")).await;
    assert_eq!((out["halted"].as_bool(), out["scope"].as_str()), (Some(true), Some("org")), "{out}");
    assert_eq!(out["org_id"], ORG_B);
    assert_eq!(out["actor"], "b-owner");
    assert_eq!(
        h.count(
            "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.dispatch.kill_switch' AND org_id = 'org-b'"
        ),
        1,
        "the owner's halt is on organization B's ledger"
    );
    let status = h.ok(&owner, "dispatch_kill_switch", json!({ "action": "status" })).await;
    assert_eq!(status["halted"], true);
    let out =
        h.ok(&owner, "dispatch_kill_switch", json!({ "action": "clear", "reason": "owner resumes" })).await;
    assert_eq!(out["halted"], false, "{out}");

    // Nothing wider: the hub-wide switch and another organization's switch.
    let e = h
        .err(
            &owner,
            "dispatch_kill_switch",
            json!({ "action": "halt", "scope": "global", "reason": "too wide" }),
        )
        .await;
    assert_eq!(reason(&e), "operator_authorization_required");
    let e = h
        .err(
            &owner,
            "dispatch_kill_switch",
            json!({ "action": "halt", "org_id": DEFAULT_ORG, "reason": "another org" }),
        )
        .await;
    assert_eq!(reason(&e), "operator_authorization_required");

    // Only the owner role: an org_admin of the same organization is refused.
    let e = h.err(&admin, "dispatch_kill_switch", halt("admin stop")).await;
    assert_eq!(reason(&e), "operator_authorization_required");

    // The membership is re-read: a demoted owner holds nothing.
    h.sql(&format!("UPDATE org_memberships SET role = 'org_admin' WHERE user_id = '{B_OWNER}'"));
    let e = h.err(&owner, "dispatch_kill_switch", halt("after demotion")).await;
    assert_eq!(reason(&e), "operator_authorization_required");
    assert_eq!(
        h.count("SELECT COUNT(*) FROM dispatch_halts WHERE scope = 'org-b' AND halted = 1"),
        0,
        "no refused call engaged the switch"
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM dispatch_halts WHERE scope = '*' AND halted = 1"),
        0,
        "the hub-wide switch was never engaged"
    );

    // The hub operator still toggles organization B from the default org.
    let out = h
        .ok(
            &human(),
            "dispatch_kill_switch",
            json!({ "action": "halt", "org_id": ORG_B, "reason": "hub operator" }),
        )
        .await;
    assert_eq!(out["halted"], true);
}

/// The same rule on task quarantine (#3110): clearing `untrusted` on an
/// organization's task needs operator authority there, which the owner holds
/// and an org_admin does not.
#[tokio::test]
async fn org_owner_clears_a_task_quarantine_in_its_own_org() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.member(ORG_B, B_ADMIN, "b-admin", "org_admin");
    let id = h.task_in(ORG_B).await;
    h.sql(&format!("UPDATE tasks SET untrusted = 1 WHERE id = {id}"));

    let admin = person_in(ORG_B, "b-admin", B_ADMIN);
    let e = h.err(&admin, "task_update", json!({ "id": id, "untrusted": false })).await;
    assert_eq!(reason(&e), "untrusted_clear_needs_human");

    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    h.ok(&owner, "task_update", json!({ "id": id, "untrusted": false })).await;
    assert_eq!(h.count(&format!("SELECT untrusted FROM tasks WHERE id = {id}")), 0);
}

/// A suspended organization's owner holds no operator authority (#3110).
#[tokio::test]
async fn suspended_org_owner_holds_no_operator_authority() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.sql(&format!("UPDATE orgs SET status = 'suspended' WHERE id = '{ORG_B}'"));
    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    let e =
        h.err(&owner, "dispatch_kill_switch", json!({ "action": "halt", "reason": "suspended owner" })).await;
    assert!(
        ["operator_authorization_required", "organization_suspended"].contains(&reason(&e).as_str()),
        "{e}"
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM dispatch_halts WHERE halted = 1"), 0);
}

/// The owner's operator authority on the other org-scoped sites (#3110): it
/// sees the organization-wide cost rollup where an org_admin sees its own,
/// and releases another agent's claim on the organization's task.
#[tokio::test]
async fn org_owner_reads_org_wide_cost_and_releases_claims_in_its_own_org() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.member(ORG_B, B_ADMIN, "b-admin", "org_admin");
    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    let admin = person_in(ORG_B, "b-admin", B_ADMIN);

    let rollup = h.ok(&owner, "cost_rollup", json!({})).await;
    assert_eq!(rollup["scope"], "org", "{rollup}");
    let rollup = h.ok(&admin, "cost_rollup", json!({})).await;
    assert_eq!(rollup["scope"], "own", "{rollup}");

    let id = h.task_in(ORG_B).await;
    h.sql(&format!(
        "UPDATE tasks SET status = 'doing', claimed_by = 'agent-b', claimed_at = '2026-01-01T00:00:00+00:00', \
         lock_expires_at = '2999-01-01T00:00:00+00:00' WHERE id = {id}"
    ));
    let release = json!({
        "action": "task_claim_release",
        "params": { "task_id": id, "expected_claimant": "agent-b", "reason": "owner reassigns" },
    });
    let e = h.err(&admin, "coordination_manage", release.clone()).await;
    assert_eq!(reason(&e), "not_lifecycle_operator");
    let out = h.ok(&owner, "coordination_manage", release).await;
    assert_eq!(out["released"]["authority"], "human_operator", "{out}");
    assert_eq!(h.text(&format!("SELECT claimed_by FROM tasks WHERE id = {id}")), None);
}
