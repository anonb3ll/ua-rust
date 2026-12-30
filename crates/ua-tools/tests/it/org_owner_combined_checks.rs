//! Integration tests for organization-owner authority on the combined
//! `Operator` + `LifecycleOperator` checks (`docs/org-operator-authority.md`,
//! task #3111).

use serde_json::{Value, json};
use ua_core::names::PrincipalKind;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_graph::{
    AssertedByKind, EnsureNodeRequest, NodeKind, PrincipalId, Provenance, SourceKind, Visibility,
    graph_node_ensure,
};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";
const B_OWNER: &str = "019a3f2e-7c41-7d2a-9b3e-5f1a2b3c4d01";
const B_ADMIN: &str = "019a3f2e-7c41-7d2a-9b3e-5f1a2b3c4d02";

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into()];
        cfg.lifecycle_operators = Some(vec!["fleet-bot".into()]);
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
        Self { hub, reg: builtin_registry(), _dir: dir }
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

    async fn manage_ok(&self, who: &Caller, action: &str, params: Value) -> Value {
        self.ok(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn manage_err(&self, who: &Caller, action: &str, params: Value) -> UaError {
        self.err(who, "coordination_manage", json!({ "action": action, "params": params })).await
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

    fn count(&self, query: &str) -> i64 {
        self.hub.db().read(|c| Ok(c.query_row(query, [], |r| r.get(0))?)).unwrap()
    }

    fn text(&self, query: &str) -> Option<String> {
        self.hub.db().read(|c| Ok(c.query_row(query, [], |r| r.get(0))?)).unwrap()
    }

    fn member(&self, org: &str, user: &str, name: &str, role: &str) {
        self.sql(&format!(
            "INSERT INTO users (id, created_at) VALUES ('{user}', '2026-01-01T00:00:00+00:00'); \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('{org}', '{user}', '{name}', '{role}', 'operator', '2026-01-01T00:00:00+00:00')"
        ));
    }

    fn register_agent(&self, org: &str, label: &str) {
        self.sql(&format!(
            "INSERT INTO agents (org_id, label, kind, created_at, updated_at) \
             VALUES ('{org}', '{label}', 'agent', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')"
        ));
    }

    async fn task_in(&self, org: &str, claimant: &str) -> i64 {
        let creator = agent_in(org, claimant);
        let id = self.ok(&creator, "task_add", json!({ "title": "Combined check task" })).await["id"]
            .as_i64()
            .unwrap();
        self.sql(&format!(
            "UPDATE tasks SET status = 'open', claimed_by = '{claimant}', \
             claimed_at = '2026-01-01T00:00:00+00:00', lock_expires_at = '2999-01-01T00:00:00+00:00' \
             WHERE id = {id}"
        ));
        id
    }
}

fn agent_in(org: &str, label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(format!("ag-{org}-{label}")),
        oauth: None,
    }
}

fn fleet_op() -> Caller {
    Caller {
        label: "fleet-bot".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some("ag-fleet-bot".into()),
        oauth: None,
    }
}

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

fn reason(e: &UaError) -> String {
    match e {
        UaError::Denied { reason_code, .. } | UaError::ConflictCode { reason_code, .. } => {
            reason_code.clone()
        }
        other => other.code().to_string(),
    }
}

/// An owner pauses, then resumes, another agent of its own organization, and
/// the lifecycle events land on that organization's ledger. The paused agent
/// cannot resume itself because `imposed_by` records the owner.
#[tokio::test]
async fn org_owner_pauses_and_resumes_own_org_agent_and_agent_cannot_self_resume() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.register_agent(ORG_B, "agent-b");
    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    let agent_b = agent_in(ORG_B, "agent-b");

    let paused =
        h.manage_ok(&owner, "agent_pause", json!({ "agent": "agent-b", "reason": "owner pause" })).await;
    assert_eq!(paused["changed"], true, "{paused}");
    assert_eq!(paused["state"], "paused", "{paused}");
    assert_eq!(
        h.text("SELECT imposed_by FROM agent_lifecycle WHERE org_id = 'org-b' AND agent = 'agent-b'")
            .as_deref(),
        Some("b-owner")
    );
    // Same-org lifecycle events land on the organization's own ledger partition
    // with the owner's real originator (`#3431` Part B).
    assert_eq!(
        h.count("SELECT COUNT(*) FROM event_log WHERE org_id = 'org-b' AND channel = 'agent.lifecycle' AND originator = 'b-owner'"),
        1
    );

    // The paused agent cannot lift an owner's stop.
    let e = h.manage_err(&agent_b, "agent_resume", json!({ "agent": "agent-b" })).await;
    assert_eq!(reason(&e), "resume_needs_operator", "{e}");

    // The owner lifts its own stop.
    let resumed = h.manage_ok(&owner, "agent_resume", json!({ "agent": "agent-b" })).await;
    assert_eq!(resumed["changed"], true, "{resumed}");
    assert_eq!(resumed["state"], "active", "{resumed}");
    assert_eq!(h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.lifecycle'"), 2);

    // Owner also covers agent_terminate and subsequent resume.
    let terminated =
        h.manage_ok(&owner, "agent_terminate", json!({ "agent": "agent-b", "reason": "owner stop" })).await;
    assert_eq!(terminated["state"], "terminated", "{terminated}");
    let resumed = h.manage_ok(&owner, "agent_resume", json!({ "agent": "agent-b" })).await;
    assert_eq!(resumed["state"], "active", "{resumed}");
}

/// An owner is refused resuming an agent that hub recovery stopped
/// (`imposed_by = "system"`), cannot launder that stop via `agent_terminate`,
/// and the hub's lifecycle operator can still resume a `"system"` stop.
#[tokio::test]
async fn org_owner_cannot_lift_hub_recovery_stop_and_hub_operator_still_can() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.register_agent(ORG_B, "agent-b");
    h.register_agent(DEFAULT_ORG, "agent-default");
    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    let op = fleet_op();

    // Seed a hub-recovery stop row (`imposed_by = "system"`) on agent-b in org-b
    // and on agent-default in default.
    h.sql(&format!(
        "INSERT INTO agent_lifecycle \
         (org_id, agent, state, previous, action, reason, actor, imposed_by, since) VALUES \
         ('{ORG_B}', 'agent-b', 'paused', 'active', 'pause', 'hub recovery', 'system', 'system', '2026-01-01T00:00:00+00:00'), \
         ('{DEFAULT_ORG}', 'agent-default', 'paused', 'active', 'pause', 'hub recovery', 'system', 'system', '2026-01-01T00:00:00+00:00')"
    ));

    // Owner cannot resume a hub-recovery stop.
    let e = h.manage_err(&owner, "agent_resume", json!({ "agent": "agent-b" })).await;
    assert_eq!(reason(&e), "resume_needs_operator", "{e}");

    // Owner terminating the hub-paused agent must preserve imposed_by = "system"
    // so it cannot launder a hub stop into an owner stop.
    h.manage_ok(&owner, "agent_terminate", json!({ "agent": "agent-b", "reason": "escalate" })).await;
    assert_eq!(
        h.text("SELECT imposed_by FROM agent_lifecycle WHERE org_id = 'org-b' AND agent = 'agent-b'")
            .as_deref(),
        Some("system")
    );
    let e = h.manage_err(&owner, "agent_resume", json!({ "agent": "agent-b" })).await;
    assert_eq!(reason(&e), "resume_needs_operator", "{e}");

    // Hub lifecycle operator still lifts a `imposed_by = "system"` stop.
    let resumed = h.manage_ok(&op, "agent_resume", json!({ "agent": "agent-default" })).await;
    assert_eq!(resumed["state"], "active", "{resumed}");
}

/// An owner is refused `agent_retire` and `agent_forget`
/// (`not_lifecycle_operator`) and is refused `any_org`
/// (`hub_owner_required`). A label only another organization holds is one its
/// own holds no agent under: pausing it leaves the other organization's agent
/// as it was.
#[tokio::test]
async fn org_owner_refused_retire_forget_any_org_and_other_org_agent() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.register_agent(ORG_B, "agent-b");
    h.register_agent(DEFAULT_ORG, "agent-default");
    let owner = person_in(ORG_B, "b-owner", B_OWNER);

    let e = h.manage_err(&owner, "agent_retire", json!({ "agent": "agent-b", "reason": "no" })).await;
    assert_eq!(reason(&e), "not_lifecycle_operator", "{e}");

    let e = h.manage_err(&owner, "agent_forget", json!({ "agent": "agent-b", "reason": "no" })).await;
    assert_eq!(reason(&e), "not_lifecycle_operator", "{e}");

    let e = h
        .manage_err(&owner, "agent_retire", json!({ "agent": "agent-b", "reason": "no", "any_org": true }))
        .await;
    assert_eq!(reason(&e), "hub_owner_required", "{e}");

    let e = h
        .manage_err(&owner, "agent_forget", json!({ "agent": "agent-b", "reason": "no", "any_org": true }))
        .await;
    assert_eq!(reason(&e), "hub_owner_required", "{e}");

    let args = json!({ "agent": "agent-default", "reason": "cross-org" });
    h.manage_ok(&owner, "agent_pause", args).await;
    let rows = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT group_concat(org_id || ':' || COALESCE(agent_id, '-')) FROM agent_lifecycle",
                [],
                |r| r.get::<_, String>(0),
            )?)
        })
        .unwrap();
    assert_eq!(rows, format!("{ORG_B}:-"), "a row of B's own, bound to no agent");
}

/// An `org_admin`, a demoted owner, and a suspended organization's owner are
/// refused `agent_pause`.
#[tokio::test]
async fn org_admin_demoted_owner_and_suspended_owner_refused_agent_pause() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.member(ORG_B, B_ADMIN, "b-admin", "org_admin");
    h.register_agent(ORG_B, "agent-b");
    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    let admin = person_in(ORG_B, "b-admin", B_ADMIN);

    // org_admin is refused.
    let e = h.manage_err(&admin, "agent_pause", json!({ "agent": "agent-b", "reason": "admin" })).await;
    assert_eq!(reason(&e), "agent_identity_required", "{e}");

    // Demoted owner is refused.
    h.sql(&format!("UPDATE org_memberships SET role = 'org_admin' WHERE user_id = '{B_OWNER}'"));
    let e = h.manage_err(&owner, "agent_pause", json!({ "agent": "agent-b", "reason": "demoted" })).await;
    assert_eq!(reason(&e), "agent_identity_required", "{e}");

    // Suspended org owner is refused.
    h.sql(&format!("UPDATE org_memberships SET role = 'org_owner' WHERE user_id = '{B_OWNER}'"));
    h.sql(&format!("UPDATE orgs SET status = 'suspended' WHERE id = '{ORG_B}'"));
    let e = h.manage_err(&owner, "agent_pause", json!({ "agent": "agent-b", "reason": "suspended" })).await;
    assert!(["agent_identity_required", "organization_suspended"].contains(&reason(&e).as_str()), "{e}");
}

/// An owner sees every run (including node items) in its own organization's
/// `run_list` and `run_get`, an `org_admin` sees only its own, and a suspended
/// owner falls back to its own scope.
#[tokio::test]
async fn org_owner_sees_every_run_in_own_org_and_org_admin_sees_only_its_own() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.member(ORG_B, B_ADMIN, "b-admin", "org_admin");
    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    let admin = person_in(ORG_B, "b-admin", B_ADMIN);

    h.sql(&format!(
        "INSERT INTO node_dispatch \
         (id, org_id, node, agent, backend, prompt, cwd, timeout_s, status, created_by, created_by_user_id, created_at, updated_at) VALUES \
         ('nd-b-admin', '{ORG_B}', 'n1', 'agent-b', 'codex', 'p1', '/tmp', 60, 'queued', 'b-admin', '{B_ADMIN}', '2026-01-01T00:00:01+00:00', '2026-01-01T00:00:01+00:00'), \
         ('nd-b-other', '{ORG_B}', 'n1', 'agent-b', 'codex', 'p2', '/tmp', 60, 'queued', 'agent-b', NULL, '2026-01-01T00:00:02+00:00', '2026-01-01T00:00:02+00:00'), \
         ('nd-default', '{DEFAULT_ORG}', 'n1', 'agent-a', 'codex', 'p3', '/tmp', 60, 'queued', 'agent-a', NULL, '2026-01-01T00:00:03+00:00', '2026-01-01T00:00:03+00:00')"
    ));

    let owner_list = h.ok(&owner, "run_list", json!({ "kind": "node" })).await;
    let owner_ids: Vec<&str> =
        owner_list["runs"].as_array().unwrap().iter().map(|r| r["run_id"].as_str().unwrap()).collect();
    assert_eq!(owner_ids, vec!["nd-b-other", "nd-b-admin"], "{owner_list}");

    let got = h.ok(&owner, "run_get", json!({ "run_id": "nd-b-other", "kind": "node" })).await;
    assert_eq!(got["run"]["run_id"], "nd-b-other", "{got}");

    let admin_list = h.ok(&admin, "run_list", json!({ "kind": "node" })).await;
    let admin_ids: Vec<&str> =
        admin_list["runs"].as_array().unwrap().iter().map(|r| r["run_id"].as_str().unwrap()).collect();
    assert_eq!(admin_ids, vec!["nd-b-admin"], "{admin_list}");
    let e = h.err(&admin, "run_get", json!({ "run_id": "nd-b-other", "kind": "node" })).await;
    assert_eq!(e.code(), "not_found", "{e}");

    // Suspended org owner loses operator authority and falls back to its own scope.
    h.sql(&format!("UPDATE orgs SET status = 'suspended' WHERE id = '{ORG_B}'"));
    let susp_list = h.ok(&owner, "run_list", json!({ "kind": "node" })).await;
    assert_eq!(susp_list["count"], 0, "{susp_list}");
}

/// An owner parks and unparks a task held by another agent in its own
/// organization (`queue_park` / `queue_unpark`), while an `org_admin` is
/// refused.
#[tokio::test]
async fn org_owner_parks_own_org_task_and_org_admin_is_refused() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.member(ORG_B, B_ADMIN, "b-admin", "org_admin");
    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    let admin = person_in(ORG_B, "b-admin", B_ADMIN);
    let id = h.task_in(ORG_B, "agent-b").await;

    let e = h.manage_err(&admin, "queue_park", json!({ "task_id": id, "reason": "admin park" })).await;
    assert_eq!(reason(&e), "not_task_owner", "{e}");

    let parked = h.manage_ok(&owner, "queue_park", json!({ "task_id": id, "reason": "owner park" })).await;
    assert_eq!(parked["parked"], id, "{parked}");

    let unparked =
        h.manage_ok(&owner, "queue_unpark", json!({ "task_id": id, "reason": "owner unpark" })).await;
    assert_eq!(unparked["unparked"], id, "{unparked}");

    // Demoted owner is refused.
    h.sql(&format!("UPDATE org_memberships SET role = 'org_admin' WHERE user_id = '{B_OWNER}'"));
    let e = h.manage_err(&owner, "queue_park", json!({ "task_id": id, "reason": "after demotion" })).await;
    assert_eq!(reason(&e), "not_task_owner", "{e}");
}

/// An owner reads wake status and declines a wake for another agent's session
/// in its own organization, while an `org_admin` is refused.
#[tokio::test]
async fn org_owner_declines_wake_for_another_agent_session() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.member(ORG_B, B_ADMIN, "b-admin", "org_admin");
    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    let admin = person_in(ORG_B, "b-admin", B_ADMIN);
    let agent_b = agent_in(ORG_B, "agent-b");

    let sess = h.ok(&agent_b, "session_start", json!({ "agent": "agent-b", "kind": "interactive" })).await;
    let sid = sess["session_id"].as_str().unwrap().to_string();
    h.manage_ok(&agent_b, "session_wake_opt_in", json!({ "session_id": sid, "wake": true })).await;

    // org_admin is refused both status and decline.
    let e = h.manage_err(&admin, "session_wake_status", json!({ "session_id": sid })).await;
    assert_eq!(reason(&e), "mailbox_identity_required", "{e}");
    let e = h.manage_err(&admin, "session_wake_decline", json!({ "session_id": sid })).await;
    assert_eq!(reason(&e), "mailbox_identity_required", "{e}");

    // org_owner sees status and declines the wake.
    let st = h.manage_ok(&owner, "session_wake_status", json!({ "session_id": sid })).await;
    assert_eq!(st["requested"], true, "{st}");
    let declined = h
        .manage_ok(&owner, "session_wake_decline", json!({ "session_id": sid, "reason": "owner pause" }))
        .await;
    assert_eq!(declined["declined"], true, "{declined}");
    assert_eq!(declined["changed"], true, "{declined}");
}

/// The remaining org-scoped combined sites: handoff recovery, workflow write,
/// hold release, graph edge retraction, skill resolve, and `queue_close_merged`
/// authority check.
#[tokio::test]
async fn org_owner_passes_remaining_combined_sites_and_org_admin_is_refused() {
    let h = H::new();
    h.member(ORG_B, B_OWNER, "b-owner", "org_owner");
    h.member(ORG_B, B_ADMIN, "b-admin", "org_admin");
    let owner = person_in(ORG_B, "b-owner", B_OWNER);
    let admin = person_in(ORG_B, "b-admin", B_ADMIN);
    let agent_b = agent_in(ORG_B, "agent-b");

    // 1. session_handoff_recover
    let sess = h.ok(&agent_b, "session_start", json!({ "agent": "agent-b", "kind": "interactive" })).await;
    let sid = sess["session_id"].as_str().unwrap().to_string();
    let note = h
        .manage_ok(
            &agent_b,
            "session_handoff_propose",
            json!({ "session_id": sid, "done": ["step 1"], "next_steps": ["step 2"] }),
        )
        .await;
    let note_id = note["id"].as_i64().unwrap();
    h.manage_ok(&agent_b, "session_handoff_seal", json!({ "note_id": note_id })).await;

    let e = h.manage_err(&admin, "session_handoff_recover", json!({ "session_id": sid })).await;
    assert_eq!(e.code(), "not_found", "{e}");
    let rec = h.manage_ok(&owner, "session_handoff_recover", json!({ "session_id": sid })).await;
    assert_eq!(rec["note"]["id"], note_id, "{rec}");

    // 2. task_workflow_set on another claimant's task
    let tid = h.task_in(ORG_B, "agent-b").await;
    let wf_args = json!({ "task_id": tid, "stage": "implement" });
    let e = h.manage_err(&admin, "task_workflow_set", wf_args.clone()).await;
    assert_eq!(reason(&e), "not_task_owner", "{e}");
    let wf = h.manage_ok(&owner, "task_workflow_set", wf_args).await;
    assert_eq!(wf["stage"], "implement", "{wf}");

    // 3. task_hold resume of another creator's hold
    h.manage_ok(&agent_b, "task_hold", json!({ "root_task_id": tid, "mode": "pause", "reason": "wait" }))
        .await;
    let e = h.manage_err(&admin, "task_hold", json!({ "root_task_id": tid, "mode": "resume" })).await;
    assert_eq!(reason(&e), "not_hold_owner", "{e}");
    let rel = h.manage_ok(&owner, "task_hold", json!({ "root_task_id": tid, "mode": "resume" })).await;
    assert_eq!(rel["released"], true, "{rel}");

    // 4. graph_edge_retract (#3111 + #3125): active org_owner with a verified
    // UserId retracts another agent's generic edge in org-b; org_admin and
    // another agent are refused authority_required; a label-only person still
    // stops at principal_id_required.
    let ag_id = ua_store::principals::mint_agent_id().to_string();
    h.sql(&format!(
        "INSERT INTO agents (org_id, label, kind, created_at, updated_at, agent_id) \
         VALUES ('{ORG_B}', 'graph-agent-b', 'agent', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', '{ag_id}')"
    ));
    let mut graph_agent_b = agent_in(ORG_B, "graph-agent-b");
    graph_agent_b.principal_id = Some(ag_id);
    let seed_graph_node = |kind: NodeKind, ext: &str| {
        h.hub
            .db()
            .write(|tx| {
                let (row, _) = graph_node_ensure(
                    tx,
                    EnsureNodeRequest {
                        org_id: ORG_B.into(),
                        kind,
                        external_id: ext.into(),
                        display_label: Some(ext.into()),
                        visibility: Visibility::Org,
                        team_id: None,
                        owner_type: None,
                        owner_id: None,
                        provenance: Provenance {
                            asserted_by: PrincipalId::system(),
                            asserted_by_kind: AssertedByKind::System,
                            source_kind: SourceKind::Import,
                            source_ref: "import:seed".into(),
                        },
                        meta_json: None,
                        max_nodes_per_org: 500_000,
                    },
                )?;
                Ok(row.id)
            })
            .unwrap()
    };
    let p1 = seed_graph_node(NodeKind::Plan, "plan-1");
    let t1 = seed_graph_node(NodeKind::Task, &tid.to_string());
    let asserted = h
        .ok(&graph_agent_b, "graph_edge_assert", json!({ "src_id": p1, "dst_id": t1, "kind": "plan_tracks" }))
        .await;
    let edge_id = asserted["edge"]["id"].as_str().unwrap().to_string();
    // Another agent in org-b (with a real agent_id) is refused authority_required.
    let ag_id2 = ua_store::principals::mint_agent_id().to_string();
    h.sql(&format!(
        "INSERT INTO agents (org_id, label, kind, created_at, updated_at, agent_id) \
         VALUES ('{ORG_B}', 'graph-other-b', 'agent', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', '{ag_id2}')"
    ));
    let mut graph_other_b = agent_in(ORG_B, "graph-other-b");
    graph_other_b.principal_id = Some(ag_id2);
    let e = h.err(&graph_other_b, "graph_edge_retract", json!({ "edge_id": edge_id })).await;
    assert_eq!(reason(&e), "authority_required", "{e}");
    // An org_admin with a real UserId passes principal_id_required and is
    // refused authority_required (not org_owner).
    let e = h.err(&admin, "graph_edge_retract", json!({ "edge_id": edge_id })).await;
    assert_eq!(reason(&e), "authority_required", "{e}");
    // A label-only person without a verified UserId still stops at principal_id_required.
    let mut label_only_person = owner.clone();
    label_only_person.principal_kind = None;
    label_only_person.principal_id = None;
    let e = h.err(&label_only_person, "graph_edge_retract", json!({ "edge_id": edge_id })).await;
    assert_eq!(reason(&e), "principal_id_required", "{e}");
    // Active org_owner with verified UserId succeeds in retracting the agent's edge.
    let closed = h.ok(&owner, "graph_edge_retract", json!({ "edge_id": edge_id })).await;
    assert!(closed["edge"]["valid_to"].is_string(), "{closed}");

    // 5. skill_registry resolve for another agent
    let e = h
        .err(&admin, "skill_registry", json!({ "action": "resolve", "params": { "agent_label": "agent-b" } }))
        .await;
    assert_eq!(reason(&e), "not_own_agent", "{e}");
    let resolved = h
        .ok(&owner, "skill_registry", json!({ "action": "resolve", "params": { "agent_label": "agent-b" } }))
        .await;
    assert_eq!(resolved["agent_label"], "agent-b", "{resolved}");

    // 6. queue_close_merged (dry_run=false) authority check
    let e = h.manage_err(&admin, "queue_close_merged", json!({ "dry_run": false })).await;
    assert_eq!(reason(&e), "operator_required", "{e}");
    let e = h.manage_err(&owner, "queue_close_merged", json!({ "dry_run": false })).await;
    assert_ne!(reason(&e), "operator_required", "owner should pass the operator gate: {e}");
}
