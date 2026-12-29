//! Slice I7e of `docs/identity-migration.md`, through the governed call path:
//! the registry scopes the caller's verified principal over each call, so the
//! events a call writes under the caller's own label carry `actor`, and a
//! reader attributes them by id through a rename done in SQL. A claimed label
//! (an anonymous caller naming a live agent) yields no id.
//!
//! The callers are built by hand with the principal the resolver would give
//! them (the resolver is tested in `ua-server`). Every value is fake.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, PrincipalKind, Profile, UaError, identity::Transport};
use ua_store::attribution::{Attribution, Via, attribute};
use ua_tools::{Hub, Registry, builtin_registry};

const AGENT: &str = "builder-1";
const NODE: &str = "node-a";

fn bare(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn bound(label: &str, id: &str) -> Caller {
    Caller { principal_kind: Some(PrincipalKind::Agent), principal_id: Some(id.into()), ..bare(label) }
}

fn operator() -> Caller {
    Caller { kind: ActorKind::Human, profile: Profile::Operator, ..bare("operator") }
}

struct T {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl T {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(f: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into()];
        f(&mut cfg);
        Self { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry(), _dir: dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{}: {tool}({args}) failed: {e:?}", who.label),
        }
    }

    async fn manage(&self, who: &Caller, action: &str, params: Value) -> Value {
        self.ok(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn gated(&self, who: &Caller, tool: &str, args: Value) -> Value {
        let parked = self.call(who, tool, args.clone()).await.unwrap_err();
        let UaError::ApprovalRequired { approval_id, .. } = parked else {
            panic!("expected an approval for {tool}: {parked:?}");
        };
        self.ok(&operator(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        self.ok(who, tool, args).await
    }

    /// The newest event on `channel`: its seq and payload.
    fn last(&self, channel: &str) -> (i64, Value) {
        let channel = channel.to_string();
        self.hub
            .db()
            .read(move |c| {
                let (seq, p): (i64, String) = c.query_row(
                    "SELECT seq, payload FROM event_log WHERE channel = ?1 ORDER BY seq DESC LIMIT 1",
                    [&channel],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                Ok((seq, serde_json::from_str(&p).unwrap()))
            })
            .unwrap()
    }

    /// The newest event on `channel` whose payload has `kind == want_kind`.
    fn last_kind(&self, channel: &str, want_kind: &str) -> (i64, Value) {
        let channel = channel.to_string();
        let want_kind = want_kind.to_string();
        self.hub
            .db()
            .read(move |c| {
                let (seq, p): (i64, String) = c.query_row(
                    "SELECT seq, payload FROM event_log \
                     WHERE channel = ?1 AND json_extract(payload, '$.kind') = ?2 \
                     ORDER BY seq DESC LIMIT 1",
                    rusqlite::params![&channel, &want_kind],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                Ok((seq, serde_json::from_str(&p).unwrap()))
            })
            .unwrap()
    }

    fn who(&self, seq: i64) -> Attribution {
        self.hub.db().read(move |c| attribute(c, seq)).unwrap().unwrap()
    }

    fn sql(&self, sql: &str) {
        let sql = sql.to_string();
        self.hub
            .db()
            .write(move |tx| {
                tx.execute_batch(&sql)?;
                Ok(())
            })
            .unwrap()
    }

    fn text(&self, sql: &str) -> String {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }
}

#[tokio::test]
async fn a_governed_call_stamps_its_verified_actor_and_a_rename_keeps_it() {
    let t = T::new();
    t.ok(&bare(AGENT), "agent_heartbeat", json!({})).await;
    let id = t.text(&format!("SELECT agent_id FROM agents WHERE label = '{AGENT}'"));
    let me = bound(AGENT, &id);

    t.ok(&me, "task_add", json!({ "title": "verified task" })).await;
    let (verified, p) = t.last("agent.task.created");
    assert_eq!(p["actor"], json!({ "org_id": "default", "kind": "agent", "id": id }));

    // An anonymous caller claiming the same live label: no id, and the
    // reader does not resolve the label for it.
    t.ok(&bare(AGENT), "task_add", json!({ "title": "claimed task" })).await;
    let (claimed, p) = t.last("agent.task.created");
    assert!(p.get("actor").is_none(), "{p}");
    assert_eq!(t.who(claimed), Attribution::Unknown { reason: "not_recorded" });

    // Rename the agent directly in SQL: the stamped event keeps its principal.
    t.sql(&format!("UPDATE agents SET label = 'builder-9' WHERE agent_id = '{id}'"));
    assert_eq!(
        t.who(verified),
        Attribution::Principal {
            org_id: "default".into(),
            kind: "agent".into(),
            id: id.clone(),
            via: Via::Actor
        }
    );
    // The ledger still verifies.
    let report = t.hub.db().read(ua_store::ledger::verify).unwrap();
    assert!(report.ok, "{report:?}");
}

#[tokio::test]
async fn memory_lifecycle_events_stamp_verified_actor() {
    let t = T::new();
    t.ok(&bare(AGENT), "agent_heartbeat", json!({})).await;
    let id = t.text(&format!("SELECT agent_id FROM agents WHERE label = '{AGENT}'"));
    let me = bound(AGENT, &id);
    let expected_actor = json!({ "org_id": "default", "kind": "agent", "id": id });

    let first = t.ok(&me, "memory_save", json!({ "title": "v1", "content": "first note" })).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    t.ok(&me, "memory_save", json!({ "title": "v2", "content": "second note", "supersedes": first })).await;
    let (superseded_seq, superseded_p) = t.last("agent.memory.superseded");
    assert_eq!(superseded_p["actor"], expected_actor, "agent.memory.superseded: {superseded_p}");

    t.ok(&me, "memory_restore", json!({ "id": first })).await;
    let (unsuperseded_seq, unsuperseded_p) = t.last("agent.memory.restored");
    assert_eq!(
        unsuperseded_p["actor"], expected_actor,
        "agent.memory.restored (unsupersede): {unsuperseded_p}"
    );

    t.ok(&me, "memory_delete", json!({ "id": first })).await;
    let (deleted_seq, deleted_p) = t.last("agent.memory.deleted");
    assert_eq!(deleted_p["actor"], expected_actor, "agent.memory.deleted: {deleted_p}");

    t.ok(&me, "memory_restore", json!({ "id": first })).await;
    let (undeleted_seq, undeleted_p) = t.last("agent.memory.restored");
    assert_eq!(undeleted_p["actor"], expected_actor, "agent.memory.restored (undelete): {undeleted_p}");

    t.sql(&format!("UPDATE agents SET label = 'builder-9' WHERE agent_id = '{id}'"));
    let expected = Attribution::Principal {
        org_id: "default".into(),
        kind: "agent".into(),
        id: id.clone(),
        via: Via::Actor,
    };
    for (name, seq) in [
        ("superseded", superseded_seq),
        ("unsuperseded", unsuperseded_seq),
        ("deleted", deleted_seq),
        ("undeleted", undeleted_seq),
    ] {
        assert_eq!(t.who(seq), expected, "{name} attribution lost after rename");
    }
    let report = t.hub.db().read(ua_store::ledger::verify).unwrap();
    assert!(report.ok, "{report:?}");
}

#[tokio::test]
async fn node_lifecycle_events_stamp_verified_actor() {
    let t = T::with(|cfg| {
        cfg.lifecycle_operators = Some(vec![AGENT.into()]);
    });
    t.ok(&bare(AGENT), "agent_heartbeat", json!({})).await;
    let id = t.text(&format!("SELECT agent_id FROM agents WHERE label = '{AGENT}'"));
    let me = bound(AGENT, &id);
    let expected_actor = json!({ "org_id": "default", "kind": "agent", "id": id });

    t.ok(&bare("device-1"), "node_register", json!({ "node": NODE, "facts": {} })).await;

    t.manage(&me, "node_retire", json!({ "node": NODE, "reason": "maintenance" })).await;
    let (retire_seq, retire_p) = t.last("agent.node.retire");
    assert_eq!(retire_p["actor"], expected_actor, "agent.node.retire: {retire_p}");

    t.manage(&me, "node_unretire", json!({ "node": NODE, "reason": "back online" })).await;
    let (unretire_seq, unretire_p) = t.last("agent.node.unretire");
    assert_eq!(unretire_p["actor"], expected_actor, "agent.node.unretire: {unretire_p}");

    t.manage(&me, "node_reassign", json!({ "node": NODE, "to_agent": "device-2", "reason": "handoff" }))
        .await;
    let (reassign_seq, reassign_p) = t.last("agent.node.reassign");
    assert_eq!(reassign_p["actor"], expected_actor, "agent.node.reassign: {reassign_p}");

    t.manage(&me, "node_retire", json!({ "node": NODE, "reason": "decommission" })).await;
    t.manage(&me, "node_forget", json!({ "node": NODE, "reason": "retired permanently" })).await;
    let (forget_seq, forget_p) = t.last("agent.node.forget");
    assert_eq!(forget_p["actor"], expected_actor, "agent.node.forget: {forget_p}");

    // Cross-org hub recovery writes agent.node.hub_recovery in the default org
    // with actor_label preserved and actor stamped as the verified principal.
    t.sql(
        "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
         VALUES ('org-b', 'org-b', 'Org B', 'active', '[\"developer\",\"coordinator\",\"operator\"]', \
         '2026-01-01T00:00:00+00:00');",
    );
    let org_b_device = Caller { org_id: "org-b".into(), ..bare("device-b") };
    t.ok(&org_b_device, "node_register", json!({ "node": "node-b", "facts": {} })).await;
    let b_id = t.text("SELECT node_id FROM nodes WHERE node = 'node-b'");
    // Hub recovery is a hub owner's, so its verified principal is a user.
    t.sql(
        "INSERT INTO users (id, status, bootstrap, created_at) \
         VALUES ('usr_ops', 'active', 1, '2026-01-01T00:00:00+00:00');",
    );
    let owner = Caller {
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some("usr_ops".into()),
        ..operator()
    };
    t.manage(
        &owner,
        "node_retire",
        json!({ "org_id": "org-b", "node_id": b_id, "reason": "cross-org recovery", "any_org": true }),
    )
    .await;
    let (recovery_seq, recovery_p) = t.last("agent.node.hub_recovery");
    assert_eq!(recovery_p["actor_label"], "operator", "agent.node.hub_recovery: {recovery_p}");
    assert_eq!(
        recovery_p["actor"],
        json!({ "org_id": "default", "kind": "user", "id": "usr_ops" }),
        "agent.node.hub_recovery: {recovery_p}"
    );
    assert_eq!(
        t.who(recovery_seq),
        Attribution::Principal {
            org_id: "default".into(),
            kind: "user".into(),
            id: "usr_ops".into(),
            via: Via::Actor,
        }
    );

    t.sql(&format!("UPDATE agents SET label = 'builder-9' WHERE agent_id = '{id}'"));
    let expected = Attribution::Principal {
        org_id: "default".into(),
        kind: "agent".into(),
        id: id.clone(),
        via: Via::Actor,
    };
    for (name, seq) in [
        ("retire", retire_seq),
        ("unretire", unretire_seq),
        ("reassign", reassign_seq),
        ("forget", forget_seq),
    ] {
        assert_eq!(t.who(seq), expected, "{name} attribution lost after rename");
    }
    let report = t.hub.db().read(ua_store::ledger::verify).unwrap();
    assert!(report.ok, "{report:?}");
}

#[tokio::test]
async fn node_queue_events_stamp_verified_actor() {
    let t = T::with(|cfg| {
        cfg.lifecycle_operators = Some(vec![AGENT.into()]);
    });
    t.ok(&bare(AGENT), "agent_heartbeat", json!({})).await;
    let id = t.text(&format!("SELECT agent_id FROM agents WHERE label = '{AGENT}'"));
    let me = bound(AGENT, &id);
    let device = bare("device-1");
    let expected_actor = json!({ "org_id": "default", "kind": "agent", "id": id });

    t.ok(
        &device,
        "node_register",
        json!({
            "node": NODE,
            "facts": {
                "backends": ["codex", "command"],
                "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
            }
        }),
    )
    .await;

    // 1. Cancel a queued item -> agent.node (kind: cancelled).
    let item_a = t
        .gated(
            &me,
            "node_dispatch",
            json!({ "node": NODE, "backend": "codex", "prompt": "queued work", "cwd": "/srv/work/repo" }),
        )
        .await["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    t.manage(&me, "node_item_cancel", json!({ "item_id": item_a, "reason": "no longer needed" })).await;
    let (cancelled_seq, cancelled_p) = t.last_kind("agent.node", "cancelled");
    assert_eq!(cancelled_p["actor"], expected_actor, "agent.node cancelled: {cancelled_p}");

    // 2. Cancel a claimed item -> agent.node (kind: cancel_requested).
    let item_b = t
        .gated(
            &me,
            "node_dispatch",
            json!({ "node": NODE, "backend": "codex", "prompt": "claimed work", "cwd": "/srv/work/repo" }),
        )
        .await["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    t.ok(&device, "node_claim", json!({ "node": NODE })).await;
    t.manage(&me, "node_item_cancel", json!({ "item_id": item_b, "reason": "stop now" })).await;
    let (cancel_req_seq, cancel_req_p) = t.last_kind("agent.node", "cancel_requested");
    assert_eq!(cancel_req_p["actor"], expected_actor, "agent.node cancel_requested: {cancel_req_p}");

    // 3. Reconcile a lapsed item -> agent.node (kind: reconciled).
    t.sql(&format!(
        "UPDATE node_dispatch SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE id = '{item_b}'"
    ));
    t.ok(&device, "node_claim", json!({ "node": NODE })).await;
    t.manage(
        &me,
        "node_item_reconcile",
        json!({ "item_id": item_b, "status": "killed", "note": "confirmed stopped" }),
    )
    .await;
    let (reconciled_seq, reconciled_p) = t.last_kind("agent.node", "reconciled");
    assert_eq!(reconciled_p["actor"], expected_actor, "agent.node reconciled: {reconciled_p}");

    // 4. Adopt a node command -> agent.node (kind: command_adopted).
    let session = t
        .ok(&me, "session_start", json!({ "kind": "interactive", "external_session_id": "ext-1" }))
        .await["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let cmd_id = t
        .gated(
            &me,
            "coordination_manage",
            json!({
                "action": "node_command_start",
                "params": { "node": NODE, "argv": ["make"], "cwd": "/srv/work" }
            }),
        )
        .await["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    t.manage(&me, "node_command_adopt", json!({ "item_id": cmd_id, "session_id": session })).await;
    let (adopted_seq, adopted_p) = t.last_kind("agent.node", "command_adopted");
    assert_eq!(adopted_p["actor"], expected_actor, "agent.node command_adopted: {adopted_p}");

    t.sql(&format!("UPDATE agents SET label = 'builder-9' WHERE agent_id = '{id}'"));
    let expected = Attribution::Principal {
        org_id: "default".into(),
        kind: "agent".into(),
        id: id.clone(),
        via: Via::Actor,
    };
    for (name, seq) in [
        ("cancelled", cancelled_seq),
        ("cancel_requested", cancel_req_seq),
        ("reconciled", reconciled_seq),
        ("command_adopted", adopted_seq),
    ] {
        assert_eq!(t.who(seq), expected, "{name} attribution lost after rename");
    }
    let report = t.hub.db().read(ua_store::ledger::verify).unwrap();
    assert!(report.ok, "{report:?}");
}
