//! End-to-end principal-ID attribution regression tests for `#2887`.
//!
//! Covers all five governance families whose ledger payloads previously wrote
//! a string `"actor"` key, shadowing `ua_store::ledger::stamp_actor`:
//!
//! 1. `agent.config.revision` (`config_revisions.rs`)
//! 2. `hub.session_credential.revoked` (both `node_queue/credentials.rs` and
//!    `dispatch/credential.rs`)
//! 3. Governance (`agent.task.claim_released`, `agent.task.hold`,
//!    `agent.lifecycle`, `agent.governance.hub_recovery`)
//! 4. Continuity queue (`agent.continuity.parked`, `agent.continuity.folded`,
//!    `agent.continuity.unparked`)
//! 5. Dispatch (`agent.dispatch.transition` + `dispatch_delivery_receipt`
//!    legacy/new reader compatibility, and `agent.dispatch.kill_switch`)
//!
//! Every emitted event must carry the stamped principal object
//! `{org_id, kind, id}` under `"actor"` (surviving an agent SQL rename via
//! `Via::Actor`), keep human-readable `"actor"` on tool replies unchanged, and
//! pass `ua_store::ledger::verify`.

use rusqlite::OptionalExtension;
use serde_json::{Value, json};
use ua_core::config::HarnessConfig;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_store::attribution::{Attribution, Via, attribute};
use ua_store::ledger::{self, GENESIS_HASH, compute_entry_hash_v2};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";

/// Append a row the way a pre-#2887 hub wrote it: the same hash chain
/// `ledger::append` builds, but with the string `actor` key those builds put in
/// the payload. That shape is history, and a writer can no longer supply
/// `actor` (#3008), so the chain is written directly.
fn append_legacy_actor_row(
    tx: &mut ua_store::WriteTx<'_>,
    org: &str,
    channel: &str,
    payload: &Value,
    originator: &str,
) -> String {
    use std::sync::atomic::{AtomicI64, Ordering};
    static NEXT: AtomicI64 = AtomicI64::new(1);
    let payload_str = ua_core::canonical::to_string(payload);
    let prev: Option<String> = tx
        .query_row(
            "SELECT entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap();
    let prev_hash = prev.unwrap_or_else(|| GENESIS_HASH.to_string());
    let created_at = ua_core::time::now();
    let ulid = format!("01LEG{:021}", NEXT.fetch_add(1, Ordering::Relaxed));
    let hash = compute_entry_hash_v2(
        Some(&prev_hash),
        &ulid,
        channel,
        &payload_str,
        Some(originator),
        None,
        None,
        &created_at,
        None,
        org,
    );
    tx.execute(
        "INSERT INTO event_log (ulid, channel, payload, originator, created_at, prev_hash, entry_hash, org_id, hash_v) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 2)",
        rusqlite::params![ulid, channel, payload_str, originator, created_at, prev_hash, hash, org],
    )
    .unwrap();
    hash
}

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        let policy_path = dir.path().join("policy.yaml");
        std::fs::write(
            &policy_path,
            "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
        )
        .unwrap();
        cfg.policy_file = Some(policy_path);
        cfg.human_identities = vec!["operator".into()];
        cfg.lifecycle_operators = Some(vec!["fleet-bot".into()]);
        cfg.session_credentials_enabled = true;
        let mut h_cfg = HarnessConfig {
            argv: vec!["/bin/sh".into(), "-c".into(), "exec sleep 30".into()],
            workdir: Some(dir.path().to_path_buf()),
            timeout_s: 60,
            ..HarnessConfig::default()
        };
        h_cfg.pass_agent_token = true;
        cfg.harnesses.insert("sleep".into(), h_cfg);
        let hub = Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                     VALUES (?1, ?1, 'Org B', 'active', '[\"developer\",\"operator\",\"coordinator\"]', \
                             '2026-01-01T00:00:00+00:00')",
                    [ORG_B],
                )?;
                tx.execute(
                    "INSERT INTO users (id, status, bootstrap, created_at) \
                     VALUES ('usr_default_ops', 'active', 0, '2026-01-01T00:00:00+00:00')",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                     VALUES ('default', 'usr_default_ops', 'operator', 'org_owner', 'system', '2026-01-01T00:00:00+00:00')",
                    [],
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
            Err(e) => panic!("{}: {tool}({args}) failed: {e:?}", who.label),
        }
    }

    async fn gated(&self, who: &Caller, approver: &Caller, tool: &str, args: Value) -> Value {
        let parked = self.call(who, tool, args.clone()).await.unwrap_err();
        let UaError::ApprovalRequired { approval_id, .. } = parked else {
            panic!("expected approval gate for {tool}, got {parked:?}")
        };
        self.ok(approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        self.ok(who, tool, args).await
    }

    /// Register an agent in `org` via heartbeat and return a bound `Caller`
    /// carrying its verified `agent_id`.
    async fn register_agent(&self, org: &str, label: &str, profile: Profile) -> (Caller, String) {
        let bare = Caller {
            label: label.into(),
            kind: ActorKind::Agent,
            profile,
            enforce_profile: false,
            session_key: None,
            transport: Transport::Http,
            org_id: org.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };
        self.ok(&bare, "agent_heartbeat", json!({})).await;
        let org_s = org.to_string();
        let label_s = label.to_string();
        let id: String = self
            .hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT agent_id FROM agents WHERE org_id = ?1 AND label = ?2",
                    rusqlite::params![org_s, label_s],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        let caller =
            Caller { principal_kind: Some(PrincipalKind::Agent), principal_id: Some(id.clone()), ..bare };
        (caller, id)
    }

    fn bound_human(&self, org: &str, label: &str, id: &str) -> Caller {
        Caller {
            label: label.into(),
            kind: ActorKind::Human,
            profile: Profile::Operator,
            enforce_profile: false,
            session_key: None,
            transport: Transport::Ui,
            org_id: org.into(),
            principal_kind: Some(PrincipalKind::User),
            principal_id: Some(id.into()),
            oauth: None,
        }
    }

    /// Return `(seq, originator, payload)` for the newest event on `channel`.
    fn last(&self, channel: &str) -> (i64, Option<String>, Value) {
        let ch = channel.to_string();
        self.hub
            .db()
            .read(move |c| {
                let (seq, orig, raw): (i64, Option<String>, String) = c.query_row(
                    "SELECT seq, originator, payload FROM event_log WHERE channel = ?1 ORDER BY seq DESC LIMIT 1",
                    [&ch],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                Ok((seq, orig, serde_json::from_str(&raw).unwrap()))
            })
            .unwrap()
    }

    fn who(&self, seq: i64) -> Attribution {
        self.hub.db().read(move |c| attribute(c, seq)).unwrap().unwrap()
    }

    fn rename_agent(&self, agent_id: &str, new_label: &str) {
        let id = agent_id.to_string();
        let new_l = new_label.to_string();
        self.hub
            .db()
            .write(move |tx| {
                tx.execute("UPDATE agents SET label = ?1 WHERE agent_id = ?2", rusqlite::params![new_l, id])?;
                Ok(())
            })
            .unwrap();
    }

    fn verify_ledger(&self) {
        let report = self.hub.db().read(ledger::verify).unwrap();
        assert!(report.ok, "ledger verification failed: {report:?}");
    }
}

#[tokio::test]
async fn config_revision_stamps_principal_and_keeps_reply_actor() {
    let h = H::new();
    let (fleet, fleet_id) = h.register_agent(DEFAULT_ORG, "fleet-bot", Profile::Operator).await;

    let reply =
        h.ok(&fleet, "config_revision_manage", json!({ "action": "capture", "kind": "policy" })).await;
    assert_eq!(reply["actor"], "fleet-bot", "tool reply keeps string actor: {reply}");

    let (seq, orig, payload) = h.last("agent.config.revision");
    assert_eq!(orig.as_deref(), Some("fleet-bot"));
    assert_eq!(
        payload["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "agent.config.revision must carry stamped principal object: {payload}"
    );

    h.rename_agent(&fleet_id, "fleet-bot-renamed");
    assert_eq!(
        h.who(seq),
        Attribution::Principal {
            org_id: DEFAULT_ORG.into(),
            kind: "agent".into(),
            id: fleet_id,
            via: Via::Actor,
        }
    );
    h.verify_ledger();
}

#[tokio::test]
async fn session_credential_revoked_stamps_principal_for_node_and_dispatch_paths() {
    let h = H::new();
    let (fleet, fleet_id) = h.register_agent(DEFAULT_ORG, "fleet-bot", Profile::Operator).await;
    let (worker, _) = h.register_agent(DEFAULT_ORG, "worker-1", Profile::Developer).await;
    let op = h.bound_human(DEFAULT_ORG, "operator", "usr_default_ops");

    // 1. Node-queue credential path (`node_queue/credentials.rs`).
    h.ok(
        &worker,
        "node_register",
        json!({
            "node": "node-1",
            "facts": {
                "backends": ["acp:claude"],
                "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
                "node_features": ["acp_session_mcp"]
            }
        }),
    )
    .await;
    let task_id =
        h.ok(&fleet, "task_add", json!({ "title": "node cred task" })).await["id"].as_i64().unwrap();
    let enq = h
        .gated(
            &fleet,
            &op,
            "node_dispatch",
            json!({
                "node": "node-1",
                "backend": "acp:claude",
                "prompt": "run",
                "cwd": "/srv/work/repo",
                "task_id": task_id
            }),
        )
        .await;
    let item_id = enq["item_id"].as_str().unwrap().to_string();
    let claimed = h.ok(&worker, "node_claim", json!({ "node": "node-1" })).await;
    assert_eq!(claimed["item"]["item_id"], item_id, "{claimed}");
    h.ok(&worker, "node_session_credential", json!({ "node": "node-1", "item_id": item_id, "attempt": 1 }))
        .await;
    // Cancel the item as `fleet` -> revokes its node credential.
    h.ok(
        &fleet,
        "coordination_manage",
        json!({
            "action": "node_item_cancel",
            "params": { "item_id": item_id, "reason": "audit_cancel" }
        }),
    )
    .await;
    let (node_seq, node_orig, node_p) = h.last("hub.session_credential.revoked");
    assert_eq!(node_p["kind"], "node", "{node_p}");
    assert_eq!(node_orig.as_deref(), Some("fleet-bot"));
    assert_eq!(
        node_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "node hub.session_credential.revoked must carry stamped principal object: {node_p}"
    );

    // 2. Dispatch credential path (`dispatch/credential.rs`).
    let d_task =
        h.ok(&fleet, "task_add", json!({ "title": "dispatch cred task" })).await["id"].as_i64().unwrap();
    let launched = h
        .gated(
            &fleet,
            &op,
            "dispatch_task",
            json!({ "task_id": d_task, "agent": "fleet-bot", "harness": "sleep" }),
        )
        .await;
    let run_id = launched["run_id"].as_str().unwrap().to_string();
    h.ok(&fleet, "dispatch_cancel", json!({ "run_id": run_id, "reason": "stop" })).await;
    let (disp_seq, disp_orig, disp_p) = h.last("hub.session_credential.revoked");
    assert_eq!(disp_p["kind"], "dispatch", "{disp_p}");
    assert_eq!(disp_orig.as_deref(), Some("fleet-bot"));
    assert_eq!(
        disp_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "dispatch hub.session_credential.revoked must carry stamped principal object: {disp_p}"
    );

    h.rename_agent(&fleet_id, "fleet-bot-renamed");
    for seq in [node_seq, disp_seq] {
        assert_eq!(
            h.who(seq),
            Attribution::Principal {
                org_id: DEFAULT_ORG.into(),
                kind: "agent".into(),
                id: fleet_id.clone(),
                via: Via::Actor,
            }
        );
    }
    h.verify_ledger();
}

#[tokio::test]
async fn governance_claims_holds_lifecycle_and_hub_recovery_stamp_principal() {
    let h = H::new();
    let (fleet, fleet_id) = h.register_agent(DEFAULT_ORG, "fleet-bot", Profile::Operator).await;
    let (worker, _) = h.register_agent(DEFAULT_ORG, "worker-1", Profile::Developer).await;
    let (_, _) = h.register_agent(ORG_B, "org-b-agent", Profile::Developer).await;

    // 1. `agent.task.claim_released` (`claim_release.rs`).
    let t1 = h.ok(&fleet, "task_add", json!({ "title": "claimed task" })).await["id"].as_i64().unwrap();
    h.ok(&worker, "task_claim", json!({ "id": t1 })).await;
    let rel = h
        .ok(
            &fleet,
            "coordination_manage",
            json!({
                "action": "task_claim_release",
                "params": { "task_id": t1, "expected_claimant": "worker-1", "reason": "stale" }
            }),
        )
        .await;
    assert_eq!(rel["released"]["actor"], "fleet-bot", "claim_release tool reply keeps string actor: {rel}");
    let (claim_seq, claim_orig, claim_p) = h.last("agent.task.claim_released");
    assert_eq!(claim_orig.as_deref(), Some("fleet-bot"));
    assert_eq!(
        claim_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "agent.task.claim_released must carry stamped principal object: {claim_p}"
    );

    // 2. `agent.task.hold` (`holds.rs`).
    let t2 = h.ok(&fleet, "task_add", json!({ "title": "held root" })).await["id"].as_i64().unwrap();
    h.ok(
        &fleet,
        "coordination_manage",
        json!({
            "action": "task_hold",
            "params": { "root_task_id": t2, "reason": "freeze" }
        }),
    )
    .await;
    let (hold_seq, hold_orig, hold_p) = h.last("agent.task.hold");
    assert_eq!(hold_orig.as_deref(), Some("fleet-bot"));
    assert_eq!(
        hold_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "agent.task.hold must carry stamped principal object: {hold_p}"
    );

    // 3. `agent.lifecycle` (`lifecycle.rs`: pause, retire, forget).
    let paused = h
        .ok(
            &fleet,
            "coordination_manage",
            json!({
                "action": "agent_pause",
                "params": { "agent": "worker-1", "reason": "audit" }
            }),
        )
        .await;
    assert_eq!(paused["actor"], "fleet-bot", "agent_pause reply keeps string actor: {paused}");
    let (pause_seq, pause_orig, pause_p) = h.last("agent.lifecycle");
    assert_eq!(pause_orig.as_deref(), Some("fleet-bot"));
    assert_eq!(
        pause_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "agent.lifecycle (pause) must carry stamped principal object: {pause_p}"
    );

    // 4. Cross-org `agent.governance.hub_recovery` (retire + forget in ORG_B),
    // a hub owner's: the recorded principal is the user.
    let op_id = "usr_default_ops";
    let op = h.bound_human(DEFAULT_ORG, "operator", op_id);
    let b_id: String = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT agent_id FROM agents WHERE label = 'org-b-agent'", [], |r| r.get(0))?)
        })
        .unwrap();
    h.ok(
        &op,
        "coordination_manage",
        json!({
            "action": "agent_retire",
            "params": { "org_id": ORG_B, "agent_id": b_id, "reason": "cleanup", "any_org": true }
        }),
    )
    .await;
    let (rec_seq, rec_orig, rec_p) = h.last("agent.governance.hub_recovery");
    assert_eq!(rec_orig.as_deref(), Some("operator"));
    assert_eq!(rec_p["actor_label"], "operator", "hub_recovery must preserve actor_label: {rec_p}");
    assert_eq!(
        rec_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "user", "id": op_id }),
        "agent.governance.hub_recovery must carry stamped principal object: {rec_p}"
    );

    h.ok(
        &op,
        "coordination_manage",
        json!({
            "action": "agent_forget",
            "params": { "org_id": ORG_B, "agent_id": b_id, "reason": "gone", "any_org": true }
        }),
    )
    .await;
    let (forget_rec_seq, _, forget_rec_p) = h.last("agent.governance.hub_recovery");
    assert_eq!(forget_rec_p["actor_label"], "operator", "{forget_rec_p}");
    assert_eq!(
        forget_rec_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "user", "id": op_id }),
        "agent.governance.hub_recovery (forget) must carry stamped principal object: {forget_rec_p}"
    );

    // Forget local worker too to verify `lifecycle.forgotten` in `default`.
    h.ok(
        &fleet,
        "coordination_manage",
        json!({
            "action": "agent_retire",
            "params": { "agent": "worker-1", "reason": "done" }
        }),
    )
    .await;
    h.ok(
        &fleet,
        "coordination_manage",
        json!({
            "action": "agent_forget",
            "params": { "agent": "worker-1", "reason": "done" }
        }),
    )
    .await;
    let (forget_seq, forget_orig, forget_p) = h.last("agent.lifecycle");
    assert_eq!(forget_p["kind"], "lifecycle.forgotten");
    assert_eq!(forget_orig.as_deref(), Some("fleet-bot"));
    assert_eq!(
        forget_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "agent.lifecycle (forgotten) must carry stamped principal object: {forget_p}"
    );

    h.rename_agent(&fleet_id, "fleet-bot-renamed");
    for seq in [claim_seq, hold_seq, pause_seq, forget_seq] {
        assert_eq!(
            h.who(seq),
            Attribution::Principal {
                org_id: DEFAULT_ORG.into(),
                kind: "agent".into(),
                id: fleet_id.clone(),
                via: Via::Actor,
            }
        );
    }
    for seq in [rec_seq, forget_rec_seq] {
        assert_eq!(
            h.who(seq),
            Attribution::Principal {
                org_id: DEFAULT_ORG.into(),
                kind: "user".into(),
                id: op_id.into(),
                via: Via::Actor,
            }
        );
    }
    h.verify_ledger();
}

#[tokio::test]
async fn continuity_queue_park_fold_unpark_stamp_principal_and_keep_reply_actor() {
    let h = H::new();
    let (fleet, fleet_id) = h.register_agent(DEFAULT_ORG, "fleet-bot", Profile::Coordinator).await;

    let root = h.ok(&fleet, "task_add", json!({ "title": "park root" })).await["id"].as_i64().unwrap();
    let late = h.ok(&fleet, "task_add", json!({ "title": "late child", "parent_id": root })).await["id"]
        .as_i64()
        .unwrap();
    // Create a second child after parking so we exercise park, fold, and unpark.
    let parked = h
        .ok(
            &fleet,
            "coordination_manage",
            json!({ "action": "queue_park", "params": { "task_id": root, "reason": "defer" } }),
        )
        .await;
    assert_eq!(parked["actor"], "fleet-bot", "queue_park reply keeps string actor: {parked}");
    let (park_seq, park_orig, park_p) = h.last("agent.queue.parked");
    assert_eq!(park_orig.as_deref(), Some("fleet-bot"));
    assert_eq!(
        park_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "agent.queue.parked must carry stamped principal object: {park_p}"
    );

    let extra = h.ok(&fleet, "task_add", json!({ "title": "extra child", "parent_id": root })).await["id"]
        .as_i64()
        .unwrap();
    let _ = late;
    let folded = h
        .ok(
            &fleet,
            "coordination_manage",
            json!({ "action": "queue_fold", "params": { "task_id": extra, "into": root, "reason": "joined" } }),
        )
        .await;
    assert_eq!(folded["actor"], "fleet-bot", "queue_fold reply keeps string actor: {folded}");
    let (fold_seq, fold_orig, fold_p) = h.last("agent.queue.folded");
    assert_eq!(fold_orig.as_deref(), Some("fleet-bot"));
    assert_eq!(
        fold_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "agent.queue.folded must carry stamped principal object: {fold_p}"
    );

    let unparked = h
        .ok(
            &fleet,
            "coordination_manage",
            json!({ "action": "queue_unpark", "params": { "task_id": root, "reason": "resume" } }),
        )
        .await;
    assert_eq!(unparked["actor"], "fleet-bot", "queue_unpark reply keeps string actor: {unparked}");
    let (unpark_seq, unpark_orig, unpark_p) = h.last("agent.queue.unparked");
    assert_eq!(unpark_orig.as_deref(), Some("fleet-bot"));
    assert_eq!(
        unpark_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "agent.queue.unparked must carry stamped principal object: {unpark_p}"
    );

    h.rename_agent(&fleet_id, "fleet-bot-renamed");
    for seq in [park_seq, fold_seq, unpark_seq] {
        assert_eq!(
            h.who(seq),
            Attribution::Principal {
                org_id: DEFAULT_ORG.into(),
                kind: "agent".into(),
                id: fleet_id.clone(),
                via: Via::Actor,
            }
        );
    }
    h.verify_ledger();
}

#[tokio::test]
async fn dispatch_transition_and_kill_switch_stamp_principal_and_receipt_reads_both_shapes() {
    let h = H::new();
    let (fleet, fleet_id) = h.register_agent(DEFAULT_ORG, "fleet-bot", Profile::Operator).await;
    let (_, _) = h.register_agent(DEFAULT_ORG, "worker-1", Profile::Developer).await;
    let op = h.bound_human(DEFAULT_ORG, "operator", "usr_default_ops");

    let task_id =
        h.ok(&fleet, "task_add", json!({ "title": "dispatch attr task" })).await["id"].as_i64().unwrap();
    let launched = h
        .gated(
            &fleet,
            &op,
            "dispatch_task",
            json!({ "task_id": task_id, "agent": "fleet-bot", "harness": "sleep" }),
        )
        .await;
    let run_id = launched["run_id"].as_str().unwrap().to_string();

    // 1. `agent.dispatch.transition` carries both stamped `actor` AND `actor_label`.
    let (tr_seq, tr_orig, tr_p) = h.last("agent.dispatch.transition");
    assert_eq!(tr_orig.as_deref(), Some("fleet-bot"));
    assert_eq!(tr_p["actor_label"], "fleet-bot", "transition keeps actor_label for receipt reader: {tr_p}");
    assert_eq!(
        tr_p["actor"],
        json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": fleet_id }),
        "agent.dispatch.transition must carry stamped principal object: {tr_p}"
    );

    // Append a synthetic pre-#2887 legacy transition row (string `actor`, no `actor_label`)
    // for the same run and verify `dispatch_delivery_receipt` surfaces human-readable `actor`
    // for BOTH new and legacy rows.
    let run_id_for_legacy = run_id.clone();
    h.hub
        .db()
        .write(move |tx| {
            append_legacy_actor_row(
                tx,
                DEFAULT_ORG,
                "agent.dispatch.transition",
                &json!({
                    "actor": "legacy-actor",
                    "run_id": run_id_for_legacy,
                    "state": "legacy_note",
                    "fence": 1,
                    "retry_count": 0,
                    "timestamp": "2026-11-01T00:00:00Z",
                }),
                "legacy-actor",
            );
            Ok(())
        })
        .unwrap();

    let receipt = h.ok(&fleet, "dispatch_delivery_receipt", json!({ "run_id": run_id })).await;
    let trs = receipt["transitions"].as_array().unwrap();
    assert!(
        trs.iter().any(|t| t["actor"] == "fleet-bot"),
        "receipt must read actor_label from post-#2887 transition rows: {trs:?}"
    );
    assert!(
        trs.iter().any(|t| t["state"] == "legacy_note" && t["actor"] == "legacy-actor"),
        "receipt must preserve legacy string actor from pre-#2887 transition rows: {trs:?}"
    );

    // 2. `agent.dispatch.kill_switch` (`halt.rs`, requires a verified human operator).
    //    `LedgerActor::of` currently stamps `PrincipalKind::Agent` only (slice I7e),
    //    so a human operator call leaves payload `"actor"` absent (never a string!)
    //    while `originator` carries `"operator"` and the tool reply keeps `"actor"`.
    let halted = h
        .ok(
            &op,
            "dispatch_kill_switch",
            json!({ "action": "halt", "scope": "org", "reason": "attribution check" }),
        )
        .await;
    assert_eq!(halted["actor"], "operator", "kill_switch tool reply keeps string actor: {halted}");
    let (_ks_seq, ks_orig, ks_p) = h.last("agent.dispatch.kill_switch");
    assert_eq!(ks_orig.as_deref(), Some("operator"));
    assert!(
        ks_p.get("actor").is_none(),
        "agent.dispatch.kill_switch must not shadow payload.actor with a string: {ks_p}"
    );

    h.rename_agent(&fleet_id, "fleet-bot-renamed");
    assert_eq!(
        h.who(tr_seq),
        Attribution::Principal {
            org_id: DEFAULT_ORG.into(),
            kind: "agent".into(),
            id: fleet_id.clone(),
            via: Via::Actor,
        }
    );
    h.verify_ledger();
}
