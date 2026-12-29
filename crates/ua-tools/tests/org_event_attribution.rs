//! Integration tests for `#3431` Part B:
//! - `event_log_query` exposes `org_id`, filters by `org_id` (including
//!   `with_liveness`), and refuses foreign `org_id` with `org_forbidden`
//!   via plain string comparison (no org-existence oracle).
//! - `agent_activity` uses the identical `org_forbidden` refusal rule, and
//!   `metrics_snapshot` disambiguates same-named agents across orgs as
//!   `<org_id>/<label>`.
//! - `agents`-family events (`agent.agent.registered`, `agent.session.*`,
//!   `agent.lifecycle.*`, `agent.lifecycle`, `agent.session.owed.turn`) land
//!   on the affected row's own organization ledger with org-scoped dedupe
//!   keys.
//! - `agent.lifecycle.handoff_hook` lands in the writer's own organization
//!   without widening `note_reader`.
//! - Org-attributed `agents`-family events preserve per-organization
//!   `org_chain_hash` integrity and pass offline evidence bundle verification.

use std::collections::BTreeMap;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError};
use ua_store::evidence::{TrustAnchor, key_add};
use ua_store::evidence_bundle::{
    BundleCheckpointFile, BundleManifest, BundleVerifyTrust, sha256_hex, to_canonical_bytes,
    verify_bundle_dir,
};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";
const TEST_KEY_ID: &str = "org-events-partb-key";

fn setup_hub() -> (Hub, Registry) {
    setup_hub_with(Config::for_home(std::env::temp_dir()))
}

fn setup_hub_with(mut cfg: Config) -> (Hub, Registry) {
    cfg.enforce_auth = true;
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    let now = ua_core::time::now();
    hub.db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', 'active', '[\"developer\",\"operator\"]', ?2)",
                rusqlite::params![ORG_B, now],
            )?;
            tx.execute(
                "INSERT INTO users (id, status, created_at) VALUES ('usr_b_owner', 'active', ?1)",
                rusqlite::params![now],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES (?1, 'usr_b_owner', 'b-owner', 'org_owner', 'system', ?2)",
                rusqlite::params![ORG_B, now],
            )?;
            Ok(())
        })
        .unwrap();
    (hub, builtin_registry())
}

fn hub_operator() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Lead,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn org_owner_b() -> Caller {
    Caller {
        label: "b-owner".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: ORG_B.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some("usr_b_owner".into()),
        oauth: None,
    }
}

fn agent_in(org: &str, label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{org}-{label}-sess")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

async fn ok(reg: &Registry, hub: &Hub, who: &Caller, tool: &str, args: Value) -> Value {
    reg.call(hub, who, tool, args).await.unwrap_or_else(|e| panic!("{tool} failed: {e}"))
}

fn assert_org_forbidden(err: &UaError, ctx: &str) -> String {
    match err {
        UaError::Denied { reason_code, .. } => {
            assert_eq!(reason_code, "org_forbidden", "{ctx}: {err}");
            err.to_string()
        }
        other => panic!("{ctx}: expected Denied(org_forbidden), got {other:?}"),
    }
}

#[tokio::test]
async fn event_log_query_exposes_org_id_filters_and_enforces_org_forbidden_without_oracle() {
    let (hub, reg) = setup_hub();
    let op = hub_operator();
    let a_builder = agent_in(DEFAULT_ORG, "builder-1");
    let b_builder = agent_in(ORG_B, "builder-1");

    ok(&reg, &hub, &a_builder, "agent_heartbeat", json!({})).await;
    ok(&reg, &hub, &b_builder, "agent_heartbeat", json!({})).await;
    ok(&reg, &hub, &b_builder, "session_start", json!({ "kind": "interactive" })).await;

    // Hub-wide unrestricted reader sees both orgs' rows, each carrying `org_id`.
    let all = ok(
        &reg,
        &hub,
        &op,
        "event_log_query",
        json!({ "channel_prefix": "agent.agent.registered", "limit": 50 }),
    )
    .await;
    let reg_events = all["events"].as_array().unwrap();
    let reg_orgs: Vec<&str> = reg_events
        .iter()
        .filter(|e| e["originator"] == "builder-1")
        .map(|e| e["org_id"].as_str().expect("event must include org_id"))
        .collect();
    assert!(reg_orgs.contains(&DEFAULT_ORG) && reg_orgs.contains(&ORG_B), "{reg_events:?}");

    // Filtering by `org_id` restricts both events and `source_event_count`.
    let b_only = ok(
        &reg,
        &hub,
        &op,
        "event_log_query",
        json!({ "org_id": ORG_B, "channel_prefix": "agent.", "limit": 50 }),
    )
    .await;
    let b_events = b_only["events"].as_array().unwrap();
    assert!(b_events.len() >= 2, "{b_only}");
    assert!(b_events.iter().all(|e| e["org_id"] == ORG_B), "{b_only}");
    let b_count = b_only["source_event_count"].as_i64().expect("liveness source_event_count");
    assert_eq!(b_count, b_events.len() as i64, "{b_only}");

    // Hub-wide reader filtering a non-existent org gets an empty page (not an error).
    let missing = ok(&reg, &hub, &op, "event_log_query", json!({ "org_id": "no-such-org" })).await;
    assert_eq!(missing["events"].as_array().unwrap().len(), 0);

    // Non-hub org-b reader may pass its own org_id...
    let b_self = ok(&reg, &hub, &b_builder, "event_log_query", json!({ "org_id": ORG_B })).await;
    assert!(!b_self["events"].as_array().unwrap().is_empty());
    assert!(b_self["events"].as_array().unwrap().iter().all(|e| e["org_id"] == ORG_B));

    // ...and gets identical `org_forbidden` for both an existing and a missing foreign org.
    let err_default =
        reg.call(&hub, &b_builder, "event_log_query", json!({ "org_id": DEFAULT_ORG })).await.unwrap_err();
    let err_missing =
        reg.call(&hub, &b_builder, "event_log_query", json!({ "org_id": "no-such-org" })).await.unwrap_err();
    let msg_default = assert_org_forbidden(&err_default, "org-b -> default");
    let msg_missing = assert_org_forbidden(&err_missing, "org-b -> no-such-org");
    assert_eq!(msg_default, msg_missing, "org_forbidden must not leak org existence");

    // Non-hub default-org reader (`Developer`, not unrestricted) also gets identical `org_forbidden`.
    let err_a_to_b =
        reg.call(&hub, &a_builder, "event_log_query", json!({ "org_id": ORG_B })).await.unwrap_err();
    let err_a_to_missing =
        reg.call(&hub, &a_builder, "event_log_query", json!({ "org_id": "no-such-org" })).await.unwrap_err();
    assert_eq!(
        assert_org_forbidden(&err_a_to_b, "default dev -> org-b"),
        assert_org_forbidden(&err_a_to_missing, "default dev -> no-such-org")
    );
    // And passing its own `default` org succeeds.
    let a_self = ok(&reg, &hub, &a_builder, "event_log_query", json!({ "org_id": DEFAULT_ORG })).await;
    assert!(a_self["events"].as_array().unwrap().iter().all(|e| e["org_id"] == DEFAULT_ORG));
}

/// Task #3440: a policy that gates these reads never asks a human about a
/// call that would be refused `org_forbidden` after the approval.
#[tokio::test]
async fn a_foreign_org_filter_is_refused_before_any_approval_is_parked() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(
        &policy,
        "enabled: true\nrules:\n  \
         - {name: gate-events, type: tool, tool: event_log_query, action: require_approval}\n  \
         - {name: gate-activity, type: tool, tool: agent_activity, action: require_approval}\n",
    )
    .unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.policy_file = Some(policy);
    let (hub, reg) = setup_hub_with(cfg);
    let calls = |org: &str| {
        [
            ("event_log_query", json!({ "org_id": org })),
            ("agent_activity", json!({ "org_id": org })),
            ("observability_manage", json!({ "action": "activity", "params": { "org_id": org } })),
        ]
    };
    let parked = || -> i64 {
        hub.db().read(|c| Ok(c.query_row("SELECT COUNT(*) FROM approvals", [], |r| r.get(0))?)).unwrap()
    };

    for (who, foreign) in [
        (agent_in(ORG_B, "builder-1"), [DEFAULT_ORG, "no-such-org"]),
        (agent_in(DEFAULT_ORG, "builder-1"), [ORG_B, "no-such-org"]),
    ] {
        for org in foreign {
            for (tool, args) in calls(org) {
                let ctx = format!("{} -> {tool} {org}", who.org_id);
                let err = reg.call(&hub, &who, tool, args.clone()).await.unwrap_err();
                assert_org_forbidden(&err, &ctx);
                let err = reg.approval_request(&hub, &who, tool, args).await.expect_err("refused");
                assert_org_forbidden(&err, &ctx);
            }
        }
    }
    assert_eq!(parked(), 0, "a refused filter must park nothing");

    // The gate still applies to a filter the caller may use.
    for (who, org) in [(agent_in(ORG_B, "builder-1"), ORG_B), (hub_operator(), ORG_B)] {
        for (tool, args) in calls(org) {
            let err = reg.call(&hub, &who, tool, args).await.unwrap_err();
            assert!(matches!(err, UaError::ApprovalRequired { .. }), "{} {tool}: {err:?}", who.label);
        }
    }
    assert!(parked() > 0);
}

/// Task #3440: a pass approved for a filter the caller may not use (an older
/// build parked such calls) is refused before the gate, so it is not spent.
#[tokio::test]
async fn a_pass_for_a_foreign_org_filter_is_refused_unspent() {
    use ua_tools::approvals::{GateOutcome, gate};

    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(
        &policy,
        "enabled: true\nrules:\n  \
         - {name: gate-events, type: tool, tool: event_log_query, action: require_approval}\n  \
         - {name: gate-activity, type: tool, tool: agent_activity, action: require_approval}\n",
    )
    .unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.policy_file = Some(policy);
    let (hub, reg) = setup_hub_with(cfg);
    let who = agent_in(ORG_B, "builder-1");
    let foreign = json!({ "org_id": DEFAULT_ORG });
    let through_gate = |tool: &str| hub.db().write(|tx| gate(tx, hub.cfg(), &who, tool, &foreign)).unwrap();
    let status = |id: i64| -> String {
        hub.db()
            .read(|c| Ok(c.query_row("SELECT status FROM approvals WHERE id = ?1", [id], |r| r.get(0))?))
            .unwrap()
    };

    for (gated, tool, args) in [
        ("event_log_query", "event_log_query", foreign.clone()),
        ("agent_activity", "agent_activity", foreign.clone()),
        (
            "agent_activity",
            "observability_manage",
            json!({ "action": "activity", "params": foreign.clone() }),
        ),
    ] {
        // Parked at the gate itself, as before the early check, then approved.
        let GateOutcome::Pending { approval_id: id, .. } = through_gate(gated) else {
            panic!("{gated}: expected a pending request");
        };
        hub.db()
            .write(|tx| {
                tx.execute(
                    "UPDATE approvals SET status = 'approved', resolved_by = 'b-owner', \
                     resolved_at = ?2, updated_at = ?2 WHERE id = ?1",
                    rusqlite::params![id, ua_core::time::now()],
                )?;
                Ok(())
            })
            .unwrap();

        let err = reg.call(&hub, &who, tool, args).await.unwrap_err();
        assert_org_forbidden(&err, tool);
        assert_eq!(status(id), "approved", "{tool}: a refused call must not spend the pass");

        // The pass did match this call: the gate alone would have spent it.
        assert!(matches!(through_gate(gated), GateOutcome::Pass { approval_id } if approval_id == id));
        assert_eq!(status(id), "consumed");
    }
}

#[tokio::test]
async fn agent_activity_metrics_snapshot_and_agents_family_attribute_org_b_without_dedupe_collision() {
    let (hub, reg) = setup_hub();
    let op = hub_operator();
    let b_owner = org_owner_b();
    let a_builder = agent_in(DEFAULT_ORG, "builder-1");
    let b_builder = agent_in(ORG_B, "builder-1");

    // Both orgs register the same agent label, run a session, record a lifecycle
    // observation, trigger an owed-turn event, and end the session.
    let a_sess = ok(&reg, &hub, &a_builder, "session_start", json!({ "kind": "interactive" })).await;
    let b_sess = ok(&reg, &hub, &b_builder, "session_start", json!({ "kind": "interactive" })).await;
    let a_sid = a_sess["session_id"].as_str().unwrap().to_string();
    let b_sid = b_sess["session_id"].as_str().unwrap().to_string();

    ok(
        &reg,
        &hub,
        &a_builder,
        "lifecycle_record",
        json!({ "kind": "tool_start", "session_id": a_sid, "tool": "task_list", "payload": { "org": "default" } }),
    )
    .await;
    ok(
        &reg,
        &hub,
        &b_builder,
        "lifecycle_record",
        json!({ "kind": "tool_start", "session_id": b_sid, "tool": "task_list", "payload": { "org": "org-b" } }),
    )
    .await;

    // Trigger `agent.session.owed.turn` in BOTH orgs via claimed `doing` tasks so we
    // verify `default` keeps its legacy dedupe_key byte-for-byte while `org-b` org-scopes it.
    let a_task = ok(&reg, &hub, &a_builder, "task_add", json!({ "title": "default owed task" })).await;
    let a_tid = a_task["id"].as_i64().unwrap();
    ok(&reg, &hub, &a_builder, "task_claim", json!({ "id": a_tid, "session_id": a_sid })).await;
    let a_owed = ok(
        &reg,
        &hub,
        &a_builder,
        "coordination_manage",
        json!({ "action": "session_owed_check", "params": { "session_id": a_sid } }),
    )
    .await;
    assert!(a_owed["count"].as_i64().unwrap_or(0) >= 1, "{a_owed}");

    let b_task = ok(&reg, &hub, &b_builder, "task_add", json!({ "title": "org-b owed task" })).await;
    let b_tid = b_task["id"].as_i64().unwrap();
    ok(&reg, &hub, &b_builder, "task_claim", json!({ "id": b_tid, "session_id": b_sid })).await;
    let owed = ok(
        &reg,
        &hub,
        &b_builder,
        "coordination_manage",
        json!({ "action": "session_owed_check", "params": { "session_id": b_sid } }),
    )
    .await;
    assert!(owed["count"].as_i64().unwrap_or(0) >= 1, "{owed}");

    // Same-org pause & resume by org-b owner.
    ok(
        &reg,
        &hub,
        &b_owner,
        "coordination_manage",
        json!({ "action": "agent_pause", "params": { "agent": "builder-1", "reason": "shift change" } }),
    )
    .await;
    ok(
        &reg,
        &hub,
        &b_owner,
        "coordination_manage",
        json!({ "action": "agent_resume", "params": { "agent": "builder-1" } }),
    )
    .await;

    ok(&reg, &hub, &a_builder, "session_end", json!({ "session_id": a_sid, "status": "completed" })).await;
    ok(&reg, &hub, &b_builder, "session_end", json!({ "session_id": b_sid, "status": "completed" })).await;

    // Verify every org-b agents-family channel landed on `org-b` with real originator.
    let org_b_channels: Vec<(String, Option<String>, Option<String>)> = hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT channel, originator, dedupe_key FROM event_log WHERE org_id = ?1 ORDER BY seq",
            )?;
            let rows = stmt
                .query_map([ORG_B], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    for expected in [
        "agent.agent.registered",
        "agent.session.started",
        "agent.lifecycle.tool_start",
        "agent.session.owed.turn",
        "agent.lifecycle",
        "agent.session.ended",
    ] {
        assert!(
            org_b_channels.iter().any(|(ch, _, _)| ch == expected),
            "missing {expected} in org-b ledger: {org_b_channels:?}"
        );
    }
    // Dedupe keys on `agent.agent.registered` and `agent.session.owed.turn` are org-scoped.
    let reg_dedupe = org_b_channels
        .iter()
        .find(|(ch, orig, _)| ch == "agent.agent.registered" && orig.as_deref() == Some("builder-1"))
        .and_then(|(_, _, dk)| dk.as_deref())
        .expect("org-b registration dedupe_key");
    assert!(reg_dedupe.starts_with("agent.registered:org-b:"), "{reg_dedupe}");
    let owed_dedupe = org_b_channels
        .iter()
        .find(|(ch, _, _)| ch == "agent.session.owed.turn")
        .and_then(|(_, _, dk)| dk.as_deref())
        .expect("org-b owed-turn dedupe_key");
    assert!(owed_dedupe.starts_with(&format!("session-owed-turn:org-b:{b_sid}:")), "{owed_dedupe}");
    let default_owed_dedupe: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT dedupe_key FROM event_log WHERE org_id = ?1 AND channel = 'agent.session.owed.turn' LIMIT 1",
                [DEFAULT_ORG],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert!(
        default_owed_dedupe.starts_with(&format!("session-owed-turn:{a_sid}:")),
        "default org must keep legacy owed-turn dedupe key: {default_owed_dedupe}"
    );

    // `agent_activity` as hub-wide reader filters cleanly by `org_id`.
    let act_b = ok(
        &reg,
        &hub,
        &op,
        "observability_manage",
        json!({ "action": "agent_activity", "params": { "agent": "builder-1", "org_id": ORG_B } }),
    )
    .await;
    let act_b_events = act_b["events"].as_array().unwrap();
    assert!(act_b_events.len() >= 4, "{act_b}");
    assert!(act_b_events.iter().all(|e| e["org_id"] == ORG_B && e["agent"] == "builder-1"), "{act_b}");

    // `agent_activity` refuses foreign `org_id` with identical `org_forbidden` (zero oracle).
    let err_act_default = reg
        .call(
            &hub,
            &b_builder,
            "observability_manage",
            json!({ "action": "agent_activity", "params": { "org_id": DEFAULT_ORG } }),
        )
        .await
        .unwrap_err();
    let err_act_missing = reg
        .call(
            &hub,
            &b_builder,
            "observability_manage",
            json!({ "action": "agent_activity", "params": { "org_id": "no-such-org" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(
        assert_org_forbidden(&err_act_default, "agent_activity org-b -> default"),
        assert_org_forbidden(&err_act_missing, "agent_activity org-b -> no-such-org")
    );
    // Own org succeeds.
    let act_self = ok(
        &reg,
        &hub,
        &b_builder,
        "observability_manage",
        json!({ "action": "agent_activity", "params": { "org_id": ORG_B } }),
    )
    .await;
    assert!(!act_self["events"].as_array().unwrap().is_empty());

    // `metrics_snapshot` disambiguates same-named agents across orgs as `org-b/builder-1`.
    let snap =
        ok(&reg, &hub, &op, "observability_manage", json!({ "action": "metrics_snapshot", "params": {} }))
            .await;
    let ev_map = snap["events_last_7_days"].as_object().expect("events_last_7_days map");
    assert!(ev_map.contains_key("builder-1"), "default builder-1 missing: {ev_map:?}");
    assert!(ev_map.contains_key("org-b/builder-1"), "org-b/builder-1 missing: {ev_map:?}");
}

#[tokio::test]
async fn handoff_hook_lands_in_writers_org_without_widening_note_reader() {
    let (hub, reg) = setup_hub();
    let op = hub_operator();
    let b_owner = org_owner_b();
    let b_builder = agent_in(ORG_B, "builder-1");
    let b_peer = agent_in(ORG_B, "peer-b");

    let sess = ok(&reg, &hub, &b_builder, "session_start", json!({ "kind": "interactive" })).await;
    let sid = sess["session_id"].as_str().unwrap();
    ok(
        &reg,
        &hub,
        &b_builder,
        "lifecycle_record",
        json!({
            "kind": "handoff",
            "session_id": sid,
            "tool": "hook",
            "payload": { "summary": "org-b private handoff hook" }
        }),
    )
    .await;

    // Stored on org-b's own ledger partition with real originator.
    let (stored_org, stored_orig): (String, Option<String>) = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT org_id, originator FROM event_log WHERE channel = 'agent.lifecycle.handoff_hook'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(stored_org, ORG_B);
    assert_eq!(stored_orig.as_deref(), Some("builder-1"));

    // Writer sees its own handoff_hook row via `(org_id = ? AND originator = ?)`.
    let writer_view = ok(
        &reg,
        &hub,
        &b_builder,
        "event_log_query",
        json!({ "channel_prefix": "agent.lifecycle.handoff_hook" }),
    )
    .await;
    assert_eq!(writer_view["events"].as_array().unwrap().len(), 1, "{writer_view}");

    // Default-org hub-wide operator does NOT see org-b's handoff_hook row (`org_id = &self.org`).
    let op_view = ok(
        &reg,
        &hub,
        &op,
        "event_log_query",
        json!({ "channel_prefix": "agent.lifecycle.handoff_hook", "org_id": ORG_B }),
    )
    .await;
    assert_eq!(op_view["events"].as_array().unwrap().len(), 0, "{op_view}");

    // Neither another org-b agent nor org-b's org_owner sees it (`note_reader` not widened).
    for (label, who) in [("org-b peer", &b_peer), ("org-b owner", &b_owner)] {
        let view = ok(
            &reg,
            &hub,
            who,
            "event_log_query",
            json!({ "channel_prefix": "agent.lifecycle.handoff_hook" }),
        )
        .await;
        assert_eq!(
            view["events"].as_array().unwrap().len(),
            0,
            "{label} unexpectedly saw handoff_hook: {view}"
        );
    }
}

fn sign_hex(sk: &SigningKey, hex_digest: &str) -> String {
    let raw = hex::decode(hex_digest).unwrap();
    hex::encode(sk.sign(&raw).to_bytes())
}

fn materialize_and_sign(dir: &Path, files: &serde_json::Map<String, Value>, sk: &SigningKey) {
    for (rel, val) in files {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, val.as_str().expect("bundle file text").as_bytes()).unwrap();
    }
    let cp_path = dir.join("ledger/checkpoint.json");
    let mut cp: BundleCheckpointFile = serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
    let d = cp.checkpoint.digest();
    cp.digest = d.clone();
    cp.signature = Some(sign_hex(sk, &d));
    std::fs::write(&cp_path, to_canonical_bytes(&cp).unwrap()).unwrap();

    let mp = dir.join("manifest.json");
    let mut m: BundleManifest = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
    let mut new_files = BTreeMap::new();
    for rel in m.files.keys() {
        let p = dir.join(rel);
        if p.exists() {
            new_files.insert(rel.clone(), sha256_hex(&std::fs::read(&p).unwrap()));
        }
    }
    m.files = new_files;
    m.digest = m.recompute_digest().unwrap();
    std::fs::write(&mp, to_canonical_bytes(&m).unwrap()).unwrap();
    std::fs::write(dir.join("manifest.sig"), sign_hex(sk, &m.digest)).unwrap();
}

#[tokio::test]
async fn org_b_agents_events_preserve_org_chain_hash_and_evidence_bundle_verification() {
    let (hub, reg) = setup_hub();
    let b_owner = org_owner_b();
    let b_builder = agent_in(ORG_B, "builder-1");

    // Register a trust anchor key for signing the exported org bundle.
    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    hub.db()
        .write({
            let pk_hex = pk_hex.clone();
            move |tx| {
                key_add(tx, TEST_KEY_ID, &pk_hex, "2026-12-29T00:00:00Z", Some("test"))?;
                Ok(())
            }
        })
        .unwrap();

    // Generate org-b agents-family and lifecycle events with sensitive free text.
    let sess = ok(&reg, &hub, &b_builder, "session_start", json!({ "kind": "interactive" })).await;
    let sid = sess["session_id"].as_str().unwrap().to_string();
    ok(
        &reg,
        &hub,
        &b_builder,
        "lifecycle_record",
        json!({
            "kind": "tool_start",
            "session_id": sid,
            "tool": "task_list",
            "payload": { "secret_note": "org-b-free-text-must-not-egress" }
        }),
    )
    .await;
    ok(
        &reg,
        &hub,
        &b_owner,
        "coordination_manage",
        json!({ "action": "agent_pause", "params": { "agent": "builder-1", "reason": "pause-secret-reason" } }),
    )
    .await;
    ok(&reg, &hub, &b_builder, "session_end", json!({ "session_id": sid, "status": "completed" })).await;

    // Export an org-b bundle and verify offline (`org_chain_hash` + `export_schema`).
    let exported = ok(&reg, &hub, &b_owner, "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID })).await;
    let dir = tempfile::tempdir().unwrap();
    materialize_and_sign(dir.path(), exported["files"].as_object().unwrap(), &sk);

    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: TEST_KEY_ID.into(), public_key: pk_hex });
    let verdict = verify_bundle_dir(dir.path(), &trust).unwrap();
    assert!(verdict.ok, "org-b bundle failed verification: {verdict:?}");
    assert_eq!(verdict.exit_code, 0, "{verdict:?}");

    // Verify `export_schema` did not leak free-text fields from the newly org-attributed events.
    let ledger_raw = std::fs::read_to_string(dir.path().join("ledger/events.jsonl")).unwrap();
    assert!(!ledger_raw.contains("org-b-free-text-must-not-egress"), "free text leaked: {ledger_raw}");
    assert!(!ledger_raw.contains("pause-secret-reason"), "pause reason leaked: {ledger_raw}");
}
