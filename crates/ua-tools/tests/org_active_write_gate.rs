//! One organization check for every write (`docs/organization.md` §4): a
//! suspension that commits while a call is already past the registry's entry
//! check still stops that call's write.
//!
//! The registry reads `orgs.status` once, before the handler runs
//! (`require_caller_org`). The handler's write runs later, in its own
//! transaction, and only that transaction can see a suspension committed in
//! between. So each family's in-transaction check must read the status, not
//! only that the row exists (`ua_store::org::require_active_org`).
//!
//! The race is made deterministic with the writer lock: a transaction that
//! suspends the organization is held open while the call starts, so the
//! call's entry check reads the last committed status (`active`) and its
//! write waits for the suspension to commit. Every value is fake.

use std::sync::mpsc;
use std::time::Duration;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, identity::Transport};
use ua_tools::{Hub, builtin_registry};

const ORG_B: &str = "org-b";

fn agent(org: &str) -> Caller {
    Caller {
        label: format!("builder-{org}"),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
    }
}

fn operator(org: &str) -> Caller {
    Caller {
        label: "op-human".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
    }
}

fn org_owner(org: &str, user_id: &str) -> Caller {
    Caller {
        label: format!("owner-{org}"),
        kind: ActorKind::Person,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: Some(ua_core::PrincipalKind::User),
        principal_id: Some(user_id.into()),
    }
}

fn graph_agent(org: &str, agent_id: &str) -> Caller {
    Caller {
        label: format!("builder-{org}"),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(agent_id.into()),
    }
}

/// A file-backed hub (an in-memory one reads on its writer, so the entry
/// check would wait for the suspension too) with an active organization B,
/// a registered agent principal in B for graph writes, and an `org_owner`
/// user in B for suspended-organization reads.
fn hub() -> (Hub, String, String, tempfile::TempDir) {
    let home = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(home.path().join("home"));
    cfg.human_identities = vec!["op-human".into()];
    let hub = Hub::open(cfg).unwrap();
    let agent_id = ua_store::principals::mint_agent_id().to_string();
    let now = ua_core::time::now();
    let owner_uid = hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'B', '[\"coordinator\",\"operator\"]', '2026-01-01T00:00:00+00:00')",
                [ORG_B],
            )?;
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES (?1, ?2, ?3, ?3, ?4)",
                rusqlite::params![ORG_B, format!("builder-{ORG_B}"), now, agent_id],
            )?;
            let uid = ua_store::people::insert_user(tx)?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES (?1, ?2, ?3, 'org_owner', 'op-human', ?4)",
                rusqlite::params![ORG_B, uid, format!("owner-{ORG_B}"), now],
            )?;
            Ok(uid)
        })
        .unwrap();
    (hub, agent_id, owner_uid, home)
}

/// Call `tool` as `caller` while a suspension of `caller.org_id` is
/// uncommitted, and answer the call's outcome.
async fn call_during_suspension_as(
    hub: &Hub,
    caller: &Caller,
    tool: &str,
    args: Value,
) -> Result<Value, String> {
    let (held, wait) = mpsc::channel();
    let suspender = {
        let hub = hub.clone();
        let org = caller.org_id.clone();
        std::thread::spawn(move || {
            hub.db()
                .write(|tx| {
                    tx.execute("UPDATE orgs SET status = 'suspended' WHERE id = ?1", [org])?;
                    held.send(()).unwrap();
                    // Long enough for the call to pass its entry check and
                    // block on the writer; a slower host only makes the
                    // entry check itself refuse, which is also correct.
                    std::thread::sleep(Duration::from_millis(400));
                    Ok(())
                })
                .unwrap();
        })
    };
    wait.recv().unwrap();
    let out = builtin_registry()
        .call(hub, caller, tool, args)
        .await
        .map_err(|e| e.reason_code().unwrap_or("other").to_string());
    suspender.join().unwrap();
    out
}

/// Call `tool` as an agent of B while a suspension of B is uncommitted, and
/// answer the call's outcome.
async fn call_during_suspension(hub: &Hub, tool: &str, args: Value) -> Result<Value, String> {
    call_during_suspension_as(hub, &agent(ORG_B), tool, args).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_committed_mid_call_stops_the_write_in_every_family() {
    let (hub, agent_id, _owner_uid, _home) = hub();
    let mut wrong = Vec::new();
    for (tool, args) in [
        ("memory_save", json!({ "title": "t", "content": "c" })),
        ("session_start", json!({ "kind": "interactive" })),
        ("task_add", json!({ "title": "probe" })),
        ("plan_create", json!({ "goal": "probe", "steps": ["one"] })),
        ("routine_add", json!({ "title": "probe", "trigger": "api" })),
        ("batch_notify", json!({ "messages": ["probe"] })),
        ("graph_canvas_write", json!({ "board_id": "probe", "scene": { "elements": [] } })),
        ("evidence_append", json!({ "channel": "sdk.probe", "payload": { "n": 1 } })),
    ] {
        hub.db()
            .write(|tx| Ok(tx.execute("UPDATE orgs SET status = 'active' WHERE id = ?1", [ORG_B])?))
            .unwrap();
        match call_during_suspension(&hub, tool, args).await {
            Err(code) if code == "organization_suspended" => {}
            other => wrong.push(format!("{tool}: {other:?}")),
        }
    }
    // Graph write with a registered non-default-org agent principal.
    hub.db().write(|tx| Ok(tx.execute("UPDATE orgs SET status = 'active' WHERE id = ?1", [ORG_B])?)).unwrap();
    match call_during_suspension_as(
        &hub,
        &graph_agent(ORG_B, &agent_id),
        "kg_entity_upsert",
        json!({ "class": "Service", "label": "Probe" }),
    )
    .await
    {
        Err(code) if code == "organization_suspended" => {}
        other => wrong.push(format!("kg_entity_upsert: {other:?}")),
    }
    // Hub-operator-gated skill_registry writes (DEFAULT_ORG authority) must
    // also check active status inside their write transactions, not only in
    // the read pre-check.
    for (label, args) in [
        (
            "skill_registry(assign)",
            json!({
                "action": "assign",
                "params": { "name": "probe", "target_type": "agent", "target": "builder-default" }
            }),
        ),
        (
            "skill_registry(source_add)",
            json!({
                "action": "source_add",
                "params": {
                    "url": "https://github.com/example/skills",
                    "pinned_sha": "0123456789abcdef0123456789abcdef01234567"
                }
            }),
        ),
    ] {
        hub.db()
            .write(|tx| Ok(tx.execute("UPDATE orgs SET status = 'active' WHERE id = ?1", [DEFAULT_ORG])?))
            .unwrap();
        match call_during_suspension_as(&hub, &operator(DEFAULT_ORG), "skill_registry", args).await {
            Err(code) if code == "organization_suspended" => {}
            other => wrong.push(format!("{label}: {other:?}")),
        }
    }
    hub.db()
        .write(|tx| Ok(tx.execute("UPDATE orgs SET status = 'active' WHERE id = ?1", [DEFAULT_ORG])?))
        .unwrap();
    assert!(
        wrong.is_empty(),
        "wrote or answered otherwise in a suspended organization:\n{}",
        wrong.join("\n")
    );
}

/// Graph reads (`query.rs`) keep the existence-only check so owners and
/// auditors of a suspended organization can still inspect it, while
/// `code_views::refresh` refuses a suspended organization.
#[tokio::test]
async fn graph_reads_stay_open_and_code_views_refuses_in_suspended_org() {
    let (hub, agent_id, owner_uid, _home) = hub();
    let reg = builtin_registry();
    let created = reg
        .call(
            &hub,
            &graph_agent(ORG_B, &agent_id),
            "kg_entity_upsert",
            json!({ "class": "Service", "label": "Billing" }),
        )
        .await
        .unwrap();
    let node_id = created["entity"]["id"].as_str().unwrap().to_string();

    hub.db()
        .write(|tx| Ok(tx.execute("UPDATE orgs SET status = 'suspended' WHERE id = ?1", [ORG_B])?))
        .unwrap();

    // Organization owner can still read the graph node in a suspended organization.
    let read = reg
        .call(&hub, &org_owner(ORG_B, &owner_uid), "graph_node_get", json!({ "node_id": node_id }))
        .await
        .unwrap();
    assert_eq!(read["node"]["id"].as_str(), Some(node_id.as_str()), "{read}");

    // code_views::refresh refuses a suspended organization inside its write tx.
    let err = hub
        .db()
        .write(|tx| {
            ua_store::code_views::refresh(
                tx,
                &ua_store::code_views::Refresh {
                    org_id: ORG_B,
                    workspace: "ws",
                    root: ".",
                    expected: None,
                    prefix: "",
                    shown_path: ".",
                    extractor_version: 1,
                    files: &[],
                    parsed: &[],
                    removed: &[],
                    unparsed: &[],
                    no_longer_unparsed: &[],
                    gone_views: &[],
                    refresh_result: "ok",
                    force: false,
                    actor: "builder-org-b",
                    recorded_at: "2026-01-01T00:00:00+00:00",
                    thresholds: ua_core::SyncGuardConfig::default(),
                },
            )
        })
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("organization_suspended"), "{err}");
}

/// The entry check itself, over the whole surface: no tool that changes state
/// runs for a suspended organization's agent, whatever its arguments.
#[tokio::test]
async fn every_mutating_tool_refuses_a_suspended_organization() {
    let (hub, _agent_id, _owner_uid, _home) = hub();
    hub.db()
        .write(|tx| Ok(tx.execute("UPDATE orgs SET status = 'suspended' WHERE id = ?1", [ORG_B])?))
        .unwrap();
    let reg = builtin_registry();
    let names: Vec<&'static str> = reg.all().filter(|d| !d.read_only).map(|d| d.name).collect();
    assert!(names.len() > 100, "the sweep must not pass vacuously: {}", names.len());
    let mut wrong = Vec::new();
    for name in &names {
        match reg.call(&hub, &agent(ORG_B), name, json!({})).await {
            Err(e) if e.reason_code() == Some("organization_suspended") => {}
            other => wrong.push(format!("{name}: {other:?}")),
        }
    }
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), names.len(), wrong.join("\n"));
    // The default organization is untouched.
    reg.call(&hub, &agent(DEFAULT_ORG), "task_add", json!({ "title": "ok" })).await.unwrap();
}
