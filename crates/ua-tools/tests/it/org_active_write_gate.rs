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
        oauth: None,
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
        oauth: None,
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
        oauth: None,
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
        oauth: None,
    }
}

/// A file-backed hub (an in-memory one reads on its writer, so the entry
/// check would wait for the suspension too) with an active organization B,
/// a registered agent principal in B for graph writes, and an `org_owner`
/// user in B for suspended-organization reads.
fn hub() -> (Hub, String, String, tempfile::TempDir) {
    let home = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(home.path().join("home"));
    cfg.human_identities = vec!["op-human".into(), "approver-human".into()];
    cfg.relay_github_repos = vec!["example/repo".into()];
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
        ("approval_resolve", json!({ "id": 999_999, "decision": "deny" })),
        ("approval_pass_revoke", json!({ "pass_id": 999_999 })),
        ("deliverable_submit", json!({ "task_id": 1, "title": "probe", "path": "a.txt" })),
        (
            "workflow_step_reconcile",
            json!({
                "run_id": "run-probe",
                "step_name": "step-1",
                "iteration": 0,
                "outcome": "failed",
                "note": "probe"
            }),
        ),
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
    // Hub-operator-gated skill_registry, relay, node acceptance, and lifecycle
    // writes (DEFAULT_ORG authority) must also check active status inside their
    // write transactions, not only in the read pre-check.
    for (label, tool, args) in [
        (
            "skill_registry(assign)",
            "skill_registry",
            json!({
                "action": "assign",
                "params": { "name": "probe", "target_type": "agent", "target": "builder-default" }
            }),
        ),
        (
            "skill_registry(source_add)",
            "skill_registry",
            json!({
                "action": "source_add",
                "params": {
                    "url": "https://github.com/example/skills",
                    "pinned_sha": "0123456789abcdef0123456789abcdef01234567"
                }
            }),
        ),
        (
            "relay_manage(check)",
            "relay_manage",
            json!({
                "action": "check",
                "params": { "channel": "github", "target": "example/repo#1", "text": "hello" }
            }),
        ),
        (
            "relay_manage(draft)",
            "relay_manage",
            json!({
                "action": "draft",
                "params": { "channel": "github", "target": "example/repo#1", "text": "hello" }
            }),
        ),
        (
            "coordination_manage(node_acceptance_start)",
            "coordination_manage",
            json!({ "action": "node_acceptance_start", "params": { "node": "node-probe" } }),
        ),
        (
            "coordination_manage(agent_rename)",
            "coordination_manage",
            json!({
                "action": "agent_rename",
                "params": { "agent": "builder-old", "new_label": "builder-new" }
            }),
        ),
    ] {
        hub.db()
            .write(|tx| Ok(tx.execute("UPDATE orgs SET status = 'active' WHERE id = ?1", [DEFAULT_ORG])?))
            .unwrap();
        match call_during_suspension_as(&hub, &operator(DEFAULT_ORG), tool, args).await {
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

/// `skill_registry { action: "install" }` must check `require_active_org`
/// inside its `skill.installed` audit write transaction, before swapping
/// staged files into `<target_dir>/<name>`. A `DEFAULT_ORG` suspension
/// committed mid-call refuses the install with `organization_suspended`,
/// appends no `skill.installed` event, and leaves neither installed files
/// nor staging directories behind on disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skill_registry_install_refuses_mid_call_suspension() {
    let home = tempfile::tempdir().unwrap();
    let ws = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(home.path().join("home"));
    cfg.human_identities = vec!["op-human".into(), "approver-human".into()];
    cfg.lifecycle_operators = Some(vec!["ops-bot".into()]);
    cfg.workspace = Some(ws.path().to_path_buf());
    let hub = Hub::open(cfg).unwrap();
    let reg = builtin_registry();

    // Create and publish a real skill package in DEFAULT_ORG.
    let src_dir = ws.path().join("src-skills/probe-install");
    std::fs::create_dir_all(src_dir.join("references")).unwrap();
    std::fs::write(
        src_dir.join("SKILL.md"),
        "---\nname: probe-install\ndescription: Verifies install active-org gate. Use when testing install.\n---\n\n\
         # probe-install\n\nStep one: verify organization status.\n",
    )
    .unwrap();
    std::fs::write(src_dir.join("references/note.txt"), b"reference payload\n").unwrap();

    let publisher = Caller {
        label: "ops-bot".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("s-pub".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let approver = Caller {
        label: "approver-human".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: Some("s-app".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let staged = reg
        .call(
            &hub,
            &publisher,
            "skill_registry",
            json!({ "action": "publish", "params": { "name": "probe-install", "path": "src-skills/probe-install" } }),
        )
        .await
        .unwrap();
    let approval_id = staged["approval_id"].as_i64().unwrap();
    let staging_id = staged["staging_id"].as_str().unwrap().to_string();
    reg.call(&hub, &approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &publisher,
        "skill_registry",
        json!({ "action": "publish", "params": { "staging_id": staging_id } }),
    )
    .await
    .unwrap();

    // Install while DEFAULT_ORG is suspended mid-call.
    let installer = Caller {
        label: "builder-default".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("s-inst".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let res = call_during_suspension_as(
        &hub,
        &installer,
        "skill_registry",
        json!({ "action": "install", "params": { "name": "probe-install", "target_dir": "installed" } }),
    )
    .await;
    assert_eq!(res, Err("organization_suspended".into()), "install must refuse suspended org: {res:?}");

    // No `skill.installed` event was appended and no files or staging dirs remain.
    let installed_events: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM event_log WHERE channel = 'skill.installed'", [], |r| {
                r.get(0)
            })?)
        })
        .unwrap();
    assert_eq!(installed_events, 0, "no skill.installed event may be appended on refusal");
    let target_dir = ws.path().join("installed");
    assert!(
        !target_dir.join("probe-install").exists(),
        "failed install must not leave installed skill files behind"
    );
    if target_dir.exists() {
        let leftovers: Vec<String> = std::fs::read_dir(&target_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(leftovers.is_empty(), "failed install left staging directories behind: {leftovers:?}");
    }

    // Reactivating DEFAULT_ORG allows the exact same install to succeed cleanly,
    // proving the refused call reached the active-org check rather than failing
    // for an unrelated setup reason.
    hub.db()
        .write(|tx| Ok(tx.execute("UPDATE orgs SET status = 'active' WHERE id = ?1", [DEFAULT_ORG])?))
        .unwrap();
    let ok = reg
        .call(
            &hub,
            &installer,
            "skill_registry",
            json!({ "action": "install", "params": { "name": "probe-install", "target_dir": "installed" } }),
        )
        .await
        .unwrap();
    assert_eq!(ok["ok"], json!(true), "{ok}");
    assert!(target_dir.join("probe-install/SKILL.md").is_file());
    let installed_events_after: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM event_log WHERE channel = 'skill.installed'", [], |r| {
                r.get(0)
            })?)
        })
        .unwrap();
    assert_eq!(installed_events_after, 1);
}

/// Direct store/domain write paths in `ua_graph::code_links` and
/// `ua_store::workflows` refuse a suspended organization inside their write
/// transactions.
#[tokio::test]
async fn code_links_and_workflow_store_writes_refuse_suspended_org() {
    let (hub, _agent_id, _owner_uid, _home) = hub();
    hub.db()
        .write(|tx| Ok(tx.execute("UPDATE orgs SET status = 'suspended' WHERE id = ?1", [ORG_B])?))
        .unwrap();

    let sha = "0123456789abcdef0123456789abcdef01234567";
    let err = hub.db().write(|tx| ua_graph::code_links::queue_merge(tx, ORG_B, 1, sha, 1)).unwrap_err();
    assert_eq!(err.reason_code(), Some("organization_suspended"), "queue_merge: {err}");

    let err = hub.db().write(|tx| ua_graph::code_links::skip_merge(tx, ORG_B, 1, sha, "probe")).unwrap_err();
    assert_eq!(err.reason_code(), Some("organization_suspended"), "skip_merge: {err}");

    let err = hub
        .db()
        .write(|tx| {
            ua_graph::code_links::record_changes(
                tx,
                &ua_graph::code_links::ChangeSet {
                    org_id: ORG_B.into(),
                    task_id: 1,
                    commit: sha.into(),
                    repo: "example/repo".into(),
                    committed_at: "2026-01-01T00:00:00+00:00".into(),
                    evidence: ua_graph::code_links::Evidence::Git,
                    files: 0,
                    skipped_paths: 0,
                    changes: vec![],
                },
                ua_graph::code_links::Caps {
                    max_nodes_per_org: 0,
                    max_edges_per_org: 0,
                    max_live_edges_per_node: 0,
                },
            )
        })
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("organization_suspended"), "record_changes: {err}");

    let err = hub
        .db()
        .write(|tx| ua_graph::code_links::withdraw(tx, ORG_B, 1, sha, json!("wrong"), "op-human"))
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("organization_suspended"), "withdraw: {err}");

    let err = hub.db().write(|tx| ua_graph::code_links::close_for_deleted_task(tx, ORG_B, 1)).unwrap_err();
    assert_eq!(err.reason_code(), Some("organization_suspended"), "close_for_deleted_task: {err}");

    let err = hub
        .db()
        .write(|tx| {
            ua_store::workflows::acquire_lease(tx, ORG_B, "run-1", "lease-1", "2026-01-01T01:00:00+00:00")
        })
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("organization_suspended"), "acquire_lease: {err}");

    let err = hub
        .db()
        .write(|tx| {
            ua_store::workflows::begin_step_attempt(
                tx,
                &ua_store::workflows::BeginAttempt {
                    org_id: ORG_B,
                    run_id: "run-1",
                    step_name: "step-1",
                    iteration: 0,
                    tool: "task_add",
                    lease_token: "lease-1",
                    lease_expires_at: "2026-01-01T01:00:00+00:00",
                    idempotency_key: None,
                    args_digest: "deadbeef",
                    supersede_attempt_id: None,
                },
            )
        })
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("organization_suspended"), "begin_step_attempt: {err}");
}
