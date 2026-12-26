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

/// A file-backed hub (an in-memory one reads on its writer, so the entry
/// check would wait for the suspension too) with an active organization B.
fn hub() -> (Hub, tempfile::TempDir) {
    let home = tempfile::tempdir().unwrap();
    let hub = Hub::open(Config::for_home(home.path().join("home"))).unwrap();
    hub.db()
        .write(|tx| {
            Ok(tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'B', '[\"coordinator\"]', '2026-01-01T00:00:00+00:00')",
                [ORG_B],
            )?)
        })
        .unwrap();
    (hub, home)
}

/// Call `tool` as an agent of B while a suspension of B is uncommitted, and
/// answer the call's outcome.
async fn call_during_suspension(hub: &Hub, tool: &str, args: Value) -> Result<Value, String> {
    let (held, wait) = mpsc::channel();
    let suspender = {
        let hub = hub.clone();
        std::thread::spawn(move || {
            hub.db()
                .write(|tx| {
                    tx.execute("UPDATE orgs SET status = 'suspended' WHERE id = ?1", [ORG_B])?;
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
        .call(hub, &agent(ORG_B), tool, args)
        .await
        .map_err(|e| e.reason_code().unwrap_or("other").to_string());
    suspender.join().unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_committed_mid_call_stops_the_write_in_every_family() {
    let (hub, _home) = hub();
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
    assert!(
        wrong.is_empty(),
        "wrote or answered otherwise in a suspended organization:\n{}",
        wrong.join("\n")
    );
}

/// The entry check itself, over the whole surface: no tool that changes state
/// runs for a suspended organization's agent, whatever its arguments.
#[tokio::test]
async fn every_mutating_tool_refuses_a_suspended_organization() {
    let (hub, _home) = hub();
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
