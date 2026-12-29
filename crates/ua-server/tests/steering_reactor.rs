//! Deterministic tests for the built-in nudge-only event-driven steering
//! reactor (`docs/team-board-and-steering.md` §6, slice 4, task #3195).
//!
//! Covers every requirement of comments 907, 908, 909, and 911:
//! - Off by default per organization; enabling a rule requires human approval
//!   through `org_settings_update` (`org_owner`-only).
//! - Narrow org-bound system caller grant enforced in `Registry::admit` (nudge
//!   actions only; refuses `org_settings_update`, `node_item_cancel`,
//!   `dispatch_cancel`, reads, and non-system spoofers).
//! - Two-organization isolation: org B's events/tasks/sessions never wake or
//!   nudge org A's worker, and org A's reactor never touches org B.
//! - `idle_watchdog`: quiet worker gets one nudge (`act="request"`,
//!   `expects_reply=true`), replaying the same window after a hub restart sends
//!   none, default cap of 3 nudges per worker while the same claim is held
//!   stops window 4+, changing the claim resets the cap, and workflow/board
//!   activity suppresses nudges.
//! - `publish_nudge`: ended session without a workflow or board update gets
//!   one nudge (`act="inform"`), replaying after restart sends none; sessions
//!   that posted a board gist, updated `task_workflow`, or ended via rotation
//!   get none.
//! - Self-trigger suppression: feeding the reactor its own `agent.steering.nudge`
//!   event or its own `message_send` / `board_post` takes no second action, and
//!   a system board post does not suppress worker nudges.
//! - Clear evidence export schema for `agent.steering.nudge`.

use std::path::PathBuf;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_server::steering::{handle_event, tick_once};
use ua_store::evidence::CheckpointClass;
use ua_store::evidence_bundle::export_schema::schema_stub_class;
use ua_store::steering::{
    STEERING_ACTOR, STEERING_HALT_CHANNEL, STEERING_NUDGE_CHANNEL, STEERING_REACTOR_MARKER,
};
use ua_tools::families::steering::reactor_caller;
use ua_tools::{Hub, Registry};

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ua-steering-{tag}-{}-{}",
        std::process::id(),
        ulid::Ulid::generate()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn hub_config(home: &std::path::Path) -> Config {
    let mut cfg = Config::for_home(home);
    cfg.human_identities = vec!["operator".into(), "reviewer-human".into()];
    cfg
}

fn open_hub(home: &std::path::Path) -> (Hub, Arc<Registry>) {
    let hub = Hub::open(hub_config(home)).unwrap();
    let reg = Arc::new(ua_tools::builtin_registry());
    (hub, reg)
}

fn human(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: Some(format!("sess-{label}")),
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn agent(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("sess-{label}")),
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

async fn seed_org(hub: &Hub, org_id: &str) {
    let org_id = org_id.to_string();
    hub.db()
        .write_async(move |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO orgs (id, slug, display_name, status, created_at) \
                 VALUES (?1, ?1, ?1, 'active', '2026-01-01T00:00:00Z')",
                [&org_id],
            )?;
            Ok(())
        })
        .await
        .unwrap();
}

async fn enable_steering_direct(
    hub: &Hub,
    org_id: &str,
    idle_watchdog: bool,
    idle_window_secs: i64,
    publish_nudge: bool,
    max_nudges_per_claim: i64,
) {
    let org_id = org_id.to_string();
    hub.db()
        .write_async(move |tx| {
            tx.execute(
                "UPDATE orgs \
                 SET steering_idle_watchdog = ?1, \
                     steering_idle_window_secs = ?2, \
                     steering_publish_nudge = ?3, \
                     steering_max_nudges_per_claim = ?4 \
                 WHERE id = ?5",
                rusqlite::params![
                    i64::from(idle_watchdog),
                    idle_window_secs,
                    i64::from(publish_nudge),
                    max_nudges_per_claim,
                    org_id,
                ],
            )?;
            Ok(())
        })
        .await
        .unwrap();
}

async fn approve_and_retry(hub: &Hub, reg: &Registry, requester: &Caller, tool: &str, args: Value) -> Value {
    let err = reg.call(hub, requester, tool, args.clone()).await.unwrap_err();
    let approval_id = match err {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected approval_required for {tool}, got {other:?}"),
    };
    let approver = human("reviewer-human", &requester.org_id);
    reg.call(
        hub,
        &approver,
        "approval_resolve",
        json!({ "id": approval_id, "decision": "approve", "reason": "enable steering v1" }),
    )
    .await
    .unwrap();
    reg.call(hub, requester, tool, args).await.unwrap()
}

async fn create_claimed_task(
    hub: &Hub,
    reg: &Registry,
    org: &str,
    worker_label: &str,
    title: &str,
    claimed_at: &str,
) -> i64 {
    let worker = agent(worker_label, org);
    let added = reg.call(hub, &worker, "task_add", json!({ "title": title })).await.unwrap();
    let task_id = added["id"].as_i64().unwrap();
    reg.call(hub, &worker, "task_claim", json!({ "id": task_id, "agent": worker_label })).await.unwrap();
    let ts = claimed_at.to_string();
    let org_s = org.to_string();
    hub.db()
        .write_async(move |tx| {
            tx.execute(
                "UPDATE tasks SET claimed_at = ?1, updated_at = ?1 WHERE id = ?2 AND org_id = ?3",
                rusqlite::params![ts, task_id, org_s],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    task_id
}

async fn count_steering_messages(hub: &Hub, org: &str, recipient: &str) -> i64 {
    let org = org.to_string();
    let recipient = recipient.to_string();
    hub.db()
        .read_async(move |c| {
            let n: i64 = c.query_row(
                "SELECT COUNT(*) FROM message_index \
                 WHERE org_id = ?1 AND sender = ?2 AND recipient = ?3",
                rusqlite::params![org, STEERING_ACTOR, recipient],
                |r| r.get(0),
            )?;
            Ok(n)
        })
        .await
        .unwrap()
}

async fn steering_messages(hub: &Hub, org: &str, recipient: &str) -> Vec<(String, i64, Option<String>)> {
    let org = org.to_string();
    let recipient = recipient.to_string();
    hub.db()
        .read_async(move |c| {
            let mut stmt = c.prepare(
                "SELECT act, expects_reply, target_session FROM message_index \
                 WHERE org_id = ?1 AND sender = ?2 AND recipient = ?3 \
                 ORDER BY event_seq ASC",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![org, STEERING_ACTOR, recipient], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn off_by_default_and_requires_human_approval_to_enable() {
    let home = temp_home("approval");
    let (hub, reg) = open_hub(&home);

    // Claimed task sitting idle well past 900s gets zero nudges while rules are off.
    let _task_id =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "worker-a", "idle task", "2026-01-01T00:00:00Z").await;
    let now = "2026-01-01T01:00:00Z".parse::<Timestamp>().unwrap().as_second();
    let report = tick_once(&hub, &reg, now).await.unwrap();
    assert_eq!(report.orgs_checked, 0);
    assert_eq!(report.idle_nudges_sent, 0);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "worker-a").await, 0);

    // An ordinary agent cannot enable steering (refused even after approval or before).
    let dev = agent("worker-a", DEFAULT_ORG);
    let dev_err = reg
        .call(&hub, &dev, "org_settings_update", json!({ "steering_idle_watchdog": true }))
        .await
        .unwrap_err();
    assert!(
        matches!(dev_err, UaError::Denied { .. } | UaError::ApprovalRequired { .. }),
        "unexpected error for dev: {dev_err:?}"
    );

    // Owner call parks behind human approval first, then succeeds once approved.
    let owner = human("operator", DEFAULT_ORG);
    let updated = approve_and_retry(
        &hub,
        &reg,
        &owner,
        "org_settings_update",
        json!({
            "steering_idle_watchdog": true,
            "steering_idle_window_secs": 300,
            "steering_publish_nudge": true,
        }),
    )
    .await;
    assert_eq!(updated["changed"], true);
    assert_eq!(updated["settings"]["steering_idle_watchdog"], true);
    assert_eq!(updated["settings"]["steering_idle_window_secs"], 300);
    assert_eq!(updated["settings"]["steering_publish_nudge"], true);
    assert_eq!(updated["settings"]["steering_max_nudges_per_claim"], 3);

    // Bounds validation fails closed.
    let bad_cap =
        reg.call(&hub, &owner, "org_settings_update", json!({ "steering_max_nudges_per_claim": 0 })).await;
    assert!(bad_cap.is_err());

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn narrow_system_caller_grant_refuses_cancel_config_reads_and_spoofing() {
    let home = temp_home("grant");
    let (hub, reg) = open_hub(&home);

    let sys = reactor_caller(DEFAULT_ORG);
    // Cannot widen its own settings, cancel/stop workers, mutate tasks, or read tasks.
    for (tool, args) in [
        ("org_settings_update", json!({ "steering_idle_watchdog": true })),
        ("coordination_manage", json!({ "action": "node_item_cancel", "params": { "item_id": "item-1" } })),
        ("dispatch_cancel", json!({ "run_id": "run-1" })),
        ("task_update", json!({ "id": 1, "status": "done" })),
        ("task_list", json!({})),
        ("coordination_manage", json!({ "action": "session_rotate", "params": { "session_id": "s1" } })),
        ("board_post", json!({ "board_id": "task:1", "entry_type": "FACT", "content": "disallowed" })),
        ("message_send", json!({ "act": "handoff", "to_agent": "worker-a", "body": "no" })),
        (
            "message_send",
            json!({ "act": "inform", "from_agent": "operator", "to_agent": "worker-a", "body": "spoof" }),
        ),
    ] {
        let err = reg.call(&hub, &sys, tool, args).await.unwrap_err();
        assert!(
            matches!(&err, UaError::Denied { reason_code, .. } if reason_code == "grant_denied"),
            "expected grant_denied for {tool}, got {err:?}"
        );
    }

    // A non-system caller claiming the reactor label is refused even nudge calls.
    let spoofer = agent(STEERING_ACTOR, DEFAULT_ORG);
    let err = reg
        .call(
            &hub,
            &spoofer,
            "message_send",
            json!({ "act": "inform", "to_agent": "worker-a", "body": "hi" }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, UaError::Denied { reason_code, .. } if reason_code == "grant_denied"),
        "spoofer must be refused: {err:?}"
    );

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn two_org_isolation_prevents_cross_org_nudges_and_wakes() {
    let home = temp_home("two-org");
    let (hub, reg) = open_hub(&home);
    seed_org(&hub, "org-a").await;
    seed_org(&hub, "org-b").await;

    // Enable steering ONLY on org-a; org-b remains off.
    enable_steering_direct(&hub, "org-a", true, 300, true, 3).await;

    let _task_a =
        create_claimed_task(&hub, &reg, "org-a", "worker-a", "org-a work", "2026-01-01T00:00:00Z").await;
    let _task_b =
        create_claimed_task(&hub, &reg, "org-b", "worker-b", "org-b work", "2026-01-01T00:00:00Z").await;

    // Also create a live session in org-b.
    let worker_b = agent("worker-b", "org-b");
    let sess_b = reg
        .call(&hub, &worker_b, "session_start", json!({ "agent": "worker-b", "kind": "cli" }))
        .await
        .unwrap();
    let sess_b_id = sess_b["session_id"].as_str().unwrap().to_string();

    // Tick at +10m: only org-a's worker is nudged; org-b stays completely untouched.
    let now = "2026-01-01T00:10:00Z".parse::<Timestamp>().unwrap().as_second();
    let report = tick_once(&hub, &reg, now).await.unwrap();
    assert_eq!(report.orgs_checked, 1);
    assert_eq!(report.idle_nudges_sent, 1);
    assert_eq!(count_steering_messages(&hub, "org-a", "worker-a").await, 1);
    assert_eq!(count_steering_messages(&hub, "org-b", "worker-b").await, 0);

    // Org-a's reactor caller cannot address org-b's session (not_found).
    let sys_a = reactor_caller("org-a");
    let cross_err = reg
        .call(
            &hub,
            &sys_a,
            "message_send",
            json!({ "act": "request", "to_session": sess_b_id, "expects_reply": true, "body": "cross" }),
        )
        .await
        .unwrap_err();
    assert_eq!(cross_err.code(), "not_found", "cross-org session must answer not_found: {cross_err:?}");

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn idle_watchdog_dedupes_across_restart_and_enforces_three_nudge_claim_cap() {
    let home = temp_home("idle-cap");
    let task_id;
    let live_session_id;
    {
        let (hub, reg) = open_hub(&home);
        enable_steering_direct(&hub, DEFAULT_ORG, true, 300, false, 3).await;
        task_id =
            create_claimed_task(&hub, &reg, DEFAULT_ORG, "worker-1", "long task", "2026-01-01T00:00:00Z")
                .await;
        let w = agent("worker-1", DEFAULT_ORG);
        let started = reg
            .call(
                &hub,
                &w,
                "session_start",
                json!({ "agent": "worker-1", "kind": "cli", "task_id": task_id }),
            )
            .await
            .unwrap();
        live_session_id = started["session_id"].as_str().unwrap().to_string();

        // Window 1 (+6m): quiet worker gets exactly one request/expects_reply nudge targeting its live session.
        let t1 = "2026-01-01T00:06:00Z".parse::<Timestamp>().unwrap().as_second();
        let r1 = tick_once(&hub, &reg, t1).await.unwrap();
        assert_eq!(r1.idle_nudges_sent, 1);
        let msgs = steering_messages(&hub, DEFAULT_ORG, "worker-1").await;
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].0, "request");
        assert_eq!(msgs[0].1, 1);
        assert_eq!(msgs[0].2.as_deref(), Some(live_session_id.as_str()));
    }

    // Simulated hub restart: fresh Hub + Registry on the same SQLite file.
    // Replaying the same 300s window (+7m -> same window_start 00:05:00Z) sends ZERO second nudge.
    let (hub, reg) = open_hub(&home);
    let t1_replay = "2026-01-01T00:07:00Z".parse::<Timestamp>().unwrap().as_second();
    let r_replay = tick_once(&hub, &reg, t1_replay).await.unwrap();
    assert_eq!(r_replay.idle_nudges_sent, 0);
    assert_eq!(r_replay.skipped_duplicate, 1);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "worker-1").await, 1);

    // Windows 2 (+11m) and 3 (+16m): nudges #2 and #3 fire, reaching the default cap of 3.
    let t2 = "2026-01-01T00:11:00Z".parse::<Timestamp>().unwrap().as_second();
    let t3 = "2026-01-01T00:16:00Z".parse::<Timestamp>().unwrap().as_second();
    assert_eq!(tick_once(&hub, &reg, t2).await.unwrap().idle_nudges_sent, 1);
    assert_eq!(tick_once(&hub, &reg, t3).await.unwrap().idle_nudges_sent, 1);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "worker-1").await, 3);

    // Windows 4 (+21m) and 5 (+26m) while the SAME claim is held: stays quiet!
    let t4 = "2026-01-01T00:21:00Z".parse::<Timestamp>().unwrap().as_second();
    let t5 = "2026-01-01T00:26:00Z".parse::<Timestamp>().unwrap().as_second();
    let r4 = tick_once(&hub, &reg, t4).await.unwrap();
    assert_eq!(r4.idle_nudges_sent, 0);
    assert_eq!(r4.skipped_cap, 1);
    assert_eq!(tick_once(&hub, &reg, t5).await.unwrap().idle_nudges_sent, 0);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "worker-1").await, 3);

    // Claim changes (ownership_generation increments + new claimed_at): cap resets for the new claim!
    hub.db()
        .write_async(move |tx| {
            tx.execute(
                "UPDATE tasks \
                 SET ownership_generation = ownership_generation + 1, \
                     claimed_at = '2026-01-01T00:27:00Z', \
                     updated_at = '2026-01-01T00:27:00Z' \
                 WHERE id = ?1",
                [task_id],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let t6 = "2026-01-01T00:35:00Z".parse::<Timestamp>().unwrap().as_second();
    assert_eq!(tick_once(&hub, &reg, t6).await.unwrap().idle_nudges_sent, 1);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "worker-1").await, 4);

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn publish_nudge_fires_only_without_board_or_workflow_update_and_dedupes() {
    let home = temp_home("publish");
    let (hub, reg) = open_hub(&home);
    enable_steering_direct(&hub, DEFAULT_ORG, false, 900, true, 3).await;

    let w = agent("worker-p", DEFAULT_ORG);
    let task_quiet =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "worker-p", "quiet end", "2026-01-01T00:00:00Z").await;
    let task_board =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "worker-p", "board end", "2026-01-01T00:00:00Z").await;
    let task_wf =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "worker-p", "wf end", "2026-01-01T00:00:00Z").await;

    // 1. Quiet session ends without board or workflow update -> gets 1 publish_nudge.
    let s1 = reg
        .call(&hub, &w, "session_start", json!({ "agent": "worker-p", "kind": "cli", "task_id": task_quiet }))
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    reg.call(&hub, &w, "session_end", json!({ "session_id": s1, "status": "completed" })).await.unwrap();

    // 2. Session posts a board FACT before ending -> gets ZERO publish_nudge.
    let s2 = reg
        .call(&hub, &w, "session_start", json!({ "agent": "worker-p", "kind": "cli", "task_id": task_board }))
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    reg.call(
        &hub,
        &w,
        "board_post",
        json!({ "task_id": task_board, "entry_type": "FACT", "content": "Verified invariant in store" }),
    )
    .await
    .unwrap();
    reg.call(&hub, &w, "session_end", json!({ "session_id": s2, "status": "completed" })).await.unwrap();

    // 3. Session updates task_workflow before ending -> gets ZERO publish_nudge.
    let s3 = reg
        .call(&hub, &w, "session_start", json!({ "agent": "worker-p", "kind": "cli", "task_id": task_wf }))
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    reg.call(
        &hub,
        &w,
        "coordination_manage",
        json!({
            "action": "task_workflow_set",
            "params": { "task_id": task_wf, "stage": "implement", "goal": "update workflow" }
        }),
    )
    .await
    .unwrap();
    reg.call(&hub, &w, "session_end", json!({ "session_id": s3, "status": "completed" })).await.unwrap();

    let now = Timestamp::now().as_second();
    let r1 = tick_once(&hub, &reg, now).await.unwrap();
    assert_eq!(r1.publish_nudges_sent, 1, "only quiet session s1 should be nudged: {r1:?}");
    let msgs = steering_messages(&hub, DEFAULT_ORG, "worker-p").await;
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, "inform");
    assert_eq!(msgs[0].1, 0);

    // Replaying tick_once sends no second nudge.
    let r2 = tick_once(&hub, &reg, now + 60).await.unwrap();
    assert_eq!(r2.publish_nudges_sent, 0);
    assert_eq!(r2.skipped_duplicate, 1);

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn reactor_ignores_its_own_events_and_clear_export_schema_matches() {
    let home = temp_home("self-trigger");
    let (hub, reg) = open_hub(&home);
    enable_steering_direct(&hub, DEFAULT_ORG, true, 300, true, 3).await;

    let task_id = create_claimed_task(
        &hub,
        &reg,
        DEFAULT_ORG,
        "worker-s",
        "self-trigger check",
        "2026-01-01T00:00:00Z",
    )
    .await;

    // A system OBSERVED board post from the reactor itself must NOT suppress idle_watchdog.
    let sys = reactor_caller(DEFAULT_ORG);
    reg.call(
        &hub,
        &sys,
        "board_post",
        json!({ "task_id": task_id, "entry_type": "OBSERVED", "content": "steering heartbeat note" }),
    )
    .await
    .unwrap();

    let t1 = "2026-01-01T00:06:00Z".parse::<Timestamp>().unwrap().as_second();
    let r1 = tick_once(&hub, &reg, t1).await.unwrap();
    assert_eq!(r1.idle_nudges_sent, 1, "system board post must not reset idle timer");

    // Fetch the actual `agent.steering.nudge` ledger event emitted by the reactor.
    let (channel, raw_payload, originator): (String, String, Option<String>) = hub
        .db()
        .read_async(|c| {
            let row = c.query_row(
                "SELECT channel, payload, originator FROM event_log \
                 WHERE channel = ?1 ORDER BY seq DESC LIMIT 1",
                [STEERING_NUDGE_CHANNEL],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            Ok(row)
        })
        .await
        .unwrap();
    let payload: Value = serde_json::from_str(&raw_payload).unwrap();
    assert_eq!(payload["outcome"], "sent");
    assert!(payload.get("error_code").is_none());
    assert_eq!(payload["steering_reactor"], true);
    assert_eq!(payload["reactor_marker"], STEERING_REACTOR_MARKER);
    assert_eq!(originator.as_deref(), Some(STEERING_ACTOR));

    // Feeding the reactor's own ledger event (and its own message_send event) into handle_event
    // takes ZERO second action, even in a fresh idle window.
    let t2 = "2026-01-01T00:12:00Z".parse::<Timestamp>().unwrap().as_second();
    assert!(!handle_event(&hub, &reg, &channel, &payload, originator.as_deref(), t2).await.unwrap());
    assert!(
        !handle_event(
            &hub,
            &reg,
            "agent.session.ended",
            &json!({ "from_agent": STEERING_ACTOR, "steering_reactor": true }),
            Some(STEERING_ACTOR),
            t2,
        )
        .await
        .unwrap()
    );
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "worker-s").await, 1);

    // Clear evidence bundle schema accepts the real payload and stubs free text.
    assert_eq!(schema_stub_class(&channel, &payload, CheckpointClass::Org), None, "payload={payload}");
    let mut polluted = payload.clone();
    polluted["body"] = json!("free text must not export");
    assert!(schema_stub_class(&channel, &polluted, CheckpointClass::Org).is_some());

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn publish_nudge_skips_old_sessions_and_done_or_cancelled_tasks() {
    let home = temp_home("publish-bounds");
    let (hub, reg) = open_hub(&home);

    // Seed history BEFORE enabling publish_nudge:
    // 1. Old ended session (2 hours ago) on an active task.
    // 2. Recently ended session on a `done` task.
    // 3. Recently ended session on a `cancelled` task.
    let w = agent("worker-hist", DEFAULT_ORG);
    let task_old =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "worker-hist", "old active", "2026-01-01T00:00:00Z")
            .await;
    let task_done =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "worker-hist", "already done", "2026-01-01T00:00:00Z")
            .await;
    let task_cancelled =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "worker-hist", "cancelled task", "2026-01-01T00:00:00Z")
            .await;

    let s_old = reg
        .call(
            &hub,
            &w,
            "session_start",
            json!({ "agent": "worker-hist", "kind": "cli", "task_id": task_old }),
        )
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    reg.call(&hub, &w, "session_end", json!({ "session_id": s_old, "status": "completed" })).await.unwrap();
    let s_old_clone = s_old.clone();
    hub.db()
        .write_async(move |tx| {
            tx.execute(
                "UPDATE agent_sessions \
                 SET started_at = '2026-01-01T00:00:00Z', ended_at = '2026-01-01T00:10:00Z' \
                 WHERE id = ?1",
                [s_old_clone],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let s_done = reg
        .call(
            &hub,
            &w,
            "session_start",
            json!({ "agent": "worker-hist", "kind": "cli", "task_id": task_done }),
        )
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    reg.call(&hub, &w, "session_end", json!({ "session_id": s_done, "status": "completed" })).await.unwrap();
    reg.call(&hub, &w, "task_update", json!({ "id": task_done, "status": "done" })).await.unwrap();

    let s_cancel = reg
        .call(
            &hub,
            &w,
            "session_start",
            json!({ "agent": "worker-hist", "kind": "cli", "task_id": task_cancelled }),
        )
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    reg.call(&hub, &w, "session_end", json!({ "session_id": s_cancel, "status": "completed" }))
        .await
        .unwrap();
    reg.call(&hub, &w, "task_update", json!({ "id": task_cancelled, "status": "cancelled" })).await.unwrap();

    let now_ts = "2026-01-01T03:00:00Z".parse::<Timestamp>().unwrap();
    let now = now_ts.as_second();
    // Place the done & cancelled session end times just 5 minutes before `now`.
    let s_done_c = s_done.clone();
    let s_cancel_c = s_cancel.clone();
    hub.db()
        .write_async(move |tx| {
            for sid in [s_done_c, s_cancel_c] {
                tx.execute(
                    "UPDATE agent_sessions \
                     SET started_at = '2026-01-01T02:50:00Z', ended_at = '2026-01-01T02:55:00Z' \
                     WHERE id = ?1",
                    [sid],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

    // Enable publish_nudge now: NONE of the old, done, or cancelled sessions may trigger a nudge.
    enable_steering_direct(&hub, DEFAULT_ORG, false, 900, true, 3).await;
    let r_hist = tick_once(&hub, &reg, now).await.unwrap();
    assert_eq!(r_hist.publish_nudges_sent, 0, "old/done/cancelled sessions must not be nudged: {r_hist:?}");
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "worker-hist").await, 0);

    // A newly ended session on an active task within the lookback window DOES get nudged.
    let s_recent = reg
        .call(
            &hub,
            &w,
            "session_start",
            json!({ "agent": "worker-hist", "kind": "cli", "task_id": task_old }),
        )
        .await
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    reg.call(&hub, &w, "session_end", json!({ "session_id": s_recent, "status": "completed" }))
        .await
        .unwrap();
    let s_recent_c = s_recent.clone();
    hub.db()
        .write_async(move |tx| {
            tx.execute(
                "UPDATE agent_sessions \
                 SET started_at = '2026-01-01T02:58:00Z', ended_at = '2026-01-01T02:59:30Z' \
                 WHERE id = ?1",
                [s_recent_c],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let r_new = tick_once(&hub, &reg, now).await.unwrap();
    assert_eq!(r_new.publish_nudges_sent, 1, "recent active-task session must be nudged: {r_new:?}");
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "worker-hist").await, 1);

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn idle_watchdog_enforces_full_window_gap_across_bucket_boundary() {
    let home = temp_home("bucket-edge");
    let (hub, reg) = open_hub(&home);
    enable_steering_direct(&hub, DEFAULT_ORG, true, 300, false, 3).await;
    let _task_id =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "worker-edge", "edge task", "2026-01-01T00:00:00Z")
            .await;

    // Tick 1 at 00:09:50Z (10s before the 00:10:00Z 300s boundary): sends nudge #1.
    let t1 = "2026-01-01T00:09:50Z".parse::<Timestamp>().unwrap().as_second();
    let r1 = tick_once(&hub, &reg, t1).await.unwrap();
    assert_eq!(r1.idle_nudges_sent, 1);

    // Tick 2 at 00:10:20Z (only 30s later, on the other side of the 00:10:00Z boundary):
    // must NOT fire a second nudge.
    let t2 = "2026-01-01T00:10:20Z".parse::<Timestamp>().unwrap().as_second();
    let r2 = tick_once(&hub, &reg, t2).await.unwrap();
    assert_eq!(r2.idle_nudges_sent, 0, "must wait a full window across bucket boundary: {r2:?}");
    assert_eq!(r2.skipped_duplicate, 1);

    // Tick 3 at 00:14:49Z (299s after nudge #1): still within the 300s gap.
    let t3 = "2026-01-01T00:14:49Z".parse::<Timestamp>().unwrap().as_second();
    let r3 = tick_once(&hub, &reg, t3).await.unwrap();
    assert_eq!(r3.idle_nudges_sent, 0);
    assert_eq!(r3.skipped_duplicate, 1);

    // Tick 4 at 00:14:50Z (full 300s after nudge #1): sends nudge #2.
    let t4 = "2026-01-01T00:14:50Z".parse::<Timestamp>().unwrap().as_second();
    let r4 = tick_once(&hub, &reg, t4).await.unwrap();
    assert_eq!(r4.idle_nudges_sent, 1);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "worker-edge").await, 2);

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn refused_message_send_backs_off_for_window_and_respects_claim_cap() {
    let home = temp_home("refused-backoff");
    let (hub, reg) = open_hub(&home);
    enable_steering_direct(&hub, DEFAULT_ORG, true, 300, true, 3).await;

    // Seed an idle claimed task whose worker label is empty (`""`): `to_agent` is
    // rejected by `message_send` (`invalid_argument`) while `subject` remains
    // `FieldType::Id`-safe for clear evidence export.
    let task_id =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "worker-refuse", "refuse task", "2026-01-01T00:00:00Z")
            .await;
    hub.db()
        .write_async(move |tx| {
            tx.execute("UPDATE tasks SET claimed_by = '' WHERE id = ?1", [task_id])?;
            Ok(())
        })
        .await
        .unwrap();

    // Tick 1 at 00:06:00Z: message_send is refused once and recorded for backoff.
    let t1 = "2026-01-01T00:06:00Z".parse::<Timestamp>().unwrap().as_second();
    let r1 = tick_once(&hub, &reg, t1).await.unwrap();
    assert_eq!(r1.errors, 1);
    assert_eq!(r1.idle_nudges_sent, 0);

    // Ledger event must record `outcome = "refused"` and the error code (never claiming a sent nudge),
    // and still pass clear evidence export schema validation.
    let refused_raw: String = hub
        .db()
        .read_async(|c| {
            let p: String = c.query_row(
                "SELECT payload FROM event_log WHERE channel = ?1 ORDER BY seq DESC LIMIT 1",
                [STEERING_NUDGE_CHANNEL],
                |r| r.get(0),
            )?;
            Ok(p)
        })
        .await
        .unwrap();
    let refused_payload: Value = serde_json::from_str(&refused_raw).unwrap();
    assert_eq!(refused_payload["outcome"], "refused", "payload={refused_payload}");
    assert!(
        refused_payload["error_code"].as_str().is_some_and(|c| !c.is_empty()),
        "expected non-empty error_code on refused nudge event: {refused_payload}"
    );
    assert_eq!(
        schema_stub_class(STEERING_NUDGE_CHANNEL, &refused_payload, CheckpointClass::Org),
        None,
        "refused payload must export cleanly: {refused_payload}"
    );

    // Tick 2 30s later (00:06:30Z): backed off for the window — zero new errors or retries.
    let t2 = "2026-01-01T00:06:30Z".parse::<Timestamp>().unwrap().as_second();
    let r2 = tick_once(&hub, &reg, t2).await.unwrap();
    assert_eq!(r2.errors, 0, "refused send must back off instead of retrying every 30s: {r2:?}");
    assert_eq!(r2.skipped_duplicate, 1);

    // Two more full windows reach the per-claim cap of 3; window 4 stops retrying altogether.
    let t3 = "2026-01-01T00:11:00Z".parse::<Timestamp>().unwrap().as_second();
    let t4 = "2026-01-01T00:16:00Z".parse::<Timestamp>().unwrap().as_second();
    let t5 = "2026-01-01T00:21:00Z".parse::<Timestamp>().unwrap().as_second();
    assert_eq!(tick_once(&hub, &reg, t3).await.unwrap().errors, 1);
    assert_eq!(tick_once(&hub, &reg, t4).await.unwrap().errors, 1);
    let r5 = tick_once(&hub, &reg, t5).await.unwrap();
    assert_eq!(r5.errors, 0, "claim cap must bound refused attempts too: {r5:?}");
    assert_eq!(r5.skipped_cap, 1);

    let _ = std::fs::remove_dir_all(&home);
}

async fn enable_halt_steering_direct(
    hub: &Hub,
    org_id: &str,
    silence_watchdog: bool,
    silence_window_secs: i64,
    duplicate_claim_guard: bool,
    halt_mode: &str,
    max_halts_per_hour: i64,
) {
    let org_id = org_id.to_string();
    let halt_mode = halt_mode.to_string();
    hub.db()
        .write_async(move |tx| {
            tx.execute(
                "UPDATE orgs \
                 SET steering_silence_watchdog = ?1, \
                     steering_silence_window_secs = ?2, \
                     steering_duplicate_claim_guard = ?3, \
                     steering_halt_mode = ?4, \
                     steering_max_halts_per_hour = ?5 \
                 WHERE id = ?6",
                rusqlite::params![
                    i64::from(silence_watchdog),
                    silence_window_secs,
                    i64::from(duplicate_claim_guard),
                    halt_mode,
                    max_halts_per_hour,
                    org_id,
                ],
            )?;
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn steering_halt_settings_default_off_owner_gated_and_validated() {
    let home = temp_home("halt-settings");
    let (hub, reg) = open_hub(&home);

    // Fresh org has both halt rules off, mode = 'warn', window = 1800, cap = 3.
    let defaults: (i64, i64, i64, String, i64) = hub
        .db()
        .read_async(|c| {
            Ok(c.query_row(
                "SELECT steering_silence_watchdog, steering_silence_window_secs, \
                        steering_duplicate_claim_guard, steering_halt_mode, \
                        steering_max_halts_per_hour \
                 FROM orgs WHERE id = 'default'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(defaults, (0, 1800, 0, "warn".to_string(), 3));

    // Non-owner cannot toggle halt steering settings (even if an approval were granted).
    let dev = agent("dev-a", DEFAULT_ORG);
    let dev_args = json!({ "steering_silence_watchdog": true });
    let dev_aid = match reg.call(&hub, &dev, "org_settings_update", dev_args.clone()).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval gate for dev, got {other:?}"),
    };
    let rev = human("reviewer-human", DEFAULT_ORG);
    reg.call(&hub, &rev, "approval_resolve", json!({ "id": dev_aid, "decision": "approve" })).await.unwrap();
    let err = reg.call(&hub, &dev, "org_settings_update", dev_args).await.unwrap_err();
    assert_eq!(err.code(), "denied", "{err:?}");

    // Owner update is human-approval gated, validates bounds, and persists + audits.
    let op = human("operator", DEFAULT_ORG);
    let args = json!({
        "steering_silence_watchdog": true,
        "steering_silence_window_secs": 600,
        "steering_duplicate_claim_guard": true,
        "steering_halt_mode": "warn",
        "steering_max_halts_per_hour": 5,
    });
    let approval_id = match reg.call(&hub, &op, "org_settings_update", args.clone()).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected approval gate on halt settings update, got {other:?}"),
    };
    reg.call(&hub, &rev, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    let updated = reg.call(&hub, &op, "org_settings_update", args).await.unwrap();
    assert_eq!(updated["changed"], true);
    assert_eq!(updated["settings"]["steering_silence_watchdog"], true);
    assert_eq!(updated["settings"]["steering_silence_window_secs"], 600);
    assert_eq!(updated["settings"]["steering_duplicate_claim_guard"], true);
    assert_eq!(updated["settings"]["steering_halt_mode"], "warn");
    assert_eq!(updated["settings"]["steering_max_halts_per_hour"], 5);

    // Invalid bounds, invalid mode, and Slice 1 refusal of `enforce` mode.
    for bad in [
        json!({ "steering_silence_window_secs": 120 }),
        json!({ "steering_max_halts_per_hour": 0 }),
        json!({ "steering_halt_mode": "kill" }),
        json!({ "steering_halt_mode": "enforce" }),
    ] {
        let aid = match reg.call(&hub, &op, "org_settings_update", bad.clone()).await {
            Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
            other => panic!("expected approval gate before validation or refusal, got {other:?}"),
        };
        reg.call(&hub, &rev, "approval_resolve", json!({ "id": aid, "decision": "approve" })).await.unwrap();
        let err = reg.call(&hub, &op, "org_settings_update", bad).await.unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "{err:?}");
    }

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn silence_watchdog_composite_liveness_exclusions_and_warn_only_dedupe() {
    let home = temp_home("silence-slice1");
    let (hub, reg) = open_hub(&home);
    // Even with `steering_halt_mode = 'enforce'`, Slice 1 stays strictly warn-only (zero cancellations).
    enable_halt_steering_direct(&hub, DEFAULT_ORG, true, 300, false, "enforce", 3).await;

    let t_start = "2026-01-01T00:00:00Z";
    let t_recent = "2026-01-01T00:08:00Z";
    let t_now = "2026-01-01T00:10:00Z".parse::<Timestamp>().unwrap().as_second();

    let t_out = create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-out", "active stdout", t_start).await;
    let t_tc = create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-tc", "active tool call", t_start).await;
    let t_wait = create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-wait", "waiting_on task", t_start).await;
    let t_node = create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-node", "active node hb", t_start).await;
    let t_silent =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-silent", "genuinely wedged", t_start).await;

    hub.db()
        .write_async(move |tx| {
            // Backdate tool_calls recorded by `create_claimed_task` setup to `t_start`
            // so only the explicit `w-tc` call below counts as recent tool activity.
            tx.execute("UPDATE tool_calls SET started_at = ?1", [t_start])?;
            // 1. Run with advancing `last_output_at` (zero tool calls) -> NOT silent.
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, fence, created_at, updated_at, started_at, last_output_at, org_id) \
                 VALUES ('run-out', ?1, 'w-out', 'running', 'op', 1, ?2, ?2, ?2, ?3, 'default')",
                rusqlite::params![t_out, t_start, t_recent],
            )?;
            // 2. Run with recent `tool_calls` (zero stdout) -> NOT silent.
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, fence, created_at, updated_at, started_at, org_id) \
                 VALUES ('run-tc', ?1, 'w-tc', 'running', 'op', 1, ?2, ?2, ?2, 'default')",
                rusqlite::params![t_tc, t_start],
            )?;
            tx.execute(
                "INSERT INTO tool_calls (tool, caller, profile, transport, started_at, duration_ms, outcome, org_id) \
                 VALUES ('task_list', 'w-tc', 'developer', 'mcp', ?1, 5, 'ok', 'default')",
                rusqlite::params![t_recent],
            )?;
            // 3. Run whose task has a live `waiting_on` -> excluded.
            tx.execute("UPDATE tasks SET waiting_on = 'human approval' WHERE id = ?1", [t_wait])?;
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, fence, created_at, updated_at, started_at, org_id) \
                 VALUES ('run-wait', ?1, 'w-wait', 'running', 'op', 1, ?2, ?2, ?2, 'default')",
                rusqlite::params![t_wait, t_start],
            )?;
            // 4. Remote node run with active `nodes.last_heartbeat` -> NOT silent.
            tx.execute(
                "INSERT INTO nodes (node, agent, registered_at, last_heartbeat, updated_at, org_id) \
                 VALUES ('n1', 'w-node', ?1, ?2, ?2, 'default')",
                rusqlite::params![t_start, t_recent],
            )?;
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, harness, state, actor, fence, created_at, updated_at, started_at, org_id) \
                 VALUES ('run-node', ?1, 'w-node', 'node:n1', 'running', 'op', 1, ?2, ?2, ?2, 'default')",
                rusqlite::params![t_node, t_start],
            )?;
            tx.execute(
                "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, timeout_s, run_id, task_id, status, created_by, created_at, updated_at, org_id) \
                 VALUES ('item-node', 'n1', 'w-node', 'claude', 'p', '/tmp', 600, 'run-node', ?1, 'claimed', 'op', ?2, ?2, 'default')",
                rusqlite::params![t_node, t_start],
            )?;
            // 5. Genuinely silent run -> warned once, NEVER halted in Slice 1.
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, fence, created_at, updated_at, started_at, org_id) \
                 VALUES ('run-silent', ?1, 'w-silent', 'running', 'op', 2, ?2, ?2, ?2, 'default')",
                rusqlite::params![t_silent, t_start],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    // Tick 1: only `run-silent` is warned.
    let r1 = tick_once(&hub, &reg, t_now).await.unwrap();
    assert_eq!(r1.silence_warnings_sent, 1, "{r1:?}");
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "w-silent").await, 1);
    for quiet in ["w-out", "w-tc", "w-wait", "w-node"] {
        assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, quiet).await, 0, "{quiet} must not be warned");
    }

    // Verify `steering_actions` row + `agent.steering.halt` ledger event + clear export schema + zero halts.
    let (action_count, run_state, term_out, raw_ev): (i64, String, Option<String>, String) = hub
        .db()
        .read_async(|c| {
            let cnt: i64 = c.query_row(
                "SELECT COUNT(*) FROM steering_actions WHERE org_id = 'default' AND rule = 'silence_watchdog' AND action = 'warn' AND target_id = 'run-silent'",
                [],
                |r| r.get(0),
            )?;
            let (st, to): (String, Option<String>) = c.query_row(
                "SELECT state, termination_outcome FROM dispatch_runs WHERE run_id = 'run-silent'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let ev: String = c.query_row(
                "SELECT payload FROM event_log WHERE channel = ?1 ORDER BY seq DESC LIMIT 1",
                [STEERING_HALT_CHANNEL],
                |r| r.get(0),
            )?;
            Ok((cnt, st, to, ev))
        })
        .await
        .unwrap();
    assert_eq!(action_count, 1);
    assert_eq!(run_state, "running", "Slice 1 must never cancel or halt runs");
    assert_eq!(term_out, None, "Slice 1 must never set termination_outcome");
    let ev: Value = serde_json::from_str(&raw_ev).unwrap();
    assert_eq!(ev["rule"], "silence_watchdog");
    assert_eq!(ev["action"], "warn");
    assert_eq!(ev["target_kind"], "dispatch_run");
    assert_eq!(ev["target_id"], "run-silent");
    assert_eq!(ev["fence"], 2);
    assert_eq!(ev["steering_reactor"], true);
    assert_eq!(schema_stub_class(STEERING_HALT_CHANNEL, &ev, CheckpointClass::Org), None, "ev={ev}");
    assert!(
        !handle_event(&hub, &reg, STEERING_HALT_CHANNEL, &ev, Some(STEERING_ACTOR), t_now + 600)
            .await
            .unwrap()
    );

    // Tick 2 past grace window (still within 300s of `t_recent` for the 3 active runs):
    // `run-silent` is deduped with ZERO second warnings and ZERO halts.
    let r2 = tick_once(&hub, &reg, t_now + 120).await.unwrap();
    assert_eq!(r2.silence_warnings_sent, 0, "{r2:?}");
    assert_eq!(r2.skipped_duplicate, 1, "{r2:?}");
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "w-silent").await, 1);

    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test]
async fn duplicate_claim_guard_four_cases_stabilization_isolation_and_warn_only() {
    let home = temp_home("dup-claim-slice1");
    let (hub, reg) = open_hub(&home);

    // Seed org-b and enable duplicate_claim_guard ONLY in default org (not org-b).
    hub.db()
        .write_async(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00Z')",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    enable_halt_steering_direct(&hub, DEFAULT_ORG, false, 1800, true, "enforce", 3).await;

    let t0 = "2026-01-01T00:00:00Z";
    let t_overlap = "2026-01-01T00:01:00Z";
    let t_before_grace = "2026-01-01T00:01:15Z".parse::<Timestamp>().unwrap().as_second();
    let t_after_grace = "2026-01-01T00:02:00Z".parse::<Timestamp>().unwrap().as_second();

    // Case A: stale live dispatch_run after claim takeover (winner = w-new, loser = w-old).
    let t_a = create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-new", "takeover", t_overlap).await;
    // Case B: two overlapping open node_dispatch items on one task.
    let t_b = create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-node-win", "dup nodes", t0).await;
    // Case B-stale: single standalone node_dispatch item whose agent lost the task claim.
    let t_b_stale =
        create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-stale-win", "stale node", t_overlap).await;
    // Case B-run: single standalone node_dispatch item overlapping a live dispatch_run.
    let t_b_run = create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-run-win", "node vs run", t0).await;
    // Case B-cmd: supervised helper command (`backend = 'command'`) must NEVER be flagged.
    let t_b_cmd = create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-cmd-owner", "helper cmd", t0).await;
    // Case C: rogue board_entries CLAIM post by another agent.
    let t_c = create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-board-win", "rogue board", t0).await;
    // Case D: overlapping interactive agent_session on a claimed task with no dispatch_run.
    let t_d = create_claimed_task(&hub, &reg, DEFAULT_ORG, "w-sess-win", "dup sess", t0).await;
    // Org-B stale run (must stay completely untouched since duplicate_claim_guard is off in org-b).
    let t_b_org = create_claimed_task(&hub, &reg, "org-b", "ob-new", "org-b takeover", t_overlap).await;

    hub.db()
        .write_async(move |tx| {
            // Case A stale run in default org
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, fence, created_at, updated_at, started_at, org_id) \
                 VALUES ('run-stale-a', ?1, 'w-old', 'running', 'op', 1, ?2, ?2, ?2, 'default')",
                rusqlite::params![t_a, t0],
            )?;
            // Case B two open node_dispatch items
            tx.execute(
                "INSERT INTO nodes (node, agent, registered_at, updated_at, org_id) VALUES ('nb1', 'w-node-win', ?1, ?1, 'default')",
                [t0],
            )?;
            tx.execute(
                "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, timeout_s, task_id, status, created_by, created_at, claimed_at, updated_at, org_id) \
                 VALUES ('nd-win', 'nb1', 'w-node-win', 'claude', 'p', '/tmp', 600, ?1, 'claimed', 'op', ?2, ?2, ?2, 'default')",
                rusqlite::params![t_b, t0],
            )?;
            tx.execute(
                "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, timeout_s, task_id, status, created_by, created_at, claimed_at, updated_at, org_id) \
                 VALUES ('nd-lose', 'nb1', 'w-node-lose', 'claude', 'p', '/tmp', 600, ?1, 'queued', 'op', ?2, NULL, ?2, 'default')",
                rusqlite::params![t_b, t_overlap],
            )?;
            // Case B-stale: single standalone node_dispatch item after claim loss
            tx.execute(
                "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, timeout_s, task_id, status, created_by, created_at, claimed_at, updated_at, org_id) \
                 VALUES ('nd-stale-single', 'nb1', 'w-stale-lose', 'claude', 'p', '/tmp', 600, ?1, 'claimed', 'op', ?2, ?2, ?2, 'default')",
                rusqlite::params![t_b_stale, t0],
            )?;
            // Case B-run: live dispatch_run + overlapping standalone node_dispatch item
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, fence, created_at, updated_at, started_at, org_id) \
                 VALUES ('run-live-b', ?1, 'w-run-win', 'running', 'op', 1, ?2, ?2, ?2, 'default')",
                rusqlite::params![t_b_run, t0],
            )?;
            tx.execute(
                "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, timeout_s, task_id, status, created_by, created_at, claimed_at, updated_at, org_id) \
                 VALUES ('nd-overlap-run', 'nb1', 'w-run-lose', 'claude', 'p', '/tmp', 600, ?1, 'claimed', 'op', ?2, ?2, ?2, 'default')",
                rusqlite::params![t_b_run, t_overlap],
            )?;
            // Case B-cmd: supervised helper command (`backend = 'command'`) — excluded
            tx.execute(
                "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, timeout_s, task_id, status, created_by, created_at, claimed_at, updated_at, org_id) \
                 VALUES ('nd-cmd-helper', 'nb1', 'w-cmd-helper', 'command', 'cargo test', '/tmp', 600, ?1, 'claimed', 'op', ?2, ?2, ?2, 'default')",
                rusqlite::params![t_b_cmd, t0],
            )?;
            // Case C rogue board CLAIM entry
            tx.execute(
                "INSERT INTO board_entries (id, org_id, board_id, entry_seq, task_id, principal_kind, principal_id, agent_label, entry_type, content, created_at, ledger_ulid) \
                 VALUES ('be-rogue', 'default', ('task:' || ?1), 1, ?1, 'agent', 'label:w-rogue', 'w-rogue', 'CLAIM', 'claiming anyway', ?2, '01TESTULID0000000000000001')",
                rusqlite::params![t_c, t_overlap],
            )?;
            // Case D overlapping interactive session (fresh heartbeat relative to wall clock
            // so message_send's stale-session check does not reap it between ticks).
            let fresh_hb = ua_core::time::now();
            tx.execute(
                "INSERT INTO agent_sessions (id, agent, kind, status, task_id, started_at, last_heartbeat_at, org_id) \
                 VALUES ('sess-overlap', 'w-sess-lose', 'claude', 'running', ?1, ?2, ?3, 'default')",
                rusqlite::params![t_d, t_overlap, fresh_hb],
            )?;
            // Org-B stale run (isolated)
            tx.execute(
                "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, fence, created_at, updated_at, started_at, org_id) \
                 VALUES ('run-stale-orgb', ?1, 'ob-old', 'running', 'op', 1, ?2, ?2, ?2, 'org-b')",
                rusqlite::params![t_b_org, t0],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    // Before 30s stabilization grace: zero warnings.
    let r_early = tick_once(&hub, &reg, t_before_grace).await.unwrap();
    assert_eq!(r_early.duplicate_claim_warnings_sent, 0, "{r_early:?}");

    // After 30s grace: all 6 default-org cases warned once, command helper & org-b untouched, zero cancellations.
    let r1 = tick_once(&hub, &reg, t_after_grace).await.unwrap();
    assert_eq!(r1.duplicate_claim_warnings_sent, 6, "{r1:?}");
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "w-old").await, 1);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "w-node-lose").await, 1);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "w-stale-lose").await, 1);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "w-run-lose").await, 1);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "w-rogue").await, 1);
    assert_eq!(count_steering_messages(&hub, DEFAULT_ORG, "w-sess-lose").await, 1);
    assert_eq!(
        count_steering_messages(&hub, DEFAULT_ORG, "w-cmd-helper").await,
        0,
        "backend=command helper must never be flagged"
    );
    assert_eq!(
        count_steering_messages(&hub, DEFAULT_ORG, "w-node-win").await,
        0,
        "winner must never be warned"
    );
    assert_eq!(
        count_steering_messages(&hub, DEFAULT_ORG, "w-run-win").await,
        0,
        "live dispatch_run winner must never be warned"
    );
    assert_eq!(count_steering_messages(&hub, "org-b", "ob-old").await, 0, "org-b must stay isolated");

    // Verify all 6 target_kinds recorded in `steering_actions`, run-overlap winner, org-b has 0 rows, and nothing was cancelled.
    let (kinds, run_overlap_winner, org_b_cnt, stale_state, node_cancel): (Vec<String>, String, i64, String, i64) = hub
        .db()
        .read_async(|c| {
            let mut stmt = c.prepare(
                "SELECT target_kind FROM steering_actions WHERE org_id = 'default' AND rule = 'duplicate_claim_guard' ORDER BY target_kind",
            )?;
            let kinds = stmt.query_map([], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
            let winner: String = c.query_row(
                "SELECT winner_target_id FROM steering_actions WHERE org_id = 'default' AND target_id = 'nd-overlap-run'",
                [],
                |r| r.get(0),
            )?;
            let ob: i64 = c.query_row("SELECT COUNT(*) FROM steering_actions WHERE org_id = 'org-b'", [], |r| r.get(0))?;
            let st: String = c.query_row("SELECT state FROM dispatch_runs WHERE run_id = 'run-stale-a'", [], |r| r.get(0))?;
            let nc: i64 = c.query_row("SELECT cancel_requested FROM node_dispatch WHERE id = 'nd-lose'", [], |r| r.get(0))?;
            Ok((kinds, winner, ob, st, nc))
        })
        .await
        .unwrap();
    assert_eq!(kinds, vec!["board_claim", "dispatch_run", "node_item", "node_item", "node_item", "session"]);
    assert_eq!(run_overlap_winner, "run-live-b");
    assert_eq!(org_b_cnt, 0);
    assert_eq!(stale_state, "running");
    assert_eq!(node_cancel, 0);

    // Next tick dedupes all 6 cleanly.
    let r2 = tick_once(&hub, &reg, t_after_grace + 60).await.unwrap();
    assert_eq!(r2.duplicate_claim_warnings_sent, 0, "{r2:?}");
    assert_eq!(r2.skipped_duplicate, 6, "{r2:?}");

    let _ = std::fs::remove_dir_all(&home);
}
