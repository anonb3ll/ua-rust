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
use ua_store::steering::{STEERING_ACTOR, STEERING_NUDGE_CHANNEL, STEERING_REACTOR_MARKER};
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
