//! Repeatable work bounds for the hot reads the mixed-workload baseline
//! measures (`docs/evals/mixed-workload-baseline.md`): the task queue list,
//! the dispatch poll and the live stream's per-event visibility check.
//!
//! Wall-clock time is never a CI gate. SQLite VM instructions are: for one
//! SQLite build and one dataset they are the same on every run. Each test
//! counts the instructions a hot read takes, adds rows the read has no reason
//! to visit (another organization's, closed tasks, other agents' mail) and
//! asserts the count barely moves, which holds only while an index bounds the
//! read by its own rows. A control read that does walk the added rows proves
//! the counter sees them, so a missing counter cannot pass the test.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaResult};
use ua_store::Db;
use ua_tools::families::events::EventReader;
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";

fn agent(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

/// A file-backed hub (reads go to the reader pool, as in a served hub) with
/// a second organization. No tool creates an organization yet.
fn file_hub(dir: &Path) -> Hub {
    let mut cfg = Config::for_home(dir);
    cfg.db_path = Some(dir.join("hub.db"));
    let hub = Hub::open(cfg).unwrap();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [ORG_B],
            )?;
            Ok(())
        })
        .unwrap();
    hub
}

/// Put one VM-instruction counter on every pooled reader by holding them all
/// at once: each nested `read_mut` takes another idle reader. Sequential reads
/// after this land on a counted reader; the writer is never counted.
fn count_on_readers(db: &Db, left: usize, ops: &Arc<AtomicU64>) -> UaResult<()> {
    if left == 0 {
        return Ok(());
    }
    db.read_mut(|c| {
        let counter = Arc::clone(ops);
        c.progress_handler(
            1,
            Some(move || {
                counter.fetch_add(1, Ordering::Relaxed);
                false
            }),
        )?;
        count_on_readers(db, left - 1, ops)
    })
}

async fn install_counters(hub: &Hub) -> Arc<AtomicU64> {
    let ops = Arc::new(AtomicU64::new(0));
    let (db, counter) = (hub.db().clone(), ops.clone());
    tokio::task::spawn_blocking(move || count_on_readers(&db, ua_store::db::READERS, &counter))
        .await
        .unwrap()
        .unwrap();
    ops
}

async fn ok(reg: &Registry, hub: &Hub, who: &Caller, tool: &str, args: Value) -> Value {
    reg.call(hub, who, tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool} {args}: {e}"))
}

/// The VM instructions one registry call takes on the readers, and its result.
async fn work(
    ops: &AtomicU64,
    reg: &Registry,
    hub: &Hub,
    who: &Caller,
    tool: &str,
    args: &Value,
) -> (u64, Value) {
    let before = ops.load(Ordering::Relaxed);
    let out = ok(reg, hub, who, tool, args.clone()).await;
    (ops.load(Ordering::Relaxed) - before, out)
}

async fn add_task(reg: &Registry, hub: &Hub, who: &Caller, i: usize, lane: &str) -> i64 {
    let priority = ["high", "med", "low"][i % 3];
    let args = json!({ "title": format!("queue task {i}"), "priority": priority, "lane": lane });
    let out = ok(reg, hub, who, "task_add", args).await;
    out["id"].as_i64().expect("task id")
}

fn rows(out: &Value) -> &Vec<Value> {
    out["tasks"].as_array().expect("tasks array")
}

#[tokio::test]
async fn queue_list_and_dispatch_poll_skip_other_organizations_and_closed_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let hub = file_hub(dir.path());
    let reg = builtin_registry();
    let a = agent("builder-1", DEFAULT_ORG);
    let b = agent("builder-b", ORG_B);

    let mut mine = Vec::new();
    for i in 0..30 {
        let lane = if i % 3 == 0 { "dispatch-ready" } else { "default" };
        mine.push(add_task(&reg, &hub, &a, i, lane).await);
    }
    let ops = install_counters(&hub).await;
    let queue = json!({ "status": "open", "limit": 20, "fields": "compact" });
    let poll = json!({ "lane": "dispatch-ready", "status": "open", "limit": 5, "fields": "compact" });
    let control = json!({ "status": "all", "limit": 20, "fields": "compact" });

    // Warm every reader first: a connection's first read pays one-time costs
    // (schema load, statement preparation) that would inflate the baselines
    // and let a real regression hide under them.
    for _ in 0..ua_store::db::READERS {
        for args in [&queue, &poll, &control] {
            ok(&reg, &hub, &a, "task_list", args.clone()).await;
        }
    }

    let (queue_before, out) = work(&ops, &reg, &hub, &a, "task_list", &queue).await;
    assert_eq!(rows(&out).len(), 20);
    let (poll_before, _) = work(&ops, &reg, &hub, &a, "task_list", &poll).await;
    let (control_before, _) = work(&ops, &reg, &hub, &a, "task_list", &control).await;
    assert!(queue_before > 0 && poll_before > 0, "the reader counter saw no work");

    // Rows the queue and the poll must not visit: another organization's open
    // tasks on both lanes, and this organization's closed tasks.
    const NOISE: u64 = 400;
    for i in 0..(NOISE as usize / 2) {
        let lane = if i % 2 == 0 { "dispatch-ready" } else { "default" };
        add_task(&reg, &hub, &b, 1000 + i, lane).await;
        let id = add_task(&reg, &hub, &a, 2000 + i, lane).await;
        ok(&reg, &hub, &a, "task_update", json!({ "id": id, "status": "done" })).await;
    }

    let (queue_after, out) = work(&ops, &reg, &hub, &a, "task_list", &queue).await;
    let listed = rows(&out);
    assert_eq!(listed.len(), 20);
    for t in listed {
        let id = t["id"].as_i64().unwrap();
        assert!(mine.contains(&id), "the queue listed task {id}, which is not this organization's open task");
        assert_eq!(t["status"], "open");
    }
    let (poll_after, out) = work(&ops, &reg, &hub, &a, "task_list", &poll).await;
    let polled = rows(&out);
    assert_eq!(polled.len(), 5);
    for t in polled {
        assert!(mine.contains(&t["id"].as_i64().unwrap()));
        assert_eq!(t["lane"], "dispatch-ready");
        assert_eq!(t["status"], "open");
    }
    let (control_after, _) = work(&ops, &reg, &hub, &a, "task_list", &control).await;

    // The control walks this organization's closed tasks: at least one
    // instruction per added row, or the counter is not on the reader used.
    assert!(
        control_after >= control_before + NOISE / 2,
        "control read grew {control_before} -> {control_after}; the counter does not see the reads"
    );
    // The queue and the poll stay bounded by this organization's open tasks:
    // well under one instruction per added row (a scan costs several).
    assert!(
        queue_after < queue_before + NOISE / 2,
        "task queue list work grew {queue_before} -> {queue_after} VM instructions with {NOISE} rows it should \
         not visit: check its index use (idx_tasks_org_status)"
    );
    assert!(
        poll_after < poll_before + NOISE / 2,
        "dispatch poll work grew {poll_before} -> {poll_after} VM instructions with {NOISE} rows it should not \
         visit: check its index use"
    );
}

fn last_message_seq(hub: &Hub) -> i64 {
    hub.db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT MAX(seq) FROM event_log WHERE channel GLOB 'agent.message.*' AND org_id = ?1",
                [DEFAULT_ORG],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

/// The VM instructions of the stream's visibility check for one event, and
/// its verdict.
fn visibility_work(hub: &Hub, who: &Caller, seq: i64) -> (u64, bool) {
    let reader = EventReader::new(hub.cfg(), who);
    hub.db()
        .read_mut(|c| {
            let ops = Arc::new(AtomicU64::new(0));
            let counter = ops.clone();
            c.progress_handler(
                1,
                Some(move || {
                    counter.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )?;
            let visible = reader.includes(c, seq);
            c.progress_handler(0, None::<fn() -> bool>)?;
            Ok((ops.load(Ordering::Relaxed), visible?))
        })
        .unwrap()
}

#[tokio::test]
async fn stream_visibility_check_work_does_not_grow_with_the_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let hub = file_hub(dir.path());
    let reg = builtin_registry();
    let sender = agent("builder-1", DEFAULT_ORG);
    let recipient = agent("reviewer-1", DEFAULT_ORG);
    let outsider = agent("builder-b", ORG_B);

    for i in 0..10 {
        let body = format!("status {i}");
        ok(
            &reg,
            &hub,
            &sender,
            "message_send",
            json!({ "act": "inform", "to_agent": "reviewer-1", "body": body }),
        )
        .await;
    }
    let seq = last_message_seq(&hub);
    let (before, visible) = visibility_work(&hub, &recipient, seq);
    assert!(visible, "the recipient must see its own mail");
    assert!(before > 0, "the counter saw no work");
    let (outsider_before, visible) = visibility_work(&hub, &outsider, seq);
    assert!(!visible, "another organization must not see the mail");

    // Mail between other agents, in both organizations.
    const NOISE: u64 = 300;
    for i in 0..(NOISE as usize / 2) {
        let body = format!("noise {i}");
        ok(
            &reg,
            &hub,
            &sender,
            "message_send",
            json!({ "act": "inform", "to_agent": "other-1", "body": body }),
        )
        .await;
        ok(
            &reg,
            &hub,
            &outsider,
            "message_send",
            json!({ "act": "inform", "to_agent": "other-b", "body": body }),
        )
        .await;
    }

    let (after, visible) = visibility_work(&hub, &recipient, seq);
    assert!(visible);
    let (outsider_after, visible) = visibility_work(&hub, &outsider, seq);
    assert!(!visible);
    assert!(
        after < before + NOISE / 2,
        "the visibility check grew {before} -> {after} VM instructions with {NOISE} more mail rows: it must stay a \
         keyed lookup (event_log.seq, message_index.event_ulid)"
    );
    assert!(
        outsider_after < outsider_before + NOISE / 2,
        "the visibility check for another organization grew {outsider_before} -> {outsider_after}"
    );
}
