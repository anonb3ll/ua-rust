//! Agent registry, sessions and lifecycle capture.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

fn hub() -> Hub {
    Hub::in_memory(Config::for_home(std::env::temp_dir())).unwrap()
}

fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-key")),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

async fn call(reg: &Registry, hub: &Hub, who: &Caller, tool: &str, args: Value) -> Value {
    reg.call(hub, who, tool, args).await.unwrap_or_else(|e| panic!("{tool} failed: {e}"))
}

fn exec(hub: &Hub, sql: &str, arg: &str) {
    let (sql, arg) = (sql.to_string(), arg.to_string());
    hub.db()
        .write(move |tx| {
            tx.execute(&sql, [&arg])?;
            Ok(())
        })
        .unwrap();
}

fn count_events(hub: &Hub, channel: &str) -> i64 {
    let channel = channel.to_string();
    hub.db()
        .read(move |c| {
            Ok(c.query_row("SELECT COUNT(*) FROM event_log WHERE channel = ?1", [&channel], |r| r.get(0))?)
        })
        .unwrap()
}

fn find<'a>(list: &'a Value, key: &str, label: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|a| a[key] == label)
        .unwrap_or_else(|| panic!("{label} not in {list}"))
}

#[tokio::test]
async fn heartbeat_and_liveness() {
    let (hub, reg) = (hub(), builtin_registry());
    let a = agent("builder-1");

    let beat = call(
        &reg,
        &hub,
        &a,
        "agent_heartbeat",
        json!({"agent": "someone-else", "kind": "cli", "host": "box-1"}),
    )
    .await;
    assert_eq!(beat["agent"], "builder-1", "the verified label wins");
    assert_eq!(beat["status"], "online");
    assert_eq!(beat["known"], true);
    assert_eq!(beat["host_recorded"], true);
    assert_eq!(count_events(&hub, "agent.agent.registered"), 1);
    call(&reg, &hub, &a, "agent_heartbeat", json!({})).await;
    assert_eq!(count_events(&hub, "agent.agent.registered"), 1, "only the first sighting is ledgered");

    // An unverified local caller may name the label it beats for.
    let local = Caller::local("local-agent", Transport::Stdio);
    let beat = call(&reg, &hub, &local, "agent_heartbeat", json!({"agent": "builder-2"})).await;
    assert_eq!(beat["agent"], "builder-2");
    assert_eq!(beat["known"], false);

    // Status is derived from last_seen at read time.
    exec(&hub, "UPDATE agents SET last_seen = '2000-01-01T00:00:00+00:00' WHERE label = ?1", "builder-2");
    let listed = call(&reg, &hub, &a, "agent_list", json!({})).await;
    let one = find(&listed["agents"], "label", "builder-1");
    assert_eq!(one["status"], "online");
    assert_eq!(one["kind"], "cli");
    assert_eq!(one["host"], "box-1");
    assert_eq!(find(&listed["agents"], "label", "builder-2")["status"], "offline");
    assert_eq!(listed["counts"]["online"], 1);
    assert_eq!(listed["counts"]["offline"], 1);

    let err = reg.call(&hub, &a, "agent_heartbeat", json!({"bogus": 1})).await.unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
}

#[tokio::test]
async fn session_start_is_idempotent() {
    let (hub, reg) = (hub(), builtin_registry());
    let a = agent("builder-1");

    let first = call(
        &reg,
        &hub,
        &a,
        "session_start",
        json!({"kind": "interactive", "external_session_id": "ext-1", "host": "box-1", "meta": {"client": "cli"}}),
    )
    .await;
    assert_eq!(first["created"], true);
    assert_eq!(first["agent"], "builder-1");
    assert_eq!(first["live"], true);
    let sid = first["session_id"].as_str().unwrap().to_string();

    let again = call(
        &reg,
        &hub,
        &a,
        "session_start",
        json!({"kind": "interactive", "external_session_id": "ext-1", "branch": "feature-x"}),
    )
    .await;
    assert_eq!(again["session_id"], sid);
    assert_eq!(again["created"], false);
    assert_eq!(again["reopened"], false);
    assert_eq!(again["host"], "box-1", "a refresh keeps the stored host");
    assert_eq!(count_events(&hub, "agent.session.started"), 1);

    // Without an external id every call opens a new row.
    let other = call(&reg, &hub, &a, "session_start", json!({"kind": "executor"})).await;
    assert_ne!(other["session_id"], sid);
    assert_eq!(other["host"], "box-1", "a new session takes the host the label last used");

    // Ending and registering again reopens the same row.
    let ended =
        call(&reg, &hub, &a, "session_end", json!({"session_id": sid, "summary": "done for now"})).await;
    assert_eq!(ended["status"], "completed");
    let reopened =
        call(&reg, &hub, &a, "session_start", json!({"kind": "interactive", "external_session_id": "ext-1"}))
            .await;
    assert_eq!(reopened["session_id"], sid);
    assert_eq!(reopened["reopened"], true);
    assert_eq!(reopened["status"], "running");
    assert_eq!(count_events(&hub, "agent.session.reopened"), 1);

    // Another agent with the same external id gets its own session.
    let b = call(
        &reg,
        &hub,
        &agent("builder-2"),
        "session_start",
        json!({"kind": "interactive", "external_session_id": "ext-1"}),
    )
    .await;
    assert_ne!(b["session_id"], sid);

    // Identity rules.
    let err = reg
        .call(&hub, &a, "session_start", json!({"kind": "interactive", "agent": "builder-2"}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "denied");
    let err =
        reg.call(&hub, &agent("builder-2"), "session_end", json!({"session_id": sid})).await.unwrap_err();
    assert_eq!(err.code(), "denied");
    let err = reg.call(&hub, &a, "session_end", json!({"session_id": "missing"})).await.unwrap_err();
    assert_eq!(err.code(), "not_found");
    let err = reg
        .call(&hub, &a, "session_start", json!({"kind": "interactive", "task_id": 999}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "not_found");
    let err =
        reg.call(&hub, &a, "session_end", json!({"session_id": sid, "status": "weird"})).await.unwrap_err();
    assert_eq!(err.code(), "invalid_argument");

    // `include_packet: true` builds a real session packet through `context_pack`.
    let packet =
        call(&reg, &hub, &a, "session_start", json!({"kind": "interactive", "include_packet": true})).await;
    assert_eq!(packet["packet"]["schema"], "ua.session_packet.v1", "{packet}");
    assert!(packet.get("packet_unavailable").is_none(), "{packet}");

    // `recall_prior_packet: true` recalls the most recent ended session on the same task.
    let task_id = call(&reg, &hub, &a, "task_add", json!({"title": "Recall prior packet task"})).await["id"]
        .as_i64()
        .unwrap();
    let prior = call(
        &reg,
        &hub,
        &a,
        "session_start",
        json!({"kind": "interactive", "task_id": task_id, "external_session_id": "prior-pkt"}),
    )
    .await["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    call(&reg, &hub, &a, "session_end", json!({"session_id": prior, "summary": "Captured prior state"}))
        .await;
    let recalled = call(
        &reg,
        &hub,
        &a,
        "session_start",
        json!({
            "kind": "interactive",
            "task_id": task_id,
            "external_session_id": "next-pkt",
            "recall_prior_packet": true
        }),
    )
    .await;
    assert_eq!(recalled["recalled_from_session_id"], prior, "{recalled}");
    assert_eq!(recalled["recalled_packet"]["schema"], "ua.session_packet.v1", "{recalled}");
    assert_eq!(recalled["recalled_packet"]["session"]["id"], prior, "{recalled}");
    assert!(recalled.get("packet_unavailable").is_none(), "{recalled}");
}

#[tokio::test]
async fn session_list_liveness_and_reaping() {
    let (hub, reg) = (hub(), builtin_registry());
    let a = agent("builder-1");
    let start = |ext: &str| {
        let (reg, hub, a, ext) = (&reg, &hub, &a, ext.to_string());
        async move {
            call(reg, hub, a, "session_start", json!({"kind": "interactive", "external_session_id": ext}))
                .await["session_id"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };
    let fresh = start("fresh").await;
    let quiet = start("quiet").await;
    let dead = start("dead").await;
    // 10 minutes old: still live. Two hours old: reaped to abandoned on the next read.
    let ago = |mins: i64| {
        let t = jiff::Timestamp::now() - jiff::SignedDuration::from_mins(mins);
        ua_core::time::format_ts(t)
    };
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE agent_sessions SET last_heartbeat_at = ?1 WHERE id = ?2",
                [ago(10), quiet.clone()],
            )?;
            tx.execute(
                "UPDATE agent_sessions SET last_heartbeat_at = ?1 WHERE id = ?2",
                [ago(120), dead.clone()],
            )?;
            Ok(())
        })
        .unwrap();

    let all = call(&reg, &hub, &a, "session_list", json!({})).await;
    assert_eq!(all["total"], 3);
    assert_eq!(all["open"], 2);
    assert_eq!(all["live"], 2);
    assert_eq!(find(&all["sessions"], "id", &dead)["status"], "abandoned");
    assert_eq!(find(&all["sessions"], "id", &dead)["live"], false);
    assert_eq!(
        find(&all["sessions"], "id", &fresh)["last_seen_at"],
        find(&all["sessions"], "id", &fresh)["last_heartbeat_at"]
    );
    assert_eq!(count_events(&hub, "agent.session.reaped"), 1);

    let live = call(&reg, &hub, &a, "session_list", json!({"live_only": true})).await;
    assert_eq!(live["total"], 2);
    assert!(live["sessions"].as_array().unwrap().iter().all(|s| s["live"] == true));
    let abandoned = call(&reg, &hub, &a, "session_list", json!({"status": "abandoned"})).await;
    assert_eq!(abandoned["total"], 1);
    let err = reg.call(&hub, &a, "session_list", json!({"status": "sleeping"})).await.unwrap_err();
    assert_eq!(err.code(), "invalid_argument");

    // A reaped session comes back when its harness registers again.
    let back =
        call(&reg, &hub, &a, "session_start", json!({"kind": "interactive", "external_session_id": "dead"}))
            .await;
    assert_eq!(back["session_id"], dead);
    assert_eq!(back["reopened"], true);

    // agent_context lists peers with their live sessions.
    call(&reg, &hub, &agent("builder-2"), "agent_heartbeat", json!({})).await;
    let ctx = call(&reg, &hub, &agent("builder-2"), "agent_context", json!({})).await;
    assert_eq!(ctx["identity"], "builder-2");
    assert_eq!(ctx["profile"], "developer");
    assert_eq!(ctx["session_live_minutes"], 30);
    let peer = find(&ctx["peers"], "label", "builder-1");
    let sessions = peer["live_sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 3);
    assert!(sessions.iter().all(|s| s["agent"] == "builder-1" && s["session_id"].is_string()));
    assert!(find(&ctx["peers"], "label", "builder-2")["live_sessions"].as_array().unwrap().is_empty());
    let listed = call(&reg, &hub, &a, "agent_list", json!({})).await;
    assert_eq!(find(&listed["agents"], "label", "builder-1")["open_sessions"], 3);
}

#[tokio::test]
async fn session_list_skips_write_lock_when_nothing_is_reapable() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ua.db");
    let mut cfg = Config::for_home(dir.path());
    cfg.db_path = Some(db_path.clone());
    let (hub, reg) = (Hub::open(cfg).unwrap(), builtin_registry());
    let a = agent("builder-1");

    let sid = call(&reg, &hub, &a, "session_start", json!({"kind": "interactive"})).await["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Shorten the writer busy_timeout so any attempted write fails promptly
    // while another connection holds SQLite's write lock.
    hub.db()
        .write(|tx| {
            tx.busy_timeout(std::time::Duration::from_millis(50))?;
            Ok(())
        })
        .unwrap();

    let locker = rusqlite::Connection::open(&db_path).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE;").unwrap();

    // Fast path: no stale sessions, so session_list reads from a pooled reader
    // without acquiring the write lock.
    let list = reg.call(&hub, &a, "session_list", json!({})).await.expect("read-only fast path must succeed");
    assert_eq!(list["total"], 1);
    assert_eq!(list["open"], 1);
    assert_eq!(list["live"], 1);
    assert_eq!(find(&list["sessions"], "id", &sid)["status"], "running");

    // Confirm writes were genuinely blocked while the lock was held (the
    // best-effort tool_calls row for session_list could not be written).
    let recorded_lists: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM tool_calls WHERE tool = 'session_list'", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(recorded_lists, 0);

    locker.execute_batch("ROLLBACK;").unwrap();

    // Age the session past the abandon threshold.
    let old = ua_core::time::format_ts(jiff::Timestamp::now() - jiff::SignedDuration::from_mins(120));
    hub.db()
        .write(move |tx| {
            tx.execute("UPDATE agent_sessions SET last_heartbeat_at = ?1 WHERE id = ?2", [old, sid.clone()])?;
            Ok(())
        })
        .unwrap();

    // With a stale session present, session_list must fall through to the write
    // path (reap) and therefore fail while the external write lock is held.
    locker.execute_batch("BEGIN IMMEDIATE;").unwrap();
    let err = reg.call(&hub, &a, "session_list", json!({})).await.unwrap_err();
    assert_eq!(err.code(), "internal", "{err:?}");
    locker.execute_batch("ROLLBACK;").unwrap();

    // Once the write lock is released, session_list reaps the stale session and
    // emits agent.session.reaped as usual.
    let reaped = call(&reg, &hub, &a, "session_list", json!({})).await;
    assert_eq!(reaped["total"], 1);
    assert_eq!(reaped["open"], 0);
    assert_eq!(reaped["sessions"][0]["status"], "abandoned");
    assert_eq!(count_events(&hub, "agent.session.reaped"), 1);
}

#[tokio::test]
async fn lifecycle_record_capture() {
    let (hub, reg) = (hub(), builtin_registry());
    let a = agent("builder-1");

    let args = json!({
        "kind": "handoff", "task_id": 42, "idempotency_key": "task-42-handoff-1", "agent": "ignored",
        "payload": {"note": "ready", "prompt": "secret prompt", "nested": {"API_KEY": "x", "keep": 1},
                    "list": [{"token": "t", "ok": true}]},
    });
    let first = call(&reg, &hub, &a, "lifecycle_record", args.clone()).await;
    assert_eq!(first["accepted"], true);
    assert_eq!(first["duplicate"], false);
    assert_eq!(first["kind"], "handoff");
    let second = call(&reg, &hub, &a, "lifecycle_record", args).await;
    assert_eq!(second["duplicate"], true);
    assert_eq!(second["event_id"], first["event_id"]);
    // A hook-reported handoff has its own channel; the note channel stays the
    // handoff notes' alone.
    assert_eq!(count_events(&hub, "agent.lifecycle.handoff_hook"), 1);
    assert_eq!(count_events(&hub, "agent.lifecycle.handoff"), 0);

    let events =
        call(&reg, &hub, &a, "event_log_query", json!({"channels": ["agent.lifecycle.handoff_hook"]})).await;
    let event = &events["events"][0];
    assert_eq!(event["originator"], "builder-1");
    let payload = &event["payload"]["payload"];
    assert_eq!(payload, &json!({"note": "ready", "nested": {"keep": 1}, "list": [{"ok": true}]}));

    // The same client key under another session is a separate observation.
    let other = call(
        &reg,
        &hub,
        &a,
        "lifecycle_record",
        json!({"kind": "handoff", "session_id": "s-2", "idempotency_key": "task-42-handoff-1"}),
    )
    .await;
    assert_eq!(other["duplicate"], false);

    let unknown = call(&reg, &hub, &a, "lifecycle_record", json!({"kind": "dream"})).await;
    assert_eq!(unknown, json!({"accepted": false, "reason": "unknown_kind"}));
    let excluded =
        call(&reg, &hub, &a, "lifecycle_record", json!({"kind": "tool_start", "tool": "gemini_ask"})).await;
    assert_eq!(excluded["reason"], "excluded");
    let no_key = call(&reg, &hub, &a, "lifecycle_record", json!({"kind": "stop"})).await;
    let no_key_again = call(&reg, &hub, &a, "lifecycle_record", json!({"kind": "stop"})).await;
    assert_ne!(no_key["event_id"], no_key_again["event_id"]);
}

/// `agent_list` reports fleet agents only, as the Python hub does: roster
/// labels (or, with no roster, well-formed non-human labels) and agents bound
/// to a registered node. Attribution strings stay out of `agents` and
/// `counts` and show up in `unregistered` (task #2930).
#[tokio::test]
async fn agent_list_reports_fleet_agents_only() {
    let seed = |hub: &Hub| {
        let now = "2999-01-01T00:00:00+00:00";
        hub.db()
            .write(move |tx| {
                for label in [
                    "builder-1",
                    "nightly-cron",
                    "operator",
                    "Alex (authorized in chat via builder-1)",
                    "node-owner",
                ] {
                    tx.execute(
                        "INSERT INTO agents (org_id, label, created_at, updated_at, last_seen) \
                         VALUES ('default', ?1, ?2, ?2, ?2)",
                        rusqlite::params![label, now],
                    )?;
                }
                tx.execute(
                    "INSERT INTO nodes (org_id, node, agent, facts_json, registered_at, updated_at) \
                     VALUES ('default', 'node-a', 'node-owner', '{}', ?1, ?1)",
                    [now],
                )?;
                Ok(())
            })
            .unwrap();
    };
    let labels = |v: &Value| -> Vec<String> {
        let mut l: Vec<String> = v["agents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["label"].as_str().unwrap().to_string())
            .collect();
        l.sort();
        l
    };
    let reg = builtin_registry();
    let a = agent("builder-1");

    // Open roster: well-formed, non-human labels, plus the node's agent.
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.human_identities = vec!["operator".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    seed(&hub);
    let listed = call(&reg, &hub, &a, "agent_list", json!({})).await;
    assert_eq!(labels(&listed), ["builder-1", "nightly-cron", "node-owner"], "{listed}");
    assert_eq!(listed["unregistered"], json!(["Alex (authorized in chat via builder-1)"]));
    let total: i64 = listed["counts"].as_object().unwrap().values().filter_map(Value::as_i64).sum();
    assert_eq!(total, 3, "counts cover listed agents only: {listed}");

    // Closed roster: roster labels (never-seen ones as `unknown`) and the node's agent.
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.human_identities = vec!["operator".into()];
    cfg.agent_roster = vec!["builder-1".into(), "builder-3".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    seed(&hub);
    let listed = call(&reg, &hub, &a, "agent_list", json!({})).await;
    assert_eq!(labels(&listed), ["builder-1", "builder-3", "node-owner"], "{listed}");
    assert_eq!(find(&listed["agents"], "label", "builder-3")["status"], "unknown");
    assert_eq!(
        listed["unregistered"],
        json!(["Alex (authorized in chat via builder-1)", "nightly-cron"]),
        "a human identity is never drift"
    );
    let listed = call(&reg, &hub, &a, "agent_list", json!({ "include_configured": false })).await;
    assert_eq!(labels(&listed), ["builder-1", "node-owner"], "{listed}");
}
