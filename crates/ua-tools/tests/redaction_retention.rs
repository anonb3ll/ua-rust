//! Write-time secret redaction and org-scoped storage retention (task #3074).
//!
//! Verifies:
//! 1. `memory_save`, `message_send` (body + handoff), `task_add`, `task_update`
//!    (title, notes, append_note), and `task_comment` redact credential-shaped
//!    secrets before storage, report `redacted: n`, and never write the fixture
//!    secret into any table, FTS index, ledger event, or the on-disk SQLite
//!    database file.
//! 2. Storage retention (`Config::retention`) is off by default, honors
//!    per-organization day overrides (including `0` = forever), prunes expired
//!    `message_index`, `tool_calls`, and ended `agent_sessions` rows from the
//!    lease reaper without touching live sessions or deleting from append-only
//!    `event_log`, and minimizes `agent.message.*` ledger payloads when
//!    message retention is enabled for an organization.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use ua_core::redact::REDACTED_MARKER;
use ua_core::{
    ActorKind, Caller, Config, DEFAULT_ORG, Profile, RetentionConfig, RetentionPolicy, identity::Transport,
};
use ua_tools::families::dispatch::reap_expired_leases;
use ua_tools::{Hub, builtin_registry};

fn fixture_secret() -> String {
    // Assembled from parts so no literal token shape sits in test source.
    ["ghp_", "9z8y7x6w5v4u3t2s1r0q9p8o7n6m5l4k3j2i"].concat()
}

fn fixture_secret_2() -> String {
    ["sk-ant-", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"].concat()
}

fn agent(org: &str, label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some(format!("sess-{label}")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn secrets_are_redacted_before_storage_and_never_hit_the_db_file() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::for_home(dir.path());
    let db_path = cfg.db_path();
    let hub = Hub::open(cfg).unwrap();
    let reg = builtin_registry();
    let sender = agent(DEFAULT_ORG, "builder-1");
    let peer = agent(DEFAULT_ORG, "builder-2");

    let s1 = fixture_secret();
    let s2 = fixture_secret_2();

    // 1. memory_save: title, content, tags, evidence URL, and letter-only HTTP Basic
    let url_secret = "s3cr3tPass42";
    let basic_b64 = "dXNlcjpwYXNz";
    let mem = reg
        .call(
            &hub,
            &sender,
            "memory_save",
            json!({
                "title": format!("Deploy note {s1}"),
                "content": format!("Never store {s1}, {s2}, or Basic {basic_b64} (Basic Authentication is fine)"),
                "tags": ["ops", format!("key-{s1}")],
                "evidence": [format!("url:https://acct:{url_secret}@example.com/private")],
            }),
        )
        .await
        .unwrap();
    assert_eq!(mem["redacted"], 6, "{mem}");
    let mem_id = mem["id"].as_str().unwrap();
    let got_mem = reg.call(&hub, &sender, "memory_get", json!({ "id": mem_id })).await.unwrap();
    let mem_str = got_mem.to_string();
    assert!(
        !mem_str.contains(&s1)
            && !mem_str.contains(&s2)
            && !mem_str.contains(basic_b64)
            && !mem_str.contains(url_secret),
        "{mem_str}"
    );
    assert!(mem_str.contains(REDACTED_MARKER) && mem_str.contains("Basic Authentication"), "{mem_str}");

    // 2. message_send: body and typed handoff fields
    let msg = reg
        .call(
            &hub,
            &sender,
            "message_send",
            json!({
                "act": "handoff",
                "to_agent": "builder-2",
                "body": format!("Passing token {s1} to peer"),
                "handoff": {
                    "done": [format!("rotated {s2}")],
                    "next_action": "verify deploy",
                    "why": "routine check",
                    "open_questions": [],
                    "evidence": [],
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(msg["redacted"], 2, "{msg}");
    let inbox = reg.call(&hub, &peer, "message_list", json!({ "unread_only": false })).await.unwrap();
    let inbox_str = inbox.to_string();
    assert!(!inbox_str.contains(&s1) && !inbox_str.contains(&s2), "{inbox_str}");
    assert!(inbox_str.contains(REDACTED_MARKER), "{inbox_str}");

    // 3. task_add (including evidence_ref), task_update (notes + append_note + evidence_ref), and task_comment
    let added = reg
        .call(
            &hub,
            &sender,
            "task_add",
            json!({
                "title": format!("Rotate {s1}"),
                "notes": format!("Found {s2} in config"),
                "evidence_ref": format!("https://acct:{url_secret}@example.com/pr/1"),
            }),
        )
        .await
        .unwrap();
    assert_eq!(added["redacted"], 3, "{added}");
    let tid = added["id"].as_i64().unwrap();

    let updated = reg
        .call(
            &hub,
            &sender,
            "task_update",
            json!({
                "id": tid,
                "append_note": format!("Follow-up saw {s1}"),
                "evidence_ref": format!("https://acct:{url_secret}@example.com/pr/2"),
            }),
        )
        .await
        .unwrap();
    assert_eq!(updated["redacted"], 2, "{updated}");
    let upd_str = updated.to_string();
    assert!(!upd_str.contains(&s1) && !upd_str.contains(&s2) && !upd_str.contains(url_secret), "{upd_str}");
    assert!(upd_str.contains(REDACTED_MARKER), "{upd_str}");

    let commented = reg
        .call(
            &hub,
            &sender,
            "task_comment",
            json!({
                "action": "append",
                "params": {
                    "task_id": tid,
                    "body": format!("Comment with {s2}"),
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(commented["redacted"], 1, "{commented}");
    let cmt_str = commented.to_string();
    assert!(!cmt_str.contains(&s2) && cmt_str.contains(REDACTED_MARKER), "{cmt_str}");

    // Clean calls omit `redacted`.
    let clean = reg.call(&hub, &sender, "task_add", json!({ "title": "Clean task" })).await.unwrap();
    assert!(clean.get("redacted").is_none(), "{clean}");

    // 4. Close the hub, checkpoint WAL outside any transaction, and scan raw DB file bytes:
    //    neither fixture secret may appear anywhere on disk.
    drop(hub);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    }

    for ext in ["", "-wal", "-shm"] {
        let p = if ext.is_empty() {
            db_path.clone()
        } else {
            let mut s = db_path.as_os_str().to_os_string();
            s.push(ext);
            std::path::PathBuf::from(s)
        };
        if p.exists() {
            let bytes = std::fs::read(&p).unwrap();
            assert!(!contains_bytes(&bytes, s1.as_bytes()), "fixture secret 1 leaked into {}", p.display());
            assert!(!contains_bytes(&bytes, s2.as_bytes()), "fixture secret 2 leaked into {}", p.display());
            assert!(
                !contains_bytes(&bytes, url_secret.as_bytes()),
                "URL fixture secret leaked into {}",
                p.display()
            );
            assert!(
                !contains_bytes(&bytes, basic_b64.as_bytes()),
                "HTTP Basic fixture secret leaked into {}",
                p.display()
            );
        }
    }
}

#[tokio::test]
async fn retention_is_off_by_default_and_org_scoped_when_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    // Default config: retention disabled.
    assert!(!cfg.retention.any_enabled());

    let hub_off = Hub::in_memory(cfg.clone()).unwrap();
    let old_ts = "2020-01-01T00:00:00+00:00";
    let recent_ts = "2099-01-01T00:00:00+00:00";

    let seed = |hub: &Hub| {
        hub.db()
            .write(|tx| {
                tx.execute_batch(&format!(
                    "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) VALUES \
                       ('org-b', 'org-b', 'Org B', '[\"developer\",\"coordinator\"]', '{old_ts}'), \
                       ('org-c', 'org-c', 'Org C', '[\"developer\",\"coordinator\"]', '{old_ts}'); \
                     INSERT INTO message_index (org_id, message_id, recipient, sender, act, conversation_id, event_ulid, event_seq, created_at) VALUES \
                       ('default', 'm-def-old', 'b', 'a', 'inform', 'c1', 'u1', 1, '{old_ts}'), \
                       ('default', 'm-def-new', 'b', 'a', 'inform', 'c1', 'u2', 2, '{recent_ts}'), \
                       ('org-b', 'm-b-old', 'b', 'a', 'inform', 'c2', 'u3', 3, '{old_ts}'), \
                       ('org-c', 'm-c-old', 'b', 'a', 'inform', 'c3', 'u4', 4, '{old_ts}'); \
                     INSERT INTO tool_calls (org_id, tool, caller, profile, transport, started_at, duration_ms, outcome) VALUES \
                       ('default', 'task_list', 'a', 'developer', 'mcp', '{old_ts}', 5, 'ok'), \
                       ('default', 'task_list', 'a', 'developer', 'mcp', '{recent_ts}', 5, 'ok'), \
                       ('org-b', 'task_list', 'a', 'developer', 'mcp', '{old_ts}', 5, 'ok'), \
                       ('org-c', 'task_list', 'a', 'developer', 'mcp', '{old_ts}', 5, 'ok'); \
                     INSERT INTO agent_sessions (id, org_id, agent, kind, status, started_at, last_heartbeat_at, ended_at) VALUES \
                       ('s-def-ended', 'default', 'a', 'interactive', 'completed', '{old_ts}', '{old_ts}', '{old_ts}'), \
                       ('s-def-live', 'default', 'a', 'interactive', 'running', '{old_ts}', '{old_ts}', NULL), \
                       ('s-def-new', 'default', 'a', 'interactive', 'completed', '{recent_ts}', '{recent_ts}', '{recent_ts}'), \
                       ('s-b-ended', 'org-b', 'a', 'interactive', 'completed', '{old_ts}', '{old_ts}', '{old_ts}'), \
                       ('s-c-ended', 'org-c', 'a', 'interactive', 'failed', '{old_ts}', '{old_ts}', '{old_ts}');"
                ))?;
                for (org, id, state, closed) in [
                    ("default", "q-def-old", "answered", Some(&old_ts)),
                    ("default", "q-def-new", "withdrawn", Some(&recent_ts)),
                    ("default", "q-def-open", "open", None),
                    ("org-b", "q-b-old", "answered", Some(&old_ts)),
                    ("org-c", "q-c-old", "defaulted", Some(&old_ts)),
                ] {
                    tx.execute(
                        "INSERT INTO agent_questions (org_id, id, asker_label, question, why, options_json, blocks, \
                         minutes, needs_go, state, closed_at, created_at) \
                         VALUES (?1, ?2, 'a', 'q', 'w', '[]', 'part', 5, 0, ?3, ?4, ?5)",
                        rusqlite::params![org, id, state, closed, old_ts],
                    )?;
                }
                Ok(())
            })
            .unwrap();
    };

    seed(&hub_off);
    let sweep_off = reap_expired_leases(&hub_off).unwrap();
    assert_eq!(
        sweep_off["retention"],
        json!({ "messages": 0, "questions": 0, "tool_calls": 0, "sessions": 0 })
    );
    let count_off = |sql: &str| -> i64 {
        let q = sql.to_string();
        hub_off.db().read(move |c| Ok(c.query_row(&q, [], |r| r.get(0))?)).unwrap()
    };
    assert_eq!(count_off("SELECT COUNT(*) FROM message_index"), 4);
    assert_eq!(count_off("SELECT COUNT(*) FROM tool_calls"), 4);
    assert_eq!(count_off("SELECT COUNT(*) FROM agent_sessions"), 5);

    // Enable hub default = 30 days, org-b = 0 (forever), org-c = 7 days.
    let mut orgs = BTreeMap::new();
    orgs.insert(
        "org-b".into(),
        RetentionPolicy { messages_days: Some(0), tool_calls_days: Some(0), sessions_days: Some(0) },
    );
    orgs.insert(
        "org-c".into(),
        RetentionPolicy { messages_days: Some(7), tool_calls_days: Some(7), sessions_days: Some(7) },
    );
    cfg.retention = RetentionConfig {
        default: RetentionPolicy {
            messages_days: Some(30),
            tool_calls_days: Some(30),
            sessions_days: Some(30),
        },
        orgs,
    };
    let hub_on = Hub::in_memory(cfg).unwrap();
    seed(&hub_on);

    // Also test minimized message ledger payload when retention.messages_days is enabled.
    let reg = builtin_registry();
    let sent = reg
        .call(
            &hub_on,
            &agent(DEFAULT_ORG, "builder-1"),
            "message_send",
            json!({ "act": "inform", "to_agent": "builder-2", "body": "ephemeral body" }),
        )
        .await
        .unwrap();
    let ev_ulid = sent["event_ulid"].as_str().unwrap().to_string();
    let ledger_body: Value = hub_on
        .db()
        .read(move |c| {
            let raw: String =
                c.query_row("SELECT payload FROM event_log WHERE ulid = ?1", [&ev_ulid], |r| r.get(0))?;
            Ok(serde_json::from_str(&raw).unwrap())
        })
        .unwrap();
    assert_eq!(
        ledger_body["body"],
        Value::Null,
        "event_log body must be minimized when message retention is enabled: {ledger_body}"
    );
    // Before expiry, message_list still serves the body from message_index.org_payload.
    let listed = reg
        .call(&hub_on, &agent(DEFAULT_ORG, "builder-2"), "message_list", json!({ "unread_only": false }))
        .await
        .unwrap();
    assert!(listed.to_string().contains("ephemeral body"), "{listed}");

    // Non-default org with message retention enabled (org-c = 7d) minimizes its
    // body in its own ledger partition (`org_id = 'org-c'`) while serving the
    // body from `message_index.org_payload` before expiry (#3153).
    let sent_c = reg
        .call(
            &hub_on,
            &agent("org-c", "builder-c1"),
            "message_send",
            json!({ "act": "inform", "to_agent": "builder-c2", "body": "org-c ephemeral body" }),
        )
        .await
        .unwrap();
    let ev_ulid_c = sent_c["event_ulid"].as_str().unwrap().to_string();
    let (org_c, ledger_body_c): (String, Value) = hub_on
        .db()
        .read(move |c| {
            let (o, raw): (String, String) =
                c.query_row("SELECT org_id, payload FROM event_log WHERE ulid = ?1", [&ev_ulid_c], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            Ok((o, serde_json::from_str(&raw).unwrap()))
        })
        .unwrap();
    assert_eq!(org_c, "org-c");
    assert_eq!(
        ledger_body_c["body"],
        Value::Null,
        "non-default org event_log body must still be minimized when retention is enabled: {ledger_body_c}"
    );
    let listed_c = reg
        .call(&hub_on, &agent("org-c", "builder-c2"), "message_list", json!({ "unread_only": false }))
        .await
        .unwrap();
    assert!(listed_c.to_string().contains("org-c ephemeral body"), "{listed_c}");

    let events_before: i64 =
        hub_on.db().read(|c| Ok(c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0))?)).unwrap();
    let sweep = reap_expired_leases(&hub_on).unwrap();
    assert_eq!(sweep["retention"]["messages"], 2, "default old + org-c old pruned: {sweep}");
    assert_eq!(sweep["retention"]["questions"], 2, "default old + org-c old pruned: {sweep}");
    assert_eq!(sweep["retention"]["tool_calls"], 2, "default old + org-c old pruned: {sweep}");
    assert_eq!(sweep["retention"]["sessions"], 2, "default old ended + org-c old ended pruned: {sweep}");

    let count_on = |sql: &str| -> i64 {
        let q = sql.to_string();
        hub_on.db().read(move |c| Ok(c.query_row(&q, [], |r| r.get(0))?)).unwrap()
    };
    // org-b ("forever"), recent rows (including fresh org-c message), live running session, and append-only event_log stay untouched.
    assert_eq!(count_on("SELECT COUNT(*) FROM message_index WHERE org_id = 'org-b'"), 1);
    assert_eq!(count_on("SELECT COUNT(*) FROM message_index WHERE org_id = 'org-c'"), 1);
    assert_eq!(count_on("SELECT COUNT(*) FROM tool_calls WHERE org_id = 'org-b'"), 1);
    assert_eq!(count_on("SELECT COUNT(*) FROM tool_calls WHERE org_id = 'org-c' AND tool = 'task_list'"), 0);
    assert_eq!(count_on("SELECT COUNT(*) FROM tool_calls WHERE org_id = 'org-c'"), 2);
    assert_eq!(count_on("SELECT COUNT(*) FROM agent_questions"), 3);
    assert_eq!(count_on("SELECT COUNT(*) FROM agent_questions WHERE id IN ('q-c-old', 'q-def-old')"), 0);
    assert_eq!(count_on("SELECT COUNT(*) FROM agent_sessions WHERE id = 's-def-live'"), 1);
    assert_eq!(count_on("SELECT COUNT(*) FROM agent_sessions WHERE id = 's-def-new'"), 1);
    assert_eq!(count_on("SELECT COUNT(*) FROM agent_sessions WHERE id = 's-b-ended'"), 1);
    assert_eq!(count_on("SELECT COUNT(*) FROM agent_sessions WHERE org_id = 'org-c'"), 0);
    assert_eq!(
        count_on("SELECT COUNT(*) FROM event_log"),
        events_before,
        "event_log is append-only and never deleted"
    );
}
