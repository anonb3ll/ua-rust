//! The Zulip bridge is gone (`docs/zulip.md`); its schema parts are retired
//! (`ua_store::Part::retired_with`). A new database never gets its tables. A
//! database an earlier build made keeps them, every row included, and still
//! opens, upgrades, passes the doctor and exports evidence.

use std::path::Path;

use rusqlite::Connection;
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, identity::Transport};
use ua_store::backup::check_schema_compatibility;
use ua_store::evidence_bundle::{OrgBundleExportOptions, export_org_bundle_in_memory};
use ua_store::{Db, EventInput, Part, ledger};
use ua_tools::{Hub, builtin_registry};

const TABLES: [&str; 2] = ["zulip_sends", "zulip_fetch_cursors"];
const RETIRED: [&str; 2] = ["zulip.v1", "organization.v1.tools.zulip"];

/// The parts as the last build with the bridge applied them.
fn released() -> Vec<Part> {
    ua_tools::schema_parts().into_iter().map(Part::as_released).collect()
}

/// The parts of a build from before organizations reached the Zulip tables:
/// everything registered before the bridge's tenant part.
fn before_the_tenant_part() -> Vec<Part> {
    released().into_iter().take_while(|p| p.name != RETIRED[1]).collect()
}

/// A store built with `parts`, holding one send, one cursor and one ledger
/// event of the bridge.
fn old_store(path: &Path, parts: &[Part]) {
    let db = Db::open(path, parts).unwrap();
    db.write(|tx| {
        tx.execute_batch(
            "INSERT INTO zulip_sends (agent_label, channel, stream, topic, content_sha256, chars, bytes,
                                      approval_id, status, message_id, http_status, created_at, updated_at)
             VALUES ('speaker-1', 'requests', 'Requests', 'release', 'abc123', 12, 14, 5, 'sent', 77, 200,
                     '2026-01-02T00:00:00+00:00', '2026-01-02T00:00:01+00:00');
             INSERT INTO zulip_fetch_cursors (agent_label, channel, topic, next_anchor, updated_at)
             VALUES ('speaker-1', 'requests', 'release', 77, '2026-01-02T00:00:02+00:00');",
        )?;
        ledger::append(tx, EventInput::new(DEFAULT_ORG, "agent.zulip.sent", json!({ "send_id": 1 })))?;
        Ok(())
    })
    .unwrap();
}

/// Every column the bridge wrote, of every row.
fn rows(conn: &Connection) -> Vec<String> {
    let mut out = Vec::new();
    for sql in [
        "SELECT json_array(id, agent_label, channel, stream, topic, content_sha256, chars, bytes, approval_id,
                status, message_id, http_status, error, created_at, updated_at) FROM zulip_sends ORDER BY id",
        "SELECT json_array(agent_label, channel, topic, next_anchor, updated_at) FROM zulip_fetch_cursors
         ORDER BY agent_label",
    ] {
        let mut stmt = conn.prepare(sql).unwrap();
        out.extend(stmt.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap));
    }
    out
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn config(dir: &Path) -> Config {
    let cfg = Config::for_home(dir);
    std::fs::create_dir_all(cfg.workspace_root()).unwrap();
    cfg
}

async fn doctor(hub: &Hub) -> Vec<Value> {
    let who = Caller {
        label: "reviewer-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Lead,
        enforce_profile: true,
        session_key: Some("reviewer-1-key".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let report =
        builtin_registry().call(hub, &who, "system_doctor", json!({ "refresh": true })).await.unwrap();
    report["checks"].as_array().unwrap().clone()
}

fn schema_is_live(checks: &[Value]) {
    let schema = checks.iter().find(|c| c["capability"] == "schema").unwrap();
    assert_eq!(schema["status"], "LIVE", "{schema}");
    assert!(!checks.iter().any(|c| c["capability"] == "zulip"), "no Zulip line");
}

#[tokio::test]
async fn a_new_database_has_no_zulip_schema_and_no_zulip_tool() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let hub = Hub::open(cfg.clone()).unwrap();
    let conn = Connection::open(cfg.db_path()).unwrap();
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM sqlite_master WHERE name LIKE '%zulip%'"), 0);
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM schema_parts WHERE name LIKE '%zulip%'"), 0);

    let compat =
        check_schema_compatibility(&conn, &ua_tools::schema_parts(), &ua_tools::optional_schema_parts())
            .unwrap();
    assert!(compat.ok, "{compat:?}");
    assert_eq!(compat.retired, RETIRED);
    assert!(compat.missing.is_empty(), "{compat:?}");
    schema_is_live(&doctor(&hub).await);

    let reg = builtin_registry();
    for tool in ["zulip_send_message", "zulip_fetch_messages", "zulip_resolve_send"] {
        assert!(reg.get(tool).is_none(), "{tool}");
    }
}

/// From the last build with the bridge, and from one before organizations
/// reached its tables (which still takes the retired tenant part).
#[tokio::test]
async fn an_existing_database_keeps_its_zulip_rows_through_every_open() {
    for (from, parts) in [("last release", released()), ("no tenant part", before_the_tenant_part())] {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        old_store(&cfg.db_path(), &parts);
        let before = rows(&Connection::open(cfg.db_path()).unwrap());
        assert_eq!(before.len(), 2, "{from}");

        // Open twice: the upgrade is idempotent across restarts.
        for _ in 0..2 {
            let hub = Hub::open(cfg.clone()).unwrap();
            let conn = Connection::open(cfg.db_path()).unwrap();
            assert_eq!(rows(&conn), before, "{from}: every row survives as it was");
            for part in RETIRED {
                let n = count(&conn, &format!("SELECT COUNT(*) FROM schema_parts WHERE name = '{part}'"));
                assert_eq!(n, 1, "{from}: {part}");
            }
            let compat = check_schema_compatibility(
                &conn,
                &ua_tools::schema_parts(),
                &ua_tools::optional_schema_parts(),
            )
            .unwrap();
            assert!(compat.ok, "{from}: {compat:?}");
            assert!(compat.retired.is_empty() && compat.missing.is_empty(), "{from}: {compat:?}");
            schema_is_live(&doctor(&hub).await);
        }

        // The rows stay tenant data: the organization guards still hold.
        let conn = Connection::open(cfg.db_path()).unwrap();
        for t in TABLES {
            let n = count(&conn, &format!("SELECT COUNT(*) FROM {t} WHERE org_id = '{DEFAULT_ORG}'"));
            assert_eq!(n, 1, "{from}: {t}");
            let e = conn.execute(&format!("UPDATE {t} SET org_id = 'org-b'"), []).unwrap_err().to_string();
            assert!(e.contains("org_id cannot change"), "{from}: {t}: {e}");
        }

        // The ledger keeps the bridge's event, and the bundle carries its hash
        // (its channel and payload are withheld, as they always were).
        let opts = OrgBundleExportOptions {
            org_id: DEFAULT_ORG.into(),
            window_from: None,
            window_to: None,
            from_org_seq: None,
            key_id: None,
            checkpoint_id: None,
            exported_at: "2100-01-01T00:00:00Z".into(),
            host: "test-host".into(),
            tool_version: "0.0.0-test".into(),
            ..Default::default()
        };
        let bundle = export_org_bundle_in_memory(&conn, &opts).unwrap();
        let hash: String = conn
            .query_row("SELECT entry_hash FROM event_log WHERE channel = 'agent.zulip.sent'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(bundle.files.values().any(|f| f.contains(&hash)), "{from}: the event is in the bundle");
        assert!(bundle.withheld.classes.contains_key("free_text_payload"), "{from}: {:?}", bundle.withheld);
        assert_eq!(rows(&conn), before, "{from}");
    }
}
