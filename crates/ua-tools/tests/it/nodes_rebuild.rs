//! Slice I8b of `docs/identity-migration.md` (`identity.v2.nodes.rebuild`):
//! `nodes` keyed by `node_id`, `node_claim_ops` and `node_acceptance` keyed
//! inside their organization.
//!
//! The upgrade keeps every row, rowid and value and every index and trigger it
//! does not name; an interrupted or refused rebuild changes nothing; and two
//! organizations can each hold a `node-1` with its own queue item, claim
//! operation, acceptance, credential and session wake. The rows are
//! written by SQL here; that the tools write them too (slice I9) has its own
//! test. Every value is fake.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use rusqlite::types::Value as Sql;
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_store::node_rebuild::{NODES_REBUILD_PART, NODES_REBUILD_PART_NAME};
use ua_store::principals::{mint_agent_id, mint_node_id};
use ua_store::{Db, Part};
use ua_tools::{Hub, builtin_registry};

const ORG_B: &str = "org-b";
const T: &str = "2026-01-01T00:00:00+00:00";
const TABLES: [&str; 3] = ["nodes", "node_claim_ops", "node_acceptance"];

/// The parts registered before this slice: a store as the build before it left it.
fn parts_before() -> Vec<Part> {
    ua_tools::schema_parts().into_iter().take_while(|p| p.name != NODES_REBUILD_PART_NAME).collect()
}

const ADD_ORG: &str = "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
     VALUES ('org-b', 'org-b', 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00');";

/// A populated store of the earlier build: two organizations, a rowid gap, a
/// node with no id (an import that stopped before minting it), a renamed node
/// with an acceptance under its first name, a retired node, and claim
/// operations in every state, one of a node since forgotten.
fn populated() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    drop(Db::open(&path, &parts_before()).unwrap());
    let c = Connection::open(&path).unwrap();
    c.execute_batch(ADD_ORG).unwrap();
    for (org, agent) in [(DEFAULT_ORG, "device-a"), (ORG_B, "device-b")] {
        c.execute(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) VALUES (?1, ?2, ?3, ?3, ?4)",
            [org, agent, T, mint_agent_id().as_str()],
        )
        .unwrap();
    }
    for (org, node, agent) in [
        (DEFAULT_ORG, "gone-1", "device-a"),
        (DEFAULT_ORG, "node-1", "device-a"),
        (DEFAULT_ORG, "old-name", "device-a"),
        (ORG_B, "node-2", "device-b"),
    ] {
        c.execute(
            "INSERT INTO nodes (org_id, node, agent, facts_json, version, registered_at, last_heartbeat,
                                heartbeat_floor, updated_at, node_id)
             VALUES (?1, ?2, ?3, '{\"os\":\"linux\"}', '1.2.3', ?4, ?4, ?4, ?4, ?5)",
            [org, node, agent, T, mint_node_id().as_str()],
        )
        .unwrap();
    }
    c.execute_batch(&format!(
        "INSERT INTO nodes (node, agent, registered_at, updated_at) VALUES ('imported-1', 'ghost', '{T}', '{T}');
         INSERT INTO node_acceptance (org_id, node, run_id, agent, state, checks_json, reason, code_sha,
                                      started_by, started_at, accepted_at, attested_by, attestation_ref, updated_at)
             VALUES ('default', 'old-name', 'r-1', 'device-a', 'accepted', '{{\"complete\":true}}', NULL, 'abc',
                     'x', '{T}', '{T}', 'x', 'ref', '{T}'),
                    ('{ORG_B}', 'node-2', 'r-2', 'device-b', 'failed', '{{}}', 'why', NULL, 'x', '{T}', NULL,
                     NULL, NULL, '{T}');
         INSERT INTO node_claim_ops (org_id, node, op_id, identity, issued_at, state, reason, item_id, attempt,
                                     snapshot_json, created_at, updated_at, fence_expires_at)
             VALUES ('default', 'node-1', 'op-1', 'device-a', 1, 'bound', NULL, 'nd-1', 1, '{{}}', '{T}', '{T}', 9),
                    ('default', 'node-1', 'op-2', 'device-a', 2, 'pending', NULL, NULL, NULL, NULL, '{T}', '{T}', 9),
                    ('default', 'gone-1', 'op-1', 'device-a', 3, 'no_claim', 'idle', NULL, NULL, NULL, '{T}', '{T}', 9),
                    ('{ORG_B}', 'node-2', 'op-1', 'device-b', 4, 'no_claim', 'idle', NULL, NULL, NULL, '{T}', '{T}', 9);
         UPDATE nodes SET node = 'new-name' WHERE node = 'old-name';
         UPDATE nodes SET retired_at = '{T}', retired_by = 'x', retired_reason = 'old' WHERE node = 'new-name';
         DELETE FROM nodes WHERE node = 'gone-1';
         DELETE FROM node_claim_ops WHERE op_id = 'op-2';"
    ))
    .unwrap();
    drop(c);
    (dir, path)
}

/// Every row of `table` with its rowid, by column name.
fn rows(c: &Connection, table: &str) -> Vec<BTreeMap<String, Sql>> {
    let mut stmt = c.prepare(&format!("SELECT rowid AS \"#\", * FROM {table} ORDER BY rowid")).unwrap();
    let names: Vec<String> = stmt.column_names().map(str::to_string).collect();
    stmt.query_map([], |r| names.iter().enumerate().map(|(i, n)| Ok((n.clone(), r.get(i)?))).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn snapshot(c: &Connection) -> Vec<Vec<BTreeMap<String, Sql>>> {
    TABLES.iter().chain(&["agents", "principal_names", "orgs"]).map(|t| rows(c, t)).collect()
}

/// Every index, trigger and table by name, with its SQL.
fn schema(c: &Connection) -> BTreeMap<String, Option<String>> {
    c.prepare("SELECT name, sql FROM sqlite_master")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn key(c: &Connection, table: &str) -> Vec<String> {
    c.prepare("SELECT name FROM pragma_table_info(?1) WHERE pk > 0 ORDER BY pk")
        .unwrap()
        .query_map([table], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn recorded(c: &Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM schema_parts WHERE name = ?1", [NODES_REBUILD_PART_NAME], |r| r.get(0))
        .unwrap()
}

/// Through this slice's part and no later one.
fn upgrade(path: &Path) {
    let mut parts = parts_before();
    parts.push(NODES_REBUILD_PART.into());
    drop(Db::open(path, &parts).unwrap());
}

#[test]
fn the_upgrade_keeps_every_row_rowid_and_value_under_the_new_keys() {
    let (_dir, path) = populated();
    let (before, old) = {
        let c = Connection::open(&path).unwrap();
        assert_eq!(key(&c, "nodes"), ["node"]);
        assert_eq!(key(&c, "node_claim_ops"), ["node", "op_id"]);
        assert_eq!(key(&c, "node_acceptance"), ["node"]);
        // Slice I8b leaves this one alone: it was rebuilt around this key already.
        assert_eq!(key(&c, "harness_config_report_window"), ["org_id", "node"]);
        (snapshot(&c), schema(&c))
    };
    assert_eq!(before[..3].iter().map(Vec::len).collect::<Vec<_>>(), [4, 3, 2]);
    assert_eq!(before[0][0]["#"], Sql::Integer(2), "a row was deleted, so the rowids have a gap");
    for _ in 0..2 {
        upgrade(&path);
        let c = Connection::open(&path).unwrap();
        assert_eq!(snapshot(&c), before);
        assert_eq!(recorded(&c), 1);
    }
    let c = Connection::open(&path).unwrap();
    assert_eq!(key(&c, "nodes"), ["node_id"]);
    assert_eq!(key(&c, "node_claim_ops"), ["org_id", "node", "op_id"]);
    assert_eq!(key(&c, "node_acceptance"), ["org_id", "node"]);
    for check in ["quick_check", "foreign_key_check"] {
        let bad: Vec<String> = c
            .prepare(&format!("PRAGMA {check}"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(bad.is_empty() || bad == ["ok"], "{check}: {bad:?}");
    }

    // The lookups the old keys served still search an index.
    for (sql, index) in [
        ("SELECT * FROM nodes WHERE node = 'node-1'", "idx_nodes_node (node=?)"),
        ("SELECT * FROM nodes WHERE org_id = 'default' AND node = 'node-1'", "org_id=? AND node=?"),
        (
            "SELECT * FROM nodes WHERE org_id = 'default' AND node = 'x' COLLATE NOCASE",
            "nodes_org_node_nocase",
        ),
        (
            "SELECT * FROM node_claim_ops WHERE org_id = 'default' AND node = 'node-1' AND op_id = 'op-1'",
            "org_id=? AND node=? AND op_id=?",
        ),
        ("SELECT * FROM node_acceptance WHERE org_id = 'default' AND node = 'node-1'", "org_id=? AND node=?"),
    ] {
        let plan: String =
            c.query_row(&format!("EXPLAIN QUERY PLAN {sql}"), [], |r| r.get("detail")).unwrap();
        let plan_set = plan.replace("node=? AND org_id=?", "org_id=? AND node=?");
        assert!(plan.starts_with("SEARCH") && plan_set.contains(index), "{sql}: {plan}");
    }

    // What changed in the schema, and nothing else did.
    let new = schema(&c);
    let gone: BTreeSet<&str> = old.keys().filter(|n| !new.contains_key(*n)).map(String::as_str).collect();
    let added: BTreeSet<&str> = new.keys().filter(|n| !old.contains_key(*n)).map(String::as_str).collect();
    let changed: BTreeSet<&str> = old
        .iter()
        .filter(|(n, sql)| new.get(*n).is_some_and(|s| s != *sql))
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(gone, BTreeSet::from(["nodes_node_id"]));
    assert_eq!(added, BTreeSet::from(["idx_nodes_node"]));
    assert_eq!(
        changed,
        BTreeSet::from([
            "node_acceptance",
            "node_acceptance_org_no_move",
            "node_acceptance_org_no_move_update",
            "node_acceptance_org_parent",
            "node_acceptance_org_parent_update",
            "node_claim_ops",
            "node_claim_ops_org_no_move",
            "node_claim_ops_org_no_move_update",
            "node_claim_ops_org_parent",
            "node_claim_ops_org_parent_update",
            "node_dispatch_org_parent",
            "node_dispatch_org_parent_update",
            "nodes",
            "nodes_org_no_move",
            "nodes_org_no_move_update",
            "nodes_rename_replace_refused",
            "nodes_replace_refused",
            "session_credentials_org_parent",
            "session_credentials_org_parent_update",
            "session_wake_offers_org_parent",
            "session_wake_offers_org_parent_update",
            "session_wake_org_parent",
            "session_wake_org_parent_update",
        ])
    );
    // No trigger tests a node name across organizations any more.
    for (name, sql) in &new {
        let sql = sql.as_deref().unwrap_or("");
        assert!(
            !sql.contains("FROM nodes WHERE node = NEW.node AND org_id IS NOT NEW.org_id"),
            "{name}: {sql}"
        );
    }
}

/// The process died after the rebuild committed and before the part was
/// recorded: the next open finds the new keys, changes nothing and records it.
#[test]
fn an_interrupted_rebuild_re_runs_without_changing_a_row() {
    let (_dir, path) = populated();
    let (rebuilt, objects) = {
        let c = Connection::open(&path).unwrap();
        (NODES_REBUILD_PART.run)(&c, NODES_REBUILD_PART.args).unwrap();
        assert_eq!(recorded(&c), 0);
        // Written before the restart, by hand: kept.
        c.execute("UPDATE nodes SET version = '9.9.9' WHERE node = 'node-1'", []).unwrap();
        (snapshot(&c), schema(&c))
    };
    upgrade(&path);
    let c = Connection::open(&path).unwrap();
    assert_eq!(snapshot(&c), rebuilt);
    assert_eq!(schema(&c), objects);
    assert_eq!(recorded(&c), 1);
}

/// A rebuild that fails part way, here on the last table, rolls all three
/// back; with its cause removed the same store upgrades.
#[test]
fn a_failed_rebuild_changes_nothing() {
    let (_dir, path) = populated();
    let mut c = Connection::open(&path).unwrap();
    c.execute_batch("CREATE TABLE node_acceptance_new (x);").unwrap();
    let (before, objects) = (snapshot(&c), schema(&c));
    let e = ua_store::schema::apply(&mut c, &ua_tools::schema_parts()).unwrap_err();
    assert!(format!("{e:#}").contains(NODES_REBUILD_PART_NAME), "{e:#}");
    assert!(c.is_autocommit());
    assert_eq!(snapshot(&c), before);
    assert_eq!(schema(&c), objects);
    assert_eq!(recorded(&c), 0);
    c.execute_batch("DROP TABLE node_acceptance_new;").unwrap();
    drop(c);
    upgrade(&path);
    assert_eq!(snapshot(&Connection::open(&path).unwrap()), before);
}

/// A table with a column this rebuild does not know is refused by name rather
/// than copied without it.
#[test]
fn an_unknown_column_stops_the_rebuild_instead_of_being_dropped() {
    let (_dir, path) = populated();
    let c = Connection::open(&path).unwrap();
    c.execute_batch("ALTER TABLE node_claim_ops ADD COLUMN note TEXT;").unwrap();
    let before = snapshot(&c);
    let e = (NODES_REBUILD_PART.run)(&c, NODES_REBUILD_PART.args).unwrap_err().to_string();
    assert!(e.contains("node_claim_ops has columns") && e.contains("Nothing was changed"), "{e}");
    assert_eq!(snapshot(&c), before);
}

struct H {
    hub: Hub,
    _dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::in_memory(Config::for_home(dir.path())).unwrap();
        let h = H { hub, _dir: dir };
        h.sql(ADD_ORG).unwrap();
        h
    }

    fn sql(&self, sql: &str) -> Result<(), String> {
        let sql = sql.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute_batch(&sql)?)).map_err(|e| e.to_string())
    }

    fn text(&self, sql: &str) -> Option<String> {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    /// `node-1` in `org`, by SQL, with one row of each kind that names it,
    /// each written and then updated: both halves of every trimmed trigger run.
    fn node(&self, org: &str) -> String {
        let id = mint_node_id();
        self.sql(&format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id)
                 VALUES ('{org}', 'device-{org}', '{T}', '{T}', '{agent}');
             INSERT INTO nodes (org_id, node, agent, registered_at, updated_at, node_id)
                 VALUES ('{org}', 'node-1', 'device-{org}', '{T}', '{T}', '{id}');
             INSERT INTO agent_sessions (org_id, id, agent, kind, started_at, last_heartbeat_at)
                 VALUES ('{org}', 's-{org}', 'device-{org}', 'interactive', '{T}', '{T}');
             INSERT INTO node_dispatch (org_id, id, node, agent, backend, prompt, cwd, timeout_s, created_by,
                                        created_at, updated_at)
                 VALUES ('{org}', 'nd-{org}', 'node-1', 'device-{org}', 'codex', 'p', '/srv', 60, 'x', '{T}', '{T}');
             UPDATE node_dispatch SET node = node, task_id = NULL, run_id = NULL WHERE org_id = '{org}';
             INSERT INTO node_claim_ops (org_id, node, op_id, identity, issued_at, state, item_id, attempt,
                                         snapshot_json, created_at, updated_at, fence_expires_at)
                 VALUES ('{org}', 'node-1', 'op-1', 'device-{org}', 1, 'bound', 'nd-{org}', 1, '{{}}', '{T}', '{T}', 9);
             UPDATE node_claim_ops SET node = node, item_id = item_id WHERE org_id = '{org}';
             INSERT INTO node_acceptance (org_id, node, run_id, agent, state, complete_item_id, started_by,
                                          started_at, updated_at)
                 VALUES ('{org}', 'node-1', 'r-{org}', 'device-{org}', 'pending', 'nd-{org}', 'x', '{T}', '{T}');
             UPDATE node_acceptance SET node = node, complete_item_id = complete_item_id WHERE org_id = '{org}';
             INSERT INTO session_credentials (org_id, credential_id, token_sha256, agent_label, node, item_id,
                     attempt, tools_json, issued_by, issued_at, idle_expires_at, expires_at)
                 VALUES ('{org}', 'c-{org}', 'ch-{org}', 'device-{org}', 'node-1', 'nd-{org}', 1, '[]', 'x',
                     '{T}', '{T}', '{T}');
             INSERT INTO session_wake (org_id, session_id, node, updated_at)
                 VALUES ('{org}', 's-{org}', 'node-1', '{T}');
             UPDATE session_wake SET node = node, session_id = session_id WHERE org_id = '{org}';
             INSERT INTO session_wake_offers (org_id, offer_id, session_id, node, offered_seq, offered_at, expires_at)
                 VALUES ('{org}', 'o-{org}', 's-{org}', 'node-1', 1, 1.0, 2.0);
             UPDATE session_wake_offers SET node = node, session_id = session_id WHERE org_id = '{org}';",
            agent = mint_agent_id()
        ))
        .unwrap_or_else(|e| panic!("{org}: {e}"));
        id.to_string()
    }
}

/// The point of the slice: `node-1` in two organizations, each with a queue
/// item, a claim operation, an acceptance, a node credential and a session
/// wake, every one bound to its own organization's node. Neither can name the
/// other's id, item or session, and changing one leaves the other alone.
#[test]
fn node_1_lives_in_two_organizations_with_its_own_rows_in_each() {
    let h = H::new();
    let (a, b) = (h.node(DEFAULT_ORG), h.node(ORG_B));
    assert_ne!(a, b);
    for (org, other_org, id, other) in [(DEFAULT_ORG, ORG_B, &a, &b), (ORG_B, DEFAULT_ORG, &b, &a)] {
        for table in [
            "nodes",
            "node_dispatch",
            "node_claim_ops",
            "node_acceptance",
            "session_credentials",
            "session_wake",
            "session_wake_offers",
        ] {
            assert_eq!(
                h.text(&format!("SELECT node_id FROM {table} WHERE org_id = '{org}' AND node = 'node-1'"))
                    .as_ref(),
                Some(id),
                "{org}: {table}"
            );
        }
        // What the trimmed triggers still refuse, and what I5's do.
        for (sql, why) in [
            (
                format!(
                    "INSERT INTO node_claim_ops (org_id, node, op_id, identity, issued_at, state, created_at,
                                                 updated_at, fence_expires_at, node_id)
                     VALUES ('{org}', 'node-1', 'op-9', 'x', 1, 'pending', '{T}', '{T}', 9, '{other}')"
                ),
                "in this organization",
            ),
            (
                format!("UPDATE node_claim_ops SET item_id = 'nd-{other_org}' WHERE org_id = '{org}'"),
                "item belongs to another organization",
            ),
            (
                format!(
                    "UPDATE node_acceptance SET cancel_item_id = 'nd-{other_org}' WHERE org_id = '{org}'"
                ),
                "item belongs to another organization",
            ),
            (
                format!("UPDATE session_wake_offers SET session_id = 's-{other_org}' WHERE org_id = '{org}'"),
                "session belongs to another organization",
            ),
        ] {
            let e = h.sql(&sql).unwrap_err();
            assert!(e.contains(why), "{sql}: {e}");
        }
        // One name per organization, in any letter case.
        let e = h
            .sql(&format!(
                "INSERT INTO nodes (org_id, node, agent, registered_at, updated_at, node_id)
                 VALUES ('{org}', 'NODE-1', 'x', '{T}', '{T}', '{}')",
                mint_node_id()
            ))
            .unwrap_err();
        assert!(e.contains("UNIQUE") || e.contains("stranded"), "{e}");
    }
    // The rows of one are never the other's to move or replace.
    for bad in [
        format!("UPDATE nodes SET org_id = 'default' WHERE node_id = '{b}'"),
        format!(
            "INSERT OR REPLACE INTO nodes (org_id, node, agent, registered_at, updated_at, node_id)
             VALUES ('{ORG_B}', 'node-9', 'x', '{T}', '{T}', '{a}')"
        ),
        format!("UPDATE OR REPLACE nodes SET rowid = 1 WHERE node_id = '{b}'"),
        format!(
            "INSERT OR REPLACE INTO node_acceptance (rowid, org_id, node, run_id, agent, state, started_by,
                                                     started_at, updated_at)
             VALUES (1, '{ORG_B}', 'node-9', 'r', 'x', 'pending', 'x', '{T}', '{T}')"
        ),
    ] {
        assert!(h.sql(&bad).is_err(), "{bad}");
    }
    h.sql(&format!("UPDATE node_acceptance SET state = 'failed' WHERE org_id = '{ORG_B}'")).unwrap();
    h.sql(&format!("DELETE FROM nodes WHERE node_id = '{b}'")).unwrap();
    assert_eq!(
        h.text("SELECT state FROM node_acceptance WHERE org_id = 'default'").as_deref(),
        Some("pending")
    );
    assert_eq!(h.text("SELECT node_id FROM nodes WHERE node = 'node-1'"), Some(a.clone()));
    let open = "SELECT group_concat(id) FROM principal_names
                WHERE kind = 'node' AND label = 'node-1' AND to_at IS NULL";
    assert_eq!(h.text(open), Some(a), "only the deleted node's name interval closed");
}

/// A name stranded in one organization (its row removed by a `REPLACE` in an
/// older build) blocks that organization's name only.
#[test]
fn a_stranded_name_blocks_only_its_own_organization() {
    let h = H::new();
    h.sql(&format!(
        "INSERT INTO principal_names (org_id, kind, id, label, from_at)
             VALUES ('default', 'node', '{}', 'node-1', '{T}')",
        mint_node_id()
    ))
    .unwrap();
    let insert = |org: &str| {
        h.sql(&format!(
            "INSERT INTO nodes (org_id, node, agent, registered_at, updated_at, node_id)
             VALUES ('{org}', 'node-1', 'x', '{T}', '{T}', '{}')",
            mint_node_id()
        ))
    };
    insert(ORG_B).unwrap();
    assert!(insert(DEFAULT_ORG).unwrap_err().contains("stranded"));
}

/// The storage can hold a node name twice, and `node_register` puts it there
/// (slice I9): two nodes, neither changed by the other's registration.
/// Inside one organization it updates the row under the stored spelling, and
/// refuses another letter case rather than updating the row under it.
#[tokio::test]
async fn two_organizations_register_the_same_node_name_and_each_keeps_one_spelling() {
    let h = H::new();
    let reg = builtin_registry();
    let register = async |org: &str, node: &str, os: &str| -> Result<Value, UaError> {
        let who = Caller {
            label: format!("device-{org}"),
            kind: ActorKind::Agent,
            profile: Profile::Coordinator,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Mcp,
            org_id: org.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };
        reg.call(&h.hub, &who, "node_register", json!({ "node": node, "facts": { "os": os } })).await
    };
    register(DEFAULT_ORG, "node-1", "linux").await.unwrap();
    let row = "SELECT org_id || ' ' || node || ' ' || node_id || ' ' || json_extract(facts_json, '$.os')
               FROM nodes WHERE org_id = 'default'";
    let first = h.text(row).unwrap();
    // Another letter case is another organization's own business too.
    register(ORG_B, "NODE-1", "macos").await.unwrap();
    assert_eq!(h.text(row).unwrap(), first);
    for (org, node) in [(DEFAULT_ORG, "NODE-1"), (ORG_B, "node-1")] {
        let e = register(org, node, "macos").await.unwrap_err();
        assert_eq!(e.reason_code(), Some("name_taken"), "{org} {node}: {e:?}");
        assert_eq!(h.text(row).unwrap(), first);
        assert_eq!(h.text("SELECT CAST(COUNT(DISTINCT node_id) AS TEXT) FROM nodes").as_deref(), Some("2"));
    }
    register(DEFAULT_ORG, "node-1", "macos").await.unwrap();
    assert_eq!(h.text(row).unwrap(), first.replace("linux", "macos"), "updated in place, the id kept");
}
