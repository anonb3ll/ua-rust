//! Slice I8a of `docs/identity-migration.md` (`identity.v2.agents.rebuild`):
//! `agents` keyed by `agent_id`, `agent_lifecycle` and `session_profiles`
//! keyed inside their organization.
//!
//! The upgrade keeps every row, rowid and value and every index and trigger it
//! does not name; an interrupted or refused rebuild changes nothing; and two
//! organizations can each hold an `agent-1` with its own session, token,
//! lifecycle state, profile and session credential. The tools still refuse
//! the second one (slice I9), so those rows are written by SQL here. Every
//! value is fake.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use rusqlite::types::Value as Sql;
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_store::principal_rebuild::{AGENTS_REBUILD_PART, AGENTS_REBUILD_PART_NAME};
use ua_store::principals::mint_agent_id;
use ua_store::{Db, Part};
use ua_tools::{Hub, builtin_registry};

const ORG_B: &str = "org-b";
const T: &str = "2026-01-01T00:00:00+00:00";
const TABLES: [&str; 3] = ["agents", "agent_lifecycle", "session_profiles"];

/// The parts registered before this slice: a store as the build before it left it.
fn parts_before() -> Vec<Part> {
    ua_tools::schema_parts().into_iter().take_while(|p| p.name != AGENTS_REBUILD_PART_NAME).collect()
}

fn add_org(c: &Connection) {
    c.execute(
        "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
         VALUES (?1, ?1, 'Org B', 'active', '[\"developer\"]', ?2)",
        [ORG_B, T],
    )
    .unwrap();
}

/// A populated store of the earlier build: two organizations, a rowid gap, an
/// agent with no id (an import that stopped before minting it), a renamed
/// agent with a binding under each name, a label paused before it registered
/// and a person's binding (both without an id).
fn populated() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    drop(Db::open(&path, &parts_before()).unwrap());
    let c = Connection::open(&path).unwrap();
    add_org(&c);
    for (org, label) in
        [(DEFAULT_ORG, "gone-1"), (DEFAULT_ORG, "agent-1"), (DEFAULT_ORG, "old-name"), (ORG_B, "agent-2")]
    {
        c.execute(
            "INSERT INTO agents (org_id, label, kind, host, known, pid, created_at, updated_at, meta, agent_id)
             VALUES (?1, ?2, 'cli', 'box', 1, 42, ?3, ?3, '{\"k\":1}', ?4)",
            [org, label, T, mint_agent_id().as_str()],
        )
        .unwrap();
    }
    c.execute_batch(&format!(
        "INSERT INTO agents (label, created_at, updated_at) VALUES ('imported-1', '{T}', '{T}');
         INSERT INTO session_profiles (identity, session_key, profile, updated_at) VALUES
             ('old-name', 'k-1', 'research', '{T}'), ('agent-1', 'k-1', 'developer', '{T}'),
             ('Pat', 'k-1', 'operator', '{T}');
         INSERT INTO session_profiles (org_id, identity, session_key, profile, updated_at)
             VALUES ('{ORG_B}', 'agent-2', 'k-1', 'developer', '{T}');
         UPDATE agents SET label = 'new-name' WHERE label = 'old-name';
         INSERT INTO session_profiles (identity, session_key, profile, updated_at)
             VALUES ('new-name', 'k-1', 'developer', '{T}');
         INSERT INTO agent_lifecycle (agent, state, action, actor, since) VALUES
             ('Agent-1', 'paused', 'pause', 'operator', '{T}'), ('unseen-1', 'paused', 'pause', 'operator', '{T}');
         INSERT INTO agent_lifecycle (org_id, agent, state, action, actor, since)
             VALUES ('{ORG_B}', 'agent-2', 'retired', 'retire', 'x', '{T}');
         INSERT INTO agent_sessions (id, agent, kind, started_at, last_heartbeat_at)
             VALUES ('s-1', 'agent-1', 'interactive', '{T}', '{T}');
         INSERT INTO agent_tokens (agent_label, token_hash, issued_at) VALUES ('agent-1', 'h-1', '{T}');
         DELETE FROM agents WHERE label = 'gone-1';"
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
    TABLES
        .iter()
        .chain(&["agent_sessions", "agent_tokens", "principal_names", "orgs"])
        .map(|t| rows(c, t))
        .collect()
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
    c.query_row("SELECT COUNT(*) FROM schema_parts WHERE name = ?1", [AGENTS_REBUILD_PART_NAME], |r| r.get(0))
        .unwrap()
}

fn pragma(c: &Connection, name: &str) -> i64 {
    c.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0)).unwrap()
}

/// Opens the store with the parts up to and including the rebuild: a part
/// registered after it is not this slice's change.
fn upgrade(path: &Path) {
    let mut parts = parts_before();
    parts.push(AGENTS_REBUILD_PART.into());
    drop(Db::open(path, &parts).unwrap());
}

#[test]
fn the_upgrade_keeps_every_row_rowid_and_value_under_the_new_keys() {
    let (_dir, path) = populated();
    let (before, old) = {
        let c = Connection::open(&path).unwrap();
        assert_eq!(key(&c, "agents"), ["label"]);
        (snapshot(&c), schema(&c))
    };
    assert_eq!(before[0].len(), 4, "a row was deleted, so the rowids have a gap");
    assert_eq!(before[0][0]["#"], Sql::Integer(2));
    for _ in 0..2 {
        upgrade(&path);
        let c = Connection::open(&path).unwrap();
        assert_eq!(snapshot(&c), before);
        assert_eq!(recorded(&c), 1);
    }
    let c = Connection::open(&path).unwrap();
    assert_eq!(key(&c, "agents"), ["agent_id"]);
    assert_eq!(key(&c, "agent_lifecycle"), ["org_id", "agent"]);
    assert_eq!(key(&c, "session_profiles"), ["org_id", "identity", "session_key"]);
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

    // The lookups the old key served still search an index.
    for (sql, index) in [
        ("SELECT * FROM agents WHERE org_id = 'default' AND label = 'agent-1'", "idx_agents_org_label"),
        (
            "SELECT * FROM agents WHERE org_id = 'default' AND label = 'x' COLLATE NOCASE",
            "agents_org_label_nocase",
        ),
        (
            "SELECT * FROM agent_lifecycle WHERE org_id = 'default' AND agent = 'agent-1'",
            "org_id=? AND agent=?",
        ),
        (
            "SELECT * FROM session_profiles WHERE org_id = 'default' AND identity = 'x' AND session_key = 'k'",
            "org_id=? AND identity=? AND session_key=?",
        ),
    ] {
        let plan: String =
            c.query_row(&format!("EXPLAIN QUERY PLAN {sql}"), [], |r| r.get("detail")).unwrap();
        assert!(plan.starts_with("SEARCH") && plan.contains(index), "{sql}: {plan}");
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
    assert_eq!(
        gone,
        BTreeSet::from([
            "agent_lifecycle_org_parent",
            "agent_lifecycle_org_parent_update",
            "agent_tokens_org_parent",
            "agent_tokens_org_parent_update",
            "agents_agent_id",
            "session_profiles_org_parent",
            "session_profiles_org_parent_update",
        ])
    );
    assert_eq!(added, BTreeSet::from(["idx_agents_org_label"]));
    assert_eq!(
        changed,
        BTreeSet::from([
            "agent_lifecycle",
            "agent_lifecycle_org_no_move",
            "agent_lifecycle_org_no_move_update",
            "agent_sessions_org_parent",
            "agent_sessions_org_parent_update",
            "agents",
            "agents_org_no_move",
            "agents_org_no_move_update",
            "agents_rename_replace_refused",
            "agents_replace_refused",
            "session_credentials_org_parent",
            "session_credentials_org_parent_update",
            "session_profiles",
            "session_profiles_org_no_move",
            "session_profiles_org_no_move_update",
        ])
    );
}

/// The process died after the rebuild committed and before the part was
/// recorded: the next open finds the new keys, changes nothing and records it.
#[test]
fn an_interrupted_rebuild_re_runs_without_changing_a_row() {
    let (_dir, path) = populated();
    let (rebuilt, objects) = {
        let c = Connection::open(&path).unwrap();
        (AGENTS_REBUILD_PART.run)(&c, AGENTS_REBUILD_PART.args).unwrap();
        assert_eq!(recorded(&c), 0);
        // Written before the restart, by hand: kept.
        c.execute("UPDATE agents SET host = 'elsewhere' WHERE label = 'agent-1'", []).unwrap();
        (snapshot(&c), schema(&c))
    };
    upgrade(&path);
    let c = Connection::open(&path).unwrap();
    assert_eq!(snapshot(&c), rebuilt);
    assert_eq!(schema(&c), objects);
    assert_eq!(recorded(&c), 1);
}

/// A rebuild that fails part way, here on the last table, rolls all three
/// back and puts the connection's settings back as it found them.
#[test]
fn a_failed_rebuild_changes_nothing_and_restores_the_connection() {
    let (_dir, path) = populated();
    let mut c = Connection::open(&path).unwrap();
    c.execute_batch("CREATE TABLE session_profiles_new (x);").unwrap();
    let (before, objects) = (snapshot(&c), schema(&c));
    for (foreign_keys, legacy_alter) in [(1, 0), (0, 1)] {
        c.execute_batch(&format!(
            "PRAGMA foreign_keys = {foreign_keys}; PRAGMA legacy_alter_table = {legacy_alter};"
        ))
        .unwrap();
        let e = ua_store::schema::apply(&mut c, &ua_tools::schema_parts()).unwrap_err();
        assert!(format!("{e:#}").contains(AGENTS_REBUILD_PART_NAME), "{e:#}");
        assert!(c.is_autocommit());
        assert_eq!(
            (pragma(&c, "foreign_keys"), pragma(&c, "legacy_alter_table")),
            (foreign_keys, legacy_alter)
        );
        assert_eq!(snapshot(&c), before);
        assert_eq!(schema(&c), objects);
        assert_eq!(recorded(&c), 0);
    }
    // The cause removed, the same store upgrades.
    c.execute_batch("DROP TABLE session_profiles_new;").unwrap();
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
    c.execute_batch("ALTER TABLE agent_lifecycle ADD COLUMN note TEXT;").unwrap();
    let before = snapshot(&c);
    let e = (AGENTS_REBUILD_PART.run)(&c, AGENTS_REBUILD_PART.args).unwrap_err().to_string();
    assert!(e.contains("agent_lifecycle has columns") && e.contains("Nothing was changed"), "{e}");
    assert_eq!(snapshot(&c), before);
}

struct H {
    hub: Hub,
    _dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(set: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path());
        set(&mut cfg);
        let hub = Hub::in_memory(cfg).unwrap();
        let h = H { hub, _dir: dir };
        h.sql(&format!(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
             VALUES ('{ORG_B}', '{ORG_B}', 'Org B', 'active', '[\"developer\"]', '{T}')"
        ))
        .unwrap();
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

    /// `agent-1` in `org`, by SQL, with one row of each kind that names it.
    fn agent(&self, org: &str) -> String {
        let id = mint_agent_id();
        self.sql(&format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id)
                 VALUES ('{org}', 'agent-1', '{T}', '{T}', '{id}');
             INSERT INTO agent_sessions (org_id, id, agent, kind, started_at, last_heartbeat_at)
                 VALUES ('{org}', 's-{org}', 'agent-1', 'interactive', '{T}', '{T}');
             INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at)
                 VALUES ('{org}', 'agent-1', 'h-{org}', '{T}');
             INSERT INTO agent_lifecycle (org_id, agent, state, action, actor, since)
                 VALUES ('{org}', 'agent-1', 'active', 'resume', 'x', '{T}');
             INSERT INTO session_profiles (org_id, identity, session_key, profile, updated_at)
                 VALUES ('{org}', 'agent-1', 'k-1', 'developer', '{T}');
             INSERT INTO session_credentials (org_id, credential_id, token_sha256, agent_label, node, item_id,
                     attempt, tools_json, issued_by, issued_at, idle_expires_at, expires_at)
                 VALUES ('{org}', 'c-{org}', 'ch-{org}', 'agent-1', 'node-{org}', 'nd-{org}', 1, '[]', 'x',
                     '{T}', '{T}', '{T}');"
        ))
        .unwrap_or_else(|e| panic!("{org}: {e}"));
        id.to_string()
    }
}

/// The point of the slice: `agent-1` in two organizations, each with a
/// session, a token, a lifecycle row, a profile binding and a session
/// credential, every one bound to its own organization's agent. Neither can
/// name the other's id, and changing one leaves the other alone.
#[test]
fn agent_1_lives_in_two_organizations_with_its_own_rows_in_each() {
    let h = H::new();
    let (a, b) = (h.agent(DEFAULT_ORG), h.agent(ORG_B));
    assert_ne!(a, b);
    for (org, id, other) in [(DEFAULT_ORG, &a, &b), (ORG_B, &b, &a)] {
        for (table, label, column) in [
            ("agents", "label", "agent_id"),
            ("agent_sessions", "agent", "agent_id"),
            ("agent_tokens", "agent_label", "agent_id"),
            ("agent_lifecycle", "agent", "agent_id"),
            ("session_profiles", "identity", "principal_id"),
            ("session_credentials", "agent_label", "agent_id"),
        ] {
            assert_eq!(
                h.text(&format!(
                    "SELECT {column} FROM {table} WHERE org_id = '{org}' AND {label} = 'agent-1'"
                ))
                .as_ref(),
                Some(id),
                "{org}: {table}"
            );
        }
        let e = h
            .sql(&format!(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, agent_id)
                 VALUES ('{org}', 'agent-1', 'h-x', '{T}', '{other}')"
            ))
            .unwrap_err();
        assert!(e.contains("in this organization"), "{e}");
        // One name per organization, in any letter case.
        let e = h
            .sql(&format!(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id)
                 VALUES ('{org}', 'AGENT-1', '{T}', '{T}', '{}')",
                mint_agent_id()
            ))
            .unwrap_err();
        assert!(e.contains("UNIQUE") || e.contains("stranded"), "{e}");
    }
    // The rows of one are never the other's to move or replace.
    for bad in [
        format!("UPDATE agents SET org_id = 'default' WHERE agent_id = '{b}'"),
        format!(
            "INSERT OR REPLACE INTO agents (org_id, label, created_at, updated_at, agent_id)
             VALUES ('{ORG_B}', 'agent-9', '{T}', '{T}', '{a}')"
        ),
        format!("UPDATE OR REPLACE agents SET rowid = 1 WHERE agent_id = '{b}'"),
        "INSERT OR REPLACE INTO agent_lifecycle (rowid, org_id, agent, state, action, actor, since)
             VALUES (1, 'org-b', 'agent-9', 'paused', 'pause', 'x', 't')"
            .to_string(),
    ] {
        assert!(h.sql(&bad).is_err(), "{bad}");
    }
    h.sql(&format!("UPDATE agent_lifecycle SET state = 'paused' WHERE org_id = '{ORG_B}'")).unwrap();
    h.sql(&format!("DELETE FROM agents WHERE agent_id = '{b}'")).unwrap();
    assert_eq!(
        h.text("SELECT state FROM agent_lifecycle WHERE org_id = 'default'").as_deref(),
        Some("active")
    );
    assert_eq!(h.text("SELECT agent_id FROM agents WHERE label = 'agent-1'"), Some(a.clone()));
    let open = "SELECT group_concat(id) FROM principal_names WHERE label = 'agent-1' AND to_at IS NULL";
    assert_eq!(h.text(open), Some(a), "only the deleted agent's name interval closed");
}

/// A name stranded in one organization (its row removed by a `REPLACE` in an
/// older build) blocks that organization's name only.
#[test]
fn a_stranded_name_blocks_only_its_own_organization() {
    let h = H::new();
    h.sql(&format!(
        "INSERT INTO principal_names (org_id, kind, id, label, from_at)
             VALUES ('default', 'agent', '{}', 'agent-1', '{T}')",
        mint_agent_id()
    ))
    .unwrap();
    let insert = |org: &str| {
        h.sql(&format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id)
             VALUES ('{org}', 'agent-1', '{T}', '{T}', '{}')",
            mint_agent_id()
        ))
    };
    insert(ORG_B).unwrap();
    assert!(insert(DEFAULT_ORG).unwrap_err().contains("stranded"));
}

/// The storage can hold a label twice; the tools still refuse to put it there
/// (slice I9 lifts that), and leave the holder's rows as they were.
#[tokio::test]
async fn the_tools_still_keep_agent_labels_hub_wide() {
    let h = H::new();
    let reg = builtin_registry();
    let who = |org: &str| Caller {
        label: "agent-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
    };
    let call = async |org: &str, tool: &str, args: Value| -> Result<Value, UaError> {
        reg.call(&h.hub, &who(org), tool, args).await
    };
    call(DEFAULT_ORG, "agent_heartbeat", json!({ "kind": "cli" })).await.unwrap();
    for (tool, args) in [("agent_heartbeat", json!({})), ("session_start", json!({ "kind": "interactive" }))]
    {
        let e = call(ORG_B, tool, args).await.unwrap_err();
        assert!(e.to_string().contains("is taken"), "{tool}: {e:?}");
    }
    assert_eq!(
        h.text("SELECT group_concat(org_id) FROM agents WHERE label = 'agent-1'").as_deref(),
        Some(DEFAULT_ORG)
    );
}

/// A label hub configuration reserves for the default organization, whose
/// stale agent row is in another one: `require_label_free` lets it through, so
/// the triggers this slice drops were what refused it a lifecycle row, a token
/// and a profile. The tools refuse those themselves now, before any write.
#[tokio::test]
async fn a_reserved_label_with_a_stale_row_elsewhere_is_still_refused() {
    let h = H::with(|cfg| {
        cfg.profiles.insert("agent-1".into(), "coordinator".into());
        cfg.human_identities = vec!["operator".into()];
        cfg.lifecycle_operators = Some(vec!["operator".into()]);
    });
    h.sql(&format!(
        "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id)
             VALUES ('{ORG_B}', 'AGENT-1', '{T}', '{T}', '{}')",
        mint_agent_id()
    ))
    .unwrap();
    let reg = builtin_registry();
    let op = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
    };
    let manage =
        |action: &str| json!({ "action": action, "params": { "agent": "agent-1", "reason": "stale" } });
    for (tool, args) in [
        ("coordination_manage", manage("agent_pause")),
        ("coordination_manage", manage("agent_retire")),
        ("agent_token_issue", json!({ "agent_label": "agent-1", "value": "v".repeat(40) })),
    ] {
        let e = reg.call(&h.hub, &op, tool, args.clone()).await.unwrap_err();
        assert_eq!(e.reason_code(), Some("agent_label_blocked"), "{tool} {args}: {e:?}");
    }
    let agent = Caller {
        label: "agent-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        session_key: Some("k-1".into()),
        ..op.clone()
    };
    let e =
        reg.call(&h.hub, &agent, "profile_activate", json!({ "profile": "developer" })).await.unwrap_err();
    assert_eq!(e.reason_code(), Some("agent_label_blocked"), "{e:?}");
    for table in ["agent_lifecycle", "agent_tokens", "session_profiles"] {
        assert_eq!(
            h.text(&format!("SELECT CAST(COUNT(*) AS TEXT) FROM {table}")).as_deref(),
            Some("0"),
            "{table}"
        );
    }
}
