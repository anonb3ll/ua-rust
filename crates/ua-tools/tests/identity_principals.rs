//! Principal ids and the name timeline (`docs/identity-migration.md`, slice
//! I4): the parts `identity.v1.store` and `identity.v1.principals`.
//!
//! - a fresh store gets the columns, keys and triggers, and re-opening it
//!   applies nothing;
//! - the I3 legacy fixture's case-variant pairs make the procedure refuse,
//!   naming the rows, and change nothing; once resolved, the store upgrades
//!   and its existing rows keep a `NULL` id (no backfill: slice I6);
//! - a new agent and a new node get an id at creation, and the timeline
//!   records the name from the row's creation time; forget closes it and a
//!   re-registration is a new principal with a new id;
//! - the triggers refuse an id change and any timeline rewrite;
//! - a same-organization case variant is refused `name_taken`.
//!
//! Reads do not switch to ids here (slice I7).

#[path = "common/legacy_identity.rs"]
mod legacy_identity;

use legacy_identity as fx;
use serde_json::{Value, json};
use ua_core::names::{AgentId, NodeId};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_store::principals::{PRINCIPALS_PART_NAME, STORE_PART_NAME};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";
const FLEET: &str = "fleet-bot";

fn agent(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
    }
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

fn facts() -> Value {
    json!({
        "backends": ["codex"],
        "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
        "node_features": [],
    })
}

struct H {
    hub: Hub,
    reg: Registry,
}

impl H {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.lifecycle_operators = Some(vec![FLEET.into()]);
        let hub = Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
                     VALUES (?1, ?1, 'Org', 'active', '[\"developer\",\"coordinator\"]', '2026-01-01T00:00:00+00:00')",
                    [ORG_B],
                )?;
                Ok(())
            })
            .unwrap();
        Self { hub, reg: builtin_registry() }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{}/{}: {tool}({args}) failed: {e:?}", who.org_id, who.label),
        }
    }

    async fn manage(&self, action: &str, params: Value) -> Value {
        self.ok(
            &agent(FLEET, DEFAULT_ORG),
            "coordination_manage",
            json!({ "action": action, "params": params }),
        )
        .await
    }

    /// `(id, created)` of the agent or node row `name` holds (exact).
    fn principal(&self, kind: &str, name: &str) -> Option<(Option<String>, String)> {
        let sql = match kind {
            "agent" => "SELECT agent_id, created_at FROM agents WHERE label = ?1",
            _ => "SELECT node_id, registered_at FROM nodes WHERE node = ?1",
        };
        self.hub
            .db()
            .read(|c| {
                use rusqlite::OptionalExtension;
                Ok(c.query_row(sql, [name], |r| Ok((r.get(0)?, r.get(1)?))).optional()?)
            })
            .unwrap()
    }

    /// Every interval of `id`: `(org_id, label, from_at, to_at)`, in order.
    fn intervals(&self, kind: &str, id: &str) -> Vec<(String, String, Option<String>, Option<String>)> {
        let (kind, id) = (kind.to_string(), id.to_string());
        self.hub
            .db()
            .read(move |c| {
                let mut stmt = c.prepare(
                    "SELECT org_id, label, from_at, to_at FROM principal_names WHERE kind = ?1 AND id = ?2 ORDER BY seq",
                )?;
                let rows = stmt
                    .query_map([&kind, &id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap()
    }

    fn sql(&self, sql: &str) -> Result<usize, String> {
        let sql = sql.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute(&sql, [])?)).map_err(|e| e.to_string())
    }
}

fn has(conn: &rusqlite::Connection, kind: &str, name: &str) -> bool {
    conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = ?1 AND name = ?2", [kind, name], |r| {
        r.get::<_, i64>(0)
    })
    .unwrap()
        == 1
}

#[test]
fn a_fresh_store_gets_the_parts_and_reopening_applies_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    let names: Vec<&str> = ua_tools::schema_parts().iter().map(|p| p.name).collect();
    let at = names.iter().position(|n| *n == STORE_PART_NAME).unwrap();
    assert_eq!(names[at..at + 2], [STORE_PART_NAME, PRINCIPALS_PART_NAME], "store part first");
    // The guard part sweeps the tenant tables the earlier parts converted, so it
    // runs after all of them; everything between the store part and it is an
    // identity part.
    let tail = &names[at + 2..];
    let (identity, guard) = tail.split_at(tail.len().saturating_sub(1));
    assert!(
        identity.iter().all(|n| n.starts_with("identity.v1.")),
        "registered last; only the reference-id parts (I5) follow: {:?}",
        &names[at..]
    );
    assert_eq!(guard, [ua_store::org::NO_MOVE_PART.name], "the tenant guard runs last");
    drop(ua_store::Db::open(&path, &ua_tools::schema_parts()).unwrap());
    let conn = rusqlite::Connection::open(&path).unwrap();
    for (table, col) in [("agents", "agent_id"), ("nodes", "node_id")] {
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2", [table, col], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(n, 1, "{table}.{col}");
    }
    for index in [
        "agents_agent_id",
        "nodes_node_id",
        "agents_org_label_nocase",
        "nodes_org_node_nocase",
        "principal_names_open_label",
        "principal_names_open_id",
    ] {
        assert!(has(&conn, "index", index), "{index}");
    }
    for trigger in [
        "agents_agent_id_immutable",
        "nodes_node_id_immutable",
        "agents_name_open",
        "nodes_name_open",
        "agents_name_close",
        "nodes_name_close",
        "principal_names_append_only",
        "principal_names_no_delete",
        "principal_names_org_exists",
        "principal_names_org_immutable",
    ] {
        assert!(has(&conn, "trigger", trigger), "{trigger}");
    }
    drop(conn);
    let conn = rusqlite::Connection::open(&path).unwrap();
    assert!(ua_store::schema::unrecorded_parts(&conn, &names).unwrap().is_empty());
    drop(conn);
    // Re-open: idempotent.
    drop(ua_store::Db::open(&path, &ua_tools::schema_parts()).unwrap());
}

/// The architecture read's condition 1: the refusal fires on the I3 legacy
/// fixture's own case-variant pairs, names them by organization and rowid,
/// and changes nothing.
#[test]
fn the_legacy_fixture_is_refused_on_its_case_variant_pairs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    fx::build(&path, &fx::parts_before_i4(ua_tools::schema_parts())).unwrap();
    let pairs = ua_store::principals::case_collisions_at(&path).unwrap();
    assert_eq!(pairs.len(), 2, "{pairs:?}");
    let conn = rusqlite::Connection::open(&path).unwrap();
    for (pair, table, column, (a, b)) in [
        (&pairs[0], "agents", "label", (fx::AGENT_A, fx::AGENT_B)),
        (&pairs[1], "nodes", "node", (fx::NODE_A, fx::NODE_B)),
    ] {
        assert_eq!((pair.table, pair.org_id.as_str()), (table, DEFAULT_ORG));
        let name = |rowid: i64| -> String {
            conn.query_row(&format!("SELECT {column} FROM {table} WHERE rowid = ?1"), [rowid], |r| r.get(0))
                .unwrap()
        };
        assert_eq!((name(pair.rowid), name(pair.other_rowid)), (a.to_string(), b.to_string()));
    }
    drop(conn);

    let err = ua_store::Db::open(&path, &ua_tools::schema_parts()).map(drop).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains(PRINCIPALS_PART_NAME), "{err}");
    for pair in &pairs {
        assert!(err.contains(&pair.to_string()), "the refusal names {pair}: {err}");
    }
    assert!(err.contains("ua org identity-preflight"), "actionable: {err}");
    assert!(!err.contains(fx::AGENT_A) && !err.contains(fx::NODE_B), "rows, never names: {err}");

    let conn = rusqlite::Connection::open(&path).unwrap();
    let recorded: i64 = conn
        .query_row("SELECT COUNT(*) FROM schema_parts WHERE name LIKE 'identity.%'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(recorded, 0, "nothing recorded");
    assert!(!has(&conn, "table", "principal_names"), "nothing applied: the parts share one transaction");
}

#[test]
fn the_resolved_legacy_fixture_upgrades_without_a_backfill() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    fx::build(&path, &fx::parts_before_i4(ua_tools::schema_parts())).unwrap();
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute("DELETE FROM agents WHERE label = ?1", [fx::AGENT_B]).unwrap();
        conn.execute("DELETE FROM nodes WHERE node = ?1", [fx::NODE_B]).unwrap();
    }
    // I4's parts only: the reference ids after them (I5) are their own
    // slice's upgrade test (`agents_tenant.rs`).
    let i4 = fx::parts_before_i5a(ua_tools::schema_parts());
    let before = ua_store::identity::census_at(&path).unwrap();
    drop(ua_store::Db::open(&path, &i4).unwrap());
    let after = ua_store::identity::census_at(&path).unwrap();
    for (table, census) in &before {
        if !["schema_parts", "schema_procedures", "event_log"].contains(&table.as_str()) {
            assert_eq!(after.get(table), Some(census), "{table} unchanged");
        }
    }
    let conn = rusqlite::Connection::open(&path).unwrap();
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(count("SELECT COUNT(*) FROM agents"), fx::AGENT_ROWS as i64 - 1);
    assert_eq!(count("SELECT COUNT(*) FROM agents WHERE agent_id IS NOT NULL"), 0, "no backfill (I6)");
    assert_eq!(count("SELECT COUNT(*) FROM nodes WHERE node_id IS NOT NULL"), 0, "no backfill (I6)");
    assert_eq!(count("SELECT COUNT(*) FROM principal_names"), 0);
    drop(conn);
    drop(ua_store::Db::open(&path, &i4).unwrap());
}

#[tokio::test]
async fn a_new_agent_and_node_get_ids_and_the_timeline_records_their_creation() {
    let h = H::new();
    let a = agent("fresh-1", DEFAULT_ORG);
    h.ok(&a, "agent_heartbeat", json!({})).await;
    let (id, created) = h.principal("agent", "fresh-1").unwrap();
    let id = id.expect("a new agent has an id");
    id.parse::<AgentId>().unwrap();
    assert_eq!(
        h.intervals("agent", &id),
        [(DEFAULT_ORG.into(), "fresh-1".into(), Some(created.clone()), None)]
    );
    // A heartbeat keeps the id and opens nothing.
    h.ok(&a, "agent_heartbeat", json!({})).await;
    assert_eq!(h.principal("agent", "fresh-1").unwrap().0.as_deref(), Some(id.as_str()));
    assert_eq!(h.intervals("agent", &id).len(), 1);

    // Another organization's agent: its own id, its interval in its own
    // organization.
    h.ok(&agent("other-1", ORG_B), "agent_heartbeat", json!({})).await;
    let other = h.principal("agent", "other-1").unwrap().0.unwrap();
    assert_ne!(other, id);
    assert_eq!(h.intervals("agent", &other)[0].0, ORG_B);

    h.ok(&a, "node_register", json!({ "node": "fresh-node", "facts": facts() })).await;
    let (node_id, registered) = h.principal("node", "fresh-node").unwrap();
    let node_id = node_id.expect("a new node has an id");
    node_id.parse::<NodeId>().unwrap();
    assert_eq!(
        h.intervals("node", &node_id),
        [(DEFAULT_ORG.into(), "fresh-node".into(), Some(registered), None)]
    );
    // A re-registration keeps it.
    h.ok(&a, "node_register", json!({ "node": "fresh-node", "facts": facts() })).await;
    assert_eq!(h.principal("node", "fresh-node").unwrap().0.as_deref(), Some(node_id.as_str()));
    assert_eq!(h.intervals("node", &node_id).len(), 1);
}

#[tokio::test]
async fn forget_closes_the_name_and_a_reregistration_is_a_new_principal() {
    let h = H::new();
    let a = agent("gone-1", DEFAULT_ORG);
    h.ok(&a, "agent_heartbeat", json!({})).await;
    h.ok(&a, "node_register", json!({ "node": "gone-node", "facts": facts() })).await;
    let old_agent = h.principal("agent", "gone-1").unwrap().0.unwrap();
    let old_node = h.principal("node", "gone-node").unwrap().0.unwrap();

    h.manage("node_retire", json!({ "node": "gone-node", "reason": "test" })).await;
    h.manage("node_forget", json!({ "node": "gone-node", "reason": "test" })).await;
    h.manage("agent_retire", json!({ "agent": "gone-1", "reason": "test" })).await;
    h.manage("agent_forget", json!({ "agent": "gone-1", "reason": "test" })).await;
    for (kind, id) in [("agent", &old_agent), ("node", &old_node)] {
        let iv = h.intervals(kind, id);
        assert_eq!(iv.len(), 1, "{kind}");
        assert!(iv[0].3.is_some(), "{kind}: forget closes the interval");
    }

    h.ok(&a, "agent_heartbeat", json!({})).await;
    h.ok(&a, "node_register", json!({ "node": "gone-node", "facts": facts() })).await;
    let new_agent = h.principal("agent", "gone-1").unwrap().0.unwrap();
    let new_node = h.principal("node", "gone-node").unwrap().0.unwrap();
    assert_ne!(new_agent, old_agent, "a freed name is a new principal");
    assert_ne!(new_node, old_node);
    assert!(h.intervals("agent", &new_agent)[0].3.is_none());
    // The old id stays spent: its closed interval is kept.
    assert_eq!(h.intervals("agent", &old_agent).len(), 1);
    let e = h
        .sql(&format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
             VALUES ('default', 'reuse-old-id', '2026-01-01T00:00:00+00:00', 't', '{old_agent}')"
        ))
        .unwrap_err();
    assert!(e.contains("never reused"), "{e}");
}

#[tokio::test]
async fn the_triggers_refuse_id_updates_and_timeline_rewrites() {
    let h = H::new();
    h.ok(&agent("fixed-1", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    let other = ua_store::principals::mint_agent_id();
    let e = h
        .sql(&format!("UPDATE agents SET agent_id = '{}' WHERE label = 'fixed-1'", other.as_str()))
        .unwrap_err();
    assert!(e.contains("agent_id cannot change"), "{e}");
    let e = h.sql("UPDATE agents SET agent_id = NULL WHERE label = 'fixed-1'").unwrap_err();
    assert!(e.contains("agent_id cannot change"), "{e}");
    for sql in [
        "UPDATE principal_names SET label = 'renamed-1'",
        "UPDATE principal_names SET from_at = NULL",
        "UPDATE principal_names SET org_id = 'org-b'",
        "DELETE FROM principal_names",
    ] {
        assert!(h.sql(sql).is_err(), "{sql}");
    }
}

#[tokio::test]
async fn a_same_organization_case_variant_is_refused() {
    let h = H::new();
    h.ok(&agent("case-1", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    let e = h.call(&agent("CASE-1", DEFAULT_ORG), "agent_heartbeat", json!({})).await.unwrap_err();
    assert_eq!(reason(&e), "name_taken", "{e:?}");
    // Actionable: it names the stored spelling (the caller's own
    // organization's) and what to change.
    assert!(e.to_string().contains("as \"case-1\"") && e.to_string().contains("stored spelling"), "{e}");
    // A node case variant is refused the same way, by the org-local key.
    h.ok(&agent("case-1", DEFAULT_ORG), "node_register", json!({ "node": "case-node", "facts": facts() }))
        .await;
    let e = h
        .call(
            &agent("case-1", DEFAULT_ORG),
            "node_register",
            json!({ "node": "CASE-NODE", "facts": facts() }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "name_taken", "{e:?}");
    let n = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM agents", [], |r| r.get::<_, i64>(0))?))
        .unwrap();
    assert_eq!(n, 1, "nothing was written");
}

/// Replacing a principal row is not a supported write: `REPLACE` deletes the
/// old row without its delete trigger, so its interval would stay open with
/// no row. Refused with or without an id on the new row (ruling d2).
#[tokio::test]
async fn replacing_a_principal_row_is_refused() {
    let h = H::new();
    let a = agent("held-1", DEFAULT_ORG);
    h.ok(&a, "agent_heartbeat", json!({})).await;
    h.ok(&a, "node_register", json!({ "node": "held-node", "facts": facts() })).await;
    let id = h.principal("agent", "held-1").unwrap().0.unwrap();
    let fresh = ua_store::principals::mint_agent_id();
    for sql in [
        "INSERT OR REPLACE INTO agents (org_id, label, created_at, updated_at) \
         VALUES ('default', 'held-1', '2026-01-01T00:00:00+00:00', 't')"
            .to_string(),
        format!(
            "REPLACE INTO agents (org_id, label, created_at, updated_at, agent_id) \
             VALUES ('default', 'held-1', '2026-01-01T00:00:00+00:00', 't', '{}')",
            fresh.as_str()
        ),
        "REPLACE INTO nodes (org_id, node, agent, registered_at, updated_at) \
         VALUES ('default', 'held-node', 'held-1', '2026-01-01T00:00:00+00:00', 't')"
            .to_string(),
    ] {
        let e = h.sql(&sql).unwrap_err();
        assert!(e.contains("stranded") || e.contains("not supported"), "{sql}: {e}");
    }
    assert_eq!(h.principal("agent", "held-1").unwrap().0.as_deref(), Some(id.as_str()), "untouched");
    assert!(h.intervals("agent", &id)[0].3.is_none(), "still open, still its row's");
}

/// Interval stamps come from two clocks (ruling d2): `from_at` is the
/// writer's `created_at`, a close is SQLite's `now`. A close stamped before
/// its start is refused, so the delete that would make it fails.
#[tokio::test]
async fn a_close_stamped_before_its_start_is_refused() {
    let h = H::new();
    let id = ua_store::principals::mint_agent_id();
    h.sql(&format!(
        "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
         VALUES ('default', 'future-1', '2100-01-01T00:00:00+00:00', 't', '{}')",
        id.as_str()
    ))
    .unwrap();
    let e = h.sql("DELETE FROM agents WHERE label = 'future-1'").unwrap_err();
    assert!(e.contains("clock skew"), "{e}");
    assert!(h.intervals("agent", id.as_str())[0].3.is_none());
}

/// The generic agent read names its columns (ruling d9): the payload is the
/// pre-I4 shape, and a later column (`agent_id`) never widens it.
#[tokio::test]
async fn the_generic_agent_read_does_not_widen() {
    let h = H::new();
    let a = agent("shape-1", DEFAULT_ORG);
    h.ok(&a, "agent_heartbeat", json!({})).await;
    let got = h.ok(&a, "platform_object_get", json!({ "kind": "agent", "id": "shape-1" })).await;
    let object = &got["agent"];
    let mut keys: Vec<&str> = object.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "created_at",
            "first_seen",
            "host",
            "kind",
            "known",
            "label",
            "last_seen",
            "last_seen_via",
            "meta",
            "pid",
            "updated_at",
            "version"
        ],
        "{got}"
    );
}

/// The timeline guards answer with a typed, actionable code (schema review
/// S2): a forget whose close would stamp before the interval opened is
/// `clock_skew`; a registration over a name whose open interval lost its
/// row is `name_stranded`.
#[tokio::test]
async fn timeline_refusals_are_typed_and_say_what_to_do() {
    let h = H::new();
    // A row created "in the future" (the hub clock was stepped back).
    let id = ua_store::principals::mint_agent_id();
    h.sql(&format!(
        "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
         VALUES ('default', 'skewed-1', '2100-01-01T00:00:00+00:00', 't', '{}')",
        id.as_str()
    ))
    .unwrap();
    h.manage("agent_retire", json!({ "agent": "skewed-1", "reason": "test" })).await;
    let e = h
        .call(
            &agent(FLEET, DEFAULT_ORG),
            "coordination_manage",
            json!({ "action": "agent_forget", "params": { "agent": "skewed-1", "reason": "test" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "clock_skew", "{e:?}");
    assert!(e.to_string().contains("hub clock"), "{e}");
    assert!(h.principal("agent", "skewed-1").is_some(), "nothing was changed");

    // An open interval whose row is gone (only raw SQL can make one).
    h.sql(
        "INSERT INTO principal_names (org_id, kind, id, label, from_at) \
         VALUES ('default', 'agent', '0190a5b2-0000-7000-8000-00000000dead', 'stranded-1', '2026-01-01T00:00:00+00:00')",
    )
    .unwrap();
    let e = h.call(&agent("stranded-1", DEFAULT_ORG), "agent_heartbeat", json!({})).await.unwrap_err();
    assert_eq!(reason(&e), "name_stranded", "{e:?}");
    assert!(e.to_string().contains("to_at"), "{e}");
    assert!(h.principal("agent", "stranded-1").is_none(), "nothing was written");
}

/// A name interval's start is a storage-form timestamp or NULL (schema review
/// N1): an agent row carrying an id whose `created_at` is not
/// one cannot open its interval, so the insert is refused; a well-formed one
/// is accepted.
#[tokio::test]
async fn an_interval_start_must_be_a_storage_form_timestamp() {
    let h = H::new();
    let insert = |label: &str, created: &str| {
        h.sql(&format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
             VALUES ('default', '{label}', '{created}', 't', '{}')",
            ua_store::principals::mint_agent_id().as_str()
        ))
    };
    for bad in ["t0", "2026-01-01", "2026-01-01 00:00:00", "2026-01-01T00:00:00Z"] {
        let e = insert("shape-bad", bad).unwrap_err();
        assert!(e.contains("storage form"), "{bad}: {e}");
    }
    assert!(h.principal("agent", "shape-bad").is_none(), "nothing was written");
    insert("shape-good", "2026-01-01T00:00:00+00:00").unwrap();
    let (id, _) = h.principal("agent", "shape-good").unwrap();
    let iv = h.intervals("agent", &id.unwrap());
    assert_eq!(iv[0].2.as_deref(), Some("2026-01-01T00:00:00+00:00"));
}
