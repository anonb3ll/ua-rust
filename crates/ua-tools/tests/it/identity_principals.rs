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

#[path = "../common/legacy_identity.rs"]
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
        principal_kind: None,
        principal_id: None,
        oauth: None,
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

/// The parts of slice M1 (people), registered after the tenant guards.
const M1_PARTS: [&str; 5] = [
    "organization.v2.people",
    "organization.v2.people.tenant",
    "organization.v1.tools.ui_sessions",
    "organization.v2.tools.ui_auth",
    "identity.v1.people",
];

/// Additive schema parts registered after M1.
const POST_M1_PARTS: [&str; 100] = [
    "oauth.v3.grant_approver_user_id",
    "memory.scope.v1",
    "memory.scope.v1.backfill",
    ua_store::org::NO_MOVE_PARTIAL_PREDICATE_PART.name,
    ua_tools::families::mcp::SCHEMA_V2_PRINCIPAL_IDS.name,
    ua_store::ledger_anchor::SCHEMA.name,
    ua_store::dispatch_halt::DISPATCH_HALT_PART.name,
    ua_tools::families::tasks::QUEUE_ORDER.name,
    ua_tools::families::memory::FEEDBACK_SCHEMA.name,
    ua_tools::families::memory::FEEDBACK_TENANT_PART.name,
    ua_tools::approvals::LEGACY_REQUESTER_SCHEMA.name,
    ua_tools::approvals::NOTICE_SCHEMA.name,
    ua_tools::families::messaging::MAILBOX_ADDRESS_SCHEMA.name,
    ua_tools::families::node_queue::REQUESTER_SCHEMA.name,
    ua_tools::families::governance::PRINCIPAL_IDS_SCHEMA.name,
    ua_tools::families::memory::EPISODES_PART.name,
    ua_tools::families::memory::LINKS_PART.name,
    ua_tools::families::memory::LINKS_TENANT_PART.name,
    ua_tools::families::workspace::outputs::SCHEMA.name,
    ua_tools::families::workspace::outputs::TENANT_PART.name,
    ua_tools::families::cost::SCHEMA.name,
    ua_tools::families::cost::TENANT_PART.name,
    ua_store::dispatch_halt::DISPATCH_RUN_HALT_PART.name,
    ua_store::dispatch_halt::DISPATCH_RUN_HALT_TENANT_PART.name,
    ua_org::ORG_APPROVAL_ROLES_PART.name,
    ua_org::ORG_KG_EXTRACTION_PART.name,
    ua_tools::families::memory::ENTITY_INDEX_PART.name,
    ua_tools::families::memory::TIER_PART.name,
    ua_store::kg::KNOWLEDGE_COLUMNS.name,
    ua_store::kg::ONTOLOGY_SCHEMA.name,
    ua_store::kg::ONTOLOGY_TENANT_PART.name,
    ua_store::kg::ALIASES_SCHEMA.name,
    ua_store::kg::ALIASES_TENANT_PART.name,
    ua_store::kg::FACTS_SCHEMA.name,
    ua_store::kg::FACTS_TENANT_PART.name,
    ua_store::kg::MERGES_SCHEMA.name,
    ua_store::kg::MERGES_TENANT_PART.name,
    ua_store::kg::INGEST_SCHEMA.name,
    ua_store::kg::INGEST_TENANT_PART.name,
    ua_tools::families::code::V2_SCHEMA.name,
    ua_tools::families::code::V2_TENANT_PART.name,
    ua_tools::families::code::V2_QUALIFIED.name,
    ua_tools::families::board::SCHEMA.name,
    ua_tools::families::board::TENANT_PART.name,
    ua_store::sessions::LINEAGE_SCHEMA.name,
    ua_store::handoff_bindings::SCHEMA.name,
    ua_store::handoff_bindings::TENANT_PART.name,
    ua_store::handoff_bindings::MERGE_EVIDENCE_SCHEMA.name,
    ua_org::schema::ORG_STEERING_PART.name,
    ua_store::steering::SCHEMA.name,
    ua_store::steering::TENANT_PART.name,
    ua_store::workflows::V4_SCHEMA.name,
    ua_store::workflows::V4_TENANT_PART.name,
    ua_store::computation::SCHEMA.name,
    ua_store::computation::TENANT_PART.name,
    ua_org::schema::ORG_STEERING_HALT_PART.name,
    ua_store::steering::DISPATCH_OUTPUT_ACTIVITY_SCHEMA.name,
    ua_store::steering::ACTIONS_SCHEMA.name,
    ua_store::steering::ACTIONS_TENANT_PART.name,
    ua_org::schema::ORG_APPROVAL_REUSABLE_PASSES_PART.name,
    ua_store::approvals::REUSABLE_PASSES_SCHEMA.name,
    ua_store::approvals::REUSABLE_PASSES_TENANT_PART.name,
    ua_store::metrics_store::METRICS_SCHEMA.name,
    ua_store::metrics_store::METRICS_TENANT_PART.name,
    ua_store::approvals::CALLER_PROVENANCE_SCHEMA.name,
    ua_store::handoff_bindings::MESSAGE_INDEX_SCHEMA.name,
    ua_store::profiles::SCHEMA.name,
    ua_store::profiles::TENANT_PART.name,
    ua_tools::families::tasks::DEPENDS_ON_GRAPH_ALL_ORGS_PART.name,
    ua_tools::families::tasks::SERVES_GOAL_GRAPH_ALL_ORGS.name,
    ua_tools::families::code::V3_SCHEMA.name,
    ua_tools::families::code::V3_TENANT_PART.name,
    ua_store::approvals::RESOLVER_INDEX_SCHEMA.name,
    ua_store::kg::CODE_SYMBOLS.name,
    ua_tools::families::code::V4_SCHEMA.name,
    ua_tools::families::code::V4_TENANT_PART.name,
    ua_tools::families::tokens::OAUTH_GRANT_LAST_USED_PART.name,
    ua_tools::families::code::V5_SCHEMA.name,
    ua_tools::families::code::V5_TENANT_PART.name,
    ua_store::approvals::RESOLVER_WINDOW_INDEX_SCHEMA.name,
    ua_store::principal_rebuild::AGENTS_REBUILD_PART.name,
    ua_tools::families::code::V6_SCHEMA.name,
    ua_tools::families::code::V6_TENANT_PART.name,
    ua_store::mcp_handles::SCHEMA.name,
    ua_store::mcp_handles::TENANT_PART.name,
    ua_store::node_rebuild::NODES_REBUILD_PART.name,
    ua_store::agent_sessions::DOING_SCHEMA.name,
    ua_store::questions::SCHEMA.name,
    ua_store::questions::TENANT_PART.name,
    ua_store::mcp_tasks::SCHEMA.name,
    ua_store::mcp_tasks::TENANT_PART.name,
    ua_tools::policy_binding::SCHEMA.name,
    ua_store::attempt_binding::SCHEMA.name,
    ua_store::org::APPROVER_PROFILE_PART.name,
    ua_store::approvals::OAUTH_GRANT_BINDING_SCHEMA.name,
    ua_tools::families::code::V7_SCHEMA.name,
    ua_store::task_review::TASK_REVIEW_PART.name,
    ua_tools::families::governance::PROPOSAL_PLANNED_RUN_PART.name,
    ua_store::plan_starts::SCHEMA.name,
    ua_store::plan_starts::TENANT_PART.name,
];

#[test]
fn a_fresh_store_gets_the_parts_and_reopening_applies_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    let names: Vec<&str> = ua_tools::schema_parts().iter().map(|p| p.name).collect();
    let at = names.iter().position(|n| *n == STORE_PART_NAME).unwrap();
    assert_eq!(names[at..at + 2], [STORE_PART_NAME, PRINCIPALS_PART_NAME], "store part first");
    // The two guard parts sweep the tenant tables the earlier parts converted,
    // so they run after all of them; everything between the store part and
    // them is an identity part. The M1 parts (people) follow the guards, and
    // any post-M1 additive parts follow M1.
    let tail = &names[at + 2..];
    let (tail, post_m1) = tail.split_at(tail.len().saturating_sub(POST_M1_PARTS.len()));
    assert_eq!(post_m1, POST_M1_PARTS, "post-M1 parts follow M1");
    let (tail, m1) = tail.split_at(tail.len().saturating_sub(M1_PARTS.len()));
    assert_eq!(m1, M1_PARTS, "the M1 parts follow the guards");
    let (identity, guard) = tail.split_at(tail.len().saturating_sub(2));
    assert!(
        identity.iter().all(|n| n.starts_with("identity.v1.")),
        "registered last; only the reference-id parts (I5) follow: {:?}",
        &names[at..]
    );
    assert_eq!(
        guard,
        [ua_store::org::NO_MOVE_PART.name, ua_store::org::NO_MOVE_UPDATE_PART.name],
        "the tenant guards run last"
    );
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
        // `agents_agent_id` and `nodes_node_id` became the primary keys
        // (slices I8a and I8b).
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
    assert!(ua_store::schema::unrecorded_parts(&conn, &ua_tools::schema_parts()).unwrap().is_empty());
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

// --- slice I6: the backfill and principal-birth propagation -----------------

use ua_store::principal_backfill::{
    BACKFILL_PART_NAME, CLASS_FORGET_REUSE, CLASS_NO_PRINCIPAL, IntervalStart, LabelAt, check_backfill,
    interval_start, label_at,
};

/// A token row the fixture does not write: one for the forget-and-reuse
/// label, issued long before the reuse, which must not bind to the new
/// holder.
const REUSE_TOKEN_HASH: &str = "fixture-reuse-token-hash";
/// A token for a label nothing holds, written before the backfill: below the
/// watermark, so a later principal of that name never takes it.
const EARLY_GHOST: &str = "early-ghost-1";

/// The I3 legacy fixture with its case-variant pairs resolved, upgraded
/// through I5d (no backfill yet), plus two pre-backfill tokens.
fn legacy_through_i5(path: &std::path::Path) {
    fx::build(path, &fx::parts_before_i4(ua_tools::schema_parts())).unwrap();
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute("DELETE FROM agents WHERE label = ?1", [fx::AGENT_B]).unwrap();
    conn.execute("DELETE FROM nodes WHERE node = ?1", [fx::NODE_B]).unwrap();
    for (label, hash) in [(fx::REUSED, REUSE_TOKEN_HASH), (EARLY_GHOST, "fixture-early-ghost-hash")] {
        fx::insert(
            &conn,
            "agent_tokens",
            &[
                ("agent_label", rusqlite::types::Value::Text(label.into())),
                ("token_hash", rusqlite::types::Value::Text(hash.into())),
                ("issued_by", rusqlite::types::Value::Text("operator".into())),
                ("issued_at", rusqlite::types::Value::Text("2025-01-01T00:00:00+00:00".into())),
            ],
        )
        .unwrap();
    }
    drop(conn);
    drop(ua_store::Db::open(path, &fx::parts_before_i6(ua_tools::schema_parts())).unwrap());
}

fn count(conn: &rusqlite::Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// The architecture card for I6: the legacy fixture's every principal gets
/// an id and one open interval, every label-resolved reference that can be
/// resolved is, dangling references are counted per class, the
/// forget-and-reuse label reads `unknown`, writer-passed pairs stay `NULL`,
/// and no table's rows or organizations change.
#[test]
fn the_backfill_resolves_the_legacy_fixture_and_counts_what_it_cannot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    legacy_through_i5(&path);
    let before = ua_store::identity::census_at(&path).unwrap();
    // Up to M1 (people), which `people_schema.rs` upgrades from this store.
    let through_i6: Vec<ua_store::Part> =
        ua_tools::schema_parts().into_iter().take_while(|p| p.name != M1_PARTS[0]).collect();
    let applied = {
        let mut conn = rusqlite::Connection::open(&path).unwrap();
        ua_store::schema::apply(&mut conn, &through_i6).unwrap()
    };
    // The tenant guards (`organization.v1.tenant_no_move` and
    // `organization.v1.tenant_no_move_update`) follow the backfill, so they
    // were pending too.
    assert_eq!(
        applied,
        [BACKFILL_PART_NAME, ua_store::org::NO_MOVE_PART.name, ua_store::org::NO_MOVE_UPDATE_PART.name],
        "only I6 and the guards were pending"
    );
    let after = ua_store::identity::census_at(&path).unwrap();
    for (table, census) in &before {
        if !["schema_parts", "schema_procedures", "event_log", "principal_names"].contains(&table.as_str()) {
            assert_eq!(after.get(table), Some(census), "{table}: rows and org_id distribution unchanged");
        }
    }

    let conn = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM agents"), fx::AGENT_ROWS as i64 - 1);
    assert_eq!(
        count(&conn, "SELECT COUNT(*) FROM agents WHERE agent_id IS NULL"),
        0,
        "every agent has an id"
    );
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM nodes WHERE node_id IS NULL"), 0, "every node has an id");
    for id in ["agent_id", "node_id"] {
        let n = count(
            &conn,
            &format!(
                "SELECT COUNT(DISTINCT {id}) FROM {}",
                if id == "agent_id" { "agents" } else { "nodes" }
            ),
        );
        assert!(n > 1, "{id}: distinct minted ids");
    }
    let check = check_backfill(&conn).unwrap();
    assert!(check.pass(), "gate 4 step 4: {check:?}");

    // Clean references resolve in the row's organization.
    let agent: String =
        conn.query_row("SELECT agent_id FROM agents WHERE label = ?1", [fx::AGENT], |r| r.get(0)).unwrap();
    let node: String =
        conn.query_row("SELECT node_id FROM nodes WHERE node = ?1", [fx::NODE], |r| r.get(0)).unwrap();
    for (sql, want) in [
        ("SELECT agent_id FROM agent_tokens WHERE token_hash = 'fixture-token-hash'", &agent),
        ("SELECT agent_id FROM agent_sessions", &agent),
        ("SELECT node_id FROM session_wake", &node),
        ("SELECT subject_id FROM oauth_tokens", &agent),
        ("SELECT memory_consolidator_id FROM orgs WHERE id = 'default'", &agent),
        ("SELECT recipient_id FROM message_index", &agent),
        ("SELECT target_id FROM skill_assignments", &agent),
    ] {
        let got: Option<String> = conn.query_row(sql, [], |r| r.get(0)).unwrap();
        assert_eq!(got.as_deref(), Some(want.as_str()), "{sql}");
    }
    let builder: String =
        conn.query_row("SELECT agent_id FROM agents WHERE label = ?1", [fx::AGENT_A], |r| r.get(0)).unwrap();
    assert_eq!(
        conn.query_row::<Option<String>, _, _>(
            "SELECT claimed_by_id FROM tasks WHERE claimed_by = ?1",
            [fx::AMBIGUOUS_REF.2],
            |r| r.get(0)
        )
        .unwrap()
        .as_deref(),
        Some(builder.as_str()),
        "the once-ambiguous reference resolves to the surviving row, case-insensitively"
    );

    // Dangling references, counted per table, column and class.
    let counters: Vec<(String, String, String, i64)> = conn
        .prepare(
            "SELECT table_name, column_name, class, count FROM identity_backfill_unresolved ORDER BY 1, 2, 3",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let has =
        |t: &str, c: &str, class: &str, n: i64| counters.contains(&(t.into(), c.into(), class.into(), n));
    assert!(has(fx::DANGLING_AGENT_REF.0, "to_agent_id", CLASS_NO_PRINCIPAL, 1), "{counters:?}");
    assert!(has(fx::DANGLING_NODE_REF.0, "node_id", CLASS_NO_PRINCIPAL, 1), "{counters:?}");
    // The early ghost token (no principal) and the reuse token (may predate
    // the reuse) are counted apart, never summed.
    assert!(has("agent_tokens", "agent_id", CLASS_NO_PRINCIPAL, 1), "{counters:?}");
    assert!(has("agent_tokens", "agent_id", CLASS_FORGET_REUSE, 1), "{counters:?}");
    let reuse_token: Option<String> = conn
        .query_row("SELECT agent_id FROM agent_tokens WHERE token_hash = ?1", [REUSE_TOKEN_HASH], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(reuse_token, None, "issued before the reuse: never bound to the new holder");

    // The forget-and-reuse label: no start, a marker naming the fixture's
    // forget event, and `unknown` for any time before the backfill saw it.
    let (seq, forget): (i64, String) = conn
        .query_row(
            "SELECT p.seq, (SELECT ulid FROM event_log WHERE channel = 'agent.lifecycle' \
                            AND json_extract(payload, '$.agent') = ?1) \
             FROM principal_names p WHERE p.label = ?1",
            [fx::REUSED],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    match interval_start(&conn, seq).unwrap() {
        Some(IntervalStart::Unknown { forget_event, .. }) => assert_eq!(forget_event, forget),
        other => panic!("an unknown start with its forget event, got {other:?}"),
    }
    assert_eq!(
        label_at(&conn, DEFAULT_ORG, "agent", fx::REUSED, "2025-01-01T00:00:00+00:00").unwrap(),
        LabelAt::Unknown
    );
    // Every other principal starts at its own creation time.
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM principal_names WHERE from_at IS NULL"), 1);
    let start: Option<String> = conn
        .query_row("SELECT from_at FROM principal_names WHERE label = ?1", [fx::AGENT], |r| r.get(0))
        .unwrap();
    assert_eq!(start.as_deref(), Some("2025-01-01T00:00:00+00:00"));

    // Writer-passed pairs (open question 14) are never filled, although
    // their labels resolve.
    for (table, column) in [
        ("approvals", "requested_by_id"),
        ("approvals", "resolved_by_id"),
        ("delegations", "from_agent_id"),
        ("memory", "author_id"),
        ("deliverable_releases", "requester_id"),
        ("deliverable_releases", "approver_id"),
        ("message_index", "sender_id"),
        ("relay_messages", "requested_by_id"),
        ("notify_outbox", "agent_id"),
        ("pending_notifications", "agent_id"),
        ("zulip_sends", "agent_id"),
        ("zulip_fetch_cursors", "agent_id"),
        ("vault_ingest_ledger", "agent_id"),
        ("org_role_grants", "principal_id"),
        ("org_role_grants", "added_by_id"),
        ("org_seats", "principal_id"),
        ("org_service_identities", "principal_id"),
    ] {
        assert!(count(&conn, &format!("SELECT COUNT(*) FROM {table}")) > 0, "{table} has rows");
        assert_eq!(
            count(&conn, &format!("SELECT COUNT(*) FROM {table} WHERE {column} IS NOT NULL")),
            0,
            "{table}.{column}"
        );
    }
    drop(conn);
    // Re-open: nothing pending, nothing changes.
    let again = ua_store::identity::census_at(&path).unwrap();
    drop(ua_store::Db::open(&path, &through_i6).unwrap());
    assert_eq!(ua_store::identity::census_at(&path).unwrap(), again);

    // Scope 1: the early ghost token is below the watermark, so a principal
    // born with that name later never takes it.
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute(
        "INSERT INTO agents (org_id, label, kind, known, created_at, updated_at, agent_id) \
         VALUES ('default', ?1, 'claude', 1, '2100-01-02T00:00:00+00:00', 't', ?2)",
        [EARLY_GHOST, ua_store::principals::mint_agent_id().as_str()],
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            &format!(
                "SELECT COUNT(*) FROM agent_tokens WHERE agent_label = '{EARLY_GHOST}' AND agent_id IS NULL"
            )
        ),
        1,
        "a pre-watermark NULL row never binds"
    );
}

/// `system_doctor` reports the backfill's counters to the hub reader, each
/// on its own.
#[tokio::test]
async fn system_doctor_reports_what_the_backfill_left_unresolved() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let cfg = Config::for_home(home.clone());
    legacy_through_i5(&cfg.db_path());
    let hub = Hub::open(cfg).unwrap();
    let reg = builtin_registry();
    let out = reg.call(&hub, &agent(FLEET, DEFAULT_ORG), "system_doctor", json!({})).await.unwrap();
    let counters = &out["database"]["identity_backfill_unresolved"];
    let rows = counters.as_array().unwrap_or_else(|| panic!("{out:#}"));
    assert!(
        rows.iter().any(|r| r["table"] == fx::DANGLING_AGENT_REF.0
            && r["class"] == CLASS_NO_PRINCIPAL
            && r["count"] == 1),
        "{counters:#}"
    );
    let database = out["checks"].as_array().unwrap().iter().find(|c| c["capability"] == "database").unwrap();
    let detail = database["detail"].as_str().unwrap();
    assert!(detail.contains("agent_tokens.agent_id forget_reuse=1"), "{detail}");
    assert!(detail.contains("agent_tokens.agent_id no_principal=1"), "{detail}");
}

/// Open question 15, option (a), through the tools: a token issued before
/// its agent row exists binds when the agent is born; the same label's token
/// in another organization never binds to it (two-organization negative).
#[tokio::test]
async fn a_token_issued_before_its_agent_binds_when_the_agent_is_born() {
    let h = H::new();
    let operator = Caller {
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        ..agent("operator", DEFAULT_ORG)
    };
    h.ok(&operator, "agent_token_issue", json!({ "agent_label": "late-1", "value": "l".repeat(40) })).await;
    h.sql(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
         VALUES ('org-b', 'late-1', 'org-b-late-hash', '2026-01-01T00:00:00+00:00')",
    )
    .unwrap();
    let ids = |h: &H| -> Vec<(String, Option<String>)> {
        h.hub
            .db()
            .read(|c| {
                let mut stmt = c.prepare(
                    "SELECT org_id, agent_id FROM agent_tokens WHERE agent_label = 'late-1' ORDER BY org_id",
                )?;
                Ok(stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?)
            })
            .unwrap()
    };
    assert_eq!(ids(&h), [(DEFAULT_ORG.into(), None), (ORG_B.into(), None)], "no agent row yet");
    h.ok(&agent("late-1", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    let id = h.principal("agent", "late-1").unwrap().0.unwrap();
    assert_eq!(
        ids(&h),
        [(DEFAULT_ORG.into(), Some(id)), (ORG_B.into(), None)],
        "bound at birth in its own organization; the other organization's row never"
    );
}

/// A forget and a reuse after the backfill: a row written after the old
/// holder's name was first held, and left `NULL`, does not bind to the new
/// holder.
#[tokio::test]
async fn a_forget_and_reuse_after_the_backfill_does_not_bind_the_old_row() {
    let h = H::new();
    let a = agent("reuse-me", DEFAULT_ORG);
    h.ok(&a, "agent_heartbeat", json!({})).await;
    let old = h.principal("agent", "reuse-me").unwrap().0.unwrap();
    // A row of the old holder's era its writer left without an id.
    h.sql(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
         VALUES ('default', 'reuse-me', 'era-hash', strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'))",
    )
    .unwrap();
    h.sql("UPDATE agent_tokens SET agent_id = NULL WHERE token_hash = 'era-hash'").unwrap();
    h.manage("agent_retire", json!({ "agent": "reuse-me", "reason": "test" })).await;
    h.manage("agent_forget", json!({ "agent": "reuse-me", "reason": "test" })).await;
    h.ok(&a, "agent_heartbeat", json!({})).await;
    let new = h.principal("agent", "reuse-me").unwrap().0.unwrap();
    assert_ne!(old, new);
    let era: Option<String> = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT agent_id FROM agent_tokens WHERE token_hash = 'era-hash'", [], |r| {
                r.get(0)
            })?)
        })
        .unwrap();
    assert_eq!(era, None, "the label's closed interval began before the row: never bound to the new holder");
}

/// `identity.v1.backfill` is released: its recorded checksum covers only its
/// name, version and arguments, never the SQL it generates, so the generator
/// can change for later backfill families without refusing a store that
/// already applied it. The released part's own DDL must still stay
/// byte-identical, so a fresh store and an upgraded one hold the same schema
/// objects under the same names. The checksum was taken at the release.
///
/// The DDL includes `tenant_sql`'s output for the part's marker table
/// (`principal_names_start_unknown`), so a deliberate change to `tenant_sql`
/// moves this hash. That is allowed only when an upgraded store converges on
/// the same objects. The hash was re-taken once, when
/// `organization.v1.tenant_no_move_update` (#2871) added
/// `principal_names_start_unknown_org_no_move_update` to `tenant_sql`: a store
/// that applied the backfill earlier gets the identical trigger from that
/// part's refresh, which runs last. Any other change to this hash is a change
/// to a released part.
#[test]
fn the_released_backfill_part_keeps_its_checksum_and_its_ddl() {
    use sha2::{Digest, Sha256};
    use ua_store::principal_backfill::BACKFILL_PART;
    const CHECKSUM: &str = "fd718404b96929223d80fbba942b2cc8dc0189cc81bd66938f6a6bcf4f2dbe9d";
    const DDL_SHA256: &str = "e6fb7882d2e292b78b4b382340e6f5eee6ad675515bd14c1dfa855c12a8cd001";
    let h = H::new();
    let (recorded, ddl): (String, String) = h
        .hub
        .db()
        .read(|c| {
            Ok((
                c.query_row(
                    "SELECT checksum FROM schema_parts WHERE name = ?1",
                    [BACKFILL_PART_NAME],
                    |r| r.get(0),
                )?,
                c.query_row(
                    "SELECT generated_sql FROM schema_procedures WHERE name = ?1",
                    [BACKFILL_PART_NAME],
                    |r| r.get(0),
                )?,
            ))
        })
        .unwrap();
    assert_eq!(ua_store::Part::from(BACKFILL_PART).checksum(), CHECKSUM, "the released part's checksum");
    assert_eq!(recorded, CHECKSUM, "the checksum a store records");
    assert_eq!(hex::encode(Sha256::digest(ddl.as_bytes())), DDL_SHA256, "the released part's DDL:\n{ddl}");
}
