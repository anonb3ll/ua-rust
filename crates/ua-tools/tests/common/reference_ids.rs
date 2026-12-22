//! Slice I5b's reference-id checks (`docs/identity-migration.md`, I5), shared
//! by the family test files through `#[path]` beside
//! `common/legacy_identity.rs`, which the including crate declares as
//! `mod legacy_identity`.
//!
//! - [`upgrade`]: the legacy fixture, upgraded through I4 and then I5a, takes
//!   I5b: each family column, its index and triggers exist, every legacy row
//!   keeps a `NULL` id although its principal now has one, no table's rows or
//!   organizations change, and a re-open applies nothing.
//! - [`dual_write`]: in a two-organization store, a row written afterwards
//!   names the id its label resolves to in its own organization (in both),
//!   another organization's label resolves to nothing, and a set id that is
//!   another organization's, nobody's or a same-organization principal that
//!   disagrees with the label is refused with one message that names none of
//!   them. A writer-passed reference is never filled and accepts only an
//!   agreeing id.
//!
//! Rows are written by SQL: the dual-write is the triggers', so every writer
//! (tools, CLI, importer) reaches the same statements.
#![allow(dead_code)]

use rusqlite::Connection;
use rusqlite::types::Value;

use crate::legacy_identity as fx;

/// One reference of the I5b parts, as its argument spells it.
#[derive(Debug, Clone)]
pub struct Ref {
    pub table: String,
    pub label: String,
    pub id: String,
    /// The kind column of a `(kind, id)` pair.
    pub kind: Option<String>,
    pub node: bool,
    pub passed: bool,
    pub guard: Option<(String, String)>,
}

/// Every reference registered from I5b on, derived from the registered
/// parts: the work family, the parts of the crates that own `memory`,
/// `deliverable_releases` and `orgs`, the messaging family (I5c), the
/// organization registry (I5d), and any reference part registered after them.
/// I5a's credentials family comes before [`upgrade`]'s starting store.
pub fn all() -> Vec<Ref> {
    let parts = ua_tools::schema_parts();
    let from = parts
        .iter()
        .position(|p| p.name == ua_store::principal_refs::WORK_PART_NAME)
        .expect("the I5b work part is registered");
    ua_store::principal_refs::reference_parts(&parts[from..])
        .into_iter()
        .flat_map(|p| p.args.iter().copied())
        // An `org:` argument gives a table its `org_id`; it names no id.
        .filter(|a| !a.starts_with("org:"))
        .map(parse)
        .collect()
}

/// One reference argument, as its part lists it.
pub fn parse(arg: &str) -> Ref {
    let (cols, resolver) = arg.split_once('@').unwrap();
    let (table, cols) = cols.split_once('.').unwrap();
    let (label, id) = cols.split_once('>').unwrap();
    let (resolver, guard) = match resolver.split_once('?') {
        Some((r, g)) => {
            let (c, v) = g.split_once('=').unwrap();
            (r, Some((c.to_string(), v.to_string())))
        }
        None => (resolver, None),
    };
    let (resolver, passed) = match resolver.split_once(':') {
        Some((r, _)) => (r, true),
        None => (resolver, false),
    };
    // `principal_agent` is the same pair, checked for an agent only.
    let kind = matches!(resolver, "principal" | "principal_agent")
        .then(|| format!("{}_kind", id.strip_suffix("_id").unwrap()));
    Ref {
        table: table.into(),
        label: label.into(),
        id: id.into(),
        kind,
        node: resolver == "node",
        passed,
        guard,
    }
}

/// The references on `tables`.
pub fn of(tables: &[&str]) -> Vec<Ref> {
    let refs: Vec<Ref> = all().into_iter().filter(|r| tables.contains(&r.table.as_str())).collect();
    for t in tables {
        assert!(refs.iter().any(|r| r.table == *t), "{t} has no I5b reference");
    }
    refs
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn has(conn: &Connection, kind: &str, name: &str) -> bool {
    count(conn, &format!("SELECT COUNT(*) FROM sqlite_master WHERE type = '{kind}' AND name = '{name}'")) == 1
}

/// The upgrade of the legacy fixture through I4, I5a and then I5b, checked
/// for the references on `tables`.
pub fn upgrade(tables: &[&str]) {
    let refs = of(tables);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    // Through I5d: the reference parts' upgrade, before the backfill (I6),
    // which `identity_principals.rs` checks.
    let all = fx::parts_before_i6(ua_tools::schema_parts());
    let built = fx::build(&path, &fx::parts_before_i4(all.clone())).unwrap();
    for r in refs.iter().filter(|r| r.table != "orgs") {
        // `orgs` is not inserted: the fixture names the default
        // organization's consolidator (checked below with every table).
        assert!(built.filled.contains(&r.table.as_str()), "the legacy fixture fills {}", r.table);
    }
    // Resolve the fixture's case-variant pairs, apply I4 and give the clean
    // principals ids (as an I4 build's new rows have), then apply I5a: the
    // store I5b upgrades. A `NULL` below is the absence of a backfill (I6).
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute("DELETE FROM agents WHERE label = ?1", [fx::AGENT_B]).unwrap();
        conn.execute("DELETE FROM nodes WHERE node = ?1", [fx::NODE_B]).unwrap();
    }
    drop(ua_store::Db::open(&path, &fx::parts_before_i5a(all.clone())).unwrap());
    {
        let conn = Connection::open(&path).unwrap();
        for (label, id) in [
            (fx::AGENT, "0190a5b2-0000-7000-8000-00000000b001"),
            (fx::LEAD, "0190a5b2-0000-7000-8000-00000000b002"),
        ] {
            conn.execute("UPDATE agents SET agent_id = ?2 WHERE label = ?1", [label, id]).unwrap();
        }
        conn.execute(
            "UPDATE nodes SET node_id = '0190a5b2-0000-7000-8000-00000000b003' WHERE node = ?1",
            [fx::NODE],
        )
        .unwrap();
    }
    drop(ua_store::Db::open(&path, &fx::parts_before_i5b(all.clone())).unwrap());

    let before = ua_store::identity::census_at(&path).unwrap();
    drop(ua_store::Db::open(&path, &all).unwrap());
    let after = ua_store::identity::census_at(&path).unwrap();
    for (table, census) in &before {
        if !["schema_parts", "schema_procedures", "event_log"].contains(&table.as_str()) {
            let now = &after[table];
            if census.org_distribution.is_none() && now.org_distribution.is_some() {
                // A table the part gives `org_id` (`org:`): every row lands in
                // the default organization and none moves.
                assert_eq!(now.rows, census.rows, "{table}");
                assert_eq!(now.implied_distribution(), census.implied_distribution(), "{table}");
            } else {
                assert_eq!(now, census, "{table} unchanged");
            }
        }
    }

    let conn = Connection::open(&path).unwrap();
    for r in &refs {
        let (t, id) = (&r.table, &r.id);
        for col in r.kind.iter().chain([id]) {
            assert_eq!(
                count(&conn, &format!("SELECT COUNT(*) FROM pragma_table_info('{t}') WHERE name = '{col}'")),
                1
            );
        }
        let index = if t == "orgs" { format!("idx_{t}_{id}") } else { format!("idx_{t}_org_{id}") };
        assert!(has(&conn, "index", &index), "{index}");
        for suffix in ["org_parent", "org_parent_update"] {
            assert!(has(&conn, "trigger", &format!("{t}_{id}_{suffix}")), "{t}_{id}_{suffix}");
        }
        for suffix in ["fill", "follow"] {
            assert_eq!(has(&conn, "trigger", &format!("{t}_{id}_{suffix}")), !r.passed, "{t}_{id}_{suffix}");
        }
        assert!(
            count(&conn, &format!("SELECT COUNT(*) FROM {t} WHERE {} IS NOT NULL", r.label)) > 0,
            "{t} legacy rows"
        );
        assert_eq!(
            count(&conn, &format!("SELECT COUNT(*) FROM {t} WHERE {id} IS NOT NULL")),
            0,
            "{t}.{id}: no backfill"
        );
        if let Some(kind) = &r.kind {
            assert_eq!(count(&conn, &format!("SELECT COUNT(*) FROM {t} WHERE {kind} IS NOT NULL")), 0);
        }
    }
    drop(conn);
    // Re-open: idempotent.
    drop(ua_store::Db::open(&path, &all).unwrap());
}

/// One organization's principals in the [`store`].
pub struct Org {
    pub id: &'static str,
    pub agent: &'static str,
    pub agent_id: &'static str,
    /// A second agent of the same organization: an id that disagrees with
    /// the label.
    pub sibling: &'static str,
    pub sibling_id: &'static str,
    pub node: &'static str,
    pub node_id: &'static str,
    pub sibling_node: &'static str,
    pub sibling_node_id: &'static str,
}

pub const ORG_A: Org = Org {
    id: ua_core::DEFAULT_ORG,
    agent: "ref-a1",
    agent_id: "0190a5b2-0000-7000-8000-00000000c0a1",
    sibling: "ref-a2",
    sibling_id: "0190a5b2-0000-7000-8000-00000000c0a2",
    node: "ref-node-a1",
    node_id: "0190a5b2-0000-7000-8000-00000000c1a1",
    sibling_node: "ref-node-a2",
    sibling_node_id: "0190a5b2-0000-7000-8000-00000000c1a2",
};

pub const ORG_B: Org = Org {
    id: "org-refs-b",
    agent: "ref-b1",
    agent_id: "0190a5b2-0000-7000-8000-00000000c0b1",
    sibling: "ref-b2",
    sibling_id: "0190a5b2-0000-7000-8000-00000000c0b2",
    node: "ref-node-b1",
    node_id: "0190a5b2-0000-7000-8000-00000000c1b1",
    sibling_node: "ref-node-b2",
    sibling_node_id: "0190a5b2-0000-7000-8000-00000000c1b2",
};

/// An id no principal holds.
pub const NOBODY: &str = "0190a5b2-0000-7000-8000-00000000c0ff";

const AT: &str = "2026-01-01T00:00:00+00:00";

fn t(s: &str) -> Value {
    Value::Text(s.to_string())
}

/// A fresh store with every part, a second organization and two agents and
/// two nodes in each. The retired Zulip parts are included, as in a database
/// an earlier build made: their references are still written to and guarded.
pub fn store() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    let parts: Vec<ua_store::Part> =
        ua_tools::schema_parts().into_iter().map(ua_store::Part::as_released).collect();
    drop(ua_store::Db::open(&path, &parts).unwrap());
    let conn = Connection::open(&path).unwrap();
    conn.execute(
        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) VALUES (?1, ?1, 'B', '[]', ?2)",
        [ORG_B.id, AT],
    )
    .unwrap();
    for o in [&ORG_A, &ORG_B] {
        for (label, id) in [(o.agent, o.agent_id), (o.sibling, o.sibling_id)] {
            fx::insert(
                &conn,
                "agents",
                &[
                    ("label", t(label)),
                    ("kind", t("claude")),
                    ("known", Value::Integer(1)),
                    ("created_at", t(AT)),
                    ("updated_at", t(AT)),
                    ("org_id", t(o.id)),
                    ("agent_id", t(id)),
                ],
            )
            .unwrap();
        }
        for (node, id) in [(o.node, o.node_id), (o.sibling_node, o.sibling_node_id)] {
            fx::insert(
                &conn,
                "nodes",
                &[
                    ("node", t(node)),
                    ("agent", t(o.agent)),
                    ("registered_at", t(AT)),
                    ("updated_at", t(AT)),
                    ("org_id", t(o.id)),
                    ("node_id", t(id)),
                ],
            )
            .unwrap();
        }
    }
    (dir, conn)
}

fn uniq(prefix: &str) -> String {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    format!("{prefix}-{}", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

/// A task, hold or plan id no row holds (the families' own parent triggers
/// refuse only a parent of another organization).
fn spare_int() -> Value {
    Value::Integer(spare_int_raw())
}

fn spare_int_raw() -> i64 {
    static N: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(900_000);
    N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// `org`'s parent task (made on first use), for the tables whose `task_id`
/// is a foreign key.
fn parent_task(conn: &Connection, org: &Org) -> Value {
    let found: Option<i64> = conn
        .query_row(
            "SELECT id FROM tasks WHERE org_id = ?1 AND title = 'reference-id parent'",
            [org.id],
            |r| r.get(0),
        )
        .ok();
    Value::Integer(found.unwrap_or_else(|| {
        fx::insert(conn, "tasks", &[("title", t("reference-id parent")), ("org_id", t(org.id))]).unwrap()
    }))
}

/// `org`'s parent hold and dispatch run, likewise.
fn parent_hold(conn: &Connection, org: &Org) -> Value {
    let task = parent_task(conn, org);
    let found: Option<i64> =
        conn.query_row("SELECT id FROM task_holds WHERE org_id = ?1", [org.id], |r| r.get(0)).ok();
    Value::Integer(found.unwrap_or_else(|| {
        fx::insert(
            conn,
            "task_holds",
            &[
                ("root_task_id", task),
                ("mode", t("pause")),
                ("created_by", t("operator")),
                ("org_id", t(org.id)),
            ],
        )
        .unwrap()
    }))
}

fn parent_run(conn: &Connection, org: &Org) -> Value {
    let run = format!("parent-run-{}", org.id);
    let exists: bool = conn
        .query_row("SELECT COUNT(*) FROM dispatch_runs WHERE run_id = ?1", [&run], |r| r.get::<_, i64>(0))
        .unwrap()
        > 0;
    if !exists {
        let task = parent_task(conn, org);
        fx::insert(
            conn,
            "dispatch_runs",
            &[
                ("run_id", t(&run)),
                ("task_id", task),
                ("agent_label", t("spare-agent")),
                ("state", t("finished")),
                ("actor", t("operator")),
                ("org_id", t(org.id)),
            ],
        )
        .unwrap();
    }
    t(&run)
}

/// `org`'s office (made on first use), for a seat.
fn parent_office(conn: &Connection, org: &Org) -> Value {
    let id = format!("ref-office-{}", org.id);
    let exists: bool =
        conn.query_row("SELECT COUNT(*) FROM offices WHERE id = ?1", [&id], |r| r.get::<_, i64>(0)).unwrap()
            > 0;
    if !exists {
        fx::insert(
            conn,
            "offices",
            &[
                ("id", t(&id)),
                ("slug", t(&id)),
                ("name", t("Office")),
                ("profiles", t("[\"developer\"]")),
                ("org_id", t(org.id)),
            ],
        )
        .unwrap();
    }
    t(&id)
}

/// Tables whose key is `(org_id, label)` (the registry, until I8d): a second
/// row for the same label in an organization is a key conflict, not a test of
/// the reference.
const LABEL_KEYED: &[&str] = &["org_role_grants", "org_seats", "org_service_identities"];

/// The columns a row of `table` needs besides its reference under test.
/// Other references name principals nobody holds, so only the one under
/// test resolves.
fn template(conn: &Connection, table: &str, org: &Org) -> Vec<(&'static str, Value)> {
    let spare_agent = || t(&uniq("spare-agent"));
    let spare_node = || t(&uniq("spare-node"));
    match table {
        "session_profiles" => vec![("session_key", t(&uniq("session-key")))],
        "nodes" => vec![("node", spare_node()), ("registered_at", t(AT)), ("updated_at", t(AT))],
        "node_dispatch" => vec![
            ("id", t(&uniq("nd"))),
            ("node", spare_node()),
            ("agent", spare_agent()),
            ("created_by", t("operator")),
        ],
        "node_claim_ops" => vec![
            ("node", spare_node()),
            ("op_id", t(&uniq("op"))),
            ("identity", spare_agent()),
            ("issued_at", Value::Integer(1)),
            ("state", t("pending")),
            ("fence_expires_at", Value::Integer(1)),
        ],
        "node_acceptance" => vec![
            ("node", spare_node()),
            ("run_id", t(&uniq("run"))),
            ("agent", spare_agent()),
            ("state", t("pending")),
            ("started_by", t("operator")),
        ],
        "node_command" => vec![("item_id", t(&uniq("nd"))), ("owner_agent", spare_agent())],
        "node_command_notice" => vec![
            ("item_id", t(&uniq("nd"))),
            ("attempt", Value::Integer(1)),
            ("terminal", t("finished")),
            ("owner_agent", spare_agent()),
        ],
        "dispatch_runs" => vec![
            ("run_id", t(&uniq("run"))),
            ("task_id", parent_task(conn, org)),
            ("agent_label", spare_agent()),
            ("state", t("finished")),
            ("actor", t("operator")),
        ],
        "dispatch_receipts" => vec![
            ("run_id", parent_run(conn, org)),
            ("task_id", parent_task(conn, org)),
            ("agent_label", spare_agent()),
            ("reported_by", t("operator")),
        ],
        "tasks" => vec![("title", t("reference-id task"))],
        "task_hold_members" => {
            vec![
                ("hold_id", parent_hold(conn, org)),
                ("task_id", parent_task(conn, org)),
                ("status_at_hold", t("doing")),
            ]
        }
        "delegations" => vec![
            ("from_agent", spare_agent()),
            ("to_agent", spare_agent()),
            ("task_id", parent_task(conn, org)),
            ("task_spec", t("spec")),
        ],
        "approvals" => vec![("tool", t("fs_write"))],
        "harness_config_proposals" => vec![("id", t(&uniq("hcp"))), ("node", spare_node())],
        "harness_config_drift" => vec![("node", spare_node())],
        "harness_config_report_window" => vec![("node", spare_node()), ("window_start", t(AT))],
        "routines" => vec![
            ("title", t("reference-id routine")),
            ("trigger", t("api")),
            ("concurrency", t("skip")),
            ("catch_up", t("none")),
            ("owner", spare_agent()),
        ],
        "workflow_runs" => vec![
            ("run_id", t(&uniq("wf"))),
            ("owner", spare_agent()),
            ("status", t("done")),
            ("task_id", spare_int()),
        ],
        "plan_steps" => {
            let plan = uniq("plan");
            fx::insert(
                conn,
                "plans",
                &[("id", t(&plan)), ("goal", t("g")), ("author", t("operator")), ("org_id", t(org.id))],
            )
            .unwrap();
            vec![("plan_id", t(&plan)), ("step_idx", Value::Integer(0))]
        }
        "memory" => vec![("id", t(&uniq("mem"))), ("content", t("note")), ("visibility", t("org"))],
        "message_index" => vec![
            ("message_id", t(&uniq("m"))),
            ("recipient", spare_agent()),
            ("sender", spare_agent()),
            ("act", t("inform")),
            ("conversation_id", t(&uniq("c"))),
            ("event_seq", spare_int()),
        ],
        "relay_messages" => vec![
            ("target", t("owner/repo#1")),
            ("verdict", t("pass")),
            ("status", t("draft")),
            ("requested_by", spare_agent()),
        ],
        "notify_outbox" => vec![("kind", t("notify")), ("agent", spare_agent()), ("status", t("pending"))],
        "pending_notifications" => vec![("agent", spare_agent())],
        "zulip_sends" => vec![("agent_label", spare_agent()), ("status", t("sent"))],
        "zulip_fetch_cursors" => {
            vec![("agent_label", spare_agent()), ("channel", t(&uniq("channel"))), ("topic", t("topic"))]
        }
        "vault_ingest_ledger" => vec![("path", t(&uniq("inbox/note"))), ("agent", spare_agent())],
        "org_role_grants" => {
            vec![("label", spare_agent()), ("role", t("member")), ("added_by", spare_agent())]
        }
        "org_seats" => vec![
            ("label", spare_agent()),
            ("office_id", parent_office(conn, org)),
            ("profile", t("developer")),
            ("agent_kind", t("local")),
        ],
        "org_service_identities" => vec![("label", spare_agent())],
        "skill_assignments" => vec![
            ("skill_name", t(&uniq("skill"))),
            ("target_type", t("agent")),
            ("target", spare_agent()),
            ("assigned_by", t("operator")),
        ],
        "deliverable_releases" => {
            // A release needs its own file revision in its organization.
            let o = t(org.id);
            let d = fx::insert(
                conn,
                "deliverables",
                &[
                    ("task_id", spare_int()),
                    ("kind", t("file")),
                    ("title", t(&uniq("file"))),
                    ("created_by", t("operator")),
                    ("org_id", o.clone()),
                ],
            )
            .unwrap();
            let identity = format!("{:064x}", spare_int_raw());
            let rev = fx::insert(
                conn,
                "deliverable_revisions",
                &[
                    ("deliverable_id", Value::Integer(d)),
                    ("rev_no", Value::Integer(1)),
                    ("identity", t(&identity)),
                    ("producer", t("operator")),
                    ("org_id", o.clone()),
                ],
            )
            .unwrap();
            fx::insert(
                conn,
                "deliverable_files",
                &[
                    ("revision_id", Value::Integer(rev)),
                    ("source_path", t("out/report.md")),
                    ("size_bytes", Value::Integer(1)),
                    ("org_id", o),
                ],
            )
            .unwrap();
            vec![
                ("approval_id", spare_int()),
                ("revision_id", Value::Integer(rev)),
                ("requester", spare_agent()),
                ("approver", spare_agent()),
                ("destination", t(&uniq("dest"))),
                ("staging_id", t(&uniq("stage"))),
                ("payload", Value::Blob(b"bytes".to_vec())),
            ]
        }
        other => panic!("no template for {other}"),
    }
}

/// Insert a row of `r.table` in `org` whose reference `r` names `label`
/// (and, when given, carries `id`). Returns the rowid or the refusal.
fn write(conn: &Connection, r: &Ref, org: &Org, label: &str, id: Option<&str>) -> Result<i64, String> {
    let mut cols = template(conn, &r.table, org);
    cols.retain(|(c, _)| *c != r.label && Some((*c).to_string()) != r.guard.as_ref().map(|g| g.0.clone()));
    let mut cols: Vec<(String, Value)> = cols.into_iter().map(|(c, v)| (c.to_string(), v)).collect();
    cols.push((r.label.clone(), t(label)));
    cols.push(("org_id".into(), t(org.id)));
    if let Some((c, v)) = &r.guard {
        cols.push((c.clone(), t(v)));
    }
    if let Some(id) = id {
        cols.push((r.id.clone(), t(id)));
        if let Some(kind) = &r.kind {
            cols.push((kind.clone(), t(if r.node { "node" } else { "agent" })));
        }
    }
    let borrowed: Vec<(&str, Value)> = cols.iter().map(|(c, v)| (c.as_str(), v.clone())).collect();
    fx::insert(conn, &r.table, &borrowed).map_err(|e| e.to_string())
}

/// Insert a row of `r.table` in `org` whose label is `label` and whose
/// `(kind, id)` pair `r` is passed as `(kind, id)` (slice M1: a `user`
/// pair). Returns the rowid or the refusal.
pub fn write_pair(
    conn: &Connection,
    r: &Ref,
    org: &Org,
    label: &str,
    kind: &str,
    id: &str,
) -> Result<i64, String> {
    let kind_column = r.kind.clone().expect("a (kind, id) pair");
    let mut cols: Vec<(String, Value)> = template(conn, &r.table, org)
        .into_iter()
        .filter(|(c, _)| *c != r.label)
        .map(|(c, v)| (c.to_string(), v))
        .collect();
    cols.push((r.label.clone(), t(label)));
    cols.push(("org_id".into(), t(org.id)));
    cols.push((kind_column, t(kind)));
    cols.push((r.id.clone(), t(id)));
    let borrowed: Vec<(&str, Value)> = cols.iter().map(|(c, v)| (c.as_str(), v.clone())).collect();
    fx::insert(conn, &r.table, &borrowed).map_err(|e| e.to_string())
}

fn id_at(conn: &Connection, r: &Ref, rowid: i64) -> Option<String> {
    conn.query_row(&format!("SELECT {} FROM {} WHERE rowid = ?1", r.id, r.table), [rowid], |row| row.get(0))
        .unwrap()
}

/// The dual-write and agreement checks for every reference on `tables`.
pub fn dual_write(tables: &[&str]) {
    let (_dir, conn) = store();
    for r in of(tables) {
        if r.table == "orgs" {
            consolidator(&conn, &r);
        } else {
            check(&conn, &r);
        }
    }
}

fn check(conn: &Connection, r: &Ref) {
    let what = format!("{}.{}", r.table, r.id);
    let label = |o: &Org| if r.node { o.node } else { o.agent };
    let id = |o: &Org| if r.node { o.node_id } else { o.agent_id };
    let sibling_label = |o: &Org| if r.node { o.sibling_node } else { o.sibling };
    let sibling_id = |o: &Org| if r.node { o.sibling_node_id } else { o.sibling_id };

    // A row written now names its principal's id, in either organization;
    // the label matches without regard to letter case. A writer-passed
    // reference is never filled from its label.
    let mut first = None;
    for o in [&ORG_A, &ORG_B] {
        let rowid =
            write(conn, r, o, &label(o).to_uppercase(), None).unwrap_or_else(|e| panic!("{what}: {e}"));
        let want = (!r.passed).then(|| id(o).to_string());
        assert_eq!(id_at(conn, r, rowid), want, "{what} in {}", o.id);
        first.get_or_insert(rowid);
    }
    // Another organization's label resolves to nothing here (or the family's
    // own parent trigger refuses the name first).
    if let Ok(rowid) = write(conn, r, &ORG_A, label(&ORG_B), None) {
        assert_eq!(id_at(conn, r, rowid), None, "{what}: B's label in a default row");
    }

    // Agreement: B's id, an id nobody holds and a same-organization id the
    // label does not name are refused alike, and the refusal names none.
    let refused = |bad: &str| write(conn, r, &ORG_A, label(&ORG_A), Some(bad)).unwrap_err();
    let (theirs, nobody, sibling) = (refused(id(&ORG_B)), refused(NOBODY), refused(sibling_id(&ORG_A)));
    assert_eq!(theirs, nobody, "{what}");
    assert_eq!(theirs, sibling, "{what}");
    assert!(
        theirs.contains(&format!("{what} is not the")) && theirs.contains("in this organization"),
        "{theirs}"
    );
    for leak in [ORG_B.id, label(&ORG_B), id(&ORG_B), sibling_id(&ORG_A)] {
        assert!(!theirs.contains(leak), "{what}: {theirs}");
    }
    let first = first.unwrap();
    let set_kind = r.kind.as_ref().map(|k| format!("{k} = 'agent', ")).unwrap_or_default();
    let update = conn
        .execute(
            &format!("UPDATE {} SET {set_kind}{} = ?1 WHERE rowid = ?2", r.table, r.id),
            rusqlite::params![id(&ORG_B), first],
        )
        .unwrap_err()
        .to_string();
    assert!(update.contains(&format!("{what} is not the")), "{update}");

    if r.passed {
        if LABEL_KEYED.contains(&r.table.as_str()) && r.label == "label" {
            // The first row holds this label in this organization already.
            conn.execute(&format!("DELETE FROM {} WHERE rowid = ?1", r.table), [first]).unwrap();
        }
        // The writer passes the verified id: accepted when it agrees.
        let rowid = write(conn, r, &ORG_A, label(&ORG_A), Some(id(&ORG_A))).unwrap();
        assert_eq!(id_at(conn, r, rowid).as_deref(), Some(id(&ORG_A)), "{what}");
        // No follow trigger moves a passed id, so the check watches the
        // label: relabelling to a sibling, to another organization's agent or
        // to a person's label is refused while the id stays set. (A release
        // refuses every such update already, `deliverable_releases_fixed`.)
        if r.table != "deliverable_releases" {
            for other in [sibling_label(&ORG_A), label(&ORG_B), "operator"] {
                let e = conn
                    .execute(
                        &format!("UPDATE {} SET {} = ?1 WHERE rowid = ?2", r.table, r.label),
                        rusqlite::params![other, rowid],
                    )
                    .unwrap_err()
                    .to_string();
                assert!(e.contains(&format!("{what} is not the")), "{what} relabelled to {other}: {e}");
            }
            // The label and the id moving together, agreeing, is accepted.
            conn.execute(
                &format!("UPDATE {} SET {} = ?1, {} = ?2 WHERE rowid = ?3", r.table, r.label, r.id),
                rusqlite::params![sibling_label(&ORG_A), sibling_id(&ORG_A), rowid],
            )
            .unwrap();
            assert_eq!(id_at(conn, r, rowid).as_deref(), Some(sibling_id(&ORG_A)), "{what}");
        }
    } else {
        // The id follows its label.
        conn.execute(
            &format!("UPDATE {} SET {} = ?1 WHERE rowid = ?2", r.table, r.label),
            rusqlite::params![sibling_label(&ORG_A), first],
        )
        .unwrap();
        assert_eq!(id_at(conn, r, first).as_deref(), Some(sibling_id(&ORG_A)), "{what} follows");
    }
}

/// `orgs.memory_consolidator_id`: the row is the organization.
fn consolidator(conn: &Connection, r: &Ref) {
    let what = format!("{}.{}", r.table, r.id);
    let set = |org: &str, label: &str| {
        conn.execute(&format!("UPDATE orgs SET {} = ?1 WHERE id = ?2", r.label), [label, org]).unwrap();
        conn.query_row(&format!("SELECT {} FROM orgs WHERE id = ?1", r.id), [org], |row| {
            row.get::<_, Option<String>>(0)
        })
        .unwrap()
    };
    assert_eq!(set(ORG_A.id, &ORG_A.agent.to_uppercase()).as_deref(), Some(ORG_A.agent_id));
    assert_eq!(set(ORG_B.id, ORG_B.agent).as_deref(), Some(ORG_B.agent_id));
    assert_eq!(set(ORG_A.id, ORG_B.agent), None, "another organization's agent");
    set(ORG_A.id, ORG_A.agent);
    let refused = |bad: &str| {
        conn.execute(&format!("UPDATE orgs SET {} = ?1 WHERE id = ?2", r.id), [bad, ORG_A.id])
            .unwrap_err()
            .to_string()
    };
    let (theirs, nobody, sibling) = (refused(ORG_B.agent_id), refused(NOBODY), refused(ORG_A.sibling_id));
    assert_eq!(theirs, nobody);
    assert_eq!(theirs, sibling);
    assert!(theirs.contains(&format!("{what} is not the agent")), "{theirs}");
    assert!(!theirs.contains(ORG_B.id) && !theirs.contains(ORG_B.agent_id), "{theirs}");
    // An organization's id is fixed (the part makes it so); the one UPDATE
    // the tree makes on `orgs` still works.
    let moved = conn
        .execute("UPDATE orgs SET id = 'org-refs-moved' WHERE id = ?1", [ORG_B.id])
        .unwrap_err()
        .to_string();
    assert!(moved.contains("an organization's id cannot change"), "{moved}");
    conn.execute("UPDATE orgs SET allow_remote_embedder = 1 WHERE id = ?1", [ORG_B.id]).unwrap();
}

/// `deliverable_releases_fixed` is the trigger `deliverables.v3` created,
/// word for word, after the I5b parts, and still refuses an update to a
/// pending release: the pairs are added by `ALTER TABLE` and never filled.
pub fn release_fixed_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    // Every part, the backfill (I6) included: it never touches a
    // writer-passed pair, so the trigger and the pending release stay as
    // they are.
    let all = ua_tools::schema_parts();
    let sql = |path: &std::path::Path| -> String {
        Connection::open(path)
            .unwrap()
            .query_row("SELECT sql FROM sqlite_master WHERE name = 'deliverable_releases_fixed'", [], |r| {
                r.get(0)
            })
            .unwrap()
    };
    drop(ua_store::Db::open(&path, &fx::parts_before_i5b(all.clone())).unwrap());
    let before = sql(&path);
    drop(ua_store::Db::open(&path, &all).unwrap());
    assert_eq!(sql(&path), before);

    let conn = Connection::open(&path).unwrap();
    let r = parse("deliverable_releases.requester>requester_id@principal:passed");
    let rowid = write(&conn, &r, &ORG_A, "operator", None).unwrap();
    let pair: (Option<String>, Option<String>, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT requester_kind, requester_id, approver_kind, approver_id FROM deliverable_releases WHERE rowid = ?1",
            [rowid],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(pair, (None, None, None, None), "writer-passed pairs are never filled");
    let e = conn
        .execute("UPDATE deliverable_releases SET destination = 'elsewhere' WHERE rowid = ?1", [rowid])
        .unwrap_err()
        .to_string();
    assert!(e.contains("a pending release may only advance"), "{e}");
}
