//! Storage for the knowledge layer over the graph store
//! (`docs/knowledge-graph.md`, slice K1).
//!
//! - [`KNOWLEDGE_COLUMNS`] rebuilds `graph_nodes` and `graph_edges` once, so
//!   their closed `kind` lists admit the knowledge kinds and they carry the
//!   knowledge columns (`class_id`, `merged_into`; `predicate_id`,
//!   `world_from`, `world_to`, `confidence`). Every row, id, index, trigger
//!   and view is kept.
//! - [`ONTOLOGY_SCHEMA`] creates the ontology registry, `kg_classes` and
//!   `kg_predicates`, and [`ONTOLOGY_TENANT_PART`] its organization triggers.
//! - The functions below are the registry's reads and writes. Domain rules
//!   (names, the core pack, inheritance, who may publish) live in
//!   `ua-graph`'s `ontology` module and in `ua-tools`.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use ua_core::UaResult;

use crate::{Procedure, SchemaPart};

// ---------------------------------------------------------------------------
// graph.v4.knowledge_columns
// ---------------------------------------------------------------------------

/// `graph.v4.knowledge_columns`: rebuild `graph_nodes` and `graph_edges` for
/// the knowledge layer (`docs/knowledge-graph.md`, "Schema").
///
/// - `graph_nodes.kind` adds `entity`, `episode` and `community`; new
///   nullable columns `class_id` (set exactly on `entity` nodes) and
///   `merged_into` (only on `entity` nodes, never the node itself).
/// - `graph_edges.kind` adds `fact`, `refers_to`, `same_as`, `derived_from`
///   and `member_of`; new nullable columns `predicate_id` (set exactly on
///   `fact` edges), `world_from`, `world_to` and `confidence` (only on `fact`
///   edges); `state = 'proposed'` is allowed for `contradicts`, `fact` and
///   `same_as`.
/// - New indexes on `(org_id, class_id)` and on facts by predicate, in both
///   directions.
///
/// Every existing column, row, id, index, trigger (including triggers on
/// other tables that name the graph tables) and view is kept; the procedure
/// checks the row counts, the trigger and view sets and
/// `PRAGMA foreign_key_check` before it commits, and rolls back on any
/// difference.
///
/// Runs standalone so `PRAGMA foreign_keys = OFF` takes effect before the
/// rebuild transaction (dropping `graph_nodes` with foreign keys on would
/// delete through `graph_edges`' keys). Safe to re-run: a database whose
/// graph tables already carry the knowledge columns is left alone.
pub const KNOWLEDGE_COLUMNS: Procedure = Procedure {
    name: "graph.v4.knowledge_columns",
    version: 1,
    standalone: true,
    run: rebuild_knowledge_columns,
    args: &["graph_nodes", "graph_edges"],
};

const NODES_DDL: &str = "CREATE TABLE graph_nodes_kg (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN (
                         'agent','person','skill','memory_note','memory_entity',
                         'task','goal','plan','run','deliverable','vault_note',
                         'approval','policy_revision',
                         'entity','episode','community'
                     )),
    external_id      TEXT NOT NULL CHECK (length(external_id) BETWEEN 1 AND 256),
    display_label    TEXT CHECK (display_label IS NULL OR length(display_label) <= 256),
    visibility       TEXT NOT NULL DEFAULT 'org'
                     CHECK (visibility IN ('private','team','org')),
    team_id          TEXT,
    owner_type       TEXT CHECK (owner_type IS NULL OR owner_type IN ('human','agent','org')),
    owner_id         TEXT,
    asserted_by      TEXT NOT NULL CHECK (length(asserted_by) BETWEEN 1 AND 128),
    asserted_by_kind TEXT NOT NULL CHECK (asserted_by_kind IN ('agent','person','node','system')),
    source_kind      TEXT NOT NULL CHECK (source_kind IN ('tool','event','mirror','import')),
    source_ref       TEXT NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 256),
    meta_json        TEXT NOT NULL DEFAULT '{}'
                     CHECK (json_valid(meta_json) AND length(meta_json) <= 8192),
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    archived_at      TEXT,
    class_id         TEXT CHECK (class_id IS NULL OR length(class_id) BETWEEN 1 AND 128),
    merged_into      TEXT CHECK (merged_into IS NULL OR length(merged_into) BETWEEN 1 AND 128),
    UNIQUE (org_id, kind, external_id),
    UNIQUE (org_id, id),
    CHECK (visibility != 'team' OR team_id IS NOT NULL),
    CHECK (visibility != 'private' OR (owner_type IS NOT NULL AND owner_id IS NOT NULL)),
    CHECK ((asserted_by = 'system') = (asserted_by_kind = 'system')),
    CHECK ((kind = 'entity') = (class_id IS NOT NULL)),
    CHECK (merged_into IS NULL OR (kind = 'entity' AND merged_into != id))
);";

const EDGES_DDL: &str = "CREATE TABLE graph_edges_kg (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL,
    src_id           TEXT NOT NULL,
    dst_id           TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN (
                         'depends_on','subtask_of','serves_goal','goal_parent',
                         'plan_tracks','delegated_to','executes','executed_by',
                         'produces','uses_skill','reviewed_by','approved_by',
                         'governed_by','delegates_to','reviews','escalates_to',
                         'can_observe','mentions','links_to','promoted_from',
                         'supersedes','contradicts','evidence','extends','derives',
                         'fact','refers_to','same_as','derived_from','member_of'
                     )),
    assertion_scope  TEXT NOT NULL DEFAULT '' CHECK (length(assertion_scope) <= 128),
    state            TEXT NOT NULL DEFAULT 'active'
                     CHECK (state IN ('active','proposed')),
    weight           REAL NOT NULL DEFAULT 1.0 CHECK (weight > 0.0 AND weight <= 1000.0),
    asserted_by      TEXT NOT NULL CHECK (length(asserted_by) BETWEEN 1 AND 128),
    asserted_by_kind TEXT NOT NULL CHECK (asserted_by_kind IN ('agent','person','node','system')),
    asserted_at      TEXT NOT NULL,
    source_kind      TEXT NOT NULL CHECK (source_kind IN ('tool','event','mirror','import')),
    source_ref       TEXT NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 256),
    valid_from       TEXT NOT NULL,
    valid_to         TEXT,
    meta_json        TEXT NOT NULL DEFAULT '{}'
                     CHECK (json_valid(meta_json) AND length(meta_json) <= 4096),
    predicate_id     TEXT CHECK (predicate_id IS NULL OR length(predicate_id) BETWEEN 1 AND 128),
    world_from       TEXT,
    world_to         TEXT,
    confidence       REAL CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)),
    CHECK (src_id != dst_id),
    CHECK (state = 'active' OR kind IN ('contradicts','fact','same_as')),
    CHECK (valid_to IS NULL OR valid_to >= valid_from),
    CHECK ((asserted_by = 'system') = (asserted_by_kind = 'system')),
    CHECK ((kind = 'fact') = (predicate_id IS NOT NULL)),
    CHECK (kind = 'fact' OR (world_from IS NULL AND world_to IS NULL AND confidence IS NULL)),
    CHECK (world_to IS NULL OR world_from IS NULL OR world_to >= world_from),
    FOREIGN KEY (org_id, src_id) REFERENCES graph_nodes(org_id, id),
    FOREIGN KEY (org_id, dst_id) REFERENCES graph_nodes(org_id, id)
);";

const NODE_COLUMNS: &str = "id, org_id, kind, external_id, display_label, visibility, team_id, owner_type, \
     owner_id, asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, created_at, updated_at, \
     archived_at";

const EDGE_COLUMNS: &str = "id, org_id, src_id, dst_id, kind, assertion_scope, state, weight, asserted_by, \
     asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, valid_to, meta_json";

const NEW_INDEXES: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_graph_nodes_org_class \
     ON graph_nodes (org_id, class_id) WHERE class_id IS NOT NULL;",
    "CREATE INDEX IF NOT EXISTS idx_graph_edges_fact_out \
     ON graph_edges (org_id, src_id, predicate_id, state, valid_to) WHERE predicate_id IS NOT NULL;",
    "CREATE INDEX IF NOT EXISTS idx_graph_edges_fact_in \
     ON graph_edges (org_id, dst_id, predicate_id, state, valid_to) WHERE predicate_id IS NOT NULL;",
];

const GRAPH_TABLES: [&str; 2] = ["graph_nodes", "graph_edges"];

fn rebuild_knowledge_columns(conn: &Connection, _args: &'static [&'static str]) -> anyhow::Result<String> {
    anyhow::ensure!(conn.is_autocommit(), "graph.v4.knowledge_columns must run outside a transaction");
    if has_column(conn, "graph_nodes", "class_id")? && has_column(conn, "graph_edges", "predicate_id")? {
        return Ok("-- graph tables already carry the knowledge columns; nothing to do".to_string());
    }
    let mut log = Vec::new();
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    log.push("PRAGMA foreign_keys = OFF;".to_string());

    let res = (|| -> anyhow::Result<()> {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        log.push("BEGIN IMMEDIATE;".to_string());
        rebuild_body(conn, &mut log)?;
        conn.execute_batch("COMMIT;")?;
        log.push("COMMIT;".to_string());
        Ok(())
    })();

    if res.is_err() && !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
    let fk_res = conn.execute_batch("PRAGMA foreign_keys = ON;");
    res?;
    fk_res?;
    log.push("PRAGMA foreign_keys = ON;".to_string());
    Ok(log.join("\n"))
}

fn rebuild_body(conn: &Connection, log: &mut Vec<String>) -> anyhow::Result<()> {
    for t in GRAPH_TABLES {
        let exists: bool = conn
            .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [t], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        anyhow::ensure!(exists, "{t} does not exist; apply graph.v1 first");
    }
    let node_count: i64 = conn.query_row("SELECT COUNT(*) FROM graph_nodes", [], |r| r.get(0))?;
    let edge_count: i64 = conn.query_row("SELECT COUNT(*) FROM graph_edges", [], |r| r.get(0))?;

    // Objects that belong to the two tables are dropped with them and
    // re-created from their stored SQL.
    let own_indexes = name_sql(
        conn,
        "SELECT name, sql FROM sqlite_master WHERE type = 'index' \
         AND tbl_name IN ('graph_nodes', 'graph_edges') AND sql IS NOT NULL ORDER BY name",
    )?;
    let own_triggers = name_sql(
        conn,
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' \
         AND tbl_name IN ('graph_nodes', 'graph_edges') AND sql IS NOT NULL ORDER BY name",
    )?;
    // Triggers on other tables and views whose bodies name a graph table:
    // `ALTER TABLE ... RENAME` re-parses the schema and refuses while one of
    // them names a table that is momentarily missing, so they are dropped
    // first and re-created afterwards.
    let other_triggers = name_sql(
        conn,
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' \
         AND tbl_name NOT IN ('graph_nodes', 'graph_edges') AND sql IS NOT NULL \
         AND (sql LIKE '%graph_nodes%' OR sql LIKE '%graph_edges%') ORDER BY name",
    )?;
    let views = name_sql(
        conn,
        "SELECT name, sql FROM sqlite_master WHERE type = 'view' AND sql IS NOT NULL ORDER BY rowid",
    )?;
    let triggers_before = names(conn, "SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name")?;
    let views_before = names(conn, "SELECT name FROM sqlite_master WHERE type = 'view' ORDER BY name")?;

    run(conn, log, NODES_DDL.to_string())?;
    run(conn, log, EDGES_DDL.to_string())?;
    run(
        conn,
        log,
        format!("INSERT INTO graph_nodes_kg ({NODE_COLUMNS}) SELECT {NODE_COLUMNS} FROM graph_nodes;"),
    )?;
    run(
        conn,
        log,
        format!("INSERT INTO graph_edges_kg ({EDGE_COLUMNS}) SELECT {EDGE_COLUMNS} FROM graph_edges;"),
    )?;

    for (name, _) in &views {
        run(conn, log, format!("DROP VIEW \"{}\";", name.replace('"', "\"\"")))?;
    }
    for (name, _) in &other_triggers {
        run(conn, log, format!("DROP TRIGGER \"{}\";", name.replace('"', "\"\"")))?;
    }
    run(conn, log, "DROP TABLE graph_edges;".to_string())?;
    run(conn, log, "DROP TABLE graph_nodes;".to_string())?;
    run(conn, log, "ALTER TABLE graph_nodes_kg RENAME TO graph_nodes;".to_string())?;
    run(conn, log, "ALTER TABLE graph_edges_kg RENAME TO graph_edges;".to_string())?;

    for (_, sql) in own_indexes.iter().chain(&own_triggers).chain(&other_triggers).chain(&views) {
        run(conn, log, format!("{};", sql.trim_end_matches(';')))?;
    }
    for sql in NEW_INDEXES {
        run(conn, log, (*sql).to_string())?;
    }

    let nodes_after: i64 = conn.query_row("SELECT COUNT(*) FROM graph_nodes", [], |r| r.get(0))?;
    let edges_after: i64 = conn.query_row("SELECT COUNT(*) FROM graph_edges", [], |r| r.get(0))?;
    anyhow::ensure!(
        nodes_after == node_count && edges_after == edge_count,
        "row counts changed across the graph rebuild (nodes {node_count} -> {nodes_after}, \
         edges {edge_count} -> {edges_after})"
    );
    let fk: Vec<(String, Option<i64>, String, i64)> = conn
        .prepare("PRAGMA foreign_key_check(graph_edges)")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<Result<_, _>>()?;
    anyhow::ensure!(
        fk.is_empty(),
        "PRAGMA foreign_key_check(graph_edges) reported {} violation(s)",
        fk.len()
    );
    let indexes_after = names(
        conn,
        "SELECT name FROM sqlite_master WHERE type = 'index' \
         AND tbl_name IN ('graph_nodes', 'graph_edges') AND sql IS NOT NULL ORDER BY name",
    )?;
    for (name, _) in &own_indexes {
        anyhow::ensure!(indexes_after.contains(name), "index {name} missing after the graph rebuild");
    }
    let triggers_after = names(conn, "SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name")?;
    anyhow::ensure!(
        triggers_after == triggers_before,
        "trigger set changed across the graph rebuild (before: {triggers_before:?}, after: {triggers_after:?})"
    );
    let views_after = names(conn, "SELECT name FROM sqlite_master WHERE type = 'view' ORDER BY name")?;
    anyhow::ensure!(views_after == views_before, "view set changed across the graph rebuild");
    log.push(format!("-- kept {node_count} node(s) and {edge_count} edge(s)"));
    Ok(())
}

fn names(conn: &Connection, sql: &str) -> anyhow::Result<BTreeSet<String>> {
    Ok(conn.prepare(sql)?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
}

fn name_sql(conn: &Connection, sql: &str) -> anyhow::Result<Vec<(String, String)>> {
    Ok(conn.prepare(sql)?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?)
}

fn run(conn: &Connection, log: &mut Vec<String>, stmt: String) -> anyhow::Result<()> {
    conn.execute_batch(&stmt)?;
    log.push(stmt);
    Ok(())
}

fn has_column(conn: &Connection, table: &str, col: &str) -> anyhow::Result<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2", [table, col], |_| Ok(true))
        .optional()?
        .unwrap_or(false))
}

// ---------------------------------------------------------------------------
// kg.v1.ontology
// ---------------------------------------------------------------------------

/// `kg.v1.ontology`: the ontology registry (`docs/knowledge-graph.md`,
/// "Ontology registry"). One row per organization-defined class or
/// predicate. The built-in core pack is not stored; `ua-graph` serves it.
///
/// A row is a `draft` until published; a published row is frozen except for
/// retirement, and neither a published nor a retired row goes back. Rows are
/// never deleted.
pub const ONTOLOGY_SCHEMA: SchemaPart = SchemaPart {
    name: "kg.v1.ontology",
    sql: "
CREATE TABLE IF NOT EXISTS kg_classes (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL,
    name             TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    parent_name      TEXT NOT NULL CHECK (length(parent_name) BETWEEN 1 AND 64),
    description      TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
    state            TEXT NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','published','retired')),
    revision         INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    proposed_by      TEXT NOT NULL CHECK (length(proposed_by) BETWEEN 1 AND 128),
    proposed_by_kind TEXT NOT NULL CHECK (proposed_by_kind IN ('agent','person','node')),
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    published_by     TEXT,
    published_at     TEXT,
    UNIQUE (org_id, name),
    CHECK (name != parent_name),
    CHECK ((state = 'draft') = (published_at IS NULL)),
    CHECK (published_at IS NULL OR published_by IS NOT NULL)
);

CREATE TRIGGER IF NOT EXISTS kg_classes_published_frozen
BEFORE UPDATE ON kg_classes
WHEN OLD.state != 'draft' AND (
       NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id OR NEW.name IS NOT OLD.name
    OR NEW.parent_name IS NOT OLD.parent_name OR NEW.description IS NOT OLD.description
    OR NEW.revision IS NOT OLD.revision OR NEW.proposed_by IS NOT OLD.proposed_by
    OR NEW.proposed_by_kind IS NOT OLD.proposed_by_kind OR NEW.created_at IS NOT OLD.created_at
    OR NEW.published_by IS NOT OLD.published_by OR NEW.published_at IS NOT OLD.published_at
    OR NEW.state = 'draft' OR (OLD.state = 'retired' AND NEW.state != 'retired'))
BEGIN
    SELECT RAISE(ABORT, 'a published ontology class is frozen; only retirement may change it');
END;

CREATE TRIGGER IF NOT EXISTS kg_classes_no_delete
BEFORE DELETE ON kg_classes
BEGIN
    SELECT RAISE(ABORT, 'ontology classes are retired, never deleted');
END;

CREATE TABLE IF NOT EXISTS kg_predicates (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL,
    name             TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    inverse_name     TEXT CHECK (inverse_name IS NULL OR length(inverse_name) BETWEEN 1 AND 64),
    domain_class     TEXT NOT NULL CHECK (length(domain_class) BETWEEN 1 AND 64),
    range_class      TEXT CHECK (range_class IS NULL OR length(range_class) BETWEEN 1 AND 64),
    range_datatype   TEXT CHECK (range_datatype IS NULL OR range_datatype IN (
                         'string','integer','decimal','boolean','date','url','json'
                     )),
    cardinality      TEXT NOT NULL CHECK (cardinality IN ('one','many')),
    temporal         INTEGER NOT NULL CHECK (temporal IN (0, 1)),
    symmetric        INTEGER NOT NULL DEFAULT 0 CHECK (symmetric IN (0, 1)),
    lifecycle        TEXT NOT NULL CHECK (lifecycle IN ('topical','lineage')),
    auto_accept      INTEGER NOT NULL DEFAULT 0 CHECK (auto_accept IN (0, 1)),
    description      TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
    state            TEXT NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','published','retired')),
    revision         INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    proposed_by      TEXT NOT NULL CHECK (length(proposed_by) BETWEEN 1 AND 128),
    proposed_by_kind TEXT NOT NULL CHECK (proposed_by_kind IN ('agent','person','node')),
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    published_by     TEXT,
    published_at     TEXT,
    UNIQUE (org_id, name),
    CHECK ((range_class IS NULL) != (range_datatype IS NULL)),
    CHECK (inverse_name IS NULL OR inverse_name != name),
    CHECK (symmetric = 0 OR (range_class IS NOT NULL AND inverse_name IS NULL)),
    CHECK (range_datatype IS NULL OR inverse_name IS NULL),
    CHECK ((state = 'draft') = (published_at IS NULL)),
    CHECK (published_at IS NULL OR published_by IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_kg_predicates_org_inverse
    ON kg_predicates (org_id, inverse_name) WHERE inverse_name IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS kg_predicates_published_frozen
BEFORE UPDATE ON kg_predicates
WHEN OLD.state != 'draft' AND (
       NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id OR NEW.name IS NOT OLD.name
    OR NEW.inverse_name IS NOT OLD.inverse_name OR NEW.domain_class IS NOT OLD.domain_class
    OR NEW.range_class IS NOT OLD.range_class OR NEW.range_datatype IS NOT OLD.range_datatype
    OR NEW.cardinality IS NOT OLD.cardinality OR NEW.temporal IS NOT OLD.temporal
    OR NEW.symmetric IS NOT OLD.symmetric OR NEW.lifecycle IS NOT OLD.lifecycle
    OR NEW.auto_accept IS NOT OLD.auto_accept OR NEW.description IS NOT OLD.description
    OR NEW.revision IS NOT OLD.revision OR NEW.proposed_by IS NOT OLD.proposed_by
    OR NEW.proposed_by_kind IS NOT OLD.proposed_by_kind OR NEW.created_at IS NOT OLD.created_at
    OR NEW.published_by IS NOT OLD.published_by OR NEW.published_at IS NOT OLD.published_at
    OR NEW.state = 'draft' OR (OLD.state = 'retired' AND NEW.state != 'retired'))
BEGIN
    SELECT RAISE(ABORT, 'a published ontology predicate is frozen; only retirement may change it');
END;

CREATE TRIGGER IF NOT EXISTS kg_predicates_no_delete
BEFORE DELETE ON kg_predicates
BEGIN
    SELECT RAISE(ABORT, 'ontology predicates are retired, never deleted');
END;
",
};

/// `organization.v1.kg`: generated `*_org_exists` and `*_org_immutable`
/// triggers for the ontology registry.
pub const ONTOLOGY_TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.kg", &["kg_classes", "kg_predicates"]);

// ---------------------------------------------------------------------------
// Registry rows
// ---------------------------------------------------------------------------

/// One organization-defined ontology class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KgClassRow {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub parent_name: String,
    pub description: String,
    pub state: String,
    pub revision: i64,
    pub proposed_by: String,
    pub proposed_by_kind: String,
    pub created_at: String,
    pub updated_at: String,
    pub published_by: Option<String>,
    pub published_at: Option<String>,
}

/// One organization-defined ontology predicate.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KgPredicateRow {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub inverse_name: Option<String>,
    pub domain_class: String,
    pub range_class: Option<String>,
    pub range_datatype: Option<String>,
    pub cardinality: String,
    pub temporal: bool,
    pub symmetric: bool,
    pub lifecycle: String,
    pub auto_accept: bool,
    pub description: String,
    pub state: String,
    pub revision: i64,
    pub proposed_by: String,
    pub proposed_by_kind: String,
    pub created_at: String,
    pub updated_at: String,
    pub published_by: Option<String>,
    pub published_at: Option<String>,
}

const CLASS_COLS: &str = "id, org_id, name, parent_name, description, state, revision, proposed_by, \
     proposed_by_kind, created_at, updated_at, published_by, published_at";

const PREDICATE_COLS: &str = "id, org_id, name, inverse_name, domain_class, range_class, range_datatype, \
     cardinality, temporal, symmetric, lifecycle, auto_accept, description, state, revision, proposed_by, \
     proposed_by_kind, created_at, updated_at, published_by, published_at";

fn class_row(r: &Row<'_>) -> rusqlite::Result<KgClassRow> {
    Ok(KgClassRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        name: r.get(2)?,
        parent_name: r.get(3)?,
        description: r.get(4)?,
        state: r.get(5)?,
        revision: r.get(6)?,
        proposed_by: r.get(7)?,
        proposed_by_kind: r.get(8)?,
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
        published_by: r.get(11)?,
        published_at: r.get(12)?,
    })
}

fn predicate_row(r: &Row<'_>) -> rusqlite::Result<KgPredicateRow> {
    Ok(KgPredicateRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        name: r.get(2)?,
        inverse_name: r.get(3)?,
        domain_class: r.get(4)?,
        range_class: r.get(5)?,
        range_datatype: r.get(6)?,
        cardinality: r.get(7)?,
        temporal: r.get::<_, i64>(8)? != 0,
        symmetric: r.get::<_, i64>(9)? != 0,
        lifecycle: r.get(10)?,
        auto_accept: r.get::<_, i64>(11)? != 0,
        description: r.get(12)?,
        state: r.get(13)?,
        revision: r.get(14)?,
        proposed_by: r.get(15)?,
        proposed_by_kind: r.get(16)?,
        created_at: r.get(17)?,
        updated_at: r.get(18)?,
        published_by: r.get(19)?,
        published_at: r.get(20)?,
    })
}

/// Every class row of `org_id`, by name.
pub fn list_classes(conn: &Connection, org_id: &str) -> UaResult<Vec<KgClassRow>> {
    let mut stmt =
        conn.prepare_cached(&format!("SELECT {CLASS_COLS} FROM kg_classes WHERE org_id = ?1 ORDER BY name"))?;
    let rows = stmt.query_map([org_id], class_row)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Every predicate row of `org_id`, by name.
pub fn list_predicates(conn: &Connection, org_id: &str) -> UaResult<Vec<KgPredicateRow>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {PREDICATE_COLS} FROM kg_predicates WHERE org_id = ?1 ORDER BY name"
    ))?;
    let rows = stmt.query_map([org_id], predicate_row)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// The class row of `org_id` named `name`, in any state.
pub fn find_class(conn: &Connection, org_id: &str, name: &str) -> UaResult<Option<KgClassRow>> {
    let mut stmt =
        conn.prepare_cached(&format!("SELECT {CLASS_COLS} FROM kg_classes WHERE org_id = ?1 AND name = ?2"))?;
    Ok(stmt.query_row(params![org_id, name], class_row).optional()?)
}

/// The predicate row of `org_id` named `name`, in any state.
pub fn find_predicate(conn: &Connection, org_id: &str, name: &str) -> UaResult<Option<KgPredicateRow>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {PREDICATE_COLS} FROM kg_predicates WHERE org_id = ?1 AND name = ?2"
    ))?;
    Ok(stmt.query_row(params![org_id, name], predicate_row).optional()?)
}

/// The predicate row of `org_id` whose `inverse_name` is `name`, in any state.
pub fn find_predicate_by_inverse(
    conn: &Connection,
    org_id: &str,
    name: &str,
) -> UaResult<Option<KgPredicateRow>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {PREDICATE_COLS} FROM kg_predicates WHERE org_id = ?1 AND inverse_name = ?2"
    ))?;
    Ok(stmt.query_row(params![org_id, name], predicate_row).optional()?)
}

/// `(classes, predicates)` rows held by `org_id`, in any state.
pub fn count_definitions(conn: &Connection, org_id: &str) -> UaResult<(i64, i64)> {
    let classes: i64 =
        conn.query_row("SELECT COUNT(*) FROM kg_classes WHERE org_id = ?1", [org_id], |r| r.get(0))?;
    let predicates: i64 =
        conn.query_row("SELECT COUNT(*) FROM kg_predicates WHERE org_id = ?1", [org_id], |r| r.get(0))?;
    Ok((classes, predicates))
}

/// Insert a new draft class, or replace the fields of an existing draft of
/// the same name (bumping `revision`). The caller has checked that no
/// published or retired row holds the name.
pub fn upsert_draft_class(conn: &Connection, row: &KgClassRow) -> UaResult<KgClassRow> {
    let n = conn.execute(
        "UPDATE kg_classes SET parent_name = ?3, description = ?4, revision = revision + 1, \
         proposed_by = ?5, proposed_by_kind = ?6, updated_at = ?7 \
         WHERE org_id = ?1 AND name = ?2 AND state = 'draft'",
        params![
            row.org_id,
            row.name,
            row.parent_name,
            row.description,
            row.proposed_by,
            row.proposed_by_kind,
            row.updated_at
        ],
    )?;
    if n == 0 {
        conn.execute(
            "INSERT INTO kg_classes (id, org_id, name, parent_name, description, state, revision, \
             proposed_by, proposed_by_kind, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'draft', 1, ?6, ?7, ?8, ?8)",
            params![
                row.id,
                row.org_id,
                row.name,
                row.parent_name,
                row.description,
                row.proposed_by,
                row.proposed_by_kind,
                row.created_at
            ],
        )?;
    }
    find_class(conn, &row.org_id, &row.name)?
        .ok_or_else(|| ua_core::UaError::internal("ontology class vanished after its write"))
}

/// Insert a new draft predicate, or replace the fields of an existing draft
/// of the same name (bumping `revision`). The caller has checked that no
/// published or retired row holds the name. `auto_accept` is never set here.
pub fn upsert_draft_predicate(conn: &Connection, row: &KgPredicateRow) -> UaResult<KgPredicateRow> {
    let n = conn.execute(
        "UPDATE kg_predicates SET inverse_name = ?3, domain_class = ?4, range_class = ?5, \
         range_datatype = ?6, cardinality = ?7, temporal = ?8, symmetric = ?9, lifecycle = ?10, \
         description = ?11, revision = revision + 1, proposed_by = ?12, proposed_by_kind = ?13, \
         updated_at = ?14 \
         WHERE org_id = ?1 AND name = ?2 AND state = 'draft'",
        params![
            row.org_id,
            row.name,
            row.inverse_name,
            row.domain_class,
            row.range_class,
            row.range_datatype,
            row.cardinality,
            row.temporal as i64,
            row.symmetric as i64,
            row.lifecycle,
            row.description,
            row.proposed_by,
            row.proposed_by_kind,
            row.updated_at
        ],
    )?;
    if n == 0 {
        conn.execute(
            "INSERT INTO kg_predicates (id, org_id, name, inverse_name, domain_class, range_class, \
             range_datatype, cardinality, temporal, symmetric, lifecycle, auto_accept, description, state, \
             revision, proposed_by, proposed_by_kind, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12, 'draft', 1, ?13, ?14, ?15, ?15)",
            params![
                row.id,
                row.org_id,
                row.name,
                row.inverse_name,
                row.domain_class,
                row.range_class,
                row.range_datatype,
                row.cardinality,
                row.temporal as i64,
                row.symmetric as i64,
                row.lifecycle,
                row.description,
                row.proposed_by,
                row.proposed_by_kind,
                row.created_at
            ],
        )?;
    }
    find_predicate(conn, &row.org_id, &row.name)?
        .ok_or_else(|| ua_core::UaError::internal("ontology predicate vanished after its write"))
}

/// Publish the draft class `name` of `org_id`. Returns `false` when no draft
/// of that name exists.
pub fn publish_class(conn: &Connection, org_id: &str, name: &str, by: &str, at: &str) -> UaResult<bool> {
    let n = conn.execute(
        "UPDATE kg_classes SET state = 'published', published_by = ?3, published_at = ?4, updated_at = ?4 \
         WHERE org_id = ?1 AND name = ?2 AND state = 'draft'",
        params![org_id, name, by, at],
    )?;
    Ok(n == 1)
}

/// Publish the draft predicate `name` of `org_id`. Returns `false` when no
/// draft of that name exists.
pub fn publish_predicate(conn: &Connection, org_id: &str, name: &str, by: &str, at: &str) -> UaResult<bool> {
    let n = conn.execute(
        "UPDATE kg_predicates SET state = 'published', published_by = ?3, published_at = ?4, updated_at = ?4 \
         WHERE org_id = ?1 AND name = ?2 AND state = 'draft'",
        params![org_id, name, by, at],
    )?;
    Ok(n == 1)
}
