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

/// What one rebuild of the two graph tables creates and copies. The DDL names
/// the new tables `graph_nodes_kg` and `graph_edges_kg`; the column lists are
/// the ones copied from the old tables.
struct Rebuild {
    part: &'static str,
    nodes_ddl: String,
    edges_ddl: String,
    node_columns: String,
    edge_columns: String,
    new_indexes: &'static [&'static str],
}

fn rebuild_knowledge_columns(conn: &Connection, _args: &'static [&'static str]) -> anyhow::Result<String> {
    anyhow::ensure!(conn.is_autocommit(), "graph.v4.knowledge_columns must run outside a transaction");
    if has_column(conn, "graph_nodes", "class_id")? && has_column(conn, "graph_edges", "predicate_id")? {
        return Ok("-- graph tables already carry the knowledge columns; nothing to do".to_string());
    }
    rebuild_graph_tables(
        conn,
        &Rebuild {
            part: "graph.v4.knowledge_columns",
            nodes_ddl: NODES_DDL.to_string(),
            edges_ddl: EDGES_DDL.to_string(),
            node_columns: NODE_COLUMNS.to_string(),
            edge_columns: EDGE_COLUMNS.to_string(),
            new_indexes: NEW_INDEXES,
        },
    )
}

/// Run one [`Rebuild`]: foreign keys off, one transaction, foreign keys on.
fn rebuild_graph_tables(conn: &Connection, spec: &Rebuild) -> anyhow::Result<String> {
    anyhow::ensure!(conn.is_autocommit(), "{} must run outside a transaction", spec.part);
    let mut log = Vec::new();
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    log.push("PRAGMA foreign_keys = OFF;".to_string());

    let res = (|| -> anyhow::Result<()> {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        log.push("BEGIN IMMEDIATE;".to_string());
        rebuild_body(conn, spec, &mut log)?;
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

fn rebuild_body(conn: &Connection, spec: &Rebuild, log: &mut Vec<String>) -> anyhow::Result<()> {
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

    // A column neither list names would be lost with the old table.
    for (table, columns) in [("graph_nodes", &spec.node_columns), ("graph_edges", &spec.edge_columns)] {
        let copied: BTreeSet<String> = columns.split(',').map(|c| c.trim().to_string()).collect();
        let present = names(conn, &format!("SELECT name FROM pragma_table_info('{table}')"))?;
        anyhow::ensure!(
            present == copied,
            "{table} does not have the columns {} copies (has {present:?})",
            spec.part
        );
    }

    run(conn, log, spec.nodes_ddl.clone())?;
    run(conn, log, spec.edges_ddl.clone())?;
    let cols = &spec.node_columns;
    run(conn, log, format!("INSERT INTO graph_nodes_kg ({cols}) SELECT {cols} FROM graph_nodes;"))?;
    let cols = &spec.edge_columns;
    run(conn, log, format!("INSERT INTO graph_edges_kg ({cols}) SELECT {cols} FROM graph_edges;"))?;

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
    for sql in spec.new_indexes {
        run(conn, log, (*sql).to_string())?;
    }

    let nodes_after: i64 = conn.query_row("SELECT COUNT(*) FROM graph_nodes", [], |r| r.get(0))?;
    let edges_after: i64 = conn.query_row("SELECT COUNT(*) FROM graph_edges", [], |r| r.get(0))?;
    anyhow::ensure!(
        nodes_after == node_count && edges_after == edge_count,
        "row counts changed across the graph rebuild (nodes {node_count} -> {nodes_after}, \
         edges {edge_count} -> {edges_after})"
    );
    // The edges, and every other table whose rows name a graph row.
    let children = names(
        conn,
        "SELECT m.name FROM sqlite_master m JOIN pragma_foreign_key_list(m.name) f \
         WHERE m.type = 'table' AND f.\"table\" IN ('graph_nodes', 'graph_edges')",
    )?;
    anyhow::ensure!(children.contains("graph_edges"), "graph_edges lost its foreign keys in the rebuild");
    for child in &children {
        let violations = conn
            .prepare(&format!("PRAGMA foreign_key_check(\"{}\")", child.replace('"', "\"\"")))?
            .query_map([], |r| r.get::<_, String>(2))?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|parent| GRAPH_TABLES.contains(&parent.as_str()))
            .count();
        anyhow::ensure!(
            violations == 0,
            "PRAGMA foreign_key_check({child}) reported {violations} violation(s)"
        );
    }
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
// graph.v5.code_symbols
// ---------------------------------------------------------------------------

/// `graph.v5.code_symbols`: rebuild `graph_nodes` and `graph_edges` once more
/// so their closed `kind` lists admit `code_symbol` nodes and `changes` edges
/// (`docs/graph.md`, "Code symbols"). No column changes. Adds the two partial
/// indexes a symbol lookup uses.
///
/// The same procedure as [`KNOWLEDGE_COLUMNS`], with the same guarantees.
/// Safe to re-run: tables that already admit both kinds are left alone.
pub const CODE_SYMBOLS: Procedure = Procedure {
    name: "graph.v5.code_symbols",
    version: 1,
    standalone: true,
    run: rebuild_code_symbols,
    args: &["graph_nodes", "graph_edges"],
};

const CODE_SYMBOL_INDEXES: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_graph_nodes_code_name \
     ON graph_nodes (org_id, json_extract(meta_json, '$.name')) WHERE kind = 'code_symbol';",
    "CREATE INDEX IF NOT EXISTS idx_graph_nodes_code_path \
     ON graph_nodes (org_id, json_extract(meta_json, '$.path')) WHERE kind = 'code_symbol';",
];

fn rebuild_code_symbols(conn: &Connection, _args: &'static [&'static str]) -> anyhow::Result<String> {
    let admits = |table: &str, kind: &str| -> anyhow::Result<bool> {
        let sql: Option<String> = conn
            .query_row("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(sql.is_some_and(|s| s.contains(&format!("'{kind}'"))))
    };
    if admits("graph_nodes", "code_symbol")? && admits("graph_edges", "changes")? {
        return Ok("-- graph tables already admit code symbols; nothing to do".to_string());
    }
    // The v4 tables with one more kind each, so the two shapes cannot drift.
    let widen = |ddl: &str, last: &str, added: &str| -> anyhow::Result<String> {
        anyhow::ensure!(ddl.matches(last).count() == 1, "the graph.v4 kind list no longer ends in {last}");
        Ok(ddl.replace(last, &format!("{last},{added}")))
    };
    rebuild_graph_tables(
        conn,
        &Rebuild {
            part: "graph.v5.code_symbols",
            nodes_ddl: widen(NODES_DDL, "'episode','community'", "'code_symbol'")?,
            edges_ddl: widen(EDGES_DDL, "'derived_from','member_of'", "'changes'")?,
            node_columns: format!("{NODE_COLUMNS}, class_id, merged_into"),
            edge_columns: format!("{EDGE_COLUMNS}, predicate_id, world_from, world_to, confidence"),
            new_indexes: CODE_SYMBOL_INDEXES,
        },
    )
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

// ---------------------------------------------------------------------------
// kg.v2.aliases (slice K2): entity names and keys
// ---------------------------------------------------------------------------

/// `kg.v2.aliases`: the names of entity nodes (`docs/knowledge-graph.md`,
/// "Entities and resolution").
///
/// `graph_node_aliases` holds one row per name of a node: `label` (the
/// preferred name, at most one live per node), `alias`, or `key` (an exact
/// external identifier, unique among the organization's live keys).
/// `alias_norm` is the match key (NFKC, case-folded, whitespace collapsed,
/// computed by `ua-graph`). Rows are never deleted or edited: a name is
/// retired by setting `retired_at`, once.
///
/// `graph_node_aliases_fts` is a trigram FTS5 index over `alias`, kept by an
/// insert trigger (the indexed text never changes), for fuzzy candidates in
/// resolution tier 3 (slice K7).
pub const ALIASES_SCHEMA: SchemaPart = SchemaPart {
    name: "kg.v2.aliases",
    sql: "
CREATE TABLE IF NOT EXISTS graph_node_aliases (
    seq              INTEGER PRIMARY KEY,
    id               TEXT NOT NULL UNIQUE,
    org_id           TEXT NOT NULL,
    node_id          TEXT NOT NULL,
    alias            TEXT NOT NULL CHECK (length(alias) BETWEEN 1 AND 256),
    alias_norm       TEXT NOT NULL CHECK (length(alias_norm) BETWEEN 1 AND 256),
    kind             TEXT NOT NULL CHECK (kind IN ('label','alias','key')),
    lang             TEXT CHECK (lang IS NULL OR length(lang) BETWEEN 1 AND 35),
    source_kind      TEXT NOT NULL CHECK (source_kind IN ('tool','event','mirror','import')),
    source_ref       TEXT NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 256),
    asserted_by      TEXT NOT NULL CHECK (length(asserted_by) BETWEEN 1 AND 128),
    asserted_by_kind TEXT NOT NULL CHECK (asserted_by_kind IN ('agent','person','node','system')),
    created_at       TEXT NOT NULL,
    retired_at       TEXT,
    FOREIGN KEY (org_id, node_id) REFERENCES graph_nodes(org_id, id),
    CHECK ((asserted_by = 'system') = (asserted_by_kind = 'system')),
    CHECK (retired_at IS NULL OR retired_at >= created_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_graph_node_aliases_live_label
    ON graph_node_aliases (org_id, node_id) WHERE kind = 'label' AND retired_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_graph_node_aliases_live_key
    ON graph_node_aliases (org_id, alias_norm) WHERE kind = 'key' AND retired_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_graph_node_aliases_live_name
    ON graph_node_aliases (org_id, node_id, kind, alias_norm) WHERE retired_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_graph_node_aliases_norm
    ON graph_node_aliases (org_id, alias_norm) WHERE retired_at IS NULL;

CREATE TRIGGER IF NOT EXISTS graph_node_aliases_frozen
BEFORE UPDATE ON graph_node_aliases
WHEN NEW.seq IS NOT OLD.seq OR NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id
  OR NEW.node_id IS NOT OLD.node_id OR NEW.alias IS NOT OLD.alias
  OR NEW.alias_norm IS NOT OLD.alias_norm OR NEW.kind IS NOT OLD.kind OR NEW.lang IS NOT OLD.lang
  OR NEW.source_kind IS NOT OLD.source_kind OR NEW.source_ref IS NOT OLD.source_ref
  OR NEW.asserted_by IS NOT OLD.asserted_by OR NEW.asserted_by_kind IS NOT OLD.asserted_by_kind
  OR NEW.created_at IS NOT OLD.created_at
  OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS NOT OLD.retired_at)
BEGIN
    SELECT RAISE(ABORT, 'an entity name is retired once, never edited');
END;

CREATE TRIGGER IF NOT EXISTS graph_node_aliases_no_delete
BEFORE DELETE ON graph_node_aliases
BEGIN
    SELECT RAISE(ABORT, 'entity names are retired, never deleted');
END;

CREATE VIRTUAL TABLE IF NOT EXISTS graph_node_aliases_fts USING fts5(
    alias, content='graph_node_aliases', content_rowid='seq', tokenize='trigram'
);
CREATE TRIGGER IF NOT EXISTS graph_node_aliases_fts_ai AFTER INSERT ON graph_node_aliases BEGIN
    INSERT INTO graph_node_aliases_fts(rowid, alias) VALUES (new.seq, new.alias);
END;
INSERT INTO graph_node_aliases_fts(graph_node_aliases_fts) VALUES ('rebuild');
",
};

/// `organization.v1.kg_aliases`: generated `*_org_exists` and
/// `*_org_immutable` triggers for `graph_node_aliases`.
pub const ALIASES_TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.kg_aliases", &["graph_node_aliases"]);

/// One row of `graph_node_aliases`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KgAliasRow {
    pub id: String,
    pub org_id: String,
    pub node_id: String,
    pub alias: String,
    pub alias_norm: String,
    pub kind: String,
    pub lang: Option<String>,
    pub source_kind: String,
    pub source_ref: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub created_at: String,
    pub retired_at: Option<String>,
}

const ALIAS_COLS: &str = "id, org_id, node_id, alias, alias_norm, kind, lang, source_kind, source_ref, \
     asserted_by, asserted_by_kind, created_at, retired_at";

fn alias_row(r: &Row<'_>) -> rusqlite::Result<KgAliasRow> {
    Ok(KgAliasRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        node_id: r.get(2)?,
        alias: r.get(3)?,
        alias_norm: r.get(4)?,
        kind: r.get(5)?,
        lang: r.get(6)?,
        source_kind: r.get(7)?,
        source_ref: r.get(8)?,
        asserted_by: r.get(9)?,
        asserted_by_kind: r.get(10)?,
        created_at: r.get(11)?,
        retired_at: r.get(12)?,
    })
}

/// Insert one name row. The caller has checked the node and the writer.
pub fn insert_alias(conn: &Connection, row: &KgAliasRow) -> UaResult<()> {
    conn.execute(
        "INSERT INTO graph_node_aliases (id, org_id, node_id, alias, alias_norm, kind, lang, source_kind, \
         source_ref, asserted_by, asserted_by_kind, created_at, retired_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            row.id,
            row.org_id,
            row.node_id,
            row.alias,
            row.alias_norm,
            row.kind,
            row.lang,
            row.source_kind,
            row.source_ref,
            row.asserted_by,
            row.asserted_by_kind,
            row.created_at,
            row.retired_at
        ],
    )?;
    Ok(())
}

/// Retire the live name `alias_id` of `org_id`. Returns `false` when no live
/// name has that id.
pub fn retire_alias(conn: &Connection, org_id: &str, alias_id: &str, at: &str) -> UaResult<bool> {
    let n = conn.execute(
        "UPDATE graph_node_aliases SET retired_at = ?3 WHERE org_id = ?1 AND id = ?2 AND retired_at IS NULL",
        params![org_id, alias_id, at],
    )?;
    Ok(n == 1)
}

/// The live names of node `node_id`: label first, then aliases, then keys,
/// each by creation.
pub fn live_aliases(conn: &Connection, org_id: &str, node_id: &str) -> UaResult<Vec<KgAliasRow>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {ALIAS_COLS} FROM graph_node_aliases \
         WHERE org_id = ?1 AND node_id = ?2 AND retired_at IS NULL \
         ORDER BY CASE kind WHEN 'label' THEN 0 WHEN 'alias' THEN 1 ELSE 2 END, seq"
    ))?;
    let rows = stmt.query_map(params![org_id, node_id], alias_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The node holding the live key `key_norm` in `org_id`, if any. Keys are
/// unique among live keys, so there is at most one. Visibility is not
/// applied: keys are only ever given to organization-visible entities.
pub fn find_key_holder(conn: &Connection, org_id: &str, key_norm: &str) -> UaResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT node_id FROM graph_node_aliases \
             WHERE org_id = ?1 AND alias_norm = ?2 AND kind = 'key' AND retired_at IS NULL",
            params![org_id, key_norm],
            |r| r.get(0),
        )
        .optional()?)
}

/// The node-visibility rule of `graph.rs`'s `push_visibility_sql` on node
/// alias `n`, as constant text for the entity reads below: an unarchived
/// node that is organization-visible, the caller's own private node, or a
/// team node of one of the caller's teams. Binds, in order: owner type and
/// owner id (`NULL` for a caller with no owner key, which then matches no
/// private node), then the caller's team ids as a JSON array. A unit test
/// pins it against `push_visibility_sql`.
pub const ENTITY_SCOPE_N: &str = "n.archived_at IS NULL AND (n.visibility = 'org' \
     OR (n.visibility = 'private' AND n.owner_type = ? AND n.owner_id = ?) \
     OR (n.visibility = 'team' AND n.team_id IN (SELECT value FROM json_each(?))))";

pub(crate) fn scope_binds(scope: &crate::graph::VisibilityScope) -> (Option<String>, Option<String>, String) {
    match (&scope.owner_type, &scope.owner_id) {
        (Some(t), Some(id)) => (Some(t.clone()), Some(id.clone()), json_ids(&scope.team_ids)),
        _ => (None, None, json_ids(&scope.team_ids)),
    }
}

fn json_ids(ids: &[String]) -> String {
    serde_json::to_string(ids).unwrap_or_else(|_| "[]".to_string())
}

/// The visibility columns of one entity: `visibility`, plus `team_id` for a
/// team entity and `owner_type`/`owner_id` for a private one (`None`
/// otherwise).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodePartition<'a> {
    pub visibility: &'a str,
    pub team_id: Option<&'a str>,
    pub owner_type: Option<&'a str>,
    pub owner_id: Option<&'a str>,
}

/// Live, unmerged, unarchived entity nodes of `org_id` and class `class_id`,
/// visible in `scope` and in exactly the visibility partition `partition`,
/// that carry a live `label` or `alias` whose normalised form is
/// `alias_norm`. At most `limit` ids, oldest first.
pub fn find_entities_by_alias(
    conn: &Connection,
    org_id: &str,
    class_id: &str,
    alias_norm: &str,
    scope: &crate::graph::VisibilityScope,
    partition: NodePartition<'_>,
    limit: usize,
) -> UaResult<Vec<String>> {
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT DISTINCT n.id, n.created_at FROM graph_node_aliases a \
         JOIN graph_nodes n ON n.org_id = a.org_id AND n.id = a.node_id \
         WHERE a.org_id = ? AND a.alias_norm = ? AND a.kind IN ('label','alias') AND a.retired_at IS NULL \
         AND n.kind = 'entity' AND n.merged_into IS NULL AND n.class_id = ? AND {ENTITY_SCOPE_N} \
         AND n.visibility = ? AND n.team_id IS ? AND n.owner_type IS ? AND n.owner_id IS ? \
         ORDER BY n.created_at, n.id LIMIT ?"
    ))?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt.query_map(
        params![
            org_id,
            alias_norm,
            class_id,
            owner_type,
            owner_id,
            teams,
            partition.visibility,
            partition.team_id,
            partition.owner_type,
            partition.owner_id,
            limit
        ],
        |r| r.get::<_, String>(0),
    )?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// An entity node with its knowledge columns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntityRow {
    #[serde(flatten)]
    pub node: crate::graph::GraphNodeRow,
    pub class_id: String,
    pub merged_into: Option<String>,
}

/// Insert a new `entity` node of class `class_id`. The caller has checked the
/// writer, the class and the visibility columns.
pub fn insert_entity_node(
    conn: &Connection,
    node: &crate::graph::NewGraphNode,
    class_id: &str,
) -> UaResult<()> {
    conn.execute(
        "INSERT INTO graph_nodes (id, org_id, kind, external_id, display_label, visibility, team_id, \
         owner_type, owner_id, asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, \
         created_at, updated_at, class_id) \
         VALUES (?1, ?2, 'entity', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            node.id,
            node.org_id,
            node.external_id,
            node.display_label,
            node.visibility,
            node.team_id,
            node.owner_type,
            node.owner_id,
            node.asserted_by,
            node.asserted_by_kind,
            node.source_kind,
            node.source_ref,
            node.meta_json,
            node.created_at,
            node.updated_at,
            class_id
        ],
    )?;
    Ok(())
}

/// The entity node `id_or_external` of `org_id` (matched by node id, or by
/// `external_id`), when it is visible in `scope` and not archived. Merged
/// entities are returned too; the caller follows `merged_into`.
pub fn get_entity(
    conn: &Connection,
    org_id: &str,
    id_or_external: &str,
    scope: &crate::graph::VisibilityScope,
) -> UaResult<Option<EntityRow>> {
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {}, n.class_id, n.merged_into FROM graph_nodes n \
         WHERE n.org_id = ? AND n.kind = 'entity' AND (n.id = ? OR n.external_id = ?) AND {ENTITY_SCOPE_N} \
         LIMIT 1",
        crate::graph::NODE_COLS_N
    ))?;
    Ok(stmt
        .query_row(params![org_id, id_or_external, id_or_external, owner_type, owner_id, teams], |r| {
            Ok(EntityRow {
                node: crate::graph::decode_node(r, 0)?,
                class_id: r.get(17)?,
                merged_into: r.get(18)?,
            })
        })
        .optional()?)
}

/// Number of live entity nodes of `org_id` (for the quota check).
pub fn count_entities(conn: &Connection, org_id: &str) -> UaResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM graph_nodes WHERE org_id = ?1 AND kind = 'entity' AND archived_at IS NULL",
        params![org_id],
        |r| r.get(0),
    )?)
}

/// Live, unmerged, unarchived entity nodes of `org_id` visible in `scope`,
/// ordered deterministically by class, creation time and id, bounded by `limit`.
pub fn list_visible_entities(
    conn: &Connection,
    org_id: &str,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<EntityRow>> {
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {}, n.class_id, n.merged_into FROM graph_nodes n \
         WHERE n.org_id = ? AND n.kind = 'entity' AND n.merged_into IS NULL AND {ENTITY_SCOPE_N} \
         ORDER BY n.class_id, n.created_at, n.id LIMIT ?",
        crate::graph::NODE_COLS_N
    ))?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(params![org_id, owner_type, owner_id, teams, limit], |r| {
            Ok(EntityRow {
                node: crate::graph::decode_node(r, 0)?,
                class_id: r.get(17)?,
                merged_into: r.get(18)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// One visible entity alias match from lexical lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasHitRow {
    pub node_id: String,
    pub external_id: String,
    pub class_id: String,
    pub alias: String,
    pub alias_norm: String,
    pub kind: String,
}

/// Trigram FTS5 search over live (`retired_at IS NULL`) aliases of visible,
/// unmerged entities in `org_id`. Does not read cross-org `bm25()` statistics;
/// callers score the returned visible rows in Rust.
pub fn search_visible_aliases_fts(
    conn: &Connection,
    org_id: &str,
    fts_query: &str,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<AliasHitRow>> {
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT n.id, n.external_id, n.class_id, a.alias, a.alias_norm, a.kind \
         FROM graph_node_aliases_fts f \
         JOIN graph_node_aliases a ON a.seq = f.rowid \
         JOIN graph_nodes n ON n.org_id = a.org_id AND n.id = a.node_id \
         WHERE graph_node_aliases_fts MATCH ? AND a.org_id = ? AND a.retired_at IS NULL \
         AND n.kind = 'entity' AND n.merged_into IS NULL AND {ENTITY_SCOPE_N} \
         ORDER BY CASE a.kind WHEN 'label' THEN 0 WHEN 'key' THEN 1 ELSE 2 END, n.id, a.seq LIMIT ?"
    ))?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(params![fts_query, org_id, owner_type, owner_id, teams, limit], |r| {
            Ok(AliasHitRow {
                node_id: r.get(0)?,
                external_id: r.get(1)?,
                class_id: r.get(2)?,
                alias: r.get(3)?,
                alias_norm: r.get(4)?,
                kind: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Exact normalized alias/label/key lookup over live (`retired_at IS NULL`)
/// names of visible, unmerged entities in `org_id` using `idx_graph_node_aliases_norm`.
pub fn find_visible_aliases_exact(
    conn: &Connection,
    org_id: &str,
    alias_norm: &str,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<AliasHitRow>> {
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT n.id, n.external_id, n.class_id, a.alias, a.alias_norm, a.kind \
         FROM graph_node_aliases a \
         JOIN graph_nodes n ON n.org_id = a.org_id AND n.id = a.node_id \
         WHERE a.org_id = ? AND a.alias_norm = ? AND a.retired_at IS NULL \
         AND n.kind = 'entity' AND n.merged_into IS NULL AND {ENTITY_SCOPE_N} \
         ORDER BY CASE a.kind WHEN 'label' THEN 0 WHEN 'key' THEN 1 ELSE 2 END, n.id, a.seq LIMIT ?"
    ))?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(params![org_id, alias_norm, owner_type, owner_id, teams, limit], |r| {
            Ok(AliasHitRow {
                node_id: r.get(0)?,
                external_id: r.get(1)?,
                class_id: r.get(2)?,
                alias: r.get(3)?,
                alias_norm: r.get(4)?,
                kind: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Vault graph indexing helpers (graph.md C2 / K4 slice 1, task #3146)
// ---------------------------------------------------------------------------

/// One live (unarchived) `vault_note` row returned by [`live_vault_note_nodes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultNoteNodeRow {
    pub id: String,
    pub external_id: String,
    pub display_label: Option<String>,
    pub meta_json: String,
}

/// Live (unarchived) `vault_note` nodes of `org_id`, ordered deterministically
/// by `external_id`.
pub fn live_vault_note_nodes(conn: &Connection, org_id: &str) -> UaResult<Vec<VaultNoteNodeRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, external_id, display_label, meta_json FROM graph_nodes \
         WHERE org_id = ?1 AND kind = 'vault_note' AND archived_at IS NULL \
         ORDER BY external_id ASC",
    )?;
    let rows = stmt.query_map(params![org_id], |r| {
        Ok(VaultNoteNodeRow {
            id: r.get(0)?,
            external_id: r.get(1)?,
            display_label: r.get(2)?,
            meta_json: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Live (`valid_to IS NULL`, `state = 'active'`) outgoing `links_to` edges
/// `(edge_id, dst_id)` from `src_node_id` in `org_id` under `assertion_scope`.
pub fn live_vault_links_from(
    conn: &Connection,
    org_id: &str,
    src_node_id: &str,
    assertion_scope: &str,
) -> UaResult<Vec<(String, String)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, dst_id FROM graph_edges \
         WHERE org_id = ?1 AND src_id = ?2 AND kind = 'links_to' \
           AND assertion_scope = ?3 AND state = 'active' AND valid_to IS NULL \
         ORDER BY asserted_at DESC, id ASC",
    )?;
    let rows = stmt.query_map(params![org_id, src_node_id, assertion_scope], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// All live `links_to` edges `(edge_id, src_id, dst_id)` of `org_id` in
/// `assertion_scope` (used by full-vault sync to compute closing counts for
/// the `#3119` fail-safe guard before mutating any row).
pub fn live_vault_links_in_scope(
    conn: &Connection,
    org_id: &str,
    assertion_scope: &str,
) -> UaResult<Vec<(String, String, String)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, src_id, dst_id FROM graph_edges \
         WHERE org_id = ?1 AND kind = 'links_to' \
           AND assertion_scope = ?2 AND state = 'active' AND valid_to IS NULL \
         ORDER BY id ASC",
    )?;
    let rows = stmt.query_map(params![org_id, assertion_scope], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// All live `links_to` edge ids touching `node_id` (outgoing or incoming) in
/// `org_id` under `assertion_scope`.
pub fn live_vault_links_touching(
    conn: &Connection,
    org_id: &str,
    node_id: &str,
    assertion_scope: &str,
) -> UaResult<Vec<String>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id FROM graph_edges \
         WHERE org_id = ?1 AND kind = 'links_to' AND assertion_scope = ?2 \
           AND state = 'active' AND valid_to IS NULL \
           AND (src_id = ?3 OR dst_id = ?3) \
         ORDER BY id ASC",
    )?;
    let rows = stmt.query_map(params![org_id, assertion_scope, node_id], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

// ---------------------------------------------------------------------------
// Mention-key projection & refers_to helpers (K5 slice 2, task #3147)
// ---------------------------------------------------------------------------

/// Constant predicate selecting live, non-deleted, non-superseded, non-expired,
/// organization-visible `memory` rows on alias `m`. Binds one parameter (`now`).
///
/// Mirrors `push_memory_note_eligibility_sql` (`graph.rs`) so private-only
/// mention keys never enter organization-visible `memory_entity` nodes.
const ORG_LIVE_NOTE_M: &str = "m.visibility = 'org' \
     AND m.superseded_by IS NULL \
     AND (CASE WHEN instr(m.tags, 'meta:deleted') = 0 AND instr(m.tags, '\\') = 0 THEN 0 \
          WHEN json_valid(m.tags, 3) \
          THEN EXISTS (SELECT 1 FROM json_each(m.tags) WHERE json_each.value = 'meta:deleted') \
          ELSE 1 END) = 0 \
     AND (m.expires_at IS NULL OR m.expires_at > ?)";

/// Distinct live `(kind, value)` mention keys of one live, `org`-visible note
/// in `org_id`, code names left out. Returns empty if the note is private, deleted, superseded,
/// expired, or absent.
pub fn live_org_note_mentions(
    conn: &Connection,
    org_id: &str,
    note_id: &str,
    now: &str,
) -> UaResult<Vec<(String, String)>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT DISTINCT e.kind, e.value \
         FROM memory_entities e \
         JOIN memory m ON m.org_id = e.org_id AND m.id = e.note_id \
         WHERE e.org_id = ? AND e.note_id = ? AND e.kind != 'code' AND e.retired_at IS NULL \
           AND {ORG_LIVE_NOTE_M} \
         ORDER BY e.kind ASC, e.value ASC"
    ))?;
    let rows = stmt
        .query_map(params![org_id, note_id, now], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Distinct live `(kind, value)` mention keys backed by at least one live,
/// `org`-visible note in `org_id`, capped at `limit`.
pub fn distinct_live_org_mentions(
    conn: &Connection,
    org_id: &str,
    now: &str,
    limit: usize,
) -> UaResult<Vec<(String, String)>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT DISTINCT e.kind, e.value \
         FROM memory_entities e \
         JOIN memory m ON m.org_id = e.org_id AND m.id = e.note_id \
         WHERE e.org_id = ? AND e.kind != 'code' AND e.retired_at IS NULL AND {ORG_LIVE_NOTE_M} \
         ORDER BY e.kind ASC, e.value ASC LIMIT ?"
    ))?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(params![org_id, now, limit], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Distinct live `(kind, value)` mention keys backed by at least one live,
/// `org`-visible note in `org_id` whose `value` or `kind || ':' || value`
/// matches an entry in `candidates` (pre-lowercased), capped at `limit`.
pub fn live_org_mentions_matching_values(
    conn: &Connection,
    org_id: &str,
    candidates: &[String],
    now: &str,
    limit: usize,
) -> UaResult<Vec<(String, String)>> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let encoded = json_ids(candidates);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT DISTINCT e.kind, e.value \
         FROM memory_entities e \
         JOIN memory m ON m.org_id = e.org_id AND m.id = e.note_id \
         WHERE e.org_id = ? AND e.kind != 'code' AND e.retired_at IS NULL AND {ORG_LIVE_NOTE_M} \
           AND (e.value IN (SELECT value FROM json_each(?)) \
                OR (e.kind || ':' || e.value) IN (SELECT value FROM json_each(?))) \
         ORDER BY e.kind ASC, e.value ASC LIMIT ?"
    ))?;
    let rows = stmt.query_map(params![org_id, now, encoded, encoded, limit], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Live, unmerged, unarchived, organization-visible `entity` node ids in
/// `org_id` across all classes carrying a live `label` or `alias` with
/// normalised form `alias_norm`. At most `limit` ids, oldest first.
pub fn find_org_entities_by_alias_any_class(
    conn: &Connection,
    org_id: &str,
    alias_norm: &str,
    limit: usize,
) -> UaResult<Vec<String>> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT n.id, n.created_at FROM graph_node_aliases a \
         JOIN graph_nodes n ON n.org_id = a.org_id AND n.id = a.node_id \
         WHERE a.org_id = ?1 AND a.alias_norm = ?2 AND a.kind IN ('label','alias') AND a.retired_at IS NULL \
           AND n.kind = 'entity' AND n.merged_into IS NULL AND n.archived_at IS NULL AND n.visibility = 'org' \
         ORDER BY n.created_at, n.id LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![org_id, alias_norm, limit], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Live, unmerged, unarchived, organization-visible `entity` node ids in
/// `org_id` whose `class_id` is in `classes` carrying a live `label` or
/// `alias` with normalised form `alias_norm`. At most `limit` ids, oldest first.
pub fn find_org_entities_by_alias_in_classes(
    conn: &Connection,
    org_id: &str,
    classes: &[String],
    alias_norm: &str,
    limit: usize,
) -> UaResult<Vec<String>> {
    if classes.is_empty() {
        return Ok(Vec::new());
    }
    let encoded = json_ids(classes);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT n.id, n.created_at FROM graph_node_aliases a \
         JOIN graph_nodes n ON n.org_id = a.org_id AND n.id = a.node_id \
         WHERE a.org_id = ?1 AND a.alias_norm = ?2 AND a.kind IN ('label','alias') AND a.retired_at IS NULL \
           AND n.kind = 'entity' AND n.merged_into IS NULL AND n.archived_at IS NULL AND n.visibility = 'org' \
           AND n.class_id IN (SELECT value FROM json_each(?3)) \
         ORDER BY n.created_at, n.id LIMIT ?4",
    )?;
    let rows = stmt.query_map(params![org_id, alias_norm, encoded, limit], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Live (`valid_to IS NULL`, `state = 'active'`) outgoing `refers_to` edges
/// `(edge_id, dst_id)` from `src_node_id` in `org_id` under `assertion_scope`.
pub fn live_refers_to_edges(
    conn: &Connection,
    org_id: &str,
    src_node_id: &str,
    assertion_scope: &str,
) -> UaResult<Vec<(String, String)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, dst_id FROM graph_edges \
         WHERE org_id = ?1 AND src_id = ?2 AND kind = 'refers_to' \
           AND assertion_scope = ?3 AND state = 'active' AND valid_to IS NULL \
         ORDER BY asserted_at DESC, id ASC",
    )?;
    let rows = stmt.query_map(params![org_id, src_node_id, assertion_scope], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Predicate selecting live `memory_entity` rows on alias `n` with no
/// live, non-deleted, non-superseded, non-expired, `org`-visible backing note
/// in the same organization. Binds two parameters (`org_id`, `now`).
///
/// Splits `n.external_id` (`<kind>:<value>`, where `kind` never contains `:`)
/// with `instr`/`substr` so the `NOT EXISTS` probe seeks `idx_memory_entities_kv`.
fn unbacked_memory_entity_sql() -> String {
    format!(
        "n.org_id = ? AND n.kind = 'memory_entity' AND n.archived_at IS NULL \
           AND NOT EXISTS ( \
               SELECT 1 \
               FROM memory_entities e \
               JOIN memory m ON m.org_id = e.org_id AND m.id = e.note_id \
               WHERE e.org_id = n.org_id \
                 AND instr(n.external_id, ':') > 1 \
                 AND e.kind = substr(n.external_id, 1, instr(n.external_id, ':') - 1) \
                 AND e.value = substr(n.external_id, instr(n.external_id, ':') + 1) \
                 AND e.retired_at IS NULL \
                 AND {ORG_LIVE_NOTE_M} \
           )"
    )
}

/// Unbacked live `memory_entity` node ids across all of `org_id` at `now`,
/// oldest first, capped at `limit`. For batch passes; a single-note change
/// uses [`unbacked_live_memory_entity_nodes_among`].
pub fn unbacked_live_memory_entity_nodes(
    conn: &Connection,
    org_id: &str,
    now: &str,
    limit: usize,
) -> UaResult<Vec<String>> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let unbacked = unbacked_memory_entity_sql();
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT n.id FROM graph_nodes n WHERE {unbacked} ORDER BY n.created_at ASC, n.id ASC LIMIT ?"
    ))?;
    let rows = stmt.query_map(params![org_id, now, limit], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The subset of `external_ids` (`<kind>:<value>`) whose live `memory_entity`
/// node in `org_id` is unbacked at `now`. A key another live, `org`-visible
/// note of `org_id` still carries is not returned.
pub fn unbacked_live_memory_entity_nodes_among(
    conn: &Connection,
    org_id: &str,
    external_ids: &[String],
    now: &str,
) -> UaResult<Vec<String>> {
    if external_ids.is_empty() {
        return Ok(Vec::new());
    }
    let encoded = json_ids(external_ids);
    let unbacked = unbacked_memory_entity_sql();
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT n.id FROM graph_nodes n WHERE {unbacked} \
           AND n.external_id IN (SELECT value FROM json_each(?)) \
         ORDER BY n.created_at ASC, n.id ASC"
    ))?;
    let rows = stmt.query_map(params![org_id, now, encoded], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

// ---------------------------------------------------------------------------
// kg.v3.facts (slice K3): bitemporal facts, literals and evidence
// ---------------------------------------------------------------------------

/// `kg.v3.facts`: literal-valued facts and fact evidence
/// (`docs/knowledge-graph.md`, "Facts" and "Evidence").
///
/// Entity-valued facts are `graph_edges` rows of kind `fact` (created by
/// `graph.v4.knowledge_columns`); literal-valued facts live in `kg_literals`
/// with the same temporal, confidence and state columns, plus a mutable
/// `meta_json` for the contradiction note a literal cannot express as an edge.
/// Evidence lives in `graph_edge_sources`, one row per
/// `(fact, episode, extractor)` live source, closed rather than deleted when
/// its episode is replaced.
///
/// Rows are never deleted. Identity, provenance and content columns are
/// immutable; record time closes once; an active row never reverts to
/// proposed.
pub const FACTS_SCHEMA: SchemaPart = SchemaPart {
    name: "kg.v3.facts",
    sql: "
CREATE UNIQUE INDEX IF NOT EXISTS idx_graph_edges_org_id_pk
    ON graph_edges (org_id, id);

CREATE TABLE IF NOT EXISTS kg_literals (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL,
    node_id          TEXT NOT NULL,
    predicate_id     TEXT NOT NULL CHECK (length(predicate_id) BETWEEN 1 AND 128),
    value_json       TEXT NOT NULL CHECK (json_valid(value_json) AND length(value_json) <= 16384),
    world_from       TEXT,
    world_to         TEXT,
    valid_from       TEXT NOT NULL,
    valid_to         TEXT,
    confidence       REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    state            TEXT NOT NULL CHECK (state IN ('active','proposed')),
    asserted_by      TEXT NOT NULL CHECK (length(asserted_by) BETWEEN 1 AND 128),
    asserted_by_kind TEXT NOT NULL CHECK (asserted_by_kind IN ('agent','person','node','system')),
    source_kind      TEXT NOT NULL CHECK (source_kind IN ('tool','event','mirror','import')),
    source_ref       TEXT NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 256),
    meta_json        TEXT NOT NULL DEFAULT '{}'
                     CHECK (json_valid(meta_json) AND length(meta_json) <= 4096),
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    UNIQUE (org_id, id),
    CHECK (valid_to IS NULL OR valid_to >= valid_from),
    CHECK (world_to IS NULL OR world_from IS NULL OR world_to >= world_from),
    CHECK ((asserted_by = 'system') = (asserted_by_kind = 'system')),
    FOREIGN KEY (org_id, node_id) REFERENCES graph_nodes(org_id, id)
);

CREATE INDEX IF NOT EXISTS idx_kg_literals_subject
    ON kg_literals (org_id, node_id, predicate_id, state, valid_to);
CREATE INDEX IF NOT EXISTS idx_kg_literals_predicate
    ON kg_literals (org_id, predicate_id);

CREATE TRIGGER IF NOT EXISTS kg_literals_immutable
BEFORE UPDATE ON kg_literals
WHEN NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id OR NEW.node_id IS NOT OLD.node_id
  OR NEW.predicate_id IS NOT OLD.predicate_id OR NEW.value_json IS NOT OLD.value_json
  OR NEW.world_from IS NOT OLD.world_from OR NEW.world_to IS NOT OLD.world_to
  OR NEW.valid_from IS NOT OLD.valid_from OR NEW.confidence IS NOT OLD.confidence
  OR NEW.asserted_by IS NOT OLD.asserted_by OR NEW.asserted_by_kind IS NOT OLD.asserted_by_kind
  OR NEW.source_kind IS NOT OLD.source_kind OR NEW.source_ref IS NOT OLD.source_ref
  OR NEW.created_at IS NOT OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'literal fact identity and provenance are immutable');
END;

CREATE TRIGGER IF NOT EXISTS kg_literals_valid_to_once
BEFORE UPDATE OF valid_to ON kg_literals
WHEN OLD.valid_to IS NOT NULL AND NEW.valid_to IS NOT OLD.valid_to
BEGIN
    SELECT RAISE(ABORT, 'a closed literal fact cannot be reopened; assert a new fact');
END;

CREATE TRIGGER IF NOT EXISTS kg_literals_state_no_revert
BEFORE UPDATE OF state ON kg_literals
WHEN OLD.state = 'active' AND NEW.state != 'active'
BEGIN
    SELECT RAISE(ABORT, 'an active literal fact cannot revert to proposed');
END;

CREATE TRIGGER IF NOT EXISTS kg_literals_no_delete
BEFORE DELETE ON kg_literals
BEGIN
    SELECT RAISE(ABORT, 'literal facts are closed with valid_to, never deleted');
END;

CREATE TABLE IF NOT EXISTS graph_edge_sources (
    id                TEXT PRIMARY KEY,
    org_id            TEXT NOT NULL,
    edge_id           TEXT CHECK (edge_id IS NULL OR length(edge_id) BETWEEN 1 AND 128),
    literal_id        TEXT CHECK (literal_id IS NULL OR length(literal_id) BETWEEN 1 AND 128),
    episode_id        TEXT NOT NULL CHECK (length(episode_id) BETWEEN 1 AND 128),
    span_json         TEXT NOT NULL DEFAULT '{}'
                      CHECK (json_valid(span_json) AND length(span_json) <= 16384),
    extractor         TEXT NOT NULL CHECK (length(extractor) BETWEEN 1 AND 64),
    extractor_version TEXT NOT NULL CHECK (length(extractor_version) BETWEEN 1 AND 64),
    confidence        REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    closed_at         TEXT,
    created_at        TEXT NOT NULL,
    CHECK ((edge_id IS NULL) != (literal_id IS NULL)),
    CHECK (closed_at IS NULL OR closed_at >= created_at),
    FOREIGN KEY (org_id, edge_id) REFERENCES graph_edges(org_id, id),
    FOREIGN KEY (org_id, literal_id) REFERENCES kg_literals(org_id, id)
);

CREATE INDEX IF NOT EXISTS idx_graph_edge_sources_edge
    ON graph_edge_sources (org_id, edge_id) WHERE edge_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_graph_edge_sources_literal
    ON graph_edge_sources (org_id, literal_id) WHERE literal_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_graph_edge_sources_episode
    ON graph_edge_sources (org_id, episode_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_graph_edge_sources_live_edge
    ON graph_edge_sources (org_id, edge_id, episode_id, extractor)
    WHERE edge_id IS NOT NULL AND closed_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_graph_edge_sources_live_literal
    ON graph_edge_sources (org_id, literal_id, episode_id, extractor)
    WHERE literal_id IS NOT NULL AND closed_at IS NULL;

CREATE TRIGGER IF NOT EXISTS graph_edge_sources_immutable
BEFORE UPDATE ON graph_edge_sources
WHEN NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id OR NEW.edge_id IS NOT OLD.edge_id
  OR NEW.literal_id IS NOT OLD.literal_id OR NEW.episode_id IS NOT OLD.episode_id
  OR NEW.span_json IS NOT OLD.span_json OR NEW.extractor IS NOT OLD.extractor
  OR NEW.extractor_version IS NOT OLD.extractor_version OR NEW.confidence IS NOT OLD.confidence
  OR NEW.created_at IS NOT OLD.created_at
  OR (OLD.closed_at IS NOT NULL AND NEW.closed_at IS NOT OLD.closed_at)
BEGIN
    SELECT RAISE(ABORT, 'a fact source is closed once, never edited');
END;

CREATE TRIGGER IF NOT EXISTS graph_edge_sources_no_delete
BEFORE DELETE ON graph_edge_sources
BEGIN
    SELECT RAISE(ABORT, 'fact sources are closed, never deleted');
END;
",
};

/// `organization.v1.kg_facts`: generated `*_org_exists` and
/// `*_org_immutable` triggers for `kg_literals` and `graph_edge_sources`.
pub const FACTS_TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.kg_facts", &["kg_literals", "graph_edge_sources"]);

/// Parameters for inserting an entity-valued `fact` edge row.
#[derive(Debug, Clone, PartialEq)]
pub struct NewFactEdge {
    pub id: String,
    pub org_id: String,
    pub src_id: String,
    pub dst_id: String,
    pub state: String,
    pub predicate_id: String,
    pub world_from: Option<String>,
    pub world_to: Option<String>,
    pub valid_from: String,
    pub valid_to: Option<String>,
    pub confidence: f64,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub source_kind: String,
    pub source_ref: String,
    pub meta_json: String,
    pub asserted_at: String,
}

/// One entity-valued `fact` edge row with its knowledge columns.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KgFactEdgeRow {
    pub id: String,
    pub org_id: String,
    pub src_id: String,
    pub dst_id: String,
    pub state: String,
    pub predicate_id: String,
    pub world_from: Option<String>,
    pub world_to: Option<String>,
    pub valid_from: String,
    pub valid_to: Option<String>,
    pub confidence: f64,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub source_kind: String,
    pub source_ref: String,
    pub meta_json: String,
    pub asserted_at: String,
}

/// Parameters for inserting a literal-valued fact row.
#[derive(Debug, Clone, PartialEq)]
pub struct NewKgLiteral {
    pub id: String,
    pub org_id: String,
    pub node_id: String,
    pub predicate_id: String,
    pub value_json: String,
    pub world_from: Option<String>,
    pub world_to: Option<String>,
    pub valid_from: String,
    pub valid_to: Option<String>,
    pub confidence: f64,
    pub state: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub source_kind: String,
    pub source_ref: String,
    pub meta_json: String,
    pub created_at: String,
}

/// One `kg_literals` row.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KgLiteralRow {
    pub id: String,
    pub org_id: String,
    pub node_id: String,
    pub predicate_id: String,
    pub value_json: String,
    pub world_from: Option<String>,
    pub world_to: Option<String>,
    pub valid_from: String,
    pub valid_to: Option<String>,
    pub confidence: f64,
    pub state: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub source_kind: String,
    pub source_ref: String,
    pub meta_json: String,
    pub created_at: String,
    pub updated_at: String,
}

/// One `graph_edge_sources` row.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KgSourceRow {
    pub id: String,
    pub org_id: String,
    pub edge_id: Option<String>,
    pub literal_id: Option<String>,
    pub episode_id: String,
    pub span_json: String,
    pub extractor: String,
    pub extractor_version: String,
    pub confidence: f64,
    pub closed_at: Option<String>,
    pub created_at: String,
}

/// Parameters for inserting a `contradicts` edge between two entity nodes.
#[derive(Debug, Clone, PartialEq)]
pub struct NewContradictsEdge {
    pub id: String,
    pub org_id: String,
    pub src_id: String,
    pub dst_id: String,
    pub assertion_scope: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub source_kind: String,
    pub source_ref: String,
    pub meta_json: String,
    pub at: String,
}

const FACT_EDGE_COLS: &str = "id, org_id, src_id, dst_id, state, predicate_id, world_from, world_to, \
     valid_from, valid_to, confidence, asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, \
     asserted_at";

fn fact_edge_row(r: &Row<'_>) -> rusqlite::Result<KgFactEdgeRow> {
    Ok(KgFactEdgeRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        src_id: r.get(2)?,
        dst_id: r.get(3)?,
        state: r.get(4)?,
        predicate_id: r.get(5)?,
        world_from: r.get(6)?,
        world_to: r.get(7)?,
        valid_from: r.get(8)?,
        valid_to: r.get(9)?,
        confidence: r.get(10)?,
        asserted_by: r.get(11)?,
        asserted_by_kind: r.get(12)?,
        source_kind: r.get(13)?,
        source_ref: r.get(14)?,
        meta_json: r.get(15)?,
        asserted_at: r.get(16)?,
    })
}

const LITERAL_COLS: &str = "id, org_id, node_id, predicate_id, value_json, world_from, world_to, valid_from, \
     valid_to, confidence, state, asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, \
     created_at, updated_at";

fn literal_row(r: &Row<'_>) -> rusqlite::Result<KgLiteralRow> {
    Ok(KgLiteralRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        node_id: r.get(2)?,
        predicate_id: r.get(3)?,
        value_json: r.get(4)?,
        world_from: r.get(5)?,
        world_to: r.get(6)?,
        valid_from: r.get(7)?,
        valid_to: r.get(8)?,
        confidence: r.get(9)?,
        state: r.get(10)?,
        asserted_by: r.get(11)?,
        asserted_by_kind: r.get(12)?,
        source_kind: r.get(13)?,
        source_ref: r.get(14)?,
        meta_json: r.get(15)?,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
    })
}

const SOURCE_COLS: &str = "id, org_id, edge_id, literal_id, episode_id, span_json, extractor, \
     extractor_version, confidence, closed_at, created_at";

fn source_row(r: &Row<'_>) -> rusqlite::Result<KgSourceRow> {
    Ok(KgSourceRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        edge_id: r.get(2)?,
        literal_id: r.get(3)?,
        episode_id: r.get(4)?,
        span_json: r.get(5)?,
        extractor: r.get(6)?,
        extractor_version: r.get(7)?,
        confidence: r.get(8)?,
        closed_at: r.get(9)?,
        created_at: r.get(10)?,
    })
}

/// Insert one entity-valued `fact` edge row. The caller has checked the
/// predicate, endpoints, writer and temporal values. `assertion_scope` carries
/// the predicate id, so the live-uniqueness index separates different
/// predicates between the same endpoints.
pub fn insert_fact_edge(conn: &Connection, row: &NewFactEdge) -> UaResult<()> {
    conn.execute(
        "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, weight, \
         asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, valid_to, \
         meta_json, predicate_id, world_from, world_to, confidence) \
         VALUES (?1, ?2, ?3, ?4, 'fact', ?5, ?6, 1.0, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?5, ?15, ?16, ?17)",
        params![
            row.id,
            row.org_id,
            row.src_id,
            row.dst_id,
            row.predicate_id,
            row.state,
            row.asserted_by,
            row.asserted_by_kind,
            row.asserted_at,
            row.source_kind,
            row.source_ref,
            row.valid_from,
            row.valid_to,
            row.meta_json,
            row.world_from,
            row.world_to,
            row.confidence
        ],
    )?;
    Ok(())
}

/// The entity-valued `fact` edge `id` of `org_id`, in any state.
pub fn fetch_fact_edge(conn: &Connection, org_id: &str, id: &str) -> UaResult<Option<KgFactEdgeRow>> {
    let sql =
        format!("SELECT {FACT_EDGE_COLS} FROM graph_edges WHERE org_id = ?1 AND id = ?2 AND kind = 'fact'");
    let mut stmt = conn.prepare_cached(&sql)?;
    Ok(stmt.query_row(params![org_id, id], fact_edge_row).optional()?)
}

/// The live (`valid_to IS NULL`) entity-valued fact between `src`, `dst` and
/// `predicate` in `org_id`, if any.
pub fn find_live_fact_edge(
    conn: &Connection,
    org_id: &str,
    src_id: &str,
    dst_id: &str,
    predicate_id: &str,
) -> UaResult<Option<KgFactEdgeRow>> {
    let sql = format!(
        "SELECT {FACT_EDGE_COLS} FROM graph_edges \
         WHERE org_id = ?1 AND kind = 'fact' AND src_id = ?2 AND dst_id = ?3 AND predicate_id = ?4 \
         AND valid_to IS NULL LIMIT 1"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    Ok(stmt.query_row(params![org_id, src_id, dst_id, predicate_id], fact_edge_row).optional()?)
}

/// The live (`valid_to IS NULL`) entity-valued fact between `src`, `dst` and
/// `predicate` in `org_id` whose endpoints and live-source episodes are
/// visible under `scope` (#3180).
pub fn find_visible_live_fact_edge(
    conn: &Connection,
    org_id: &str,
    src_id: &str,
    dst_id: &str,
    predicate_id: &str,
    scope: &crate::graph::VisibilityScope,
) -> UaResult<Option<KgFactEdgeRow>> {
    let sql = "SELECT e.id, e.org_id, e.src_id, e.dst_id, e.state, e.predicate_id, e.world_from, e.world_to, \
         e.valid_from, e.valid_to, e.confidence, e.asserted_by, e.asserted_by_kind, e.source_kind, \
         e.source_ref, e.meta_json, e.asserted_at \
         FROM graph_edges e \
         JOIN graph_nodes s ON s.org_id = e.org_id AND s.id = e.src_id AND s.kind = 'entity' \
         AND s.archived_at IS NULL AND (s.visibility = 'org' \
             OR (s.visibility = 'private' AND s.owner_type = ?5 AND s.owner_id = ?6) \
             OR (s.visibility = 'team' AND s.team_id IN (SELECT value FROM json_each(?7)))) \
         JOIN graph_nodes o ON o.org_id = e.org_id AND o.id = e.dst_id AND o.kind = 'entity' \
         AND o.archived_at IS NULL AND (o.visibility = 'org' \
             OR (o.visibility = 'private' AND o.owner_type = ?5 AND o.owner_id = ?6) \
             OR (o.visibility = 'team' AND o.team_id IN (SELECT value FROM json_each(?7)))) \
         WHERE e.org_id = ?1 AND e.kind = 'fact' AND e.src_id = ?2 AND e.dst_id = ?3 AND e.predicate_id = ?4 \
         AND e.valid_to IS NULL \
         AND (SELECT CASE \
             WHEN COUNT(*) = 0 THEN 1 \
             WHEN SUM(CASE WHEN src.closed_at IS NULL THEN 1 ELSE 0 END) > 0 \
                 THEN MAX(CASE WHEN src.closed_at IS NULL AND ep.id IS NOT NULL THEN 1 ELSE 0 END) \
             ELSE MAX(CASE WHEN ep.id IS NOT NULL THEN 1 ELSE 0 END) \
         END \
         FROM graph_edge_sources src \
         LEFT JOIN graph_nodes ep ON ep.org_id = src.org_id AND ep.id = src.episode_id \
           AND ep.kind = 'episode' AND ep.archived_at IS NULL \
           AND (ep.visibility = 'org' \
               OR (ep.visibility = 'private' AND ep.owner_type = ?5 AND ep.owner_id = ?6) \
               OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?7)))) \
         WHERE src.org_id = e.org_id AND src.edge_id = e.id) = 1 \
         ORDER BY e.valid_from, e.id LIMIT 1";
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(sql)?;
    Ok(stmt
        .query_row(params![org_id, src_id, dst_id, predicate_id, owner_type, owner_id, teams], fact_edge_row)
        .optional()?)
}

/// Live active entity-valued facts of `src` and `predicate` in `org_id`, by
/// record time.
pub fn live_active_fact_edges(
    conn: &Connection,
    org_id: &str,
    src_id: &str,
    predicate_id: &str,
) -> UaResult<Vec<KgFactEdgeRow>> {
    let sql = format!(
        "SELECT {FACT_EDGE_COLS} FROM graph_edges \
         WHERE org_id = ?1 AND kind = 'fact' AND src_id = ?2 AND predicate_id = ?3 \
         AND state = 'active' AND valid_to IS NULL ORDER BY valid_from, id"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt
        .query_map(params![org_id, src_id, predicate_id], fact_edge_row)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Entity-valued facts matching the filters that both endpoints' visibility
/// and live-source episode visibility allow, bounded by `limit`. `subject`,
/// `predicate`, `object`, `as_of` and `world_at` are optional;
/// `include_proposed` includes proposed rows. Source visibility is enforced in
/// SQL before `LIMIT` (#3120, #3173).
#[allow(clippy::too_many_arguments)]
pub fn list_fact_edges(
    conn: &Connection,
    org_id: &str,
    subject: Option<&str>,
    predicate: Option<&str>,
    object: Option<&str>,
    as_of: Option<&str>,
    world_at: Option<&str>,
    include_proposed: bool,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<KgFactEdgeRow>> {
    let sql = "SELECT e.id, e.org_id, e.src_id, e.dst_id, e.state, e.predicate_id, e.world_from, e.world_to, \
         e.valid_from, e.valid_to, e.confidence, e.asserted_by, e.asserted_by_kind, e.source_kind, \
         e.source_ref, e.meta_json, e.asserted_at \
         FROM graph_edges e \
         JOIN graph_nodes s ON s.org_id = e.org_id AND s.id = e.src_id AND s.kind = 'entity' \
         AND s.archived_at IS NULL AND (s.visibility = 'org' \
             OR (s.visibility = 'private' AND s.owner_type = ?9 AND s.owner_id = ?10) \
             OR (s.visibility = 'team' AND s.team_id IN (SELECT value FROM json_each(?11)))) \
         JOIN graph_nodes o ON o.org_id = e.org_id AND o.id = e.dst_id AND o.kind = 'entity' \
         AND o.archived_at IS NULL AND (o.visibility = 'org' \
             OR (o.visibility = 'private' AND o.owner_type = ?9 AND o.owner_id = ?10) \
             OR (o.visibility = 'team' AND o.team_id IN (SELECT value FROM json_each(?11)))) \
         WHERE e.org_id = ?1 AND e.kind = 'fact' \
         AND (?2 IS NULL OR e.src_id = ?2) \
         AND (?3 IS NULL OR e.predicate_id = ?3) \
         AND (?4 IS NULL OR e.dst_id = ?4) \
         AND (?5 IS NULL OR (e.valid_from <= ?5 AND (e.valid_to IS NULL OR ?5 < e.valid_to))) \
         AND ((?5 IS NOT NULL) OR e.valid_to IS NULL) \
         AND (?6 IS NULL OR ((e.world_from IS NULL OR e.world_from <= ?6) \
             AND (e.world_to IS NULL OR e.world_to > ?6))) \
         AND (?7 = 1 OR e.state = 'active') \
         AND (SELECT CASE \
             WHEN COUNT(*) = 0 THEN 1 \
             WHEN SUM(CASE WHEN (?5 IS NULL AND src.closed_at IS NULL) \
                           OR (?5 IS NOT NULL AND (src.closed_at IS NULL OR ?5 < src.closed_at)) \
                      THEN 1 ELSE 0 END) > 0 \
                 THEN MAX(CASE WHEN ((?5 IS NULL AND src.closed_at IS NULL) \
                                 OR (?5 IS NOT NULL AND (src.closed_at IS NULL OR ?5 < src.closed_at))) \
                                AND ep.id IS NOT NULL THEN 1 ELSE 0 END) \
             ELSE MAX(CASE WHEN ep.id IS NOT NULL THEN 1 ELSE 0 END) \
         END \
         FROM graph_edge_sources src \
         LEFT JOIN graph_nodes ep ON ep.org_id = src.org_id AND ep.id = src.episode_id \
           AND ep.kind = 'episode' AND ep.archived_at IS NULL \
           AND (ep.visibility = 'org' \
               OR (ep.visibility = 'private' AND ep.owner_type = ?9 AND ep.owner_id = ?10) \
               OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?11)))) \
         WHERE src.org_id = e.org_id AND src.edge_id = e.id \
           AND (?5 IS NULL OR src.created_at <= ?5)) = 1 \
         ORDER BY e.valid_from, e.id LIMIT ?8";
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(sql)?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(
            params![
                org_id,
                subject,
                predicate,
                object,
                as_of,
                world_at,
                i64::from(include_proposed),
                limit,
                owner_type,
                owner_id,
                teams
            ],
            fact_edge_row,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Read visible entity-valued fact rows whose subject AND object both lie in
/// `entity_ids`, applying the set filter in SQL before `LIMIT` so class-scoped
/// exports never drop matching facts behind unrelated classes.
#[allow(clippy::too_many_arguments)]
pub fn list_fact_edges_for_entities(
    conn: &Connection,
    org_id: &str,
    entity_ids: &[&str],
    as_of: Option<&str>,
    world_at: Option<&str>,
    include_proposed: bool,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<KgFactEdgeRow>> {
    if entity_ids.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let entity_ids_json = serde_json::to_string(entity_ids)?;
    let sql = "SELECT e.id, e.org_id, e.src_id, e.dst_id, e.state, e.predicate_id, e.world_from, e.world_to, \
         e.valid_from, e.valid_to, e.confidence, e.asserted_by, e.asserted_by_kind, e.source_kind, \
         e.source_ref, e.meta_json, e.asserted_at \
         FROM graph_edges e \
         JOIN graph_nodes s ON s.org_id = e.org_id AND s.id = e.src_id AND s.kind = 'entity' \
         AND s.archived_at IS NULL AND (s.visibility = 'org' \
             OR (s.visibility = 'private' AND s.owner_type = ?7 AND s.owner_id = ?8) \
             OR (s.visibility = 'team' AND s.team_id IN (SELECT value FROM json_each(?9)))) \
         JOIN graph_nodes o ON o.org_id = e.org_id AND o.id = e.dst_id AND o.kind = 'entity' \
         AND o.archived_at IS NULL AND (o.visibility = 'org' \
             OR (o.visibility = 'private' AND o.owner_type = ?7 AND o.owner_id = ?8) \
             OR (o.visibility = 'team' AND o.team_id IN (SELECT value FROM json_each(?9)))) \
         WHERE e.org_id = ?1 AND e.kind = 'fact' \
         AND e.src_id IN (SELECT value FROM json_each(?2)) \
         AND e.dst_id IN (SELECT value FROM json_each(?2)) \
         AND (?3 IS NULL OR (e.valid_from <= ?3 AND (e.valid_to IS NULL OR ?3 < e.valid_to))) \
         AND ((?3 IS NOT NULL) OR e.valid_to IS NULL) \
         AND (?4 IS NULL OR ((e.world_from IS NULL OR e.world_from <= ?4) \
             AND (e.world_to IS NULL OR e.world_to > ?4))) \
         AND (?5 = 1 OR e.state = 'active') \
         AND (SELECT CASE \
             WHEN COUNT(*) = 0 THEN 1 \
             WHEN SUM(CASE WHEN (?3 IS NULL AND src.closed_at IS NULL) \
                           OR (?3 IS NOT NULL AND (src.closed_at IS NULL OR ?3 < src.closed_at)) \
                      THEN 1 ELSE 0 END) > 0 \
                 THEN MAX(CASE WHEN ((?3 IS NULL AND src.closed_at IS NULL) \
                                 OR (?3 IS NOT NULL AND (src.closed_at IS NULL OR ?3 < src.closed_at))) \
                                AND ep.id IS NOT NULL THEN 1 ELSE 0 END) \
             ELSE MAX(CASE WHEN ep.id IS NOT NULL THEN 1 ELSE 0 END) \
         END \
         FROM graph_edge_sources src \
         LEFT JOIN graph_nodes ep ON ep.org_id = src.org_id AND ep.id = src.episode_id \
           AND ep.kind = 'episode' AND ep.archived_at IS NULL \
           AND (ep.visibility = 'org' \
               OR (ep.visibility = 'private' AND ep.owner_type = ?7 AND ep.owner_id = ?8) \
               OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?9)))) \
         WHERE src.org_id = e.org_id AND src.edge_id = e.id \
           AND (?3 IS NULL OR src.created_at <= ?3)) = 1 \
         ORDER BY e.valid_from, e.id LIMIT ?6";
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(sql)?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(
            params![
                org_id,
                entity_ids_json,
                as_of,
                world_at,
                i64::from(include_proposed),
                limit,
                owner_type,
                owner_id,
                teams
            ],
            fact_edge_row,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Insert one literal-valued fact row.
pub fn insert_literal(conn: &Connection, row: &NewKgLiteral) -> UaResult<()> {
    conn.execute(
        "INSERT INTO kg_literals (id, org_id, node_id, predicate_id, value_json, world_from, world_to, \
         valid_from, valid_to, confidence, state, asserted_by, asserted_by_kind, source_kind, source_ref, \
         meta_json, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?17)",
        params![
            row.id,
            row.org_id,
            row.node_id,
            row.predicate_id,
            row.value_json,
            row.world_from,
            row.world_to,
            row.valid_from,
            row.valid_to,
            row.confidence,
            row.state,
            row.asserted_by,
            row.asserted_by_kind,
            row.source_kind,
            row.source_ref,
            row.meta_json,
            row.created_at
        ],
    )?;
    Ok(())
}

/// The literal fact `id` of `org_id`, in any state.
pub fn fetch_literal(conn: &Connection, org_id: &str, id: &str) -> UaResult<Option<KgLiteralRow>> {
    let sql = format!("SELECT {LITERAL_COLS} FROM kg_literals WHERE org_id = ?1 AND id = ?2");
    let mut stmt = conn.prepare_cached(&sql)?;
    Ok(stmt.query_row(params![org_id, id], literal_row).optional()?)
}

/// The live literal fact of `node`, `predicate` and `value_json` in `org_id`.
pub fn find_live_literal(
    conn: &Connection,
    org_id: &str,
    node_id: &str,
    predicate_id: &str,
    value_json: &str,
) -> UaResult<Option<KgLiteralRow>> {
    let sql = format!(
        "SELECT {LITERAL_COLS} FROM kg_literals \
         WHERE org_id = ?1 AND node_id = ?2 AND predicate_id = ?3 AND value_json = ?4 \
         AND valid_to IS NULL LIMIT 1"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    Ok(stmt.query_row(params![org_id, node_id, predicate_id, value_json], literal_row).optional()?)
}

/// The live (`valid_to IS NULL`) literal fact of `node`, `predicate` and
/// `value_json` in `org_id` whose subject and live-source episodes are visible
/// under `scope` (#3180).
pub fn find_visible_live_literal(
    conn: &Connection,
    org_id: &str,
    node_id: &str,
    predicate_id: &str,
    value_json: &str,
    scope: &crate::graph::VisibilityScope,
) -> UaResult<Option<KgLiteralRow>> {
    let sql = "SELECT l.id, l.org_id, l.node_id, l.predicate_id, l.value_json, l.world_from, l.world_to, \
         l.valid_from, l.valid_to, l.confidence, l.state, l.asserted_by, l.asserted_by_kind, l.source_kind, \
         l.source_ref, l.meta_json, l.created_at, l.updated_at \
         FROM kg_literals l \
         JOIN graph_nodes n ON n.org_id = l.org_id AND n.id = l.node_id AND n.kind = 'entity' \
         AND n.archived_at IS NULL AND (n.visibility = 'org' \
             OR (n.visibility = 'private' AND n.owner_type = ?5 AND n.owner_id = ?6) \
             OR (n.visibility = 'team' AND n.team_id IN (SELECT value FROM json_each(?7)))) \
         WHERE l.org_id = ?1 AND l.node_id = ?2 AND l.predicate_id = ?3 AND l.value_json = ?4 \
         AND l.valid_to IS NULL \
         AND (SELECT CASE \
             WHEN COUNT(*) = 0 THEN 1 \
             WHEN SUM(CASE WHEN src.closed_at IS NULL THEN 1 ELSE 0 END) > 0 \
                 THEN MAX(CASE WHEN src.closed_at IS NULL AND ep.id IS NOT NULL THEN 1 ELSE 0 END) \
             ELSE MAX(CASE WHEN ep.id IS NOT NULL THEN 1 ELSE 0 END) \
         END \
         FROM graph_edge_sources src \
         LEFT JOIN graph_nodes ep ON ep.org_id = src.org_id AND ep.id = src.episode_id \
           AND ep.kind = 'episode' AND ep.archived_at IS NULL \
           AND (ep.visibility = 'org' \
               OR (ep.visibility = 'private' AND ep.owner_type = ?5 AND ep.owner_id = ?6) \
               OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?7)))) \
         WHERE src.org_id = l.org_id AND src.literal_id = l.id) = 1 \
         ORDER BY l.valid_from, l.id LIMIT 1";
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(sql)?;
    Ok(stmt
        .query_row(
            params![org_id, node_id, predicate_id, value_json, owner_type, owner_id, teams],
            literal_row,
        )
        .optional()?)
}

/// Live active literal facts of `node` and `predicate` in `org_id`.
pub fn live_active_literals(
    conn: &Connection,
    org_id: &str,
    node_id: &str,
    predicate_id: &str,
) -> UaResult<Vec<KgLiteralRow>> {
    let sql = format!(
        "SELECT {LITERAL_COLS} FROM kg_literals \
         WHERE org_id = ?1 AND node_id = ?2 AND predicate_id = ?3 AND state = 'active' AND valid_to IS NULL \
         ORDER BY valid_from, id"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt
        .query_map(params![org_id, node_id, predicate_id], literal_row)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Literal facts matching the filters of a visible subject entity and live
/// source-episode visibility, bounded by `limit` in SQL (#3120, #3173).
#[allow(clippy::too_many_arguments)]
pub fn list_literals(
    conn: &Connection,
    org_id: &str,
    subject: Option<&str>,
    predicate: Option<&str>,
    value_json: Option<&str>,
    as_of: Option<&str>,
    world_at: Option<&str>,
    include_proposed: bool,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<KgLiteralRow>> {
    let sql = "SELECT l.id, l.org_id, l.node_id, l.predicate_id, l.value_json, l.world_from, l.world_to, \
         l.valid_from, l.valid_to, l.confidence, l.state, l.asserted_by, l.asserted_by_kind, l.source_kind, \
         l.source_ref, l.meta_json, l.created_at, l.updated_at \
         FROM kg_literals l \
         JOIN graph_nodes n ON n.org_id = l.org_id AND n.id = l.node_id AND n.kind = 'entity' \
         AND n.archived_at IS NULL AND (n.visibility = 'org' \
             OR (n.visibility = 'private' AND n.owner_type = ?9 AND n.owner_id = ?10) \
             OR (n.visibility = 'team' AND n.team_id IN (SELECT value FROM json_each(?11)))) \
         WHERE l.org_id = ?1 \
         AND (?2 IS NULL OR l.node_id = ?2) \
         AND (?3 IS NULL OR l.predicate_id = ?3) \
         AND (?4 IS NULL OR l.value_json = ?4) \
         AND (?5 IS NULL OR (l.valid_from <= ?5 AND (l.valid_to IS NULL OR ?5 < l.valid_to))) \
         AND ((?5 IS NOT NULL) OR l.valid_to IS NULL) \
         AND (?6 IS NULL OR ((l.world_from IS NULL OR l.world_from <= ?6) \
             AND (l.world_to IS NULL OR l.world_to > ?6))) \
         AND (?7 = 1 OR l.state = 'active') \
         AND (SELECT CASE \
             WHEN COUNT(*) = 0 THEN 1 \
             WHEN SUM(CASE WHEN (?5 IS NULL AND src.closed_at IS NULL) \
                           OR (?5 IS NOT NULL AND (src.closed_at IS NULL OR ?5 < src.closed_at)) \
                      THEN 1 ELSE 0 END) > 0 \
                 THEN MAX(CASE WHEN ((?5 IS NULL AND src.closed_at IS NULL) \
                                 OR (?5 IS NOT NULL AND (src.closed_at IS NULL OR ?5 < src.closed_at))) \
                                AND ep.id IS NOT NULL THEN 1 ELSE 0 END) \
             ELSE MAX(CASE WHEN ep.id IS NOT NULL THEN 1 ELSE 0 END) \
         END \
         FROM graph_edge_sources src \
         LEFT JOIN graph_nodes ep ON ep.org_id = src.org_id AND ep.id = src.episode_id \
           AND ep.kind = 'episode' AND ep.archived_at IS NULL \
           AND (ep.visibility = 'org' \
               OR (ep.visibility = 'private' AND ep.owner_type = ?9 AND ep.owner_id = ?10) \
               OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?11)))) \
         WHERE src.org_id = l.org_id AND src.literal_id = l.id \
           AND (?5 IS NULL OR src.created_at <= ?5)) = 1 \
         ORDER BY l.valid_from, l.id LIMIT ?8";
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(sql)?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(
            params![
                org_id,
                subject,
                predicate,
                value_json,
                as_of,
                world_at,
                i64::from(include_proposed),
                limit,
                owner_type,
                owner_id,
                teams
            ],
            literal_row,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Read visible literal-valued fact rows whose subject lies in `entity_ids`,
/// applying the set filter in SQL before `LIMIT` so class-scoped exports never
/// drop matching facts behind unrelated classes.
#[allow(clippy::too_many_arguments)]
pub fn list_literals_for_entities(
    conn: &Connection,
    org_id: &str,
    entity_ids: &[&str],
    as_of: Option<&str>,
    world_at: Option<&str>,
    include_proposed: bool,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<KgLiteralRow>> {
    if entity_ids.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let entity_ids_json = serde_json::to_string(entity_ids)?;
    let sql = "SELECT l.id, l.org_id, l.node_id, l.predicate_id, l.value_json, l.world_from, l.world_to, \
         l.valid_from, l.valid_to, l.confidence, l.state, l.asserted_by, l.asserted_by_kind, l.source_kind, \
         l.source_ref, l.meta_json, l.created_at, l.updated_at \
         FROM kg_literals l \
         JOIN graph_nodes n ON n.org_id = l.org_id AND n.id = l.node_id AND n.kind = 'entity' \
         AND n.archived_at IS NULL AND (n.visibility = 'org' \
             OR (n.visibility = 'private' AND n.owner_type = ?7 AND n.owner_id = ?8) \
             OR (n.visibility = 'team' AND n.team_id IN (SELECT value FROM json_each(?9)))) \
         WHERE l.org_id = ?1 \
         AND l.node_id IN (SELECT value FROM json_each(?2)) \
         AND (?3 IS NULL OR (l.valid_from <= ?3 AND (l.valid_to IS NULL OR ?3 < l.valid_to))) \
         AND ((?3 IS NOT NULL) OR l.valid_to IS NULL) \
         AND (?4 IS NULL OR ((l.world_from IS NULL OR l.world_from <= ?4) \
             AND (l.world_to IS NULL OR l.world_to > ?4))) \
         AND (?5 = 1 OR l.state = 'active') \
         AND (SELECT CASE \
             WHEN COUNT(*) = 0 THEN 1 \
             WHEN SUM(CASE WHEN (?3 IS NULL AND src.closed_at IS NULL) \
                           OR (?3 IS NOT NULL AND (src.closed_at IS NULL OR ?3 < src.closed_at)) \
                      THEN 1 ELSE 0 END) > 0 \
                 THEN MAX(CASE WHEN ((?3 IS NULL AND src.closed_at IS NULL) \
                                 OR (?3 IS NOT NULL AND (src.closed_at IS NULL OR ?3 < src.closed_at))) \
                                AND ep.id IS NOT NULL THEN 1 ELSE 0 END) \
             ELSE MAX(CASE WHEN ep.id IS NOT NULL THEN 1 ELSE 0 END) \
         END \
         FROM graph_edge_sources src \
         LEFT JOIN graph_nodes ep ON ep.org_id = src.org_id AND ep.id = src.episode_id \
           AND ep.kind = 'episode' AND ep.archived_at IS NULL \
           AND (ep.visibility = 'org' \
               OR (ep.visibility = 'private' AND ep.owner_type = ?7 AND ep.owner_id = ?8) \
               OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?9)))) \
         WHERE src.org_id = l.org_id AND src.literal_id = l.id \
           AND (?3 IS NULL OR src.created_at <= ?3)) = 1 \
         ORDER BY l.valid_from, l.id LIMIT ?6";
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(sql)?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(
            params![
                org_id,
                entity_ids_json,
                as_of,
                world_at,
                i64::from(include_proposed),
                limit,
                owner_type,
                owner_id,
                teams
            ],
            literal_row,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Close the record time of the live literal fact `id` of `org_id`.
pub fn close_literal(conn: &Connection, org_id: &str, id: &str, at: &str) -> UaResult<bool> {
    let n = conn.execute(
        "UPDATE kg_literals SET valid_to = ?3, updated_at = ?3 \
         WHERE org_id = ?1 AND id = ?2 AND valid_to IS NULL",
        params![org_id, id, at],
    )?;
    Ok(n == 1)
}

/// Replace the `meta_json` of the literal fact `id` of `org_id`.
pub fn set_literal_meta(
    conn: &Connection,
    org_id: &str,
    id: &str,
    meta_json: &str,
    at: &str,
) -> UaResult<()> {
    conn.execute(
        "UPDATE kg_literals SET meta_json = ?3, updated_at = ?4 WHERE org_id = ?1 AND id = ?2",
        params![org_id, id, meta_json, at],
    )?;
    Ok(())
}

/// Insert one evidence source row.
pub fn insert_source(conn: &Connection, row: &KgSourceRow) -> UaResult<()> {
    conn.execute(
        "INSERT INTO graph_edge_sources (id, org_id, edge_id, literal_id, episode_id, span_json, extractor, \
         extractor_version, confidence, closed_at, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            row.id,
            row.org_id,
            row.edge_id,
            row.literal_id,
            row.episode_id,
            row.span_json,
            row.extractor,
            row.extractor_version,
            row.confidence,
            row.closed_at,
            row.created_at
        ],
    )?;
    Ok(())
}

/// Every source row of the entity-valued fact `edge_id` of `org_id`, by
/// creation.
pub fn sources_for_edge(conn: &Connection, org_id: &str, edge_id: &str) -> UaResult<Vec<KgSourceRow>> {
    let sql = format!(
        "SELECT {SOURCE_COLS} FROM graph_edge_sources \
         WHERE org_id = ?1 AND edge_id = ?2 ORDER BY rowid"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt.query_map(params![org_id, edge_id], source_row)?.collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Every source row of the literal fact `literal_id` of `org_id`, by
/// creation.
pub fn sources_for_literal(conn: &Connection, org_id: &str, literal_id: &str) -> UaResult<Vec<KgSourceRow>> {
    let sql = format!(
        "SELECT {SOURCE_COLS} FROM graph_edge_sources \
         WHERE org_id = ?1 AND literal_id = ?2 ORDER BY rowid"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt.query_map(params![org_id, literal_id], source_row)?.collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Close the live source rows of `episode_id` in `org_id`, returning the ones
/// that were open.
pub fn close_episode_sources(
    conn: &Connection,
    org_id: &str,
    episode_id: &str,
    at: &str,
) -> UaResult<Vec<KgSourceRow>> {
    let sql = format!(
        "SELECT {SOURCE_COLS} FROM graph_edge_sources \
         WHERE org_id = ?1 AND episode_id = ?2 AND closed_at IS NULL ORDER BY rowid"
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows: Vec<KgSourceRow> =
        stmt.query_map(params![org_id, episode_id], source_row)?.collect::<rusqlite::Result<_>>()?;
    for row in &rows {
        conn.execute(
            "UPDATE graph_edge_sources SET closed_at = ?3 \
             WHERE org_id = ?1 AND id = ?2 AND closed_at IS NULL",
            params![org_id, row.id, at],
        )?;
    }
    Ok(rows)
}

/// Outgoing entity-valued `fact` edges of `src_id` matching temporal/state/predicate
/// filters where both endpoints and live-source evidence are visible in `scope`,
/// indexed directly via `idx_graph_edges_fact_out (org_id, src_id, predicate_id, state, valid_to) WHERE predicate_id IS NOT NULL`.
#[allow(clippy::too_many_arguments)]
pub fn list_outgoing_fact_edges(
    conn: &Connection,
    org_id: &str,
    src_id: &str,
    as_of: Option<&str>,
    world_at: Option<&str>,
    include_proposed: bool,
    predicate_ids: Option<&[String]>,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<KgFactEdgeRow>> {
    let pred_json = predicate_ids
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| ua_core::UaError::internal(format!("serialize predicate filter: {e}")))?;
    let sql = "SELECT e.id, e.org_id, e.src_id, e.dst_id, e.state, e.predicate_id, e.world_from, e.world_to, \
         e.valid_from, e.valid_to, e.confidence, e.asserted_by, e.asserted_by_kind, e.source_kind, \
         e.source_ref, e.meta_json, e.asserted_at \
         FROM graph_edges e \
         JOIN graph_nodes s ON s.org_id = e.org_id AND s.id = e.src_id AND s.kind = 'entity' \
         AND s.archived_at IS NULL AND (s.visibility = 'org' \
             OR (s.visibility = 'private' AND s.owner_type = ?7 AND s.owner_id = ?8) \
             OR (s.visibility = 'team' AND s.team_id IN (SELECT value FROM json_each(?9)))) \
         JOIN graph_nodes o ON o.org_id = e.org_id AND o.id = e.dst_id AND o.kind = 'entity' \
         AND o.archived_at IS NULL AND (o.visibility = 'org' \
             OR (o.visibility = 'private' AND o.owner_type = ?7 AND o.owner_id = ?8) \
             OR (o.visibility = 'team' AND o.team_id IN (SELECT value FROM json_each(?9)))) \
         WHERE e.org_id = ?1 AND e.src_id = ?2 AND e.predicate_id IS NOT NULL AND e.kind = 'fact' \
         AND (?10 IS NULL OR e.predicate_id IN (SELECT value FROM json_each(?10))) \
         AND (?3 IS NULL OR (e.valid_from <= ?3 AND (e.valid_to IS NULL OR ?3 < e.valid_to))) \
         AND ((?3 IS NOT NULL) OR e.valid_to IS NULL) \
         AND (?4 IS NULL OR ((e.world_from IS NULL OR e.world_from <= ?4) \
             AND (e.world_to IS NULL OR e.world_to > ?4))) \
         AND (?5 = 1 OR e.state = 'active') \
         AND (SELECT CASE \
             WHEN COUNT(*) = 0 THEN 1 \
             WHEN SUM(CASE WHEN (?3 IS NULL AND src.closed_at IS NULL) \
                           OR (?3 IS NOT NULL AND (src.closed_at IS NULL OR ?3 < src.closed_at)) \
                      THEN 1 ELSE 0 END) > 0 \
                 THEN MAX(CASE WHEN ((?3 IS NULL AND src.closed_at IS NULL) \
                                 OR (?3 IS NOT NULL AND (src.closed_at IS NULL OR ?3 < src.closed_at))) \
                                AND ep.id IS NOT NULL THEN 1 ELSE 0 END) \
             ELSE MAX(CASE WHEN ep.id IS NOT NULL THEN 1 ELSE 0 END) \
         END \
         FROM graph_edge_sources src \
         LEFT JOIN graph_nodes ep ON ep.org_id = src.org_id AND ep.id = src.episode_id \
           AND ep.kind = 'episode' AND ep.archived_at IS NULL \
           AND (ep.visibility = 'org' \
               OR (ep.visibility = 'private' AND ep.owner_type = ?7 AND ep.owner_id = ?8) \
               OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?9)))) \
         WHERE src.org_id = e.org_id AND src.edge_id = e.id AND src.edge_id IS NOT NULL \
           AND (?3 IS NULL OR src.created_at <= ?3)) = 1 \
         ORDER BY e.valid_from, e.id LIMIT ?6";
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(sql)?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(
            params![
                org_id,
                src_id,
                as_of,
                world_at,
                i64::from(include_proposed),
                limit,
                owner_type,
                owner_id,
                teams,
                pred_json
            ],
            fact_edge_row,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Incoming entity-valued `fact` edges of `dst_id` matching temporal/state/predicate
/// filters where both endpoints and live-source evidence are visible in `scope`,
/// indexed directly via `idx_graph_edges_fact_in (org_id, dst_id, predicate_id, state, valid_to) WHERE predicate_id IS NOT NULL`.
#[allow(clippy::too_many_arguments)]
pub fn list_incoming_fact_edges(
    conn: &Connection,
    org_id: &str,
    dst_id: &str,
    as_of: Option<&str>,
    world_at: Option<&str>,
    include_proposed: bool,
    predicate_ids: Option<&[String]>,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<KgFactEdgeRow>> {
    let pred_json = predicate_ids
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| ua_core::UaError::internal(format!("serialize predicate filter: {e}")))?;
    let sql = "SELECT e.id, e.org_id, e.src_id, e.dst_id, e.state, e.predicate_id, e.world_from, e.world_to, \
         e.valid_from, e.valid_to, e.confidence, e.asserted_by, e.asserted_by_kind, e.source_kind, \
         e.source_ref, e.meta_json, e.asserted_at \
         FROM graph_edges e \
         JOIN graph_nodes s ON s.org_id = e.org_id AND s.id = e.src_id AND s.kind = 'entity' \
         AND s.archived_at IS NULL AND (s.visibility = 'org' \
             OR (s.visibility = 'private' AND s.owner_type = ?7 AND s.owner_id = ?8) \
             OR (s.visibility = 'team' AND s.team_id IN (SELECT value FROM json_each(?9)))) \
         JOIN graph_nodes o ON o.org_id = e.org_id AND o.id = e.dst_id AND o.kind = 'entity' \
         AND o.archived_at IS NULL AND (o.visibility = 'org' \
             OR (o.visibility = 'private' AND o.owner_type = ?7 AND o.owner_id = ?8) \
             OR (o.visibility = 'team' AND o.team_id IN (SELECT value FROM json_each(?9)))) \
         WHERE e.org_id = ?1 AND e.dst_id = ?2 AND e.predicate_id IS NOT NULL AND e.kind = 'fact' \
         AND (?10 IS NULL OR e.predicate_id IN (SELECT value FROM json_each(?10))) \
         AND (?3 IS NULL OR (e.valid_from <= ?3 AND (e.valid_to IS NULL OR ?3 < e.valid_to))) \
         AND ((?3 IS NOT NULL) OR e.valid_to IS NULL) \
         AND (?4 IS NULL OR ((e.world_from IS NULL OR e.world_from <= ?4) \
             AND (e.world_to IS NULL OR e.world_to > ?4))) \
         AND (?5 = 1 OR e.state = 'active') \
         AND (SELECT CASE \
             WHEN COUNT(*) = 0 THEN 1 \
             WHEN SUM(CASE WHEN (?3 IS NULL AND src.closed_at IS NULL) \
                           OR (?3 IS NOT NULL AND (src.closed_at IS NULL OR ?3 < src.closed_at)) \
                      THEN 1 ELSE 0 END) > 0 \
                 THEN MAX(CASE WHEN ((?3 IS NULL AND src.closed_at IS NULL) \
                                 OR (?3 IS NOT NULL AND (src.closed_at IS NULL OR ?3 < src.closed_at))) \
                                AND ep.id IS NOT NULL THEN 1 ELSE 0 END) \
             ELSE MAX(CASE WHEN ep.id IS NOT NULL THEN 1 ELSE 0 END) \
         END \
         FROM graph_edge_sources src \
         LEFT JOIN graph_nodes ep ON ep.org_id = src.org_id AND ep.id = src.episode_id \
           AND ep.kind = 'episode' AND ep.archived_at IS NULL \
           AND (ep.visibility = 'org' \
               OR (ep.visibility = 'private' AND ep.owner_type = ?7 AND ep.owner_id = ?8) \
               OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?9)))) \
         WHERE src.org_id = e.org_id AND src.edge_id = e.id AND src.edge_id IS NOT NULL \
           AND (?3 IS NULL OR src.created_at <= ?3)) = 1 \
         ORDER BY e.valid_from, e.id LIMIT ?6";
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(sql)?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(
            params![
                org_id,
                dst_id,
                as_of,
                world_at,
                i64::from(include_proposed),
                limit,
                owner_type,
                owner_id,
                teams,
                pred_json
            ],
            fact_edge_row,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Literal-valued facts of a single visible subject entity `node_id` whose
/// live-source evidence (if any) is visible in `scope`, indexed directly via
/// `idx_kg_literals_subject (org_id, node_id, predicate_id, state, valid_to)`.
#[allow(clippy::too_many_arguments)]
pub fn list_node_literals(
    conn: &Connection,
    org_id: &str,
    node_id: &str,
    as_of: Option<&str>,
    world_at: Option<&str>,
    include_proposed: bool,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<KgLiteralRow>> {
    let sql = "SELECT l.id, l.org_id, l.node_id, l.predicate_id, l.value_json, l.world_from, l.world_to, \
         l.valid_from, l.valid_to, l.confidence, l.state, l.asserted_by, l.asserted_by_kind, l.source_kind, \
         l.source_ref, l.meta_json, l.created_at, l.updated_at \
         FROM kg_literals l \
         JOIN graph_nodes n ON n.org_id = l.org_id AND n.id = l.node_id AND n.kind = 'entity' \
         AND n.archived_at IS NULL AND (n.visibility = 'org' \
             OR (n.visibility = 'private' AND n.owner_type = ?7 AND n.owner_id = ?8) \
             OR (n.visibility = 'team' AND n.team_id IN (SELECT value FROM json_each(?9)))) \
         WHERE l.org_id = ?1 AND l.node_id = ?2 \
         AND (?3 IS NULL OR (l.valid_from <= ?3 AND (l.valid_to IS NULL OR ?3 < l.valid_to))) \
         AND ((?3 IS NOT NULL) OR l.valid_to IS NULL) \
         AND (?4 IS NULL OR ((l.world_from IS NULL OR l.world_from <= ?4) \
             AND (l.world_to IS NULL OR l.world_to > ?4))) \
         AND (?5 = 1 OR l.state = 'active') \
         AND (SELECT CASE \
             WHEN COUNT(*) = 0 THEN 1 \
             WHEN SUM(CASE WHEN (?3 IS NULL AND src.closed_at IS NULL) \
                           OR (?3 IS NOT NULL AND (src.closed_at IS NULL OR ?3 < src.closed_at)) \
                      THEN 1 ELSE 0 END) > 0 \
                 THEN MAX(CASE WHEN ((?3 IS NULL AND src.closed_at IS NULL) \
                                 OR (?3 IS NOT NULL AND (src.closed_at IS NULL OR ?3 < src.closed_at))) \
                                AND ep.id IS NOT NULL THEN 1 ELSE 0 END) \
             ELSE MAX(CASE WHEN ep.id IS NOT NULL THEN 1 ELSE 0 END) \
         END \
         FROM graph_edge_sources src \
         LEFT JOIN graph_nodes ep ON ep.org_id = src.org_id AND ep.id = src.episode_id \
           AND ep.kind = 'episode' AND ep.archived_at IS NULL \
           AND (ep.visibility = 'org' \
               OR (ep.visibility = 'private' AND ep.owner_type = ?7 AND ep.owner_id = ?8) \
               OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?9)))) \
         WHERE src.org_id = l.org_id AND src.literal_id = l.id \
           AND (?3 IS NULL OR src.created_at <= ?3)) = 1 \
         ORDER BY l.valid_from, l.id LIMIT ?6";
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(sql)?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt
        .query_map(
            params![
                org_id,
                node_id,
                as_of,
                world_at,
                i64::from(include_proposed),
                limit,
                owner_type,
                owner_id,
                teams
            ],
            literal_row,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Whether the episode node `episode_id` of `org_id` is visible in `scope`.
/// An episode that does not exist yet (before K4 ingestion writes episodes) is
/// not visible, so a source whose episode node is missing is hidden.
pub fn episode_visible(
    conn: &Connection,
    org_id: &str,
    episode_id: &str,
    scope: &crate::graph::VisibilityScope,
) -> UaResult<bool> {
    let sql = format!(
        "SELECT 1 FROM graph_nodes n \
         WHERE n.org_id = ? AND n.id = ? AND n.kind = 'episode' AND {ENTITY_SCOPE_N} LIMIT 1"
    );
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&sql)?;
    let found =
        stmt.query_row(params![org_id, episode_id, owner_type, owner_id, teams], |_| Ok(())).optional()?;
    Ok(found.is_some())
}

/// The visible, unarchived `episode` node `episode_id` of `org_id`, if any.
pub fn get_visible_episode(
    conn: &Connection,
    org_id: &str,
    episode_id: &str,
    scope: &crate::graph::VisibilityScope,
) -> UaResult<Option<crate::graph::GraphNodeRow>> {
    let sql = format!(
        "SELECT {} FROM graph_nodes n \
         WHERE n.org_id = ? AND n.id = ? AND n.kind = 'episode' AND {ENTITY_SCOPE_N} LIMIT 1",
        crate::graph::NODE_COLS_N
    );
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&sql)?;
    Ok(stmt
        .query_row(params![org_id, episode_id, owner_type, owner_id, teams], |r| {
            crate::graph::decode_node(r, 0)
        })
        .optional()?)
}

/// The external reference of the visible episode node `episode_id` in `org_id`,
/// preferring `meta_json.import_episode_ref` for imported episodes (whose
/// `external_id` is always an opaque `import:<ULID>` so imports never reveal
/// hidden episode existence) and falling back to `external_id`.
pub fn episode_external_id(
    conn: &Connection,
    org_id: &str,
    episode_id: &str,
    scope: &crate::graph::VisibilityScope,
) -> UaResult<Option<String>> {
    let sql = format!(
        "SELECT COALESCE(NULLIF(json_extract(n.meta_json, '$.import_episode_ref'), ''), n.external_id) \
         FROM graph_nodes n \
         WHERE n.org_id = ? AND n.id = ? AND n.kind = 'episode' AND {ENTITY_SCOPE_N} LIMIT 1"
    );
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&sql)?;
    Ok(stmt.query_row(params![org_id, episode_id, owner_type, owner_id, teams], |r| r.get(0)).optional()?)
}

/// The node id of a visible episode node in `org_id` matching `id_or_external`
/// by `id`, `external_id`, or `meta_json.import_episode_ref` (never probing
/// hidden episodes).
pub fn find_visible_episode_by_ref(
    conn: &Connection,
    org_id: &str,
    id_or_external: &str,
    scope: &crate::graph::VisibilityScope,
) -> UaResult<Option<String>> {
    let sql = format!(
        "SELECT n.id FROM graph_nodes n \
         WHERE n.org_id = ? AND n.kind = 'episode' \
           AND (n.id = ? OR n.external_id = ? \
                OR json_extract(n.meta_json, '$.import_episode_ref') = ?) \
           AND {ENTITY_SCOPE_N} LIMIT 1"
    );
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&sql)?;
    Ok(stmt
        .query_row(
            params![org_id, id_or_external, id_or_external, id_or_external, owner_type, owner_id, teams],
            |r| r.get(0),
        )
        .optional()?)
}

/// Insert a new `episode` node (for imported evidence provenance).
pub fn insert_episode_node(conn: &Connection, node: &crate::graph::NewGraphNode) -> UaResult<()> {
    conn.execute(
        "INSERT INTO graph_nodes (id, org_id, kind, external_id, display_label, visibility, team_id, \
         owner_type, owner_id, asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, \
         created_at, updated_at) \
         VALUES (?1, ?2, 'episode', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            node.id,
            node.org_id,
            node.external_id,
            node.display_label,
            node.visibility,
            node.team_id,
            node.owner_type,
            node.owner_id,
            node.asserted_by,
            node.asserted_by_kind,
            node.source_kind,
            node.source_ref,
            node.meta_json,
            node.created_at,
            node.updated_at,
        ],
    )?;
    Ok(())
}
/// The kind of the first visible, non-archived node of `org_id` matching
/// `id_or_external` by node id or `external_id`, if any. Used to tell a
/// non-entity endpoint (`invalid_endpoint_class`) from a missing or hidden
/// one.
pub fn visible_node_kind(
    conn: &Connection,
    org_id: &str,
    id_or_external: &str,
    scope: &crate::graph::VisibilityScope,
) -> UaResult<Option<String>> {
    let sql = format!(
        "SELECT n.kind FROM graph_nodes n \
         WHERE n.org_id = ?1 AND (n.id = ?2 OR n.external_id = ?2) AND {ENTITY_SCOPE_N} LIMIT 1"
    );
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&sql)?;
    Ok(stmt
        .query_row(params![org_id, id_or_external, owner_type, owner_id, teams], |r| r.get(0))
        .optional()?)
}

/// Insert a proposed `contradicts` edge between two entity nodes.
pub fn insert_contradicts_edge(conn: &Connection, row: &NewContradictsEdge) -> UaResult<()> {
    conn.execute(
        "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, weight, \
         asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, valid_to, meta_json) \
         VALUES (?1, ?2, ?3, ?4, 'contradicts', ?5, 'proposed', 1.0, ?6, ?7, ?8, ?9, ?10, ?8, NULL, ?11)",
        params![
            row.id,
            row.org_id,
            row.src_id,
            row.dst_id,
            row.assertion_scope,
            row.asserted_by,
            row.asserted_by_kind,
            row.at,
            row.source_kind,
            row.source_ref,
            row.meta_json
        ],
    )?;
    Ok(())
}

/// The id of a live proposed `contradicts` edge from `src_id` to `dst_id` in
/// `org_id` under `assertion_scope`, if one exists.
pub fn live_proposed_contradicts_edge(
    conn: &Connection,
    org_id: &str,
    src_id: &str,
    dst_id: &str,
    assertion_scope: &str,
) -> UaResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT id FROM graph_edges \
             WHERE org_id = ?1 AND kind = 'contradicts' AND state = 'proposed' AND src_id = ?2 \
             AND dst_id = ?3 AND assertion_scope = ?4 AND valid_to IS NULL LIMIT 1",
            params![org_id, src_id, dst_id, assertion_scope],
            |r| r.get(0),
        )
        .optional()?)
}

/// Append a knowledge-graph ledger event to `org_id`'s own ledger partition in
/// the caller's write transaction. Unlike the graph writer's hook (which
/// records on the default organization), this carries the affected row's
/// organization, so another organization's events stay on its ledger and
/// carry ids and counts only (`docs/graph.md`, ORG-EVENT-DEFAULT).
pub fn record_kg_event(
    tx: &mut crate::WriteTx<'_>,
    org_id: &str,
    channel: &str,
    payload: serde_json::Value,
    originator: &str,
) -> UaResult<()> {
    crate::ledger::append(tx, crate::EventInput::new(org_id, channel, payload).by(originator.to_string()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// kg.v4.merges
// ---------------------------------------------------------------------------

/// `kg.v4.merges`: what each entity merge moved (`docs/knowledge-graph.md`,
/// "Entities and resolution"), so an unmerge restores exactly what that merge
/// moved and nothing else.
///
/// A merge is identified by its `same_as` edge (`merge_id`). One row per row
/// the merge closed or redirected: `row_kind` is `name` (a
/// `graph_node_aliases` row of the merged entity), `edge` (an entity-valued
/// fact touching it), `literal` (a literal fact on it) or `redirect` (an entity
/// whose `merged_into` pointed at the merged entity and now points at the
/// survivor). `new_id` is the successor row written on the survivor, or `NULL`
/// when the merge closed the row without one (the survivor already carried
/// it, or the fact joined the two entities). Rows are never edited or
/// deleted.
pub const MERGES_SCHEMA: SchemaPart = SchemaPart {
    name: "kg.v4.merges",
    sql: "
CREATE UNIQUE INDEX IF NOT EXISTS idx_graph_edges_org_id_pk
    ON graph_edges (org_id, id);

CREATE TABLE IF NOT EXISTS kg_merge_moves (
    seq        INTEGER PRIMARY KEY,
    org_id     TEXT NOT NULL,
    merge_id   TEXT NOT NULL CHECK (length(merge_id) BETWEEN 1 AND 128),
    row_kind   TEXT NOT NULL CHECK (row_kind IN ('name','edge','literal','redirect')),
    old_id     TEXT NOT NULL CHECK (length(old_id) BETWEEN 1 AND 128),
    new_id     TEXT CHECK (new_id IS NULL OR length(new_id) BETWEEN 1 AND 128),
    created_at TEXT NOT NULL,
    FOREIGN KEY (org_id, merge_id) REFERENCES graph_edges(org_id, id),
    CHECK (row_kind != 'redirect' OR new_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_kg_merge_moves_merge ON kg_merge_moves (org_id, merge_id);

CREATE TRIGGER IF NOT EXISTS kg_merge_moves_no_update
BEFORE UPDATE ON kg_merge_moves
BEGIN
    SELECT RAISE(ABORT, 'merge records are never edited');
END;

CREATE TRIGGER IF NOT EXISTS kg_merge_moves_no_delete
BEFORE DELETE ON kg_merge_moves
BEGIN
    SELECT RAISE(ABORT, 'merge records are never deleted');
END;
",
};

/// `organization.v1.kg_merges`: generated `*_org_exists` and
/// `*_org_immutable` triggers for `kg_merge_moves`.
pub const MERGES_TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.kg_merges", &["kg_merge_moves"]);

/// One row of `kg_merge_moves`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KgMergeMoveRow {
    pub merge_id: String,
    pub row_kind: String,
    pub old_id: String,
    pub new_id: Option<String>,
    pub created_at: String,
}

/// Record one row a merge moved.
pub fn insert_merge_move(
    conn: &Connection,
    org_id: &str,
    merge_id: &str,
    row_kind: &str,
    old_id: &str,
    new_id: Option<&str>,
    at: &str,
) -> UaResult<()> {
    conn.execute(
        "INSERT INTO kg_merge_moves (org_id, merge_id, row_kind, old_id, new_id, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![org_id, merge_id, row_kind, old_id, new_id, at],
    )?;
    Ok(())
}

/// Every row the merge `merge_id` of `org_id` moved, in the order it moved them.
pub fn merge_moves(conn: &Connection, org_id: &str, merge_id: &str) -> UaResult<Vec<KgMergeMoveRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT merge_id, row_kind, old_id, new_id, created_at FROM kg_merge_moves \
         WHERE org_id = ?1 AND merge_id = ?2 ORDER BY seq",
    )?;
    let rows = stmt
        .query_map(params![org_id, merge_id], |r| {
            Ok(KgMergeMoveRow {
                merge_id: r.get(0)?,
                row_kind: r.get(1)?,
                old_id: r.get(2)?,
                new_id: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// One name row of `org_id` by id, live or retired.
pub fn fetch_alias(conn: &Connection, org_id: &str, id: &str) -> UaResult<Option<KgAliasRow>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {ALIAS_COLS} FROM graph_node_aliases WHERE org_id = ?1 AND id = ?2"
    ))?;
    Ok(stmt.query_row(params![org_id, id], alias_row).optional()?)
}

/// Live (`valid_to IS NULL`) entity-valued facts of `org_id`, in any state,
/// with `node_id` as either endpoint, oldest first, at most `limit`.
pub fn live_fact_edges_touching(
    conn: &Connection,
    org_id: &str,
    node_id: &str,
    limit: usize,
) -> UaResult<Vec<KgFactEdgeRow>> {
    let sql = format!(
        "SELECT {FACT_EDGE_COLS} FROM graph_edges \
         WHERE org_id = ?1 AND kind = 'fact' AND (src_id = ?2 OR dst_id = ?2) AND valid_to IS NULL \
         ORDER BY valid_from, id LIMIT ?3"
    );
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows =
        stmt.query_map(params![org_id, node_id, limit], fact_edge_row)?.collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Live literal facts of `org_id` on `node_id`, in any state, oldest first,
/// at most `limit`.
pub fn live_literals_of(
    conn: &Connection,
    org_id: &str,
    node_id: &str,
    limit: usize,
) -> UaResult<Vec<KgLiteralRow>> {
    let sql = format!(
        "SELECT {LITERAL_COLS} FROM kg_literals \
         WHERE org_id = ?1 AND node_id = ?2 AND valid_to IS NULL ORDER BY valid_from, id LIMIT ?3"
    );
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows =
        stmt.query_map(params![org_id, node_id, limit], literal_row)?.collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Ids of the entity nodes of `org_id` whose `merged_into` is `node_id`.
pub fn entities_merged_into(conn: &Connection, org_id: &str, node_id: &str) -> UaResult<Vec<String>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id FROM graph_nodes WHERE org_id = ?1 AND kind = 'entity' AND merged_into = ?2 ORDER BY id",
    )?;
    let rows = stmt.query_map(params![org_id, node_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// A `same_as` edge between two entity nodes.
#[derive(Debug, Clone, PartialEq)]
pub struct NewSameAsEdge {
    pub id: String,
    pub org_id: String,
    /// The merged entity.
    pub src_id: String,
    /// The survivor.
    pub dst_id: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub source_kind: String,
    pub source_ref: String,
    pub meta_json: String,
    pub at: String,
}

/// Insert an active `same_as` edge (a merge).
pub fn insert_same_as_edge(conn: &Connection, row: &NewSameAsEdge) -> UaResult<()> {
    conn.execute(
        "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, weight, \
         asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, valid_to, meta_json) \
         VALUES (?1, ?2, ?3, ?4, 'same_as', '', 'active', 1.0, ?5, ?6, ?7, ?8, ?9, ?7, NULL, ?10)",
        params![
            row.id,
            row.org_id,
            row.src_id,
            row.dst_id,
            row.asserted_by,
            row.asserted_by_kind,
            row.at,
            row.source_kind,
            row.source_ref,
            row.meta_json
        ],
    )?;
    Ok(())
}

/// The live active `same_as` edge out of the entity `src_id` of `org_id` (its
/// merge), as `(edge id, survivor id)`, if any.
pub fn live_same_as_from(
    conn: &Connection,
    org_id: &str,
    src_id: &str,
) -> UaResult<Option<(String, String)>> {
    Ok(conn
        .query_row(
            "SELECT id, dst_id FROM graph_edges \
             WHERE org_id = ?1 AND kind = 'same_as' AND state = 'active' AND src_id = ?2 \
             AND valid_to IS NULL ORDER BY valid_from DESC, id LIMIT 1",
            params![org_id, src_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

// ---------------------------------------------------------------------------
// Resolution tier 3 & review queue queries (slice K7, task #3149)
// ---------------------------------------------------------------------------

/// Format a free-text alias query into an FTS5 trigram `OR` expression over
/// alphanumeric tokens of at least 3 Unicode scalar values (the minimum
/// trigram width). Returns `None` when no token can match a trigram.
fn trigram_fts_query(raw: &str) -> Option<String> {
    let mut terms: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for token in raw.split(|c: char| !c.is_alphanumeric()) {
        if token.chars().count() < 3 {
            continue;
        }
        let lower = token.to_lowercase();
        if seen.insert(lower) {
            let escaped = token.replace('"', "\"\"");
            terms.push(format!("\"{escaped}\""));
            if terms.len() >= 8 {
                break;
            }
        }
    }
    if terms.is_empty() {
        let trimmed = raw.trim();
        if trimmed.chars().count() >= 3 {
            let escaped = trimmed.replace('"', "\"\"");
            return Some(format!("\"{escaped}\""));
        }
        return None;
    }
    Some(terms.join(" OR "))
}

/// Fuzzy entity candidates for resolution tier 3 from `graph_node_aliases_fts`
/// (trigram FTS5), joined strictly on `graph_node_aliases.retired_at IS NULL`
/// (retired aliases stay in the FTS table by design and must be filtered out),
/// live unmerged `entity` nodes whose `class_id` is in `compatible_classes`,
/// visible in `scope`, and in the exact `partition`.
#[allow(clippy::too_many_arguments)]
pub fn find_trigram_alias_candidates(
    conn: &Connection,
    org_id: &str,
    compatible_classes: &[String],
    query_alias: &str,
    exclude_node_id: Option<&str>,
    scope: &crate::graph::VisibilityScope,
    partition: NodePartition<'_>,
    limit: usize,
) -> UaResult<Vec<EntityRow>> {
    if compatible_classes.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let Some(fts_query) = trigram_fts_query(query_alias) else {
        return Ok(Vec::new());
    };
    let classes_json = json_ids(compatible_classes);
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let fetch_limit = i64::try_from(limit.saturating_mul(4).max(limit)).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {}, n.class_id, n.merged_into \
         FROM graph_node_aliases_fts \
         JOIN graph_node_aliases a ON a.seq = graph_node_aliases_fts.rowid \
         JOIN graph_nodes n ON n.org_id = a.org_id AND n.id = a.node_id \
         WHERE graph_node_aliases_fts MATCH ? \
           AND a.org_id = ? AND a.kind IN ('label','alias') AND a.retired_at IS NULL \
           AND n.kind = 'entity' AND n.merged_into IS NULL \
           AND n.class_id IN (SELECT value FROM json_each(?)) \
           AND (? IS NULL OR n.id != ?) \
           AND {ENTITY_SCOPE_N} \
           AND n.visibility = ? AND n.team_id IS ? AND n.owner_type IS ? AND n.owner_id IS ? \
         ORDER BY bm25(graph_node_aliases_fts) ASC, n.created_at ASC, n.id ASC \
         LIMIT ?",
        crate::graph::NODE_COLS_N
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt.query_map(
        params![
            fts_query,
            org_id,
            classes_json,
            exclude_node_id,
            exclude_node_id,
            owner_type,
            owner_id,
            teams,
            partition.visibility,
            partition.team_id,
            partition.owner_type,
            partition.owner_id,
            fetch_limit,
        ],
        |r| {
            Ok(EntityRow {
                node: crate::graph::decode_node(r, 0)?,
                class_id: r.get(17)?,
                merged_into: r.get(18)?,
            })
        },
    )?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for row in rows {
        let row = row?;
        if seen.insert(row.node.id.clone()) {
            out.push(row);
            if out.len() >= limit {
                break;
            }
        }
    }
    Ok(out)
}

/// Distinct visible, unarchived `entity` node ids connected to `node_id` by a
/// live active `fact` edge in either direction where the edge has either no
/// sources or at least one visible episode source.
pub fn list_visible_entity_neighbours(
    conn: &Connection,
    org_id: &str,
    node_id: &str,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<String>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = "SELECT DISTINCT n.id \
         FROM graph_edges e \
         JOIN graph_nodes n ON n.org_id = e.org_id \
           AND n.id = CASE WHEN e.src_id = ?2 THEN e.dst_id ELSE e.src_id END \
           AND n.kind = 'entity' AND n.archived_at IS NULL \
           AND (n.visibility = 'org' \
                OR (n.visibility = 'private' AND n.owner_type = ?3 AND n.owner_id = ?4) \
                OR (n.visibility = 'team' AND n.team_id IN (SELECT value FROM json_each(?5)))) \
         WHERE e.org_id = ?1 AND e.kind = 'fact' AND e.state = 'active' AND e.valid_to IS NULL \
           AND (e.src_id = ?2 OR e.dst_id = ?2) \
           AND (NOT EXISTS (SELECT 1 FROM graph_edge_sources s0 WHERE s0.org_id = e.org_id AND s0.edge_id = e.id) \
                OR EXISTS ( \
                    SELECT 1 FROM graph_edge_sources s1 \
                    JOIN graph_nodes ep ON ep.org_id = s1.org_id AND ep.id = s1.episode_id AND ep.kind = 'episode' \
                    WHERE s1.org_id = e.org_id AND s1.edge_id = e.id \
                      AND ep.archived_at IS NULL \
                      AND (ep.visibility = 'org' \
                           OR (ep.visibility = 'private' AND ep.owner_type = ?6 AND ep.owner_id = ?7) \
                           OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?8)))) \
                )) \
         ORDER BY n.id ASC LIMIT ?9";
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt
        .query_map(
            params![org_id, node_id, owner_type, owner_id, teams, owner_type, owner_id, teams, limit],
            |r| r.get::<_, String>(0),
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Distinct visible `episode` node ids citing live facts (entity edges or
/// literals) attached to `node_id`.
pub fn list_visible_entity_episodes(
    conn: &Connection,
    org_id: &str,
    node_id: &str,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<String>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = "SELECT ep_id FROM ( \
             SELECT s.episode_id AS ep_id \
             FROM graph_edges e \
             JOIN graph_edge_sources s ON s.org_id = e.org_id AND s.edge_id = e.id AND s.closed_at IS NULL \
             JOIN graph_nodes ep ON ep.org_id = s.org_id AND ep.id = s.episode_id AND ep.kind = 'episode' \
             WHERE e.org_id = ?1 AND e.kind = 'fact' AND e.valid_to IS NULL \
               AND (e.src_id = ?2 OR e.dst_id = ?2) \
               AND ep.archived_at IS NULL \
               AND (ep.visibility = 'org' \
                    OR (ep.visibility = 'private' AND ep.owner_type = ?3 AND ep.owner_id = ?4) \
                    OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?5)))) \
             UNION \
             SELECT s.episode_id AS ep_id \
             FROM kg_literals l \
             JOIN graph_edge_sources s ON s.org_id = l.org_id AND s.literal_id = l.id AND s.closed_at IS NULL \
             JOIN graph_nodes ep ON ep.org_id = s.org_id AND ep.id = s.episode_id AND ep.kind = 'episode' \
             WHERE l.org_id = ?1 AND l.node_id = ?2 AND l.valid_to IS NULL \
               AND ep.archived_at IS NULL \
               AND (ep.visibility = 'org' \
                    OR (ep.visibility = 'private' AND ep.owner_type = ?6 AND ep.owner_id = ?7) \
                    OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?8)))) \
         ) ORDER BY ep_id ASC LIMIT ?9";
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt
        .query_map(
            params![org_id, node_id, owner_type, owner_id, teams, owner_type, owner_id, teams, limit],
            |r| r.get::<_, String>(0),
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Parameters for inserting a proposed `same_as` edge (resolution tier 4).
#[derive(Debug, Clone, PartialEq)]
pub struct NewProposedSameAsEdge {
    pub id: String,
    pub org_id: String,
    pub src_id: String,
    pub dst_id: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub source_kind: String,
    pub source_ref: String,
    pub meta_json: String,
    pub at: String,
}

/// Live (`valid_to IS NULL`) `same_as` edge (proposed or active) between
/// `a_id` and `b_id` in either direction.
pub fn live_same_as_between(
    conn: &Connection,
    org_id: &str,
    a_id: &str,
    b_id: &str,
) -> UaResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT id FROM graph_edges \
             WHERE org_id = ?1 AND kind = 'same_as' AND valid_to IS NULL \
               AND ((src_id = ?2 AND dst_id = ?3) OR (src_id = ?3 AND dst_id = ?2)) \
             LIMIT 1",
            params![org_id, a_id, b_id],
            |r| r.get(0),
        )
        .optional()?)
}

/// Insert a proposed `same_as` edge between two entity nodes.
pub fn insert_proposed_same_as_edge(conn: &Connection, row: &NewProposedSameAsEdge) -> UaResult<()> {
    conn.execute(
        "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, weight, \
         asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, valid_to, meta_json) \
         VALUES (?1, ?2, ?3, ?4, 'same_as', '', 'proposed', 1.0, ?5, ?6, ?7, ?8, ?9, ?7, NULL, ?10)",
        params![
            row.id,
            row.org_id,
            row.src_id,
            row.dst_id,
            row.asserted_by,
            row.asserted_by_kind,
            row.at,
            row.source_kind,
            row.source_ref,
            row.meta_json
        ],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// kg.v4.ingest (slice K4): episodes and ingestion log
// ---------------------------------------------------------------------------

/// `kg.v4.ingest`: per-source episode ingestion history (`kg_ingest_log`) for
/// hash gating, episode replacement (`#3119` fail-safe), and per-organization
/// hourly ingest rate caps (`docs/knowledge-graph.md`, "Episodes and
/// ingestion", task #3146).
///
/// Rows are never deleted or edited except transitioning `status` from
/// `'active'` to `'superseded'` (with `superseded_at` stamped once) when a
/// newer episode replaces the source.
pub const INGEST_SCHEMA: SchemaPart = SchemaPart {
    name: "kg.v4.ingest",
    sql: "
CREATE TABLE IF NOT EXISTS kg_ingest_log (
    id                TEXT PRIMARY KEY,
    org_id            TEXT NOT NULL,
    source_kind       TEXT NOT NULL CHECK (source_kind IN ('memory_note','vault_note','task','run','import')),
    source_id         TEXT NOT NULL CHECK (length(source_id) BETWEEN 1 AND 256),
    owner_scope       TEXT NOT NULL DEFAULT 'org' CHECK (length(owner_scope) BETWEEN 1 AND 256),
    content_hash      TEXT NOT NULL CHECK (length(content_hash) BETWEEN 1 AND 128),
    extractor         TEXT NOT NULL CHECK (length(extractor) BETWEEN 1 AND 64),
    extractor_version TEXT NOT NULL CHECK (length(extractor_version) BETWEEN 1 AND 64),
    episode_id        TEXT NOT NULL CHECK (length(episode_id) BETWEEN 1 AND 128),
    status            TEXT NOT NULL CHECK (status IN ('active','superseded','failed')),
    entities_count    INTEGER NOT NULL DEFAULT 0 CHECK (entities_count >= 0),
    facts_count       INTEGER NOT NULL DEFAULT 0 CHECK (facts_count >= 0),
    sources_closed    INTEGER NOT NULL DEFAULT 0 CHECK (sources_closed >= 0),
    forced            INTEGER NOT NULL DEFAULT 0 CHECK (forced IN (0, 1)),
    truncated_json    TEXT NOT NULL DEFAULT '{}'
                      CHECK (json_valid(truncated_json) AND length(truncated_json) <= 1024),
    asserted_by       TEXT NOT NULL CHECK (length(asserted_by) BETWEEN 1 AND 128),
    asserted_by_kind  TEXT NOT NULL CHECK (asserted_by_kind IN ('agent','person','node','system')),
    created_at        TEXT NOT NULL,
    superseded_at     TEXT,
    UNIQUE (org_id, id),
    CHECK ((asserted_by = 'system') = (asserted_by_kind = 'system')),
    CHECK (superseded_at IS NULL OR superseded_at >= created_at),
    FOREIGN KEY (org_id, episode_id) REFERENCES graph_nodes(org_id, id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_kg_ingest_log_active_source
    ON kg_ingest_log (org_id, source_kind, source_id, owner_scope, extractor)
    WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_kg_ingest_log_org_created
    ON kg_ingest_log (org_id, created_at);
CREATE INDEX IF NOT EXISTS idx_kg_ingest_log_episode
    ON kg_ingest_log (org_id, episode_id);

CREATE TRIGGER IF NOT EXISTS kg_ingest_log_immutable
BEFORE UPDATE ON kg_ingest_log
WHEN NEW.id IS NOT OLD.id OR NEW.org_id IS NOT OLD.org_id
  OR NEW.source_kind IS NOT OLD.source_kind OR NEW.source_id IS NOT OLD.source_id
  OR NEW.owner_scope IS NOT OLD.owner_scope
  OR NEW.content_hash IS NOT OLD.content_hash OR NEW.extractor IS NOT OLD.extractor
  OR NEW.extractor_version IS NOT OLD.extractor_version OR NEW.episode_id IS NOT OLD.episode_id
  OR NEW.entities_count IS NOT OLD.entities_count OR NEW.facts_count IS NOT OLD.facts_count
  OR NEW.sources_closed IS NOT OLD.sources_closed OR NEW.forced IS NOT OLD.forced
  OR NEW.truncated_json IS NOT OLD.truncated_json
  OR NEW.asserted_by IS NOT OLD.asserted_by OR NEW.asserted_by_kind IS NOT OLD.asserted_by_kind
  OR NEW.created_at IS NOT OLD.created_at
  OR (OLD.status != 'active' AND NEW.status IS NOT OLD.status)
  OR (OLD.superseded_at IS NOT NULL AND NEW.superseded_at IS NOT OLD.superseded_at)
BEGIN
    SELECT RAISE(ABORT, 'kg_ingest_log rows are superseded once, never edited');
END;

CREATE TRIGGER IF NOT EXISTS kg_ingest_log_no_delete
BEFORE DELETE ON kg_ingest_log
BEGIN
    SELECT RAISE(ABORT, 'kg_ingest_log rows are superseded, never deleted');
END;
",
};

/// `organization.v1.kg_ingest`: generated `*_org_exists` and `*_org_immutable`
/// triggers for `kg_ingest_log`.
pub const INGEST_TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.kg_ingest", &["kg_ingest_log"]);

/// One row of `kg_ingest_log`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KgIngestLogRow {
    pub id: String,
    pub org_id: String,
    pub source_kind: String,
    pub source_id: String,
    pub owner_scope: String,
    pub content_hash: String,
    pub extractor: String,
    pub extractor_version: String,
    pub episode_id: String,
    pub status: String,
    pub entities_count: i64,
    pub facts_count: i64,
    pub sources_closed: i64,
    pub forced: bool,
    pub truncated_json: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub created_at: String,
    pub superseded_at: Option<String>,
}

const INGEST_LOG_COLS: &str = "id, org_id, source_kind, source_id, owner_scope, content_hash, extractor, \
     extractor_version, episode_id, status, entities_count, facts_count, sources_closed, forced, \
     truncated_json, asserted_by, asserted_by_kind, created_at, superseded_at";

const INGEST_LOG_COLS_L: &str = "l.id, l.org_id, l.source_kind, l.source_id, l.owner_scope, l.content_hash, \
     l.extractor, l.extractor_version, l.episode_id, l.status, l.entities_count, l.facts_count, \
     l.sources_closed, l.forced, l.truncated_json, l.asserted_by, l.asserted_by_kind, l.created_at, \
     l.superseded_at";

fn ingest_log_row(r: &Row<'_>) -> rusqlite::Result<KgIngestLogRow> {
    Ok(KgIngestLogRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        source_kind: r.get(2)?,
        source_id: r.get(3)?,
        owner_scope: r.get(4)?,
        content_hash: r.get(5)?,
        extractor: r.get(6)?,
        extractor_version: r.get(7)?,
        episode_id: r.get(8)?,
        status: r.get(9)?,
        entities_count: r.get(10)?,
        facts_count: r.get(11)?,
        sources_closed: r.get(12)?,
        forced: r.get::<_, i64>(13)? != 0,
        truncated_json: r.get(14)?,
        asserted_by: r.get(15)?,
        asserted_by_kind: r.get(16)?,
        created_at: r.get(17)?,
        superseded_at: r.get(18)?,
    })
}

/// Active `kg_ingest_log` entry for `(org_id, source_kind, source_id, owner_scope, extractor)`, if any.
pub fn active_ingest_log(
    conn: &Connection,
    org_id: &str,
    source_kind: &str,
    source_id: &str,
    owner_scope: &str,
    extractor: &str,
) -> UaResult<Option<KgIngestLogRow>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {INGEST_LOG_COLS} FROM kg_ingest_log \
         WHERE org_id = ?1 AND source_kind = ?2 AND source_id = ?3 AND owner_scope = ?4 \
           AND extractor = ?5 AND status = 'active' \
         LIMIT 1"
    ))?;
    Ok(stmt
        .query_row(params![org_id, source_kind, source_id, owner_scope, extractor], ingest_log_row)
        .optional()?)
}

/// Active `kg_ingest_log` entries for `(org_id, source_kind, source_id, extractor)` whose
/// episode node is visible under `scope`. Used when a note's visibility tier narrows
/// (e.g. `org` -> `private` or `team`) so prior visible episodes are superseded and closed
/// without ever reading or closing another caller's hidden private episode.
pub fn active_visible_ingest_logs(
    conn: &Connection,
    org_id: &str,
    source_kind: &str,
    source_id: &str,
    extractor: &str,
    scope: &crate::graph::VisibilityScope,
) -> UaResult<Vec<KgIngestLogRow>> {
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {INGEST_LOG_COLS_L} FROM kg_ingest_log l \
         JOIN graph_nodes n ON n.org_id = l.org_id AND n.id = l.episode_id AND n.kind = 'episode' \
         WHERE l.org_id = ? AND l.source_kind = ? AND l.source_id = ? AND l.extractor = ? \
           AND l.status = 'active' AND {ENTITY_SCOPE_N} \
         ORDER BY l.created_at ASC, l.id ASC"
    ))?;
    let rows = stmt
        .query_map(
            params![org_id, source_kind, source_id, extractor, owner_type, owner_id, teams],
            ingest_log_row,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Insert one `kg_ingest_log` row.
pub fn insert_ingest_log(conn: &Connection, row: &KgIngestLogRow) -> UaResult<()> {
    conn.execute(
        "INSERT INTO kg_ingest_log (id, org_id, source_kind, source_id, owner_scope, content_hash, extractor, \
         extractor_version, episode_id, status, entities_count, facts_count, sources_closed, forced, \
         truncated_json, asserted_by, asserted_by_kind, created_at, superseded_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
        params![
            row.id,
            row.org_id,
            row.source_kind,
            row.source_id,
            row.owner_scope,
            row.content_hash,
            row.extractor,
            row.extractor_version,
            row.episode_id,
            row.status,
            row.entities_count,
            row.facts_count,
            row.sources_closed,
            i64::from(row.forced),
            row.truncated_json,
            row.asserted_by,
            row.asserted_by_kind,
            row.created_at,
            row.superseded_at,
        ],
    )?;
    Ok(())
}

/// Live proposed entity-valued facts in `org_id` visible to `scope`, with both
/// endpoint visibility and source-episode visibility enforced in SQL before
/// `LIMIT` so hidden rows never crowd out visible rows.
pub fn list_proposed_fact_edges(
    conn: &Connection,
    org_id: &str,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<KgFactEdgeRow>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = "SELECT e.id, e.org_id, e.src_id, e.dst_id, e.state, e.predicate_id, e.world_from, e.world_to, \
         e.valid_from, e.valid_to, e.confidence, e.asserted_by, e.asserted_by_kind, e.source_kind, \
         e.source_ref, e.meta_json, e.asserted_at \
         FROM graph_edges e \
         JOIN graph_nodes s ON s.org_id = e.org_id AND s.id = e.src_id AND s.kind = 'entity' \
           AND s.archived_at IS NULL AND (s.visibility = 'org' \
               OR (s.visibility = 'private' AND s.owner_type = ?2 AND s.owner_id = ?3) \
               OR (s.visibility = 'team' AND s.team_id IN (SELECT value FROM json_each(?4)))) \
         JOIN graph_nodes o ON o.org_id = e.org_id AND o.id = e.dst_id AND o.kind = 'entity' \
           AND o.archived_at IS NULL AND (o.visibility = 'org' \
               OR (o.visibility = 'private' AND o.owner_type = ?5 AND o.owner_id = ?6) \
               OR (o.visibility = 'team' AND o.team_id IN (SELECT value FROM json_each(?7)))) \
         WHERE e.org_id = ?1 AND e.kind = 'fact' AND e.state = 'proposed' AND e.valid_to IS NULL \
           AND (NOT EXISTS (SELECT 1 FROM graph_edge_sources s0 WHERE s0.org_id = e.org_id AND s0.edge_id = e.id) \
                OR EXISTS ( \
                    SELECT 1 FROM graph_edge_sources s1 \
                    JOIN graph_nodes ep ON ep.org_id = s1.org_id AND ep.id = s1.episode_id AND ep.kind = 'episode' \
                    WHERE s1.org_id = e.org_id AND s1.edge_id = e.id \
                      AND ep.archived_at IS NULL \
                      AND (ep.visibility = 'org' \
                           OR (ep.visibility = 'private' AND ep.owner_type = ?8 AND ep.owner_id = ?9) \
                           OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?10)))) \
                )) \
         ORDER BY e.valid_from DESC, e.id DESC LIMIT ?11";
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt
        .query_map(
            params![
                org_id, owner_type, owner_id, teams, owner_type, owner_id, teams, owner_type, owner_id,
                teams, limit
            ],
            fact_edge_row,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Live proposed literal facts in `org_id` visible to `scope`, with subject
/// visibility and source-episode visibility enforced in SQL before `LIMIT`.
pub fn list_proposed_literals(
    conn: &Connection,
    org_id: &str,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<KgLiteralRow>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = "SELECT l.id, l.org_id, l.node_id, l.predicate_id, l.value_json, l.world_from, l.world_to, \
         l.valid_from, l.valid_to, l.confidence, l.state, l.asserted_by, l.asserted_by_kind, l.source_kind, \
         l.source_ref, l.meta_json, l.created_at, l.updated_at \
         FROM kg_literals l \
         JOIN graph_nodes n ON n.org_id = l.org_id AND n.id = l.node_id AND n.kind = 'entity' \
           AND n.archived_at IS NULL AND (n.visibility = 'org' \
               OR (n.visibility = 'private' AND n.owner_type = ?2 AND n.owner_id = ?3) \
               OR (n.visibility = 'team' AND n.team_id IN (SELECT value FROM json_each(?4)))) \
         WHERE l.org_id = ?1 AND l.state = 'proposed' AND l.valid_to IS NULL \
           AND (NOT EXISTS (SELECT 1 FROM graph_edge_sources s0 WHERE s0.org_id = l.org_id AND s0.literal_id = l.id) \
                OR EXISTS ( \
                    SELECT 1 FROM graph_edge_sources s1 \
                    JOIN graph_nodes ep ON ep.org_id = s1.org_id AND ep.id = s1.episode_id AND ep.kind = 'episode' \
                    WHERE s1.org_id = l.org_id AND s1.literal_id = l.id \
                      AND ep.archived_at IS NULL \
                      AND (ep.visibility = 'org' \
                           OR (ep.visibility = 'private' AND ep.owner_type = ?5 AND ep.owner_id = ?6) \
                           OR (ep.visibility = 'team' AND ep.team_id IN (SELECT value FROM json_each(?7)))) \
                )) \
         ORDER BY l.valid_from DESC, l.id DESC LIMIT ?8";
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt
        .query_map(
            params![org_id, owner_type, owner_id, teams, owner_type, owner_id, teams, limit],
            literal_row,
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// One live proposed `same_as` or `contradicts` edge surfaced by the review
/// queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KgProposedEdgeRow {
    pub id: String,
    pub org_id: String,
    pub src_id: String,
    pub dst_id: String,
    pub kind: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub source_kind: String,
    pub source_ref: String,
    pub valid_from: String,
    pub meta_json: String,
}

/// Live proposed edges of `kind` (`"same_as"` or `"contradicts"`) in `org_id`
/// where both endpoints are visible, unarchived entity nodes in `scope`
/// before `LIMIT`.
pub fn list_proposed_review_edges(
    conn: &Connection,
    org_id: &str,
    kind: &str,
    scope: &crate::graph::VisibilityScope,
    limit: usize,
) -> UaResult<Vec<KgProposedEdgeRow>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (owner_type, owner_id, teams) = scope_binds(scope);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = "SELECT e.id, e.org_id, e.src_id, e.dst_id, e.kind, e.asserted_by, e.asserted_by_kind, \
         e.source_kind, e.source_ref, e.valid_from, e.meta_json \
         FROM graph_edges e \
         JOIN graph_nodes s ON s.org_id = e.org_id AND s.id = e.src_id AND s.kind = 'entity' \
           AND s.archived_at IS NULL AND (s.visibility = 'org' \
               OR (s.visibility = 'private' AND s.owner_type = ?3 AND s.owner_id = ?4) \
               OR (s.visibility = 'team' AND s.team_id IN (SELECT value FROM json_each(?5)))) \
         JOIN graph_nodes o ON o.org_id = e.org_id AND o.id = e.dst_id AND o.kind = 'entity' \
           AND o.archived_at IS NULL AND (o.visibility = 'org' \
               OR (o.visibility = 'private' AND o.owner_type = ?6 AND o.owner_id = ?7) \
               OR (o.visibility = 'team' AND o.team_id IN (SELECT value FROM json_each(?8)))) \
         WHERE e.org_id = ?1 AND e.kind = ?2 AND e.state = 'proposed' AND e.valid_to IS NULL \
         ORDER BY e.valid_from DESC, e.id DESC LIMIT ?9";
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt
        .query_map(
            params![org_id, kind, owner_type, owner_id, teams, owner_type, owner_id, teams, limit],
            |r| {
                Ok(KgProposedEdgeRow {
                    id: r.get(0)?,
                    org_id: r.get(1)?,
                    src_id: r.get(2)?,
                    dst_id: r.get(3)?,
                    kind: r.get(4)?,
                    asserted_by: r.get(5)?,
                    asserted_by_kind: r.get(6)?,
                    source_kind: r.get(7)?,
                    source_ref: r.get(8)?,
                    valid_from: r.get(9)?,
                    meta_json: r.get(10)?,
                })
            },
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Transition an `active` `kg_ingest_log` row to `superseded` with `superseded_at = at`.
pub fn supersede_ingest_log(conn: &Connection, org_id: &str, log_id: &str, at: &str) -> UaResult<bool> {
    let n = conn.execute(
        "UPDATE kg_ingest_log SET status = 'superseded', superseded_at = ?3 \
         WHERE org_id = ?1 AND id = ?2 AND status = 'active'",
        params![org_id, log_id, at],
    )?;
    Ok(n == 1)
}

/// Count structural episodes ingested in `org_id` at or after `since` (RFC 3339 UTC).
/// Scoped to `extractor = 'structural'` so model-step `kg_ingest_log` rows
/// (which have their own `kg.extract.max_episodes_per_hour` budget) do not
/// double-count against `kg_ingest_max_episodes_per_hour`.
pub fn count_ingests_since(conn: &Connection, org_id: &str, since: &str) -> UaResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM kg_ingest_log WHERE org_id = ?1 AND extractor = 'structural' AND created_at >= ?2",
        params![org_id, since],
        |r| r.get(0),
    )?)
}

/// Live (`closed_at IS NULL`) `graph_edge_sources` rows citing `episode_id` in `org_id`.
pub fn live_sources_for_episode(
    conn: &Connection,
    org_id: &str,
    episode_id: &str,
) -> UaResult<Vec<KgSourceRow>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {SOURCE_COLS} FROM graph_edge_sources \
         WHERE org_id = ?1 AND episode_id = ?2 AND closed_at IS NULL \
         ORDER BY created_at ASC, id ASC"
    ))?;
    let rows = stmt.query_map(params![org_id, episode_id], source_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Insert a `graph_edge_sources` row if no live row already exists for
/// `(org_id, edge_id/literal_id, episode_id, extractor)`. Returns `true` if
/// a new row was inserted.
pub fn insert_source_if_absent(conn: &Connection, row: &KgSourceRow) -> UaResult<bool> {
    let exists: bool = if let Some(edge_id) = &row.edge_id {
        conn.query_row(
            "SELECT 1 FROM graph_edge_sources \
             WHERE org_id = ?1 AND edge_id = ?2 AND episode_id = ?3 AND extractor = ?4 AND closed_at IS NULL \
             LIMIT 1",
            params![row.org_id, edge_id, row.episode_id, row.extractor],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false)
    } else if let Some(literal_id) = &row.literal_id {
        conn.query_row(
            "SELECT 1 FROM graph_edge_sources \
             WHERE org_id = ?1 AND literal_id = ?2 AND episode_id = ?3 AND extractor = ?4 AND closed_at IS NULL \
             LIMIT 1",
            params![row.org_id, literal_id, row.episode_id, row.extractor],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false)
    } else {
        false
    };
    if exists {
        return Ok(false);
    }
    insert_source(conn, row)?;
    Ok(true)
}

/// Insert an active `derived_from` lineage edge from an `episode` node to its
/// source node (`memory_note`, `vault_note`, `task`, or `run`). Caller has
/// verified both endpoint scopes, quotas, and provenance.
#[allow(clippy::too_many_arguments)]
pub fn insert_derived_from_edge(
    conn: &Connection,
    id: &str,
    org_id: &str,
    episode_id: &str,
    source_node_id: &str,
    asserted_by: &str,
    asserted_by_kind: &str,
    source_kind: &str,
    source_ref: &str,
    at: &str,
) -> UaResult<()> {
    conn.execute(
        "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, weight, \
         asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, valid_to, meta_json) \
         VALUES (?1, ?2, ?3, ?4, 'derived_from', '', 'active', 1.0, ?5, ?6, ?7, ?8, ?9, ?7, NULL, '{}')",
        params![
            id,
            org_id,
            episode_id,
            source_node_id,
            asserted_by,
            asserted_by_kind,
            at,
            source_kind,
            source_ref,
        ],
    )?;
    Ok(())
}

/// Whether `episode_id` already has a live `derived_from` edge to `source_node_id`.
pub fn has_live_derived_from(
    conn: &Connection,
    org_id: &str,
    episode_id: &str,
    source_node_id: &str,
) -> UaResult<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM graph_edges \
             WHERE org_id = ?1 AND src_id = ?2 AND dst_id = ?3 AND kind = 'derived_from' \
               AND state = 'active' AND valid_to IS NULL LIMIT 1",
            params![org_id, episode_id, source_node_id],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}

/// Memory note projection returned for KG episode ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestMemoryNote {
    pub id: String,
    pub title: Option<String>,
    pub content: String,
    pub visibility: String,
    pub owner_type: Option<String>,
    pub owner_id: Option<String>,
    pub updated_at: String,
}

const LIVE_MEMORY_NOTE_M: &str = "m.superseded_by IS NULL \
     AND (CASE WHEN instr(m.tags, 'meta:deleted') = 0 AND instr(m.tags, '\\') = 0 THEN 0 \
          WHEN json_valid(m.tags, 3) \
          THEN EXISTS (SELECT 1 FROM json_each(m.tags) WHERE json_each.value = 'meta:deleted') \
          ELSE 1 END) = 0 \
     AND (m.expires_at IS NULL OR m.expires_at > ?)";

const MEMORY_NOTE_SCOPE_M: &str = "(m.visibility = 'org' \
     OR (m.visibility = 'private' AND m.owner_type = ? AND m.owner_id = ?) \
     OR (m.visibility = 'private' AND m.owner_type = 'team' \
         AND m.owner_id IN (SELECT value FROM json_each(?))))";

fn ingest_memory_row(r: &Row<'_>) -> rusqlite::Result<IngestMemoryNote> {
    Ok(IngestMemoryNote {
        id: r.get(0)?,
        title: r.get(1)?,
        content: r.get(2)?,
        visibility: r.get(3)?,
        owner_type: r.get(4)?,
        owner_id: r.get(5)?,
        updated_at: r.get(6)?,
    })
}

/// Fetch one live, non-deleted, non-superseded, non-expired memory note in
/// `org_id` visible under `memory_scope` (using `ReadScope::vis`'s principal
/// owner key and optional team memberships).
pub fn get_memory_note_for_ingest(
    conn: &Connection,
    org_id: &str,
    note_id: &str,
    memory_scope: &crate::graph::VisibilityScope,
    now: &str,
) -> UaResult<Option<IngestMemoryNote>> {
    let (ot, oid, teams) = scope_binds(memory_scope);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT m.id, m.title, m.content, m.visibility, m.owner_type, m.owner_id, m.updated_at \
         FROM memory m \
         WHERE m.org_id = ? AND m.id = ? AND {LIVE_MEMORY_NOTE_M} AND {MEMORY_NOTE_SCOPE_M} \
         LIMIT 1"
    ))?;
    Ok(stmt.query_row(params![org_id, note_id, now, ot, oid, teams], ingest_memory_row).optional()?)
}

/// Live, non-deleted, non-superseded, non-expired memory notes in `org_id`
/// visible under `memory_scope`, ordered newest-updated first, capped at `limit`.
pub fn live_memory_notes_for_ingest(
    conn: &Connection,
    org_id: &str,
    memory_scope: &crate::graph::VisibilityScope,
    now: &str,
    limit: usize,
) -> UaResult<Vec<IngestMemoryNote>> {
    let (ot, oid, teams) = scope_binds(memory_scope);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT m.id, m.title, m.content, m.visibility, m.owner_type, m.owner_id, m.updated_at \
         FROM memory m \
         WHERE m.org_id = ? AND {LIVE_MEMORY_NOTE_M} AND {MEMORY_NOTE_SCOPE_M} \
         ORDER BY m.updated_at DESC, m.id ASC LIMIT ?"
    ))?;
    let rows = stmt.query_map(params![org_id, now, ot, oid, teams, limit], ingest_memory_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Known `((agent_id, label), (user_id, name))` actors in `org_id` for
/// deterministic structural actor extraction (capped at 256 each).
#[allow(clippy::type_complexity)]
pub fn known_org_actors(
    conn: &Connection,
    org_id: &str,
) -> UaResult<(Vec<(String, String)>, Vec<(String, String)>)> {
    let mut a_stmt = conn.prepare_cached(
        "SELECT COALESCE(agent_id, label), label FROM agents WHERE org_id = ?1 ORDER BY label ASC LIMIT 256",
    )?;
    let agents: Vec<(String, String)> = a_stmt
        .query_map([org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut m_stmt = conn.prepare_cached(
        "SELECT m.user_id, m.name FROM org_memberships m \
         JOIN users u ON u.id = m.user_id \
         WHERE m.org_id = ?1 AND u.status = 'active' \
         ORDER BY m.name ASC LIMIT 256",
    )?;
    let members: Vec<(String, String)> = m_stmt
        .query_map([org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok((agents, members))
}

/// Active organization ids in `orgs`, ordered deterministically (never
/// suspended organizations), used by the scheduled KG ingest job.
pub fn list_active_org_ids(conn: &Connection) -> UaResult<Vec<String>> {
    let mut stmt = conn.prepare_cached("SELECT id FROM orgs WHERE status = 'active' ORDER BY id ASC")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Low-level seeding and leak-audit queries for the `ua kg bench` harness
/// (runs only on throwaway scratch databases). Keeping these queries here
/// preserves the workspace raw-SQL boundary (`docs/store.md`).
pub mod bench_support {
    use rusqlite::{Connection, params};
    use ua_core::UaResult;

    /// Seed an active organization and one live agent row for a bench fixture actor.
    pub fn seed_org_agent(
        conn: &Connection,
        org_id: &str,
        label: &str,
        agent_id: &str,
        now: &str,
    ) -> UaResult<()> {
        if org_id != ua_core::DEFAULT_ORG {
            conn.execute(
                "INSERT OR IGNORE INTO orgs (memory_default_visibility, id, slug, display_name, status, created_at) \
                 VALUES ('org', ?1, ?1, ?1, 'active', ?2)",
                params![org_id, now],
            )?;
        }
        conn.execute(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) VALUES (?1, ?2, ?3, ?3, ?4)",
            params![org_id, label, now, agent_id],
        )?;
        Ok(())
    }

    /// Seed a bench `episode` node in the default organization.
    pub fn seed_episode(
        conn: &Connection,
        id: &str,
        visibility: &str,
        owner_type: Option<&str>,
        owner_id: Option<&str>,
        now: &str,
    ) -> UaResult<()> {
        conn.execute(
            "INSERT INTO graph_nodes (id, org_id, kind, external_id, visibility, team_id, owner_type, \
             owner_id, asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, created_at, \
             updated_at) \
             VALUES (?1, 'default', 'episode', ?1, ?2, NULL, ?3, ?4, 'builder-1', 'agent', 'tool', \
             'kg-bench', '{}', ?5, ?5)",
            params![id, visibility, owner_type, owner_id, now],
        )?;
        Ok(())
    }

    /// Seed a published custom bench predicate (including `auto_accept`).
    #[allow(clippy::too_many_arguments)]
    pub fn seed_predicate(
        conn: &Connection,
        id: &str,
        org_id: &str,
        name: &str,
        domain_class: &str,
        range_class: Option<&str>,
        range_datatype: Option<&str>,
        cardinality: &str,
        temporal: bool,
        auto_accept: bool,
        now: &str,
    ) -> UaResult<()> {
        conn.execute(
            "INSERT INTO kg_predicates (id, org_id, name, inverse_name, domain_class, range_class, \
             range_datatype, cardinality, temporal, symmetric, lifecycle, auto_accept, description, state, \
             revision, proposed_by, proposed_by_kind, created_at, updated_at, published_by, published_at) \
             VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, ?7, ?8, 0, 'topical', ?9, '', 'published', 1, \
             'builder-1', 'agent', ?10, ?10, 'operator', ?10)",
            params![
                id,
                org_id,
                name,
                domain_class,
                range_class,
                range_datatype,
                cardinality,
                if temporal { 1 } else { 0 },
                if auto_accept { 1 } else { 0 },
                now
            ],
        )?;
        Ok(())
    }

    /// Read `(src_id, dst_id, meta_json)` for all `contradicts` edges in `org_id`.
    pub fn list_contradict_edges(conn: &Connection, org_id: &str) -> UaResult<Vec<(String, String, String)>> {
        let mut stmt = conn.prepare(
            "SELECT src_id, dst_id, meta_json FROM graph_edges \
             WHERE org_id = ?1 AND kind = 'contradicts' ORDER BY src_id, dst_id, meta_json",
        )?;
        let rows = stmt.query_map([org_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Read `(id, meta_json)` for all `kg_literals` rows in `org_id`.
    pub fn list_literal_metas(conn: &Connection, org_id: &str) -> UaResult<Vec<(String, String)>> {
        let mut stmt = conn.prepare("SELECT id, meta_json FROM kg_literals WHERE org_id = ?1 ORDER BY id")?;
        let rows = stmt.query_map([org_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Seed a synthetic org-visible graph (`n_entities` services and `n_facts`
    /// `core:depends_on_service` edges) for `ua kg bench --latency-100k`.
    pub fn seed_latency_corpus(
        conn: &Connection,
        n_entities: usize,
        n_facts: usize,
        now: &str,
    ) -> UaResult<()> {
        let mut node_stmt = conn.prepare(
            "INSERT INTO graph_nodes (id, org_id, kind, external_id, display_label, visibility, \
             asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, created_at, updated_at, class_id) \
             VALUES (?1, 'default', 'entity', ?2, ?3, 'org', 'operator', 'person', 'import', 'bench', '{}', ?4, ?4, 'core:Service')",
        )?;
        let mut alias_stmt = conn.prepare(
            "INSERT INTO graph_node_aliases (id, org_id, node_id, alias, alias_norm, kind, \
             source_kind, source_ref, asserted_by, asserted_by_kind, created_at) \
             VALUES (?1, 'default', ?2, ?3, ?4, 'label', 'import', 'bench', 'operator', 'person', ?5)",
        )?;
        for i in 0..n_entities {
            let id = format!("N{i:06}");
            let ext = format!("Service:BENCH{i:06}");
            let label = format!("ServiceBench{i:04}");
            let norm = label.to_ascii_lowercase();
            node_stmt.execute(params![id, ext, label, now])?;
            alias_stmt.execute(params![format!("A{i:06}"), id, label, norm, now])?;
        }
        drop(node_stmt);
        drop(alias_stmt);

        let mut edge_stmt = conn.prepare(
            "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, weight, \
             asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, meta_json, \
             predicate_id, confidence) \
             VALUES (?1, 'default', ?2, ?3, 'fact', 'core:depends_on_service', 'active', 1.0, \
             'operator', 'person', ?4, 'import', 'bench', ?4, '{}', 'core:depends_on_service', 0.9)",
        )?;
        let per_node = n_facts.div_ceil(n_entities.max(1));
        let mut inserted = 0usize;
        for i in 0..n_entities {
            let src = format!("N{i:06}");
            for step in 1..=per_node + 1 {
                let j = (i + step * 7) % n_entities;
                if j == i {
                    continue;
                }
                let dst = format!("N{j:06}");
                let eid = format!("E{inserted:07}");
                edge_stmt.execute(params![eid, src, dst, now])?;
                inserted += 1;
                if inserted >= n_facts {
                    break;
                }
            }
            if inserted >= n_facts {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::types::Value as SqlValue;
    use rusqlite::{Connection, params_from_iter};

    use super::{ENTITY_SCOPE_N, scope_binds};
    use crate::graph::{VisibilityScope, push_visibility_sql};

    /// `ENTITY_SCOPE_N` admits exactly the entity rows `push_visibility_sql`
    /// admits, for every kind of caller.
    #[test]
    fn the_entity_scope_text_matches_the_graph_visibility_rule() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE graph_nodes (id TEXT, org_id TEXT, kind TEXT, external_id TEXT, archived_at TEXT,
                 visibility TEXT, team_id TEXT, owner_type TEXT, owner_id TEXT);
             CREATE TABLE memory (org_id TEXT, id TEXT, superseded_by TEXT, tags TEXT, expires_at TEXT,
                 visibility TEXT, owner_type TEXT, owner_id TEXT);
             INSERT INTO graph_nodes VALUES
                 ('o',  'x', 'entity', 'o',  NULL, 'org', NULL, NULL, NULL),
                 ('oa', 'x', 'entity', 'oa', '2026-01-01T00:00:00+00:00', 'org', NULL, NULL, NULL),
                 ('pa', 'x', 'entity', 'pa', NULL, 'private', NULL, 'agent', 'a1'),
                 ('ph', 'x', 'entity', 'ph', NULL, 'private', NULL, 'human', 'a1'),
                 ('pb', 'x', 'entity', 'pb', NULL, 'private', NULL, 'agent', 'b1'),
                 ('t1', 'x', 'entity', 't1', NULL, 'team', 'team-1', NULL, NULL),
                 ('t2', 'x', 'entity', 't2', NULL, 'team', 'team-2', NULL, NULL);",
        )
        .unwrap();
        let scopes = [
            VisibilityScope::org_only(),
            VisibilityScope::for_principal("agent", "a1", Vec::new()),
            VisibilityScope::for_principal("human", "a1", vec!["team-2".into()]),
            VisibilityScope::for_principal("agent", "b1", vec!["team-1".into(), "team-2".into()]),
            VisibilityScope { owner_type: None, owner_id: None, team_ids: vec!["team-1".into()] },
        ];
        for scope in scopes {
            let mut sql = "SELECT n.id FROM graph_nodes n WHERE n.org_id = 'x'".to_string();
            let mut bind: Vec<SqlValue> = Vec::new();
            push_visibility_sql(&mut sql, &mut bind, "n", &scope);
            sql.push_str(" ORDER BY n.id");
            let want: Vec<String> = c
                .prepare(&sql)
                .unwrap()
                .query_map(params_from_iter(bind.iter()), |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let (ot, oid, teams) = scope_binds(&scope);
            let got: Vec<String> = c
                .prepare(&format!(
                    "SELECT n.id FROM graph_nodes n WHERE n.org_id = 'x' AND {ENTITY_SCOPE_N} ORDER BY n.id"
                ))
                .unwrap()
                .query_map(rusqlite::params![ot, oid, teams], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(got, want, "{scope:?}");
        }
    }
}
