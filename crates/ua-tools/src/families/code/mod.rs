//! Code family: symbol indexing and repository maps (`fs_*_symbols`,
//! `fs_repo_map`, `fs_index_status`, `fs_reference_candidates`), structural
//! source queries (`fs_query_ast`), `read_image`, `format_render`,
//! `detect_dev_servers`, `python_lint_and_format` and the offline docset tools
//! (`dash_*`).
//!
//! Paths go through the workspace family's sandbox: indexing, symbol listing,
//! structural queries and images stay inside the workspace root;
//! `detect_dev_servers` may also read an absolute path inside a read root.

mod dash;
mod devservers;
mod format;
#[cfg(feature = "code-intel")]
mod index;
#[cfg(feature = "code-intel")]
pub mod lang;
pub mod lint;
pub mod media;
#[cfg(feature = "code-intel")]
mod query_ast;

use rusqlite::Connection;
use ua_store::{Procedure, SchemaPart};

use crate::registry::Registry;

pub use devservers::scan_dir as scan_dev_servers;
pub use format::format_render;

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "code.v1",
    sql: "
CREATE TABLE IF NOT EXISTS code_symbols (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace TEXT NOT NULL,
    file_path TEXT NOT NULL,
    language TEXT NOT NULL,
    symbol_name TEXT NOT NULL,
    symbol_type TEXT NOT NULL,
    symbol_kind TEXT NOT NULL,
    parent_name TEXT,
    signature TEXT NOT NULL DEFAULT '',
    docstring TEXT NOT NULL DEFAULT '',
    line_no INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_code_symbols_file ON code_symbols(workspace, file_path, line_no);
CREATE INDEX IF NOT EXISTS idx_code_symbols_name ON code_symbols(workspace, symbol_name);
",
};

/// `organization.v1.tools.code`: `code_symbols.org_id` (existing rows
/// backfilled to the default organization) and the generated
/// `code_symbols_org_exists` / `code_symbols_org_immutable` triggers. Applied
/// after `code.v1` and `organization.v1.store` (see `ua_tools::schema_parts`).
pub const TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.tools.code", &["code_symbols"]);

/// `code.v2.index`: per-file records and the bounded reference candidate map
/// for the qualified symbol index. Created before `organization.v1.tools.code`
/// adds the tenant triggers; the tables carry `org_id NOT NULL` from birth.
pub const V2_SCHEMA: SchemaPart = SchemaPart {
    name: "code.v2.index",
    sql: "
CREATE TABLE IF NOT EXISTS code_symbol_files (
    org_id TEXT NOT NULL,
    workspace TEXT NOT NULL,
    file_path TEXT NOT NULL,
    language TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL,
    symbols_count INTEGER NOT NULL,
    refs_count INTEGER NOT NULL,
    refs_truncated INTEGER NOT NULL DEFAULT 0,
    indexed_at TEXT NOT NULL,
    PRIMARY KEY (org_id, workspace, file_path)
);
CREATE INDEX IF NOT EXISTS idx_code_symbol_files_ws ON code_symbol_files(org_id, workspace, language);
CREATE TABLE IF NOT EXISTS code_symbol_refs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    workspace TEXT NOT NULL,
    file_path TEXT NOT NULL,
    language TEXT NOT NULL,
    symbol_name TEXT NOT NULL,
    occurrence TEXT NOT NULL CHECK (occurrence IN ('definition', 'reference')),
    line_no INTEGER NOT NULL,
    column_no INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_code_symbol_refs_name ON code_symbol_refs(org_id, workspace, symbol_name);
CREATE INDEX IF NOT EXISTS idx_code_symbol_refs_file ON code_symbol_refs(org_id, workspace, file_path);
",
};

/// `code.v2.qualified_names`: adds `code_symbols.qualified_name`, indexes it,
/// and backfills old rows from parent and short name so an upgraded database
/// stays searchable before its next index. Idempotent so a crashed start can
/// re-run it.
pub const V2_QUALIFIED: Procedure = Procedure {
    name: "code.v2.qualified_names",
    version: 1,
    standalone: false,
    run: qualified_names,
    args: &[],
};

fn qualified_names(conn: &Connection, _args: &'static [&'static str]) -> anyhow::Result<String> {
    let mut log = String::new();
    let has_column: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('code_symbols') WHERE name = 'qualified_name'",
        [],
        |r| r.get(0),
    )?;
    if has_column == 0 {
        let sql = "ALTER TABLE code_symbols ADD COLUMN qualified_name TEXT NOT NULL DEFAULT ''";
        conn.execute_batch(sql)?;
        log.push_str(sql);
        log.push_str(";\n");
    }
    let index =
        "CREATE INDEX IF NOT EXISTS idx_code_symbols_qualified ON code_symbols(workspace, qualified_name)";
    conn.execute_batch(index)?;
    log.push_str(index);
    log.push_str(";\n");
    let backfill = "UPDATE code_symbols SET qualified_name = CASE \
        WHEN parent_name IS NOT NULL AND parent_name != '' THEN parent_name || '.' || symbol_name \
        ELSE symbol_name END WHERE qualified_name = ''";
    let changed = conn.execute(backfill, [])?;
    log.push_str(&format!("-- backfilled {changed} code_symbols row(s)\n"));
    Ok(log)
}

/// `organization.v1.tools.code_v2`: the generated tenant triggers for the
/// per-file and reference candidate tables. Applied after `code.v2.index`.
pub const V2_TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.tools.code_v2", &["code_symbol_files", "code_symbol_refs"]);

pub fn schema_parts() -> Vec<SchemaPart> {
    vec![SCHEMA, V2_SCHEMA]
}

pub fn register(r: &mut Registry) {
    dash::register(r);
    devservers::register(r);
    format::register(r);
    #[cfg(feature = "code-intel")]
    index::register(r);
    #[cfg(feature = "code-intel")]
    query_ast::register(r);
    lint::register(r);
    media::register(r);
}
