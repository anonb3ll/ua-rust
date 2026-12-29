//! Code family: symbol indexing and repository maps (`fs_*_symbols`,
//! `fs_repo_map`, `fs_index_status`, `fs_reference_candidates`), the call graph
//!(`fs_call_graph`, `fs_change_impact`), routes and environment names
//! (`fs_contracts`), structural
//! source queries (`fs_query_ast`), `read_image`, `format_render`,
//! `detect_dev_servers`, `python_lint_and_format` and the offline docset tools
//! (`dash_*`).
//!
//! Paths go through the workspace family's sandbox: indexing, symbol listing,
//! structural queries and images stay inside the workspace root;
//! `detect_dev_servers` may also read an absolute path inside a read root.

#[cfg(feature = "code-intel")]
mod call_graph;
#[cfg(feature = "code-intel")]
mod calls;
pub(crate) mod changes;
#[cfg(feature = "code-intel")]
mod checkout;
#[cfg(feature = "code-intel")]
pub mod compact;
#[cfg(feature = "code-intel")]
mod contracts;
mod dash;
mod devservers;
#[cfg(feature = "code-intel")]
mod diff;
pub(crate) mod forget;
mod format;
#[cfg(feature = "code-intel")]
mod freshness;
#[cfg(feature = "code-intel")]
mod impact;
#[cfg(feature = "code-intel")]
mod index;
#[cfg(feature = "code-intel")]
pub mod lang;
pub mod lint;
pub mod media;
#[cfg(feature = "code-intel")]
mod overlay;
#[cfg(feature = "code-intel")]
mod query_ast;
#[cfg(feature = "code-intel")]
mod words;

use serde_json::Value;
use ua_core::UaResult;
use ua_store::{EventInput, Procedure, SchemaPart, WriteTx, ledger};

use crate::registry::Registry;

pub use devservers::scan_dir as scan_dev_servers;
pub use format::format_render;
#[cfg(feature = "code-intel")]
pub use index::{PassSummary, refresh_pass, spawn_refresher};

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
/// for the qualified symbol index. Registered at the post-M1 tail (see
/// `ua_tools::schema_parts`); the tables carry `org_id NOT NULL` from birth
/// and its tenant triggers follow it.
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
pub const V2_QUALIFIED: Procedure = ua_store::code_symbols::QUALIFIED_NAMES_PART;

/// `organization.v1.tools.code_v2`: the generated tenant triggers for the
/// per-file and reference candidate tables. Applied after `code.v2.index`.
pub const V2_TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.tools.code_v2", &["code_symbol_files", "code_symbol_refs"]);

/// `code.v3.calls`: call sites and import names of the code graph
/// (`docs/code-intelligence.md`, "Code graph"). Rows hang off a per-file row,
/// so a repository's hundreds of thousands of sites do not repeat its path.
/// `org_id NOT NULL` from birth; the triggers follow in [`V3_TENANT_PART`].
pub const V3_SCHEMA: SchemaPart = SchemaPart {
    name: "code.v3.calls",
    sql: "
CREATE TABLE IF NOT EXISTS code_call_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    workspace TEXT NOT NULL,
    file_path TEXT NOT NULL,
    language TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    extractor_version INTEGER NOT NULL,
    calls_truncated INTEGER NOT NULL DEFAULT 0,
    UNIQUE (org_id, workspace, file_path)
);
CREATE TABLE IF NOT EXISTS code_call_sites (
    id INTEGER PRIMARY KEY,
    org_id TEXT NOT NULL,
    file_id INTEGER NOT NULL,
    callee_name TEXT NOT NULL,
    form TEXT NOT NULL CHECK (form IN ('call', 'new', 'macro', 'value')),
    style TEXT NOT NULL CHECK (style IN ('bare', 'path', 'member')),
    qualifier TEXT,
    receiver_type TEXT,
    caller_name TEXT,
    caller_line INTEGER,
    line_no INTEGER NOT NULL,
    in_test INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_code_call_sites_callee ON code_call_sites(org_id, callee_name);
CREATE INDEX IF NOT EXISTS idx_code_call_sites_file ON code_call_sites(file_id, caller_line);
CREATE TABLE IF NOT EXISTS code_import_names (
    id INTEGER PRIMARY KEY,
    org_id TEXT NOT NULL,
    file_id INTEGER NOT NULL,
    local_name TEXT NOT NULL,
    module TEXT NOT NULL,
    name TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_code_import_names_file ON code_import_names(file_id);
CREATE INDEX IF NOT EXISTS idx_code_import_names_name ON code_import_names(org_id, name);
",
};

/// `organization.v1.tools.code_v3`: the generated tenant triggers of
/// [`V3_SCHEMA`]'s tables. Applied after `code.v3.calls`.
pub const V3_TENANT_PART: Procedure = ua_store::org::tenant_part(
    "organization.v1.tools.code_v3",
    &["code_call_files", "code_call_sites", "code_import_names"],
);

/// `code.v4.views`: rows keyed by file contents and mapped by one view per
/// checkout; drops every table above.
pub const V4_SCHEMA: SchemaPart = ua_store::code_views::SCHEMA;

/// `organization.v1.tools.code_v4`: the tenant triggers of [`V4_SCHEMA`].
pub const V4_TENANT_PART: Procedure = ua_store::code_views::TENANT_PART;

/// `code.v5.unparsed`: files whose contents could not be parsed.
pub const V5_SCHEMA: SchemaPart = ua_store::code_views::UNPARSED_SCHEMA;

/// `organization.v1.tools.code_v5`: the tenant triggers of [`V5_SCHEMA`].
pub const V5_TENANT_PART: Procedure = ua_store::code_views::UNPARSED_TENANT_PART;

/// `code.v6.contracts`: routes and environment names of each blob.
pub const V6_SCHEMA: Procedure = ua_store::code_contracts::SCHEMA;

/// `organization.v1.tools.code_v6`: the tenant triggers of [`V6_SCHEMA`].
pub const V6_TENANT_PART: Procedure = ua_store::code_contracts::TENANT_PART;

/// `code.v7.partial`: blobs of files with a syntax error in some part.
pub const V7_SCHEMA: Procedure = ua_store::code_views::PARTIAL_SCHEMA;

pub fn schema_parts() -> Vec<SchemaPart> {
    vec![SCHEMA]
}

pub fn register(r: &mut Registry) {
    dash::register(r);
    devservers::register(r);
    format::register(r);
    #[cfg(feature = "code-intel")]
    index::register(r);
    #[cfg(feature = "code-intel")]
    call_graph::register(r);
    #[cfg(feature = "code-intel")]
    impact::register(r);
    #[cfg(feature = "code-intel")]
    contracts::register(r);
    #[cfg(feature = "code-intel")]
    query_ast::register(r);
    lint::register(r);
    media::register(r);
}

/// Append one event of the code index in the caller's transaction. `org` is the
/// organization of the view the event is about.
fn record(tx: &mut WriteTx<'_>, org: &str, channel: &str, event: Value, actor: String) -> UaResult<()> {
    ledger::append(tx, EventInput::new(org, channel, event).by(actor))?;
    Ok(())
}
