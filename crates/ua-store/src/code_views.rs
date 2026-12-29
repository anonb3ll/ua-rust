//! Views and blobs of the code index (`docs/code-intelligence.md`,
//! "Freshness and worktrees").
//!
//! A *blob* is one parsed file: organization, repository, repository-relative
//! path, language, content hash and extractor version. Its symbols,
//! references, calls and imports hang off it. A *view* is one checkout and maps
//! each workspace-relative path to a blob, so two worktrees holding the same
//! file share its rows. [`refresh`] is the only writer of these tables.

use std::collections::{BTreeMap, HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value};
use ua_core::{SyncGuardConfig, UaError, UaResult};

use crate::code_calls::{CallSiteRow, ImportRow};
use crate::code_contracts::ContractRow;
use crate::code_symbols::UNDER_PREFIX;
use crate::sync_guard::{SyncGuardDecision, SyncReplaceCheck, enforce_in_tx};
use crate::{SchemaPart, WriteTx};

/// `code.v4.views`: the view and blob tables. The tables they replace are
/// dropped with their rows: those are derived, and lack the repository a blob
/// is keyed by. Every workspace must be indexed again after it.
///
/// Every reference carries the organization, so a view cannot map, and a row
/// cannot hang off, another organization's blob.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "code.v4.views",
    sql: "
CREATE TABLE IF NOT EXISTS code_views (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    workspace TEXT NOT NULL,
    root TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    refreshed_at TEXT NOT NULL,
    refresh_result TEXT NOT NULL,
    UNIQUE (org_id, workspace, root),
    UNIQUE (org_id, id)
);
CREATE TABLE IF NOT EXISTS code_blobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    repo_path TEXT NOT NULL,
    language TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    extractor_version INTEGER NOT NULL,
    symbols_count INTEGER NOT NULL,
    refs_count INTEGER NOT NULL,
    calls_count INTEGER NOT NULL,
    refs_truncated INTEGER NOT NULL DEFAULT 0,
    calls_truncated INTEGER NOT NULL DEFAULT 0,
    UNIQUE (org_id, repo, repo_path, language, content_sha256, extractor_version),
    UNIQUE (org_id, id)
);
CREATE TABLE IF NOT EXISTS code_view_files (
    org_id TEXT NOT NULL,
    view_id INTEGER NOT NULL,
    path TEXT NOT NULL,
    blob_id INTEGER NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL,
    indexed_at TEXT NOT NULL,
    PRIMARY KEY (org_id, view_id, path),
    FOREIGN KEY (org_id, view_id) REFERENCES code_views(org_id, id),
    FOREIGN KEY (org_id, blob_id) REFERENCES code_blobs(org_id, id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_code_view_files_blob ON code_view_files(org_id, blob_id, view_id);
CREATE TABLE IF NOT EXISTS code_blob_symbols (
    id INTEGER PRIMARY KEY,
    org_id TEXT NOT NULL,
    blob_id INTEGER NOT NULL,
    symbol_name TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    symbol_type TEXT NOT NULL,
    symbol_kind TEXT NOT NULL,
    parent_name TEXT,
    signature TEXT NOT NULL DEFAULT '',
    docstring TEXT NOT NULL DEFAULT '',
    line_no INTEGER NOT NULL,
    FOREIGN KEY (org_id, blob_id) REFERENCES code_blobs(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_code_blob_symbols_blob ON code_blob_symbols(org_id, blob_id, line_no);
CREATE INDEX IF NOT EXISTS idx_code_blob_symbols_name ON code_blob_symbols(org_id, symbol_name);
CREATE TABLE IF NOT EXISTS code_blob_refs (
    id INTEGER PRIMARY KEY,
    org_id TEXT NOT NULL,
    blob_id INTEGER NOT NULL,
    symbol_name TEXT NOT NULL,
    occurrence TEXT NOT NULL CHECK (occurrence IN ('definition', 'reference')),
    line_no INTEGER NOT NULL,
    column_no INTEGER NOT NULL,
    FOREIGN KEY (org_id, blob_id) REFERENCES code_blobs(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_code_blob_refs_blob ON code_blob_refs(org_id, blob_id);
CREATE INDEX IF NOT EXISTS idx_code_blob_refs_name ON code_blob_refs(org_id, symbol_name);
CREATE TABLE IF NOT EXISTS code_blob_calls (
    id INTEGER PRIMARY KEY,
    org_id TEXT NOT NULL,
    blob_id INTEGER NOT NULL,
    callee_name TEXT NOT NULL,
    form TEXT NOT NULL CHECK (form IN ('call', 'new', 'macro', 'value')),
    style TEXT NOT NULL CHECK (style IN ('bare', 'path', 'member')),
    qualifier TEXT,
    receiver_type TEXT,
    caller_name TEXT,
    caller_line INTEGER,
    line_no INTEGER NOT NULL,
    in_test INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (org_id, blob_id) REFERENCES code_blobs(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_code_blob_calls_blob ON code_blob_calls(org_id, blob_id, caller_line);
CREATE INDEX IF NOT EXISTS idx_code_blob_calls_callee ON code_blob_calls(org_id, callee_name);
CREATE TABLE IF NOT EXISTS code_blob_imports (
    id INTEGER PRIMARY KEY,
    org_id TEXT NOT NULL,
    blob_id INTEGER NOT NULL,
    local_name TEXT NOT NULL,
    module TEXT NOT NULL,
    name TEXT NOT NULL,
    FOREIGN KEY (org_id, blob_id) REFERENCES code_blobs(org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_code_blob_imports_blob ON code_blob_imports(org_id, blob_id);
CREATE INDEX IF NOT EXISTS idx_code_blob_imports_name ON code_blob_imports(org_id, name);
DROP TABLE IF EXISTS code_symbols;
DROP TABLE IF EXISTS code_symbol_files;
DROP TABLE IF EXISTS code_symbol_refs;
DROP TABLE IF EXISTS code_call_sites;
DROP TABLE IF EXISTS code_import_names;
DROP TABLE IF EXISTS code_call_files;
",
};

/// The tables [`SCHEMA`] drops. Their rows are derived from source; a store
/// check that forbids dropped tables exempts these.
pub const REPLACED_TABLES: [&str; 6] = [
    "code_symbols",
    "code_symbol_files",
    "code_symbol_refs",
    "code_call_sites",
    "code_import_names",
    "code_call_files",
];

/// `organization.v1.tools.code_v4`: the generated tenant triggers of
/// [`SCHEMA`]'s tables. Applied after `code.v4.views`.
pub const TENANT_PART: crate::Procedure = crate::org::tenant_part(
    "organization.v1.tools.code_v4",
    &[
        "code_views",
        "code_blobs",
        "code_view_files",
        "code_blob_symbols",
        "code_blob_refs",
        "code_blob_calls",
        "code_blob_imports",
    ],
);

/// `code.v5.unparsed`: files of a view whose contents could not be parsed. A
/// parse failure stores no blob, so without this record such a file would look
/// new, or changed, for good. The view may still map the path to the last
/// contents that did parse.
pub const UNPARSED_SCHEMA: SchemaPart = SchemaPart {
    name: "code.v5.unparsed",
    sql: "
CREATE TABLE IF NOT EXISTS code_view_unparsed (
    org_id TEXT NOT NULL,
    view_id INTEGER NOT NULL,
    path TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    extractor_version INTEGER NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL,
    PRIMARY KEY (org_id, view_id, path),
    FOREIGN KEY (org_id, view_id) REFERENCES code_views(org_id, id) ON DELETE CASCADE
) WITHOUT ROWID;
",
};

/// `organization.v1.tools.code_v5`: the generated tenant triggers of
/// [`UNPARSED_SCHEMA`]'s table. Applied after `code.v5.unparsed`.
pub const UNPARSED_TENANT_PART: crate::Procedure =
    crate::org::tenant_part("organization.v1.tools.code_v5", &["code_view_unparsed"]);

/// `code.v7.partial`: whether a blob leaves out parts of its file that have a
/// syntax error. Kept on the blob, so every view that shares it knows.
pub const PARTIAL_SCHEMA: crate::Procedure =
    crate::Procedure { name: "code.v7.partial", version: 1, standalone: false, run: partial, args: &[] };

const PARTIAL_COLUMN: &str = "ALTER TABLE code_blobs ADD COLUMN partial INTEGER NOT NULL DEFAULT 0";

fn partial(conn: &Connection, _args: &'static [&'static str]) -> anyhow::Result<String> {
    // Adding a column is not idempotent, and a crashed start runs this again.
    let has_column: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('code_blobs') WHERE name = 'partial'",
        [],
        |r| r.get(0),
    )?;
    if has_column == 0 {
        conn.execute_batch(PARTIAL_COLUMN)?;
    }
    Ok(format!("{PARTIAL_COLUMN};\n"))
}

/// Reason code of a [`refresh`] that lost a race: the view or a blob it was
/// computed from changed. Nothing was written; scan again.
pub const REASON_VIEW_MOVED: &str = "code_view_moved";

/// `refresh_result` of a view whose last background refresh the sync guard
/// refused. The rows are those of the refresh before it.
pub const REFUSED: &str = "refused";

/// One checkout of a workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub id: i64,
    /// Workspace-relative directory, empty for the workspace itself.
    pub root: String,
    /// Moves whenever a path is added, removed or given other contents.
    pub revision: i64,
    pub refreshed_at: String,
    /// `complete`, `truncated`, `parse_failures` or [`REFUSED`].
    pub refresh_result: String,
}

fn view(r: &rusqlite::Row<'_>) -> rusqlite::Result<View> {
    Ok(View {
        id: r.get(0)?,
        root: r.get(1)?,
        revision: r.get(2)?,
        refreshed_at: r.get(3)?,
        refresh_result: r.get(4)?,
    })
}

/// Every view of a workspace, deepest root first.
pub fn views(conn: &Connection, org_id: &str, workspace: &str) -> UaResult<Vec<View>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, root, revision, refreshed_at, refresh_result FROM code_views \
         WHERE org_id = ?1 AND workspace = ?2 ORDER BY length(root) DESC, root",
    )?;
    let rows = stmt.query_map(params![org_id, workspace], view)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// `path` is `root` or below it (workspace-relative, `/`-separated).
pub fn is_under(path: &str, root: &str) -> bool {
    root.is_empty() || path.strip_prefix(root).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The view that answers for `path`: the deepest one that contains it.
pub fn view_containing(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    path: &str,
) -> UaResult<Option<View>> {
    Ok(views(conn, org_id, workspace)?.into_iter().find(|v| is_under(path, &v.root)))
}

/// What identifies a blob besides its organization and extractor version.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlobKey {
    pub repo: String,
    /// The path below the repository's root.
    pub repo_path: String,
    pub language: String,
    pub content_sha256: String,
}

/// One file of a view: its workspace-relative path, its contents and the stat
/// they were read under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewFile {
    pub path: String,
    pub blob: BlobKey,
    pub size: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

/// One declaration of a blob.
#[derive(Debug, Clone)]
pub struct SymbolRow {
    pub symbol_name: String,
    pub qualified_name: String,
    pub symbol_type: String,
    pub symbol_kind: String,
    pub parent_name: Option<String>,
    pub signature: String,
    pub docstring: String,
    pub line_no: i64,
}

/// One syntactic name occurrence of a blob.
#[derive(Debug, Clone)]
pub struct ReferenceRow {
    pub symbol_name: String,
    /// `definition` or `reference`.
    pub occurrence: String,
    pub line_no: i64,
    pub column_no: i64,
}

/// Everything stored for one file's contents.
#[derive(Debug, Clone)]
pub struct ParsedBlob {
    pub key: BlobKey,
    pub symbols: Vec<SymbolRow>,
    pub references: Vec<ReferenceRow>,
    pub refs_truncated: bool,
    pub sites: Vec<CallSiteRow>,
    pub imports: Vec<ImportRow>,
    pub calls_truncated: bool,
    pub contracts: Vec<ContractRow>,
    pub contracts_truncated: bool,
    /// Parts with a syntax error were left out.
    pub partial: bool,
}

/// The files `view` maps under `prefix`, with the extractor version of each.
pub fn view_files(
    conn: &Connection,
    org_id: &str,
    view: i64,
    prefix: &str,
) -> UaResult<HashMap<String, (ViewFile, i64)>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT f.path, b.repo, b.repo_path, b.language, b.content_sha256, f.size, f.mtime_ns, f.ctime_ns, \
                b.extractor_version \
         FROM code_view_files f JOIN code_blobs b ON b.org_id = f.org_id AND b.id = f.blob_id \
         WHERE f.org_id = ?1 AND f.view_id = ?2 AND {UNDER_PREFIX}"
    ))?;
    let rows = stmt.query_map(params![org_id, view, prefix], |r| {
        let path: String = r.get(0)?;
        let blob =
            BlobKey { repo: r.get(1)?, repo_path: r.get(2)?, language: r.get(3)?, content_sha256: r.get(4)? };
        let file =
            ViewFile { path: path.clone(), blob, size: r.get(5)?, mtime_ns: r.get(6)?, ctime_ns: r.get(7)? };
        Ok((path, (file, r.get(8)?)))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The stat, contents and extractor version a view holds for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStat {
    pub size: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub content_sha256: String,
    pub extractor_version: i64,
    /// The rows leave out parts of the file with a syntax error.
    pub partial: bool,
}

/// The files of `view` under `prefix` whose contents could not be parsed, with
/// those contents and the extractor that failed on them.
pub fn unparsed_files(
    conn: &Connection,
    org_id: &str,
    view: i64,
    prefix: &str,
) -> UaResult<HashMap<String, FileStat>> {
    stats(
        conn,
        "SELECT f.path, f.size, f.mtime_ns, f.ctime_ns, f.content_sha256, f.extractor_version, 0 \
         FROM code_view_unparsed f",
        (org_id, view, prefix),
    )
}

/// [`view_files`] with only what comparing them with the disk needs.
pub fn file_stats(
    conn: &Connection,
    org_id: &str,
    view: i64,
    prefix: &str,
) -> UaResult<HashMap<String, FileStat>> {
    stats(
        conn,
        "SELECT f.path, f.size, f.mtime_ns, f.ctime_ns, b.content_sha256, b.extractor_version, \
                b.partial \
         FROM code_view_files f JOIN code_blobs b ON b.org_id = f.org_id AND b.id = f.blob_id",
        (org_id, view, prefix),
    )
}

fn stats(
    conn: &Connection,
    select: &str,
    (org_id, view, prefix): (&str, i64, &str),
) -> UaResult<HashMap<String, FileStat>> {
    let mut stmt =
        conn.prepare(&format!("{select} WHERE f.org_id = ?1 AND f.view_id = ?2 AND {UNDER_PREFIX}"))?;
    let rows = stmt.query_map(params![org_id, view, prefix], |r| {
        let stat = FileStat {
            size: r.get(1)?,
            mtime_ns: r.get(2)?,
            ctime_ns: r.get(3)?,
            content_sha256: r.get(4)?,
            extractor_version: r.get(5)?,
            partial: r.get(6)?,
        };
        Ok((r.get(0)?, stat))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Workspace and root of every view an organization has.
pub fn view_roots(conn: &Connection, org_id: &str) -> UaResult<Vec<(String, String)>> {
    let mut stmt =
        conn.prepare("SELECT workspace, root FROM code_views WHERE org_id = ?1 ORDER BY workspace, root")?;
    let rows = stmt.query_map([org_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Record that the sync guard refused to refresh `view`, unless that is
/// recorded or the view changed since. Returns whether it wrote.
pub fn mark_refused(tx: &WriteTx<'_>, org_id: &str, view: &View) -> UaResult<bool> {
    crate::org::require_active_org(tx, org_id, "nothing was indexed")?;
    let n = tx.execute(
        "UPDATE code_views SET refresh_result = ?5 \
         WHERE org_id = ?1 AND id = ?2 AND revision = ?3 AND refreshed_at = ?4 AND refresh_result <> ?5",
        params![org_id, view.id, view.revision, view.refreshed_at, REFUSED],
    )?;
    Ok(n > 0)
}

/// Every blob of the organization that `extractor_version` wrote.
pub fn blob_keys(conn: &Connection, org_id: &str, extractor_version: i64) -> UaResult<HashSet<BlobKey>> {
    let mut stmt = conn.prepare(
        "SELECT repo, repo_path, language, content_sha256 FROM code_blobs \
         WHERE org_id = ?1 AND extractor_version = ?2",
    )?;
    let rows = stmt.query_map(params![org_id, extractor_version], |r| {
        Ok(BlobKey { repo: r.get(0)?, repo_path: r.get(1)?, language: r.get(2)?, content_sha256: r.get(3)? })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// What one refresh changes, and the state it was computed from.
#[derive(Debug, Clone)]
pub struct Refresh<'a> {
    pub org_id: &'a str,
    pub workspace: &'a str,
    /// Root of the view, created when it does not exist.
    pub root: &'a str,
    /// Id and revision the view had when the scan started, `None` for no view.
    pub expected: Option<(i64, i64)>,
    /// The scanned part of the view (workspace-relative).
    pub prefix: &'a str,
    pub shown_path: &'a str,
    pub extractor_version: i64,
    /// Files that are new, have other contents or another stat.
    pub files: &'a [ViewFile],
    /// Contents parsed by the scan. Every other blob in `files` is stored.
    pub parsed: &'a [ParsedBlob],
    /// Mapped files that no longer exist.
    pub removed: &'a [String],
    /// Files whose contents could not be parsed, where that is not recorded.
    pub unparsed: &'a [(String, FileStat)],
    /// Recorded files that parse now, or no longer exist.
    pub no_longer_unparsed: &'a [String],
    /// Views whose root no longer existed, as they were read then. One that
    /// changed since is kept.
    pub gone_views: &'a [View],
    pub refresh_result: &'a str,
    /// Override the sync guard and store parsed blobs again.
    pub force: bool,
    pub actor: &'a str,
    pub recorded_at: &'a str,
    pub thresholds: SyncGuardConfig,
}

/// What [`refresh`] did.
#[derive(Debug, Clone)]
pub struct RefreshOutcome {
    pub view: View,
    /// Files whose contents changed in the view, or were stored again.
    pub files_written: usize,
    /// Of those, files another view had already stored.
    pub files_shared: usize,
    pub files_removed: usize,
    pub views_dropped: usize,
    pub symbols: usize,
    pub references: usize,
    pub calls: usize,
    /// Written symbols by type (`class`, `function`, `method`).
    pub symbol_types: BTreeMap<String, usize>,
    pub decision: SyncGuardDecision,
}

impl RefreshOutcome {
    /// Any row an answer could read is different.
    pub fn changed(&self) -> bool {
        self.files_written + self.files_removed + self.views_dropped > 0
    }
}

type SymbolKey = (String, String, Option<String>);

fn symbol_keys(tx: &WriteTx<'_>, org_id: &str, blob: i64) -> UaResult<HashMap<SymbolKey, usize>> {
    let mut stmt = tx.prepare_cached(
        "SELECT symbol_type, symbol_name, parent_name FROM code_blob_symbols \
         WHERE org_id = ?1 AND blob_id = ?2",
    )?;
    let mut out = HashMap::new();
    for key in stmt.query_map(params![org_id, blob], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))? {
        *out.entry(key?).or_default() += 1;
    }
    Ok(out)
}

fn moved(what: &str) -> UaError {
    UaError::conflict_code(
        REASON_VIEW_MOVED,
        format!("the code index changed while files were read ({what}); nothing was modified, run it again"),
    )
}

fn blob_id(tx: &WriteTx<'_>, org_id: &str, key: &BlobKey, version: i64) -> UaResult<Option<i64>> {
    let mut stmt = tx.prepare_cached(
        "SELECT id FROM code_blobs WHERE org_id = ?1 AND repo = ?2 AND repo_path = ?3 AND language = ?4 \
         AND content_sha256 = ?5 AND extractor_version = ?6",
    )?;
    Ok(stmt
        .query_row(params![org_id, key.repo, key.repo_path, key.language, key.content_sha256, version], |r| {
            r.get(0)
        })
        .optional()?)
}

/// Store one parsed blob. An existing one is kept, or with `again` rewritten
/// in place so every view that maps it keeps its row.
fn store_blob(tx: &WriteTx<'_>, org_id: &str, version: i64, b: &ParsedBlob, again: bool) -> UaResult<()> {
    let existing = blob_id(tx, org_id, &b.key, version)?;
    if existing.is_some() && !again {
        return Ok(());
    }
    if let Some(id) = existing {
        for table in [
            "code_blob_symbols",
            "code_blob_refs",
            "code_blob_calls",
            "code_blob_imports",
            "code_blob_contracts",
        ] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE org_id = ?1 AND blob_id = ?2"),
                params![org_id, id],
            )?;
        }
    }
    let id: i64 = tx
        .prepare_cached(
            "INSERT INTO code_blobs (org_id, repo, repo_path, language, content_sha256, extractor_version,
             symbols_count, refs_count, calls_count, refs_truncated, calls_truncated,
             contracts_truncated, partial)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(org_id, repo, repo_path, language, content_sha256, extractor_version) DO UPDATE SET
                 symbols_count = excluded.symbols_count, refs_count = excluded.refs_count,
                 calls_count = excluded.calls_count, refs_truncated = excluded.refs_truncated,
                 calls_truncated = excluded.calls_truncated,
                 contracts_truncated = excluded.contracts_truncated,
                 partial = excluded.partial
             RETURNING id",
        )?
        .query_row(
            params![
                org_id,
                b.key.repo,
                b.key.repo_path,
                b.key.language,
                b.key.content_sha256,
                version,
                b.symbols.len() as i64,
                b.references.len() as i64,
                b.sites.len() as i64,
                b.refs_truncated,
                b.calls_truncated,
                b.contracts_truncated,
                b.partial,
            ],
            |r| r.get(0),
        )?;
    let mut stmt = tx.prepare_cached(
        "INSERT INTO code_blob_symbols (org_id, blob_id, symbol_name, qualified_name, symbol_type,
         symbol_kind, parent_name, signature, docstring, line_no)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    for s in &b.symbols {
        stmt.execute(params![
            org_id,
            id,
            s.symbol_name,
            s.qualified_name,
            s.symbol_type,
            s.symbol_kind,
            s.parent_name,
            s.signature,
            s.docstring,
            s.line_no,
        ])?;
    }
    let mut stmt = tx.prepare_cached(
        "INSERT INTO code_blob_refs (org_id, blob_id, symbol_name, occurrence, line_no, column_no)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for r in &b.references {
        stmt.execute(params![org_id, id, r.symbol_name, r.occurrence, r.line_no, r.column_no])?;
    }
    let mut stmt = tx.prepare_cached(
        "INSERT INTO code_blob_calls (org_id, blob_id, callee_name, form, style, qualifier, receiver_type,
         caller_name, caller_line, line_no, in_test)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    for s in &b.sites {
        stmt.execute(params![
            org_id,
            id,
            s.callee_name,
            s.form,
            s.style,
            s.qualifier,
            s.receiver_type,
            s.caller_name,
            s.caller_line,
            s.line_no,
            s.in_test,
        ])?;
    }
    let mut stmt = tx.prepare_cached(
        "INSERT INTO code_blob_imports (org_id, blob_id, local_name, module, name)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for i in &b.imports {
        stmt.execute(params![org_id, id, i.local_name, i.module, i.name])?;
    }
    let mut stmt = tx.prepare_cached(
        "INSERT INTO code_blob_contracts (org_id, blob_id, kind, role, method, key, partial, other_host,
         symbol_name, line_no, in_test)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    for c in &b.contracts {
        stmt.execute(params![
            org_id,
            id,
            c.kind,
            c.role,
            c.method,
            c.key,
            c.partial,
            c.other_host,
            c.symbol_name,
            c.line_no,
            c.in_test,
        ])?;
    }
    Ok(())
}

/// Delete those of `blobs` that no view maps any more; their rows cascade.
fn drop_unmapped(tx: &WriteTx<'_>, org_id: &str, blobs: &HashSet<i64>) -> UaResult<()> {
    let ids: Vec<i64> = blobs.iter().copied().collect();
    for chunk in ids.chunks(400) {
        let marks = std::iter::repeat_n("?", chunk.len()).collect::<Vec<_>>().join(",");
        let mut values = vec![Value::Text(org_id.to_string())];
        values.extend(chunk.iter().map(|id| Value::Integer(*id)));
        tx.execute(
            &format!(
                "DELETE FROM code_blobs WHERE org_id = ? AND id IN ({marks}) AND NOT EXISTS (\
                 SELECT 1 FROM code_view_files f WHERE f.org_id = code_blobs.org_id AND f.blob_id = code_blobs.id)"
            ),
            params_from_iter(values.iter()),
        )?;
    }
    Ok(())
}

/// Delete view `id` and add the blobs it mapped to `unmapped`. Returns how
/// many files it held.
fn unmap_view(tx: &WriteTx<'_>, org_id: &str, id: i64, unmapped: &mut HashSet<i64>) -> UaResult<usize> {
    let mut stmt =
        tx.prepare("DELETE FROM code_view_files WHERE org_id = ?1 AND view_id = ?2 RETURNING blob_id")?;
    let mut files = 0;
    for blob in stmt.query_map(params![org_id, id], |r| r.get(0))? {
        unmapped.insert(blob?);
        files += 1;
    }
    tx.execute("DELETE FROM code_views WHERE org_id = ?1 AND id = ?2", params![org_id, id])?;
    Ok(files)
}

/// Drop `view` of `workspace` and the contents only it held, and return how
/// many files it mapped. `None`, and nothing dropped, when it changed since it
/// was read.
pub fn drop_view(tx: &WriteTx<'_>, org_id: &str, workspace: &str, view: &View) -> UaResult<Option<usize>> {
    crate::org::require_active_org(tx, org_id, "nothing was dropped")?;
    if !views(tx, org_id, workspace)?.contains(view) {
        return Ok(None);
    }
    let mut unmapped = HashSet::new();
    let files = unmap_view(tx, org_id, view.id, &mut unmapped)?;
    drop_unmapped(tx, org_id, &unmapped)?;
    Ok(Some(files))
}

/// Bring one view up to date with a scan, inside `tx`.
///
/// Refuses with [`REASON_VIEW_MOVED`] when the view or a blob the scan relied
/// on changed since, and with `sync_failsafe_refused` when too many of the
/// symbols under `prefix` would leave the view. An error means the caller's
/// transaction must roll back: blobs may already have been stored.
pub fn refresh(tx: &mut WriteTx<'_>, p: &Refresh<'_>) -> UaResult<RefreshOutcome> {
    let org = p.org_id;
    crate::org::require_active_org(tx, org, "nothing was indexed")?;
    let current = views(tx, org, p.workspace)?.into_iter().find(|v| v.root == p.root);
    if current.as_ref().map(|v| (v.id, v.revision)) != p.expected {
        return Err(moved("the view was refreshed"));
    }
    let view_id: i64 = match &current {
        Some(v) => v.id,
        None => tx.query_row(
            "INSERT INTO code_views (org_id, workspace, root, refreshed_at, refresh_result)
             VALUES (?1, ?2, ?3, ?4, ?5) RETURNING id",
            params![org, p.workspace, p.root, p.recorded_at, p.refresh_result],
            |r| r.get(0),
        )?,
    };

    for b in p.parsed {
        store_blob(tx, org, p.extractor_version, b, p.force)?;
    }
    let parsed: HashSet<&BlobKey> = p.parsed.iter().map(|b| &b.key).collect();

    // Compare each file's old and new contents before anything is unmapped.
    let mapped = |tx: &WriteTx<'_>, path: &str| -> UaResult<Option<i64>> {
        Ok(tx
            .prepare_cached(
                "SELECT blob_id FROM code_view_files WHERE org_id = ?1 AND view_id = ?2 AND path = ?3",
            )?
            .query_row(params![org, view_id, path], |r| r.get(0))
            .optional()?)
    };
    let mut unmapped: HashSet<i64> = HashSet::new();
    let mut leaving = 0usize;
    let mut targets: Vec<(&ViewFile, i64, bool)> = Vec::with_capacity(p.files.len());
    for f in p.files {
        let new = blob_id(tx, org, &f.blob, p.extractor_version)?
            .ok_or_else(|| moved("contents another checkout held were removed"))?;
        let old = mapped(tx, &f.path)?;
        targets.push((f, new, old != Some(new)));
        if let Some(old) = old.filter(|old| *old != new) {
            let incoming = symbol_keys(tx, org, new)?;
            leaving += symbol_keys(tx, org, old)?
                .iter()
                .map(|(k, n)| n.saturating_sub(incoming.get(k).copied().unwrap_or(0)))
                .sum::<usize>();
            unmapped.insert(old);
        }
    }
    for path in p.removed {
        if let Some(old) = mapped(tx, path)? {
            leaving += symbol_keys(tx, org, old)?.values().sum::<usize>();
            unmapped.insert(old);
        }
    }

    let mut out = RefreshOutcome {
        view: View {
            id: view_id,
            root: p.root.to_string(),
            revision: current.as_ref().map_or(0, |v| v.revision),
            refreshed_at: p.recorded_at.to_string(),
            refresh_result: p.refresh_result.to_string(),
        },
        files_written: 0,
        files_shared: 0,
        files_removed: p.removed.len(),
        views_dropped: 0,
        symbols: 0,
        references: 0,
        calls: 0,
        symbol_types: BTreeMap::new(),
        decision: SyncGuardDecision::Allowed { current_count: 0, removed_count: 0, removed_share: 0.0 },
    };
    for (f, id, changed) in &targets {
        let stored_again = p.force && parsed.contains(&f.blob);
        if !changed && !stored_again {
            continue;
        }
        out.files_written += 1;
        out.files_shared += usize::from(!parsed.contains(&f.blob));
        let (symbols, references, calls): (i64, i64, i64) = tx
            .prepare_cached(
                "SELECT symbols_count, refs_count, calls_count FROM code_blobs WHERE org_id = ?1 AND id = ?2",
            )?
            .query_row(params![org, id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        out.symbols += symbols as usize;
        out.references += references as usize;
        out.calls += calls as usize;
        for ((kind, _, _), n) in symbol_keys(tx, org, *id)? {
            *out.symbol_types.entry(kind).or_default() += n;
        }
    }

    // The whole scanned scope is the denominator, not only the changed files.
    let current_count =
        crate::code_symbols::index_status(tx, org, view_id, p.prefix)?.symbols_indexed as usize;
    out.decision = enforce_in_tx(
        tx,
        &SyncReplaceCheck {
            org_id: org,
            source_kind: "code_symbols",
            source: &format!("{}:{}", p.workspace, p.shown_path),
            current_count,
            removed_count: leaving,
            incoming_count: out.symbols,
            force: p.force,
            actor: p.actor,
            recorded_at: p.recorded_at,
            thresholds: p.thresholds,
        },
    )?;

    let mut upsert = tx.prepare_cached(
        "INSERT INTO code_view_files (org_id, view_id, path, blob_id, size, mtime_ns, ctime_ns, indexed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(org_id, view_id, path) DO UPDATE SET
             indexed_at = CASE blob_id WHEN excluded.blob_id THEN indexed_at ELSE excluded.indexed_at END,
             blob_id = excluded.blob_id, size = excluded.size,
             mtime_ns = excluded.mtime_ns, ctime_ns = excluded.ctime_ns",
    )?;
    for (f, id, _) in &targets {
        upsert.execute(params![org, view_id, f.path, id, f.size, f.mtime_ns, f.ctime_ns, p.recorded_at])?;
    }
    drop(upsert);
    for path in p.removed {
        tx.prepare_cached("DELETE FROM code_view_files WHERE org_id = ?1 AND view_id = ?2 AND path = ?3")?
            .execute(params![org, view_id, path])?;
    }
    for path in p.no_longer_unparsed {
        tx.prepare_cached("DELETE FROM code_view_unparsed WHERE org_id = ?1 AND view_id = ?2 AND path = ?3")?
            .execute(params![org, view_id, path])?;
    }
    for (path, f) in p.unparsed {
        tx.prepare_cached(
            "INSERT OR REPLACE INTO code_view_unparsed (org_id, view_id, path, content_sha256,
             extractor_version, size, mtime_ns, ctime_ns) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?
        .execute(params![
            org,
            view_id,
            path,
            f.content_sha256,
            f.extractor_version,
            f.size,
            f.mtime_ns,
            f.ctime_ns
        ])?;
    }
    let now = views(tx, org, p.workspace)?;
    for id in p.gone_views.iter().filter(|v| now.contains(v)).map(|v| v.id) {
        out.views_dropped += 1;
        unmap_view(tx, org, id, &mut unmapped)?;
    }
    drop_unmapped(tx, org, &unmapped)?;

    if targets.iter().any(|(_, _, changed)| *changed) || !p.removed.is_empty() {
        out.view.revision += 1;
    }
    tx.execute(
        "UPDATE code_views SET revision = ?3, refreshed_at = ?4, refresh_result = ?5 \
         WHERE org_id = ?1 AND id = ?2",
        params![org, view_id, out.view.revision, p.recorded_at, p.refresh_result],
    )?;
    Ok(out)
}
