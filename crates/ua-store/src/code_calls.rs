//! Call sites and import names of the code index (`docs/code-intelligence.md`,
//! "Code graph").
//!
//! Rows are derived and file-local: call sites and imports hang off the
//! `code_blobs` row of one file's contents, and a view says which files have
//! those contents. Nothing here says what a call resolves to; callers resolve
//! against the current declarations when they ask, so no stored edge can go
//! stale. `view` is a `code_views` id; 0 names no view.

use rusqlite::{Connection, OptionalExtension, params};
use ua_core::UaResult;

/// One call, or one function passed as a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSiteRow {
    pub callee_name: String,
    /// `call`, `new`, `macro` or `value` (passed, not called).
    pub form: String,
    /// `bare`, `path` (`a::b`) or `member` (`a.b`).
    pub style: String,
    /// The path or receiver as written, when it is a plain chain of names.
    pub qualifier: Option<String>,
    /// The receiver's type, when the file states it.
    pub receiver_type: Option<String>,
    /// Qualified name of the enclosing indexed declaration.
    pub caller_name: Option<String>,
    pub caller_line: Option<i64>,
    pub line_no: i64,
    pub in_test: bool,
}

/// One imported name: `use module::name as local`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRow {
    /// `*` for a glob import.
    pub local_name: String,
    pub module: String,
    pub name: String,
}

/// A stored call site with the file it is in.
#[derive(Debug, Clone)]
pub struct StoredCall {
    /// Tells two calls on one line apart. Files with equal contents share it.
    pub id: i64,
    pub blob_id: i64,
    pub file_path: String,
    pub language: String,
    pub site: CallSiteRow,
}

/// One declaration a call may mean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub id: i64,
    pub file_path: String,
    /// The path below its repository's root.
    pub repo_path: String,
    pub language: String,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub parent: Option<String>,
    pub line_no: i64,
    /// The parent is a trait or an interface.
    pub abstract_parent: bool,
}

/// How completely call sites cover the indexed files of a view.
#[derive(Debug, Clone, Default)]
pub struct CallIndexStatus {
    pub files_indexed: i64,
    pub files_without_calls: i64,
    pub files_with_truncated_calls: i64,
    pub latest_indexed_at: Option<String>,
}

/// Coverage of the whole view: a caller may be in any file of it.
pub fn call_index_status(
    conn: &Connection,
    org_id: &str,
    view: i64,
    extractor_version: i64,
) -> UaResult<CallIndexStatus> {
    Ok(conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(b.extractor_version != ?3), 0), \
                COALESCE(SUM(b.calls_truncated), 0), MAX(f.indexed_at) \
         FROM code_view_files f JOIN code_blobs b ON b.org_id = f.org_id AND b.id = f.blob_id \
         WHERE f.org_id = ?1 AND f.view_id = ?2",
        params![org_id, view, extractor_version],
        |r| {
            Ok(CallIndexStatus {
                files_indexed: r.get(0)?,
                files_without_calls: r.get(1)?,
                files_with_truncated_calls: r.get(2)?,
                latest_indexed_at: r.get(3)?,
            })
        },
    )?)
}

const CALL_COLUMNS: &str = "SELECT s.blob_id, f.path, b.language, s.callee_name, s.form, s.style, \
     s.qualifier, s.receiver_type, s.caller_name, s.caller_line, s.line_no, s.in_test, s.id \
     FROM code_blob_calls s \
     JOIN code_view_files f ON f.org_id = s.org_id AND f.blob_id = s.blob_id AND f.view_id = ?2 \
     JOIN code_blobs b ON b.org_id = s.org_id AND b.id = s.blob_id";

fn stored_call(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredCall> {
    Ok(StoredCall {
        id: r.get(12)?,
        blob_id: r.get(0)?,
        file_path: r.get(1)?,
        language: r.get(2)?,
        site: CallSiteRow {
            callee_name: r.get(3)?,
            form: r.get(4)?,
            style: r.get(5)?,
            qualifier: r.get(6)?,
            receiver_type: r.get(7)?,
            caller_name: r.get(8)?,
            caller_line: r.get(9)?,
            line_no: r.get(10)?,
            in_test: r.get(11)?,
        },
    })
}

/// Call sites that name `callee`, in file and line order, at most `limit`.
pub fn calls_naming(
    conn: &Connection,
    org_id: &str,
    view: i64,
    callee: &str,
    limit: usize,
) -> UaResult<Vec<StoredCall>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{CALL_COLUMNS} WHERE s.org_id = ?1 AND s.callee_name = ?3 \
         ORDER BY f.path, s.line_no, s.id LIMIT ?4"
    ))?;
    let rows = stmt.query_map(params![org_id, view, callee, limit as i64], stored_call)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Call sites inside the declaration at `line` of `file_path`.
pub fn calls_inside(
    conn: &Connection,
    org_id: &str,
    view: i64,
    file_path: &str,
    line: i64,
) -> UaResult<Vec<StoredCall>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{CALL_COLUMNS} WHERE s.org_id = ?1 AND f.path = ?3 \
         AND s.caller_line = ?4 ORDER BY s.line_no, s.id"
    ))?;
    let rows = stmt.query_map(params![org_id, view, file_path, line], stored_call)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Bare calls of `callee` in the files of `view` with these contents.
pub fn bare_calls_in_file(
    conn: &Connection,
    org_id: &str,
    view: i64,
    blob_id: i64,
    callee: &str,
) -> UaResult<Vec<StoredCall>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{CALL_COLUMNS} WHERE s.org_id = ?1 AND s.blob_id = ?3 AND +s.callee_name = ?4 \
         AND s.style = 'bare' ORDER BY f.path, s.line_no, s.id"
    ))?;
    let rows = stmt.query_map(params![org_id, view, blob_id, callee], stored_call)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The imports of one file's contents.
pub fn imports_of(conn: &Connection, org_id: &str, blob_id: i64) -> UaResult<Vec<ImportRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT local_name, module, name FROM code_blob_imports WHERE org_id = ?1 AND blob_id = ?2",
    )?;
    let rows = stmt.query_map(params![org_id, blob_id], |r| {
        Ok(ImportRow { local_name: r.get(0)?, module: r.get(1)?, name: r.get(2)? })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// `(blob id, local name)` of every import that renames `name`.
pub fn renamed_imports(
    conn: &Connection,
    org_id: &str,
    view: i64,
    name: &str,
) -> UaResult<Vec<(i64, String)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT i.blob_id, i.local_name FROM code_blob_imports i \
         JOIN code_view_files f ON f.org_id = i.org_id AND f.blob_id = i.blob_id AND f.view_id = ?2 \
         WHERE i.org_id = ?1 AND i.name = ?3 AND i.local_name != i.name \
         ORDER BY i.blob_id, i.local_name",
    )?;
    let rows = stmt.query_map(params![org_id, view, name], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

const DECLARATION_COLUMNS: &str = "SELECT s.id, f.path, b.repo_path, b.language, s.symbol_name, \
     s.qualified_name, s.symbol_kind, s.parent_name, s.line_no, \
     EXISTS(SELECT 1 FROM code_blob_symbols p WHERE p.org_id = s.org_id AND p.blob_id = s.blob_id \
            AND p.symbol_name = s.parent_name AND p.symbol_kind IN ('trait', 'interface')) \
     FROM code_blob_symbols s \
     JOIN code_view_files f ON f.org_id = s.org_id AND f.blob_id = s.blob_id AND f.view_id = ?2 \
     JOIN code_blobs b ON b.org_id = s.org_id AND b.id = s.blob_id";

fn declaration(r: &rusqlite::Row<'_>) -> rusqlite::Result<Declaration> {
    Ok(Declaration {
        id: r.get(0)?,
        file_path: r.get(1)?,
        repo_path: r.get(2)?,
        language: r.get(3)?,
        name: r.get(4)?,
        qualified_name: r.get(5)?,
        kind: r.get(6)?,
        parent: r.get(7)?,
        line_no: r.get(8)?,
        abstract_parent: r.get(9)?,
    })
}

/// Every declaration with this short name.
pub fn declarations_named(
    conn: &Connection,
    org_id: &str,
    view: i64,
    name: &str,
) -> UaResult<Vec<Declaration>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{DECLARATION_COLUMNS} WHERE s.org_id = ?1 AND s.symbol_name = ?3 \
         ORDER BY f.path, s.line_no"
    ))?;
    let rows = stmt.query_map(params![org_id, view, name], declaration)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Every declaration of the file at `file_path`, in line order.
pub fn declarations_in(
    conn: &Connection,
    org_id: &str,
    view: i64,
    file_path: &str,
) -> UaResult<Vec<Declaration>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{DECLARATION_COLUMNS} WHERE s.org_id = ?1 AND f.path = ?3 ORDER BY s.line_no, s.id"
    ))?;
    let rows = stmt.query_map(params![org_id, view, file_path], declaration)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The declaration a call site names as its caller.
pub fn declaration_at(
    conn: &Connection,
    org_id: &str,
    view: i64,
    file_path: &str,
    line: i64,
    qualified_name: &str,
) -> UaResult<Option<Declaration>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{DECLARATION_COLUMNS} WHERE s.org_id = ?1 AND f.path = ?3 \
         AND s.line_no = ?4 AND s.qualified_name = ?5 LIMIT 1"
    ))?;
    Ok(stmt.query_row(params![org_id, view, file_path, line, qualified_name], declaration).optional()?)
}
