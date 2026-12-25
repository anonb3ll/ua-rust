//! Call sites and import names of the code index (`docs/code-intelligence.md`,
//! "Code graph").
//!
//! Rows are derived and file-local: a file's call sites and imports hang off
//! its `code_call_files` row and are replaced together. Nothing here says what
//! a call resolves to; callers resolve against the current declarations when
//! they ask, so no stored edge can go stale.

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, params};
use ua_core::UaResult;

use crate::WriteTx;

const UNDER_PREFIX: &str = "(?3 = '' OR file_path = ?3 OR substr(file_path, 1, length(?3) + 1) = ?3 || '/')";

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

/// Everything stored for one file.
#[derive(Debug, Clone)]
pub struct CallFile {
    pub file_path: String,
    pub language: String,
    pub content_sha256: String,
    pub extractor_version: i64,
    pub truncated: bool,
    pub sites: Vec<CallSiteRow>,
    pub imports: Vec<ImportRow>,
}

/// A stored call site with the file it is in.
#[derive(Debug, Clone)]
pub struct StoredCall {
    pub file_id: i64,
    pub file_path: String,
    pub language: String,
    pub site: CallSiteRow,
}

/// One declaration a call may mean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub id: i64,
    pub file_path: String,
    pub language: String,
    pub name: String,
    pub qualified_name: String,
    pub kind: String,
    pub parent: Option<String>,
    pub line_no: i64,
    /// The parent is a trait or an interface.
    pub abstract_parent: bool,
}

/// How completely call sites cover the indexed files of a workspace.
#[derive(Debug, Clone, Default)]
pub struct CallIndexStatus {
    pub files_indexed: i64,
    pub files_without_calls: i64,
    pub files_with_truncated_calls: i64,
    pub latest_indexed_at: Option<String>,
}

/// Replace the rows of `files` and delete those of `removed`, inside `tx`.
pub fn replace_files(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    workspace: &str,
    files: &[CallFile],
    removed: &[String],
) -> UaResult<usize> {
    let mut written = 0;
    for path in files.iter().map(|f| f.file_path.as_str()).chain(removed.iter().map(String::as_str)) {
        let id: Option<i64> = tx
            .query_row(
                "SELECT id FROM code_call_files WHERE org_id = ?1 AND workspace = ?2 AND file_path = ?3",
                params![org_id, workspace, path],
                |r| r.get(0),
            )
            .optional()?;
        let Some(id) = id else { continue };
        tx.execute("DELETE FROM code_call_sites WHERE org_id = ?1 AND file_id = ?2", params![org_id, id])?;
        tx.execute("DELETE FROM code_import_names WHERE org_id = ?1 AND file_id = ?2", params![org_id, id])?;
        tx.execute("DELETE FROM code_call_files WHERE org_id = ?1 AND id = ?2", params![org_id, id])?;
    }
    let mut site_stmt = tx.prepare(
        "INSERT INTO code_call_sites (org_id, file_id, callee_name, form, style, qualifier, receiver_type,
         caller_name, caller_line, line_no, in_test)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    let mut import_stmt = tx.prepare(
        "INSERT INTO code_import_names (org_id, file_id, local_name, module, name)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for f in files {
        let id: i64 = tx.query_row(
            "INSERT INTO code_call_files (org_id, workspace, file_path, language, content_sha256,
             extractor_version, calls_truncated) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) RETURNING id",
            params![
                org_id,
                workspace,
                f.file_path,
                f.language,
                f.content_sha256,
                f.extractor_version,
                f.truncated
            ],
            |r| r.get(0),
        )?;
        for s in &f.sites {
            site_stmt.execute(params![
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
            written += 1;
        }
        for i in &f.imports {
            import_stmt.execute(params![org_id, id, i.local_name, i.module, i.name])?;
        }
    }
    Ok(written)
}

/// Path to content hash of the files whose call sites `extractor_version` wrote.
pub fn current_files(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    prefix: &str,
    extractor_version: i64,
) -> UaResult<HashMap<String, String>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT file_path, content_sha256 FROM code_call_files \
         WHERE org_id = ?1 AND workspace = ?2 AND {UNDER_PREFIX} AND extractor_version = ?4"
    ))?;
    let rows = stmt
        .query_map(params![org_id, workspace, prefix, extractor_version], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Coverage of the whole workspace: a caller may be in any file of it.
pub fn call_index_status(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    extractor_version: i64,
) -> UaResult<CallIndexStatus> {
    Ok(conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(c.id IS NULL), 0), COALESCE(SUM(c.calls_truncated), 0), \
                MAX(f.indexed_at) \
         FROM code_symbol_files f \
         LEFT JOIN code_call_files c ON c.org_id = f.org_id AND c.workspace = f.workspace \
              AND c.file_path = f.file_path AND c.content_sha256 = f.content_sha256 \
              AND c.extractor_version = ?3 \
         WHERE f.org_id = ?1 AND f.workspace = ?2",
        params![org_id, workspace, extractor_version],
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

const CALL_COLUMNS: &str = "SELECT s.file_id, f.file_path, f.language, s.callee_name, s.form, s.style, \
     s.qualifier, s.receiver_type, s.caller_name, s.caller_line, s.line_no, s.in_test \
     FROM code_call_sites s JOIN code_call_files f ON f.id = s.file_id AND f.org_id = s.org_id";

fn stored_call(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredCall> {
    Ok(StoredCall {
        file_id: r.get(0)?,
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
    workspace: &str,
    callee: &str,
    limit: usize,
) -> UaResult<Vec<StoredCall>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{CALL_COLUMNS} WHERE s.org_id = ?1 AND f.workspace = ?2 AND s.callee_name = ?3 \
         ORDER BY f.file_path, s.line_no, s.id LIMIT ?4"
    ))?;
    let rows = stmt.query_map(params![org_id, workspace, callee, limit as i64], stored_call)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Call sites inside the declaration at `line` of `file_path`.
pub fn calls_inside(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    file_path: &str,
    line: i64,
) -> UaResult<Vec<StoredCall>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{CALL_COLUMNS} WHERE s.org_id = ?1 AND f.workspace = ?2 AND f.file_path = ?3 \
         AND s.caller_line = ?4 ORDER BY s.line_no, s.id"
    ))?;
    let rows = stmt.query_map(params![org_id, workspace, file_path, line], stored_call)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Bare calls of `callee` in one file.
pub fn bare_calls_in_file(
    conn: &Connection,
    org_id: &str,
    file_id: i64,
    callee: &str,
) -> UaResult<Vec<StoredCall>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{CALL_COLUMNS} WHERE s.org_id = ?1 AND s.file_id = ?2 AND +s.callee_name = ?3 \
         AND s.style = 'bare' ORDER BY s.line_no, s.id"
    ))?;
    let rows = stmt.query_map(params![org_id, file_id, callee], stored_call)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The imports of one file.
pub fn imports_of(conn: &Connection, org_id: &str, file_id: i64) -> UaResult<Vec<ImportRow>> {
    let mut stmt = conn.prepare_cached(
        "SELECT local_name, module, name FROM code_import_names WHERE org_id = ?1 AND file_id = ?2",
    )?;
    let rows = stmt.query_map(params![org_id, file_id], |r| {
        Ok(ImportRow { local_name: r.get(0)?, module: r.get(1)?, name: r.get(2)? })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// `(file id, local name)` of every import that renames `name`.
pub fn renamed_imports(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    name: &str,
) -> UaResult<Vec<(i64, String)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT i.file_id, i.local_name FROM code_import_names i \
         JOIN code_call_files f ON f.id = i.file_id AND f.org_id = i.org_id \
         WHERE i.org_id = ?1 AND f.workspace = ?2 AND i.name = ?3 AND i.local_name != i.name \
         ORDER BY i.file_id, i.local_name",
    )?;
    let rows = stmt.query_map(params![org_id, workspace, name], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

const DECLARATION_COLUMNS: &str = "SELECT s.id, s.file_path, s.language, s.symbol_name, s.qualified_name, \
     s.symbol_kind, s.parent_name, s.line_no, \
     EXISTS(SELECT 1 FROM code_symbols p WHERE p.org_id = s.org_id AND p.workspace = s.workspace \
            AND p.file_path = s.file_path AND p.symbol_name = s.parent_name \
            AND p.symbol_kind IN ('trait', 'interface')) \
     FROM code_symbols s";

fn declaration(r: &rusqlite::Row<'_>) -> rusqlite::Result<Declaration> {
    Ok(Declaration {
        id: r.get(0)?,
        file_path: r.get(1)?,
        language: r.get(2)?,
        name: r.get(3)?,
        qualified_name: r.get(4)?,
        kind: r.get(5)?,
        parent: r.get(6)?,
        line_no: r.get(7)?,
        abstract_parent: r.get(8)?,
    })
}

/// Every declaration with this short name.
pub fn declarations_named(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    name: &str,
) -> UaResult<Vec<Declaration>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{DECLARATION_COLUMNS} WHERE s.org_id = ?1 AND s.workspace = ?2 AND s.symbol_name = ?3 \
         ORDER BY s.file_path, s.line_no"
    ))?;
    let rows = stmt.query_map(params![org_id, workspace, name], declaration)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The declaration a call site names as its caller.
pub fn declaration_at(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    file_path: &str,
    line: i64,
    qualified_name: &str,
) -> UaResult<Option<Declaration>> {
    let mut stmt = conn.prepare_cached(&format!(
        "{DECLARATION_COLUMNS} WHERE s.org_id = ?1 AND s.workspace = ?2 AND s.file_path = ?3 \
         AND s.line_no = ?4 AND s.qualified_name = ?5 LIMIT 1"
    ))?;
    Ok(stmt.query_row(params![org_id, workspace, file_path, line, qualified_name], declaration).optional()?)
}
