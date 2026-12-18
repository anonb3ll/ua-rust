//! Scoped code-index writes guarded by [`crate::sync_guard`] (task #3119).
//!
//! The index is stored per file: `code_symbols` holds declarations,
//! `code_symbol_refs` holds bounded syntactic reference candidates, and
//! `code_symbol_files` remembers what each file contributed and the hash that
//! was parsed. [`replace_scoped`] replaces only changed or removed files and
//! runs the sync guard against the rows it would remove.

use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value};
use ua_core::{SyncGuardConfig, UaError, UaResult};

use crate::WriteTx;
use crate::sync_guard::{SyncGuardDecision, SyncReplaceCheck, enforce_in_tx};

/// One parsed symbol row ready to store in `code_symbols`.
#[derive(Debug, Clone)]
pub struct SymbolRow {
    pub file_path: String,
    pub language: String,
    pub symbol_name: String,
    pub qualified_name: String,
    pub symbol_type: String,
    pub symbol_kind: String,
    pub parent_name: Option<String>,
    pub signature: String,
    pub docstring: String,
    pub line_no: i64,
}

/// One syntactic name occurrence stored in `code_symbol_refs`.
#[derive(Debug, Clone)]
pub struct ReferenceRow {
    pub file_path: String,
    pub language: String,
    pub symbol_name: String,
    /// `definition` or `reference`.
    pub occurrence: String,
    pub line_no: i64,
    pub column_no: i64,
}

/// The per-file record stored in `code_symbol_files`.
#[derive(Debug, Clone)]
pub struct FileRow {
    pub file_path: String,
    pub language: String,
    pub size: i64,
    pub mtime_ns: i64,
    pub content_sha256: String,
    pub symbols_count: usize,
    pub references_count: usize,
    pub refs_truncated: bool,
    pub indexed_at: String,
}

/// Everything stored for one changed file.
#[derive(Debug, Clone)]
pub struct IndexedFile {
    pub file: FileRow,
    pub symbols: Vec<SymbolRow>,
    pub references: Vec<ReferenceRow>,
}

/// A file record loaded before a scan, for the unchanged-file fast path.
#[derive(Debug, Clone)]
pub struct StoredFile {
    pub file_path: String,
    pub language: String,
    pub size: i64,
    pub mtime_ns: i64,
    pub content_sha256: String,
}

/// Parameters for [`replace_scoped`].
#[derive(Debug, Clone)]
pub struct ReplaceSymbolsParams<'a> {
    pub org_id: &'a str,
    pub workspace: &'a str,
    pub prefix: &'a str,
    pub shown_path: &'a str,
    pub force: bool,
    pub actor: &'a str,
    pub recorded_at: &'a str,
    pub thresholds: SyncGuardConfig,
}

/// Result of [`replace_scoped`].
#[derive(Debug, Clone)]
pub struct ReplaceSymbolsOutcome {
    pub written: usize,
    pub references_written: usize,
    pub files_written: usize,
    pub files_removed: usize,
    pub decision: SyncGuardDecision,
}

type SymbolKey = (String, String, String, Option<String>);

fn scope_predicate(prefix_col: &str, prefix: &str) -> String {
    if prefix.is_empty() {
        String::new()
    } else {
        format!(" AND ({prefix_col} = ?3 OR substr({prefix_col}, 1, length(?3) + 1) = ?3 || '/')")
    }
}

/// Load the stored per-file records under `(org_id, workspace, prefix)`.
pub fn load_file_records(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    prefix: &str,
) -> UaResult<HashMap<String, StoredFile>> {
    let pred = scope_predicate("file_path", prefix);
    let sql = format!(
        "SELECT file_path, language, size, mtime_ns, content_sha256
         FROM code_symbol_files
         WHERE org_id = ?1 AND workspace = ?2{pred}"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = if prefix.is_empty() {
        stmt.query(params![org_id, workspace])?
    } else {
        stmt.query(params![org_id, workspace, prefix])?
    };
    let mut out = HashMap::new();
    while let Some(r) = rows.next()? {
        let rec = StoredFile {
            file_path: r.get(0)?,
            language: r.get(1)?,
            size: r.get(2)?,
            mtime_ns: r.get(3)?,
            content_sha256: r.get(4)?,
        };
        out.insert(rec.file_path.clone(), rec);
    }
    Ok(out)
}

/// Every file path that has stored symbols, references or a file record under
/// the scope. Used to find files that disappeared, including rows written
/// before file records existed.
pub fn load_known_code_files(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    prefix: &str,
) -> UaResult<HashSet<String>> {
    let pred = scope_predicate("file_path", prefix);
    let mut out = HashSet::new();
    for table in ["code_symbols", "code_symbol_refs", "code_symbol_files"] {
        let sql =
            format!("SELECT DISTINCT file_path FROM {table} WHERE org_id = ?1 AND workspace = ?2{pred}");
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = if prefix.is_empty() {
            stmt.query(params![org_id, workspace])?
        } else {
            stmt.query(params![org_id, workspace, prefix])?
        };
        while let Some(r) = rows.next()? {
            let path: String = r.get(0)?;
            out.insert(path);
        }
    }
    Ok(out)
}

fn delete_for_files(
    tx: &mut WriteTx<'_>,
    table: &str,
    org_id: &str,
    workspace: &str,
    files: &[String],
) -> UaResult<()> {
    for chunk in files.chunks(400) {
        let placeholders = std::iter::repeat_n("?", chunk.len()).collect::<Vec<_>>().join(",");
        let sql = format!(
            "DELETE FROM {table} WHERE org_id = ? AND workspace = ? AND file_path IN ({placeholders})"
        );
        let mut values: Vec<Value> =
            vec![Value::Text(org_id.to_string()), Value::Text(workspace.to_string())];
        values.extend(chunk.iter().map(|f| Value::Text(f.clone())));
        tx.execute(&sql, params_from_iter(values.iter()))?;
    }
    Ok(())
}

/// Replace the stored index of changed files and remove the files that no
/// longer exist, inside `tx`.
///
/// Before any delete or insert runs:
/// 1. Refuses an unknown organization (`orgs` check) with no mutation.
/// 2. Counts live existing symbols in the affected files and computes how many
///    distinct existing symbol keys `(file_path, symbol_type, symbol_name,
///    parent_name)` would be removed.
/// 3. Runs [`crate::sync_guard::enforce_in_tx`] inside `tx`; a refusal returns
///    `sync_failsafe_refused` leaving existing rows untouched.
///
/// Unchanged files are not passed at all and are never touched.
pub fn replace_scoped(
    tx: &mut WriteTx<'_>,
    p: &ReplaceSymbolsParams<'_>,
    files: &[IndexedFile],
    removed_files: &[String],
) -> UaResult<ReplaceSymbolsOutcome> {
    let known =
        tx.query_row("SELECT 1 FROM orgs WHERE id = ?1", [p.org_id], |_| Ok(())).optional()?.is_some();
    if !known {
        return Err(UaError::invalid(format!("unknown organization {:?}; nothing was indexed", p.org_id)));
    }

    let mut affected: Vec<String> = files.iter().map(|f| f.file.file_path.clone()).collect();
    affected.extend(removed_files.iter().cloned());
    affected.sort();
    affected.dedup();
    let affected_keys: HashSet<&str> = affected.iter().map(String::as_str).collect();

    let mut existing: HashMap<SymbolKey, usize> = HashMap::new();
    let mut current_count: usize = 0;
    if !affected_keys.is_empty() {
        let pred = scope_predicate("file_path", p.prefix);
        let sql = format!(
            "SELECT file_path, symbol_type, symbol_name, parent_name
             FROM code_symbols
             WHERE org_id = ?1 AND workspace = ?2{pred}"
        );
        let mut stmt = tx.prepare(&sql)?;
        let mut rows = if p.prefix.is_empty() {
            stmt.query(params![p.org_id, p.workspace])?
        } else {
            stmt.query(params![p.org_id, p.workspace, p.prefix])?
        };
        while let Some(r) = rows.next()? {
            let file_path: String = r.get(0)?;
            if !affected_keys.contains(file_path.as_str()) {
                continue;
            }
            let key: SymbolKey = (file_path, r.get(1)?, r.get(2)?, r.get(3)?);
            *existing.entry(key).or_default() += 1;
            current_count += 1;
        }
    }

    let mut incoming: HashMap<SymbolKey, usize> = HashMap::new();
    for file in files {
        for row in &file.symbols {
            let key: SymbolKey = (
                row.file_path.clone(),
                row.symbol_type.clone(),
                row.symbol_name.clone(),
                row.parent_name.clone(),
            );
            *incoming.entry(key).or_default() += 1;
        }
    }
    let removed_count: usize =
        existing.iter().map(|(k, &prev)| prev.saturating_sub(incoming.get(k).copied().unwrap_or(0))).sum();
    let incoming_count: usize = files.iter().map(|f| f.symbols.len()).sum();

    let source = format!("{}:{}", p.workspace, p.shown_path);
    let decision = enforce_in_tx(
        tx,
        &SyncReplaceCheck {
            org_id: p.org_id,
            source_kind: "code_symbols",
            source: &source,
            current_count,
            removed_count,
            incoming_count,
            force: p.force,
            actor: p.actor,
            recorded_at: p.recorded_at,
            thresholds: p.thresholds,
        },
    )?;

    if !affected.is_empty() {
        delete_for_files(tx, "code_symbols", p.org_id, p.workspace, &affected)?;
        delete_for_files(tx, "code_symbol_refs", p.org_id, p.workspace, &affected)?;
    }
    if !removed_files.is_empty() {
        delete_for_files(tx, "code_symbol_files", p.org_id, p.workspace, removed_files)?;
    }

    let mut sym_stmt = tx.prepare(
        "INSERT INTO code_symbols (org_id, workspace, file_path, language, symbol_name, qualified_name,
         symbol_type, symbol_kind, parent_name, signature, docstring, line_no)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;
    let mut ref_stmt = tx.prepare(
        "INSERT INTO code_symbol_refs (org_id, workspace, file_path, language, symbol_name,
         occurrence, line_no, column_no)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    let mut file_stmt = tx.prepare(
        "INSERT INTO code_symbol_files (org_id, workspace, file_path, language, size, mtime_ns,
         content_sha256, symbols_count, refs_count, refs_truncated, indexed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(org_id, workspace, file_path) DO UPDATE SET
             language = excluded.language,
             size = excluded.size,
             mtime_ns = excluded.mtime_ns,
             content_sha256 = excluded.content_sha256,
             symbols_count = excluded.symbols_count,
             refs_count = excluded.refs_count,
             refs_truncated = excluded.refs_truncated,
             indexed_at = excluded.indexed_at",
    )?;

    let mut written = 0;
    let mut references_written = 0;
    for file in files {
        for s in &file.symbols {
            sym_stmt.execute(params![
                p.org_id,
                p.workspace,
                s.file_path,
                s.language,
                s.symbol_name,
                s.qualified_name,
                s.symbol_type,
                s.symbol_kind,
                s.parent_name,
                s.signature,
                s.docstring,
                s.line_no,
            ])?;
            written += 1;
        }
        for r in &file.references {
            ref_stmt.execute(params![
                p.org_id,
                p.workspace,
                r.file_path,
                r.language,
                r.symbol_name,
                r.occurrence,
                r.line_no,
                r.column_no,
            ])?;
            references_written += 1;
        }
        file_stmt.execute(params![
            p.org_id,
            p.workspace,
            file.file.file_path,
            file.file.language,
            file.file.size,
            file.file.mtime_ns,
            file.file.content_sha256,
            file.file.symbols_count as i64,
            file.file.references_count as i64,
            i64::from(file.file.refs_truncated),
            file.file.indexed_at,
        ])?;
    }

    Ok(ReplaceSymbolsOutcome {
        written,
        references_written,
        files_written: files.len(),
        files_removed: removed_files.len(),
        decision,
    })
}
