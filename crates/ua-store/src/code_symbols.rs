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

/// `code.v2.qualified_names`: adds `code_symbols.qualified_name`, indexes it,
/// and backfills old rows from parent and short name so an upgraded database
/// stays searchable before its next index. Idempotent so a crashed start can
/// re-run it.
pub const QUALIFIED_NAMES_PART: crate::Procedure = crate::Procedure {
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

/// Aggregate state of the qualified code index under one workspace prefix.
#[derive(Debug, Clone)]
pub struct CodeIndexStatus {
    pub files_indexed: i64,
    pub symbols_indexed: i64,
    pub references_indexed: i64,
    pub files_with_truncated_refs: i64,
    pub files_without_records: i64,
    pub latest_indexed_at: Option<String>,
}

/// One syntactic reference candidate row.
#[derive(Debug, Clone)]
pub struct CodeReferenceRow {
    pub file_path: String,
    pub language: String,
    pub name: String,
    pub occurrence: String,
    pub line_no: i64,
    pub column: i64,
}

/// Read the stored index status for `(org_id, workspace, prefix)`.
pub fn index_status(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    prefix: &str,
) -> UaResult<CodeIndexStatus> {
    let scope = " AND (?3 = '' OR file_path = ?3 OR substr(file_path, 1, length(?3) + 1) = ?3 || '/')";
    let file_sql = format!(
        "SELECT COUNT(*), COALESCE(SUM(refs_truncated), 0), MAX(indexed_at) \
         FROM code_symbol_files WHERE org_id = ?1 AND workspace = ?2{scope}"
    );
    let (files_indexed, files_with_truncated_refs, latest_indexed_at): (i64, i64, Option<String>) = conn
        .query_row(&file_sql, params![org_id, workspace, prefix], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    let symbols_sql =
        format!("SELECT COUNT(*) FROM code_symbols WHERE org_id = ?1 AND workspace = ?2{scope}");
    let symbols_indexed: i64 =
        conn.query_row(&symbols_sql, params![org_id, workspace, prefix], |r| r.get(0))?;
    let references_sql =
        format!("SELECT COUNT(*) FROM code_symbol_refs WHERE org_id = ?1 AND workspace = ?2{scope}");
    let references_indexed: i64 =
        conn.query_row(&references_sql, params![org_id, workspace, prefix], |r| r.get(0))?;
    let missing_sql = format!(
        "SELECT COUNT(*) FROM (\
           SELECT DISTINCT file_path FROM code_symbols WHERE org_id = ?1 AND workspace = ?2{scope} \
           EXCEPT \
           SELECT file_path FROM code_symbol_files WHERE org_id = ?1 AND workspace = ?2{scope}\
         )"
    );
    let files_without_records: i64 =
        conn.query_row(&missing_sql, params![org_id, workspace, prefix], |r| r.get(0))?;
    Ok(CodeIndexStatus {
        files_indexed,
        symbols_indexed,
        references_indexed,
        files_with_truncated_refs,
        files_without_records,
        latest_indexed_at,
    })
}

/// The first occurrence per file and occurrence kind for `symbol_name` under
/// the prefix, at most 100 rows, definitions before references.
pub fn reference_candidates(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    symbol_name: &str,
    prefix: &str,
) -> UaResult<Vec<CodeReferenceRow>> {
    let sql = "SELECT file_path, language, symbol_name, occurrence, line_no, column_no \
               FROM code_symbol_refs \
               WHERE org_id = ?1 AND workspace = ?2 AND symbol_name = ?3 \
               AND (?4 = '' OR file_path = ?4 OR substr(file_path, 1, length(?4) + 1) = ?4 || '/') \
               ORDER BY CASE occurrence WHEN 'definition' THEN 0 ELSE 1 END, file_path, line_no \
               LIMIT 100";
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![org_id, workspace, symbol_name, prefix], |r| {
        Ok(CodeReferenceRow {
            file_path: r.get(0)?,
            language: r.get(1)?,
            name: r.get(2)?,
            occurrence: r.get(3)?,
            line_no: r.get(4)?,
            column: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// How many stored occurrences `symbol_name` has under the prefix, by kind,
/// and whether the workspace declares the name anywhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CodeReferenceCounts {
    pub definitions: i64,
    pub references: i64,
    pub declared_in_workspace: bool,
}

/// Count what [`reference_candidates`] selects from, without its row limit.
pub fn reference_counts(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    symbol_name: &str,
    prefix: &str,
) -> UaResult<CodeReferenceCounts> {
    let (definitions, references) = conn.query_row(
        "SELECT COALESCE(SUM(occurrence = 'definition'), 0), COALESCE(SUM(occurrence = 'reference'), 0) \
         FROM code_symbol_refs \
         WHERE org_id = ?1 AND workspace = ?2 AND symbol_name = ?3 \
         AND (?4 = '' OR file_path = ?4 OR substr(file_path, 1, length(?4) + 1) = ?4 || '/')",
        params![org_id, workspace, symbol_name, prefix],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let declared_in_workspace = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM code_symbols \
         WHERE org_id = ?1 AND workspace = ?2 AND symbol_name = ?3)",
        params![org_id, workspace, symbol_name],
        |r| r.get(0),
    )?;
    Ok(CodeReferenceCounts { definitions, references, declared_in_workspace })
}

/// The size and content hash one file had when it was indexed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedContent {
    pub size: i64,
    pub sha256: String,
}

/// The size and content hash one file had when it was indexed, so a caller
/// can rule a file changed from its size alone and hash only on a size match.
pub fn indexed_content(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    file_path: &str,
) -> UaResult<Option<IndexedContent>> {
    Ok(conn
        .query_row(
            "SELECT size, content_sha256 FROM code_symbol_files \
             WHERE org_id = ?1 AND workspace = ?2 AND file_path = ?3",
            params![org_id, workspace, file_path],
            |r| Ok(IndexedContent { size: r.get(0)?, sha256: r.get(1)? }),
        )
        .optional()?)
}

/// Load the stored per-file records under `(org_id, workspace, prefix)`.
pub fn load_file_records(
    conn: &Connection,
    org_id: &str,
    workspace: &str,
    prefix: &str,
) -> UaResult<HashMap<String, StoredFile>> {
    let sql = "SELECT file_path, language, size, mtime_ns, content_sha256 \
               FROM code_symbol_files WHERE org_id = ?1 AND workspace = ?2 \
               AND (?3 = '' OR file_path = ?3 OR substr(file_path, 1, length(?3) + 1) = ?3 || '/')";
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(params![org_id, workspace, prefix])?;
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
    let sql = "SELECT DISTINCT file_path FROM (\
               SELECT file_path FROM code_symbols WHERE org_id = ?1 AND workspace = ?2 \
                 AND (?3 = '' OR file_path = ?3 OR substr(file_path, 1, length(?3) + 1) = ?3 || '/') \
               UNION ALL \
               SELECT file_path FROM code_symbol_refs WHERE org_id = ?1 AND workspace = ?2 \
                 AND (?3 = '' OR file_path = ?3 OR substr(file_path, 1, length(?3) + 1) = ?3 || '/') \
               UNION ALL \
               SELECT file_path FROM code_symbol_files WHERE org_id = ?1 AND workspace = ?2 \
                 AND (?3 = '' OR file_path = ?3 OR substr(file_path, 1, length(?3) + 1) = ?3 || '/'))";
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![org_id, workspace, prefix], |r| r.get::<_, String>(0))?;
    let mut out = HashSet::new();
    for path in rows {
        out.insert(path?);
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
/// 2. Counts live existing symbols in the indexed scope (the whole workspace or
///    prefix, not only the affected files) and computes how many distinct
///    existing symbol keys `(file_path, symbol_type, symbol_name, parent_name)`
///    in the affected files would be removed.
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
            current_count += 1;
            let file_path: String = r.get(0)?;
            if !affected_keys.contains(file_path.as_str()) {
                continue;
            }
            let key: SymbolKey = (file_path, r.get(1)?, r.get(2)?, r.get(3)?);
            *existing.entry(key).or_default() += 1;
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
