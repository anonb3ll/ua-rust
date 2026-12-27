//! Declarations and syntactic references of the code index, read through one
//! view (`docs/code-intelligence.md`, "Freshness and worktrees").
//!
//! Rows belong to file contents (`code_blobs`); [`crate::code_views`] maps the
//! files of a checkout to them and is the only writer. `view` is a
//! `code_views` id; 0 names no view, and every read of it is empty.

use rusqlite::{Connection, OptionalExtension, params};
use ua_core::UaResult;

/// `?3` is the path prefix of a query over `code_view_files f`.
pub(crate) const UNDER_PREFIX: &str =
    "(?3 = '' OR f.path = ?3 OR substr(f.path, 1, length(?3) + 1) = ?3 || '/')";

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

/// Aggregate state of one view of the code index under a path prefix.
#[derive(Debug, Clone)]
pub struct CodeIndexStatus {
    pub files_indexed: i64,
    pub symbols_indexed: i64,
    pub references_indexed: i64,
    pub files_with_truncated_refs: i64,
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

/// Read the stored index status of `view` under `prefix`.
pub fn index_status(conn: &Connection, org_id: &str, view: i64, prefix: &str) -> UaResult<CodeIndexStatus> {
    Ok(conn.query_row(
        &format!(
            "SELECT COUNT(*), COALESCE(SUM(b.symbols_count), 0), COALESCE(SUM(b.refs_count), 0), \
                    COALESCE(SUM(b.refs_truncated), 0), MAX(f.indexed_at) \
             FROM code_view_files f JOIN code_blobs b ON b.org_id = f.org_id AND b.id = f.blob_id \
             WHERE f.org_id = ?1 AND f.view_id = ?2 AND {UNDER_PREFIX}"
        ),
        params![org_id, view, prefix],
        |r| {
            Ok(CodeIndexStatus {
                files_indexed: r.get(0)?,
                symbols_indexed: r.get(1)?,
                references_indexed: r.get(2)?,
                files_with_truncated_refs: r.get(3)?,
                latest_indexed_at: r.get(4)?,
            })
        },
    )?)
}

/// The first occurrence per file and occurrence kind for `symbol_name` under
/// the prefix, at most 100 rows, definitions before references.
pub fn reference_candidates(
    conn: &Connection,
    org_id: &str,
    view: i64,
    symbol_name: &str,
    prefix: &str,
) -> UaResult<Vec<CodeReferenceRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT f.path, b.language, r.symbol_name, r.occurrence, r.line_no, r.column_no \
         FROM code_blob_refs r \
         JOIN code_view_files f ON f.org_id = r.org_id AND f.blob_id = r.blob_id AND f.view_id = ?2 \
         JOIN code_blobs b ON b.org_id = r.org_id AND b.id = r.blob_id \
         WHERE r.org_id = ?1 AND r.symbol_name = ?4 AND {UNDER_PREFIX} \
         ORDER BY CASE r.occurrence WHEN 'definition' THEN 0 ELSE 1 END, f.path, r.line_no \
         LIMIT 100"
    ))?;
    let rows = stmt.query_map(params![org_id, view, prefix, symbol_name], |r| {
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

/// The searchable text of one declaration of a view.
#[derive(Debug, Clone, Copy)]
pub struct SymbolText<'a> {
    pub file_path: &'a str,
    /// Names the declaration together with `file_path` ([`symbol`]).
    pub id: i64,
    pub name: &'a str,
    pub qualified_name: &'a str,
    pub signature: &'a str,
    pub docstring: &'a str,
    pub line_no: i64,
}

/// Hand `each` the text of every declaration of `view` under the prefix whose
/// names do not match the `LIKE` pattern `except` (escape character `\`).
pub fn symbol_texts(
    conn: &Connection,
    org_id: &str,
    view: i64,
    prefix: &str,
    except: &str,
    mut each: impl FnMut(SymbolText<'_>),
) -> UaResult<()> {
    let mut stmt = conn.prepare(&format!(
        "SELECT f.path, s.id, s.symbol_name, s.qualified_name, s.signature, s.docstring, s.line_no \
         FROM code_view_files f \
         JOIN code_blob_symbols s ON s.org_id = f.org_id AND s.blob_id = f.blob_id \
         WHERE f.org_id = ?1 AND f.view_id = ?2 AND {UNDER_PREFIX} \
         AND NOT (s.symbol_name LIKE ?4 ESCAPE '\\' OR s.qualified_name LIKE ?4 ESCAPE '\\')"
    ))?;
    let mut rows = stmt.query(params![org_id, view, prefix, except])?;
    while let Some(r) = rows.next()? {
        let text = |i: usize| -> rusqlite::Result<&str> { Ok(r.get_ref(i)?.as_str()?) };
        each(SymbolText {
            file_path: text(0)?,
            id: r.get(1)?,
            name: text(2)?,
            qualified_name: text(3)?,
            signature: text(4)?,
            docstring: text(5)?,
            line_no: r.get(6)?,
        });
    }
    Ok(())
}

/// One declaration of a view.
#[derive(Debug, Clone)]
pub struct IndexedSymbol {
    pub file_path: String,
    pub language: String,
    pub name: String,
    pub qualified_name: String,
    pub symbol_type: String,
    pub kind: String,
    pub parent: Option<String>,
    pub signature: String,
    pub docstring: String,
    pub line_no: i64,
}

/// The declaration `id` of the file `path` of `view`.
pub fn symbol(
    conn: &Connection,
    org_id: &str,
    view: i64,
    path: &str,
    id: i64,
) -> UaResult<Option<IndexedSymbol>> {
    let mut stmt = conn.prepare_cached(
        "SELECT f.path, b.language, s.symbol_name, s.qualified_name, s.symbol_type, s.symbol_kind, \
                s.parent_name, s.signature, s.docstring, s.line_no \
         FROM code_view_files f \
         JOIN code_blobs b ON b.org_id = f.org_id AND b.id = f.blob_id \
         JOIN code_blob_symbols s ON s.org_id = f.org_id AND s.blob_id = f.blob_id \
         WHERE f.org_id = ?1 AND f.view_id = ?2 AND f.path = ?3 AND s.id = ?4",
    )?;
    let row = stmt.query_row(params![org_id, view, path, id], |r| {
        Ok(IndexedSymbol {
            file_path: r.get(0)?,
            language: r.get(1)?,
            name: r.get(2)?,
            qualified_name: r.get(3)?,
            symbol_type: r.get(4)?,
            kind: r.get(5)?,
            parent: r.get(6)?,
            signature: r.get(7)?,
            docstring: r.get(8)?,
            line_no: r.get(9)?,
        })
    });
    Ok(row.optional()?)
}

/// How many stored occurrences `symbol_name` has under the prefix, by kind,
/// and whether the view declares the name anywhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CodeReferenceCounts {
    pub definitions: i64,
    pub references: i64,
    pub declared_in_view: bool,
}

/// Count what [`reference_candidates`] selects from, without its row limit.
pub fn reference_counts(
    conn: &Connection,
    org_id: &str,
    view: i64,
    symbol_name: &str,
    prefix: &str,
) -> UaResult<CodeReferenceCounts> {
    let (definitions, references) = conn.query_row(
        &format!(
            "SELECT COALESCE(SUM(r.occurrence = 'definition'), 0), \
                    COALESCE(SUM(r.occurrence = 'reference'), 0) \
             FROM code_blob_refs r \
             JOIN code_view_files f ON f.org_id = r.org_id AND f.blob_id = r.blob_id AND f.view_id = ?2 \
             WHERE r.org_id = ?1 AND r.symbol_name = ?4 AND {UNDER_PREFIX}"
        ),
        params![org_id, view, prefix, symbol_name],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let declared_in_view = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM code_blob_symbols s \
         JOIN code_view_files f ON f.org_id = s.org_id AND f.blob_id = s.blob_id AND f.view_id = ?2 \
         WHERE s.org_id = ?1 AND s.symbol_name = ?3)",
        params![org_id, view, symbol_name],
        |r| r.get(0),
    )?;
    Ok(CodeReferenceCounts { definitions, references, declared_in_view })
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
    view: i64,
    file_path: &str,
) -> UaResult<Option<IndexedContent>> {
    Ok(conn
        .query_row(
            "SELECT f.size, b.content_sha256 FROM code_view_files f \
             JOIN code_blobs b ON b.org_id = f.org_id AND b.id = f.blob_id \
             WHERE f.org_id = ?1 AND f.view_id = ?2 AND f.path = ?3",
            params![org_id, view, file_path],
            |r| Ok(IndexedContent { size: r.get(0)?, sha256: r.get(1)? }),
        )
        .optional()?)
}
