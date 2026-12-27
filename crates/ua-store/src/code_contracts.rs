//! Routes and environment names of the code index (`docs/code-intelligence.md`,
//! "Contracts between repositories").
//!
//! One row is one place in a file that serves a route, calls one, or reads or
//! sets an environment name. Rows hang off the `code_blobs` row of the file's
//! contents, like call sites. Who fits whom is decided when a question is
//! asked, so no stored match can go stale. A host, a query and the value of an
//! environment name are never in a row.

use rusqlite::{Connection, params};
use ua_core::UaResult;

use crate::Procedure;
use crate::code_symbols::UNDER_PREFIX;

/// `code.v6.contracts`: the rows, and on each blob whether some were left out.
pub const SCHEMA: Procedure =
    Procedure { name: "code.v6.contracts", version: 1, standalone: false, run: contracts, args: &[] };

/// `organization.v1.tools.code_v6`: the generated tenant triggers of
/// [`SCHEMA`]'s table. Applied after `code.v6.contracts`.
pub const TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.tools.code_v6", &["code_blob_contracts"]);

const TABLE: &str = "CREATE TABLE IF NOT EXISTS code_blob_contracts (
    id INTEGER PRIMARY KEY,
    org_id TEXT NOT NULL,
    blob_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('route', 'env')),
    role TEXT NOT NULL CHECK (role IN ('provides', 'uses')),
    method TEXT,
    key TEXT NOT NULL,
    partial INTEGER NOT NULL DEFAULT 0,
    other_host INTEGER NOT NULL DEFAULT 0,
    symbol_name TEXT,
    line_no INTEGER NOT NULL,
    in_test INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (org_id, blob_id) REFERENCES code_blobs(org_id, id) ON DELETE CASCADE
)";
const INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_code_blob_contracts_blob \
     ON code_blob_contracts(org_id, blob_id, kind)";
const COLUMN: &str = "ALTER TABLE code_blobs ADD COLUMN contracts_truncated INTEGER NOT NULL DEFAULT 0";

fn contracts(conn: &Connection, _args: &'static [&'static str]) -> anyhow::Result<String> {
    // Adding a column is not idempotent, and a crashed start runs this again.
    let has_column: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('code_blobs') WHERE name = 'contracts_truncated'",
        [],
        |r| r.get(0),
    )?;
    let mut log = String::new();
    for sql in [TABLE, INDEX].into_iter().chain((has_column == 0).then_some(COLUMN)) {
        conn.execute_batch(sql)?;
        log.push_str(sql);
        log.push_str(";\n");
    }
    Ok(log)
}

/// One place that serves or uses a route, or sets or reads an environment name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContractRow {
    /// `route` or `env`.
    pub kind: &'static str,
    /// `provides` (serves, sets) or `uses` (calls, reads).
    pub role: &'static str,
    /// Comma-separated HTTP methods, `None` when the code does not say.
    pub method: Option<String>,
    /// A normalized path, or the name. Empty for a served route whose path
    /// the file does not spell out.
    pub key: String,
    /// Something in front of the path is not known from this file.
    pub partial: bool,
    /// The path was written behind a literal host other than this machine.
    pub other_host: bool,
    /// Qualified name of the enclosing declaration.
    pub symbol_name: Option<String>,
    pub line_no: i64,
    pub in_test: bool,
}

/// A stored row with the file it is in.
#[derive(Debug, Clone)]
pub struct StoredContract {
    pub file_path: String,
    /// Key of the repository the file belongs to (`code_blobs.repo`).
    pub repo: String,
    pub provides: bool,
    pub method: Option<String>,
    pub key: String,
    pub partial: bool,
    pub other_host: bool,
    pub symbol_name: Option<String>,
    pub line_no: i64,
    pub in_test: bool,
}

/// The rows of `kind` in the files of `view` under `prefix`, in file and line
/// order, at most `limit`.
pub fn contracts_in(
    conn: &Connection,
    org_id: &str,
    view: i64,
    prefix: &str,
    kind: &str,
    limit: usize,
) -> UaResult<Vec<StoredContract>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT f.path, b.repo, s.role, s.method, s.key, s.partial, s.other_host, s.symbol_name, s.line_no, \
                s.in_test \
         FROM code_view_files f \
         JOIN code_blobs b ON b.org_id = f.org_id AND b.id = f.blob_id \
         JOIN code_blob_contracts s ON s.org_id = f.org_id AND s.blob_id = f.blob_id AND s.kind = ?4 \
         WHERE f.org_id = ?1 AND f.view_id = ?2 AND {UNDER_PREFIX} \
         ORDER BY f.path, s.line_no, s.id LIMIT ?5"
    ))?;
    let rows = stmt.query_map(params![org_id, view, prefix, kind, limit as i64], |r| {
        Ok(StoredContract {
            file_path: r.get(0)?,
            repo: r.get(1)?,
            provides: r.get::<_, String>(2)? == "provides",
            method: r.get(3)?,
            key: r.get(4)?,
            partial: r.get(5)?,
            other_host: r.get(6)?,
            symbol_name: r.get(7)?,
            line_no: r.get(8)?,
            in_test: r.get(9)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// How completely the rows cover one repository's files in a view.
#[derive(Debug, Clone)]
pub struct RepoFiles {
    pub repo: String,
    pub files: i64,
    /// Files read by an older extractor, which stored no such rows.
    pub older: i64,
    /// Files some of whose rows were left out.
    pub truncated: i64,
}

/// The repositories with files of `view` under `prefix`.
pub fn repositories_in(
    conn: &Connection,
    org_id: &str,
    view: i64,
    prefix: &str,
    extractor_version: i64,
) -> UaResult<Vec<RepoFiles>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT b.repo, COUNT(*), SUM(b.extractor_version != ?4), SUM(b.contracts_truncated) \
         FROM code_view_files f JOIN code_blobs b ON b.org_id = f.org_id AND b.id = f.blob_id \
         WHERE f.org_id = ?1 AND f.view_id = ?2 AND {UNDER_PREFIX} GROUP BY b.repo ORDER BY b.repo"
    ))?;
    let rows = stmt.query_map(params![org_id, view, prefix, extractor_version], |r| {
        Ok(RepoFiles { repo: r.get(0)?, files: r.get(1)?, older: r.get(2)?, truncated: r.get(3)? })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
