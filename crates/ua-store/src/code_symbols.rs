//! Scoped `code_symbols` bulk replacement guarded by [`crate::sync_guard`] (task #3119).

use std::collections::HashMap;

use rusqlite::{OptionalExtension, params};
use ua_core::{SyncGuardConfig, UaError, UaResult};

use crate::WriteTx;
use crate::sync_guard::{SyncGuardDecision, SyncReplaceCheck, enforce_in_tx};

/// One parsed symbol row ready to store in `code_symbols`.
#[derive(Debug, Clone)]
pub struct SymbolRow<'a> {
    pub file_path: &'a str,
    pub language: &'a str,
    pub symbol_name: &'a str,
    pub symbol_type: &'a str,
    pub symbol_kind: &'a str,
    pub parent_name: Option<&'a str>,
    pub signature: &'a str,
    pub docstring: &'a str,
    pub line_no: i64,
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
    pub decision: SyncGuardDecision,
}

type SymbolKey = (String, String, String, Option<String>);

/// Replace the stored symbols of organization `org_id` under `(workspace, prefix)`
/// with `rows` inside `tx`.
///
/// Before any delete or insert runs:
/// 1. Refuses an unknown organization (`orgs` check) with no mutation.
/// 2. Counts live existing symbols in scope and computes how many distinct
///    existing symbol keys `(file_path, symbol_type, symbol_name, parent_name)`
///    would be removed by the replacement.
/// 3. Runs [`crate::sync_guard::enforce_in_tx`] inside `tx`; a refusal returns
///    `sync_failsafe_refused` leaving existing rows untouched.
pub fn replace_scoped(
    tx: &mut WriteTx<'_>,
    p: &ReplaceSymbolsParams<'_>,
    rows: &[SymbolRow<'_>],
) -> UaResult<ReplaceSymbolsOutcome> {
    let known =
        tx.query_row("SELECT 1 FROM orgs WHERE id = ?1", [p.org_id], |_| Ok(())).optional()?.is_some();
    if !known {
        return Err(UaError::invalid(format!("unknown organization {:?}; nothing was indexed", p.org_id)));
    }

    let mut existing: HashMap<SymbolKey, usize> = HashMap::new();
    let mut current_count: usize = 0;
    {
        let mut load = |stmt: &mut rusqlite::Statement<'_>, bind: &[&str]| -> rusqlite::Result<()> {
            let mut cursor = stmt.query(rusqlite::params_from_iter(bind.iter()))?;
            while let Some(r) = cursor.next()? {
                let key: SymbolKey = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
                *existing.entry(key).or_default() += 1;
                current_count += 1;
            }
            Ok(())
        };
        if p.prefix.is_empty() {
            let mut stmt = tx.prepare(
                "SELECT file_path, symbol_type, symbol_name, parent_name
                 FROM code_symbols
                 WHERE org_id = ?1 AND workspace = ?2",
            )?;
            load(&mut stmt, &[p.org_id, p.workspace])?;
        } else {
            let mut stmt = tx.prepare(
                "SELECT file_path, symbol_type, symbol_name, parent_name
                 FROM code_symbols
                 WHERE org_id = ?1 AND workspace = ?2
                   AND (file_path = ?3 OR substr(file_path, 1, length(?3) + 1) = ?3 || '/')",
            )?;
            load(&mut stmt, &[p.org_id, p.workspace, p.prefix])?;
        }
    }

    let mut incoming: HashMap<SymbolKey, usize> = HashMap::with_capacity(rows.len());
    for row in rows {
        let key: SymbolKey = (
            row.file_path.to_string(),
            row.symbol_type.to_string(),
            row.symbol_name.to_string(),
            row.parent_name.map(str::to_string),
        );
        *incoming.entry(key).or_default() += 1;
    }
    let removed_count: usize =
        existing.iter().map(|(k, &prev)| prev.saturating_sub(incoming.get(k).copied().unwrap_or(0))).sum();

    let source = format!("{}:{}", p.workspace, p.shown_path);
    let decision = enforce_in_tx(
        tx,
        &SyncReplaceCheck {
            org_id: p.org_id,
            source_kind: "code_symbols",
            source: &source,
            current_count,
            removed_count,
            incoming_count: rows.len(),
            force: p.force,
            actor: p.actor,
            recorded_at: p.recorded_at,
            thresholds: p.thresholds,
        },
    )?;

    if p.prefix.is_empty() {
        tx.execute("DELETE FROM code_symbols WHERE org_id = ?1 AND workspace = ?2", [p.org_id, p.workspace])?;
    } else {
        tx.execute(
            "DELETE FROM code_symbols WHERE org_id = ?1 AND workspace = ?2
             AND (file_path = ?3 OR substr(file_path, 1, length(?3) + 1) = ?3 || '/')",
            [p.org_id, p.workspace, p.prefix],
        )?;
    }

    let mut stmt = tx.prepare(
        "INSERT INTO code_symbols (org_id, workspace, file_path, language, symbol_name, symbol_type,
         symbol_kind, parent_name, signature, docstring, line_no)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    let mut written = 0;
    for s in rows {
        stmt.execute(params![
            p.org_id,
            p.workspace,
            s.file_path,
            s.language,
            s.symbol_name,
            s.symbol_type,
            s.symbol_kind,
            s.parent_name,
            s.signature,
            s.docstring,
            s.line_no,
        ])?;
        written += 1;
    }

    Ok(ReplaceSymbolsOutcome { written, decision })
}
