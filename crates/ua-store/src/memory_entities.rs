//! Scoped writes for `memory_entities` (`docs/memory.md` §4 & §6, task #3113).
//!
//! All SQL for persisting and retiring a note's extracted entity rows lives
//! here so `ua-memory` reaches `memory_entities` through `ua-store` rather
//! than executing raw SQL directly.

use rusqlite::params;
use ua_core::UaResult;

use crate::WriteTx;

/// Replace every `memory_entities` row of `(org_id, note_id)` with `rows`
/// (`(kind, value)` pairs), optionally stamping `retired_at` (e.g. when a note
/// is narrowed).
pub fn replace_for_note(
    tx: &WriteTx<'_>,
    org_id: &str,
    note_id: &str,
    rows: &[(String, String)],
    retired_at: Option<&str>,
) -> UaResult<()> {
    tx.execute("DELETE FROM memory_entities WHERE org_id = ?1 AND note_id = ?2", params![org_id, note_id])?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO memory_entities (org_id, note_id, kind, value, retired_at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for (kind, value) in rows {
        stmt.execute(params![org_id, note_id, kind, value, retired_at])?;
    }
    Ok(())
}

/// Mark every live entity row of `(org_id, note_id)` retired at `ts`
/// (called when a note is superseded or deleted).
pub fn retire_for_note(tx: &WriteTx<'_>, org_id: &str, note_id: &str, ts: &str) -> UaResult<()> {
    tx.execute(
        "UPDATE memory_entities SET retired_at = ?1 \
         WHERE org_id = ?2 AND note_id = ?3 AND retired_at IS NULL",
        params![ts, org_id, note_id],
    )?;
    Ok(())
}
