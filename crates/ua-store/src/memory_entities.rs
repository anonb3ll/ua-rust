//! Scoped writes for `memory_entities` (`docs/memory.md` §4 & §6, task #3113).
//!
//! All SQL for persisting and retiring a note's extracted entity rows lives
//! here so `ua-memory` reaches `memory_entities` through `ua-store` rather
//! than executing raw SQL directly.

use rusqlite::{Connection, params};
use ua_core::UaResult;

use crate::WriteTx;

/// The kind of a code name in a note. Only the code history lookup reads it
/// (`docs/graph.md`, "Code symbols"); it is never projected into the graph and
/// never joins two notes in search.
pub const CODE_KIND: &str = "code";

/// Every projected `(kind, value)` key of `(org_id, note_id)`, retired or not:
/// all but [`CODE_KIND`]. A retired row still names a key the note used to
/// back, so projection cleanup reads both.
pub fn keys_for_note(conn: &Connection, org_id: &str, note_id: &str) -> UaResult<Vec<(String, String)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT kind, value FROM memory_entities \
         WHERE org_id = ?1 AND note_id = ?2 AND kind != 'code' ORDER BY kind, value",
    )?;
    let rows = stmt.query_map(params![org_id, note_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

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

/// One note from the pre-extraction era. Read a page and persist its derived
/// rows in the same write transaction so an intervening edit cannot be lost.
pub struct EntitySource {
    pub seq: i64,
    pub id: String,
    pub title: Option<String>,
    pub content: String,
    pub tags: String,
}

/// Include notes without any derived rows. A retired row is intentional
/// evidence of narrowing, so never replace or reactivate it during catch-up.
pub fn missing_page(tx: &WriteTx<'_>, org: &str, after: i64, now: &str) -> UaResult<Vec<EntitySource>> {
    let mut stmt = tx.prepare_cached(
        "SELECT m.seq, m.id, m.title, m.content, m.tags FROM memory m
         WHERE m.org_id = ?1 AND m.seq > ?2 AND m.superseded_by IS NULL
           AND (m.expires_at IS NULL OR m.expires_at > ?3)
           AND NOT EXISTS (SELECT 1 FROM memory_entities e
                           WHERE e.org_id = m.org_id AND e.note_id = m.id)
         ORDER BY m.seq LIMIT 128",
    )?;
    Ok(stmt
        .query_map(params![org, after, now], |r| {
            Ok(EntitySource {
                seq: r.get(0)?,
                id: r.get(1)?,
                title: r.get(2)?,
                content: r.get(3)?,
                tags: r.get(4)?,
            })
        })?
        .collect::<Result<_, _>>()?)
}

/// Live notes with no [`CODE_KIND`] row whose text holds a backtick. A note
/// with a retired row was narrowed on purpose and is left alone, as in
/// [`missing_page`].
pub fn without_code_page(tx: &WriteTx<'_>, org: &str, after: i64, now: &str) -> UaResult<Vec<EntitySource>> {
    let mut stmt = tx.prepare_cached(
        "SELECT m.seq, m.id, m.title, m.content, m.tags FROM memory m
         WHERE m.org_id = ?1 AND m.seq > ?2 AND m.superseded_by IS NULL
           AND (m.expires_at IS NULL OR m.expires_at > ?3)
           AND (instr(m.content, '`') > 0 OR instr(COALESCE(m.title, ''), '`') > 0)
           AND NOT EXISTS (SELECT 1 FROM memory_entities e
                           WHERE e.org_id = m.org_id AND e.note_id = m.id
                             AND (e.kind = 'code' OR e.retired_at IS NOT NULL))
         ORDER BY m.seq LIMIT 128",
    )?;
    Ok(stmt
        .query_map(params![org, after, now], |r| {
            Ok(EntitySource {
                seq: r.get(0)?,
                id: r.get(1)?,
                title: r.get(2)?,
                content: r.get(3)?,
                tags: r.get(4)?,
            })
        })?
        .collect::<Result<_, _>>()?)
}

/// Add live rows to `(org_id, note_id)` beside the ones it has.
pub fn add_for_note(
    tx: &WriteTx<'_>,
    org_id: &str,
    note_id: &str,
    rows: &[(String, String)],
) -> UaResult<usize> {
    let mut stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO memory_entities (org_id, note_id, kind, value) VALUES (?1, ?2, ?3, ?4)",
    )?;
    let mut added = 0;
    for (kind, value) in rows {
        added += stmt.execute(params![org_id, note_id, kind, value])?;
    }
    Ok(added)
}
