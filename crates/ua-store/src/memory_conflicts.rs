//! Scoped reads and writes for the contradiction workbench
//! (`memory.links.v1`, `docs/memory.md` §4, task #3055).
//!
//! All SQL for listing open `contradicts` links, resolving one, and editing
//! the authoritative `memory.contradicts` / supersession / validity columns
//! on the resolver's behalf lives here, so `ua-memory` reaches it through
//! repository functions.

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, params};
use ua_core::UaResult;

use crate::WriteTx;
use crate::graph::{MEMORY_SCOPE_M, MEMORY_SCOPE_S, VisibilityScope};

/// One open `contradicts` link between two notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictLinkRow {
    pub src_id: String,
    pub dst_id: String,
    pub asserted_by: String,
    pub proposed: bool,
    pub actor: Option<String>,
    pub created_at: String,
}

fn row_from(r: &rusqlite::Row<'_>) -> rusqlite::Result<ConflictLinkRow> {
    Ok(ConflictLinkRow {
        src_id: r.get(0)?,
        dst_id: r.get(1)?,
        asserted_by: r.get(2)?,
        proposed: r.get::<_, i64>(3)? != 0,
        actor: r.get(4)?,
        created_at: r.get(5)?,
    })
}

/// Open `contradicts` links whose two notes the caller can see (`vis` in
/// `org`), proposed ones included when `include_proposed`. A deleted note
/// hides its pairs. Ordered by link creation, then ids.
pub fn list_conflicts(
    conn: &Connection,
    org: &str,
    vis: &VisibilityScope,
    include_proposed: bool,
    limit: i64,
) -> UaResult<Vec<ConflictLinkRow>> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    let [ot, oid] = vis.memory_owner_binds();
    let sql = format!(
        "SELECT l.src_id, l.dst_id, l.asserted_by, l.proposed, l.actor, l.created_at \
         FROM memory_links l \
         JOIN memory m ON m.id = l.src_id \
         JOIN memory s ON s.id = l.dst_id \
         WHERE l.org_id = ? AND l.rel = 'contradicts' AND l.retired_at IS NULL \
           AND (? OR l.proposed = 0) \
           AND {MEMORY_SCOPE_M} AND {MEMORY_SCOPE_S} \
           AND NOT EXISTS (SELECT 1 FROM json_each(m.tags) WHERE value = 'meta:deleted') \
           AND NOT EXISTS (SELECT 1 FROM json_each(s.tags) WHERE value = 'meta:deleted') \
         ORDER BY l.created_at, l.src_id, l.dst_id, l.proposed DESC, l.asserted_by \
         LIMIT ?"
    );
    let binds = [
        SqlValue::Text(org.to_string()),
        SqlValue::Integer(i64::from(include_proposed)),
        SqlValue::Text(org.to_string()),
        ot.clone(),
        oid.clone(),
        SqlValue::Text(org.to_string()),
        ot,
        oid,
        SqlValue::Integer(limit),
    ];
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(binds), row_from)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// Every open `contradicts` link between notes `a` and `b` in either
/// orientation (same organization), proposed rows first.
pub fn open_between(conn: &Connection, org: &str, a: &str, b: &str) -> UaResult<Vec<ConflictLinkRow>> {
    let mut stmt = conn.prepare(
        "SELECT src_id, dst_id, asserted_by, proposed, actor, created_at \
         FROM memory_links \
         WHERE org_id = ?1 AND rel = 'contradicts' AND retired_at IS NULL \
           AND ((src_id = ?2 AND dst_id = ?3) OR (src_id = ?3 AND dst_id = ?2)) \
         ORDER BY proposed DESC, created_at, asserted_by",
    )?;
    let rows = stmt.query_map(params![org, a, b], row_from)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// Delete every proposed `contradicts` row between `a` and `b` (either
/// direction): accepting or closing a pair removes its proposals.
pub fn delete_proposed_between(tx: &mut WriteTx<'_>, org: &str, a: &str, b: &str) -> UaResult<usize> {
    let n = tx.execute(
        "DELETE FROM memory_links \
         WHERE org_id = ?1 AND rel = 'contradicts' AND proposed = 1 \
           AND ((src_id = ?2 AND dst_id = ?3) OR (src_id = ?3 AND dst_id = ?2))",
        params![org, a, b],
    )?;
    Ok(n)
}

/// Delete every open (accepted or proposed) `contradicts` row between `a`
/// and `b` (either direction) after a resolution has closed the pair.
pub fn close_between(tx: &mut WriteTx<'_>, org: &str, a: &str, b: &str) -> UaResult<usize> {
    let n = tx.execute(
        "DELETE FROM memory_links \
         WHERE org_id = ?1 AND rel = 'contradicts' AND retired_at IS NULL \
           AND ((src_id = ?2 AND dst_id = ?3) OR (src_id = ?3 AND dst_id = ?2))",
        params![org, a, b],
    )?;
    Ok(n)
}

/// Who and when a workbench write is attributed to.
#[derive(Debug, Clone, Copy)]
pub struct WriteStamp<'a> {
    pub org: &'a str,
    pub actor: &'a str,
    pub now: &'a str,
}

/// Replace note `id`'s authoritative `contradicts` list, recording the
/// resolver. The mirror trigger copies the change into `memory_links`.
pub fn set_contradicts(
    tx: &mut WriteTx<'_>,
    stamp: &WriteStamp<'_>,
    id: &str,
    contradicts_json: Option<&str>,
) -> UaResult<usize> {
    let n = tx.execute(
        "UPDATE memory SET contradicts = ?1, updated_by = ?2, updated_at = ?3 \
         WHERE org_id = ?4 AND id = ?5",
        params![contradicts_json, stamp.actor, stamp.now, stamp.org, id],
    )?;
    Ok(n)
}

/// Record `losing` as superseded by `kept`: `superseded_by`, `valid_to`, the
/// (possibly human-marked) tags, `updated_by` and `updated_at`. Refuses a
/// note that is already superseded.
pub fn mark_superseded(
    tx: &mut WriteTx<'_>,
    stamp: &WriteStamp<'_>,
    losing: &str,
    kept: &str,
    valid_to: &str,
    tags_json: &str,
) -> UaResult<usize> {
    let n = tx.execute(
        "UPDATE memory SET superseded_by = ?1, valid_to = ?2, tags = ?3, \
                updated_by = ?4, updated_at = ?5 \
         WHERE org_id = ?6 AND id = ?7 AND superseded_by IS NULL",
        params![kept, valid_to, tags_json, stamp.actor, stamp.now, stamp.org, losing],
    )?;
    Ok(n)
}

/// Set `valid_to` on note `id` (the workbench's "both valid" range bound).
pub fn set_valid_to(
    tx: &mut WriteTx<'_>,
    stamp: &WriteStamp<'_>,
    id: &str,
    valid_to: &str,
) -> UaResult<usize> {
    let n = tx.execute(
        "UPDATE memory SET valid_to = ?1, updated_by = ?2, updated_at = ?3 \
         WHERE org_id = ?4 AND id = ?5",
        params![valid_to, stamp.actor, stamp.now, stamp.org, id],
    )?;
    Ok(n)
}

/// Set `valid_from` on note `id` (the workbench's "both valid" range bound).
pub fn set_valid_from(
    tx: &mut WriteTx<'_>,
    stamp: &WriteStamp<'_>,
    id: &str,
    valid_from: &str,
) -> UaResult<usize> {
    let n = tx.execute(
        "UPDATE memory SET valid_from = ?1, updated_by = ?2, updated_at = ?3 \
         WHERE org_id = ?4 AND id = ?5",
        params![valid_from, stamp.actor, stamp.now, stamp.org, id],
    )?;
    Ok(n)
}

/// Counts of mirrored `memory_links` rows inserted by [`rebuild_mirrored_links`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RebuildLinksReport {
    pub supersedes: usize,
    pub contradicts: usize,
    pub evidence: usize,
}

impl RebuildLinksReport {
    /// Total mirrored links inserted across all three relations.
    pub fn total(self) -> usize {
        self.supersedes + self.contradicts + self.evidence
    }
}

/// Idempotently rebuild the mirrored `memory_links` rows (`supersedes`,
/// `contradicts`, `evidence`) from the authoritative columns on `memory`
/// (`superseded_by`, `contradicts`, and `memory:<id>` entries in `evidence`).
///
/// Mirrors the three backfill statements of `memory.links.v1`: rows inserted
/// before their target existed (for example during `ua import python-hub`,
/// which copies `memory` in source `rowid` order) have their mirror links
/// missed by the `AFTER INSERT` trigger's `JOIN memory` check. Running this
/// once all `memory` rows are present inserts every missing same-organization
/// edge via `INSERT OR IGNORE` without duplicating existing rows or touching
/// `extends`, `derives`, or proposed contradictions.
pub fn rebuild_mirrored_links(tx: &mut WriteTx<'_>) -> UaResult<RebuildLinksReport> {
    let supersedes = tx.execute(
        "INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at) \
         SELECT s.org_id, s.id, t.id, 'supersedes', s.id, t.updated_by, t.updated_at \
           FROM memory t JOIN memory s ON s.id = t.superseded_by AND s.org_id = t.org_id \
          WHERE s.id != t.id",
        [],
    )?;
    let contradicts = tx.execute(
        "INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at) \
         SELECT m.org_id, m.id, t.id, 'contradicts', m.id, m.updated_by, m.updated_at \
           FROM memory m \
           JOIN json_each(CASE WHEN json_valid(m.contradicts) THEN m.contradicts ELSE '[]' END) j \
           JOIN memory t ON t.id = j.value AND t.org_id = m.org_id \
          WHERE m.contradicts IS NOT NULL AND typeof(j.value) = 'text' AND t.id != m.id",
        [],
    )?;
    let evidence = tx.execute(
        "INSERT OR IGNORE INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, actor, created_at) \
         SELECT m.org_id, m.id, t.id, 'evidence', m.id, m.updated_by, m.updated_at \
           FROM memory m \
           JOIN json_each(CASE WHEN json_valid(m.evidence) THEN m.evidence ELSE '[]' END) j \
           JOIN memory t ON t.id = substr(j.value, 8) AND t.org_id = m.org_id \
          WHERE m.evidence IS NOT NULL AND typeof(j.value) = 'text' AND j.value LIKE 'memory:%' \
            AND t.id != m.id",
        [],
    )?;
    Ok(RebuildLinksReport { supersedes, contradicts, evidence })
}
