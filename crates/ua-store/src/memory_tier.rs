//! Writes of `memory.knowledge_tier` (`memory.tier.v1`, `docs/memory.md` §7,
//! task #3118): promote a note to `canonical` or demote it back to `learned`
//! inside the caller's write transaction.

use rusqlite::params;
use ua_core::UaResult;

use crate::WriteTx;

/// Promote `note_id` in `org_id` to `canonical`, stamping `promoted_by`,
/// `promoted_at`, `promoted_reason`, `updated_at`, and `updated_by`.
pub fn promote(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    note_id: &str,
    actor: &str,
    at: &str,
    reason: Option<&str>,
) -> UaResult<usize> {
    let n = tx.execute(
        "UPDATE memory SET knowledge_tier = 'canonical', promoted_by = ?1, promoted_at = ?2, \
         promoted_reason = ?3, updated_at = ?2, updated_by = ?1 \
         WHERE id = ?4 AND org_id = ?5",
        params![actor, at, reason, note_id, org_id],
    )?;
    Ok(n)
}

/// Demote `note_id` in `org_id` back to `learned`, clearing promotion metadata
/// and stamping `updated_at` and `updated_by`.
pub fn demote(tx: &mut WriteTx<'_>, org_id: &str, note_id: &str, actor: &str, at: &str) -> UaResult<usize> {
    let n = tx.execute(
        "UPDATE memory SET knowledge_tier = 'learned', promoted_by = NULL, promoted_at = NULL, \
         promoted_reason = NULL, updated_at = ?1, updated_by = ?2 \
         WHERE id = ?3 AND org_id = ?4",
        params![at, actor, note_id, org_id],
    )?;
    Ok(n)
}
