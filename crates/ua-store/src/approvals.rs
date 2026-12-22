//! Approval-row marks the hub keeps beyond the queue itself.

use rusqlite::params;
use ua_core::UaResult;

use crate::WriteTx;

/// Mark approval `id` of organization `org` as having queued its notify-only
/// chat notice at `now`. Returns `true` only for the call that set the mark
/// first, so an identical retry of a parked call (which reuses the pending
/// row) and every handler path that returns the same id send one notice and
/// no more.
pub fn claim_notice(tx: &mut WriteTx<'_>, org: &str, id: i64, now: &str) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE approvals SET notice_queued_at = ?1 WHERE org_id = ?2 AND id = ?3 AND notice_queued_at IS NULL",
        params![now, org, id],
    )?;
    Ok(n == 1)
}
