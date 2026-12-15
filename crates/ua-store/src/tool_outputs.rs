//! Tool output kept behind a handle (`tool_outputs`, task #3071).
//!
//! `run_cmd` returns at most 25 KiB of each stream. When it cuts a stream it
//! stores the whole stream here (redacted, size-capped, with an expiry) and
//! returns a handle, so the caller can read the part it did not see with
//! `tool_output_read` instead of running the command again. Rows belong to
//! one organization and one caller; every read filters on both, so a handle
//! from another caller or organization reads exactly like a missing one.

use rusqlite::{Connection, OptionalExtension, params};
use ua_core::UaResult;

use crate::WriteTx;

/// Expired rows removed by one [`purge_expired`] call, so a write never pays
/// for an unbounded backlog.
pub const PURGE_BATCH: i64 = 200;

/// One stream to store.
#[derive(Debug, Clone)]
pub struct NewOutput<'a> {
    pub org_id: &'a str,
    pub handle: &'a str,
    pub stream: &'a str,
    pub owner_label: &'a str,
    pub owner_principal_id: Option<&'a str>,
    pub tool: &'a str,
    pub created_at: &'a str,
    pub expires_at: &'a str,
    /// Bytes the tool produced on this stream, including any past the stored cap.
    pub total_bytes: i64,
    /// Whether the stored text stops short of `total_bytes`.
    pub stored_truncated: bool,
    /// Secrets replaced before storage.
    pub redactions: i64,
    pub content: &'a str,
}

/// Insert one stream.
pub fn insert(tx: &mut WriteTx<'_>, o: &NewOutput<'_>) -> UaResult<()> {
    tx.execute(
        "INSERT INTO tool_outputs (org_id, handle, stream, owner_label, owner_principal_id, tool, created_at, \
         expires_at, total_bytes, stored_truncated, redactions, content) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            o.org_id,
            o.handle,
            o.stream,
            o.owner_label,
            o.owner_principal_id,
            o.tool,
            o.created_at,
            o.expires_at,
            o.total_bytes,
            o.stored_truncated,
            o.redactions,
            o.content,
        ],
    )?;
    Ok(())
}

/// Delete up to [`PURGE_BATCH`] rows that expired at or before `now`, in any
/// organization. Returns the number deleted.
pub fn purge_expired(tx: &mut WriteTx<'_>, now: &str) -> UaResult<usize> {
    let n = tx.execute(
        "DELETE FROM tool_outputs WHERE rowid IN \
         (SELECT rowid FROM tool_outputs WHERE expires_at <= ?1 LIMIT ?2)",
        params![now, PURGE_BATCH],
    )?;
    Ok(n)
}

/// A stored stream, as its owner reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredOutput {
    pub tool: String,
    pub created_at: String,
    pub expires_at: String,
    pub total_bytes: i64,
    pub stored_truncated: bool,
    pub redactions: i64,
    pub content: String,
}

/// The stream `stream` of `handle` when it belongs to `org_id` and to this
/// exact owner (label and principal id, `NULL` matching only `NULL`) and has
/// not expired at `now`. Anything else is `None`.
pub fn get_owned(
    conn: &Connection,
    org_id: &str,
    handle: &str,
    stream: &str,
    owner_label: &str,
    owner_principal_id: Option<&str>,
    now: &str,
) -> UaResult<Option<StoredOutput>> {
    Ok(conn
        .query_row(
            "SELECT tool, created_at, expires_at, total_bytes, stored_truncated, redactions, content \
             FROM tool_outputs WHERE org_id = ?1 AND handle = ?2 AND stream = ?3 AND owner_label = ?4 \
             AND owner_principal_id IS ?5 AND expires_at > ?6",
            params![org_id, handle, stream, owner_label, owner_principal_id, now],
            |r| {
                Ok(StoredOutput {
                    tool: r.get(0)?,
                    created_at: r.get(1)?,
                    expires_at: r.get(2)?,
                    total_bytes: r.get(3)?,
                    stored_truncated: r.get(4)?,
                    redactions: r.get(5)?,
                    content: r.get(6)?,
                })
            },
        )
        .optional()?)
}
