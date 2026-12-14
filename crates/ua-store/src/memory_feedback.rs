//! Writes of `memory_feedback_events` (`memory.feedback.v1`, `docs/memory.md`
//! §6, "Confirmation is recorded"): one row per `memory_feedback` call, in
//! the caller's write transaction, so the row commits or rolls back with the
//! note's counters.

use rusqlite::{Connection, params};
use ua_core::UaResult;

/// Who gave a feedback signal, as `memory_feedback_events.actor_type`
/// records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackActor {
    /// A verified human (`ua_org::authz::human`).
    Human,
    /// Anyone else: an agent, a member, an anonymous or system caller.
    Agent,
}

impl FeedbackActor {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
        }
    }
}

/// One feedback row.
#[derive(Debug, Clone, Copy)]
pub struct FeedbackEvent<'a> {
    /// The note's organization (the caller's).
    pub org_id: &'a str,
    /// The note id.
    pub note_id: &'a str,
    /// Whether a verified human gave the signal.
    pub actor_type: FeedbackActor,
    /// Attribution only (the caller's label at the time), never a lookup key.
    pub actor: &'a str,
    /// The signal: `helpful`, `not_helpful`, `stale` or `wrong`.
    pub kind: &'a str,
    /// Storage-form UTC timestamp.
    pub at: &'a str,
}

/// Append `ev` to `memory_feedback_events` on `conn` (the caller's write
/// transaction). The table's fence refuses a row whose organization is not
/// its note's.
pub fn record(conn: &Connection, ev: &FeedbackEvent<'_>) -> UaResult<()> {
    conn.execute(
        "INSERT INTO memory_feedback_events (org_id, note_id, actor_type, actor, kind, at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ev.org_id, ev.note_id, ev.actor_type.as_str(), ev.actor, ev.kind, ev.at],
    )?;
    Ok(())
}
