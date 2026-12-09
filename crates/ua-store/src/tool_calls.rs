//! Repository traits and SQLite implementation for `tool_calls` reservation
//! writes (`docs/store.md`).
//!
//! Every write binds `org_id` explicitly and runs inside the caller's
//! `WriteTx<'_>`.

use rusqlite::params;
use ua_core::UaResult;

use crate::WriteTx;

/// Tenant-scoped writes over `tool_calls`, running inside the caller's
/// `WriteTx<'_>`.
pub trait ToolCallsWrite {
    /// Transition an in-flight `'running'` `tool_calls` reservation to
    /// `'internal'` when the work task owning it unwinds before normal
    /// completion, returning the number of rows updated.
    fn mark_running_tool_call_internal(&mut self, org_id: &str, id: i64) -> UaResult<usize>;

    /// Delete an in-flight `'running'` `tool_calls` reservation for a call
    /// that never started executing (parked for approval, refused pre-gate, or
    /// cancelled before ownership transferred to the work task), returning the
    /// number of rows deleted.
    fn delete_running_tool_call(&mut self, org_id: &str, id: i64) -> UaResult<usize>;
}

impl ToolCallsWrite for WriteTx<'_> {
    fn mark_running_tool_call_internal(&mut self, org_id: &str, id: i64) -> UaResult<usize> {
        Ok(self.execute(
            "UPDATE tool_calls SET outcome = 'internal' WHERE org_id = ?2 AND id = ?1 AND outcome = 'running'",
            params![id, org_id],
        )?)
    }

    fn delete_running_tool_call(&mut self, org_id: &str, id: i64) -> UaResult<usize> {
        Ok(self.execute(
            "DELETE FROM tool_calls WHERE org_id = ?2 AND id = ?1 AND outcome = 'running'",
            params![id, org_id],
        )?)
    }
}
