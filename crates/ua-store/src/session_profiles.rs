//! Repository traits and SQLite implementation for principal-id queries over
//! `session_profiles` (`docs/store.md`).
//!
//! Every query binds `org_id` explicitly and keys on immutable
//! `(principal_kind, principal_id)` rather than mutable labels.

use rusqlite::{Connection, OptionalExtension, params};
use ua_core::UaResult;

use crate::WriteTx;

/// Indexed lookup of the most recently updated `session_profiles` binding for
/// an agent principal in `(org_id, session_key)`.
///
/// Binds `idx_session_profiles_org_principal_id` `(org_id, principal_kind, principal_id)`.
pub const SELECT_BY_AGENT_ID: &str = "SELECT profile FROM session_profiles \
    WHERE org_id = ?1 AND principal_kind = 'agent' AND principal_id = ?2 AND session_key = ?3 \
    ORDER BY updated_at DESC LIMIT 1";

/// Indexed delete of all `session_profiles` bindings for an agent principal in
/// `(org_id, session_key)`.
///
/// Binds `idx_session_profiles_org_principal_id` `(org_id, principal_kind, principal_id)`.
pub const DELETE_BY_AGENT_ID: &str = "DELETE FROM session_profiles \
    WHERE org_id = ?1 AND principal_kind = 'agent' AND principal_id = ?2 AND session_key = ?3";

/// Tenant-scoped principal-id reads over `session_profiles`.
pub trait SessionProfilesRead {
    /// Active profile name bound to `(org_id, agent_id, session_key)`, if any.
    fn find_session_profile_by_agent_id(
        &mut self,
        org_id: &str,
        agent_id: &str,
        session_key: &str,
    ) -> UaResult<Option<String>>;
}

/// Tenant-scoped principal-id writes over `session_profiles`, running inside
/// the caller's `WriteTx<'_>`.
pub trait SessionProfilesWrite: SessionProfilesRead {
    /// Delete every `session_profiles` row for `(org_id, agent_id, session_key)`,
    /// returning the number of rows deleted.
    fn delete_session_profile_by_agent_id(
        &mut self,
        org_id: &str,
        agent_id: &str,
        session_key: &str,
    ) -> UaResult<usize>;
}

/// Thin read adapter over a pooled read-only SQLite connection.
pub struct SqliteSessionProfiles<'a> {
    conn: &'a Connection,
}

impl<'a> SqliteSessionProfiles<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }
}

fn find_by_agent_id_sql(
    c: &Connection,
    org_id: &str,
    agent_id: &str,
    session_key: &str,
) -> UaResult<Option<String>> {
    Ok(c.query_row(SELECT_BY_AGENT_ID, params![org_id, agent_id, session_key], |r| r.get::<_, String>(0))
        .optional()?)
}

impl SessionProfilesRead for SqliteSessionProfiles<'_> {
    fn find_session_profile_by_agent_id(
        &mut self,
        org_id: &str,
        agent_id: &str,
        session_key: &str,
    ) -> UaResult<Option<String>> {
        find_by_agent_id_sql(self.conn, org_id, agent_id, session_key)
    }
}

impl SessionProfilesRead for WriteTx<'_> {
    fn find_session_profile_by_agent_id(
        &mut self,
        org_id: &str,
        agent_id: &str,
        session_key: &str,
    ) -> UaResult<Option<String>> {
        find_by_agent_id_sql(self, org_id, agent_id, session_key)
    }
}

impl SessionProfilesWrite for WriteTx<'_> {
    fn delete_session_profile_by_agent_id(
        &mut self,
        org_id: &str,
        agent_id: &str,
        session_key: &str,
    ) -> UaResult<usize> {
        Ok(self.execute(DELETE_BY_AGENT_ID, params![org_id, agent_id, session_key])?)
    }
}
