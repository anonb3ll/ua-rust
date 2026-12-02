//! Reads and writes keyed by principal id (`docs/identity-migration.md`,
//! slice I7a): the credential reads, the grant revocation's codes, and the
//! one writer-passed id a domain crate records after its row.
//!
//! A credential row carries the id of the principal it is bound to
//! (`agent_tokens.agent_id`, `session_credentials.agent_id` / `.node_id`,
//! `oauth_grants.subject_id`; slice I5a, filled by its dual-write and by I6's
//! backfill and propagation). The resolver in `ua-server` reads the principal
//! through that id, so a credential keeps naming the same principal when the
//! principal's label changes (a rename by SQL today, slice I10 later), and
//! the caller acts under the label the principal holds **now**. A label read
//! stays only for rows whose id is `NULL` (a legacy row the backfill could
//! not resolve, or one written before its principal existed and below I6's
//! watermark): those authenticate as before and carry no principal id.
//!
//! The SQL lives here, as the raw-SQL ratchet asks of new SQL (`docs/store.md`).
//! No function here keys on a label: each keys on an immutable id, a grant's
//! family id or a note id.

use rusqlite::{Connection, OptionalExtension, params};

use ua_core::UaResult;

/// An agent principal, read by its immutable id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentById {
    /// The organization the agent belongs to (`agents.org_id`, immutable).
    pub org_id: String,
    /// The label the agent holds now.
    pub label: String,
}

/// The agent whose `agents.agent_id` is `agent_id`, in any organization (the
/// caller compares [`AgentById::org_id`] with the credential's own), or
/// `None` when no agent row holds it (the agent was forgotten).
pub fn agent_by_id(c: &Connection, agent_id: &str) -> UaResult<Option<AgentById>> {
    Ok(c.query_row("SELECT org_id, label FROM agents WHERE agent_id = ?1", [agent_id], |r| {
        Ok(AgentById { org_id: r.get(0)?, label: r.get(1)? })
    })
    .optional()?)
}

/// Whether a lifecycle row bound to agent id `agent_id`
/// (`agent_lifecycle.agent_id`) says the agent is retired. A lifecycle row
/// keeps the label it was written under, so after a rename only its id
/// still finds it; the resolver checks this beside the label check, and
/// either refuses.
pub fn agent_retired_by_id(c: &Connection, agent_id: &str) -> UaResult<bool> {
    Ok(c.query_row(
        "SELECT 1 FROM agent_lifecycle WHERE agent_id = ?1 AND state = 'retired' LIMIT 1",
        [agent_id],
        |_| Ok(true),
    )
    .optional()?
    .unwrap_or(false))
}

/// Remove every authorization code of grant `family_id`, used or not.
/// Called by the grant revocation path (`ua_tools::families::tokens::revoke_family`)
/// so a revoked grant leaves no code that could still be exchanged, and no
/// code keeps the grant's `family_id` and subject id after it (hub #2850
/// item 4). `oauth_codes` has no foreign key to `oauth_grants`, so nothing
/// else removes them. Returns how many were removed.
pub fn drop_grant_codes(c: &Connection, family_id: &str) -> UaResult<usize> {
    Ok(c.execute("DELETE FROM oauth_codes WHERE family_id = ?1", params![family_id])?)
}

/// Record note `id`'s author agent id (`memory.author_id`, writer-passed,
/// slice I5b) in organization `org`. Called by `ua-memory`'s save, in the
/// transaction that inserted the note, only when the caller writes the note
/// as itself with a credential bound to an agent id (slice I7a). The
/// `identity.v1.memory` check holds the id to the note's `author` label.
pub fn set_memory_author_id(c: &Connection, org: &str, id: &str, author_id: &str) -> UaResult<()> {
    c.execute("UPDATE memory SET author_id = ?3 WHERE org_id = ?1 AND id = ?2", params![org, id, author_id])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE agents (label TEXT PRIMARY KEY, org_id TEXT NOT NULL, agent_id TEXT UNIQUE);
             CREATE TABLE agent_lifecycle (agent TEXT PRIMARY KEY, state TEXT NOT NULL, agent_id TEXT);
             CREATE TABLE oauth_codes (code_hash TEXT PRIMARY KEY, family_id TEXT NOT NULL, used_at TEXT);
             INSERT INTO agents VALUES ('builder-1', 'default', 'id-1'), ('builder-2', 'org-b', 'id-2'),
                                       ('legacy-1', 'default', NULL);
             INSERT INTO agent_lifecycle VALUES ('old-name', 'retired', 'id-1'), ('builder-2', 'paused', 'id-2');
             INSERT INTO oauth_codes VALUES ('c1', 'g1', NULL), ('c2', 'g1', '2026-01-01T00:00:00Z'),
                                            ('c3', 'g2', NULL);",
        )
        .unwrap();
        c
    }

    #[test]
    fn an_agent_is_read_by_its_id_with_its_current_label_and_organization() {
        let c = store();
        assert_eq!(
            agent_by_id(&c, "id-2").unwrap(),
            Some(AgentById { org_id: "org-b".into(), label: "builder-2".into() })
        );
        c.execute("UPDATE agents SET label = 'renamed-1' WHERE agent_id = 'id-1'", []).unwrap();
        assert_eq!(agent_by_id(&c, "id-1").unwrap().unwrap().label, "renamed-1");
        assert_eq!(agent_by_id(&c, "id-9").unwrap(), None);
    }

    #[test]
    fn retirement_is_found_by_id_whatever_label_the_row_kept() {
        let c = store();
        assert!(agent_retired_by_id(&c, "id-1").unwrap(), "the row kept an old label");
        assert!(!agent_retired_by_id(&c, "id-2").unwrap(), "paused is not retired");
        assert!(!agent_retired_by_id(&c, "id-9").unwrap());
    }

    #[test]
    fn a_grants_codes_are_dropped_with_it_and_no_other_grants() {
        let c = store();
        assert_eq!(drop_grant_codes(&c, "g1").unwrap(), 2, "used and unused alike");
        let left: Vec<String> = c
            .prepare("SELECT code_hash FROM oauth_codes")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(left, ["c3"]);
    }
}
