//! Reads and writes keyed by principal id (`docs/identity-migration.md`,
//! slices I7a, I7b and I7c): the credential reads, the grant revocation's
//! codes, the one writer-passed id a domain crate records after its row, the
//! two by-id reaches the lifecycle actions need (a lifecycle row brought to
//! its agent's current name, a node's side rows recorded under an earlier
//! name), and a task claim's holder id for the claim checks.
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

/// Update agent `agent_id`'s label in organization `org` to `new_label`
/// (slice I10 of `docs/identity-migration.md`).
///
/// The `agents_name_rename` trigger closes the previous `principal_names`
/// interval and opens a new one for `new_label` in the same statement.
/// Callers should also run [`lifecycle_follow_rename`] in the same transaction
/// so any `agent_lifecycle` row bound to `agent_id` moves off the old label.
pub fn rename_agent(c: &Connection, org: &str, agent_id: &str, new_label: &str) -> rusqlite::Result<usize> {
    c.execute(
        "UPDATE agents SET label = ?3 WHERE org_id = ?1 AND agent_id = ?2",
        params![org, agent_id, new_label],
    )
}

/// The newest active managed token id bound to agent `agent_id` in
/// organization `org`, regardless of what `agent_label` was recorded when it
/// was issued (so `agent_token_rotate` finds and retires pre-rename tokens).
pub fn latest_active_token_id_for_agent(c: &Connection, org: &str, agent_id: &str) -> UaResult<Option<i64>> {
    Ok(c.query_row(
        "SELECT id FROM agent_tokens WHERE org_id = ?1 AND agent_id = ?2 AND status = 'active' \
         ORDER BY issued_at DESC, id DESC LIMIT 1",
        params![org, agent_id],
        |r| r.get(0),
    )
    .optional()?)
}

/// Every managed token bound to agent `agent_id` in organization `org`,
/// optionally filtered by `status`, newest first, regardless of the label
/// recorded at issuance (so `agent_token_list` by a renamed agent's current
/// label still lists its pre-rename tokens).
pub fn list_tokens_by_agent_id<T, F>(
    c: &Connection,
    org: &str,
    agent_id: &str,
    status: Option<&str>,
    mut map: F,
) -> UaResult<Vec<T>>
where
    F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
{
    let mut stmt = c.prepare(
        "SELECT * FROM agent_tokens WHERE org_id = ?1 AND agent_id = ?2 AND (?3 IS NULL OR status = ?3) \
         ORDER BY issued_at DESC, id DESC",
    )?;
    let rows = stmt.query_map(params![org, agent_id, status], |r| map(r))?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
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

/// Whether an agent row of an organization other than `org` holds `label`, in
/// any letter case. Agent labels are one hub-wide namespace until slice I9 of
/// `docs/identity-migration.md`, and since slice I8a no key or trigger says
/// so: a writer that names an agent by label asks here. Only a label the
/// writer may otherwise use (one hub configuration reserves, whose stale row
/// is elsewhere) gets this far; the rest are refused as taken.
pub fn agent_label_held_elsewhere(c: &Connection, org: &str, label: &str) -> UaResult<bool> {
    Ok(c.query_row(
        "SELECT EXISTS (SELECT 1 FROM (SELECT ?1 AS org_id, ?2 AS label) v \
         JOIN agents a ON a.label = v.label COLLATE NOCASE AND a.org_id IS NOT v.org_id)",
        params![org, label],
        |r| r.get(0),
    )?)
}

/// Whether a node of an organization other than `org` holds the name `node`,
/// spelled the same. Node names are one hub-wide namespace until slice I9 of
/// `docs/identity-migration.md`, and since slice I8b no key or trigger says so.
pub fn node_name_held_elsewhere(c: &Connection, org: &str, node: &str) -> UaResult<bool> {
    Ok(c.query_row(
        "SELECT EXISTS (SELECT 1 FROM (SELECT ?1 AS org_id, ?2 AS node) v \
         JOIN nodes n ON n.node = v.node AND n.org_id IS NOT v.org_id)",
        params![org, node],
        |r| r.get(0),
    )?)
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

/// Bring agent `agent_id`'s lifecycle row in organization `org` to the label
/// the agent holds now, when a rename left it under an earlier one (slice
/// I7b). A lifecycle row is found by its id (`agent_lifecycle.agent_id`)
/// after a rename, by the lifecycle actions and, since slice I7c, by the
/// claim gate and the HTTP adapter (`governance::stopped`, `is_retired`),
/// but its label is the table's key: left behind, it would keep that name's
/// key, so whoever registers the old name next could write no lifecycle row
/// of its own. The lifecycle
/// actions call this before they write, so the row they write is keyed by
/// the current name. The id does not change (the follow trigger resolves the
/// new label to the same agent).
///
/// Refused as `agent_lifecycle_conflict` when another lifecycle row already
/// holds the current name (a row of a label that had no id, or a row another
/// rename stranded there): which of the two is the agent's state is not
/// for this write to decide. Returns how many rows moved (0 or 1).
pub fn lifecycle_follow_rename(c: &Connection, org: &str, agent_id: &str) -> UaResult<usize> {
    let moved = c.execute(
        "UPDATE agent_lifecycle SET agent = (SELECT a.label FROM agents a WHERE a.agent_id = ?2) \
         WHERE org_id = ?1 AND agent_id = ?2 \
         AND EXISTS (SELECT 1 FROM agents a WHERE a.agent_id = ?2 AND a.org_id = ?1 \
                     AND a.label <> agent_lifecycle.agent COLLATE BINARY)",
        params![org, agent_id],
    );
    match moved {
        Ok(n) => Ok(n),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if matches!(
                e.extended_code,
                rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY | rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
            ) =>
        {
            Err(ua_core::UaError::conflict_code(
                "agent_lifecycle_conflict",
                "the agent was renamed and another lifecycle row already holds its current name; \
                 resolve the two rows before changing its lifecycle. Nothing was changed",
            ))
        }
        Err(e) => Err(e.into()),
    }
}

/// The names of the acceptance runs bound to node `node_id` in organization
/// `org`, under whatever name the node had when each run started (slice
/// I7b). A run bound to another node's id is never one of them, even under a
/// name this node once had; a run with no id is the caller's to find under
/// the node's current name. `node_acceptance` is keyed by the name, so the
/// caller acts on each run by the name returned.
pub fn node_acceptance_runs(c: &Connection, org: &str, node_id: &str) -> UaResult<Vec<String>> {
    let mut stmt =
        c.prepare("SELECT node FROM node_acceptance WHERE org_id = ?1 AND node_id = ?2 ORDER BY node")?;
    let names = stmt.query_map(params![org, node_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
    Ok(names)
}

/// The id of the agent holding task `task_id`'s claim in organization `org`
/// (`tasks.claimed_by_id`, slice I5b's label-resolved dual-write), `None`
/// for an unclaimed task, a claim whose label named no agent, or a legacy
/// row (slice I7c). Whole-row task reads leave the id columns out, so the
/// claim checks read it here and compare by it when it is set.
pub fn task_claimant_id(c: &Connection, org: &str, task_id: i64) -> UaResult<Option<String>> {
    Ok(c.query_row(
        "SELECT claimed_by_id FROM tasks WHERE org_id = ?1 AND id = ?2",
        params![org, task_id],
        |r| r.get(0),
    )
    .optional()?
    .flatten())
}

/// The agent id delegation `id` of `org` records for its delegator, if any.
pub fn delegator_id(conn: &Connection, org: &str, id: i64) -> UaResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT from_agent_id FROM delegations WHERE org_id = ?1 AND id = ?2",
            params![org, id],
            |r| r.get(0),
        )
        .optional()?
        .flatten())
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

/// Record when an unrevoked OAuth grant was last used (`oauth_grants.last_used_at`).
pub fn touch_oauth_grant_last_used(c: &Connection, family_id: &str, now: &str) -> UaResult<()> {
    c.execute(
        "UPDATE oauth_grants SET last_used_at = ?2 WHERE family_id = ?1 AND revoked_at IS NULL",
        params![family_id, now],
    )?;
    Ok(())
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

/// Active bound `agent_tokens` holders in `org` whose recorded `agent_label`
/// matches `recorded_label` case-insensitively, paired with each holder's
/// current label in `agents` (if not forgotten). Used by `ua token revoke` to
/// print an operator hint when an agent was renamed and active bound tokens
/// still carry its old label.
pub fn active_bound_token_holders_for_recorded_label(
    c: &Connection,
    org: &str,
    recorded_label: &str,
) -> UaResult<Vec<(String, Option<String>)>> {
    let mut stmt = c.prepare(
        "SELECT DISTINCT t.agent_id, t.agent_label, a.label \
         FROM agent_tokens t \
         LEFT JOIN agents a ON a.agent_id = t.agent_id AND a.org_id = t.org_id \
         WHERE t.org_id = ?1 AND t.status = 'active' \
           AND t.agent_id IS NOT NULL \
         ORDER BY a.label, t.agent_id",
    )?;
    let mut rows = stmt
        .query_map(params![org], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
        })?
        .filter_map(|row| match row {
            Ok((aid, recorded, current)) if recorded.eq_ignore_ascii_case(recorded_label) => {
                Some(Ok((aid, current)))
            }
            Ok(_) => None,
            Err(e) => Some(Err(e)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    rows.dedup();
    Ok(rows)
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
        assert_eq!(rename_agent(&c, "default", "id-1", "renamed-1").unwrap(), 1);
        assert_eq!(rename_agent(&c, "org-b", "id-1", "cross-org").unwrap(), 0);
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
    fn a_lifecycle_row_follows_its_agents_rename_and_refuses_a_taken_name() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE agents (label TEXT PRIMARY KEY, org_id TEXT NOT NULL, agent_id TEXT UNIQUE);
             CREATE TABLE agent_lifecycle (agent TEXT PRIMARY KEY COLLATE NOCASE, org_id TEXT NOT NULL,
                                           state TEXT NOT NULL, agent_id TEXT);
             INSERT INTO agents VALUES ('renamed-1', 'default', 'id-1'), ('builder-2', 'default', 'id-2'),
                                       ('builder-3', 'org-b', 'id-3');
             INSERT INTO agent_lifecycle VALUES ('builder-1', 'default', 'retired', 'id-1'),
                                                ('builder-2', 'default', 'paused', 'id-2'),
                                                ('builder-3', 'org-b', 'paused', 'id-3');",
        )
        .unwrap();
        let label = |id: &str| -> String {
            c.query_row("SELECT agent FROM agent_lifecycle WHERE agent_id = ?1", [id], |r| r.get(0)).unwrap()
        };
        assert_eq!(lifecycle_follow_rename(&c, "default", "id-1").unwrap(), 1);
        assert_eq!(label("id-1"), "renamed-1");
        assert_eq!(lifecycle_follow_rename(&c, "default", "id-1").unwrap(), 0, "already current");
        assert_eq!(lifecycle_follow_rename(&c, "default", "id-2").unwrap(), 0, "never renamed");
        assert_eq!(lifecycle_follow_rename(&c, "default", "id-3").unwrap(), 0, "another organization's");
        // A rename onto a name another lifecycle row holds is refused, and
        // nothing moves.
        c.execute("UPDATE agents SET label = 'renamed-1-b' WHERE agent_id = 'id-1'", []).unwrap();
        c.execute("UPDATE agents SET label = 'RENAMED-1' WHERE agent_id = 'id-2'", []).unwrap();
        let e = lifecycle_follow_rename(&c, "default", "id-2").unwrap_err();
        assert_eq!(e.reason_code(), Some("agent_lifecycle_conflict"), "{e:?}");
        assert_eq!(label("id-2"), "builder-2");
    }

    #[test]
    fn a_nodes_acceptance_runs_are_found_by_its_id_and_never_another_nodes() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE node_acceptance (node TEXT PRIMARY KEY, org_id TEXT NOT NULL, node_id TEXT);
             INSERT INTO node_acceptance VALUES ('node-1', 'default', 'n-1'), ('node-0', 'default', 'n-2'),
                                                ('node-2', 'default', 'n-1'), ('node-3', 'default', NULL),
                                                ('node-9', 'org-b', 'n-1');",
        )
        .unwrap();
        assert_eq!(node_acceptance_runs(&c, "default", "n-1").unwrap(), ["node-1", "node-2"]);
        assert_eq!(node_acceptance_runs(&c, "org-b", "n-1").unwrap(), ["node-9"]);
        assert!(node_acceptance_runs(&c, "default", "n-7").unwrap().is_empty());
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
