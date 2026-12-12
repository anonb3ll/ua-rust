//! Persistent dispatch kill switch state (`dispatch.v5.kill_switch`).
//!
//! Stores per-organization and hub-global dispatch halt flags in SQLite so no
//! workspace file edit can toggle or clear them. Every toggle is written inside
//! the same [`WriteTx`] as its ledger event (`agent.dispatch.kill_switch`).
//!
//! - Global switch: `scope = "*"`, `org_id = NULL`.
//! - Per-organization switch: `scope = <org_id>`, `org_id = <org_id>`.
//!
//! Rows are never deleted (`dispatch_halts_no_delete`): clearing a halt sets
//! `halted = 0` along with who cleared it, why, and when, keeping the latest
//! transition queryable alongside the append-only ledger.

use rusqlite::{Connection, OptionalExtension, params};
use ua_core::UaResult;

use crate::db::WriteTx;
use crate::schema::SchemaPart;

/// Scope sentinel for the hub-wide kill switch row.
pub const GLOBAL_SCOPE: &str = "*";

/// Machine-readable refusal and failure reason used whenever the kill switch
/// refuses or terminates work.
pub const DISPATCH_HALTED: &str = "dispatch_halted";

/// Distinct `dispatch_runs.failure_class` for runs terminated by the kill
/// switch so neither the reaper nor quota observers confuse a halt with a
/// crash, timeout, or provider failure.
pub const HALT_FAILURE_CLASS: &str = "halt";

/// Schema part name for the persistent kill switch table.
pub const DISPATCH_HALT_PART_NAME: &str = "dispatch.v5.kill_switch";

/// Create `dispatch_halts` (hub-scoped control table with nullable `org_id`,
/// `NULL` for the hub-wide `*` row and a verified `orgs(id)` for a per-org
/// row).
pub const DISPATCH_HALT_PART: SchemaPart = SchemaPart {
    name: DISPATCH_HALT_PART_NAME,
    sql: "
CREATE TABLE IF NOT EXISTS dispatch_halts (
    scope TEXT PRIMARY KEY,
    org_id TEXT REFERENCES orgs(id),
    halted INTEGER NOT NULL CHECK (halted IN (0, 1)),
    reason TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_kind TEXT,
    actor_id TEXT,
    updated_at TEXT NOT NULL,
    CHECK (
        (scope = '*' AND org_id IS NULL)
        OR (scope != '*' AND org_id = scope)
    ),
    CHECK (
        (actor_kind IS NULL AND actor_id IS NULL)
        OR (actor_kind IS NOT NULL AND actor_id IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_dispatch_halts_active
    ON dispatch_halts(halted, scope);
CREATE TRIGGER IF NOT EXISTS dispatch_halts_org_exists
BEFORE INSERT ON dispatch_halts
WHEN NEW.org_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM orgs WHERE id = NEW.org_id)
BEGIN
    SELECT RAISE(ABORT, 'unknown org_id on dispatch_halts');
END;
CREATE TRIGGER IF NOT EXISTS dispatch_halts_scope_immutable
BEFORE UPDATE ON dispatch_halts
WHEN OLD.scope != NEW.scope OR OLD.org_id IS NOT NEW.org_id
BEGIN
    SELECT RAISE(ABORT, 'dispatch_halts scope and org_id are immutable');
END;
CREATE TRIGGER IF NOT EXISTS dispatch_halts_no_delete
BEFORE DELETE ON dispatch_halts
BEGIN
    SELECT RAISE(ABORT, 'dispatch_halts rows cannot be deleted; set halted = 0 to clear');
END;
",
};

/// One persisted kill switch row (either the hub-wide `*` row or one org row).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaltRow {
    pub scope: String,
    pub org_id: Option<String>,
    pub halted: bool,
    pub reason: String,
    pub actor: String,
    pub actor_kind: Option<String>,
    pub actor_id: Option<String>,
    pub updated_at: String,
}

impl HaltRow {
    /// True when this row is the hub-wide global kill switch.
    pub fn is_global(&self) -> bool {
        self.scope == GLOBAL_SCOPE
    }

    /// Human-readable scope name (`"global"` or `"org"`).
    pub fn scope_kind(&self) -> &'static str {
        if self.is_global() { "global" } else { "org" }
    }
}

fn from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HaltRow> {
    Ok(HaltRow {
        scope: r.get(0)?,
        org_id: r.get(1)?,
        halted: r.get::<_, i64>(2)? != 0,
        reason: r.get(3)?,
        actor: r.get(4)?,
        actor_kind: r.get(5)?,
        actor_id: r.get(6)?,
        updated_at: r.get(7)?,
    })
}

/// Return the active halt blocking `org`, if any.
///
/// Checks both the hub-wide global switch (`*`) and `org`'s switch; when both
/// are engaged, the global switch is returned first.
pub fn active_halt(conn: &Connection, org: &str) -> UaResult<Option<HaltRow>> {
    Ok(conn
        .query_row(
            "SELECT scope, org_id, halted, reason, actor, actor_kind, actor_id, updated_at \
             FROM dispatch_halts \
             WHERE halted = 1 AND scope IN ('*', ?1) \
             ORDER BY CASE WHEN scope = '*' THEN 0 ELSE 1 END \
             LIMIT 1",
            params![org],
            from_row,
        )
        .optional()?)
}

/// Return the stored row for a single scope (`"*"` or an `org_id`), whether
/// currently halted or cleared.
pub fn get_scope(conn: &Connection, scope: &str) -> UaResult<Option<HaltRow>> {
    Ok(conn
        .query_row(
            "SELECT scope, org_id, halted, reason, actor, actor_kind, actor_id, updated_at \
             FROM dispatch_halts WHERE scope = ?1",
            params![scope],
            from_row,
        )
        .optional()?)
}

/// Return all currently active per-organization halt rows (excluding `*`),
/// ordered by `scope`. Hub-operator inspection only.
pub fn list_active_org_halts(conn: &Connection) -> UaResult<Vec<HaltRow>> {
    let mut stmt = conn.prepare(
        "SELECT scope, org_id, halted, reason, actor, actor_kind, actor_id, updated_at \
         FROM dispatch_halts \
         WHERE halted = 1 AND scope != '*' \
         ORDER BY scope",
    )?;
    let rows = stmt.query_map([], from_row)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Return `(org_id, run_id)` for every live dispatch run in scope (`None` =
/// every organization; `Some(org)` = only that organization), ordered oldest
/// first. Used when engaging the kill switch so every in-flight run is
/// immediately terminated with `dispatch_halted`.
pub fn live_run_ids_in_scope(conn: &Connection, org_id: Option<&str>) -> UaResult<Vec<(String, String)>> {
    let mut stmt = conn.prepare(
        "SELECT org_id, run_id FROM dispatch_runs \
         WHERE state IN ('claimed','launched','running') \
           AND (?1 IS NULL OR org_id = ?1) \
         ORDER BY created_at, rowid",
    )?;
    let rows = stmt
        .query_map(params![org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Return `(org_id, item_id)` for every open (`queued` or `claimed`) standalone
/// node queue item (`run_id IS NULL`) in scope (`None` = every organization;
/// `Some(org)` = only that organization), excluding hub device acceptance
/// probes (`backend = 'acceptance'`).
pub fn open_standalone_node_items_in_scope(
    conn: &Connection,
    org_id: Option<&str>,
) -> UaResult<Vec<(String, String)>> {
    let mut stmt = conn.prepare(
        "SELECT org_id, id FROM node_dispatch \
         WHERE status IN ('queued','claimed') \
           AND run_id IS NULL \
           AND backend != 'acceptance' \
           AND (?1 IS NULL OR org_id = ?1) \
         ORDER BY created_at, rowid",
    )?;
    let rows = stmt
        .query_map(params![org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Engage or clear a kill switch scope inside `tx`.
///
/// Pass `org_id = None` for the hub-wide global switch (`scope = "*"`), or
/// `org_id = Some(org)` for that organization's switch. Returns the updated
/// row and whether `halted` actually changed from its previous value.
#[allow(clippy::too_many_arguments)]
pub fn set_halt(
    tx: &WriteTx<'_>,
    org_id: Option<&str>,
    halted: bool,
    reason: &str,
    actor: &str,
    actor_kind: Option<&str>,
    actor_id: Option<&str>,
    updated_at: &str,
) -> UaResult<(HaltRow, bool)> {
    let scope = org_id.unwrap_or(GLOBAL_SCOPE);
    let prev = get_scope(tx, scope)?;
    let changed = prev.as_ref().is_none_or(|r| r.halted != halted);
    tx.execute(
        "INSERT INTO dispatch_halts (scope, org_id, halted, reason, actor, actor_kind, actor_id, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         ON CONFLICT(scope) DO UPDATE SET \
             halted = excluded.halted, \
             reason = excluded.reason, \
             actor = excluded.actor, \
             actor_kind = excluded.actor_kind, \
             actor_id = excluded.actor_id, \
             updated_at = excluded.updated_at",
        params![scope, org_id, i64::from(halted), reason, actor, actor_kind, actor_id, updated_at],
    )?;
    let row = HaltRow {
        scope: scope.to_string(),
        org_id: org_id.map(str::to_string),
        halted,
        reason: reason.to_string(),
        actor: actor.to_string(),
        actor_kind: actor_kind.map(str::to_string),
        actor_id: actor_id.map(str::to_string),
        updated_at: updated_at.to_string(),
    };
    Ok((row, changed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Db;
    use crate::org::STORE_PART;

    fn open_db() -> Db {
        let db = Db::open_in_memory::<crate::Part>(&[
            crate::ledger::SCHEMA.into(),
            STORE_PART.into(),
            DISPATCH_HALT_PART.into(),
        ])
        .unwrap();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        db
    }

    #[test]
    fn org_and_global_halts_are_independent_and_global_wins() {
        let db = open_db();
        assert!(db.read(|c| active_halt(c, "default")).unwrap().is_none());

        // Halt org-b only: default stays clear.
        let (row, changed) = db
            .write(|tx| {
                set_halt(tx, Some("org-b"), true, "incident-b", "op", None, None, "2026-01-01T00:00:01+00:00")
            })
            .unwrap();
        assert!(changed);
        assert!(!row.is_global());
        assert!(db.read(|c| active_halt(c, "default")).unwrap().is_none());
        let active = db.read(|c| active_halt(c, "org-b")).unwrap().unwrap();
        assert_eq!(active.scope, "org-b");
        assert_eq!(active.reason, "incident-b");

        // Engaging global halts default and takes precedence over org-b.
        db.write(|tx| {
            set_halt(tx, None, true, "hub-stop", "op", None, None, "2026-01-01T00:00:02+00:00")
        })
        .unwrap();
        let g_def = db.read(|c| active_halt(c, "default")).unwrap().unwrap();
        assert!(g_def.is_global());
        assert_eq!(g_def.reason, "hub-stop");
        let g_b = db.read(|c| active_halt(c, "org-b")).unwrap().unwrap();
        assert!(g_b.is_global());

        // Clearing global leaves org-b still halted.
        let (_, changed) = db
            .write(|tx| {
                set_halt(tx, None, false, "all-clear", "op", None, None, "2026-01-01T00:00:03+00:00")
            })
            .unwrap();
        assert!(changed);
        assert!(db.read(|c| active_halt(c, "default")).unwrap().is_none());
        let still_b = db.read(|c| active_halt(c, "org-b")).unwrap().unwrap();
        assert_eq!(still_b.scope, "org-b");
        assert_eq!(still_b.reason, "incident-b");

        // Deleting a row is refused by trigger.
        let err = db
            .write(|tx| {
                tx.execute("DELETE FROM dispatch_halts WHERE scope = 'org-b'", [])?;
                Ok(())
            })
            .unwrap_err();
        assert!(err.to_string().contains("cannot be deleted"), "{err}");

        // Unknown org_id is refused by trigger/FK.
        let err = db
            .write(|tx| {
                set_halt(tx, Some("no-such-org"), true, "bad", "op", None, None, "2026-01-01T00:00:04+00:00")
            })
            .unwrap_err();
        assert!(err.to_string().contains("unknown org_id"), "{err}");
    }
}
