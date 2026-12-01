//! `INSERT OR REPLACE` cannot move a tenant row to another organization
//! (`docs/organization.md`, `organization.v1`).
//!
//! SQLite resolves a key conflict in `INSERT OR REPLACE` by deleting the
//! conflicting row and inserting a new one, so the generated
//! `<table>_org_immutable` trigger (a `BEFORE UPDATE OF org_id` trigger) never
//! runs and the organization-exists trigger is satisfied by the organization
//! the statement names. `organization.v1.tenant_no_move` installs a
//! `BEFORE INSERT` guard on every tenant table; this file runs it against real
//! tables rather than the toy tables in the unit tests, one per key shape:
//! an `INTEGER PRIMARY KEY` (rowid) key, a hub-generated `TEXT` key, a
//! `TEXT` key with a second unique column, and a registry `TEXT` key with
//! organization-scoped unique columns.
//!
//! What each test pins: a replace across organizations is refused and writes
//! nothing; a replace inside the same organization still upserts, because the
//! queue and dispatch tables write that way.

use ua_core::{Config, DEFAULT_ORG, UaError};
use ua_tools::Hub;

const ORG_B: &str = "org-b";
const TS: &str = "2026-01-01T00:00:00+00:00";

struct H {
    hub: Hub,
    _dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::for_home(dir.path());
        let hub = Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                     VALUES (?1, ?1, 'Org B', '[\"developer\"]', ?2)",
                    rusqlite::params![ORG_B, TS],
                )?;
                Ok(())
            })
            .unwrap();
        Self { hub, _dir: dir }
    }

    /// Run one statement; `Err` is the guard's refusal.
    fn exec(&self, sql: &str) -> Result<(), UaError> {
        self.hub.db().write(|tx| {
            tx.execute_batch(sql)?;
            Ok(())
        })
    }
}

/// A row's organization, read back after a refused write.
fn org_of(h: &H, table: &str, key: &str) -> String {
    let sql = format!("SELECT org_id FROM {table} WHERE {key}");
    h.hub.db().read(|c| Ok(c.query_row(&sql, [], |r| r.get::<_, String>(0))?)).unwrap()
}

/// The refused write must be the guard, not some other constraint.
fn assert_refused(h: &H, sql: &str) {
    let err = h.exec(sql).expect_err(sql).to_string();
    assert!(err.contains("org_id cannot change"), "{sql}: {err}");
}

#[test]
fn a_tool_call_cannot_be_replaced_into_another_organization() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO tool_calls (id, tool, caller, profile, transport, started_at, duration_ms, outcome) \
         VALUES (1, 't', 'c', 'p', 'x', '{TS}', 1, 'ok')"
    ))
    .unwrap();
    // Same organization: an ordinary upsert.
    h.exec(&format!(
        "INSERT OR REPLACE INTO tool_calls (id, org_id, tool, caller, profile, transport, started_at, \
         duration_ms, outcome) VALUES (1, '{DEFAULT_ORG}', 't2', 'c', 'p', 'x', '{TS}', 1, 'ok')"
    ))
    .unwrap();
    assert_refused(
        &h,
        &format!(
            "INSERT OR REPLACE INTO tool_calls (id, org_id, tool, caller, profile, transport, started_at, \
             duration_ms, outcome) VALUES (1, '{ORG_B}', 'stolen', 'c', 'p', 'x', '{TS}', 1, 'ok')"
        ),
    );
    let tool: String = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT tool FROM tool_calls WHERE id = 1", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(tool, "t2", "the row was not rewritten");
    assert_eq!(org_of(&h, "tool_calls", "id = 1"), DEFAULT_ORG);
}

#[test]
fn a_task_cannot_be_replaced_into_another_organization() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO tasks (id, title, created_at, updated_at) VALUES (1, 'held', '{TS}', '{TS}')"
    ))
    .unwrap();
    h.exec(&format!(
        "INSERT OR REPLACE INTO tasks (id, org_id, title, created_at, updated_at) \
         VALUES (1, '{DEFAULT_ORG}', 'revised', '{TS}', '{TS}')"
    ))
    .unwrap();
    assert_refused(
        &h,
        &format!(
            "INSERT OR REPLACE INTO tasks (id, org_id, title, created_at, updated_at) \
             VALUES (1, '{ORG_B}', 'stolen', '{TS}', '{TS}')"
        ),
    );
    assert_eq!(org_of(&h, "tasks", "id = 1"), DEFAULT_ORG);
    let title: String = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT title FROM tasks WHERE id = 1", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(title, "revised");
}

#[test]
fn a_message_index_row_cannot_be_replaced_into_another_organization() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO message_index (message_id, recipient, sender, act, conversation_id, event_ulid, \
         event_seq, created_at) VALUES ('m1', 'r', 's', 'inform', 'c1', 'u1', 1, '{TS}')"
    ))
    .unwrap();
    h.exec(&format!(
        "INSERT OR REPLACE INTO message_index (message_id, org_id, recipient, sender, act, conversation_id, \
         event_ulid, event_seq, created_at) VALUES ('m1', '{DEFAULT_ORG}', 'r', 's', 'inform', 'c2', 'u2', 2, '{TS}')"
    ))
    .unwrap();
    assert_refused(
        &h,
        &format!(
            "INSERT OR REPLACE INTO message_index (message_id, org_id, recipient, sender, act, conversation_id, \
             event_ulid, event_seq, created_at) VALUES ('m1', '{ORG_B}', 'r', 's', 'inform', 'c3', 'u3', 3, '{TS}')"
        ),
    );
    assert_eq!(org_of(&h, "message_index", "message_id = 'm1'"), DEFAULT_ORG);
}

#[test]
fn an_office_cannot_be_replaced_into_another_organization() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO offices (id, org_id, slug, name, profiles, created_at) \
         VALUES ('o1', '{DEFAULT_ORG}', 'ops', 'Ops', '[]', '{TS}')"
    ))
    .unwrap();
    h.exec(&format!(
        "INSERT OR REPLACE INTO offices (id, org_id, slug, name, profiles, created_at) \
         VALUES ('o1', '{DEFAULT_ORG}', 'ops', 'Ops renamed', '[]', '{TS}')"
    ))
    .unwrap();
    assert_refused(
        &h,
        &format!(
            "INSERT OR REPLACE INTO offices (id, org_id, slug, name, profiles, created_at) \
             VALUES ('o1', '{ORG_B}', 'ops', 'Stolen', '[]', '{TS}')"
        ),
    );
    assert_eq!(org_of(&h, "offices", "id = 'o1'"), DEFAULT_ORG);
    let name: String = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT name FROM offices WHERE id = 'o1'", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(name, "Ops renamed");
}

/// The report path itself: the guard is a trigger, so it is visible in
/// `sqlite_master` and the classification test can hold every tenant table to
/// it. This keeps the JSON import above from being dead weight if the tables
/// change shape.
#[test]
fn every_real_tenant_table_used_here_carries_the_guard() {
    let h = H::new();
    for t in ["tool_calls", "tasks", "message_index", "offices"] {
        let n: i64 = h
            .hub
            .db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = ?1 AND tbl_name = ?2",
                    rusqlite::params![format!("{t}_org_no_move"), t],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(n, 1, "{t}");
    }
    // And the status a refusal writes: nothing.
}
