//! `INSERT OR REPLACE` cannot move a tenant row to another organization
//! (`docs/organization.md`, `organization.v1`).
//!
//! SQLite resolves a key conflict in `INSERT OR REPLACE` by deleting the
//! conflicting row and inserting a new one, so the generated
//! `<table>_org_immutable` trigger (a `BEFORE UPDATE OF org_id` trigger) never
//! runs and the organization-exists trigger is satisfied by the organization
//! the statement names. `organization.v1.tenant_no_move` installs a
//! `BEFORE INSERT` guard on every tenant table; this file runs it against real
//! tables rather than the toy tables in the unit tests, one per identity the
//! guard has to cover: an `INTEGER PRIMARY KEY` (rowid) key, a hub-generated
//! `TEXT` key, a second UNIQUE column beside the key, a partial UNIQUE index,
//! a named rowid on a `TEXT`-key table, and a registry `TEXT` key with
//! organization-scoped unique columns.
//!
//! What each test pins: a replace across organizations is refused and writes
//! nothing; a replace inside the same organization still upserts, because the
//! queue and dispatch tables write that way.
//!
//! `UPDATE OR REPLACE` is the same hole through an update: `UPDATE OR REPLACE
//! tasks SET id = <victim> WHERE id = <own>` deletes the victim, whichever
//! organization holds it, and neither `_org_immutable` (the row's own `org_id`
//! does not change) nor the insert guard sees it.
//! `organization.v1.tenant_no_move_update` installs a `BEFORE UPDATE` guard
//! with the same identities; the tests after the insert ones run it per
//! identity shape: an `INTEGER PRIMARY KEY`, a `TEXT` key, a rowid change on a
//! `TEXT`-key table, a UNIQUE column beside the key and a partial UNIQUE
//! index. No guarded tenant table is `WITHOUT ROWID`, so that shape is pinned
//! by the unit tests in `ua-store` (`org.rs`). No tool issues
//! `UPDATE OR REPLACE`, so the governed test drives the guard's other side:
//! tool writes that update tenant rows keep working in two organizations.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_tools::{Hub, builtin_registry};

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

/// A replace on a UNIQUE column that is not the table's key: `memory`'s key is
/// `seq`, but a note is addressed by its unique `id`, so a replace on `id`
/// deletes the default organization's note and re-inserts it under another.
#[test]
fn a_replace_on_a_unique_column_beside_the_key_is_refused() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO memory (visibility, id, content, created_at, updated_at) \
         VALUES ('org', 'note-1', 'default plan', '{TS}', '{TS}')"
    ))
    .unwrap();
    assert_refused(
        &h,
        &format!(
            "INSERT OR REPLACE INTO memory (visibility, id, org_id, content, created_at, updated_at) \
             VALUES ('org', 'note-1', '{ORG_B}', 'planted', '{TS}', '{TS}')"
        ),
    );
    assert_eq!(org_of(&h, "memory", "id = 'note-1'"), DEFAULT_ORG);
    let content: String = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT content FROM memory WHERE id = 'note-1'", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(content, "default plan");
}

/// A fresh key on another row's unique value: `message_index` is keyed by
/// `message_id`, but `event_ulid` is unique, so a replace with a new message id
/// and the default row's `event_ulid` deletes that row.
#[test]
fn a_replace_on_a_second_unique_column_is_refused() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO message_index (message_id, recipient, sender, act, conversation_id, event_ulid, \
         event_seq, created_at) VALUES ('m1', 'r', 's', 'inform', 'c1', 'u1', 1, '{TS}')"
    ))
    .unwrap();
    h.exec(&format!(
        "INSERT OR REPLACE INTO message_index (message_id, org_id, recipient, sender, act, conversation_id, \
         event_ulid, event_seq, created_at) VALUES ('m1', '{DEFAULT_ORG}', 'r', 's', 'inform', 'c1', 'u1', 1, '{TS}')"
    ))
    .unwrap();
    assert_refused(
        &h,
        &format!(
            "INSERT OR REPLACE INTO message_index (message_id, org_id, recipient, sender, act, conversation_id, \
             event_ulid, event_seq, created_at) VALUES ('m2', '{ORG_B}', 'r', 's', 'inform', 'c9', 'u1', 9, '{TS}')"
        ),
    );
    let n: i64 = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM message_index WHERE event_ulid = 'u1' AND org_id = ?1",
                [DEFAULT_ORG],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(n, 1, "the default organization's row survived");
}

/// A partial UNIQUE index: `task_holds` is unique on `root_task_id` while the
/// hold is active, so a fresh hold on the same task collides across
/// organizations even though its own key is new.
#[test]
fn a_replace_on_a_partial_unique_index_is_refused() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO task_holds (root_task_id, mode, status, created_by, created_at) \
         VALUES (42, 'pause', 'active', 'op', '{TS}')"
    ))
    .unwrap();
    assert_refused(
        &h,
        &format!(
            "INSERT OR REPLACE INTO task_holds (root_task_id, org_id, mode, status, created_by, created_at) \
             VALUES (42, '{ORG_B}', 'pause', 'active', 'op', '{TS}')"
        ),
    );
    let org: String = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT org_id FROM task_holds WHERE root_task_id = 42", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(org, DEFAULT_ORG);
}

/// A named rowid on a `TEXT`-key table: `offices` is keyed by `id`, so a replace
/// can name the victim's rowid and delete it without touching the key.
#[test]
fn a_replace_naming_a_rowid_on_a_text_key_table_is_refused() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO offices (id, org_id, slug, name, profiles, created_at) \
         VALUES ('o1', '{DEFAULT_ORG}', 'ops', 'Ops', '[]', '{TS}')"
    ))
    .unwrap();
    let rowid: i64 = h
        .hub
        .db()
        .read(|c| Ok(c.query_row("SELECT rowid FROM offices WHERE id = 'o1'", [], |r| r.get(0))?))
        .unwrap();
    assert_refused(
        &h,
        &format!(
            "INSERT OR REPLACE INTO offices (rowid, id, org_id, slug, name, profiles, created_at) \
             VALUES ({rowid}, 'o2', '{ORG_B}', 'ops2', 'Stolen', '[]', '{TS}')"
        ),
    );
    assert_eq!(org_of(&h, "offices", "id = 'o1'"), DEFAULT_ORG);
}

/// The guards are triggers, so they are visible in `sqlite_master` and the
/// classification test can hold every tenant table to them. This keeps the
/// tests in this file honest if one of the tables changes shape.
#[test]
fn every_real_tenant_table_used_here_carries_both_guards() {
    let h = H::new();
    for t in ["tool_calls", "tasks", "message_index", "offices", "memory", "task_holds"] {
        for guard in ["org_no_move", "org_no_move_update"] {
            let n: i64 = h
                .hub
                .db()
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = ?1 AND tbl_name = ?2",
                        rusqlite::params![format!("{t}_{guard}"), t],
                        |r| r.get(0),
                    )?)
                })
                .unwrap();
            assert_eq!(n, 1, "{t}_{guard}");
        }
    }
}

fn count(h: &H, sql: &str) -> i64 {
    h.hub.db().read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
}

fn text(h: &H, sql: &str) -> String {
    h.hub.db().read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
}

/// The probe that found the hole: org-b's task 501 takes the default
/// organization's task 500 by `UPDATE OR REPLACE`. Refused, both rows intact;
/// the same statement inside one organization still replaces; a plain change
/// of `org_id` is still `_org_immutable`'s refusal.
#[test]
fn an_update_or_replace_cannot_take_another_organizations_task_id() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO tasks (id, org_id, title, created_at, updated_at) VALUES \
         (500, '{DEFAULT_ORG}', 'default task', '{TS}', '{TS}'), \
         (501, '{ORG_B}', 'org-b task', '{TS}', '{TS}'), \
         (502, '{ORG_B}', 'org-b other', '{TS}', '{TS}')"
    ))
    .unwrap();
    assert_refused(&h, "UPDATE OR REPLACE tasks SET id = 500 WHERE id = 501");
    assert_refused(&h, "UPDATE tasks SET id = 500 WHERE id = 501");
    assert_eq!(org_of(&h, "tasks", "id = 500"), DEFAULT_ORG);
    assert_eq!(text(&h, "SELECT title FROM tasks WHERE id = 500"), "default task");
    assert_eq!(org_of(&h, "tasks", "id = 501"), ORG_B);
    // Same organization: the replace deletes org-b's own task 502.
    h.exec("UPDATE OR REPLACE tasks SET id = 502 WHERE id = 501").unwrap();
    assert_eq!(text(&h, "SELECT title FROM tasks WHERE id = 502"), "org-b task");
    assert_eq!(count(&h, "SELECT COUNT(*) FROM tasks WHERE id IN (500, 501, 502)"), 2);
    // `_org_immutable` still refuses a plain move.
    assert_refused(&h, &format!("UPDATE tasks SET org_id = '{ORG_B}' WHERE id = 500"));
    assert_eq!(org_of(&h, "tasks", "id = 500"), DEFAULT_ORG);
}

/// A `TEXT` key and the rowid of a `TEXT`-key table: org-b's office takes the
/// default office's id, or its rowid without touching the key.
#[test]
fn an_update_or_replace_cannot_take_another_organizations_office_key_or_rowid() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO offices (id, org_id, slug, name, profiles, created_at) VALUES \
         ('o1', '{DEFAULT_ORG}', 'ops', 'Ops', '[]', '{TS}'), \
         ('o2', '{ORG_B}', 'ops', 'Ops B', '[]', '{TS}')"
    ))
    .unwrap();
    let victim = count(&h, "SELECT rowid FROM offices WHERE id = 'o1'");
    assert_refused(&h, "UPDATE OR REPLACE offices SET id = 'o1' WHERE id = 'o2'");
    assert_refused(&h, &format!("UPDATE OR REPLACE offices SET rowid = {victim} WHERE id = 'o2'"));
    assert_eq!(org_of(&h, "offices", "id = 'o1'"), DEFAULT_ORG);
    assert_eq!(count(&h, "SELECT rowid FROM offices WHERE id = 'o1'"), victim);
    assert_eq!(text(&h, "SELECT name FROM offices WHERE id = 'o2'"), "Ops B");
    // A rowid change onto a free rowid moves nothing and is not refused.
    h.exec("UPDATE offices SET rowid = 90000 WHERE id = 'o2'").unwrap();
}

/// UNIQUE columns beside the key: `memory.id` (keyed by `seq`) and
/// `message_index.event_ulid` (keyed by `message_id`).
#[test]
fn an_update_or_replace_cannot_take_another_organizations_unique_value() {
    let h = H::new();
    h.exec(&format!(
        "INSERT INTO memory (visibility, id, org_id, content, created_at, updated_at) VALUES \
         ('org', 'note-1', '{DEFAULT_ORG}', 'default plan', '{TS}', '{TS}'), \
         ('org', 'note-2', '{ORG_B}', 'org-b plan', '{TS}', '{TS}')"
    ))
    .unwrap();
    assert_refused(&h, "UPDATE OR REPLACE memory SET id = 'note-1' WHERE id = 'note-2'");
    assert_eq!(org_of(&h, "memory", "id = 'note-1'"), DEFAULT_ORG);
    assert_eq!(text(&h, "SELECT content FROM memory WHERE id = 'note-1'"), "default plan");

    h.exec(&format!(
        "INSERT INTO message_index (message_id, org_id, recipient, sender, act, conversation_id, event_ulid, \
         event_seq, created_at) VALUES \
         ('m1', '{DEFAULT_ORG}', 'r', 's', 'inform', 'c1', 'u1', 1, '{TS}'), \
         ('m2', '{ORG_B}', 'r', 's', 'inform', 'c2', 'u2', 2, '{TS}')"
    ))
    .unwrap();
    assert_refused(&h, "UPDATE OR REPLACE message_index SET event_ulid = 'u1' WHERE message_id = 'm2'");
    assert_eq!(org_of(&h, "message_index", "event_ulid = 'u1'"), DEFAULT_ORG);
    assert_eq!(count(&h, "SELECT COUNT(*) FROM message_index"), 2);
}

/// A partial UNIQUE index: `task_holds` is unique on `root_task_id` while the
/// hold is active. Org-b's finished hold on the same task is outside the index
/// and may be updated freely; bringing it into the index onto the default
/// organization's active hold is refused.
#[test]
fn an_update_or_replace_cannot_take_another_organizations_partial_unique_value() {
    let h = H::new();
    // Org-b's released hold first: the insert guard reads the partial index's
    // predicate on the stored row only, so it would refuse a released hold
    // beside an active one (it fails closed; the update guard reads both rows).
    h.exec(&format!(
        "INSERT INTO task_holds (root_task_id, org_id, mode, status, created_by, created_at) VALUES \
         (42, '{ORG_B}', 'pause', 'released', 'op', '{TS}'), \
         (42, '{DEFAULT_ORG}', 'pause', 'active', 'op', '{TS}')"
    ))
    .unwrap();
    h.exec(&format!("UPDATE task_holds SET mode = 'cancel' WHERE org_id = '{ORG_B}'")).unwrap();
    assert_refused(
        &h,
        &format!("UPDATE OR REPLACE task_holds SET status = 'active' WHERE org_id = '{ORG_B}'"),
    );
    assert_eq!(
        text(&h, "SELECT org_id FROM task_holds WHERE root_task_id = 42 AND status = 'active'"),
        DEFAULT_ORG
    );
    assert_eq!(count(&h, "SELECT COUNT(*) FROM task_holds WHERE root_task_id = 42"), 2);
}

fn agent(org: &str) -> Caller {
    Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("builder-1-s".into()),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

/// No tool issues `UPDATE OR REPLACE`, so the governed path cannot reach the
/// update guard's refusal. What it can reach is the guard's cost: every update
/// of a tenant row now runs it. Tool writes that update `tasks` rows
/// (`task_claim`) keep working in two organizations, and a raw `UPDATE OR
/// REPLACE` between their tasks is still refused afterwards.
#[tokio::test]
async fn governed_task_writes_in_two_organizations_pass_the_update_guard() {
    let h = H::new();
    let reg = builtin_registry();
    let mut ids = Vec::new();
    for org in [DEFAULT_ORG, ORG_B] {
        let who = agent(org);
        let added: Value = reg
            .call(&h.hub, &who, "task_add", json!({ "title": format!("{org} work") }))
            .await
            .unwrap_or_else(|e| panic!("{org}: task_add: {e:?}"));
        let id = added["id"].as_i64().unwrap();
        reg.call(&h.hub, &who, "task_claim", json!({ "id": id }))
            .await
            .unwrap_or_else(|e| panic!("{org}: task_claim: {e:?}"));
        ids.push(id);
    }
    let (a, b) = (ids[0], ids[1]);
    assert_eq!(
        count(&h, &format!("SELECT COUNT(*) FROM tasks WHERE id IN ({a}, {b}) AND claimed_by IS NOT NULL")),
        2
    );
    assert_refused(&h, &format!("UPDATE OR REPLACE tasks SET id = {a} WHERE id = {b}"));
    assert_eq!(org_of(&h, "tasks", &format!("id = {a}")), DEFAULT_ORG);
    assert_eq!(org_of(&h, "tasks", &format!("id = {b}")), ORG_B);
}
