//! People (`organization.v2.people`, slice M1 of `docs/identity-migration.md`;
//! `docs/organization.md`, *People*): `users`, `org_memberships` and
//! `org_bootstrap`, against a real database.
//!
//! - The parts keep their names and checksums once released.
//! - A store from before M1 takes the parts: the registry and the name
//!   timeline keep every row, the three tables are created empty, and a
//!   re-open applies nothing.
//! - The keys: a user's id is fixed and never reissued, a user is never
//!   deleted, a membership is one per user and organization, a name is
//!   unique per organization case-insensitively, a membership never moves to
//!   another organization or another user, and no REPLACE deletes another
//!   row. The bootstrap tombstone is written once.
//! - One user holds two different names in two organizations, each with its
//!   own `principal_names` interval; a name held in one organization is free
//!   in another, and an agent label and a person name never collide (§10
//!   row 13, at the schema level).
//!
//! Schema only: nothing in the hub writes these tables until M2 and M3, so
//! the rows here are written by SQL. Every value is fake.

use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use ua_store::Part;

const AT: &str = "2026-01-01T00:00:00+00:00";
const ORG_B: &str = "org-people-b";
const U1: &str = "0190a5b2-0000-7000-8000-0000000d0001";
const U2: &str = "0190a5b2-0000-7000-8000-0000000d0002";
const AGENT_ID: &str = "0190a5b2-0000-7000-8000-0000000d00a1";

/// The parts a store had before M1, as far as this crate's tables reach:
/// the ledger, the organization registry (which creates `orgs` and the
/// default organization) and the name timeline (`identity.v1.store`).
fn before_m1() -> Vec<Part> {
    vec![ua_store::ledger::SCHEMA.into(), ua_org::SCHEMA.into(), ua_store::principals::STORE_PART.into()]
}

fn all() -> Vec<Part> {
    let mut parts = before_m1();
    parts.extend(ua_org::people_parts());
    parts
}

fn apply(conn: &mut Connection, parts: &[Part]) -> Vec<&'static str> {
    ua_store::schema::apply(conn, parts).unwrap()
}

fn store() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    apply(&mut conn, &all());
    conn.execute(
        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) VALUES (?1, ?1, 'B', '[]', ?2)",
        [ORG_B, AT],
    )
    .unwrap();
    conn
}

fn user(conn: &Connection, id: &str) -> rusqlite::Result<usize> {
    conn.execute("INSERT INTO users (id, created_at) VALUES (?1, ?2)", [id, AT])
}

fn member(conn: &Connection, org: &str, user: &str, name: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
         VALUES (?1, ?2, ?3, 'member', 'operator', ?4)",
        [org, user, name, AT],
    )
}

fn one<T: rusqlite::types::FromSql>(conn: &Connection, sql: &str) -> T {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn err(r: rusqlite::Result<usize>) -> String {
    r.unwrap_err().to_string()
}

/// The open `principal_names` intervals of kind `user`, as
/// `(org_id, id, label)`, ordered.
fn open_names(conn: &Connection) -> Vec<(String, String, String)> {
    conn.prepare(
        "SELECT org_id, id, label FROM principal_names WHERE kind = 'user' AND to_at IS NULL ORDER BY org_id, id",
    )
    .unwrap()
    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

#[test]
fn the_people_parts_keep_their_names_and_checksums() {
    let sum = hex::encode(Sha256::digest(ua_org::PEOPLE_PART.sql.as_bytes()));
    assert_eq!(
        (ua_org::PEOPLE_PART.name, sum.as_str()),
        ("organization.v2.people", "3bbbfc4fe9304d890e97cbc7ce82b42afd3cde0a4dab1854412d4ae054451e71"),
        "released schema part checksum"
    );
    let tenant = Part::from(ua_org::PEOPLE_TENANT_PART);
    assert_eq!(
        (tenant.name, tenant.checksum().as_str()),
        ("organization.v2.people.tenant", "dc7c3bf881da20411756b931eedbada9ac60705662bc192f1031f334677086d8"),
        "released procedure part checksum (name, version, arguments)"
    );
    assert_eq!(ua_org::PEOPLE_TENANT_PART.args, ["org_memberships"]);
    let names: Vec<&str> = ua_org::people_parts().iter().map(|p| p.name).collect();
    assert_eq!(names, [ua_org::PEOPLE_PART_NAME, ua_org::PEOPLE_TENANT_PART_NAME]);
    assert!(
        !ua_org::schema_parts().iter().any(|p| p.name == ua_org::PEOPLE_PART_NAME),
        "registered after the identity backfill, not with the registry"
    );
}

/// A store from before M1, with registry rows and name intervals, takes the
/// people parts: nothing it held changes, the three tables are created
/// empty with their keys, and a re-open applies nothing.
#[test]
fn a_store_from_before_m1_upgrades_and_reopening_applies_nothing() {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    assert_eq!(apply(&mut conn, &before_m1()).len(), before_m1().len());
    conn.execute_batch(&format!(
        "INSERT INTO offices (id, org_id, slug, name, profiles, created_at)
             VALUES ('office-1', 'default', 'eng', 'Engineering', '[\"developer\"]', '{AT}');
         INSERT INTO org_role_grants (org_id, label, role, added_by, added_at)
             VALUES ('default', 'builder-1', 'org_admin', 'operator', '{AT}');
         INSERT INTO org_seats (org_id, label, office_id, profile, agent_kind, created_at)
             VALUES ('default', 'builder-1', 'office-1', 'developer', 'local', '{AT}');
         INSERT INTO principal_names (org_id, kind, id, label, from_at)
             VALUES ('default', 'agent', '{AGENT_ID}', 'builder-1', '{AT}');"
    ))
    .unwrap();
    let digest = |c: &Connection| -> String {
        one(
            c,
            "SELECT (SELECT group_concat(id || slug || status, ',') FROM orgs) || '|' || \
                    (SELECT group_concat(org_id || label || role, ',') FROM org_role_grants) || '|' || \
                    (SELECT group_concat(org_id || label || office_id, ',') FROM org_seats) || '|' || \
                    (SELECT group_concat(seq || org_id || kind || id || label || from_at || \
                            COALESCE(to_at, '-'), ',') FROM principal_names)",
        )
    };
    let before = digest(&conn);

    let applied = apply(&mut conn, &all());
    assert_eq!(applied, [ua_org::PEOPLE_PART_NAME, ua_org::PEOPLE_TENANT_PART_NAME]);
    assert_eq!(digest(&conn), before, "every row the store held is unchanged");
    for table in ["users", "org_memberships", "org_bootstrap"] {
        assert_eq!(one::<i64>(&conn, &format!("SELECT COUNT(*) FROM {table}")), 0, "{table} is born empty");
    }
    // The membership's tenant triggers are the generated ones.
    for trigger in
        ["org_memberships_org_exists", "org_memberships_org_immutable", "org_memberships_org_no_move"]
    {
        let found: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
                [trigger],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(found.as_deref(), Some(trigger));
    }
    // `users` carries no name (open question 3), not even a display name:
    // nothing could key on one or carry it across an organization.
    let columns: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('users') ORDER BY cid")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(columns, ["id", "status", "bootstrap", "created_at"]);

    assert!(apply(&mut conn, &all()).is_empty(), "a re-open applies nothing");
    assert_eq!(digest(&conn), before);
    // The recorded checksums are this build's.
    for part in all() {
        let recorded: String = conn
            .query_row("SELECT checksum FROM schema_parts WHERE name = ?1", [part.name], |r| r.get(0))
            .unwrap();
        assert_eq!(recorded, part.checksum(), "{}", part.name);
    }
}

#[test]
fn a_user_is_fixed_global_and_never_deleted() {
    let conn = store();
    user(&conn, U1).unwrap();
    let e = err(user(&conn, U1));
    assert!(e.contains("a user already holds this id"), "{e}");
    let e = err(conn.execute(
        "INSERT OR REPLACE INTO users (id, status, created_at) VALUES (?1, 'suspended', ?2)",
        [U1, AT],
    ));
    assert!(
        e.contains("a user already holds this id"),
        "a REPLACE is refused, not resolved by a delete: {e}"
    );
    assert_eq!(one::<String>(&conn, "SELECT status FROM users"), "active");
    let e = err(conn.execute("UPDATE users SET id = ?1", [U2]));
    assert!(e.contains("a user's id cannot change"), "{e}");
    let e = err(conn.execute("UPDATE users SET rowid = 99", []));
    assert!(e.contains("rowid cannot change"), "{e}");
    let e = err(conn.execute("DELETE FROM users", []));
    assert!(e.contains("users are suspended, never deleted"), "{e}");
    for bad in [
        "UPDATE users SET status = 'gone'",
        "UPDATE users SET bootstrap = 2",
        "INSERT INTO users (id, created_at) VALUES (NULL, 'now')",
        "INSERT INTO users (id) VALUES ('x')",
        "INSERT INTO users (id, display_name, created_at) VALUES ('x', 'Person', 'now')",
    ] {
        assert!(conn.execute(bad, []).is_err(), "{bad}");
    }
    conn.execute("UPDATE users SET status = 'suspended'", []).unwrap();
    assert_eq!(one::<i64>(&conn, "SELECT bootstrap FROM users"), 0, "only the bootstrap (M2) sets the flag");
}

#[test]
fn a_membership_is_keyed_by_organization_and_user_and_its_name_is_unique_per_organization() {
    let conn = store();
    user(&conn, U1).unwrap();
    user(&conn, U2).unwrap();
    member(&conn, "default", U1, "builder-1").unwrap();
    // One membership per user and organization.
    let e = err(member(&conn, "default", U1, "other-1"));
    assert!(e.contains("a membership already holds this user or name"), "{e}");
    // A name is unique per organization, compared case-insensitively.
    for name in ["builder-1", "BUILDER-1", "Builder-1"] {
        let e = err(member(&conn, "default", U2, name));
        assert!(e.contains("a membership already holds this user or name"), "{name}: {e}");
    }
    // The same name in another organization is another person's to hold.
    member(&conn, ORG_B, U2, "builder-1").unwrap();
    // Unknown user, unknown organization, a role outside the five.
    assert!(member(&conn, "default", "0190a5b2-0000-7000-8000-0000000d00ff", "ghost-1").is_err());
    let e = err(member(&conn, "nowhere", U2, "nobody-1"));
    assert!(e.contains("FOREIGN KEY") || e.contains("unknown organization"), "{e}");
    for role in ["org_owner", "org_admin", "team_lead", "member", "auditor"] {
        conn.execute("UPDATE org_memberships SET role = ?1 WHERE org_id = 'default'", [role]).unwrap();
    }
    assert!(conn.execute("UPDATE org_memberships SET role = 'hub_owner'", []).is_err());
    assert!(conn.execute("UPDATE org_memberships SET consolidate_private = 2", []).is_err());
    // A membership never moves to another organization or another user.
    let e = err(conn.execute("UPDATE org_memberships SET org_id = ?1 WHERE user_id = ?2", [ORG_B, U1]));
    assert!(e.contains("org_id cannot change"), "{e}");
    let e = err(conn.execute("UPDATE org_memberships SET user_id = ?1 WHERE org_id = 'default'", [U2]));
    assert!(e.contains("a membership's user cannot change"), "{e}");
    let e = err(conn.execute("UPDATE org_memberships SET rowid = 99 WHERE org_id = 'default'", []));
    assert!(e.contains("rowid cannot change"), "{e}");
}

/// REPLACE resolves a key conflict by deleting the other row without its
/// delete trigger, which would leave that person's interval open with no
/// membership: every such write is refused, and the other row stays.
#[test]
fn no_replace_deletes_another_membership() {
    let conn = store();
    user(&conn, U1).unwrap();
    user(&conn, U2).unwrap();
    member(&conn, "default", U1, "builder-1").unwrap();
    member(&conn, "default", U2, "reviewer-1").unwrap();
    let e = err(conn.execute(
        "INSERT OR REPLACE INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
         VALUES ('default', ?1, 'BUILDER-1', 'org_owner', 'operator', ?2)",
        [U2, AT],
    ));
    assert!(e.contains("a membership already holds this user or name"), "{e}");
    let e = err(
        conn.execute("UPDATE OR REPLACE org_memberships SET name = 'Builder-1' WHERE user_id = ?1", [U2])
    );
    assert!(e.contains("a membership already holds this user or name"), "{e}");
    assert_eq!(one::<i64>(&conn, "SELECT COUNT(*) FROM org_memberships WHERE org_id = 'default'"), 2);
    assert_eq!(
        open_names(&conn).into_iter().filter(|(o, _, _)| o == "default").collect::<Vec<_>>(),
        [
            ("default".into(), U1.into(), "builder-1".into()),
            ("default".into(), U2.into(), "reviewer-1".into())
        ]
    );
    // A change of letter case is the same membership's rename, not a collision.
    conn.execute(
        "UPDATE org_memberships SET name = 'Builder-1' WHERE user_id = ?1 AND org_id = 'default'",
        [U1],
    )
    .unwrap();
}

/// §10 row 13 and the card's "two names in two organizations for one
/// user": one `users` row, a membership in each organization under a
/// different name, one open interval per organization, and the name each
/// organization knows the person by. A name held in one organization is
/// free in another, and an agent label is a different resource type.
#[test]
fn one_user_holds_two_names_in_two_organizations() {
    let conn = store();
    user(&conn, U1).unwrap();
    user(&conn, U2).unwrap();
    // An agent `builder-1` in the default organization (its interval, as
    // I4's triggers write it) does not stop a person of that name there.
    conn.execute(
        "INSERT INTO principal_names (org_id, kind, id, label, from_at) VALUES ('default', 'agent', ?1, 'builder-1', ?2)",
        [AGENT_ID, AT],
    )
    .unwrap();
    member(&conn, "default", U1, "builder-1").unwrap();
    member(&conn, ORG_B, U1, "pat-b").unwrap();
    // Another person holds `builder-1` in B while U1 holds it in A.
    member(&conn, ORG_B, U2, "builder-1").unwrap();

    assert_eq!(one::<i64>(&conn, "SELECT COUNT(*) FROM users"), 2, "one global row per person");
    let names: Vec<(String, String)> = conn
        .prepare("SELECT org_id, name FROM org_memberships WHERE user_id = ?1 ORDER BY org_id")
        .unwrap()
        .query_map([U1], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(names, [("default".into(), "builder-1".into()), (ORG_B.into(), "pat-b".into())]);
    assert_eq!(
        open_names(&conn),
        [
            ("default".into(), U1.into(), "builder-1".into()),
            (ORG_B.into(), U1.into(), "pat-b".into()),
            (ORG_B.into(), U2.into(), "builder-1".into()),
        ],
        "one open interval per membership, from its added_at"
    );
    assert_eq!(
        one::<String>(
            &conn,
            "SELECT from_at FROM principal_names WHERE kind = 'user' AND org_id = 'default'"
        ),
        AT
    );
    assert_eq!(
        one::<i64>(
            &conn,
            "SELECT COUNT(*) FROM principal_names WHERE org_id = 'default' AND label = 'builder-1' AND to_at IS NULL"
        ),
        2,
        "the agent and the person each hold builder-1 in the default organization"
    );

    // A rename closes the interval and opens the new name; the old name is
    // then free for another person in that organization (§10 row 22 at the
    // schema level; the rename itself is M3's).
    conn.execute("UPDATE org_memberships SET name = 'pat-a' WHERE org_id = 'default' AND user_id = ?1", [U1])
        .unwrap();
    assert_eq!(
        one::<i64>(
            &conn,
            &format!("SELECT COUNT(*) FROM principal_names WHERE kind = 'user' AND id = '{U1}'")
        ),
        3
    );
    let closed: Option<String> = one(
        &conn,
        &format!(
            "SELECT to_at FROM principal_names WHERE kind = 'user' AND id = '{U1}' AND label = 'builder-1'"
        ),
    );
    assert!(closed.is_some(), "the old name's interval is closed");
    member(&conn, "default", U2, "builder-1").unwrap();
    // Removing a membership closes its interval and leaves the user.
    conn.execute("DELETE FROM org_memberships WHERE org_id = ?1 AND user_id = ?2", [ORG_B, U1]).unwrap();
    assert!(!open_names(&conn).contains(&(ORG_B.into(), U1.into(), "pat-b".into())));
    assert_eq!(one::<i64>(&conn, &format!("SELECT COUNT(*) FROM users WHERE id = '{U1}'")), 1);
}

#[test]
fn the_bootstrap_tombstone_is_written_once() {
    let conn = store();
    user(&conn, U1).unwrap();
    conn.execute(
        "INSERT INTO org_bootstrap (label, user_id, synced_at) VALUES ('operator', ?1, ?2)",
        [U1, AT],
    )
    .unwrap();
    let why = "the bootstrap tombstone is written once and never changed";
    for sql in [
        format!("INSERT INTO org_bootstrap (label, user_id, synced_at) VALUES ('OPERATOR', '{U1}', '{AT}')"),
        format!(
            "INSERT OR REPLACE INTO org_bootstrap (label, user_id, synced_at) VALUES ('operator', '{U1}', 'x')"
        ),
        "UPDATE org_bootstrap SET synced_at = 'x'".to_string(),
        "DELETE FROM org_bootstrap".to_string(),
    ] {
        let e = err(conn.execute(&sql, []));
        assert!(e.contains(why), "{sql}: {e}");
    }
    assert!(
        conn.execute(
            "INSERT INTO org_bootstrap (label, user_id, synced_at) VALUES ('other', 'nobody', 'x')",
            []
        )
        .is_err(),
        "a tombstone names an existing user"
    );
}

/// A close stamps SQLite's `now`, but `from_at` is the writer's `added_at`:
/// a writer whose clock is ahead would close the interval before it opened
/// (which `principal_names_close_before_start` refuses, failing the rename
/// or the removal). The close is clamped to `from_at`, and the renamed
/// interval opens where the old one closed.
#[test]
fn a_name_interval_never_closes_before_it_opens() {
    let conn = store();
    user(&conn, U1).unwrap();
    let ahead = "2999-01-01T00:00:00+00:00";
    conn.execute(
        "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
         VALUES ('default', ?1, 'pat-a', 'member', 'operator', ?2)",
        [U1, ahead],
    )
    .unwrap();
    conn.execute("UPDATE org_memberships SET name = 'pat-b' WHERE user_id = ?1", [U1]).unwrap();
    conn.execute("DELETE FROM org_memberships WHERE user_id = ?1", [U1]).unwrap();
    let rows: Vec<(String, String, String)> = conn
        .prepare("SELECT label, from_at, to_at FROM principal_names WHERE kind = 'user' ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        rows,
        [("pat-a".into(), ahead.into(), ahead.into()), ("pat-b".into(), ahead.into(), ahead.into())],
        "each close is clamped to its interval's start, and the rename opens at the close"
    );
}
