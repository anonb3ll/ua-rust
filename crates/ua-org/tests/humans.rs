//! Verified humans (slice M2 of `docs/identity-migration.md`;
//! `docs/organization.md`, *Hub owners*, *Bootstrap and single-operator
//! parity*), against a real database:
//!
//! - the bootstrap creates each configured hub owner once (a user, an
//!   `org_owner` membership in the default organization, the tombstone and
//!   one ledger event); a second run does nothing, a removed membership is
//!   not recreated, and a membership the bootstrap did not create is never
//!   adopted;
//! - a hub owner is decided by the user's id: renaming the membership keeps
//!   the authority, removing the label from the configuration drops it (not
//!   the membership), and only a bootstrap-created user can hold it;
//! - a session holds exactly the membership its organization and label name,
//!   for its own user, since before it opened;
//! - same-label negatives (§10 row 13): a person `builder-1` in B never
//!   resolves as A's person `builder-1`, and the answer for a name held in
//!   another organization is the answer for a name held nowhere.
//!
//! Memberships other than the bootstrap's are inserted by SQL: membership
//! administration is M3. Every value is fake.

use rusqlite::Connection;
use ua_core::{Config, DEFAULT_ORG};
use ua_org::people::{self, Membership};
use ua_store::people::{self as store, Bootstrapped};
use ua_store::{Db, Part};

const ORG_B: &str = "org-humans-b";
const AT: &str = "2026-01-01T00:00:00+00:00";
const OTHER: &str = "0190a5b2-0000-7000-8000-0000000e0001";
const PERSON_B: &str = "0190a5b2-0000-7000-8000-0000000e0002";
const THIRD: &str = "0190a5b2-0000-7000-8000-0000000e0003";

fn parts() -> Vec<Part> {
    let mut parts: Vec<Part> =
        vec![ua_store::ledger::SCHEMA.into(), ua_org::SCHEMA.into(), ua_store::principals::STORE_PART.into()];
    parts.extend(ua_org::people_parts());
    parts
}

fn cfg(humans: &[&str]) -> Config {
    Config { human_identities: humans.iter().map(|h| h.to_string()).collect(), ..Config::default() }
}

fn db() -> Db {
    let db = Db::open_in_memory(&parts()).unwrap();
    sql(
        &db,
        &format!(
            "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) VALUES ('{ORG_B}', '{ORG_B}', 'B', '[]', '{AT}')"
        ),
    );
    db
}

fn sql(db: &Db, text: &str) {
    let text = text.to_string();
    db.write(move |tx| {
        tx.execute_batch(&text)?;
        Ok(())
    })
    .unwrap();
}

fn count(db: &Db, text: &str) -> i64 {
    let text = text.to_string();
    db.read(move |c| Ok(c.query_row(&text, [], |r| r.get(0))?)).unwrap()
}

fn bootstrap(db: &Db, cfg: &Config) -> people::BootstrapReport {
    let cfg = cfg.clone();
    db.write(move |tx| people::bootstrap(tx, &cfg)).unwrap()
}

fn read<T>(db: &Db, f: impl FnOnce(&Connection) -> ua_core::UaResult<T>) -> T {
    db.read(f).unwrap()
}

fn user(db: &Db, id: &str) {
    sql(db, &format!("INSERT INTO users (id, created_at) VALUES ('{id}', '{AT}')"));
}

fn member(db: &Db, org: &str, user: &str, name: &str, role: &str) {
    sql(
        db,
        &format!(
            "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('{org}', '{user}', '{name}', '{role}', 'operator', '{AT}')"
        ),
    );
}

/// The one user the bootstrap created for `label`.
fn owner_id(db: &Db, label: &str) -> String {
    let label = label.to_string();
    read(db, move |c| {
        Ok(c.query_row("SELECT user_id FROM org_bootstrap WHERE label = ?1", [label], |r| r.get(0))?)
    })
}

fn session(db: &Db, org: &str, label: &str, user: Option<&str>) -> Option<Membership> {
    let (org, label, user) = (org.to_string(), label.to_string(), user.map(str::to_string));
    // A session opened now: after every membership these tests write.
    let opened = ua_core::time::now();
    read(db, move |c| people::session_member(c, &org, &label, user.as_deref(), &opened))
}

#[test]
fn the_bootstrap_creates_each_hub_owner_once_with_its_tombstone() {
    let db = db();
    let cfg = cfg(&["operator", " ", "Operator"]);
    let report = bootstrap(&db, &cfg);
    assert_eq!(report.created.len(), 1, "{report:?}");
    assert!(report.conflicts.is_empty(), "{report:?}");
    let (label, id) = &report.created[0];
    assert_eq!(label, "operator");
    assert!(id.parse::<ua_core::UserId>().is_ok(), "a minted UUIDv7: {id}");
    assert_eq!(owner_id(&db, "operator"), *id);
    assert_eq!(count(&db, &format!("SELECT bootstrap FROM users WHERE id = '{id}'")), 1);
    assert_eq!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM org_memberships WHERE org_id = 'default' AND user_id = '{id}' \
                 AND name = 'operator' AND role = 'org_owner' AND added_by = 'bootstrap'"
            )
        ),
        1
    );
    assert_eq!(count(&db, "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.org.bootstrap'"), 1);
    assert_eq!(
        count(&db, &format!("SELECT COUNT(*) FROM principal_names WHERE kind = 'user' AND id = '{id}'")),
        1
    );

    // A second run, a restart, writes nothing; a direct second bootstrap of
    // the label is refused by its tombstone, and the tombstone itself
    // refuses a second row.
    let again = bootstrap(&db, &cfg);
    assert_eq!(again, people::BootstrapReport::default());
    let direct = db.write(|tx| store::bootstrap(tx, "OPERATOR")).unwrap();
    assert_eq!(direct, Bootstrapped::Tombstoned);
    for table in ["users", "org_memberships", "org_bootstrap"] {
        assert_eq!(count(&db, &format!("SELECT COUNT(*) FROM {table}")), 1, "{table}");
    }
    let err = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO org_bootstrap (label, user_id, synced_at) VALUES ('operator', ?1, ?2)",
                [OTHER, AT],
            )?;
            Ok(())
        })
        .unwrap_err();
    assert!(err.to_string().contains("written once"), "{err}");
}

#[test]
fn a_removed_membership_is_not_recreated_on_restart() {
    let db = db();
    let cfg = cfg(&["operator"]);
    bootstrap(&db, &cfg);
    let id = owner_id(&db, "operator");
    sql(&db, &format!("DELETE FROM org_memberships WHERE user_id = '{id}'"));
    assert_eq!(bootstrap(&db, &cfg), people::BootstrapReport::default());
    assert_eq!(count(&db, "SELECT COUNT(*) FROM org_memberships"), 0, "the tombstone is respected");
    assert_eq!(read(&db, move |c| people::login_member(c, DEFAULT_ORG, &id)), None);
}

#[test]
fn a_membership_the_bootstrap_did_not_create_is_never_adopted() {
    let db = db();
    user(&db, OTHER);
    member(&db, DEFAULT_ORG, OTHER, "operator", "org_owner");
    let cfg = cfg(&["operator"]);
    let report = bootstrap(&db, &cfg);
    assert_eq!(report.conflicts, ["operator"]);
    assert!(report.created.is_empty());
    assert_eq!(count(&db, "SELECT COUNT(*) FROM org_bootstrap"), 0);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM users"), 1);
    let c = cfg.clone();
    assert!(!read(&db, move |conn| people::is_hub_owner(conn, &c, OTHER)), "not a hub owner");
    let c = cfg.clone();
    assert_eq!(read(&db, move |conn| people::hub_owner_member(conn, &c, "operator")), None);
    // Listing the user's id does not make it one either: only the bootstrap
    // sets `users.bootstrap`.
    let by_id = self::cfg(&[OTHER]);
    assert!(!read(&db, move |conn| people::is_hub_owner(conn, &by_id, OTHER)));
}

#[test]
fn a_hub_owner_is_decided_by_its_id() {
    let db = db();
    let cfg = cfg(&["operator"]);
    bootstrap(&db, &cfg);
    let id = owner_id(&db, "operator");
    let owner = |cfg: &Config| {
        let (cfg, id) = (cfg.clone(), id.clone());
        read(&db, move |c| people::is_hub_owner(c, &cfg, &id))
    };
    assert!(owner(&cfg));

    // Renaming the membership moves nothing: the authority is the id's.
    sql(&db, &format!("UPDATE org_memberships SET name = 'chief' WHERE user_id = '{id}'"));
    assert!(owner(&cfg));
    let c = cfg.clone();
    let m = read(&db, move |conn| people::hub_owner_member(conn, &c, "chief")).expect("by its new name");
    assert_eq!(m.user_id, id);
    let c = cfg.clone();
    assert_eq!(read(&db, move |conn| people::hub_owner_member(conn, &c, "operator")), None);

    // The configuration may list the id itself.
    assert!(owner(&self::cfg(&[id.as_str()])));
    // Removing the label from the configuration removes the authority, not
    // the membership.
    let none = self::cfg(&["someone-else"]);
    assert!(!owner(&none));
    let i = id.clone();
    assert!(read(&db, move |c| people::login_member(c, DEFAULT_ORG, &i)).is_some());
    // A suspended user is no hub owner.
    sql(&db, &format!("UPDATE users SET status = 'suspended' WHERE id = '{id}'"));
    assert!(!owner(&cfg));
}

#[test]
fn a_session_holds_exactly_the_membership_its_label_names() {
    let db = db();
    let cfg = cfg(&["operator"]);
    bootstrap(&db, &cfg);
    let id = owner_id(&db, "operator");
    let m = session(&db, DEFAULT_ORG, "operator", Some(&id)).expect("the bootstrap membership signs in");
    assert_eq!((m.org_id.as_str(), m.name.as_str(), m.role.as_str()), (DEFAULT_ORG, "operator", "org_owner"));

    // A session opened before M2 names no user; another user's id, another
    // spelling of the name and another organization are not the membership.
    assert_eq!(session(&db, DEFAULT_ORG, "operator", None), None);
    assert_eq!(session(&db, DEFAULT_ORG, "operator", Some(OTHER)), None);
    assert_eq!(session(&db, DEFAULT_ORG, "Operator", Some(&id)), None);
    assert_eq!(session(&db, ORG_B, "operator", Some(&id)), None);

    // A session opened before the membership took its current name does not
    // resolve, even once the name is back.
    let opened = ua_core::time::now();
    let past = "2000-01-01T00:00:00+00:00";
    let (i, o) = (id.clone(), opened.clone());
    assert!(read(&db, move |c| people::session_member(c, DEFAULT_ORG, "operator", Some(&i), &o)).is_some());
    let i = id.clone();
    assert_eq!(read(&db, move |c| people::session_member(c, DEFAULT_ORG, "operator", Some(&i), past)), None);

    // Roles that do not sign in yet, a suspended user and a suspended
    // organization answer like a missing membership.
    sql(&db, &format!("UPDATE org_memberships SET role = 'member' WHERE user_id = '{id}'"));
    assert_eq!(session(&db, DEFAULT_ORG, "operator", Some(&id)), None);
    sql(&db, &format!("UPDATE org_memberships SET role = 'org_admin' WHERE user_id = '{id}'"));
    assert!(session(&db, DEFAULT_ORG, "operator", Some(&id)).is_some(), "an admin signs in");
    sql(&db, &format!("UPDATE users SET status = 'suspended' WHERE id = '{id}'"));
    assert_eq!(session(&db, DEFAULT_ORG, "operator", Some(&id)), None);
    sql(&db, &format!("UPDATE users SET status = 'active' WHERE id = '{id}'"));
    user(&db, PERSON_B);
    member(&db, ORG_B, PERSON_B, "builder-1", "org_owner");
    assert!(session(&db, ORG_B, "builder-1", Some(PERSON_B)).is_some());
    sql(&db, &format!("UPDATE orgs SET status = 'suspended' WHERE id = '{ORG_B}'"));
    assert_eq!(session(&db, ORG_B, "builder-1", Some(PERSON_B)), None);
    assert_eq!(read(&db, |c| people::login_member(c, ORG_B, PERSON_B)), None);
}

/// §10 row 13: person `builder-1` in B and person `builder-1` in A (the
/// default organization) are two memberships of two users. Neither resolves
/// as the other in either direction, a login chooses a membership by the
/// user's id only, and what A answers for B's name is what it answers for a
/// name held nowhere.
#[test]
fn a_person_builder_1_in_b_never_resolves_as_as_builder_1() {
    let db = db();
    user(&db, OTHER);
    member(&db, DEFAULT_ORG, OTHER, "builder-1", "org_admin");
    user(&db, PERSON_B);
    member(&db, ORG_B, PERSON_B, "builder-1", "org_owner");

    assert_eq!(session(&db, DEFAULT_ORG, "builder-1", Some(PERSON_B)), None);
    assert_eq!(session(&db, ORG_B, "builder-1", Some(OTHER)), None);
    assert_eq!(read(&db, |c| people::login_member(c, DEFAULT_ORG, PERSON_B)), None);
    assert_eq!(read(&db, |c| people::login_member(c, ORG_B, OTHER)), None);
    assert_eq!(
        read(&db, |c| people::named_member(c, DEFAULT_ORG, "builder-1")).map(|m| m.user_id),
        Some(OTHER.into())
    );
    assert_eq!(
        read(&db, |c| people::named_member(c, ORG_B, "builder-1")).map(|m| m.user_id),
        Some(PERSON_B.into())
    );

    // B's person, a name held only in B and a name held nowhere: A gives the
    // same answer for each.
    user(&db, THIRD);
    member(&db, ORG_B, THIRD, "only-in-b", "org_owner");
    for name in ["only-in-b", "nobody-anywhere"] {
        let n = name.to_string();
        assert_eq!(read(&db, move |c| people::named_member(c, DEFAULT_ORG, &n)), None, "{name}");
        assert_eq!(session(&db, DEFAULT_ORG, name, Some(PERSON_B)), None, "{name}");
    }
    // A person's own list names only their own memberships.
    let mine = read(&db, |c| people::sign_in_memberships(c, PERSON_B));
    assert_eq!(mine.iter().map(|m| m.org_id.as_str()).collect::<Vec<_>>(), [ORG_B]);
}
