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
//!   for its own user, at the generation it opened under: a rename (even back
//!   to the same name) or a removal and re-add advances the generation, with
//!   no timestamp involved, so it ends the session even within one second;
//! - the session's actor kind is decided by the user's id: a hub owner acts as
//!   a human, any other person as a person;
//! - every role signs in, and a suspended organization admits only its owners
//!   and auditors; what a membership may do is its role, re-read on every
//!   call, and no role is ever hub authority (slice M2c);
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
    let mut parts: Vec<Part> = vec![
        ua_store::ledger::SCHEMA.into(),
        ua_org::SCHEMA.into(),
        ua_org::ORG_APPROVAL_ROLES_PART.into(),
        ua_store::principals::STORE_PART.into(),
    ];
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

/// The generation of `user`'s membership of `org` now (`-1` for none).
fn generation(db: &Db, org: &str, user: &str) -> i64 {
    let (org, user) = (org.to_string(), user.to_string());
    read(db, move |c| people::membership_generation(c, &org, &user)).unwrap_or(-1)
}

fn session_at(db: &Db, org: &str, label: &str, user: Option<&str>, generation: i64) -> Option<Membership> {
    let (org, label, user) = (org.to_string(), label.to_string(), user.map(str::to_string));
    read(db, move |c| people::session_member(c, &org, &label, user.as_deref(), generation))
}

/// A session opened now, for `user`'s membership of `org` as it is now.
fn session(db: &Db, org: &str, label: &str, user: Option<&str>) -> Option<Membership> {
    let generation = user.map_or(-1, |u| generation(db, org, u));
    session_at(db, org, label, user, generation)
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

    // A session opened at an earlier generation of the membership does not
    // resolve, even once the name is back.
    let opened = generation(&db, DEFAULT_ORG, &id);
    assert!(session_at(&db, DEFAULT_ORG, "operator", Some(&id), opened).is_some());
    assert_eq!(session_at(&db, DEFAULT_ORG, "operator", Some(&id), opened - 1), None);

    // Every role signs in (slice M2c); a suspended user answers like a
    // missing membership.
    for role in ["team_lead", "member", "auditor", "org_admin"] {
        sql(&db, &format!("UPDATE org_memberships SET role = '{role}' WHERE user_id = '{id}'"));
        assert!(session(&db, DEFAULT_ORG, "operator", Some(&id)).is_some(), "{role} signs in");
    }
    sql(&db, &format!("UPDATE users SET status = 'suspended' WHERE id = '{id}'"));
    assert_eq!(session(&db, DEFAULT_ORG, "operator", Some(&id)), None);
    sql(&db, &format!("UPDATE users SET status = 'active' WHERE id = '{id}'"));
    // A suspended organization: its owners and auditors still sign in (to
    // read only, which the membership gate enforces); every other role
    // answers like a missing membership.
    user(&db, PERSON_B);
    member(&db, ORG_B, PERSON_B, "builder-1", "org_owner");
    assert!(session(&db, ORG_B, "builder-1", Some(PERSON_B)).is_some());
    sql(&db, &format!("UPDATE orgs SET status = 'suspended' WHERE id = '{ORG_B}'"));
    for (role, signs_in) in [
        ("org_owner", true),
        ("auditor", true),
        ("org_admin", false),
        ("team_lead", false),
        ("member", false),
    ] {
        sql(&db, &format!("UPDATE org_memberships SET role = '{role}' WHERE user_id = '{PERSON_B}'"));
        assert_eq!(session(&db, ORG_B, "builder-1", Some(PERSON_B)).is_some(), signs_in, "{role}");
        assert_eq!(read(&db, |c| people::login_member(c, ORG_B, PERSON_B)).is_some(), signs_in, "{role}");
    }
}

/// Deterministic invalidation (CTO hold on #233): a rename and a rename back,
/// and a removal and a re-add, each in one transaction (so within the same
/// second, the case a timestamp comparison misses), advance the membership's
/// generation, and the session opened before them never resolves again,
/// whatever else changes. A generation is never reused, even after the
/// membership's row is deleted.
#[test]
fn a_rename_and_back_or_a_removal_and_re_add_in_the_same_second_ends_the_session() {
    let db = db();
    let cfg = cfg(&["operator"]);
    bootstrap(&db, &cfg);
    let id = owner_id(&db, "operator");
    let first = generation(&db, DEFAULT_ORG, &id);
    assert!(session_at(&db, DEFAULT_ORG, "operator", Some(&id), first).is_some());

    // Rename and rename back, in one transaction.
    sql(
        &db,
        &format!(
            "UPDATE org_memberships SET name = 'chief' WHERE user_id = '{id}'; \
             UPDATE org_memberships SET name = 'operator' WHERE user_id = '{id}';"
        ),
    );
    let second = generation(&db, DEFAULT_ORG, &id);
    assert!(second > first, "{second} after {first}");
    assert_eq!(session_at(&db, DEFAULT_ORG, "operator", Some(&id), first), None, "rename and back");
    assert!(session_at(&db, DEFAULT_ORG, "operator", Some(&id), second).is_some(), "a new session resolves");

    // Remove and re-add under the same name, role and `added_at`, in one
    // transaction.
    sql(
        &db,
        &format!(
            "DELETE FROM org_memberships WHERE user_id = '{id}'; \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('default', '{id}', 'operator', 'org_owner', 'bootstrap', '{AT}');"
        ),
    );
    let third = generation(&db, DEFAULT_ORG, &id);
    assert!(third > second, "{third} after {second}");
    for old in [first, second] {
        assert_eq!(
            session_at(&db, DEFAULT_ORG, "operator", Some(&id), old),
            None,
            "remove and re-add: {old}"
        );
    }

    // No later change brings an old generation back: every generation the
    // membership ever had is distinct, and the old ones stay refused.
    let mut seen = vec![first, second, third];
    for name in ["chief", "operator", "chief", "operator"] {
        sql(&db, &format!("UPDATE org_memberships SET name = '{name}' WHERE user_id = '{id}'"));
        let now = generation(&db, DEFAULT_ORG, &id);
        assert!(!seen.contains(&now), "{now} reused");
        seen.push(now);
    }
    for old in &seen[..seen.len() - 1] {
        assert_eq!(session_at(&db, DEFAULT_ORG, "operator", Some(&id), *old), None, "{old}");
    }
    // A removed membership has no generation at all.
    sql(&db, &format!("DELETE FROM org_memberships WHERE user_id = '{id}'"));
    assert_eq!(read(&db, move |c| people::membership_generation(c, DEFAULT_ORG, &id)), None);
}

/// A session acts as a human only while its user is a hub owner, by id
/// (CTO hold on #233): removing the label from the configuration makes the
/// same membership a member, and listing the user's id restores it.
#[test]
fn the_session_kind_is_decided_by_the_users_id() {
    use ua_core::ActorKind;
    let db = db();
    let cfg = cfg(&["operator"]);
    bootstrap(&db, &cfg);
    let id = owner_id(&db, "operator");
    let kind = |cfg: &Config| {
        let (cfg, id) = (cfg.clone(), id.clone());
        people::session_actor_kind(read(&db, move |c| people::is_hub_owner(c, &cfg, &id)))
    };
    assert_eq!(kind(&cfg), ActorKind::Human);
    let removed = self::cfg(&["someone-else"]);
    assert_eq!(kind(&removed), ActorKind::Person);
    assert!(session(&db, DEFAULT_ORG, "operator", Some(&id)).is_some(), "the membership stays and signs in");
    assert_eq!(kind(&self::cfg(&[id.as_str()])), ActorKind::Human, "listed by id");
    // A person who is not a hub owner never keeps a configured profile; a
    // hub owner does only in the default organization.
    assert!(people::person_keeps_configured_profile(ActorKind::Human, DEFAULT_ORG));
    assert!(!people::person_keeps_configured_profile(ActorKind::Human, ORG_B));
    assert!(!people::person_keeps_configured_profile(ActorKind::Person, DEFAULT_ORG));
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

/// Slice M2b: a credential under a label (a bearer token, a mapped Slack
/// user, a local CLI `--label`) acts for a hub owner only while the
/// bootstrap tombstone's user is one: before the bootstrap, after a
/// suspension and after the configuration drops the label, it does not.
#[test]
fn a_credential_label_is_a_hub_owners_only_while_its_user_is_one() {
    let db = db();
    let cfg = cfg(&["operator"]);
    let owner = |cfg: &Config, label: &str| {
        let (cfg, label) = (cfg.clone(), label.to_string());
        read(&db, move |c| people::hub_owner_label(c, &cfg, &label))
    };
    // Configured but not bootstrapped yet: no user, no hub owner.
    assert!(!owner(&cfg, "operator"));
    bootstrap(&db, &cfg);
    assert!(owner(&cfg, "operator"));
    assert!(owner(&cfg, "OPERATOR"), "compared case-insensitively, as the tombstone compares");
    assert!(!owner(&cfg, ""));
    assert!(!owner(&cfg, "agent-1"), "a label with no tombstone");
    // Renaming the membership does not move the label's authority.
    let id = owner_id(&db, "operator");
    sql(&db, &format!("UPDATE org_memberships SET name = 'chief' WHERE user_id = '{id}'"));
    assert!(owner(&cfg, "operator"));
    assert!(!owner(&cfg, "chief"), "a membership's new name is no credential label");
    // The configuration no longer lists it.
    assert!(!owner(&self::cfg(&["someone-else"]), "operator"));
    // A suspended user.
    sql(&db, &format!("UPDATE users SET status = 'suspended' WHERE id = '{id}'"));
    assert!(!owner(&cfg, "operator"));
}

/// Slice M2b: a person's name is any membership's in the organization asked
/// about, whatever its role or status, and in the default organization also a
/// configured human identity and a bootstrap tombstone's label. Another
/// organization's membership under the same name plays no part.
#[test]
fn a_person_label_is_answered_for_one_organization() {
    let db = db();
    let cfg = cfg(&["operator"]);
    let person = |cfg: &Config, org: &str, label: &str| {
        let (cfg, org, label) = (cfg.clone(), org.to_string(), label.to_string());
        read(&db, move |c| people::is_person_label(c, &cfg, &org, &label))
    };
    // A configured human identity, before any bootstrap.
    assert!(person(&cfg, DEFAULT_ORG, "operator"));
    assert!(!person(&cfg, ORG_B, "operator"), "configuration names default-organization people only");
    bootstrap(&db, &cfg);
    // The tombstone's label stays a person's after the configuration drops it
    // and after the membership is renamed.
    let id = owner_id(&db, "operator");
    sql(&db, &format!("UPDATE org_memberships SET name = 'chief' WHERE user_id = '{id}'"));
    let dropped = self::cfg(&[]);
    assert!(person(&dropped, DEFAULT_ORG, "operator"));
    assert!(person(&dropped, DEFAULT_ORG, "chief"));
    // A membership in B, of any role, even a suspended user's.
    user(&db, PERSON_B);
    member(&db, ORG_B, PERSON_B, "builder-1", "auditor");
    sql(&db, &format!("UPDATE users SET status = 'suspended' WHERE id = '{PERSON_B}'"));
    assert!(person(&dropped, ORG_B, "builder-1"));
    assert!(person(&dropped, ORG_B, "BUILDER-1"));
    // Same label, other organization: not a person there.
    assert!(!person(&dropped, DEFAULT_ORG, "builder-1"));
    assert!(!person(&dropped, ORG_B, "agent-1"));
    assert!(!person(&dropped, ORG_B, "  "));
}

/// A person's Control Center session caller (`('user', users.id)`): what
/// `ua-server` builds from a live session.
fn session_caller(org: &str, label: &str, user_id: &str, kind: ua_core::ActorKind) -> ua_core::Caller {
    ua_core::Caller {
        kind,
        org_id: org.into(),
        principal_kind: Some(ua_core::names::PrincipalKind::User),
        principal_id: Some(user_id.into()),
        ..ua_core::Caller::local(label, ua_core::identity::Transport::Http)
    }
}

/// Slice M2c: a membership's role is read from the row on every call, for
/// the caller's own organization and user, and gates what the session may
/// do at all. A member or auditor holds no hub authority; an auditor, and an
/// owner or auditor of a suspended organization, read only; a same-named
/// membership in another organization grants nothing; a read failure
/// refuses.
#[test]
fn a_role_is_read_from_the_membership_and_is_never_hub_authority() {
    use ua_core::ActorKind;
    use ua_org::authz::{self, Authority, Authz, OrgRole};
    let db = db();
    let cfg = cfg(&["operator"]);
    bootstrap(&db, &cfg);
    user(&db, PERSON_B);
    member(&db, DEFAULT_ORG, PERSON_B, "member-1", "member");
    let me = session_caller(DEFAULT_ORG, "member-1", PERSON_B, ActorKind::Person);
    let gate = |c: &ua_core::Caller, read_only: bool| {
        let c = c.clone();
        read(&db, move |conn| Ok(authz::membership_gate(conn, &c, read_only)))
    };
    let role = |c: &ua_core::Caller, min: OrgRole, org: &str| {
        let (c, org) = (c.clone(), org.to_string());
        read(&db, move |conn| authz::holds_org_role(conn, &c, min, &org))
    };
    let hub = [Authority::Operator, Authority::TransitionalHuman, Authority::LifecycleOperator];
    let set_role =
        |r: &str| sql(&db, &format!("UPDATE org_memberships SET role = '{r}' WHERE user_id = '{PERSON_B}'"));

    // Every role, read now: no hub authority, whatever it is.
    for r in OrgRole::ALL {
        set_role(r.as_str());
        let m = read(&db, {
            let me = me.clone();
            move |c| authz::caller_membership(c, &me)
        });
        assert_eq!(m.map(|m| (m.role, m.org_active)), Some((r, true)), "{r:?}");
        assert!(!authz::human(&me), "{r:?}");
        assert!(!Authz::new(&cfg).holds(&me, &hub, DEFAULT_ORG), "{r:?}");
        assert!(gate(&me, true).is_ok(), "{r:?} reads");
        assert_eq!(gate(&me, false).is_ok(), r != OrgRole::Auditor, "{r:?} writes");
    }
    // `OrgRole { min }` follows the role; the auditor is outside the order.
    set_role("member");
    assert!(role(&me, OrgRole::Member, DEFAULT_ORG));
    assert!(!role(&me, OrgRole::TeamLead, DEFAULT_ORG));
    assert!(!role(&me, OrgRole::Auditor, DEFAULT_ORG), "a member reads no audit export");
    set_role("auditor");
    assert_eq!(gate(&me, false).unwrap_err().reason_code(), Some("role_read_only"));
    assert!(role(&me, OrgRole::Auditor, DEFAULT_ORG));
    assert!(!role(&me, OrgRole::Member, DEFAULT_ORG), "an auditor writes nothing");
    set_role("org_admin");
    assert!(role(&me, OrgRole::OrgAdmin, DEFAULT_ORG));
    assert!(!role(&me, OrgRole::OrgOwner, DEFAULT_ORG));
    assert!(!Authz::new(&cfg).holds(&me, &hub, DEFAULT_ORG), "an admin is no hub owner");

    // The membership must still be the caller's: its own name, an active user.
    let renamed = session_caller(DEFAULT_ORG, "someone-else", PERSON_B, ActorKind::Person);
    assert_eq!(gate(&renamed, true).unwrap_err().reason_code(), Some("membership_required"));
    assert!(!role(&renamed, OrgRole::Member, DEFAULT_ORG));

    // Same name, other organization: a membership `member-1` in B, for a user
    // with none in the default organization, grants nothing here, and a role
    // in B is no role over the default organization's rows.
    user(&db, THIRD);
    member(&db, ORG_B, THIRD, "member-1", "org_owner");
    let stranger = session_caller(DEFAULT_ORG, "member-1", THIRD, ActorKind::Person);
    assert_eq!(gate(&stranger, true).unwrap_err().reason_code(), Some("membership_required"));
    assert!(!role(&stranger, OrgRole::Member, DEFAULT_ORG));
    let in_b = session_caller(ORG_B, "member-1", THIRD, ActorKind::Person);
    assert!(gate(&in_b, false).is_ok());
    assert!(!role(&in_b, OrgRole::Member, DEFAULT_ORG), "another organization's rows");

    // A suspended organization: its owner and auditor read only, every other
    // role is refused.
    sql(&db, &format!("UPDATE orgs SET status = 'suspended' WHERE id = '{ORG_B}'"));
    for (r, reads) in [("org_owner", true), ("auditor", true), ("org_admin", false), ("member", false)] {
        sql(&db, &format!("UPDATE org_memberships SET role = '{r}' WHERE user_id = '{THIRD}'"));
        assert_eq!(gate(&in_b, true).is_ok(), reads, "{r} reads");
        assert_eq!(gate(&in_b, false).unwrap_err().reason_code(), Some("organization_suspended"), "{r}");
    }

    // A caller that is no person session is not gated and holds no role: an
    // agent, and a hub owner signed in by bearer token (no principal).
    let agent = ua_core::Caller {
        kind: ActorKind::Agent,
        ..ua_core::Caller::local("member-1", ua_core::identity::Transport::Http)
    };
    assert!(gate(&agent, false).is_ok());
    assert!(!role(&agent, OrgRole::Member, DEFAULT_ORG));
    let bearer = ua_core::Caller {
        kind: ActorKind::Human,
        ..ua_core::Caller::local("operator", ua_core::identity::Transport::Http)
    };
    assert!(gate(&bearer, false).is_ok());
    assert!(!role(&bearer, OrgRole::Member, DEFAULT_ORG));

    // A read that fails refuses: never a role, never a pass.
    sql(&db, "ALTER TABLE org_memberships RENAME TO org_memberships_gone");
    set_role_fails(&db);
    assert!(gate(&me, true).is_err());
    let failed = read(&db, {
        let me = me.clone();
        move |c| Ok(authz::holds_org_role(c, &me, OrgRole::Member, DEFAULT_ORG).is_err())
    });
    assert!(failed);
}

/// Slice M2c / task #3015: `require_org_role` checks role authority inside the
/// caller's own organization (default or non-default) and still refuses any
/// cross-organization check with `org_mismatch`, never `role_required`.
#[test]
fn a_role_refusal_names_its_reason_and_scopes_role_authority_to_the_callers_organization() {
    use ua_core::ActorKind;
    use ua_org::authz::{self, OrgRole};
    let db = db();
    bootstrap(&db, &cfg(&["operator"]));
    user(&db, PERSON_B);
    member(&db, ORG_B, PERSON_B, "admin-b", "org_admin");
    member(&db, DEFAULT_ORG, PERSON_B, "member-1", "member");
    let why = |c: &ua_core::Caller, min: OrgRole, org: &str| {
        let (c, org) = (c.clone(), org.to_string());
        read(&db, move |conn| {
            Ok(authz::require_org_role(conn, &c, min, &org)
                .err()
                .map(|e| e.reason_code().map(str::to_string)))
        })
    };

    // An active admin of B holds OrgAdmin/Member/Auditor in B, is refused
    // `role_required` for OrgOwner in B, and is refused `org_mismatch` for
    // any other organization.
    let admin_b = session_caller(ORG_B, "admin-b", PERSON_B, ActorKind::Person);
    for min in [OrgRole::OrgAdmin, OrgRole::TeamLead, OrgRole::Member, OrgRole::Auditor] {
        assert_eq!(why(&admin_b, min, ORG_B), None, "{min:?}");
    }
    assert_eq!(why(&admin_b, OrgRole::OrgOwner, ORG_B), Some(Some("role_required".into())));
    assert_eq!(why(&admin_b, OrgRole::Member, DEFAULT_ORG), Some(Some("org_mismatch".into())));
    let admin_b_gate = admin_b.clone();
    assert!(read(&db, move |c| Ok(authz::membership_gate(c, &admin_b_gate, false))).is_ok());

    // In the default organization the role itself decides, and cross-org is
    // refused `org_mismatch`.
    let me = session_caller(DEFAULT_ORG, "member-1", PERSON_B, ActorKind::Person);
    assert_eq!(why(&me, OrgRole::Member, DEFAULT_ORG), None);
    assert_eq!(why(&me, OrgRole::OrgAdmin, DEFAULT_ORG), Some(Some("role_required".into())));
    assert_eq!(why(&me, OrgRole::Member, ORG_B), Some(Some("org_mismatch".into())));
    let renamed = session_caller(DEFAULT_ORG, "someone-else", PERSON_B, ActorKind::Person);
    assert_eq!(why(&renamed, OrgRole::Member, DEFAULT_ORG), Some(Some("membership_required".into())));
}

fn set_role_fails(db: &Db) {
    assert!(
        db.read(|c| Ok(c.query_row("SELECT 1 FROM org_memberships", [], |r| r.get::<_, i64>(0))?)).is_err()
    );
}

/// Task #3084: `resolve_person_profile` honors explicit `org_memberships.profile`
/// when assignable and allowed by `orgs.allowed_profiles`, falls back to a
/// role-appropriate default bounded by `orgs.allowed_profiles` when NULL or
/// disallowed, and never assigns `acp-session`.
#[test]
fn resolve_person_profile_honors_membership_and_role_defaults_bounded_by_allowed_profiles() {
    use ua_core::Profile;
    let db = db();
    // Wide org allowing coordinator, lead, developer, reviewer, public.
    sql(
        &db,
        &format!(
            "UPDATE orgs SET allowed_profiles = '[\"public\",\"reviewer\",\"developer\",\"lead\",\"coordinator\"]' \
             WHERE id = '{ORG_B}'"
        ),
    );
    let resolve = |org: &str, uid: &str| {
        let (o, u) = (org.to_string(), uid.to_string());
        read(&db, move |c| people::resolve_person_profile(c, &o, &u))
    };

    user(&db, PERSON_B);
    user(&db, OTHER);
    user(&db, THIRD);
    sql(&db, &format!("INSERT INTO users (id, created_at) VALUES ('usr_u4', '{AT}'), ('usr_u5', '{AT}')"));

    member(&db, ORG_B, PERSON_B, "owner-b", "org_owner");
    member(&db, ORG_B, OTHER, "admin-b", "org_admin");
    member(&db, ORG_B, THIRD, "lead-b", "team_lead");
    member(&db, ORG_B, "usr_u4", "member-b", "member");
    member(&db, ORG_B, "usr_u5", "auditor-b", "auditor");

    // NULL profile -> role-appropriate defaults bounded by allowed_profiles.
    assert_eq!(resolve(ORG_B, PERSON_B), Profile::Coordinator);
    assert_eq!(resolve(ORG_B, OTHER), Profile::Coordinator);
    assert_eq!(resolve(ORG_B, THIRD), Profile::Lead);
    assert_eq!(resolve(ORG_B, "usr_u4"), Profile::Developer);
    assert_eq!(resolve(ORG_B, "usr_u5"), Profile::Reviewer);

    // Without coordinator an owner decides approvals (task #3448). An admin
    // does only when its membership names the profile.
    sql(
        &db,
        &format!(
            "UPDATE orgs SET allowed_profiles = '[\"public\",\"reviewer\",\"developer\",\"lead\",\"approver\"]' \
             WHERE id = '{ORG_B}'"
        ),
    );
    assert_eq!(resolve(ORG_B, PERSON_B), Profile::Approver);
    assert_eq!(resolve(ORG_B, OTHER), Profile::Lead);
    assert_eq!(resolve(ORG_B, THIRD), Profile::Lead);
    // Task #3457: org_admin named in approval_roles with lead + approver admitted derives Approver.
    sql(
        &db,
        &format!("UPDATE orgs SET approval_roles = '[\"org_owner\",\"org_admin\"]' WHERE id = '{ORG_B}'"),
    );
    assert_eq!(resolve(ORG_B, OTHER), Profile::Approver);
    assert_eq!(resolve(ORG_B, THIRD), Profile::Lead);
    sql(&db, &format!("UPDATE orgs SET approval_roles = '[\"org_owner\"]' WHERE id = '{ORG_B}'"));
    assert_eq!(resolve(ORG_B, OTHER), Profile::Lead);
    sql(
        &db,
        &format!(
            "UPDATE org_memberships SET profile = 'approver' WHERE org_id = '{ORG_B}' AND user_id = '{OTHER}'"
        ),
    );
    assert_eq!(resolve(ORG_B, OTHER), Profile::Approver);
    sql(
        &db,
        &format!(
            "UPDATE orgs SET allowed_profiles = '[\"public\",\"reviewer\",\"developer\",\"lead\",\"coordinator\"]' \
             WHERE id = '{ORG_B}'"
        ),
    );

    // Explicit membership profile narrows org_owner to reviewer.
    sql(
        &db,
        &format!(
            "UPDATE org_memberships SET profile = 'reviewer' WHERE org_id = '{ORG_B}' AND user_id = '{PERSON_B}'"
        ),
    );
    assert_eq!(resolve(ORG_B, PERSON_B), Profile::Reviewer);

    // Non-assignable `acp-session` or profile outside `orgs.allowed_profiles` is ignored
    // and falls back to the bounded role default.
    sql(
        &db,
        &format!(
            "UPDATE org_memberships SET profile = 'acp-session' WHERE org_id = '{ORG_B}' AND user_id = '{PERSON_B}'"
        ),
    );
    assert_eq!(resolve(ORG_B, PERSON_B), Profile::Coordinator);

    sql(
        &db,
        &format!("UPDATE orgs SET allowed_profiles = '[\"reviewer\",\"developer\"]' WHERE id = '{ORG_B}'"),
    );
    sql(
        &db,
        &format!(
            "UPDATE org_memberships SET profile = 'coordinator' WHERE org_id = '{ORG_B}' AND user_id = '{PERSON_B}'"
        ),
    );
    assert_eq!(resolve(ORG_B, PERSON_B), Profile::Developer);
    assert_eq!(resolve(ORG_B, THIRD), Profile::Developer);
    assert_eq!(resolve(ORG_B, "usr_u5"), Profile::Reviewer);

    // Narrow org admitting only `reviewer`: org_owner caps at Reviewer.
    sql(&db, &format!("UPDATE orgs SET allowed_profiles = '[\"reviewer\"]' WHERE id = '{ORG_B}'"));
    assert_eq!(resolve(ORG_B, PERSON_B), Profile::Reviewer);
}

/// Task #3096: `Profile::Operator` is hub-owner-only and never resolved for a
/// person membership, neither via the `org_owner`/`org_admin` role-default
/// ladder nor via an explicit `org_memberships.profile = 'operator'`, even
/// when `orgs.allowed_profiles` includes `"operator"`.
#[test]
fn resolve_person_profile_never_assigns_operator_via_ladder_or_explicit_membership() {
    use ua_core::Profile;
    let db = db();
    let resolve = |org: &str, uid: &str| {
        let (o, u) = (org.to_string(), uid.to_string());
        read(&db, move |c| people::resolve_person_profile(c, &o, &u))
    };

    user(&db, PERSON_B);
    user(&db, OTHER);
    member(&db, ORG_B, PERSON_B, "owner-b", "org_owner");
    member(&db, ORG_B, OTHER, "admin-b", "org_admin");

    // 1. Role-default ladder with allowed_profiles = ["operator", "lead"]:
    // skips Operator and selects Lead.
    sql(&db, &format!("UPDATE orgs SET allowed_profiles = '[\"operator\",\"lead\"]' WHERE id = '{ORG_B}'"));
    assert_eq!(resolve(ORG_B, PERSON_B), Profile::Lead);
    assert_eq!(resolve(ORG_B, OTHER), Profile::Lead);

    // 2. Explicit `org_memberships.profile = 'operator'` is ignored even when
    // `"operator"` is listed in `orgs.allowed_profiles`.
    sql(
        &db,
        &format!(
            "UPDATE org_memberships SET profile = 'operator' WHERE org_id = '{ORG_B}' AND user_id = '{PERSON_B}'"
        ),
    );
    assert_eq!(resolve(ORG_B, PERSON_B), Profile::Lead);

    // 3. Org admitting only `"operator"` fails narrow to `Public` for both
    // explicit `'operator'` and NULL membership profiles.
    sql(&db, &format!("UPDATE orgs SET allowed_profiles = '[\"operator\"]' WHERE id = '{ORG_B}'"));
    assert_eq!(resolve(ORG_B, PERSON_B), Profile::Public);
    assert_eq!(resolve(ORG_B, OTHER), Profile::Public);

    // 4. Default org's seeded `allowed_profiles` still contains `"operator"`,
    // yet an explicit `'operator'` membership there must still never resolve to Operator.
    member(&db, DEFAULT_ORG, OTHER, "admin-default", "org_admin");
    sql(
        &db,
        &format!(
            "UPDATE org_memberships SET profile = 'operator' WHERE org_id = '{DEFAULT_ORG}' AND user_id = '{OTHER}'"
        ),
    );
    assert_eq!(resolve(DEFAULT_ORG, OTHER), Profile::Coordinator);
}
