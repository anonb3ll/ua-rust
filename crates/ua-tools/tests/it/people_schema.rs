//! Slice M1 of `docs/identity-migration.md` in the hub's registered order:
//! people (`organization.v2.people`, its tenant triggers), the organization
//! of a Control Center session (`organization.v1.tools.ui_sessions`), the
//! `user_id` of the Control Center credentials (`organization.v2.tools.ui_auth`)
//! and the I5 pair checks a person can be named by (`identity.v1.people`).
//! The people tables' own keys are tested in `ua-org` (`tests/it/people.rs`).
//!
//! - The five parts follow every earlier part, in order, and keep their
//!   checksums.
//! - The legacy fixture, upgraded through I6, takes M1: no table's rows or
//!   organizations change (`ui_sessions` gains `org_id` with every row in the
//!   default organization), every `user_id` is `NULL`, and a re-open applies
//!   nothing.
//! - A Control Center credential names a user only through a membership of
//!   the session's organization, and never moves to another user.
//! - Each pair the people part lists accepts `('user', id)` only for the
//!   member its label names in the row's organization, and refuses another
//!   organization's member of that name, a member of another name and
//!   nobody, alike; a seat and a service identity still refuse every user.
//!
//! Schema only: no tool or adapter writes a user, a membership or a `user`
//! pair in M1 (enrolment stays closed), so the rows here are written by SQL.
//! Every value is fake.

#[path = "../common/legacy_identity.rs"]
mod legacy_identity;
#[path = "../common/old_store.rs"]
mod old_store;
#[path = "../common/reference_ids.rs"]
mod reference_ids;

use legacy_identity as fx;
use reference_ids::{NOBODY, ORG_A, ORG_B};
use rusqlite::Connection;
use sha2::{Digest, Sha256};

/// The M1 parts, in registration order.
const M1: [&str; 5] = [
    "organization.v2.people",
    "organization.v2.people.tenant",
    "organization.v1.tools.ui_sessions",
    "organization.v2.tools.ui_auth",
    "identity.v1.people",
];

const AT: &str = "2026-01-01T00:00:00+00:00";
const U_A: &str = "0190a5b2-0000-7000-8000-0000000e00a1";
const U_B: &str = "0190a5b2-0000-7000-8000-0000000e00b1";

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// Every registered part before M1: the store M1 upgrades.
fn parts_before_m1() -> Vec<ua_store::Part> {
    ua_tools::schema_parts().into_iter().take_while(|p| p.name != M1[0]).collect()
}

#[test]
fn the_m1_parts_follow_every_earlier_part_and_keep_their_checksums() {
    let names: Vec<&str> = ua_tools::schema_parts().iter().map(|p| p.name).collect();
    let m1_at = names.iter().position(|n| *n == M1[0]).unwrap();
    assert_eq!(&names[m1_at..m1_at + M1.len()], M1, "M1 parts stay in order");
    assert_eq!(
        names[m1_at - 1],
        ua_store::org::NO_MOVE_UPDATE_PART.name,
        "after the backfill (I6) and the tenant guard sweep"
    );
    let ui_auth = ua_tools::families::tokens::UI_AUTH_USERS_PART;
    assert_eq!(
        (ui_auth.name, hex::encode(Sha256::digest(ui_auth.sql.as_bytes())).as_str()),
        (M1[3], "22e65bc8d11c989141224e4d0a07e4d5c57bf4294c0cddb88597cd5cf566158d"),
        "released static part"
    );
    for (part, sum) in [
        (
            ua_store::Part::from(ua_tools::families::tokens::UI_SESSIONS_TENANT_PART),
            "be2de813cfe4484f7a60c177164a2d7b1db4e0f52950f90097796be2de52170c",
        ),
        (
            ua_store::Part::from(ua_store::principal_refs::PEOPLE_PART),
            "17e6623a03a96f58a55453fc5035f8438e17b673bc58c1ad3b2f87aefd075c52",
        ),
    ] {
        assert_eq!(part.checksum(), sum, "{}: released procedure part (name, version, arguments)", part.name);
    }
}

/// The old-store skip list (`common/old_store.rs`) is derived, not written
/// out: the parts it leaves out are exactly the `identity.v1.` parts and
/// every part registered after the no-move guard sweep (the people parts),
/// so a legacy-upgrade fixture cannot silently keep or drop a part the
/// registration moved.
#[test]
fn the_old_store_skip_list_is_the_registered_parts_after_the_guard_sweep() {
    let names: Vec<&str> = ua_tools::schema_parts().iter().map(|p| p.name).collect();
    let sweep = names.iter().position(|n| *n == ua_store::org::NO_MOVE_UPDATE_PART.name).unwrap();
    let after_sweep: Vec<&str> = names[sweep + 1..].to_vec();
    let people: Vec<&str> = after_sweep.iter().copied().filter(|n| !n.starts_with("identity.v1.")).collect();
    assert_eq!(
        old_store::people_parts(),
        people,
        "old_store::people_parts must be the registered parts after the guard sweep, less the identity parts"
    );
    let skipped: Vec<&str> = names.iter().copied().filter(|n| old_store::is_identity(n)).collect();
    let expected: Vec<&str> = names
        .iter()
        .enumerate()
        .filter(|(i, n)| n.starts_with("identity.v1.") || *i > sweep)
        .map(|(_, n)| *n)
        .collect();
    assert_eq!(skipped, expected, "old_store skips the identity parts and every people part, nothing else");
    let kept: Vec<&str> = old_store::without(|_| false).iter().map(|p| p.name).collect();
    assert_eq!(
        kept,
        names.iter().copied().filter(|n| !expected.contains(n)).collect::<Vec<_>>(),
        "old_store::without keeps every other registered part"
    );
}

/// The legacy fixture through I6 (`identity_principals.rs` builds the same
/// store), then the M1 parts.
#[test]
fn the_legacy_store_through_i6_takes_m1_and_keeps_every_row() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    let built = fx::build(&path, &fx::parts_before_i4(ua_tools::schema_parts())).unwrap();
    for table in ["ui_sessions", "login_links", "passkeys", "webauthn_states", "org_role_grants", "approvals"]
    {
        assert!(built.filled.contains(&table), "the legacy fixture fills {table}");
    }
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute("DELETE FROM agents WHERE label = ?1", [fx::AGENT_B]).unwrap();
        conn.execute("DELETE FROM nodes WHERE node = ?1", [fx::NODE_B]).unwrap();
    }
    drop(ua_store::Db::open(&path, &parts_before_m1()).unwrap());

    let before = ua_store::identity::census_at(&path).unwrap();
    let applied = {
        let mut conn = Connection::open(&path).unwrap();
        ua_store::schema::apply(&mut conn, &ua_tools::schema_parts()).unwrap()
    };
    let expected: Vec<&str> = M1
        .iter()
        .copied()
        .chain([
            ua_tools::families::tokens::OAUTH_GRANT_APPROVER_PART.name,
            ua_tools::families::memory::SCOPE_PART.name,
            ua_tools::families::memory::SCOPE_BACKFILL_PART.name,
            ua_store::org::NO_MOVE_PARTIAL_PREDICATE_PART.name,
            ua_tools::families::mcp::SCHEMA_V2_PRINCIPAL_IDS.name,
            ua_store::ledger_anchor::SCHEMA.name,
            ua_store::dispatch_halt::DISPATCH_HALT_PART.name,
            ua_tools::families::tasks::QUEUE_ORDER.name,
            ua_tools::families::memory::FEEDBACK_SCHEMA.name,
            ua_tools::families::memory::FEEDBACK_TENANT_PART.name,
            ua_tools::approvals::LEGACY_REQUESTER_SCHEMA.name,
            ua_tools::approvals::NOTICE_SCHEMA.name,
            ua_tools::families::messaging::MAILBOX_ADDRESS_SCHEMA.name,
            ua_tools::families::node_queue::REQUESTER_SCHEMA.name,
            ua_tools::families::governance::PRINCIPAL_IDS_SCHEMA.name,
            ua_tools::families::memory::EPISODES_PART.name,
            ua_tools::families::memory::LINKS_PART.name,
            ua_tools::families::memory::LINKS_TENANT_PART.name,
            ua_tools::families::workspace::outputs::SCHEMA.name,
            ua_tools::families::workspace::outputs::TENANT_PART.name,
            ua_tools::families::cost::SCHEMA.name,
            ua_tools::families::cost::TENANT_PART.name,
            ua_store::dispatch_halt::DISPATCH_RUN_HALT_PART.name,
            ua_store::dispatch_halt::DISPATCH_RUN_HALT_TENANT_PART.name,
            ua_org::ORG_APPROVAL_ROLES_PART.name,
            ua_org::ORG_KG_EXTRACTION_PART.name,
            ua_tools::families::memory::ENTITY_INDEX_PART.name,
            ua_tools::families::memory::TIER_PART.name,
            ua_store::kg::KNOWLEDGE_COLUMNS.name,
            ua_store::kg::ONTOLOGY_SCHEMA.name,
            ua_store::kg::ONTOLOGY_TENANT_PART.name,
            ua_store::kg::ALIASES_SCHEMA.name,
            ua_store::kg::ALIASES_TENANT_PART.name,
            ua_store::kg::FACTS_SCHEMA.name,
            ua_store::kg::FACTS_TENANT_PART.name,
            ua_store::kg::MERGES_SCHEMA.name,
            ua_store::kg::MERGES_TENANT_PART.name,
            ua_store::kg::INGEST_SCHEMA.name,
            ua_store::kg::INGEST_TENANT_PART.name,
            ua_tools::families::code::V2_SCHEMA.name,
            ua_tools::families::code::V2_TENANT_PART.name,
            ua_tools::families::code::V2_QUALIFIED.name,
            ua_tools::families::board::SCHEMA.name,
            ua_tools::families::board::TENANT_PART.name,
            ua_store::sessions::LINEAGE_SCHEMA.name,
            ua_store::handoff_bindings::SCHEMA.name,
            ua_store::handoff_bindings::TENANT_PART.name,
            ua_store::handoff_bindings::MERGE_EVIDENCE_SCHEMA.name,
            ua_org::schema::ORG_STEERING_PART.name,
            ua_store::steering::SCHEMA.name,
            ua_store::steering::TENANT_PART.name,
            ua_store::workflows::V4_SCHEMA.name,
            ua_store::workflows::V4_TENANT_PART.name,
            ua_store::computation::SCHEMA.name,
            ua_store::computation::TENANT_PART.name,
            ua_org::schema::ORG_STEERING_HALT_PART.name,
            ua_store::steering::DISPATCH_OUTPUT_ACTIVITY_SCHEMA.name,
            ua_store::steering::ACTIONS_SCHEMA.name,
            ua_store::steering::ACTIONS_TENANT_PART.name,
            ua_org::schema::ORG_APPROVAL_REUSABLE_PASSES_PART.name,
            ua_store::approvals::REUSABLE_PASSES_SCHEMA.name,
            ua_store::approvals::REUSABLE_PASSES_TENANT_PART.name,
            ua_store::metrics_store::METRICS_SCHEMA.name,
            ua_store::metrics_store::METRICS_TENANT_PART.name,
            ua_store::approvals::CALLER_PROVENANCE_SCHEMA.name,
            ua_store::handoff_bindings::MESSAGE_INDEX_SCHEMA.name,
            ua_store::profiles::SCHEMA.name,
            ua_store::profiles::TENANT_PART.name,
            ua_tools::families::tasks::DEPENDS_ON_GRAPH_ALL_ORGS_PART.name,
            ua_tools::families::tasks::SERVES_GOAL_GRAPH_ALL_ORGS.name,
            ua_tools::families::code::V3_SCHEMA.name,
            ua_tools::families::code::V3_TENANT_PART.name,
            ua_store::approvals::RESOLVER_INDEX_SCHEMA.name,
            ua_store::kg::CODE_SYMBOLS.name,
            ua_tools::families::code::V4_SCHEMA.name,
            ua_tools::families::code::V4_TENANT_PART.name,
            ua_tools::families::tokens::OAUTH_GRANT_LAST_USED_PART.name,
            ua_tools::families::code::V5_SCHEMA.name,
            ua_tools::families::code::V5_TENANT_PART.name,
            ua_store::approvals::RESOLVER_WINDOW_INDEX_SCHEMA.name,
            ua_store::principal_rebuild::AGENTS_REBUILD_PART.name,
            ua_tools::families::code::V6_SCHEMA.name,
            ua_tools::families::code::V6_TENANT_PART.name,
            ua_store::mcp_handles::SCHEMA.name,
            ua_store::mcp_handles::TENANT_PART.name,
            ua_store::node_rebuild::NODES_REBUILD_PART.name,
            ua_store::agent_sessions::DOING_SCHEMA.name,
            ua_store::questions::SCHEMA.name,
            ua_store::questions::TENANT_PART.name,
            ua_store::mcp_tasks::SCHEMA.name,
            ua_store::mcp_tasks::TENANT_PART.name,
            ua_tools::policy_binding::SCHEMA.name,
            ua_store::attempt_binding::SCHEMA.name,
            ua_store::org::APPROVER_PROFILE_PART.name,
            ua_store::approvals::OAUTH_GRANT_BINDING_SCHEMA.name,
            ua_tools::families::code::V7_SCHEMA.name,
            ua_store::task_review::TASK_REVIEW_PART.name,
            ua_tools::families::governance::PROPOSAL_PLANNED_RUN_PART.name,
            ua_store::plan_starts::SCHEMA.name,
            ua_store::plan_starts::TENANT_PART.name,
        ])
        .collect();
    assert_eq!(applied, expected, "only the M1 and post-M1 parts were pending");
    let after = ua_store::identity::census_at(&path).unwrap();
    for (table, census) in &before {
        if ["schema_parts", "schema_procedures", "event_log", "principal_names"].contains(&table.as_str()) {
            continue;
        }
        // `code.v4.views` drops the older code index: its rows are derived.
        if ua_store::code_views::REPLACED_TABLES.contains(&table.as_str()) {
            assert!(!after.contains_key(table), "{table}");
            continue;
        }
        let now = &after[table];
        if table == "ui_sessions" {
            // It gains `org_id`: every row lands in the default organization.
            assert!(census.org_distribution.is_none() && now.org_distribution.is_some(), "{table}");
            assert_eq!(now.rows, census.rows, "{table}");
            assert_eq!(now.implied_distribution(), census.implied_distribution(), "{table}");
        } else {
            assert_eq!(now, census, "{table}: rows and org_id distribution unchanged");
        }
    }
    for table in ["users", "org_memberships", "org_bootstrap"] {
        assert_eq!(after.get(table).map(|c| c.rows), Some(0), "{table} is born empty");
    }

    let conn = Connection::open(&path).unwrap();
    assert!(count(&conn, "SELECT COUNT(*) FROM ui_sessions") > 0);
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM ui_sessions WHERE org_id IS NOT 'default'"), 0);
    for table in ["ui_sessions", "login_links", "passkeys", "webauthn_states"] {
        assert_eq!(
            count(&conn, &format!("SELECT COUNT(*) FROM {table} WHERE user_id IS NOT NULL")),
            0,
            "{table}: nothing resolves a person from a name, so no row is bound"
        );
    }
    // Every pair the people part rewrote keeps both checks, and no pair
    // gained a value.
    for arg in ua_store::principal_refs::PEOPLE_REFS {
        let r = reference_ids::parse(arg.strip_prefix("user:").unwrap());
        for suffix in ["org_parent", "org_parent_update"] {
            let name = format!("{}_{}_{suffix}", r.table, r.id);
            let sql: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
                    [&name],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(sql.contains("org_memberships"), "{name} reads memberships");
        }
    }
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM approvals WHERE requested_by_kind = 'user'"), 0);
    drop(conn);
    let mut conn = Connection::open(&path).unwrap();
    assert!(ua_store::schema::apply(&mut conn, &ua_tools::schema_parts()).unwrap().is_empty(), "re-open");
}

/// A store with every part, two organizations with two agents and two
/// nodes each (`reference_ids::store`), and a person in each: `U_A` is a
/// member of A named `pat-a`, `U_B` a member of B named `pat-b`.
fn people_store() -> (tempfile::TempDir, Connection) {
    let (dir, conn) = reference_ids::store();
    for (id, org, name) in [(U_A, ORG_A.id, "pat-a"), (U_B, ORG_B.id, "pat-b")] {
        conn.execute("INSERT INTO users (id, created_at) VALUES (?1, ?2)", [id, AT]).unwrap();
        conn.execute(
            "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES (?1, ?2, ?3, 'member', 'operator', ?4)",
            [org, id, name, AT],
        )
        .unwrap();
    }
    (dir, conn)
}

#[test]
fn a_control_center_credential_names_a_user_only_through_a_membership() {
    let (_dir, conn) = people_store();
    let session = |org: &str, user: Option<&str>| {
        conn.execute(
            "INSERT INTO ui_sessions (org_id, id_hash, label, csrf, method, created_at, expires_at, user_id) \
             VALUES (?1, ?2, 'pat', 'c', 'passkey', ?3, ?3, ?4)",
            rusqlite::params![
                org,
                format!("s-{org}-{user:?}-{}", count(&conn, "SELECT COUNT(*) FROM ui_sessions")),
                AT,
                user
            ],
        )
    };
    session(ORG_A.id, Some(U_A)).unwrap();
    session(ORG_A.id, None).unwrap();
    let why = "ui_sessions.user_id has no membership in the session's organization";
    for (org, user) in [(ORG_B.id, U_A), (ORG_A.id, U_B), (ORG_A.id, NOBODY)] {
        let e = session(org, Some(user)).unwrap_err().to_string();
        assert!(e.contains(why), "{org} {user}: {e}");
    }
    assert!(session("nowhere", None).unwrap_err().to_string().contains("unknown organization"));
    // An unnamed organization is the default one.
    conn.execute(
        "INSERT INTO ui_sessions (id_hash, label, csrf, method, created_at, expires_at) \
         VALUES ('s-legacy', 'pat', 'c', 'passkey', ?1, ?1)",
        [AT],
    )
    .unwrap();
    assert_eq!(
        conn.query_row("SELECT org_id FROM ui_sessions WHERE id_hash = 's-legacy'", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        ua_core::DEFAULT_ORG
    );
    // A session's organization and user never move.
    // (The membership check and `_org_immutable` both refuse the move.)
    let e =
        conn.execute("UPDATE ui_sessions SET org_id = ?1 WHERE user_id = ?2", [ORG_B.id, U_A]).unwrap_err();
    assert!(e.to_string().contains("org_id cannot change") || e.to_string().contains(why), "{e}");
    let e = conn.execute("UPDATE ui_sessions SET org_id = ?1 WHERE user_id IS NULL", [ORG_B.id]).unwrap_err();
    assert!(e.to_string().contains("org_id cannot change"), "{e}");
    // A NULL is set once, through a membership.
    let e =
        conn.execute("UPDATE ui_sessions SET user_id = ?1 WHERE id_hash = 's-legacy'", [U_B]).unwrap_err();
    assert!(e.to_string().contains(why), "{e}");
    conn.execute("UPDATE ui_sessions SET user_id = ?1 WHERE id_hash = 's-legacy'", [U_A]).unwrap();
    // Even to another member of the same organization, a set user never moves.
    conn.execute(
        "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
         VALUES (?1, ?2, 'pat-b-in-a', 'member', 'operator', ?3)",
        [ORG_A.id, U_B, AT],
    )
    .unwrap();
    let e = conn.execute("UPDATE ui_sessions SET user_id = ?1 WHERE user_id = ?2", [U_B, U_A]).unwrap_err();
    assert!(e.to_string().contains("user_id cannot change"), "{e}");

    // The global credentials name an existing user, and never another.
    for (table, insert) in [
        (
            "login_links",
            "INSERT INTO login_links (token_hash, label, created_by, created_at, expires_at, user_id) VALUES (?1, 'pat', 'operator', 'now', 'now', ?2)",
        ),
        (
            "passkeys",
            "INSERT INTO passkeys (cred_id, label, passkey, created_at, user_id) VALUES (?1, 'pat', '{}', 'now', ?2)",
        ),
        (
            "webauthn_states",
            "INSERT INTO webauthn_states (id_hash, kind, label, state, expires_at, user_id) VALUES (?1, 'login', 'pat', '{}', 'now', ?2)",
        ),
    ] {
        conn.execute(insert, rusqlite::params![format!("{table}-1"), U_A]).unwrap();
        conn.execute(insert, rusqlite::params![format!("{table}-2"), Option::<&str>::None]).unwrap();
        assert!(
            conn.execute(insert, rusqlite::params![format!("{table}-3"), NOBODY]).is_err(),
            "{table}: nobody"
        );
        let e = conn
            .execute(&format!("UPDATE {table} SET user_id = ?1 WHERE user_id = ?2"), [U_B, U_A])
            .unwrap_err()
            .to_string();
        assert!(e.contains("user_id cannot change"), "{table}: {e}");
    }
}

/// The people part's pairs, as each I5 part listed it.
fn people_refs() -> Vec<reference_ids::Ref> {
    ua_store::principal_refs::PEOPLE_REFS
        .iter()
        .map(|a| reference_ids::parse(a.strip_prefix("user:").unwrap()))
        .collect()
}

#[test]
fn a_person_pair_names_the_member_its_label_names_in_its_rows_organization() {
    let (_dir, conn) = people_store();
    // A third person holds `pat-a` in B: a name alone never picks a person.
    conn.execute(
        "INSERT INTO users (id, created_at) VALUES ('0190a5b2-0000-7000-8000-0000000e00c1', ?1)",
        [AT],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
         VALUES (?1, '0190a5b2-0000-7000-8000-0000000e00c1', 'pat-a', 'member', 'operator', ?2)",
        [ORG_B.id, AT],
    )
    .unwrap();
    for r in people_refs() {
        let what = format!("{}.{}", r.table, r.id);
        // The member, matched case-insensitively, in each organization.
        reference_ids::write_pair(&conn, &r, &ORG_A, "Pat-A", "user", U_A)
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        reference_ids::write_pair(&conn, &r, &ORG_B, "pat-b", "user", U_B)
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        // Another organization's member, a member of another name, nobody:
        // refused alike, naming none of them.
        let refused = |org, label: &str, id: &str| {
            reference_ids::write_pair(&conn, &r, org, label, "user", id).unwrap_err()
        };
        let theirs = refused(&ORG_A, "pat-a", "0190a5b2-0000-7000-8000-0000000e00c1");
        let other_name = refused(&ORG_A, "pat-b", U_A);
        let nobody = refused(&ORG_A, "pat-a", NOBODY);
        let cross = refused(&ORG_B, "pat-b", U_A);
        assert_eq!(theirs, nobody, "{what}");
        assert_eq!(theirs, other_name, "{what}");
        assert!(theirs.contains(&format!("{what} is not the principal")), "{what}: {theirs}");
        assert!(cross.contains(&format!("{what} is not the principal")), "{what}: {cross}");
        for leak in [ORG_B.id, U_A, U_B, "pat-b"] {
            assert!(!theirs.contains(leak), "{what}: {theirs}");
        }
    }
    // A seat and a service identity are an agent's: a member's pair is refused.
    for arg in ua_store::principal_refs::REGISTRY_REFS.iter().filter(|a| !a.starts_with("org_role_grants")) {
        let r = reference_ids::parse(arg);
        let e = reference_ids::write_pair(&conn, &r, &ORG_A, "pat-a", "user", U_A).unwrap_err();
        assert!(e.contains(&format!("{}.{} is not the principal", r.table, r.id)), "{arg}: {e}");
        reference_ids::write_pair(&conn, &r, &ORG_A, ORG_A.agent, "agent", ORG_A.agent_id).unwrap();
    }
    // The label-resolved pair is still filled from its label as an agent.
    conn.execute(
        "INSERT INTO session_profiles (org_id, identity, session_key, profile, updated_at) VALUES (?1, ?2, 'k', 'developer', ?3)",
        [ORG_A.id, ORG_A.agent, AT],
    )
    .unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT principal_kind || ':' || principal_id FROM session_profiles WHERE identity = ?1 AND session_key = 'k'",
            [ORG_A.agent],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        format!("agent:{}", ORG_A.agent_id)
    );
}

/// Every `(kind, id)` pair a registered reference part lists is in the
/// people part, word for word, except a seat's and a service identity's;
/// and the people part lists nothing else.
#[test]
fn the_people_part_lists_every_pair_a_person_can_hold() {
    let parts = ua_tools::schema_parts();
    let pairs: Vec<String> = ua_store::principal_refs::reference_parts(&parts)
        .into_iter()
        .flat_map(|p| p.args.iter().copied())
        .filter(|a| a.contains("@principal"))
        .filter(|a| !a.starts_with("org_seats.") && !a.starts_with("org_service_identities."))
        .map(|a| format!("user:{a}"))
        .collect();
    let listed: Vec<String> = ua_store::principal_refs::PEOPLE_REFS.iter().map(|a| a.to_string()).collect();
    let (mut pairs, mut listed) = (pairs, listed);
    pairs.sort();
    listed.sort();
    assert_eq!(listed, pairs);
}
