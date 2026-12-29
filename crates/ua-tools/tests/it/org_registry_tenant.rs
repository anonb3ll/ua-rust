//! The organization registry's reference ids (slice I5d of
//! `docs/identity-migration.md`, part `identity.v1.org.registry`).
//!
//! `org_role_grants`, `org_seats` and `org_service_identities` each name a
//! principal by `label`, and a role grant names who added it (`added_by`).
//! Every one is an authority input a person can hold, so each is a
//! writer-passed `(kind, id)` pair: never filled from the label, checked
//! against it when a writer passes one, and `NULL` until I7a. The tables keep
//! their `(org_id, label)` keys until I8d.
//!
//! - The upgrade and dual-write checks shared with the other I5 families
//!   (`common/reference_ids.rs`).
//! - The registry tools bind a role grant and a seat to the agent of the
//!   caller's organization that holds the label (slice I7d), never a
//!   configured person's label even when it has an `agents` row, nor a label
//!   no agent holds; service identities stay unbound; the replies keep their
//!   shape. After a forget and a new registration of the label, the bound
//!   rows are not the new holder's until an operator grants them again.
//! - The attack set the I5a-I5c reviews ran, one test each: an organization
//!   move by `UPDATE`, `UPDATE OR REPLACE` and `INSERT OR REPLACE`, a REPLACE
//!   into another organization that keeps the id, a rowid change, a relabel
//!   with the id set, a half-set pair, another organization's id and an id
//!   nobody holds. After each, the invariant query (every set pair names the
//!   agent its label names in its row's organization) returns nothing.
//! - Until M1 every pair names an agent only (`principal_agent`): a node pair
//!   on a label an agent and a node share, and a `user` pair, are refused on
//!   all three tables and on `added_by`, by `UPDATE` and by `INSERT OR
//!   REPLACE`, and the agent's own pair is accepted.
//!
//! Every value here is fake.

#[path = "../common/legacy_identity.rs"]
mod legacy_identity;
#[path = "../common/reference_ids.rs"]
mod reference_ids;

use rusqlite::Connection;
use serde_json::json;
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::{Hub, builtin_registry};

use reference_ids::{NOBODY, ORG_A, ORG_B};

/// The tables of the registry family.
const TABLES: &[&str] = &["org_role_grants", "org_seats", "org_service_identities"];

/// The legacy fixture through I4, I5a, I5b and I5c takes I5d: the pairs,
/// their indexes and check triggers exist (no fill, no follow), every legacy
/// row keeps a `NULL` pair, and no table's rows or organizations change.
#[test]
fn the_registry_reference_ids_upgrade_the_legacy_store_and_leave_its_rows_null() {
    reference_ids::upgrade(TABLES);
}

/// Rows written afterwards: no pair is filled from its label in either
/// organization; a passed pair is accepted only when it agrees with the
/// label, and refused alike (naming nothing of another organization) when it
/// is another organization's, nobody's or a sibling's; a relabel without the
/// id is refused.
#[test]
fn new_registry_rows_are_never_filled_and_a_disagreeing_pair_is_refused() {
    reference_ids::dual_write(TABLES);
}

// --- the attack set ------------------------------------------------------------------------------

/// Every `(table, label, kind, id)` of the part.
fn pairs() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    vec![
        ("org_role_grants", "label", "principal_kind", "principal_id"),
        ("org_role_grants", "added_by", "added_by_kind", "added_by_id"),
        ("org_seats", "label", "principal_kind", "principal_id"),
        ("org_service_identities", "label", "principal_kind", "principal_id"),
    ]
}

/// The invariant: every row whose pair is set (or half set) names the agent
/// its label names in its own organization (no node, no user, until M1).
/// Returns the offending rows.
fn invariant(conn: &Connection) -> Vec<String> {
    let mut out = Vec::new();
    for (table, label, kind, id) in pairs() {
        let sql = format!(
            "SELECT org_id || ':' || {label} FROM {table} t
             WHERE (t.{kind} IS NULL) IS NOT (t.{id} IS NULL)
                OR (t.{id} IS NOT NULL AND NOT (
                    t.{kind} = 'agent' AND t.{id} IS (SELECT p.agent_id FROM agents p
                        WHERE p.org_id = t.org_id AND p.label = t.{label} COLLATE NOCASE)))"
        );
        let rows: Vec<String> = conn
            .prepare(&sql)
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        out.extend(rows.into_iter().map(|r| format!("{table}.{id} {r}")));
    }
    out
}

/// The columns a row of `table` needs besides `org_id` and `label`.
fn extra(table: &str, org: &str) -> String {
    match table {
        "org_role_grants" => "role = 'member', added_by = 'operator', added_at = 'now'".into(),
        "org_seats" => format!(
            "office_id = 'office-{org}', profile = 'developer', agent_kind = 'local', created_at = 'now'"
        ),
        _ => String::new(),
    }
}

/// `INSERT` (with `verb`) one row of `table`: `cols` is `name = value, …`.
fn insert(conn: &Connection, verb: &str, table: &str, cols: &str) -> rusqlite::Result<usize> {
    let (names, values): (Vec<&str>, Vec<&str>) =
        cols.split(", ").filter(|c| !c.is_empty()).map(|c| c.split_once(" = ").unwrap()).unzip();
    conn.execute(&format!("{verb} INTO {table} ({}) VALUES ({})", names.join(", "), values.join(", ")), [])
}

/// A two-organization store where each organization has one row in every
/// registry table, its pair set by a writer passing the agent's own id.
fn bound_store() -> (tempfile::TempDir, Connection) {
    let (dir, conn) = reference_ids::store();
    for o in [&ORG_A, &ORG_B] {
        conn.execute(
            "INSERT INTO offices (id, org_id, slug, name, profiles, created_at)
             VALUES (?1, ?2, ?1, 'Office', '[\"developer\"]', 'now')",
            [format!("office-{}", o.id), o.id.to_string()],
        )
        .unwrap();
        for table in TABLES {
            let added_by = if *table == "org_role_grants" {
                format!(", added_by_kind = 'agent', added_by_id = '{}'", o.agent_id)
            } else {
                String::new()
            };
            let extra =
                extra(table, o.id).replace("added_by = 'operator'", &format!("added_by = '{}'", o.agent));
            let cols = format!(
                "org_id = '{}', label = '{}', principal_kind = 'agent', principal_id = '{}'{}{added_by}",
                o.id,
                o.agent,
                o.agent_id,
                if extra.is_empty() { String::new() } else { format!(", {extra}") },
            );
            insert(&conn, "INSERT", table, &cols).unwrap_or_else(|e| panic!("{table}: {e}"));
        }
    }
    assert_eq!(invariant(&conn), Vec::<String>::new());
    (dir, conn)
}

fn rowid(conn: &Connection, table: &str, org: &str) -> i64 {
    conn.query_row(&format!("SELECT rowid FROM {table} WHERE org_id = ?1"), [org], |r| r.get(0)).unwrap()
}

fn rows(conn: &Connection, table: &str) -> Vec<(i64, String, String, Option<String>)> {
    conn.prepare(&format!("SELECT rowid, org_id, label, principal_id FROM {table} ORDER BY rowid"))
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn refused(conn: &Connection, sql: &str, why: &str) {
    let e = conn.execute(sql, []).unwrap_err().to_string();
    assert!(e.contains(why), "{sql}: {e}");
}

const MOVED: &str = "org_id cannot change";

/// The pair check's refusal (`id` empty: any pair of `table`).
fn disagrees(table: &str, id: &str) -> String {
    if id.is_empty() { format!("{table}.") } else { format!("{table}.{id} is not the principal its") }
}

/// A plain `UPDATE` and an `UPDATE OR REPLACE` of `org_id` (alone, or onto
/// org-b's own key so a REPLACE would delete org-b's row) are refused: with
/// the pair set by the pair's check as well, and with every pair cleared by
/// the generated `<table>_org_immutable` alone (a `BEFORE` trigger fires
/// before conflict resolution).
#[test]
fn an_organization_move_by_update_is_refused() {
    let (_dir, conn) = bound_store();
    let moves = |table: &str| {
        let (a, b) = (ORG_A.id, ORG_B.id);
        let mut out = Vec::new();
        for verb in ["UPDATE", "UPDATE OR REPLACE"] {
            out.push(format!("{verb} {table} SET org_id = '{b}' WHERE org_id = '{a}'"));
            out.push(format!(
                "{verb} {table} SET org_id = '{b}', label = '{}' WHERE org_id = '{a}'",
                ORG_B.agent
            ));
            out.push(format!("{verb} {table} SET org_id = '{a}' WHERE org_id = '{b}'"));
        }
        out
    };
    for table in TABLES {
        let before = rows(&conn, table);
        for sql in moves(table) {
            let e = conn.execute(&sql, []).unwrap_err().to_string();
            assert!(e.contains(MOVED) || e.contains(&disagrees(table, "")), "{sql}: {e}");
        }
        assert_eq!(rows(&conn, table), before, "{table}");
    }
    conn.execute_batch(
        "UPDATE org_role_grants SET principal_kind = NULL, principal_id = NULL, added_by_kind = NULL, added_by_id = NULL;
         UPDATE org_seats SET principal_kind = NULL, principal_id = NULL;
         UPDATE org_service_identities SET principal_kind = NULL, principal_id = NULL;",
    )
    .unwrap();
    for table in TABLES {
        let before = rows(&conn, table);
        for sql in moves(table) {
            refused(&conn, &sql, MOVED);
        }
        assert_eq!(rows(&conn, table), before, "{table}");
    }
    assert_eq!(invariant(&conn), Vec::<String>::new());
}

/// An `INSERT OR REPLACE` onto a default row's rowid, in another
/// organization, keeping the default row's pair: refused (the pair names
/// nobody there). Without a pair the same write is accepted and deletes the
/// default row: the general REPLACE hole that hub #2849 closes for every
/// tenant table (the `_org_immutable` trigger is `BEFORE UPDATE OF org_id`
/// and a REPLACE's delete fires no trigger). The invariant holds either way:
/// no set pair ever disagrees with its row.
#[test]
fn an_organization_move_by_insert_or_replace_keeps_no_pair() {
    let (_dir, conn) = bound_store();
    for table in TABLES {
        let a = rowid(&conn, table, ORG_A.id);
        let extra = extra(table, ORG_B.id);
        let extra = if extra.is_empty() { extra } else { format!(", {extra}") };
        let keep = format!(
            "rowid = {a}, org_id = '{}', label = '{}', principal_kind = 'agent', principal_id = '{}'{extra}",
            ORG_B.id, ORG_A.agent, ORG_A.agent_id
        );
        let e = insert(&conn, "INSERT OR REPLACE", table, &keep).unwrap_err().to_string();
        assert!(e.contains(&disagrees(table, "principal_id")), "{table}: {e}");
        assert_eq!(rows(&conn, table).len(), 2, "{table}: nothing deleted");

        // #2849: the pairless REPLACE onto the default row's rowid is refused
        // by the tenant guard, and the default row survives.
        let bare = format!("rowid = {a}, org_id = '{}', label = 'moved'{extra}", ORG_B.id);
        let e = insert(&conn, "INSERT OR REPLACE", table, &bare).unwrap_err().to_string();
        assert!(e.contains("org_id cannot change"), "{table}: {e}");
        let orgs: Vec<String> = rows(&conn, table).into_iter().map(|(_, o, _, _)| o).collect();
        assert_eq!(orgs, [ORG_A.id, ORG_B.id], "{table}: the default row survives");
        assert_eq!(invariant(&conn), Vec::<String>::new(), "{table}");
    }
}

/// A REPLACE into another organization's row that keeps an id: org-b's row
/// rewritten, on its own key, with the default organization's agent id.
/// Refused before conflict resolution, so org-b's row survives.
#[test]
fn a_replace_into_another_organization_keeping_the_id_is_refused() {
    let (_dir, conn) = bound_store();
    for table in TABLES {
        let before = rows(&conn, table);
        let extra = extra(table, ORG_B.id);
        let extra = if extra.is_empty() { extra } else { format!(", {extra}") };
        for id in [ORG_A.agent_id, NOBODY, ORG_B.sibling_id] {
            let cols = format!(
                "org_id = '{}', label = '{}', principal_kind = 'agent', principal_id = '{id}'{extra}",
                ORG_B.id, ORG_B.agent
            );
            for verb in ["INSERT OR REPLACE", "REPLACE"] {
                let e = insert(&conn, verb, table, &cols).unwrap_err().to_string();
                assert!(e.contains(&disagrees(table, "principal_id")), "{table} {verb} {id}: {e}");
            }
        }
        assert_eq!(rows(&conn, table), before, "{table}");
    }
    assert_eq!(invariant(&conn), Vec::<String>::new());
}

/// A rowid change keeps the row's organization and pair, so the invariant
/// holds. `UPDATE OR REPLACE` onto another organization's rowid used to delete
/// that row (the UPDATE form of the REPLACE hole); the tenant update guard
/// (`<table>_org_no_move_update`, hub #2871) now refuses it before conflict
/// resolution, and a plain `UPDATE` onto that rowid fails on the same guard
/// rather than on the rowid's uniqueness. Both rows survive.
#[test]
fn a_rowid_change_keeps_the_pair_and_an_update_onto_another_organizations_rowid_is_refused() {
    let (_dir, conn) = bound_store();
    for table in TABLES {
        let (a, b) = (rowid(&conn, table, ORG_A.id), rowid(&conn, table, ORG_B.id));
        conn.execute(&format!("UPDATE {table} SET rowid = 9000 + rowid WHERE rowid = {a}"), []).unwrap();
        assert_eq!(invariant(&conn), Vec::<String>::new(), "{table}");
        let before = rows(&conn, table);
        refused(&conn, &format!("UPDATE {table} SET rowid = {b} WHERE rowid = 9000 + {a}"), MOVED);
        refused(&conn, &format!("UPDATE OR REPLACE {table} SET rowid = {b} WHERE rowid = 9000 + {a}"), MOVED);
        assert_eq!(rows(&conn, table), before, "{table}: org-b's row survives (#2871)");
        assert_eq!(invariant(&conn), Vec::<String>::new(), "{table}");
    }
}

/// A relabel with the id set is refused unless the id moves with it, for
/// every pair, including `added_by` (a role re-grant writes a new actor: I7a
/// must pass the new actor's pair in the same `UPDATE`).
#[test]
fn a_relabel_with_the_id_set_is_refused() {
    let (_dir, conn) = bound_store();
    for (table, label, kind, id) in pairs() {
        for other in [ORG_A.sibling, ORG_B.agent, "operator"] {
            refused(
                &conn,
                &format!("UPDATE {table} SET {label} = '{other}' WHERE org_id = '{}'", ORG_A.id),
                &disagrees(table, id),
            );
        }
        conn.execute(
            &format!(
                "UPDATE {table} SET {label} = '{}', {id} = '{}' WHERE org_id = '{}'",
                ORG_A.sibling, ORG_A.sibling_id, ORG_A.id
            ),
            [],
        )
        .unwrap();
        // A person's label with the pair cleared in the same write.
        conn.execute(
            &format!(
                "UPDATE {table} SET {label} = 'operator', {kind} = NULL, {id} = NULL WHERE org_id = '{}'",
                ORG_A.id
            ),
            [],
        )
        .unwrap();
    }
    assert_eq!(invariant(&conn), Vec::<String>::new());
}

/// A half-set pair, another organization's id and an id nobody holds are
/// refused on insert and on update, with the same message.
#[test]
fn a_half_pair_another_organizations_id_and_an_unheld_id_are_refused() {
    let (_dir, conn) = bound_store();
    for (table, label, kind, id) in pairs() {
        let why = disagrees(table, id);
        let extra = extra(table, ORG_A.id);
        let extra = if extra.is_empty() { extra } else { format!(", {extra}") };
        // `label` and `added_by` both need a value; the one under test names ref-a2.
        let base = |set: &str| {
            let cols = if label == "label" {
                format!("org_id = '{}', label = '{}'{extra}", ORG_A.id, ORG_A.sibling)
            } else {
                format!(
                    "org_id = '{}', label = 'fresh-row'{}",
                    ORG_A.id,
                    extra.replace("'operator'", &format!("'{}'", ORG_A.sibling))
                )
            };
            format!("{cols}, {set}")
        };
        for set in [
            format!("{kind} = 'agent'"),
            format!("{id} = '{}'", ORG_A.sibling_id),
            format!("{kind} = 'agent', {id} = '{}'", ORG_B.sibling_id),
            format!("{kind} = 'agent', {id} = '{NOBODY}'"),
            format!("{kind} = 'user', {id} = 'u-1'"),
        ] {
            let e = insert(&conn, "INSERT", table, &base(&set)).unwrap_err().to_string();
            assert!(e.contains(&why), "{table} {set}: {e}");
        }
        for set in [
            format!("{kind} = NULL"),
            format!("{id} = NULL"),
            format!("{id} = '{}'", ORG_B.agent_id),
            format!("{id} = '{NOBODY}'"),
        ] {
            refused(&conn, &format!("UPDATE {table} SET {set} WHERE org_id = '{}'", ORG_A.id), &why);
        }
    }
    assert_eq!(invariant(&conn), Vec::<String>::new());
}

/// The checks above bite: with one `_org_parent` trigger dropped, the REPLACE
/// that keeps another organization's id goes through and the invariant query
/// names the row.
#[test]
fn the_invariant_query_sees_a_disagreeing_pair_once_its_check_is_gone() {
    let (_dir, conn) = bound_store();
    conn.execute_batch("DROP TRIGGER org_seats_principal_id_org_parent;").unwrap();
    let cols = format!(
        "org_id = '{}', label = '{}', principal_kind = 'agent', principal_id = '{}', {}",
        ORG_B.id,
        ORG_B.agent,
        ORG_A.agent_id,
        extra("org_seats", ORG_B.id)
    );
    insert(&conn, "INSERT OR REPLACE", "org_seats", &cols).unwrap();
    assert_eq!(invariant(&conn), [format!("org_seats.principal_id {}:{}", ORG_B.id, ORG_B.agent)]);
}

/// The node the default organization's agent shares its label with.
const TWIN_NODE_ID: &str = "0190a5b2-0000-7000-8000-00000000c1af";

/// Give `ORG_A.agent`'s label to a node of the same organization as well
/// (`principal_names` is unique per kind, so both hold it).
fn add_twin_node(conn: &Connection) {
    legacy_identity::insert(
        conn,
        "nodes",
        &[
            ("node", rusqlite::types::Value::Text(ORG_A.agent.into())),
            ("agent", rusqlite::types::Value::Text(ORG_A.agent.into())),
            ("registered_at", rusqlite::types::Value::Text("2026-01-01T00:00:00+00:00".into())),
            ("updated_at", rusqlite::types::Value::Text("2026-01-01T00:00:00+00:00".into())),
            ("org_id", rusqlite::types::Value::Text(ORG_A.id.into())),
            ("node_id", rusqlite::types::Value::Text(TWIN_NODE_ID.into())),
        ],
    )
    .unwrap();
}

/// S1 of the I5d review: on a label that names an agent and a node of the
/// same organization, a node pair is refused on every registry pair (an
/// `org_admin` grant, a seat, a service identity and who added a grant), by
/// `UPDATE` and by `INSERT OR REPLACE` onto the row's own key, and so is a
/// `user` pair. The agent's own pair is accepted, and nothing changes.
#[test]
fn a_node_or_user_pair_is_refused_on_every_registry_pair() {
    let (_dir, conn) = bound_store();
    add_twin_node(&conn);
    let a = ORG_A.id;
    conn.execute(&format!("UPDATE org_role_grants SET role = 'org_admin' WHERE org_id = '{a}'"), []).unwrap();
    let bad = [("'node'", format!("'{TWIN_NODE_ID}'")), ("'user'", "'u-1'".to_string())];
    let agent = ("'agent'", format!("'{}'", ORG_A.agent_id));
    // One whole row of `table` on the default agent's own key, its principal
    // pair and (for a grant) its added_by pair as given.
    let row = |table: &str, principal: (&str, &str), by: (&str, &str)| {
        let mut cols = format!(
            "org_id = '{a}', label = '{}', principal_kind = {}, principal_id = {}",
            ORG_A.agent, principal.0, principal.1
        );
        match table {
            "org_role_grants" => cols.push_str(&format!(
                ", role = 'org_admin', added_by = '{}', added_at = 'now', added_by_kind = {}, added_by_id = {}",
                ORG_A.agent, by.0, by.1
            )),
            "org_seats" => cols.push_str(&format!(", {}", extra(table, a))),
            _ => {}
        }
        cols
    };
    for (table, _label, kind, id) in pairs() {
        let before = rows(&conn, table);
        let why = disagrees(table, id);
        for (k, v) in &bad {
            refused(
                &conn,
                &format!("UPDATE {table} SET {kind} = {k}, {id} = {v} WHERE org_id = '{a}'"),
                &why,
            );
            let cols = if id == "added_by_id" {
                row(table, (agent.0, &agent.1), (k, v))
            } else {
                row(table, (k, v), (agent.0, &agent.1))
            };
            for verb in ["INSERT OR REPLACE", "REPLACE"] {
                let e = insert(&conn, verb, table, &cols).unwrap_err().to_string();
                assert!(e.contains(&why), "{table}.{id} {verb} {k}: {e}");
            }
        }
        assert_eq!(rows(&conn, table), before, "{table}");
        // The control: the agent's own pair, re-written, is accepted.
        conn.execute(
            &format!("UPDATE {table} SET {kind} = 'agent', {id} = '{}' WHERE org_id = '{a}'", ORG_A.agent_id),
            [],
        )
        .unwrap();
        insert(&conn, "INSERT OR REPLACE", table, &row(table, (agent.0, &agent.1), (agent.0, &agent.1)))
            .unwrap();
        let pair: String = conn
            .query_row(&format!("SELECT {kind} || ':' || {id} FROM {table} WHERE org_id = '{a}'"), [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(pair, format!("agent:{}", ORG_A.agent_id), "{table}.{id}");
    }
    assert_eq!(invariant(&conn), Vec::<String>::new());
}

/// The invariant query itself names a node pair: with one check dropped, the
/// node pair on the shared label goes through and is reported.
#[test]
fn the_invariant_query_sees_a_node_pair_once_its_check_is_gone() {
    let (_dir, conn) = bound_store();
    add_twin_node(&conn);
    conn.execute_batch("DROP TRIGGER org_service_identities_principal_id_org_parent_update;").unwrap();
    conn.execute(
        &format!(
            "UPDATE org_service_identities SET principal_kind = 'node', principal_id = '{TWIN_NODE_ID}' WHERE org_id = '{}'",
            ORG_A.id
        ),
        [],
    )
    .unwrap();
    assert_eq!(
        invariant(&conn),
        [format!("org_service_identities.principal_id {}:{}", ORG_A.id, ORG_A.agent)]
    );
}

// --- through the tools ---------------------------------------------------------------------------

fn human(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

/// Slice I7d: the registry tools bind a seat to the agent that holds its
/// label in the caller's organization, and leave a configured person's role
/// grant unbound although the person has an `agents` row (as a person who
/// heartbeats has), a seat for a label no agent holds unbound, and a service
/// identity unbound. The read reply carries no id.
#[tokio::test]
async fn the_registry_tools_bind_an_agents_seat_never_a_persons_grant_and_reply_without_ids() {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.human_identities = vec!["operator".into(), "lead".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();
    hub.db()
        .write(|tx| {
            for (label, id) in [
                ("operator", "0190a5b2-0000-7000-8000-00000000d001"),
                ("builder-1", "0190a5b2-0000-7000-8000-00000000d002"),
                ("bridge-1", "0190a5b2-0000-7000-8000-00000000d003"),
            ] {
                tx.execute(
                    "INSERT INTO agents (label, org_id, kind, created_at, updated_at, agent_id) \
                     VALUES (?1, 'default', 'agent', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', ?2)",
                    [label, id],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let who = human("operator");
    reg.call(
        &hub,
        &who,
        "org_office_register",
        json!({ "slug": "platform", "name": "Platform", "profiles": ["developer"] }),
    )
    .await
    .unwrap();
    let grant = json!({ "label": "operator", "role": "org_owner" });
    let UaError::ApprovalRequired { approval_id, .. } =
        reg.call(&hub, &who, "org_role_register", grant.clone()).await.unwrap_err()
    else {
        panic!("a role grant is always gated");
    };
    reg.call(&hub, &human("lead"), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    reg.call(&hub, &who, "org_role_register", grant).await.unwrap();
    reg.call(
        &hub,
        &who,
        "org_seat_register",
        json!({ "label": "builder-1", "office": "platform", "profile": "developer" }),
    )
    .await
    .unwrap();
    reg.call(
        &hub,
        &who,
        "org_seat_register",
        json!({ "label": "future-1", "office": "platform", "profile": "developer" }),
    )
    .await
    .unwrap();
    reg.call(&hub, &who, "org_service_register", json!({ "label": "bridge-1" })).await.unwrap();

    let pairs: Vec<String> = hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT 'role ' || label || ' ' || COALESCE(principal_kind || ':' || principal_id, 'unbound')
                        || ' by ' || COALESCE(added_by_kind || ':' || added_by_id, 'unbound') FROM org_role_grants
                 UNION ALL SELECT 'seat ' || label || ' ' || COALESCE(principal_kind || ':' || principal_id, 'unbound')
                 FROM org_seats
                 UNION ALL SELECT 'service ' || label || ' ' || COALESCE(principal_kind || ':' || principal_id, 'unbound')
                 FROM org_service_identities ORDER BY 1",
            )?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .unwrap();
    assert_eq!(
        pairs,
        [
            "role operator unbound by unbound",
            "seat builder-1 agent:0190a5b2-0000-7000-8000-00000000d002",
            "seat future-1 unbound",
            "service bridge-1 unbound",
        ],
        "a person's grant, a label no agent holds and a service identity stay unbound"
    );
    let rows: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT (SELECT COUNT(*) FROM org_role_grants) + (SELECT COUNT(*) FROM org_seats)
                      + (SELECT COUNT(*) FROM org_service_identities)",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(rows, 4);

    let view = reg.call(&hub, &who, "org_registry_read", json!({})).await.unwrap();
    let keys = |v: &serde_json::Value| -> Vec<String> {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(keys(&view["roles"][0]), ["added_at", "added_by", "label", "role"]);
    assert_eq!(keys(&view["seats"][0]), ["agent_kind", "created_at", "label", "office", "profile"]);
    assert_eq!(view["service_identities"], json!(["bridge-1"]));
}
