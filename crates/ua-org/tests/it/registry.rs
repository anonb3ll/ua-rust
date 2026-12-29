//! The registry against a real database: offices, roles, seats, service
//! identities, the ledger event and the case-insensitive label key.

use rusqlite::OptionalExtension;
use serde_json::Value;
use ua_org::{
    DEFAULT_ORG_ID, ISSUE_ACTIVE_WITHOUT_OFFICE, RegisterOffice, RegisterRole, RegisterSeat, RegisterService,
    register_office, register_role, register_seat, register_service,
};
use ua_store::{Db, Part};

/// The role grant's writer-passed `added_by` pair and the subject pairs of
/// grants and seats. In the hub they come from `identity.v1.org.registry`
/// (slice I5d), which needs the principal tables of `ua-tools`; here the
/// columns alone stand in for it, since the writers name them (slices I7a,
/// I7d). The pairs' checks are tested where the part is (`ua-store`,
/// `org_registry_tenant.rs`).
const PAIR_COLUMNS: ua_store::SchemaPart = ua_store::SchemaPart {
    name: "test.registry.added_by_pair",
    sql: "ALTER TABLE org_role_grants ADD COLUMN added_by_kind TEXT;
          ALTER TABLE org_role_grants ADD COLUMN added_by_id TEXT;
          ALTER TABLE org_role_grants ADD COLUMN principal_kind TEXT;
          ALTER TABLE org_role_grants ADD COLUMN principal_id TEXT;
          ALTER TABLE org_seats ADD COLUMN principal_kind TEXT;
          ALTER TABLE org_seats ADD COLUMN principal_id TEXT;",
};

fn db() -> Db {
    Db::open_in_memory(&[
        Part::from(ua_store::ledger::SCHEMA),
        Part::from(ua_store::ledger::META_SCHEMA),
        Part::from(ua_store::org::STORE_PART),
        Part::from(ua_org::SCHEMA),
        Part::from(ua_org::ORG_APPROVAL_ROLES_PART),
        Part::from(ua_org::ORG_KG_EXTRACTION_PART),
        Part::from(ua_org::ORG_STEERING_PART),
        Part::from(ua_org::ORG_STEERING_HALT_PART),
        Part::from(ua_org::ORG_APPROVAL_REUSABLE_PASSES_PART),
        Part::from(PAIR_COLUMNS),
    ])
    .unwrap()
}

fn office(slug: &str, profiles: &[&str]) -> RegisterOffice {
    RegisterOffice {
        slug: slug.into(),
        name: slug.into(),
        profiles: profiles.iter().map(|p| (*p).to_string()).collect(),
    }
}

fn role(label: &str, role: &str) -> RegisterRole {
    RegisterRole { label: label.into(), role: role.into() }
}

fn seat(label: &str, office: &str, profile: &str, kind: Option<&str>) -> RegisterSeat {
    RegisterSeat {
        label: label.into(),
        office: office.into(),
        profile: profile.into(),
        agent_kind: kind.map(str::to_string),
    }
}

fn service(label: &str) -> RegisterService {
    RegisterService { label: label.into() }
}

fn events(db: &Db) -> Vec<Value> {
    db.read(|c| {
        let mut stmt =
            c.prepare("SELECT payload FROM event_log WHERE channel = 'agent.org.registry' ORDER BY seq")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?).unwrap());
        }
        Ok(out)
    })
    .unwrap()
}

#[test]
fn register_office_role_seat_and_service() {
    let db = db();
    db.write(|tx| {
        let created =
            register_office(tx, DEFAULT_ORG_ID, office("platform", &["developer", "cto"]), "operator")?;
        assert!(created.changed);
        assert_eq!(created.value.profiles, ["developer", "lead"]);
        assert_eq!(created.value.slug, "platform");

        let again = register_office(tx, DEFAULT_ORG_ID, office("platform", &["developer"]), "operator");
        assert_eq!(again.unwrap_err().code(), "conflict");

        let bad = register_office(tx, DEFAULT_ORG_ID, office("invalid/office", &["developer"]), "operator");
        assert_eq!(bad.unwrap_err().code(), "invalid_argument");

        let granted = register_role(tx, DEFAULT_ORG_ID, role("operator", "org_owner"), "operator")?;
        assert!(granted.changed);
        assert_eq!(granted.value.role, "org_owner");
        let same = register_role(tx, DEFAULT_ORG_ID, role("Operator", "org_owner"), "operator")?;
        assert!(!same.changed);
        assert_eq!(same.value.label, "operator");

        let seated = register_seat(
            tx,
            DEFAULT_ORG_ID,
            seat("builder-1", "Platform", "lead", Some("cloud")),
            "operator",
        )?;
        assert!(seated.changed);
        assert_eq!(seated.value.office, "platform");
        assert_eq!(seated.value.profile, "lead");
        assert_eq!(seated.value.agent_kind, "cloud");

        let moved =
            register_seat(tx, DEFAULT_ORG_ID, seat("Builder-1", "platform", "developer", None), "operator")?;
        assert!(moved.changed);
        assert_eq!(moved.value.label, "builder-1");
        assert_eq!(moved.value.profile, "developer");
        assert_eq!(moved.value.agent_kind, "local");

        let declared = register_service(tx, DEFAULT_ORG_ID, service(" bridge-sender "), "operator")?;
        assert!(declared.changed);
        assert_eq!(declared.value, "bridge-sender");
        let service_again = register_service(tx, DEFAULT_ORG_ID, service("Bridge-Sender"), "operator")?;
        assert!(!service_again.changed);

        let registry = ua_org::load(
            tx,
            DEFAULT_ORG_ID,
            None,
            &[("builder-1".into(), None), ("stray-agent".into(), None)],
        )?;
        assert_eq!(registry.offices.len(), 1);
        assert_eq!(registry.roles.len(), 1);
        assert_eq!(registry.seats.len(), 1);
        assert_eq!(registry.service_identities, ["bridge-sender"]);
        assert_eq!(registry.findings.len(), 1);
        assert_eq!(registry.findings[0].issue, ISSUE_ACTIVE_WITHOUT_OFFICE);
        assert_eq!(registry.findings[0].identity, "stray-agent");
        assert!(!ua_org::health(&registry).live);
        Ok(())
    })
    .unwrap();

    let kinds: Vec<String> =
        events(&db).into_iter().map(|e| e["kind"].as_str().unwrap().to_string()).collect();
    assert_eq!(
        kinds,
        ["office.registered", "role.registered", "seat.registered", "seat.updated", "service.registered",]
    );
}

#[test]
fn a_seat_profile_must_belong_to_its_office() {
    let db = db();
    let err = db
        .write(|tx| {
            register_office(tx, DEFAULT_ORG_ID, office("platform", &["developer"]), "operator")?;
            register_seat(tx, DEFAULT_ORG_ID, seat("builder-1", "platform", "reviewer", None), "operator")?;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
    assert!(err.to_string().contains("not in office"));
}

#[test]
fn the_last_owner_cannot_be_demoted_and_labels_do_not_overlap() {
    let db = db();
    db.write(|tx| {
        register_role(tx, DEFAULT_ORG_ID, role("operator", "org_owner"), "operator")?;
        register_role(tx, DEFAULT_ORG_ID, role("admin-1", "org_admin"), "operator")?;
        let err = register_role(tx, DEFAULT_ORG_ID, role("operator", "member"), "admin-1").unwrap_err();
        assert_eq!(err.code(), "conflict");
        register_role(tx, DEFAULT_ORG_ID, role("admin-1", "org_owner"), "operator")?;
        register_role(tx, DEFAULT_ORG_ID, role("operator", "member"), "admin-1")?;

        register_office(tx, DEFAULT_ORG_ID, office("platform", &["developer"]), "operator")?;
        register_seat(tx, DEFAULT_ORG_ID, seat("builder-1", "platform", "developer", None), "operator")?;
        let err = register_role(tx, DEFAULT_ORG_ID, role("builder-1", "member"), "operator").unwrap_err();
        assert_eq!(err.code(), "conflict");
        let err = register_service(tx, DEFAULT_ORG_ID, service("builder-1"), "operator").unwrap_err();
        assert_eq!(err.code(), "conflict");
        let err =
            register_seat(tx, DEFAULT_ORG_ID, seat("operator", "platform", "developer", None), "operator")
                .unwrap_err();
        assert_eq!(err.code(), "conflict");
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_session_credential_profile_cannot_be_an_office_profile() {
    let db = db();
    for reserved in ["acp-session", "operator"] {
        let err = db
            .write(|tx| register_office(tx, DEFAULT_ORG_ID, office("platform", &[reserved]), "operator"))
            .unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "office must reject {reserved}");
    }
}

#[test]
fn organizations_are_not_deleted_and_the_default_org_allows_every_profile() {
    let db = db();
    let err = db.write(|tx| Ok(tx.execute("DELETE FROM orgs", [])?)).unwrap_err();
    assert!(err.to_string().contains("never deleted"), "{err}");
    let allowed: Vec<String> = db
        .read(|c| {
            let raw: String =
                c.query_row("SELECT allowed_profiles FROM orgs WHERE id = 'default'", [], |r| r.get(0))?;
            Ok(serde_json::from_str(&raw).unwrap())
        })
        .unwrap();
    assert!(allowed.iter().any(|p| p == "coordinator"));
    assert!(allowed.iter().any(|p| p == "operator"));
    assert_eq!(allowed.len(), 10);
}

#[test]
fn role_labels_collide_case_insensitively() {
    let db = db();
    db.write(|tx| {
        register_role(tx, DEFAULT_ORG_ID, role("operator", "member"), "operator")?;
        Ok(())
    })
    .unwrap();
    let collided: Option<i64> = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT 1 FROM org_role_grants WHERE label = 'OPERATOR' COLLATE NOCASE",
                [],
                |r| r.get(0),
            )
            .optional()?)
        })
        .unwrap();
    assert!(collided.is_some());
    let err = db
        .write(|tx| {
            tx.execute(
                "INSERT INTO org_role_grants (org_id, label, role, added_by, added_at) \
                 VALUES ('default', 'OPERATOR', 'auditor', 'operator', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(err.code(), "conflict");
}

#[test]
fn update_settings_scopes_changes_and_ledger_events_to_the_target_org() {
    use ua_org::{UpdateOrgSettings, update_settings};

    let db = db();
    db.write(|tx| {
        tx.execute(
            "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
             VALUES ('org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
            [],
        )?;
        Ok(())
    })
    .unwrap();

    // Flip `org-b` on: `org-b` updates, `default` stays off, ledger records `org-b` only
    // in `org-b`'s own ledger (leaving `default`'s ledger untouched).
    let enabled = db
        .write(|tx| {
            update_settings(
                tx,
                "org-b",
                UpdateOrgSettings {
                    allow_remote_embedder: Some(true),
                    approval_roles: None,
                    ..Default::default()
                },
                "op-b",
            )
        })
        .unwrap();
    assert!(enabled.changed);
    assert!(enabled.value.allow_remote_embedder);

    let (def_flag, b_flag, def_events, events): (i64, i64, i64, Vec<(String, String, String)>) = db
        .read(|c| {
            let def: i64 =
                c.query_row("SELECT allow_remote_embedder FROM orgs WHERE id = 'default'", [], |r| r.get(0))?;
            let b: i64 =
                c.query_row("SELECT allow_remote_embedder FROM orgs WHERE id = 'org-b'", [], |r| r.get(0))?;
            let def_ev: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE org_id = 'default' AND channel = 'agent.org.settings'",
                [],
                |r| r.get(0),
            )?;
            let mut stmt = c.prepare(
                "SELECT org_id, payload, originator FROM event_log WHERE channel = 'agent.org.settings' ORDER BY seq",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?;
            Ok((def, b, def_ev, rows.collect::<Result<Vec<_>, _>>()?))
        })
        .unwrap();
    assert_eq!(def_flag, 0, "default org flag must stay untouched when org-b updates");
    assert_eq!(b_flag, 1, "org-b flag must be enabled");
    assert_eq!(def_events, 0, "default org ledger must stay untouched when org-b updates");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, "org-b");
    let ev: serde_json::Value = serde_json::from_str(&events[0].1).unwrap();
    assert_eq!(ev["org_id"], "org-b");
    assert_eq!(ev["allow_remote_embedder"]["old"], false);
    assert_eq!(ev["allow_remote_embedder"]["new"], true);
    assert_eq!(events[0].2, "op-b");

    // Flip `org-b` back off: `org-b` returns to 0, `default` remains 0.
    let disabled = db
        .write(|tx| {
            update_settings(
                tx,
                "org-b",
                UpdateOrgSettings {
                    allow_remote_embedder: Some(false),
                    approval_roles: None,
                    ..Default::default()
                },
                "op-b",
            )
        })
        .unwrap();
    assert!(disabled.changed);
    assert!(!disabled.value.allow_remote_embedder);
    let (def_after, b_after, def_ev_after): (i64, i64, i64) = db
        .read(|c| {
            let def: i64 =
                c.query_row("SELECT allow_remote_embedder FROM orgs WHERE id = 'default'", [], |r| r.get(0))?;
            let b: i64 =
                c.query_row("SELECT allow_remote_embedder FROM orgs WHERE id = 'org-b'", [], |r| r.get(0))?;
            let def_ev: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE org_id = 'default' AND channel = 'agent.org.settings'",
                [],
                |r| r.get(0),
            )?;
            Ok((def, b, def_ev))
        })
        .unwrap();
    assert_eq!((def_after, b_after, def_ev_after), (0, 0, 0));
}

#[test]
fn non_default_org_registry_audit_events_land_in_that_orgs_ledger_only() {
    let db = db();
    db.write(|tx| {
        tx.execute(
            "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
             VALUES ('org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
            [],
        )?;
        register_office(tx, "org-b", office("platform", &["developer"]), "b-owner")?;
        register_role(tx, "org-b", role("b-owner", "org_owner"), "b-owner")?;
        register_seat(tx, "org-b", seat("agent-b", "platform", "developer", None), "b-owner")?;
        register_service(tx, "org-b", service("bridge-b"), "b-owner")?;
        Ok(())
    })
    .unwrap();

    let (default_count, org_b_rows): (i64, Vec<(String, String, String)>) = db
        .read(|c| {
            let def: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE org_id = 'default' AND channel = 'agent.org.registry'",
                [],
                |r| r.get(0),
            )?;
            let mut stmt = c.prepare(
                "SELECT org_id, originator, payload FROM event_log WHERE channel = 'agent.org.registry' ORDER BY seq",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok((def, rows))
        })
        .unwrap();
    assert_eq!(default_count, 0, "default org ledger must have zero rows from org-b registry writes");
    assert_eq!(org_b_rows.len(), 4);
    for (org_id, originator, raw) in &org_b_rows {
        assert_eq!(org_id, "org-b");
        assert_eq!(originator, "b-owner");
        let ev: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(ev["org_id"], "org-b");
    }
    let office_ev: Value = serde_json::from_str(&org_b_rows[0].2).unwrap();
    assert_eq!(office_ev["slug"], "platform");
    assert_eq!(office_ev["name"], "platform");
}

/// Slice I7d: a grant and a seat are bound to the holder the writer passes.
/// Registering the same role or seat again for the same holder changes
/// nothing; for another holder (the label's next agent, after a forget) it
/// rebinds the row and is a change. The reads then give the row to its
/// holder's id only, and an unbound row to its label.
#[test]
fn a_grant_or_seat_is_bound_to_its_holder_and_rebinding_it_is_a_change() {
    use ua_org::{office_for_identity, register_role_by, register_seat_by, role_for_identity};

    let db = db();
    let bound = |db: &Db, table: &str| -> Option<String> {
        let sql =
            format!("SELECT principal_kind || ':' || principal_id FROM {table} WHERE label = 'agent-1'");
        db.read(move |c| Ok(c.query_row(&sql, [], |r| r.get::<_, Option<String>>(0))?)).unwrap()
    };
    let (x, y) = (Some("id-x"), Some("id-y"));
    db.write(|tx| {
        register_office(tx, DEFAULT_ORG_ID, office("platform", &["developer"]), "operator")?;
        assert!(
            register_role_by(tx, DEFAULT_ORG_ID, role("agent-1", "member"), x, "operator", (None, None))?
                .changed
        );
        assert!(
            register_seat_by(
                tx,
                DEFAULT_ORG_ID,
                seat("agent-2", "platform", "developer", None),
                x,
                "operator"
            )?
            .changed
        );
        // A person's grant is written unbound.
        register_role(tx, DEFAULT_ORG_ID, role("operator", "org_owner"), "operator")?;
        Ok(())
    })
    .unwrap();
    assert_eq!(bound(&db, "org_role_grants").as_deref(), Some("agent:id-x"));

    db.write(|tx| {
        let same =
            register_role_by(tx, DEFAULT_ORG_ID, role("Agent-1", "member"), x, "operator", (None, None))?;
        assert!(!same.changed, "the same role for the same holder");
        let registry = ua_org::load(tx, DEFAULT_ORG_ID, None, &[])?;
        assert_eq!(role_for_identity(&registry, "agent-1", x), Some("member"));
        assert_eq!(role_for_identity(&registry, "agent-1", y), None, "not the label's next holder's");
        assert_eq!(role_for_identity(&registry, "agent-1", None), None, "not an identity without an id");
        assert_eq!(role_for_identity(&registry, "operator", None), Some("org_owner"), "unbound, by label");
        assert_eq!(office_for_identity(&registry, "agent-2", x).as_deref(), Some("platform"));
        assert_eq!(office_for_identity(&registry, "agent-2", y), None);

        // Granted again to the label's next holder: rebound, a change.
        let rebound =
            register_role_by(tx, DEFAULT_ORG_ID, role("agent-1", "member"), y, "operator", (None, None))?;
        assert!(rebound.changed);
        let reseated = register_seat_by(
            tx,
            DEFAULT_ORG_ID,
            seat("agent-2", "platform", "developer", None),
            y,
            "operator",
        )?;
        assert!(reseated.changed);
        let registry = ua_org::load(tx, DEFAULT_ORG_ID, None, &[("agent-2".into(), y.map(str::to_string))])?;
        assert_eq!(role_for_identity(&registry, "agent-1", y), Some("member"));
        assert_eq!(role_for_identity(&registry, "agent-1", x), None);
        assert_eq!(office_for_identity(&registry, "agent-2", y).as_deref(), Some("platform"));
        assert!(registry.findings.is_empty(), "{:?}", registry.findings);
        // The reply keeps its width: no id.
        let reply = serde_json::to_value(&registry).unwrap();
        assert!(reply["roles"][0].get("principal_id").is_none(), "{reply}");
        assert!(reply["seats"][0].get("principal_id").is_none(), "{reply}");
        Ok(())
    })
    .unwrap();
    assert_eq!(bound(&db, "org_role_grants").as_deref(), Some("agent:id-y"));
    let events = events(&db);
    let kinds: Vec<&str> = events.iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        [
            "office.registered",
            "role.registered",
            "seat.registered",
            "role.registered",
            "role.updated",
            "seat.updated"
        ]
    );
    // A rebind names the principal the row moved from and the one it moved
    // to, so a grant or seat changing hands leaves its trace in the ledger.
    for e in &events[4..] {
        assert_eq!(e["previous_principal_id"], "id-x", "{e}");
        assert_eq!(e["principal_id"], "id-y", "{e}");
    }
}

#[test]
fn register_seat_prefers_office_slug_over_another_offices_display_name() {
    let db = db();
    db.write(|tx| {
        // First office has slug "alpha" and display name "platform".
        // Second office has slug "platform" and display name "Beta".
        register_office(
            tx,
            DEFAULT_ORG_ID,
            RegisterOffice {
                slug: "alpha".into(),
                name: "Platform".into(),
                profiles: vec!["developer".into()],
            },
            "operator",
        )?;
        register_office(
            tx,
            DEFAULT_ORG_ID,
            RegisterOffice {
                slug: "platform".into(),
                name: "Beta".into(),
                profiles: vec!["reviewer".into()],
            },
            "operator",
        )?;
        let seated =
            register_seat(tx, DEFAULT_ORG_ID, seat("reviewer-1", "platform", "reviewer", None), "operator")?;
        assert_eq!(seated.value.office, "platform");
        Ok(())
    })
    .unwrap();
}
