//! Integration tests for `#3458`: active-holder decider validation across
//! `org_create`, `org_settings_update`, `profile_definition_put`,
//! `profile_definition_rollback`, and narrow hub-owner recovery via
//! `org_approver_recover`.

use rusqlite::params;
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError};
use ua_tools::{Hub, Registry, builtin_registry};

fn test_hub() -> (Hub, Registry) {
    let cfg = Config { human_identities: vec!["hub-owner".into()], ..Config::default() };
    let hub = Hub::in_memory(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    (hub, builtin_registry())
}

fn hub_owner(hub: &Hub) -> Caller {
    let uid = hub
        .db()
        .read(|c| {
            Ok(ua_store::people::membership_by_name(c, DEFAULT_ORG, "hub-owner")?
                .expect("bootstrap hub-owner")
                .user_id)
        })
        .unwrap();
    Caller {
        label: "hub-owner".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("sess-hub-owner".into()),
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(uid),
        oauth: None,
    }
}

fn person_caller(hub: &Hub, org_id: &str, label: &str, user_id: &str) -> Caller {
    let profile = ua_tools::people::resolve_person_profile_for(hub, org_id, user_id);
    Caller {
        label: label.into(),
        kind: ActorKind::Person,
        profile,
        enforce_profile: true,
        session_key: Some(format!("sess-{org_id}-{label}")),
        transport: Transport::Ui,
        org_id: org_id.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user_id.into()),
        oauth: None,
    }
}

fn seed_org(
    hub: &Hub,
    org_id: &str,
    allowed_profiles: &[&str],
    approval_roles: &[&str],
    members: &[(&str, &str, &str, &str)], // (user_id, name, role, user_status)
) {
    let now = ua_core::time::now();
    let allowed_json = serde_json::to_string(allowed_profiles).unwrap();
    let roles_json = serde_json::to_string(approval_roles).unwrap();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, approval_roles, created_at) \
                 VALUES (?1, ?1, ?2, 'active', ?3, ?4, ?5)",
                params![org_id, format!("Org {org_id}"), allowed_json, roles_json, now],
            )?;
            for (uid, name, role, status) in members {
                tx.execute(
                    "INSERT OR IGNORE INTO users (id, status, created_at) VALUES (?1, ?2, ?3)",
                    params![uid, status, now],
                )?;
                tx.execute(
                    "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                     VALUES (?1, ?2, ?3, ?4, 'hub-owner', ?5)",
                    params![org_id, uid, name, role, now],
                )?;
            }
            Ok(())
        })
        .unwrap();
}

async fn approve_and_retry(
    hub: &Hub,
    reg: &Registry,
    requester: &Caller,
    approver: &Caller,
    tool: &str,
    args: Value,
) -> Value {
    let parked = reg.call(hub, requester, tool, args.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else {
        panic!("expected ApprovalRequired for {tool}, got {parked:?}");
    };
    reg.call(hub, approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    reg.call(hub, requester, tool, args).await.unwrap()
}

fn reason(err: &UaError) -> String {
    err.reason_code().map(str::to_string).unwrap_or_else(|| err.code().to_string())
}

fn pending_approval_count(hub: &Hub) -> i64 {
    hub.db()
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM approvals WHERE status = 'pending'", [], |r| r.get(0))?)
        })
        .unwrap()
}

#[tokio::test]
async fn org_create_refuses_allowed_profiles_without_a_decider_and_accepts_decidable_lists() {
    let (hub, reg) = test_hub();
    hub.db().write(|tx| Ok(ua_store::identity::mark_rehearsal(tx)?)).unwrap();
    let ho = hub_owner(&hub);
    let op_id = ho.principal_id.clone().unwrap();

    // Missing deciding profile: refused `no_approver` with nothing written.
    let err = reg
        .call(
            &hub,
            &ho,
            "org_create",
            json!({
                "slug": "locked-out",
                "display_name": "Locked Out",
                "owner_user_id": op_id,
                "owner_name": "owner-a",
                "allowed_profiles": ["developer", "lead"],
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&err), "no_approver", "{err:?}");
    let org_exists: i64 = hub
        .db()
        .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM orgs WHERE slug = 'locked-out'", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(org_exists, 0, "failed org_create must write no org row");

    // Default (`None`), `["approver", "developer"]`, and `["coordinator", "developer"]` all succeed.
    for (slug, profiles) in [
        ("ok-default", Value::Null),
        ("ok-approver", json!(["approver", "developer"])),
        ("ok-coordinator", json!(["coordinator", "developer"])),
    ] {
        let mut args = json!({
            "slug": slug,
            "display_name": slug,
            "owner_user_id": op_id,
            "owner_name": "owner-ok",
        });
        if !profiles.is_null() {
            args["allowed_profiles"] = profiles;
        }
        let created = reg.call(&hub, &ho, "org_create", args).await.unwrap();
        assert!(created["org_id"].as_str().unwrap().starts_with("org-"), "{created}");
    }
}

#[tokio::test]
async fn require_a_decider_counts_active_holders_not_empty_roles() {
    let (hub, reg) = test_hub();
    // `org-holders` allows `coordinator`, so an `org_admin` WOULD get `Coordinator`
    // if one existed — but there is NO active `org_admin` (only a suspended one).
    seed_org(
        &hub,
        "org-holders",
        &["coordinator", "approver", "developer"],
        &["org_owner"],
        &[
            ("u-owner", "owner-1", "org_owner", "active"),
            ("u-admin-susp", "admin-susp", "org_admin", "suspended"),
        ],
    );
    let owner = person_caller(&hub, "org-holders", "owner-1", "u-owner");

    // Switching `approval_roles` to `["org_admin"]` with zero active admins is refused `no_approver`.
    let parked = reg
        .call(&hub, &owner, "org_settings_update", json!({ "approval_roles": ["org_admin"] }))
        .await
        .unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else {
        panic!("expected ApprovalRequired, got {parked:?}");
    };
    reg.call(&hub, &owner, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    let err = reg
        .call(&hub, &owner, "org_settings_update", json!({ "approval_roles": ["org_admin"] }))
        .await
        .unwrap_err();
    assert_eq!(reason(&err), "no_approver", "empty active-holder role must be refused: {err:?}");

    // Activating an `org_admin` holder makes `approval_roles = ["org_admin"]` succeed.
    hub.db()
        .write(|tx| {
            tx.execute("UPDATE users SET status = 'active' WHERE id = 'u-admin-susp'", [])?;
            Ok(())
        })
        .unwrap();
    let ok = approve_and_retry(
        &hub,
        &reg,
        &owner,
        &owner,
        "org_settings_update",
        json!({ "approval_roles": ["org_admin"] }),
    )
    .await;
    assert_eq!(ok["changed"], json!(true), "{ok}");
}

#[tokio::test]
async fn profile_definition_put_and_rollback_refuse_approver_lockout_pre_gate() {
    let (hub, reg) = test_hub();
    // `org-put` has `approval_roles = ["org_admin"]`; `alice` is `org_owner`
    // (on `coordinator`, so she can call `profile_definition_put`), while `bob`
    // (`org_admin` with explicit `profile = 'approver'`) is the sole active
    // decider. Overriding `approver` to strip `approval_resolve` leaves zero
    // active deciders and must be refused pre-gate with `no_approver`.
    seed_org(
        &hub,
        "org-put",
        &["coordinator", "approver", "lead", "developer", "reviewer", "public"],
        &["org_admin"],
        &[("u-owner", "alice", "org_owner", "active"), ("u-admin", "bob", "org_admin", "active")],
    );
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE org_memberships SET profile = 'approver' \
                 WHERE org_id = 'org-put' AND user_id = 'u-admin'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let alice = person_caller(&hub, "org-put", "alice", "u-owner");
    assert_eq!(alice.profile, Profile::Coordinator);

    let pending_before = pending_approval_count(&hub);
    let err = reg
        .call(
            &hub,
            &alice,
            "profile_definition_put",
            json!({
                "name": "approver",
                "definition": { "mode": "allow_list", "allow_tools": ["task_list"] }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&err), "no_approver", "{err:?}");
    assert_eq!(
        pending_approval_count(&hub),
        pending_before,
        "refused profile_definition_put must not park an approval"
    );

    // Seed two active members in `org-rb`: `alice-rb` (`org_owner` on
    // `coordinator`) and `bob-rb` (`org_admin` with explicit `approver`).
    // While `org_owner` is in `approval_roles`, `alice-rb` records v1 of
    // `approver` without `approval_resolve` and v2 with `approval_resolve`.
    // Then `org_settings_update` narrows `approval_roles` to `["org_admin"]`
    // (valid because `bob-rb` on `approver` v2 decides). Rolling `approver`
    // back to v1 would now strip the last decider and must be refused pre-gate.
    seed_org(
        &hub,
        "org-rb",
        &["coordinator", "approver", "lead", "developer", "reviewer", "public"],
        &["org_owner", "org_admin"],
        &[
            ("u-rb-owner", "alice-rb", "org_owner", "active"),
            ("u-rb-owner2", "carol-rb", "org_owner", "active"),
            ("u-rb-admin", "bob-rb", "org_admin", "active"),
        ],
    );
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE org_memberships SET profile = 'approver' \
                 WHERE org_id = 'org-rb' AND user_id = 'u-rb-admin'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let alice_rb = person_caller(&hub, "org-rb", "alice-rb", "u-rb-owner");
    let carol_rb = person_caller(&hub, "org-rb", "carol-rb", "u-rb-owner2");
    assert_eq!(alice_rb.profile, Profile::Coordinator);
    approve_and_retry(
        &hub,
        &reg,
        &alice_rb,
        &carol_rb,
        "profile_definition_put",
        json!({
            "name": "approver",
            "definition": { "mode": "allow_list", "allow_tools": ["task_list"] }
        }),
    )
    .await;
    approve_and_retry(
        &hub,
        &reg,
        &alice_rb,
        &carol_rb,
        "profile_definition_delete",
        json!({ "name": "approver" }),
    )
    .await;
    approve_and_retry(
        &hub,
        &reg,
        &alice_rb,
        &carol_rb,
        "org_settings_update",
        json!({ "approval_roles": ["org_admin"] }),
    )
    .await;

    let pending_before = pending_approval_count(&hub);
    let err = reg
        .call(
            &hub,
            &alice_rb,
            "profile_definition_rollback",
            json!({ "name": "approver", "target_version": 1 }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&err), "no_approver", "{err:?}");
    assert_eq!(
        pending_approval_count(&hub),
        pending_before,
        "refused profile_definition_rollback must not park an approval"
    );
}

#[tokio::test]
async fn org_approver_recover_enforces_authority_narrowing_and_lockout_only() {
    let (hub, reg) = test_hub();
    let ho = hub_owner(&hub);

    // Working org (not locked out).
    seed_org(
        &hub,
        "org-healthy",
        &["approver", "developer"],
        &["org_owner"],
        &[("u-h-owner", "h-owner", "org_owner", "active"), ("u-h-admin", "h-admin", "org_admin", "active")],
    );
    // Locked-out org (no `approver` or `coordinator`).
    seed_org(
        &hub,
        "org-locked",
        &["developer", "lead"],
        &["org_owner"],
        &[("u-l-owner", "l-owner", "org_owner", "active")],
    );

    // 1. Wrong authority: org_owner, org_admin, agent, anonymous, hub owner in non-default org.
    let h_owner = person_caller(&hub, "org-healthy", "h-owner", "u-h-owner");
    let h_admin = person_caller(&hub, "org-healthy", "h-admin", "u-h-admin");
    let ag = Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let ho_in_b = Caller { org_id: "org-locked".into(), ..ho.clone() };
    let recover_args =
        json!({ "org_id": "org-locked", "allowed_profiles": ["approver", "developer", "lead"] });

    for caller in [&h_owner, &h_admin, &ag] {
        let err = reg.call(&hub, caller, "org_approver_recover", recover_args.clone()).await.unwrap_err();
        assert_eq!(reason(&err), "hub_owner_required", "{}: {err:?}", caller.label);
    }
    let err = reg.call(&hub, &ho_in_b, "org_approver_recover", recover_args.clone()).await.unwrap_err();
    assert_eq!(reason(&err), "membership_required", "{err:?}");
    // Even if the hub owner also holds a membership in `org-locked`, calling
    // `org_approver_recover` from a non-default organization session is refused
    // (`org_mismatch`).
    let ho_uid = ho.principal_id.clone().unwrap();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES ('org-locked', ?1, 'hub-owner', 'org_owner', 'hub-owner', ?2)",
                params![ho_uid, ua_core::time::now()],
            )?;
            Ok(())
        })
        .unwrap();
    let err = reg.call(&hub, &ho_in_b, "org_approver_recover", recover_args.clone()).await.unwrap_err();
    assert_eq!(reason(&err), "org_mismatch", "{err:?}");

    // 2. Default org and unknown org are refused.
    let err = reg
        .call(
            &hub,
            &ho,
            "org_approver_recover",
            json!({ "org_id": DEFAULT_ORG, "allowed_profiles": ["approver", "developer"] }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&err), "default_organization", "{err:?}");
    let err = reg
        .call(
            &hub,
            &ho,
            "org_approver_recover",
            json!({ "org_id": "org-does-not-exist", "allowed_profiles": ["approver"] }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "not_found", "{err:?}");

    // 3. Unknown fields (`reason`, `clear_approver_override`) are rejected (`deny_unknown_fields`).
    for bad_field in [
        json!({ "org_id": "org-locked", "allowed_profiles": ["approver", "developer", "lead"], "reason": "nope" }),
        json!({ "org_id": "org-locked", "allowed_profiles": ["approver", "developer", "lead"], "clear_approver_override": true }),
    ] {
        let err = reg.call(&hub, &ho, "org_approver_recover", bad_field.clone()).await.unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "{bad_field}: {err:?}");
    }

    // 4. Healthy org is refused `not_locked_out`.
    let err = reg
        .call(
            &hub,
            &ho,
            "org_approver_recover",
            json!({ "org_id": "org-healthy", "allowed_profiles": ["approver", "coordinator", "developer"] }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&err), "not_locked_out", "{err:?}");

    // 5. Additive-only: removing an existing profile or role is refused.
    let err = reg
        .call(
            &hub,
            &ho,
            "org_approver_recover",
            json!({ "org_id": "org-locked", "allowed_profiles": ["approver", "developer"] }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument", "removing 'lead' must be refused: {err:?}");

    // 6. Post-state still lacking a decider is refused `no_approver`.
    let err = reg
        .call(
            &hub,
            &ho,
            "org_approver_recover",
            json!({ "org_id": "org-locked", "allowed_profiles": ["developer", "lead", "reviewer"] }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&err), "no_approver", "{err:?}");
}

fn assert_recovery_ledger_events(hub: &Hub, org_id: &str, expected_hub_owner: &str, hub_owner_uid: &str) {
    let (target_ulid, target_orig, target_payload): (String, Option<String>, Value) = hub
        .db()
        .read(|c| {
            let (u, o, raw): (String, Option<String>, String) = c.query_row(
                "SELECT ulid, originator, payload FROM event_log \
                 WHERE org_id = ?1 AND channel = 'agent.org.settings' ORDER BY seq DESC LIMIT 1",
                [org_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            Ok((u, o, serde_json::from_str(&raw).unwrap()))
        })
        .unwrap();
    assert_eq!(target_orig.as_deref(), Some("system"), "target settings event must be originator=system");
    assert_eq!(target_payload["hub_recovery"], json!(true), "{target_payload}");
    assert_eq!(target_payload["org_id"], json!(org_id), "{target_payload}");
    let target_text = target_payload.to_string();
    assert!(
        !target_text.contains(expected_hub_owner) && !target_text.contains(hub_owner_uid),
        "target ledger must not leak default hub owner label or id: {target_text}"
    );

    let (def_orig, def_payload): (Option<String>, Value) = hub
        .db()
        .read(|c| {
            let (o, raw): (Option<String>, String) = c.query_row(
                "SELECT originator, payload FROM event_log \
                 WHERE org_id = ?1 AND channel = 'agent.governance.hub_recovery' ORDER BY seq DESC LIMIT 1",
                [DEFAULT_ORG],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            Ok((o, serde_json::from_str(&raw).unwrap()))
        })
        .unwrap();
    assert_eq!(def_orig.as_deref(), Some(expected_hub_owner));
    assert_eq!(def_payload["kind"], json!("hub_recovery"), "{def_payload}");
    assert_eq!(def_payload["verb"], json!("org_approver_recover"), "{def_payload}");
    assert_eq!(def_payload["actor_label"], json!(expected_hub_owner), "{def_payload}");
    assert_eq!(def_payload["target_org_id"], json!(org_id), "{def_payload}");
    assert_eq!(def_payload["target_id"], json!(org_id), "{def_payload}");
    assert_eq!(def_payload["target_event_ulid"], json!(target_ulid), "{def_payload}");
    let mut def_keys: Vec<&str> = def_payload.as_object().unwrap().keys().map(String::as_str).collect();
    def_keys.sort();
    assert_eq!(
        def_keys,
        ["actor_label", "kind", "target_event_ulid", "target_id", "target_org_id", "verb"],
        "default hub_recovery event must stay IDs-only with no reason: {def_payload}"
    );
}

#[tokio::test]
async fn org_approver_recover_repairs_missing_profile_missing_role_shadowing_and_corrupt_overrides() {
    let (hub, reg) = test_hub();
    let ho = hub_owner(&hub);
    let ho_uid = ho.principal_id.clone().unwrap();

    // Fixture A: missing deciding profile (`["developer", "lead"]`).
    seed_org(
        &hub,
        "org-fix-prof",
        &["developer", "lead"],
        &["org_owner"],
        &[("u-pa", "alice-a", "org_owner", "active")],
    );
    let reply = reg
        .call(
            &hub,
            &ho,
            "org_approver_recover",
            json!({ "org_id": "org-fix-prof", "allowed_profiles": ["approver", "developer", "lead"] }),
        )
        .await
        .unwrap();
    let mut keys: Vec<&str> = reply.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["changed", "hub_recovery", "org_id"], "{reply}");
    assert_recovery_ledger_events(&hub, "org-fix-prof", "hub-owner", &ho_uid);
    let alice_a = person_caller(&hub, "org-fix-prof", "alice-a", "u-pa");
    assert_eq!(alice_a.profile, Profile::Approver);
    let upd = approve_and_retry(
        &hub,
        &reg,
        &alice_a,
        &alice_a,
        "org_settings_update",
        json!({ "allow_remote_embedder": true }),
    )
    .await;
    assert_eq!(upd["changed"], json!(true));

    // Fixture B: `approval_roles = ["member"]` (no deciding role active).
    seed_org(
        &hub,
        "org-fix-role",
        &["approver", "developer"],
        &["member"],
        &[("u-pb", "alice-b", "org_owner", "active")],
    );
    let reply = reg
        .call(
            &hub,
            &ho,
            "org_approver_recover",
            json!({ "org_id": "org-fix-role", "approval_roles": ["member", "org_owner"] }),
        )
        .await
        .unwrap();
    assert_eq!(reply["changed"], json!(true));
    assert_recovery_ledger_events(&hub, "org-fix-role", "hub-owner", &ho_uid);
    let alice_b = person_caller(&hub, "org-fix-role", "alice-b", "u-pb");
    let upd = approve_and_retry(
        &hub,
        &reg,
        &alice_b,
        &alice_b,
        "org_settings_update",
        json!({ "allow_remote_embedder": true }),
    )
    .await;
    assert_eq!(upd["changed"], json!(true));

    // Fixture C: shadowing `org_profiles("approver")` override (no `coordinator`).
    // Repair path (ruling #1535): hub owner adds `coordinator` -> org owner deletes
    // their own `approver` override through the working approval path -> removes `coordinator`.
    seed_org(
        &hub,
        "org-fix-shadow",
        &["approver", "lead", "developer"],
        &["org_owner"],
        &[("u-pc", "alice-c", "org_owner", "active"), ("u-pc2", "bob-c", "org_owner", "active")],
    );
    let shadow_def = ua_core::ProfileDef {
        mode: Some(ua_core::ProfileMode::AllowList),
        allow_tools: vec!["task_list".into()],
        ..Default::default()
    };
    let (shadow_json, shadow_sha) = ua_store::profiles::canonical_definition(&shadow_def).unwrap();
    let now = ua_core::time::now();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO org_profiles (org_id, name, version, definition_json, definition_sha256, \
                 updated_by, updated_by_kind, updated_at) \
                 VALUES ('org-fix-shadow', 'approver', 1, ?1, ?2, 'seed', 'system', ?3)",
                params![shadow_json, shadow_sha, now],
            )?;
            Ok(())
        })
        .unwrap();
    hub.invalidate_org_profile_cache("org-fix-shadow");
    // Confirm genuinely locked out before recovery.
    let alice_c_locked = person_caller(&hub, "org-fix-shadow", "alice-c", "u-pc");
    assert!(!hub.allows_tool(&alice_c_locked, "approval_resolve"));

    reg.call(
        &hub,
        &ho,
        "org_approver_recover",
        json!({
            "org_id": "org-fix-shadow",
            "allowed_profiles": ["approver", "coordinator", "lead", "developer"]
        }),
    )
    .await
    .unwrap();
    assert_recovery_ledger_events(&hub, "org-fix-shadow", "hub-owner", &ho_uid);
    let alice_c = person_caller(&hub, "org-fix-shadow", "alice-c", "u-pc");
    let bob_c = person_caller(&hub, "org-fix-shadow", "bob-c", "u-pc2");
    assert_eq!(alice_c.profile, Profile::Coordinator);
    assert!(hub.allows_tool(&alice_c, "approval_resolve"));
    approve_and_retry(
        &hub,
        &reg,
        &alice_c,
        &bob_c,
        "profile_definition_delete",
        json!({ "name": "approver" }),
    )
    .await;
    approve_and_retry(
        &hub,
        &reg,
        &alice_c,
        &bob_c,
        "org_settings_update",
        json!({ "allowed_profiles": ["approver", "lead", "developer"] }),
    )
    .await;
    let alice_c_fixed = person_caller(&hub, "org-fix-shadow", "alice-c", "u-pc");
    assert_eq!(alice_c_fixed.profile, Profile::Approver);
    assert!(hub.allows_tool(&alice_c_fixed, "approval_resolve"));

    // Fixture D: corrupt `org_profiles("approver")` row (unparseable JSON).
    // Same repair path via adding `coordinator` -> owner deletes corrupt override -> removes `coordinator`.
    seed_org(
        &hub,
        "org-fix-corrupt",
        &["approver", "lead", "developer"],
        &["org_owner"],
        &[("u-pd", "alice-d", "org_owner", "active"), ("u-pd2", "bob-d", "org_owner", "active")],
    );
    let corrupt_json = r#"{"unknown_field_that_fails_serde":true}"#;
    let corrupt_sha = ua_store::evidence_bundle::sha256_hex(corrupt_json.as_bytes());
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO org_profiles (org_id, name, version, definition_json, definition_sha256, \
                 updated_by, updated_by_kind, updated_at) \
                 VALUES ('org-fix-corrupt', 'approver', 1, ?1, ?2, 'seed', 'system', ?3)",
                params![corrupt_json, corrupt_sha, now],
            )?;
            Ok(())
        })
        .unwrap();
    hub.invalidate_org_profile_cache("org-fix-corrupt");
    let alice_d_locked = person_caller(&hub, "org-fix-corrupt", "alice-d", "u-pd");
    assert!(!hub.allows_tool(&alice_d_locked, "approval_resolve"));

    reg.call(
        &hub,
        &ho,
        "org_approver_recover",
        json!({
            "org_id": "org-fix-corrupt",
            "allowed_profiles": ["approver", "coordinator", "lead", "developer"]
        }),
    )
    .await
    .unwrap();
    assert_recovery_ledger_events(&hub, "org-fix-corrupt", "hub-owner", &ho_uid);
    let alice_d = person_caller(&hub, "org-fix-corrupt", "alice-d", "u-pd");
    let bob_d = person_caller(&hub, "org-fix-corrupt", "bob-d", "u-pd2");
    assert_eq!(alice_d.profile, Profile::Coordinator);
    assert!(hub.allows_tool(&alice_d, "approval_resolve"));
    approve_and_retry(
        &hub,
        &reg,
        &alice_d,
        &bob_d,
        "profile_definition_delete",
        json!({ "name": "approver" }),
    )
    .await;
    approve_and_retry(
        &hub,
        &reg,
        &alice_d,
        &bob_d,
        "org_settings_update",
        json!({ "allowed_profiles": ["approver", "lead", "developer"] }),
    )
    .await;
    let alice_d_fixed = person_caller(&hub, "org-fix-corrupt", "alice-d", "u-pd");
    assert_eq!(alice_d_fixed.profile, Profile::Approver);
    assert!(hub.allows_tool(&alice_d_fixed, "approval_resolve"));
}
