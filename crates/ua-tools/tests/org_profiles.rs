//! Integration tests for `#2743` Slice 2: tenant-scoped organization session
//! profiles (`org_profiles`, `org_profile_revisions`, governed CRUD tools,
//! unconditional independent human approval, non-default org upper-bound
//! ceiling at commit and resolution time, explicit `orgs.allowed_profiles`
//! governance, referential integrity, cross-org isolation, and clear ledger
//! evidence export).

use rusqlite::params;
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::profiles::{Profile, ProfileDef, ProfileMode};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, UaError};
use ua_store::evidence::CheckpointClass;
use ua_store::evidence_bundle::egress::ledger_row_stub_class;
use ua_store::profiles::{PROFILE_REVISION_CHANNEL, canonical_definition};
use ua_tools::{Hub, Registry, builtin_registry};

fn test_hub_with_cfg(mut cfg: Config) -> (Hub, Registry) {
    cfg.enforce_auth = true;
    // Empty `approval_tools` proves profile definition writes are gated
    // unconditionally regardless of hub configuration.
    cfg.approval_tools = Vec::new();
    cfg.human_identities = vec!["hub-owner".into(), "hub-approver".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    (hub, builtin_registry())
}

fn test_hub() -> (Hub, Registry) {
    test_hub_with_cfg(Config::for_home(std::env::temp_dir()))
}

fn default_human(hub: &Hub, name: &str) -> Caller {
    let uid: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT user_id FROM org_memberships WHERE org_id = ?1 AND name = ?2 LIMIT 1",
                params![DEFAULT_ORG, name],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    Caller {
        label: name.into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some(format!("sess-{name}")),
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(uid),
    }
}

fn seed_org_with_two_owners(hub: &Hub, org_id: &str, allowed_profiles: &[&str]) -> (Caller, Caller) {
    let now = ua_core::time::now();
    let allowed_json = serde_json::to_string(allowed_profiles).unwrap();
    let u1 = format!("usr_{org_id}_owner1");
    let u2 = format!("usr_{org_id}_owner2");
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, ?2, 'active', ?3, ?4)",
                params![org_id, format!("Org {org_id}"), allowed_json, now],
            )?;
            tx.execute(
                "INSERT INTO users (id, status, created_at) VALUES (?1, 'active', ?2)",
                params![u1, now],
            )?;
            tx.execute(
                "INSERT INTO users (id, status, created_at) VALUES (?1, 'active', ?2)",
                params![u2, now],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES (?1, ?2, 'alice', 'org_owner', 'hub-owner', ?3)",
                params![org_id, u1, now],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES (?1, ?2, 'bob', 'org_owner', 'hub-owner', ?3)",
                params![org_id, u2, now],
            )?;
            Ok(())
        })
        .unwrap();
    let c1 = Caller {
        label: "alice".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some(format!("sess-{org_id}-alice")),
        transport: Transport::Ui,
        org_id: org_id.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(u1),
    };
    let c2 = Caller {
        label: "bob".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some(format!("sess-{org_id}-bob")),
        transport: Transport::Ui,
        org_id: org_id.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(u2),
    };
    (c1, c2)
}

async fn approve_and_retry(
    hub: &Hub,
    reg: &Registry,
    requester: &Caller,
    approver: &Caller,
    tool: &str,
    args: Value,
) -> Value {
    let err = reg.call(hub, requester, tool, args.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = err else {
        panic!("expected ApprovalRequired for {tool}, got {err:?}");
    };
    reg.call(hub, approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    reg.call(hub, requester, tool, args).await.unwrap()
}

#[tokio::test]
async fn org_profile_unconditional_gate_sod_and_clear_export() {
    let (hub, reg) = test_hub();
    // Non-default org with coordinator in allowed_profiles so we prove
    // ceiling explicitly excludes coordinator and self-approval is still blocked.
    let (alice, bob) =
        seed_org_with_two_owners(&hub, "org-b", &["coordinator", "developer", "reviewer", "public"]);

    let put_args = json!({
        "name": "triager",
        "definition": {
            "description": "Read-only task triage profile",
            "mode": "allow_list",
            "allow_tools": ["task_list", "profile_status"],
            "constraints": { "read_only_only": true }
        }
    });

    // 1. Even with empty approval_tools, put MUST park an approval.
    let err = reg.call(&hub, &alice, "profile_definition_put", put_args.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = err else {
        panic!("expected ApprovalRequired, got {err:?}");
    };

    // 2. ApprovalRow::display exposes prev_sha256, definition_sha256, and stale=false.
    let row = hub.db().read(|c| ua_tools::approvals::get(c, "org-b", approval_id)).unwrap();
    let display = row.display.expect("profile approval must populate display");
    assert_eq!(display["org_id"], "org-b");
    assert_eq!(display["name"], "triager");
    assert_eq!(display["op"], "create");
    assert_eq!(display["stale"], false);
    assert!(display["definition_sha256"].as_str().is_some_and(|s| s.len() == 64));

    // 3. Strict separation of duties: non-default org_owner CANNOT self-approve!
    let self_err = reg
        .call(&hub, &alice, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap_err();
    assert_eq!(self_err.reason_code(), Some("self_approval"), "{self_err:?}");

    // 4. Independent approver (bob) approves; retry commits v1.
    reg.call(&hub, &bob, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    let committed = reg.call(&hub, &alice, "profile_definition_put", put_args).await.unwrap();
    assert_eq!(committed["status"], "committed");
    assert_eq!(committed["profile"]["version"], 1);
    assert_eq!(committed["admitted_in_allowed_profiles"], false, "creating must not auto-admit");

    // 5. Ledger event `agent.profile.revision` lands in org-b only and exports in clear.
    let (ev_org, ev_payload): (String, String) = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT org_id, payload FROM event_log WHERE channel = ?1 ORDER BY seq DESC LIMIT 1",
                [PROFILE_REVISION_CHANNEL],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap();
    assert_eq!(ev_org, "org-b");
    assert_eq!(
        ledger_row_stub_class(CheckpointClass::Org, PROFILE_REVISION_CHANNEL, &ev_payload, &[Some("alice")]),
        None,
        "agent.profile.revision must export in clear: {ev_payload}"
    );
    assert_eq!(
        ledger_row_stub_class(CheckpointClass::Hub, PROFILE_REVISION_CHANNEL, &ev_payload, &[Some("alice")]),
        None,
        "agent.profile.revision must export in clear in hub bundles: {ev_payload}"
    );

    // 6. Cross-org isolation: default org cannot see org-b's `triager`.
    let hub_owner = default_human(&hub, "hub-owner");
    let cross_err =
        reg.call(&hub, &hub_owner, "profile_definition_get", json!({ "name": "triager" })).await.unwrap_err();
    assert_eq!(cross_err.code(), "not_found", "{cross_err:?}");

    // 7. Append-only revision triggers refuse direct UPDATE and DELETE.
    let upd_err = hub.db().write(|tx| {
        tx.execute("UPDATE org_profile_revisions SET action = 'update' WHERE org_id = 'org-b'", [])?;
        Ok(())
    });
    assert!(upd_err.is_err(), "org_profile_revisions must refuse UPDATE");
    let del_err = hub.db().write(|tx| {
        tx.execute("DELETE FROM org_profile_revisions WHERE org_id = 'org-b'", [])?;
        Ok(())
    });
    assert!(del_err.is_err(), "org_profile_revisions must refuse DELETE");
}

#[tokio::test]
async fn non_default_org_ceiling_enforced_at_commit_and_resolution_time() {
    let (hub, reg) = test_hub();
    // Even though `coordinator` is in allowed_profiles, the ceiling excludes
    // coordinator, operator, and acp-session -> equals union(developer, reviewer, public).
    let (alice, bob) =
        seed_org_with_two_owners(&hub, "org-c", &["coordinator", "developer", "reviewer", "public"]);

    // Reserved names and forbidden modes/parents refused before parking any approval.
    for bad in [
        json!({ "name": "operator", "definition": { "mode": "allow_list", "allow_tools": ["task_list"] } }),
        json!({ "name": "acp-session", "definition": { "mode": "allow_list", "allow_tools": ["task_list"] } }),
        json!({ "name": "helper", "definition": { "mode": "allow_all" } }),
        json!({ "name": "helper", "definition": { "extends": "coordinator" } }),
        json!({ "name": "helper", "definition": { "extends": "operator" } }),
        json!({ "name": "helper", "definition": { "mode": "deny_list", "deny_tools": [] } }),
        json!({ "name": "helper", "definition": { "mode": "allow_list", "allow_tools": ["approval_resolve"] } }),
        json!({ "name": "sk-0123456789abcdef", "definition": { "mode": "allow_list", "allow_tools": ["task_list"] } }),
    ] {
        let err = reg.call(&hub, &alice, "profile_definition_put", bad.clone()).await.unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "expected refusal for {bad}: {err:?}");
    }

    // Valid custom profile within developer ∪ reviewer ∪ public succeeds.
    let valid_put = json!({
        "name": "triage-dev",
        "definition": {
            "extends": "reviewer",
            "allow_tools": ["task_claim"]
        }
    });
    let committed = approve_and_retry(&hub, &reg, &alice, &bob, "profile_definition_put", valid_put).await;
    assert_eq!(committed["status"], "committed");

    // Simulate a hub upgrade narrowing a built-in so a stored non-default org
    // profile now exceeds the ceiling: directly insert an over-ceiling row into
    // `org_profiles` and bump `org_profile_revisions`, then verify resolution
    // fails closed on the offending profile while keeping `triage-dev` working!
    let over_def = ProfileDef {
        description: Some("drifted over ceiling".into()),
        extends: None,
        mode: Some(ProfileMode::AllowList),
        allow_tools: vec!["approval_resolve".into()],
        deny_tools: Vec::new(),
        allow_actions: Default::default(),
        constraints: Default::default(),
    };
    let (over_json, over_sha) = canonical_definition(&over_def).unwrap();
    let now = ua_core::time::now();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO org_profiles (org_id, name, version, definition_json, definition_sha256, \
                 updated_by, updated_by_kind, updated_by_id, updated_at) \
                 VALUES ('org-c', 'drifted-helper', 1, ?1, ?2, 'alice', 'user', 'usr_org-c_owner1', ?3)",
                params![over_json, over_sha, now],
            )?;
            tx.execute(
                "INSERT INTO org_profile_revisions (org_id, name, version, action, prev_sha256, \
                 definition_json, definition_sha256, actor_kind, actor_id, actor_label, approval_id, created_at) \
                 VALUES ('org-c', 'drifted-helper', 1, 'create', NULL, ?1, ?2, 'user', 'usr_org-c_owner1', 'alice', 1, ?3)",
                params![over_json, over_sha, now],
            )?;
            Ok(())
        })
        .unwrap();
    hub.invalidate_org_profile_cache("org-c");

    let live_cat = hub.org_profile_catalog("org-c");
    assert!(
        live_cat.resolve_for_org("org-c", &Profile::Custom("drifted-helper".into())).is_none(),
        "over-ceiling stored profile must fail closed at resolution time"
    );
    assert!(
        live_cat.resolve_for_org("org-c", &Profile::Custom("triage-dev".into())).is_some(),
        "valid sibling profile in same org must stay resolvable"
    );
}

#[tokio::test]
async fn allowed_profiles_admission_referential_safety_and_rollback() {
    let (hub, reg) = test_hub();
    let (alice, bob) = seed_org_with_two_owners(&hub, "org-d", &["developer", "reviewer", "public"]);

    // 1. Cannot admit an undefined custom slug via org_settings_update.
    let bad_admit = approve_and_retry_expect_err(
        &hub,
        &reg,
        &alice,
        &bob,
        "org_settings_update",
        json!({ "allowed_profiles": ["developer", "reviewer", "public", "ghost-profile"] }),
    )
    .await;
    assert_eq!(bad_admit.code(), "invalid_argument", "{bad_admit:?}");

    // 2. Create custom profile `triage-only` (v1), then update to v2, then rollback to v1 (v3).
    let v1_args = json!({
        "name": "triage-only",
        "definition": {
            "mode": "allow_list",
            "allow_tools": ["task_list", "profile_status"],
            "constraints": { "read_only_only": true }
        }
    });
    let v1 = approve_and_retry(&hub, &reg, &alice, &bob, "profile_definition_put", v1_args).await;
    let v1_sha = v1["profile"]["definition_sha256"].as_str().unwrap().to_string();

    // Stale expected_sha256 conflicts before parking approval.
    let stale_err = reg
        .call(
            &hub,
            &alice,
            "profile_definition_put",
            json!({
                "name": "triage-only",
                "expected_sha256": "0".repeat(64),
                "definition": { "mode": "allow_list", "allow_tools": ["task_list"] }
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(stale_err.reason_code(), Some("profile_revision_conflict"), "{stale_err:?}");

    let v2_args = json!({
        "name": "triage-only",
        "expected_sha256": v1_sha,
        "definition": {
            "mode": "allow_list",
            "allow_tools": ["task_list", "task_claim", "profile_status"]
        }
    });
    let v2 = approve_and_retry(&hub, &reg, &alice, &bob, "profile_definition_put", v2_args).await;
    let v2_sha = v2["profile"]["definition_sha256"].as_str().unwrap().to_string();
    assert_eq!(v2["profile"]["version"], 2);

    // Narrowing allowed_profiles to remove `developer` fails because `triage-only` v2 uses `task_claim` (from developer).
    let narrow_err = approve_and_retry_expect_err(
        &hub,
        &reg,
        &alice,
        &bob,
        "org_settings_update",
        json!({ "allowed_profiles": ["reviewer", "public"] }),
    )
    .await;
    assert_eq!(narrow_err.reason_code(), Some("profile_ceiling_violation"), "{narrow_err:?}");

    // Rollback to v1 creates monotonic v3.
    let v3 = approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_rollback",
        json!({ "name": "triage-only", "target_version": 1, "expected_sha256": v2_sha }),
    )
    .await;
    assert_eq!(v3["status"], "rolled_back");
    assert_eq!(v3["profile"]["version"], 3);
    assert_eq!(v3["profile"]["definition_sha256"], v1_sha);

    // 3. Explicitly admit `triage-only` into org-d's allowed_profiles, then register an office using it.
    let admitted = approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "org_settings_update",
        json!({ "allowed_profiles": ["developer", "reviewer", "public", "triage-only"] }),
    )
    .await;
    assert_eq!(admitted["changed"], true);

    reg.call(
        &hub,
        &alice,
        "org_office_register",
        json!({ "slug": "triage", "name": "Triage", "profiles": ["triage-only"] }),
    )
    .await
    .unwrap();

    // 4. Cannot delete `triage-only` while referenced by allowed_profiles & office.
    let del_in_use = reg
        .call(&hub, &alice, "profile_definition_delete", json!({ "name": "triage-only" }))
        .await
        .unwrap_err();
    assert_eq!(del_in_use.reason_code(), Some("profile_in_use"), "{del_in_use:?}");

    // 5. Cannot remove `triage-only` from allowed_profiles while referenced by office `triage`.
    let rem_in_use = approve_and_retry_expect_err(
        &hub,
        &reg,
        &alice,
        &bob,
        "org_settings_update",
        json!({ "allowed_profiles": ["developer", "reviewer", "public"] }),
    )
    .await;
    assert_eq!(rem_in_use.reason_code(), Some("profile_in_use"), "{rem_in_use:?}");

    // 6. Remove office reference -> remove from allowed_profiles -> delete succeeds with tombstone v4!
    reg.call(
        &hub,
        &alice,
        "org_office_register",
        json!({ "slug": "triage", "name": "Triage", "profiles": ["reviewer"] }),
    )
    .await
    .unwrap();
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "org_settings_update",
        json!({ "allowed_profiles": ["developer", "reviewer", "public"] }),
    )
    .await;
    let deleted = approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_delete",
        json!({ "name": "triage-only" }),
    )
    .await;
    assert_eq!(deleted["status"], "deleted");
    assert_eq!(deleted["revision"]["version"], 4);
    assert_eq!(deleted["revision"]["action"], "delete");

    // 7. Rolling back to a delete tombstone (v4) is refused.
    let tomb_err = reg
        .call(
            &hub,
            &alice,
            "profile_definition_rollback",
            json!({ "name": "triage-only", "target_version": 4 }),
        )
        .await
        .unwrap_err();
    assert_eq!(tomb_err.code(), "invalid_argument", "{tomb_err:?}");
}

#[tokio::test]
async fn default_org_precedence_org_profiles_overrides_config_without_leaking() {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.profile_definitions.insert(
        "custom-ops".into(),
        ProfileDef {
            description: Some("from config.toml".into()),
            extends: None,
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into()],
            deny_tools: Vec::new(),
            allow_actions: Default::default(),
            constraints: Default::default(),
        },
    );
    let (hub, reg) = test_hub_with_cfg(cfg);
    let owner = default_human(&hub, "hub-owner");
    let approver = default_human(&hub, "hub-approver");
    let (alice_b, _) = seed_org_with_two_owners(&hub, "org-e", &["developer", "reviewer", "public"]);

    // Non-default org-e never sees default's config.toml profile.
    assert!(hub.resolve_profile_for_org("org-e", &Profile::Custom("custom-ops".into())).is_none());
    let list_e = reg.call(&hub, &alice_b, "profile_definition_list", json!({})).await.unwrap();
    assert!(!list_e["profiles"].as_array().unwrap().iter().any(|p| p["name"] == "custom-ops"));

    // Default org initially sees config.toml definition (`task_list` only).
    let before = hub.resolve_profile_for_org(DEFAULT_ORG, &Profile::Custom("custom-ops".into())).unwrap();
    assert!(before.allows_tool("task_list"));
    assert!(!before.allows_tool("profile_status"));

    // Commit an org_profiles override in default org adding `profile_status` -> overrides config.toml!
    approve_and_retry(
        &hub,
        &reg,
        &owner,
        &approver,
        "profile_definition_put",
        json!({
            "name": "custom-ops",
            "definition": {
                "description": "from org_profiles",
                "mode": "allow_list",
                "allow_tools": ["task_list", "profile_status"]
            }
        }),
    )
    .await;
    let after = hub.resolve_profile_for_org(DEFAULT_ORG, &Profile::Custom("custom-ops".into())).unwrap();
    assert!(after.allows_tool("task_list"));
    assert!(after.allows_tool("profile_status"));
    assert!(hub.resolve_profile_for_org("org-e", &Profile::Custom("custom-ops".into())).is_none());
}

async fn approve_and_retry_expect_err(
    hub: &Hub,
    reg: &Registry,
    requester: &Caller,
    approver: &Caller,
    tool: &str,
    args: Value,
) -> UaError {
    let err = reg.call(hub, requester, tool, args.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = err else {
        panic!("expected ApprovalRequired for {tool}, got {err:?}");
    };
    reg.call(hub, approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    reg.call(hub, requester, tool, args).await.unwrap_err()
}
