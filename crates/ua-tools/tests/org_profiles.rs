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
        oauth: None,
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
        oauth: None,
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
        oauth: None,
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

    let live_cat = hub.org_profile_catalog("org-c").unwrap();
    assert!(
        live_cat.resolve_for_org("org-c", &Profile::Custom("drifted-helper".into())).is_none(),
        "over-ceiling stored profile must fail closed at resolution time"
    );
    assert!(
        live_cat.resolve_for_org("org-c", &Profile::Custom("triage-dev".into())).is_some(),
        "valid sibling profile in same org must stay resolvable"
    );
}

/// Task #3448: an organization's own profile named `approver` replaces the
/// built-in one, and stays below the ceiling, so it never carries
/// `approval_resolve`.
#[tokio::test]
async fn an_organizations_own_approver_profile_replaces_the_built_in_one() {
    let (hub, reg) = test_hub();
    let (alice, bob) = seed_org_with_two_owners(&hub, "org-d", &["coordinator", "approver", "lead"]);
    let approver = Caller { profile: Profile::Approver, ..bob.clone() };
    assert!(hub.allows_tool(&approver, "approval_resolve"));

    for definition in [
        json!({ "extends": "approver" }),
        json!({ "mode": "allow_list", "allow_tools": ["task_list", "approval_resolve"] }),
    ] {
        let args = json!({ "name": "approver", "definition": definition });
        let err = reg.call(&hub, &alice, "profile_definition_put", args.clone()).await.unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "{args}: {err:?}");
    }

    let args = json!({
        "name": "approver",
        "definition": { "mode": "allow_list", "allow_tools": ["task_list", "profile_status"] }
    });
    approve_and_retry(&hub, &reg, &alice, &bob, "profile_definition_put", args).await;
    assert!(hub.allows_tool(&approver, "task_list"));
    assert!(!hub.allows_tool(&approver, "approval_resolve"));
    let err = reg
        .call(&hub, &approver, "approval_resolve", json!({ "id": 1, "decision": "approve" }))
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("profile_denied"), "{err:?}");
}

#[tokio::test]
async fn broken_override_corrupt_row_children_db_error_and_bound_session_all_fail_closed() {
    let (hub, reg) = test_hub();
    let (alice, bob) =
        seed_org_with_two_owners(&hub, "org-fc", &["approver", "developer", "reviewer", "public"]);
    let now = ua_core::time::now();

    // 1. Seed a valid child extending `developer` and a valid child extending `reviewer`,
    //    plus a valid narrower custom profile `narrow-bound` that an agent activates.
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_put",
        json!({
            "name": "child-of-dev",
            "definition": { "extends": "developer", "deny_tools": ["fs_write"] }
        }),
    )
    .await;
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_put",
        json!({
            "name": "child-of-rev",
            "definition": { "extends": "reviewer", "deny_tools": ["web_search"] }
        }),
    )
    .await;
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_put",
        json!({
            "name": "narrow-bound",
            "definition": { "mode": "allow_list", "allow_tools": ["task_list", "profile_status"] }
        }),
    )
    .await;
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "org_settings_update",
        json!({ "allowed_profiles": ["developer", "reviewer", "public", "approver", "narrow-bound"] }),
    )
    .await;

    // Bind an agent session to `narrow-bound`.
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO session_profiles (org_id, identity, session_key, profile, updated_at) \
                 VALUES ('org-fc', 'worker-1', 'sess-1', 'narrow-bound', ?1)",
                params![now],
            )?;
            Ok(())
        })
        .unwrap();

    // Now break (a) `developer` with a narrowed override referencing an unknown tool,
    // (b) `reviewer` with a corrupt JSON row (valid JSON object, invalid ProfileDef shape),
    // and (c) `narrow-bound` with an unknown tool.
    let bad_dev_json =
        r#"{"deny_tools":["fs_write"],"allow_tools":["removed_tool_v2"],"extends":"developer"}"#;
    let bad_dev_sha = ua_store::evidence_bundle::sha256_hex(bad_dev_json.as_bytes());
    let corrupt_rev_json = r#"{"unknown_field_that_fails_serde":true}"#;
    let corrupt_rev_sha = ua_store::evidence_bundle::sha256_hex(corrupt_rev_json.as_bytes());
    let bad_bound_json = r#"{"mode":"allow_list","allow_tools":["removed_tool_v2"]}"#;
    let bad_bound_sha = ua_store::evidence_bundle::sha256_hex(bad_bound_json.as_bytes());
    hub.db()
        .write(|tx| {
            for (name, body, sha) in [
                ("developer", bad_dev_json, bad_dev_sha),
                ("reviewer", corrupt_rev_json, corrupt_rev_sha),
                ("narrow-bound", bad_bound_json, bad_bound_sha),
            ] {
                tx.execute(
                    "INSERT INTO org_profiles (org_id, name, version, definition_json, definition_sha256, \
                     updated_by, updated_by_kind, updated_by_id, updated_at) \
                     VALUES ('org-fc', ?1, 9, ?2, ?3, 'alice', 'user', 'usr_org-fc_owner1', ?4) \
                     ON CONFLICT(org_id, name) DO UPDATE SET version = 9, definition_json = excluded.definition_json, \
                     definition_sha256 = excluded.definition_sha256",
                    params![name, body, sha, now],
                )?;
                tx.execute(
                    "INSERT INTO org_profile_revisions (org_id, name, version, action, prev_sha256, \
                     definition_json, definition_sha256, actor_kind, actor_id, actor_label, approval_id, created_at) \
                     VALUES ('org-fc', ?1, 9, 'update', NULL, ?2, ?3, 'user', 'usr_org-fc_owner1', 'alice', 1, ?4)",
                    params![name, body, sha, now],
                )?;
            }
            Ok(())
        })
        .unwrap();
    hub.invalidate_org_profile_cache("org-fc");

    let cat = hub.org_profile_catalog("org-fc").unwrap();
    // Broken built-in override + child MUST be absent and denied (never widen back to built-in!).
    assert!(cat.resolve_for_org("org-fc", &Profile::Developer).is_none());
    assert!(cat.resolve_for_org("org-fc", &Profile::Custom("child-of-dev".into())).is_none());
    // Corrupt built-in override + child MUST be absent and denied!
    assert!(cat.resolve_for_org("org-fc", &Profile::Reviewer).is_none());
    assert!(cat.resolve_for_org("org-fc", &Profile::Custom("child-of-rev".into())).is_none());
    // Unrelated valid built-in (`public`) and reserved `coordinator` (for org_owner repair) stay usable!
    assert!(cat.resolve_for_org("org-fc", &Profile::Public).is_some());
    assert!(cat.resolve_for_org("org-fc", &Profile::Coordinator).is_some());

    // Bound session whose custom profile broke MUST NOT fall back to wider default (`developer`).
    let bound_p =
        ua_tools::sessions::resolve_profile_for_async(&hub, "org-fc", "worker-1", None, Some("sess-1")).await;
    assert_eq!(bound_p, Profile::Custom("narrow-bound".into()));
    let bound_caller = Caller {
        label: "worker-1".into(),
        kind: ActorKind::Agent,
        profile: bound_p,
        enforce_profile: true,
        session_key: Some("sess-1".into()),
        transport: Transport::Http,
        org_id: "org-fc".into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    assert!(!hub.allows_tool(&bound_caller, "task_list"), "broken bound profile must deny");

    // DB read error MUST fail closed (never fall back to base catalog).
    let (broken_hub, broken_reg) = test_hub();
    broken_hub
        .db()
        .write(|tx| {
            tx.execute_batch(
                "DROP TABLE org_profiles; \
                 CREATE TABLE org_profiles (broken_col INTEGER);",
            )?;
            Ok(())
        })
        .unwrap();
    broken_hub.invalidate_org_profile_cache(DEFAULT_ORG);
    assert!(
        broken_hub.org_profile_catalog(DEFAULT_ORG).is_err(),
        "DB read error must return Err, never fall back to base catalog"
    );
    let dev_caller = Caller {
        label: "dev-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    assert!(!broken_hub.allows_tool(&dev_caller, "task_list"));
    let denied = broken_reg.call(&broken_hub, &dev_caller, "task_list", json!({})).await.unwrap_err();
    assert_eq!(denied.reason_code(), Some("profile_denied"), "{denied:?}");
}

#[tokio::test]
async fn approval_diff_shows_widening_tools_and_override_delete_works_with_diff() {
    let (hub, reg) = test_hub();
    let (alice, bob) =
        seed_org_with_two_owners(&hub, "org-diff", &["approver", "developer", "reviewer", "public"]);

    // 1. Create `scoped-dev` with only `task_list`.
    let v1 = approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_put",
        json!({
            "name": "scoped-dev",
            "definition": { "mode": "allow_list", "allow_tools": ["task_list"] }
        }),
    )
    .await;
    let v1_sha = v1["profile"]["definition_sha256"].as_str().unwrap().to_string();

    // 2. Widening put adds `task_claim`: bound payload carries definition and display diff names `task_claim`.
    let widen_args = json!({
        "name": "scoped-dev",
        "expected_sha256": v1_sha,
        "definition": { "mode": "allow_list", "allow_tools": ["task_list", "task_claim"] }
    });
    let err = reg.call(&hub, &alice, "profile_definition_put", widen_args.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id: widen_aid, .. } = err else {
        panic!("expected ApprovalRequired, got {err:?}");
    };
    let row =
        hub.db().read(|c| ua_tools::approvals::get_with_cfg(c, hub.cfg(), "org-diff", widen_aid)).unwrap();
    assert!(row.payload.get("definition").is_some(), "bound payload must carry canonical definition");
    let display = row.display.expect("display must be populated");
    let diff_text = display["diff"].as_str().expect("display.diff must be readable text");
    assert!(
        diff_text.contains("+ tool: task_claim"),
        "widening approval text diff must name `+ tool: task_claim`: {display}"
    );
    assert_eq!(display["lines_added"], json!(1), "{display}");
    assert_eq!(display["lines_removed"], json!(0), "{display}");
    let added = display["structured_diff"]["tools_added"].as_array().unwrap();
    assert!(
        added.iter().any(|t| t == "task_claim"),
        "widening approval structured_diff must name added tool `task_claim`: {display}"
    );
    reg.call(&hub, &bob, "approval_resolve", json!({ "id": widen_aid, "decision": "approve" }))
        .await
        .unwrap();
    reg.call(&hub, &alice, "profile_definition_put", widen_args).await.unwrap();

    // 3. Narrow built-in `developer` (denying `fs_write`) even while `developer` is in allowed_profiles,
    //    then delete the override -> must NOT fail with `profile_in_use`, and approval diff must show
    //    `fs_write` in `tools_added` because reverting to built-in `developer` widens access!
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_put",
        json!({
            "name": "developer",
            "definition": { "extends": "developer", "deny_tools": ["fs_write"] }
        }),
    )
    .await;
    let del_err = reg
        .call(&hub, &alice, "profile_definition_delete", json!({ "name": "developer" }))
        .await
        .unwrap_err();
    let UaError::ApprovalRequired { approval_id: del_aid, .. } = del_err else {
        panic!("deleting a built-in override must park approval (not profile_in_use): {del_err:?}");
    };
    let del_row =
        hub.db().read(|c| ua_tools::approvals::get_with_cfg(c, hub.cfg(), "org-diff", del_aid)).unwrap();
    let del_disp = del_row.display.expect("delete display must be populated");
    let del_text = del_disp["diff"].as_str().expect("delete display.diff must be readable text");
    assert!(
        del_text.contains("+ tool: fs_write"),
        "deleting a narrowing built-in override must show `+ tool: fs_write`: {del_disp}"
    );
    let del_added = del_disp["structured_diff"]["tools_added"].as_array().unwrap();
    assert!(
        del_added.iter().any(|t| t == "fs_write"),
        "deleting a narrowing built-in override must show re-added tool `fs_write`: {del_disp}"
    );
    reg.call(&hub, &bob, "approval_resolve", json!({ "id": del_aid, "decision": "approve" })).await.unwrap();
    let deleted =
        reg.call(&hub, &alice, "profile_definition_delete", json!({ "name": "developer" })).await.unwrap();
    assert_eq!(deleted["status"], "deleted");
}

#[tokio::test]
async fn two_broken_profiles_can_be_repaired_individually_by_put_rollback_and_delete() {
    let (hub, reg) = test_hub();
    let (alice, bob) = seed_org_with_two_owners(
        &hub,
        "org-repair",
        &["approver", "developer", "reviewer", "writer", "public"],
    );

    // Create a valid v1 for `broken-a` and a valid v1 for `working-c` (needs `developer` tool `task_claim`).
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_put",
        json!({
            "name": "broken-a",
            "definition": { "mode": "allow_list", "allow_tools": ["task_list"] }
        }),
    )
    .await;
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_put",
        json!({
            "name": "working-c",
            "definition": { "mode": "allow_list", "allow_tools": ["task_list", "task_claim"] }
        }),
    )
    .await;

    // Simulate a hub upgrade that removed a tool named by TWO stored rows (`broken-a` and `broken-b`
    // overriding built-in `reviewer`).
    let now = ua_core::time::now();
    let broken_def = ProfileDef {
        mode: Some(ProfileMode::AllowList),
        allow_tools: vec!["task_list".into(), "removed_after_upgrade_tool".into()],
        ..Default::default()
    };
    let (broken_json, broken_sha) = canonical_definition(&broken_def).unwrap();
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE org_profiles SET version = 2, definition_json = ?1, definition_sha256 = ?2 \
                 WHERE org_id = 'org-repair' AND name = 'broken-a'",
                params![broken_json, broken_sha],
            )?;
            tx.execute(
                "INSERT INTO org_profiles (org_id, name, version, definition_json, definition_sha256, updated_by, updated_by_kind, updated_at) \
                 VALUES ('org-repair', 'reviewer', 1, ?1, ?2, 'seed', 'system', ?3)",
                params![broken_json, broken_sha, now],
            )?;
            Ok(())
        })
        .unwrap();
    hub.invalidate_org_profile_cache("org-repair");

    // 1. Both broken rows fail closed, while unrelated `working-c` stays usable.
    let cat = hub.org_profile_catalog("org-repair").unwrap();
    assert!(cat.resolve_name_for_org("org-repair", "broken-a").is_none());
    assert!(cat.resolve_name_for_org("org-repair", "reviewer").is_none());
    assert!(cat.resolve_name_for_org("org-repair", "working-c").is_some());

    // 2. `org_settings_update` removing `writer` (unused by `working-c`) MUST succeed even though
    //    two unrelated rows (`broken-a`, `reviewer`) are broken.
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "org_settings_update",
        json!({ "allowed_profiles": ["developer", "reviewer", "public", "approver"] }),
    )
    .await;

    // 3. `org_settings_update` removing `developer` MUST STILL fail because working `working-c` needs `task_claim`.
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

    // 4. Repair `broken-a` via `profile_definition_put` while `reviewer` is still broken -> MUST succeed!
    let fixed_a = approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_put",
        json!({
            "name": "broken-a",
            "definition": { "mode": "allow_list", "allow_tools": ["task_list", "profile_status"] }
        }),
    )
    .await;
    assert_eq!(fixed_a["status"], "committed");
    assert!(
        hub.org_profile_catalog("org-repair")
            .unwrap()
            .resolve_name_for_org("org-repair", "broken-a")
            .is_some()
    );

    // 5. Rollback `broken-a` to v1 while `reviewer` is STILL broken -> MUST also succeed!
    let rolled = approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_rollback",
        json!({ "name": "broken-a", "target_version": 1 }),
    )
    .await;
    assert_eq!(rolled["status"], "rolled_back");

    // 6. Repair the broken built-in `reviewer` override by deleting it -> MUST succeed!
    let deleted = approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_delete",
        json!({ "name": "reviewer" }),
    )
    .await;
    assert_eq!(deleted["status"], "deleted");
    assert!(
        hub.org_profile_catalog("org-repair")
            .unwrap()
            .resolve_name_for_org("org-repair", "reviewer")
            .is_some()
    );
}

#[tokio::test]
async fn default_org_config_profile_approval_diff_with_and_without_cfg_and_affected_children() {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.profile_definitions.insert(
        "cfg-base".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "profile_status".into()],
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "cfg-child".into(),
        ProfileDef {
            extends: Some("cfg-base".into()),
            allow_tools: vec!["memory_search".into()],
            ..Default::default()
        },
    );
    let (hub, reg) = test_hub_with_cfg(cfg);
    let owner = default_human(&hub, "hub-owner");
    let approver = default_human(&hub, "hub-approver");

    // Park a widening override on `cfg-base` adding ONLY `task_claim`.
    let put_args = json!({
        "name": "cfg-base",
        "definition": {
            "mode": "allow_list",
            "allow_tools": ["task_list", "profile_status", "task_claim"]
        }
    });
    let err = reg.call(&hub, &owner, "profile_definition_put", put_args.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = err else {
        panic!("expected ApprovalRequired, got {err:?}");
    };

    // 1. `approvals::get` without `cfg` MUST NOT fabricate a diff missing config.toml;
    //    it returns `diff: null` and a human-readable `note`.
    let row_no_cfg = hub.db().read(|c| ua_tools::approvals::get(c, DEFAULT_ORG, approval_id)).unwrap();
    let disp_no_cfg = row_no_cfg.display.expect("display must be populated");
    assert!(disp_no_cfg["diff"].is_null(), "without cfg in default org, diff must be null: {disp_no_cfg}");
    assert!(
        disp_no_cfg["note"].as_str().is_some_and(|n| n.contains("config")),
        "missing diff must carry explanatory note: {disp_no_cfg}"
    );

    // 2. `approvals::get_with_cfg` sees config.toml `cfg-base` + `cfg-child`:
    //    - target diff adds ONLY `task_claim` (NOT `task_list` or `profile_status`)
    //    - `affected_children` lists `cfg-child` with `task_claim` added
    //    - readable text `diff` names both `cfg-base` and `affected child profile: cfg-child`
    let row_with_cfg =
        hub.db().read(|c| ua_tools::approvals::get_with_cfg(c, hub.cfg(), DEFAULT_ORG, approval_id)).unwrap();
    let disp = row_with_cfg.display.expect("display must be populated");
    assert_eq!(disp["structured_diff"]["tools_added"], json!(["task_claim"]), "{disp}");
    assert_eq!(disp["structured_diff"]["tools_removed"], json!([]), "{disp}");
    let children = disp["affected_children"].as_array().expect("affected_children array");
    assert_eq!(children.len(), 1, "{disp}");
    assert_eq!(children[0]["name"], "cfg-child");
    assert_eq!(children[0]["diff"]["tools_added"], json!(["task_claim"]));
    let diff_text = disp["diff"].as_str().expect("diff text string");
    assert!(diff_text.contains("+ tool: task_claim"), "{diff_text}");
    assert!(diff_text.contains("--- affected child profile: cfg-child"), "{diff_text}");
    assert!(
        !diff_text.contains("+ tool: task_list"),
        "existing config.toml tool must not appear added: {diff_text}"
    );
    assert_eq!(disp["lines_added"], json!(2), "{disp}");
    assert_eq!(disp["lines_removed"], json!(0), "{disp}");

    // Apply the override, then park a delete -> diff must show ONLY `task_claim` removed
    // (reverting to config.toml `cfg-base`, NOT removing `task_list` / `profile_status`).
    reg.call(&hub, &approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    reg.call(&hub, &owner, "profile_definition_put", put_args).await.unwrap();

    let del_err =
        reg.call(&hub, &owner, "profile_definition_delete", json!({ "name": "cfg-base" })).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id: del_aid, .. } = del_err else {
        panic!("expected ApprovalRequired, got {del_err:?}");
    };
    let del_row =
        hub.db().read(|c| ua_tools::approvals::get_with_cfg(c, hub.cfg(), DEFAULT_ORG, del_aid)).unwrap();
    let del_disp = del_row.display.expect("delete display");
    assert_eq!(del_disp["structured_diff"]["tools_removed"], json!(["task_claim"]), "{del_disp}");
    assert_eq!(del_disp["structured_diff"]["tools_added"], json!([]), "{del_disp}");
    let del_children = del_disp["affected_children"].as_array().unwrap();
    assert_eq!(del_children.len(), 1, "{del_disp}");
    assert_eq!(del_children[0]["name"], "cfg-child");
    assert_eq!(del_children[0]["diff"]["tools_removed"], json!(["task_claim"]));
}

#[tokio::test]
async fn nested_db_caller_check_agent_capability_does_not_deadlock_on_in_memory_db() {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.profiles.insert("cap-agent".into(), "developer".into());
    let (hub, reg) = test_hub_with_cfg(cfg);
    let owner = default_human(&hub, "hub-owner");
    let task = reg
        .call(
            &hub,
            &owner,
            "task_add",
            json!({ "title": "cap-check-task", "notes": "[requires: task_list]" }),
        )
        .await
        .unwrap();
    let tid = task["id"].as_i64().unwrap();
    // `check_agent_capability` runs inside `db.read_async` on an in-memory DB:
    // calling `org_profile_catalog_on_conn` on the held connection must not deadlock.
    let res = reg
        .call(&hub, &owner, "check_agent_capability", json!({ "task_id": tid, "agent_label": "cap-agent" }))
        .await
        .unwrap();
    assert_eq!(res["capable"], json!(true), "{res}");
}

#[tokio::test]
async fn allowed_profiles_admission_referential_safety_and_rollback() {
    let (hub, reg) = test_hub();
    let (alice, bob) =
        seed_org_with_two_owners(&hub, "org-d", &["approver", "developer", "reviewer", "public"]);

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
        json!({ "allowed_profiles": ["developer", "reviewer", "public", "approver", "triage-only"] }),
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
        json!({ "allowed_profiles": ["developer", "reviewer", "public", "approver"] }),
    )
    .await;
    assert_eq!(rem_in_use.reason_code(), Some("profile_in_use"), "{rem_in_use:?}");

    // 6. Remove office reference -> remove from allowed_profiles -> delete succeeds with tombstone v4!
    // `org_office_register` refuses an existing office slug and there is no office edit/delete
    // tool yet, so this test clears the office's profile reference directly in SQL.
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE offices SET profiles = '[\"reviewer\"]' WHERE org_id = 'org-d' AND slug = 'triage'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "org_settings_update",
        json!({ "allowed_profiles": ["developer", "reviewer", "public", "approver"] }),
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
    let (alice_b, _) =
        seed_org_with_two_owners(&hub, "org-e", &["approver", "developer", "reviewer", "public"]);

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

#[tokio::test]
async fn skill_assign_refuses_profile_deleted_before_commit_and_delete_description_matches_overrides() {
    let (hub, reg) = test_hub();
    let owner = default_human(&hub, "hub-owner");
    let approver = default_human(&hub, "hub-approver");

    // Verify profile_definition_delete tool description states override revert behaviour.
    let del_meta = reg.get("profile_definition_delete").expect("profile_definition_delete registered");
    assert!(
        del_meta.description.contains("override") && del_meta.description.contains("reverts"),
        "profile_definition_delete description should cover override revert behaviour: {}",
        del_meta.description
    );

    // Create a custom profile and a published skill version in the default org.
    approve_and_retry(
        &hub,
        &reg,
        &owner,
        &approver,
        "profile_definition_put",
        json!({
            "name": "skill-prof",
            "definition": {
                "description": "temporary profile for skill assign race check",
                "mode": "allow_list",
                "allow_tools": ["task_list"]
            }
        }),
    )
    .await;
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO skill_versions (org_id, name, version, content_hash, source, content, published_by, published_at) \
                 VALUES ('default', 'review-diff', 1, 'deadbeef', 'manual', '# review', 'hub-owner', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();

    // Park skill assignment against `skill-prof` and approve it.
    let assign_args = json!({
        "action": "assign",
        "params": {
            "skill_name": "review-diff",
            "target_type": "profile",
            "target": "skill-prof"
        }
    });
    let parked = reg.call(&hub, &owner, "skill_registry", assign_args.clone()).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = parked else {
        panic!("expected ApprovalRequired for skill assign, got {parked:?}");
    };
    reg.call(&hub, &approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();

    // Delete `skill-prof` before the approved assignment commits.
    approve_and_retry(
        &hub,
        &reg,
        &owner,
        &approver,
        "profile_definition_delete",
        json!({ "name": "skill-prof" }),
    )
    .await;

    // Re-invoking `skill_registry(assign)` resolves the target inside the write
    // transaction (`profile_target_on_conn`) and refuses the deleted profile.
    let err = reg.call(&hub, &owner, "skill_registry", assign_args).await.unwrap_err();
    assert_eq!(err.code(), "invalid_argument", "{err:?}");
    assert!(err.to_string().contains("unknown profile"), "{err:?}");

    let count: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM skill_assignments WHERE org_id = 'default' AND target = 'skill-prof'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(count, 0, "deleted profile must not receive a dangling skill_assignments row");
}

#[tokio::test]
async fn task_3259_definition_read_denies_and_session_bind_enforces_allowed_profiles() {
    let (hub, reg) = test_hub();
    let (alice, bob) =
        seed_org_with_two_owners(&hub, "org-3259", &["approver", "developer", "reviewer", "public"]);

    // 1. Item 1: `developer`, `lead`, and `reviewer` are denied `profile_definition_list`
    //    and `profile_definition_get` (`profile_denied`), while keeping `profile_status`.
    //    `coordinator` and `operator` retain read access.
    for (label, profile) in
        [("dev-1", Profile::Developer), ("lead-1", Profile::Lead), ("rev-1", Profile::Reviewer)]
    {
        let caller = Caller {
            label: label.into(),
            kind: ActorKind::Agent,
            profile,
            enforce_profile: true,
            session_key: Some(format!("sess-{label}")),
            transport: Transport::Mcp,
            org_id: DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };
        let list_err = reg.call(&hub, &caller, "profile_definition_list", json!({})).await.unwrap_err();
        assert_eq!(list_err.reason_code(), Some("profile_denied"), "{label}: {list_err:?}");
        let get_err = reg
            .call(&hub, &caller, "profile_definition_get", json!({ "name": "developer" }))
            .await
            .unwrap_err();
        assert_eq!(get_err.reason_code(), Some("profile_denied"), "{label}: {get_err:?}");
        let st = reg.call(&hub, &caller, "profile_status", json!({})).await.unwrap();
        assert_eq!(st["identity"], label);
    }

    for (label, profile) in [("coord-1", Profile::Coordinator), ("op-1", Profile::Operator)] {
        let caller = Caller {
            label: label.into(),
            kind: ActorKind::Agent,
            profile,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Mcp,
            org_id: DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };
        assert!(reg.call(&hub, &caller, "profile_definition_list", json!({})).await.is_ok());
        assert!(
            reg.call(&hub, &caller, "profile_definition_get", json!({ "name": "developer" })).await.is_ok()
        );
    }

    // 2. Item 2 (non-default org): `profile_activate` refuses both a built-in outside
    //    `orgs.allowed_profiles` (`research`) and an unadmitted custom profile (`triage-narrow`),
    //    writing nothing to `session_profiles`.
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "profile_definition_put",
        json!({
            "name": "triage-narrow",
            "definition": { "mode": "allow_list", "allow_tools": ["task_list", "profile_status"] }
        }),
    )
    .await;

    let org_agent = Caller {
        label: "org3259-worker".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("sess-a".into()),
        transport: Transport::Mcp,
        org_id: "org-3259".into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    for target in ["research", "triage-narrow"] {
        let err =
            reg.call(&hub, &org_agent, "profile_activate", json!({ "profile": target })).await.unwrap_err();
        assert_eq!(err.reason_code(), Some("profile_not_allowed"), "{target}: {err:?}");
    }
    let count: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM session_profiles WHERE org_id = 'org-3259'", [], |r| {
                r.get(0)
            })?)
        })
        .unwrap();
    assert_eq!(count, 0, "refused profile_activate must write nothing to session_profiles");

    // Admitting `triage-narrow` via governed `org_settings_update` lets `profile_activate` succeed.
    approve_and_retry(
        &hub,
        &reg,
        &alice,
        &bob,
        "org_settings_update",
        json!({ "allowed_profiles": ["developer", "reviewer", "public", "approver", "triage-narrow"] }),
    )
    .await;
    let ok =
        reg.call(&hub, &org_agent, "profile_activate", json!({ "profile": "triage-narrow" })).await.unwrap();
    assert_eq!(ok["profile"], "triage-narrow");

    // 3. Existing `session_profiles` row whose profile is no longer in `orgs.allowed_profiles`
    //    must fail closed on resolve (no silent fallback to `developer`) AND refuse re-activate.
    let now = ua_core::time::now();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO session_profiles (org_id, identity, session_key, profile, updated_at) \
                 VALUES ('org-3259', 'legacy-worker', 'sess-legacy', 'research', ?1)",
                params![now],
            )?;
            Ok(())
        })
        .unwrap();
    let resolved_sync =
        ua_tools::sessions::resolve_profile_for(&hub, "org-3259", "legacy-worker", None, Some("sess-legacy"));
    let resolved_async = ua_tools::sessions::resolve_profile_for_async(
        &hub,
        "org-3259",
        "legacy-worker",
        None,
        Some("sess-legacy"),
    )
    .await;
    assert_eq!(resolved_sync, Profile::Custom("__profile_not_allowed".into()));
    assert_eq!(resolved_async, Profile::Custom("__profile_not_allowed".into()));
    let stale_caller = Caller {
        label: "legacy-worker".into(),
        kind: ActorKind::Agent,
        profile: resolved_async,
        enforce_profile: true,
        session_key: Some("sess-legacy".into()),
        transport: Transport::Mcp,
        org_id: "org-3259".into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    assert!(!hub.allows_tool(&stale_caller, "task_list"), "disallowed bound row must fail closed");
    let call_err = reg.call(&hub, &stale_caller, "task_list", json!({})).await.unwrap_err();
    assert_eq!(call_err.reason_code(), Some("profile_denied"), "{call_err:?}");
    let legacy_coord = Caller { profile: Profile::Coordinator, ..stale_caller };
    let rebind_err = reg
        .call(&hub, &legacy_coord, "profile_activate", json!({ "profile": "research" }))
        .await
        .unwrap_err();
    assert_eq!(rebind_err.reason_code(), Some("profile_not_allowed"), "{rebind_err:?}");

    // 4. Corrupt `orgs.allowed_profiles` JSON (passes SQLite CHECK as JSON array, fails
    //    `Vec<String>` decode) or missing org fails closed on bind/resolve and writes nothing.
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-badjson', 'org-badjson', 'Bad JSON Org', 'active', '[123]', ?1)",
                params![now],
            )?;
            Ok(())
        })
        .unwrap();
    let bad_caller = Caller {
        label: "bad-worker".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("sess-bad".into()),
        transport: Transport::Mcp,
        org_id: "org-badjson".into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    assert!(
        reg.call(&hub, &bad_caller, "profile_activate", json!({ "profile": "developer" })).await.is_err()
    );
    let missing_caller = Caller { org_id: "org-does-not-exist".into(), ..bad_caller };
    assert!(
        reg.call(&hub, &missing_caller, "profile_activate", json!({ "profile": "developer" })).await.is_err()
    );
    let bad_rows: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM session_profiles WHERE org_id IN ('org-badjson', 'org-does-not-exist')",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(bad_rows, 0, "corrupt or missing org must write nothing to session_profiles");
}
