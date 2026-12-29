//! Integration tests for `#2743` Slice 1 (`docs/profiles.md` §9):
//! - Strict registry validation at hub startup (`[profile_definitions.<name>]`)
//! - Exact capability subset containment (tools, actions, constraints) replacing `Profile::rank()`
//! - Behavioral constraint parity across custom profiles (retiring 8 hardcoded `Profile::` checks)
//! - Organization membership ceilings (`auditor` read-only fence) winning over custom profiles
//! - `Registry::visible_to` / `Registry::call` parity under custom profiles and policy overlays.

use std::collections::BTreeMap;

use rusqlite::params;
use serde_json::json;
use ua_core::identity::Transport;
use ua_core::{
    ActorKind, Caller, Config, DEFAULT_ORG, Profile, ProfileConstraintsPatch, ProfileDef, ProfileMode,
    VaultWriteScope,
};
use ua_tools::{Hub, builtin_registry};

fn make_cfg(dir: &tempfile::TempDir) -> Config {
    let mut cfg = Config::for_home(dir.path().to_path_buf());
    cfg.enforce_auth = true;
    cfg.human_identities = vec!["operator".into()];
    cfg
}

fn agent(label: &str, profile: Profile) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile,
        enforce_profile: true,
        session_key: Some("sess-1".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

#[test]
fn strict_startup_validation_refuses_bad_profile_definitions() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Unknown tool in allow_tools or deny_tools -> refused.
    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions.insert(
        "bad-allow".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "no_such_tool".into()],
            ..Default::default()
        },
    );
    let err = Hub::in_memory(cfg).err().expect("unknown allow_tools must fail").to_string();
    assert!(err.contains("no_such_tool"), "{err}");

    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions.insert(
        "bad-deny".into(),
        ProfileDef {
            extends: Some("developer".into()),
            deny_tools: vec!["not_a_real_tool".into()],
            ..Default::default()
        },
    );
    let err = Hub::in_memory(cfg).err().expect("unknown deny_tools must fail").to_string();
    assert!(err.contains("not_a_real_tool"), "{err}");

    // 2. Unknown action or non-manager in allow_actions -> refused.
    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions.insert(
        "bad-action".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["plan_manage".into()],
            allow_actions: BTreeMap::from([("plan_manage".into(), vec!["list".into(), "bogus".into()])]),
            ..Default::default()
        },
    );
    let err = Hub::in_memory(cfg).err().expect("unknown action must fail").to_string();
    assert!(err.contains("bogus"), "{err}");

    // 3. Action for a manager not in effective tools -> refused.
    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions.insert(
        "missing-mgr".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into()],
            allow_actions: BTreeMap::from([("plan_manage".into(), vec!["list".into()])]),
            ..Default::default()
        },
    );
    let err = Hub::in_memory(cfg).err().expect("allow_actions for absent manager must fail").to_string();
    assert!(err.contains("plan_manage"), "{err}");

    // 4. Reserved names (`acp-session`, legacy aliases) & bad slugs -> refused.
    for bad in ["acp-session", "BadSlug", "a", "a--b"]
        .into_iter()
        .chain(Profile::LEGACY_ALIASES.iter().map(|(alias, _)| *alias))
    {
        let mut cfg = make_cfg(&dir);
        cfg.profile_definitions.insert(
            bad.into(),
            ProfileDef {
                mode: Some(ProfileMode::AllowList),
                allow_tools: vec!["task_list".into()],
                ..Default::default()
            },
        );
        assert!(Hub::in_memory(cfg).is_err(), "{bad} must be refused");
    }

    // 5. Cyclic `extends` and depth > 4 -> refused.
    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions
        .insert("cycle-a".into(), ProfileDef { extends: Some("cycle-b".into()), ..Default::default() });
    cfg.profile_definitions
        .insert("cycle-b".into(), ProfileDef { extends: Some("cycle-a".into()), ..Default::default() });
    let err = Hub::in_memory(cfg).err().expect("cycle must fail").to_string();
    assert!(err.contains("cyclic"), "{err}");

    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions
        .insert("d1".into(), ProfileDef { extends: Some("research".into()), ..Default::default() });
    cfg.profile_definitions
        .insert("d2".into(), ProfileDef { extends: Some("d1".into()), ..Default::default() });
    cfg.profile_definitions
        .insert("d3".into(), ProfileDef { extends: Some("d2".into()), ..Default::default() });
    cfg.profile_definitions
        .insert("d4".into(), ProfileDef { extends: Some("d3".into()), ..Default::default() });
    cfg.profile_definitions
        .insert("d5".into(), ProfileDef { extends: Some("d4".into()), ..Default::default() });
    let err = Hub::in_memory(cfg).err().expect("depth > 4 must fail").to_string();
    assert!(err.contains("depth"), "{err}");

    // 6. `read_only_only = true` with a write tool or `mode = allow_all` -> refused.
    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions.insert(
        "ro-broken".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "task_add".into()],
            constraints: ProfileConstraintsPatch { read_only_only: Some(true), ..Default::default() },
            ..Default::default()
        },
    );
    let err = Hub::in_memory(cfg).err().expect("read_only_only with task_add must fail").to_string();
    assert!(err.contains("task_add"), "{err}");

    // 7. Unknown profile name in `[profiles]` -> refused.
    let mut cfg = make_cfg(&dir);
    cfg.profiles.insert("builder-1".into(), "undefined-custom".into());
    let err = Hub::in_memory(cfg).err().expect("unknown [profiles] entry must fail").to_string();
    assert!(err.contains("undefined-custom"), "{err}");
}

#[tokio::test]
async fn custom_profile_subset_containment_and_visible_call_parity() {
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(
        &policy_path,
        "version: 1\nprofile_defaults:\n  narrowed-agent: triage-readonly\n  incomp-agent: reviewer\nrules:\n  - name: dummy\n    type: tool\n    tool: relay_manage\n    action: deny\n",
    )
    .unwrap();

    let mut cfg = make_cfg(&dir);
    cfg.policy_file = Some(policy_path.clone());
    cfg.profile_definitions.insert(
        "triage-readonly".into(),
        ProfileDef {
            description: Some("Read-only queue and plan inspection".into()),
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "plan_manage".into(), "profile_status".into()],
            allow_actions: BTreeMap::from([("plan_manage".into(), vec!["list".into(), "get".into()])]),
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "strict-readonly".into(),
        ProfileDef {
            description: Some("Strictly read-only tools".into()),
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "profile_status".into()],
            constraints: ProfileConstraintsPatch { read_only_only: Some(true), ..Default::default() },
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "triage-plus-write".into(),
        ProfileDef {
            extends: Some("triage-readonly".into()),
            allow_tools: vec!["task_add".into()],
            ..Default::default()
        },
    );
    cfg.profiles.insert("dev-agent".into(), "developer".into());
    cfg.profiles.insert("narrowed-agent".into(), "developer".into());
    cfg.profiles.insert("incomp-agent".into(), "developer".into());
    cfg.profiles.insert("res-agent".into(), "research".into());

    cfg.human_identities.push("approver".into());
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();

    // Exact subset containment checks.
    let cat = hub.profile_catalog();
    let triage = Profile::Custom("triage-readonly".into());
    let triage_w = Profile::Custom("triage-plus-write".into());
    assert!(cat.is_subset_of(&triage, &Profile::Developer));
    assert!(cat.is_subset_of(&triage, &triage_w));
    assert!(!cat.is_subset_of(&triage_w, &triage));
    // Built-in partial order: research and remote-assistant are incomparable (closed rank() bug!).
    assert!(!cat.is_subset_of(&Profile::RemoteAssistant, &Profile::Research));
    assert!(!cat.is_subset_of(&Profile::Research, &Profile::RemoteAssistant));
    assert!(!cat.is_subset_of(&Profile::Public, &Profile::RemoteAssistant));
    assert!(!cat.is_subset_of(&Profile::RemoteAssistant, &Profile::Public));
    assert!(cat.is_subset_of(&Profile::Public, &Profile::Research));
    assert!(cat.is_subset_of(&Profile::Research, &Profile::Developer));

    // Custom profile sees & calls only its resolved tools/actions (including routed `plan_list`).
    let triager = agent("dev-agent", triage.clone());
    let vis: Vec<&str> = reg.visible_to(&hub, &triager).into_iter().map(|t| t.name).collect();
    assert_eq!(vis, vec!["plan_manage", "profile_status", "task_list"]);
    assert!(reg.call(&hub, &triager, "task_list", json!({})).await.is_ok());
    assert!(reg.call(&hub, &triager, "plan_manage", json!({ "action": "list" })).await.is_ok());
    assert!(
        reg.call(&hub, &triager, "plan_manage", json!({ "action": "create", "title": "x" })).await.is_err()
    );
    assert!(reg.call(&hub, &triager, "task_add", json!({ "title": "x" })).await.is_err());

    // `#3259`: `profile_activate` enforces `orgs.allowed_profiles` uniformly,
    // including default-org `config.toml` custom profiles (no escape hatch).
    let lead_caller = Caller { profile: Profile::Coordinator, ..agent("dev-agent", Profile::Developer) };
    let unadmitted = reg
        .call(&hub, &lead_caller, "profile_activate", json!({ "profile": "triage-readonly" }))
        .await
        .unwrap_err();
    assert_eq!(unadmitted.reason_code(), Some("profile_not_allowed"), "{unadmitted:?}");

    // Bind an existing human session to `operator` BEFORE updating `allowed_profiles`
    // in the default org: admitting a custom profile must NOT drop `operator`, and
    // existing + new `operator` activations must keep working afterwards.
    let owner = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: Some("sess-op-existing".into()),
        transport: Transport::Cli,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    reg.call(&hub, &owner, "profile_activate", json!({ "profile": "operator" })).await.unwrap();
    assert_eq!(
        ua_tools::sessions::resolve_profile_for_async(
            &hub,
            DEFAULT_ORG,
            "operator",
            None,
            Some("sess-op-existing"),
        )
        .await,
        Profile::Operator
    );

    // Admit `triage-readonly` through the governed `org_settings_update` path
    // in the default org (accepts config.toml custom profile names; excludes
    // reserved `acp-session` and `operator` from caller input per `validate_allowed_profiles`,
    // while `update_settings` preserves already-stored default-org reserved names).
    let mut allowed: Vec<String> = hub
        .db()
        .read(|c| {
            ua_store::org::OrgRead::allowed_profiles(&mut ua_store::org::SqliteOrg::new(c), DEFAULT_ORG)
        })
        .unwrap()
        .into_iter()
        .filter(|p| p != "acp-session" && p != "operator")
        .collect();
    allowed.push("triage-readonly".into());
    let approver = Caller { label: "approver".into(), session_key: None, ..owner.clone() };
    let update_args = json!({ "allowed_profiles": allowed });
    let parked = reg.call(&hub, &owner, "org_settings_update", update_args.clone()).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id, .. } = parked else {
        panic!("expected ApprovalRequired for org_settings_update, got {parked:?}");
    };
    reg.call(&hub, &approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    reg.call(&hub, &owner, "org_settings_update", update_args).await.unwrap();

    // Default org still retains `operator`: existing `operator` binding still resolves,
    // and a human can still activate `operator` on a new session.
    assert_eq!(
        ua_tools::sessions::resolve_profile_for_async(
            &hub,
            DEFAULT_ORG,
            "operator",
            None,
            Some("sess-op-existing"),
        )
        .await,
        Profile::Operator
    );
    let owner_new = Caller { session_key: Some("sess-op-new".into()), ..owner.clone() };
    let op_act =
        reg.call(&hub, &owner_new, "profile_activate", json!({ "profile": "operator" })).await.unwrap();
    assert_eq!(op_act["profile"], json!("operator"));
    // Passing a reserved name directly in `allowed_profiles` is still refused after approval.
    let bad_args = json!({ "allowed_profiles": ["developer", "operator"] });
    let parked_bad = reg.call(&hub, &owner, "org_settings_update", bad_args.clone()).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id: bad_aid, .. } = parked_bad else {
        panic!("expected ApprovalRequired for org_settings_update, got {parked_bad:?}");
    };
    reg.call(&hub, &approver, "approval_resolve", json!({ "id": bad_aid, "decision": "approve" }))
        .await
        .unwrap();
    let bad_reserved = reg.call(&hub, &owner, "org_settings_update", bad_args).await.unwrap_err();
    assert_eq!(bad_reserved.code(), "invalid_argument", "{bad_reserved:?}");

    // Now `profile_activate` allows exact subset (`developer -> triage-readonly`),
    // and still refuses non-subset (`research -> remote-assistant`).
    let ok = reg
        .call(&hub, &lead_caller, "profile_activate", json!({ "profile": "triage-readonly" }))
        .await
        .unwrap();
    assert_eq!(ok["profile"], json!("triage-readonly"));

    let res_caller = Caller { profile: Profile::Coordinator, ..agent("res-agent", Profile::Research) };
    let err = reg
        .call(&hub, &res_caller, "profile_activate", json!({ "profile": "remote-assistant" }))
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("profile_escalation"), "{err:?}");

    // `visible_to` and `call` agree under narrowed policy overlay (`narrowed-agent` -> `triage-readonly`).
    let narrowed = agent("narrowed-agent", Profile::Developer);
    let narrowed_vis: Vec<&str> = reg.visible_to(&hub, &narrowed).into_iter().map(|t| t.name).collect();
    assert_eq!(narrowed_vis, vec!["plan_manage", "profile_status", "task_list"]);
    let err =
        reg.call(&hub, &narrowed, "task_add", json!({ "title": "blocked by overlay" })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("profile_denied"), "{err:?}");

    // Incomparable activated (`research`) + policy overlay (`reviewer`) intersects cleanly:
    // `vault_write` denied by both, `task_add` denied by both, `task_list` allowed by both,
    // `coordination_manage` allowed by research but denied by reviewer -> denied in both visible_to and call!
    let incomp = agent("incomp-agent", Profile::Research);
    let incomp_vis: Vec<&str> = reg.visible_to(&hub, &incomp).into_iter().map(|t| t.name).collect();
    assert!(incomp_vis.contains(&"task_list"));
    assert!(!incomp_vis.contains(&"coordination_manage"));
    let err =
        reg.call(&hub, &incomp, "coordination_manage", json!({ "action": "agent_list" })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("profile_denied"), "{err:?}");
}

#[tokio::test]
async fn behavioral_constraints_inherit_and_auditor_ceiling_wins() {
    let dir = tempfile::tempdir().unwrap();
    let vault_root = dir.path().join("vault");
    std::fs::create_dir_all(vault_root.join("Wiki")).unwrap();
    std::fs::create_dir_all(vault_root.join("Notes")).unwrap();
    std::fs::write(vault_root.join("Wiki/ok.md"), "# ok\n").unwrap();
    std::fs::write(vault_root.join("Notes/private.md"), "# secret\n").unwrap();

    let mut cfg = make_cfg(&dir);
    cfg.vault_path = Some(vault_root);
    cfg.vault_write_dirs = vec!["Wiki".into(), "Notes".into(), "Logs".into()];
    cfg.profile_definitions.insert(
        "custom-curator".into(),
        ProfileDef { extends: Some("remote-vault-curator".into()), ..Default::default() },
    );
    cfg.profile_definitions.insert(
        "custom-reviewer".into(),
        ProfileDef { extends: Some("reviewer".into()), ..Default::default() },
    );
    cfg.profile_definitions.insert(
        "custom-writer".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "task_add".into()],
            ..Default::default()
        },
    );
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();

    // 1. Custom profile extending `remote-vault-curator` inherits `vault_write_scope = curated_only`.
    let cur = agent("curator-1", Profile::Custom("custom-curator".into()));
    assert_eq!(
        hub.resolve_profile(&cur.profile).unwrap().constraints.vault_write_scope,
        VaultWriteScope::CuratedOnly
    );
    assert!(reg.call(&hub, &cur, "vault_read", json!({ "path": "Wiki/ok.md" })).await.is_ok());
    let err = reg.call(&hub, &cur, "vault_read", json!({ "path": "Notes/private.md" })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("profile_vault_scope"), "{err:?}");

    // 2. Custom profile extending `reviewer` inherits `task_edit_other_claims = false` and denies `crew_intervene`.
    let dev = agent("builder-1", Profile::Developer);
    let tid = reg.call(&hub, &dev, "task_add", json!({ "title": "claimed" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub, &dev, "task_claim", json!({ "id": tid })).await.unwrap();

    let rev = agent("rev-1", Profile::Custom("custom-reviewer".into()));
    let err = reg.call(&hub, &rev, "task_update", json!({ "id": tid, "title": "hijack" })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("reviewer_claimed_task"), "{err:?}");
    let err = reg
        .call(&hub, &rev, "crew_intervene", json!({ "session_id": "s1", "message": "hi" }))
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("profile_denied"), "{err:?}");

    // 3. Organization `auditor` membership ceiling still wins over a custom profile granting `task_add`.
    hub.db()
        .write_async(|tx| {
            tx.execute(
                "INSERT INTO users (id, status, created_at) VALUES ('u-aud', 'active', '2026-12-22T00:00:00+00:00')",
                [],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES ('default', 'u-aud', 'auditor-1', 'auditor', 'system', '2026-12-22T00:00:00+00:00')",
                params![],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let auditor = Caller {
        label: "auditor-1".into(),
        kind: ActorKind::Human,
        profile: Profile::Custom("custom-writer".into()),
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(ua_core::PrincipalKind::User),
        principal_id: Some("u-aud".into()),
        oauth: None,
    };
    assert!(reg.call(&hub, &auditor, "task_list", json!({})).await.is_ok());
    let err =
        reg.call(&hub, &auditor, "task_add", json!({ "title": "blocked by auditor" })).await.unwrap_err();
    assert_eq!(err.code(), "denied", "{err:?}");
}

#[tokio::test]
async fn intersected_ceiling_enforced_inside_handlers_and_server_helpers() {
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(
        &policy_path,
        "version: 1\nenabled: true\nprofile_defaults:\n  inter-constraint: reviewer\n  inter-handler: hold-no-update\nrules:\n  - name: allow-all\n    type: tool\n    tool: '*'\n    action: allow\n",
    )
    .unwrap();

    let mut cfg = make_cfg(&dir);
    cfg.policy_file = Some(policy_path);
    cfg.profiles.insert("inter-constraint".into(), "developer".into());
    cfg.profiles.insert("inter-handler".into(), "developer".into());

    // Custom profile with `task_update` (task_edit_other_claims = true) + `fs_write`
    // (which `reviewer` lacks). Intersected with `reviewer` overlay: keeps `task_update`,
    // drops `fs_write`, and enforces `task_edit_other_claims = false` inside `task_update`.
    cfg.profile_definitions.insert(
        "task-and-fs".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "task_update".into(), "fs_write".into()],
            ..Default::default()
        },
    );

    // Two incomparable subsets of `developer`, both granting `coordination_manage:task_hold`,
    // only one granting `task_update`, the other granting `task_add`.
    // Intersected ceiling admits `coordination_manage(action="task_hold")` into the handler,
    // where `ctx.allows_tool("task_update")` must see the intersected ceiling and refuse.
    let mut hold_actions = BTreeMap::new();
    hold_actions.insert("coordination_manage".into(), vec!["task_hold".into()]);
    cfg.profile_definitions.insert(
        "hold-with-update".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["coordination_manage".into(), "task_update".into(), "task_list".into()],
            allow_actions: hold_actions.clone(),
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "hold-no-update".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["coordination_manage".into(), "task_add".into(), "task_list".into()],
            allow_actions: hold_actions,
            ..Default::default()
        },
    );

    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();

    // Seed a claimed task and an unclaimed task.
    let dev = agent("builder-1", Profile::Developer);
    let claimed_tid = reg.call(&hub, &dev, "task_add", json!({ "title": "claimed" })).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    reg.call(&hub, &dev, "task_claim", json!({ "id": claimed_tid })).await.unwrap();
    let free_tid =
        reg.call(&hub, &dev, "task_add", json!({ "title": "free" })).await.unwrap()["id"].as_i64().unwrap();

    // (a) Intersected constraint inside `task_update` + server helper `hub.allows_tool`.
    let c_constraint = agent("inter-constraint", Profile::Custom("task-and-fs".into()));
    assert!(hub.allows_tool(&c_constraint, "task_update"));
    assert!(!hub.allows_tool(&c_constraint, "fs_write"));
    let err = reg
        .call(&hub, &c_constraint, "task_update", json!({ "id": claimed_tid, "title": "hijack" }))
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("reviewer_claimed_task"), "{err:?}");
    assert!(
        reg.call(&hub, &c_constraint, "task_update", json!({ "id": free_tid, "title": "renamed" }))
            .await
            .is_ok()
    );

    // (b) Intersected `ctx.allows_tool("task_update")` inside `governance::holds::task_hold`.
    let c_handler = agent("inter-handler", Profile::Custom("hold-with-update".into()));
    assert!(hub.allows_tool(&c_handler, "coordination_manage"));
    assert!(hub.allows_action(&c_handler, "coordination_manage", "task_hold"));
    assert!(!hub.allows_tool(&c_handler, "task_update"));
    assert!(!hub.allows_tool(&c_handler, "task_add"));
    let err = reg
        .call(
            &hub,
            &c_handler,
            "coordination_manage",
            json!({ "action": "task_hold", "params": { "root_task_id": free_tid } }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("profile_denied"), "{err:?}");
    assert!(err.to_string().contains("task_update"), "{err:?}");
}

#[tokio::test]
async fn non_default_org_ignores_default_org_overrides_and_custom_profiles() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = make_cfg(&dir);
    // Widen default-org `public` to include `memory_search`, narrow default-org `developer`
    // to deny `task_add`, and define a default-org custom profile `triage-readonly`.
    cfg.profile_definitions.insert(
        "public".into(),
        ProfileDef {
            extends: Some("public".into()),
            allow_tools: vec!["memory_search".into()],
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "developer".into(),
        ProfileDef {
            extends: Some("developer".into()),
            deny_tools: vec!["task_add".into()],
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "triage-readonly".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "profile_status".into()],
            ..Default::default()
        },
    );

    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();

    // Seed a second active organization `org-b`.
    hub.db()
        .write_async(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', 'active', '[\"developer\",\"public\",\"coordinator\"]', '2026-12-22T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let org_agent =
        |org: &str, label: &str, profile: Profile| Caller { org_id: org.into(), ..agent(label, profile) };

    // Default org sees the overrides and custom profile.
    let def_pub = org_agent(DEFAULT_ORG, "def-pub", Profile::Public);
    assert!(hub.allows_tool(&def_pub, "memory_search"));
    assert!(reg.call(&hub, &def_pub, "memory_search", json!({ "query": "hi" })).await.is_ok());

    let def_dev = org_agent(DEFAULT_ORG, "def-dev", Profile::Developer);
    assert!(!hub.allows_tool(&def_dev, "task_add"));
    let err =
        reg.call(&hub, &def_dev, "task_add", json!({ "title": "denied in default" })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("profile_denied"), "{err:?}");

    let def_custom = org_agent(DEFAULT_ORG, "def-custom", Profile::Custom("triage-readonly".into()));
    assert!(reg.call(&hub, &def_custom, "task_list", json!({})).await.is_ok());

    // Non-default org (`org-b`) resolves strictly against the 11 compiled built-ins:
    // 1. Widened default-org `public` override never reaches `org-b`.
    let b_pub = org_agent("org-b", "b-pub", Profile::Public);
    assert!(!hub.allows_tool(&b_pub, "memory_search"));
    assert!(!reg.visible_to(&hub, &b_pub).iter().any(|t| t.name == "memory_search"));
    let err = reg.call(&hub, &b_pub, "memory_search", json!({ "query": "hi" })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("profile_denied"), "{err:?}");

    // 2. Narrowed default-org `developer` override does not restrict `org-b`.
    let b_dev = org_agent("org-b", "b-dev", Profile::Developer);
    assert!(hub.allows_tool(&b_dev, "task_add"));
    assert!(reg.call(&hub, &b_dev, "task_add", json!({ "title": "allowed in org-b" })).await.is_ok());

    // 3. Default-org custom profile fails closed in `org-b` and cannot be activated there.
    let b_custom = org_agent("org-b", "b-custom", Profile::Custom("triage-readonly".into()));
    assert!(!hub.allows_tool(&b_custom, "task_list"));
    assert!(reg.visible_to(&hub, &b_custom).is_empty());
    let err = reg.call(&hub, &b_custom, "task_list", json!({})).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("profile_denied"), "{err:?}");

    let b_coord = org_agent("org-b", "b-coord", Profile::Coordinator);
    let err = reg
        .call(&hub, &b_coord, "profile_activate", json!({ "profile": "triage-readonly" }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument", "{err:?}");
}

#[tokio::test]
async fn builtin_catalog_parity_and_deny_tools_blocks_routed_actions() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions.insert(
        "dev-no-plan-delete".into(),
        ProfileDef {
            extends: Some("developer".into()),
            deny_tools: vec!["plan_delete".into()],
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "deny-wins-over-allow-actions".into(),
        ProfileDef {
            extends: Some("developer".into()),
            deny_tools: vec!["plan_delete".into()],
            allow_actions: BTreeMap::from([("plan_manage".into(), vec!["list".into(), "delete".into()])]),
            ..Default::default()
        },
    );
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();
    let catalog = hub.profile_catalog();
    let universe = catalog.universe();

    // 1. Exhaustive parity over every built-in × tool × manager action × routed standalone target.
    for p in Profile::ALL {
        let resolved = catalog.resolve_builtin(&p).expect("every built-in must compile");
        for t in &universe.registered_tools {
            assert_eq!(resolved.allows_tool(t), p.allows_tool(t), "allows_tool mismatch for {p} on {t}");
        }
        for (mgr, spec) in &universe.managers {
            // A manager behind a Cargo feature this build lacks stays in the
            // route table but is refused to every profile.
            if !universe.registered_tools.contains(mgr) {
                assert!(
                    universe.compiled_out_tools.contains(mgr),
                    "{mgr} is neither registered nor compiled out"
                );
                assert!(!resolved.allows_tool(mgr), "{p} must not reach compiled-out {mgr}");
                continue;
            }
            for act in &spec.canonical_actions {
                let action_ok = p.allows_action(mgr, act)
                    || spec.spelling_to_canonical.iter().any(|(sp, c)| c == act && p.allows_action(mgr, sp));
                let routed_ok = spec.canonical_to_standalone.get(act).is_none_or(|s| p.allows_routed(s));
                assert_eq!(
                    resolved.allows_action(mgr, act, universe),
                    action_ok && routed_ok,
                    "allows_action mismatch for {p} on {mgr}:{act}"
                );
            }
            for standalone in spec.canonical_to_standalone.values() {
                assert_eq!(
                    resolved.allows_routed(standalone),
                    p.allows_routed(standalone),
                    "allows_routed mismatch for {p} on {standalone} (via {mgr})"
                );
            }
        }
    }

    // Holds with and without default features: compiled-out managers do not count.
    assert!(catalog.resolve_builtin(&Profile::Coordinator).unwrap().is_unrestricted(universe));
    assert!(!catalog.resolve_builtin(&Profile::Developer).unwrap().is_unrestricted(universe));

    // 2. Regression check: `operator` must NOT reach coordination_manage's standalone targets
    //    that are outside `OPERATOR_ALLOWED_TOOLS`, and `manager_actions` drops them too.
    let resolved_op = catalog.resolve_builtin(&Profile::Operator).unwrap();
    for act in ["dependency_list", "agent_list", "agent_context", "handoff_list", "lineage"] {
        assert!(
            !resolved_op.allows_action("coordination_manage", act, universe),
            "operator manager_actions must drop refused action {act}"
        );
    }
    let op = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    for act in ["dependency_list", "agent_list", "agent_context", "handoff_list", "lineage"] {
        let err = reg
            .call(&hub, &op, "coordination_manage", json!({ "action": act, "params": {} }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "denied", "operator must be denied {act}: {err:?}");
        assert_eq!(
            err.reason_code(),
            Some("action_denied"),
            "operator must be denied at action gate {act}: {err:?}"
        );
    }

    // 3. Regression check: `deny_tools = ["plan_delete"]` must deny BOTH direct `plan_delete`
    //    AND routed `plan_manage(action="delete")`, drop `"delete"` from `manager_actions`,
    //    and beat `allow_actions = { plan_manage = ["list", "delete"] }`.
    for slug in ["dev-no-plan-delete", "deny-wins-over-allow-actions"] {
        let resolved_custom = catalog.resolve(&Profile::Custom(slug.into())).unwrap();
        assert!(
            !resolved_custom.allows_action("plan_manage", "delete", universe),
            "{slug} must drop delete from plan_manage manager_actions"
        );
        assert!(!resolved_custom.allows_routed("plan_delete"), "{slug} must refuse routed plan_delete");
    }
    let no_del = agent("no-del-agent", Profile::Custom("dev-no-plan-delete".into()));
    let err_direct = reg.call(&hub, &no_del, "plan_delete", json!({ "id": 1 })).await.unwrap_err();
    assert_eq!(err_direct.reason_code(), Some("profile_denied"), "{err_direct:?}");
    let err_routed = reg
        .call(&hub, &no_del, "plan_manage", json!({ "action": "delete", "params": { "id": 1 } }))
        .await
        .unwrap_err();
    assert_eq!(err_routed.code(), "denied", "{err_routed:?}");
    assert_eq!(err_routed.reason_code(), Some("action_denied"), "{err_routed:?}");

    // 4. `mcp_servers.read_profiles` consistency: `ServerSpec::normalize` accepts valid custom
    //    profile slugs (matching `reads_allowed`) and rejects invalid slugs and `acp-session`.
    let mut spec: ua_tools::families::mcp::ServerSpec = serde_json::from_value(json!({
        "transport": "streamable_http",
        "url": "https://example.com/mcp",
        "tools": { "search": "read" },
        "read_profiles": ["dev-no-plan-delete"],
    }))
    .unwrap();
    spec.normalize("docs-mcp").expect("custom profile slug must pass ServerSpec::normalize");
    assert!(spec.reads_allowed(hub.cfg(), &no_del));
    assert!(!spec.reads_allowed(hub.cfg(), &agent("other", Profile::Developer)));

    for bad in ["acp-session", "BadSlug", "a--b"] {
        let mut bad_spec = spec.clone();
        bad_spec.read_profiles = vec![bad.into()];
        assert!(bad_spec.normalize("docs-mcp").is_err(), "{bad} must be refused by ServerSpec::normalize");
    }
}

#[tokio::test]
async fn compiled_out_manager_allow_actions_parity_between_default_and_lean_builds() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = make_cfg(&dir);
    let mcp_list = BTreeMap::from([("mcp_gateway".into(), vec!["list".into()])]);

    // Every profile shape that admits `mcp_gateway` must compile cleanly on
    // both default (`mcp-gateway` on) and lean (`--no-default-features`) builds.
    cfg.profile_definitions.insert(
        "mcp-allow-list".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "mcp_gateway".into()],
            allow_actions: mcp_list.clone(),
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "mcp-deny-list".into(),
        ProfileDef {
            mode: Some(ProfileMode::DenyList),
            deny_tools: vec!["task_add".into()],
            allow_actions: mcp_list.clone(),
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "mcp-extends-dev".into(),
        ProfileDef {
            extends: Some("developer".into()),
            allow_actions: mcp_list.clone(),
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "mcp-extends-custom".into(),
        ProfileDef {
            extends: Some("mcp-allow-list".into()),
            allow_actions: BTreeMap::from([("mcp_gateway".into(), vec!["call".into()])]),
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "mcp-extends-research-added".into(),
        ProfileDef {
            extends: Some("research".into()),
            allow_tools: vec!["mcp_gateway".into()],
            allow_actions: mcp_list.clone(),
            ..Default::default()
        },
    );
    cfg.profile_definitions.insert(
        "mcp-extends-research-no-actions".into(),
        ProfileDef {
            extends: Some("research".into()),
            allow_tools: vec!["mcp_gateway".into()],
            ..Default::default()
        },
    );

    let hub = Hub::in_memory(cfg).expect("admitted compiled-out manager allow_actions must compile");
    let catalog = hub.profile_catalog();
    let universe = catalog.universe();
    let has_mcp_gateway = cfg!(feature = "mcp-gateway");

    for (slug, expect_list, expect_call) in [
        ("mcp-allow-list", true, false),
        ("mcp-deny-list", true, false),
        ("mcp-extends-dev", true, false),
        ("mcp-extends-custom", false, true),
        ("mcp-extends-research-added", true, false),
        ("mcp-extends-research-no-actions", true, true),
    ] {
        let resolved = catalog.resolve(&Profile::Custom(slug.into())).expect(slug);
        assert_eq!(resolved.allows_tool("mcp_gateway"), has_mcp_gateway, "{slug} allows_tool parity");
        if has_mcp_gateway {
            assert_eq!(
                resolved.allows_action("mcp_gateway", "list", universe),
                expect_list,
                "{slug} mcp_gateway:list"
            );
            assert_eq!(
                resolved.allows_action("mcp_gateway", "call", universe),
                expect_call,
                "{slug} mcp_gateway:call"
            );
        } else {
            assert!(
                !resolved.manager_actions.contains_key("mcp_gateway"),
                "{slug} lean build must never leak compiled-out mcp_gateway into manager_actions"
            );
            assert!(!resolved.allows_action("mcp_gateway", "list", universe), "{slug} lean list");
            assert!(!resolved.allows_action("mcp_gateway", "call", universe), "{slug} lean call");
        }
    }

    // Fail-closed parity in both default and lean builds:
    // 1. Typo in action name still fails closed even when manager is compiled out.
    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions.insert(
        "mcp-typo".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into(), "mcp_gateway".into()],
            allow_actions: BTreeMap::from([("mcp_gateway".into(), vec!["bogus".into()])]),
            ..Default::default()
        },
    );
    let err = Hub::in_memory(cfg).err().expect("unknown mcp_gateway action must fail").to_string();
    assert!(err.contains("bogus"), "{err}");

    // 2. Explicitly denied manager still fails closed.
    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions.insert(
        "mcp-denied".into(),
        ProfileDef {
            extends: Some("developer".into()),
            deny_tools: vec!["mcp_gateway".into()],
            allow_actions: mcp_list.clone(),
            ..Default::default()
        },
    );
    let err = Hub::in_memory(cfg).err().expect("denied mcp_gateway in allow_actions must fail").to_string();
    assert!(err.contains("mcp_gateway"), "{err}");

    // 3. Omitted from allow_list still fails closed.
    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions.insert(
        "mcp-not-in-allow-list".into(),
        ProfileDef {
            mode: Some(ProfileMode::AllowList),
            allow_tools: vec!["task_list".into()],
            allow_actions: mcp_list.clone(),
            ..Default::default()
        },
    );
    let err = Hub::in_memory(cfg).err().expect("absent mcp_gateway in allow_list must fail").to_string();
    assert!(err.contains("mcp_gateway"), "{err}");

    // 4. Inherited parent (`research`) does not admit `mcp_gateway` -> still fails closed.
    let mut cfg = make_cfg(&dir);
    cfg.profile_definitions.insert(
        "mcp-not-in-research".into(),
        ProfileDef { extends: Some("research".into()), allow_actions: mcp_list, ..Default::default() },
    );
    let err = Hub::in_memory(cfg).err().expect("research without mcp_gateway must fail").to_string();
    assert!(err.contains("mcp_gateway"), "{err}");
}
