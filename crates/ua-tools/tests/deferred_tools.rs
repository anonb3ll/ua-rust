//! Deferred tools (`families::deferred`): registered under their Python names,
//! and every call answers `not_implemented` (`tool_deferred`) through the
//! registry wrapper, runs nothing, parks no approval and writes nothing but
//! the call's own `tool_calls` row.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::families::deferred::{DEFERRED, REASON_CODE};
use ua_tools::{Hub, Registry, builtin_registry};

struct Env {
    _dir: tempfile::TempDir,
    hub: Hub,
    reg: Registry,
}

fn env(tweak: impl FnOnce(&mut Config)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.human_identities = vec!["operator".into()];
    tweak(&mut cfg);
    let hub = Hub::in_memory(cfg).unwrap();
    Env { _dir: dir, hub, reg: builtin_registry() }
}

fn agent(label: &str, profile: Profile) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile,
        enforce_profile: true,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

impl Env {
    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    fn count(&self, sql: &'static str) -> i64 {
        self.hub.db().read(move |c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
    }
}

/// Arguments in the Python hub's shape, so a real client's call is refused for
/// the right reason and not for an unknown field.
fn python_args(tool: &str) -> Value {
    match tool {
        "horizon2_server_register" => json!({
            "server_id": "github-app-default",
            "connector": "github-app",
            "provenance": "sha256:abc123",
            "scopes": ["read"],
            "review_ref": "review-1",
        }),
        "horizon2_server_revoke" => json!({ "server_id": "github-app-default" }),
        "horizon2_connector_authorize" => json!({
            "server_id": "github-app-default",
            "scope": "read",
            "task_id": 1,
            "trace_id": "trace-1",
        }),
        "horizon2_package_register" => {
            json!({ "package": "github-app", "provenance": "sha256:abc123", "review_ref": "review-1" })
        }
        "horizon2_server_list" => json!({ "include_revoked": true }),
        _ => json!({}),
    }
}

#[tokio::test]
async fn every_deferred_tool_answers_not_implemented_and_writes_nothing() {
    let e = env(|_| {});
    let me = agent("builder-1", Profile::Developer);
    let events = e.count("SELECT COUNT(*) FROM event_log");
    for d in DEFERRED {
        for args in [python_args(d.tool), Value::Null, json!({ "anything": [1, 2] })] {
            let err = e.call(&me, d.tool, args.clone()).await.unwrap_err();
            assert_eq!(err.code(), "not_implemented", "{}: {err:?}", d.tool);
            assert_eq!(err.reason_code(), Some(REASON_CODE), "{}", d.tool);
            let msg = err.to_string();
            assert!(msg.contains(&format!("{} is not built in this hub", d.tool)), "{msg}");
            assert!(msg.contains("docs/parity.md"), "{msg}");
            let body = err.to_json();
            assert_eq!(body["error"], "not_implemented", "{body}");
            assert_eq!(body["reason_code"], REASON_CODE, "{body}");
        }
    }
    assert_eq!(e.count("SELECT COUNT(*) FROM approvals"), 0);
    assert_eq!(e.count("SELECT COUNT(*) FROM event_log"), events, "a deferred tool appends no event");
    // Each call is recorded, as a refusal.
    let n = 3 * DEFERRED.len() as i64;
    assert_eq!(e.count("SELECT COUNT(*) FROM tool_calls WHERE outcome = 'not_implemented'"), n);
}

#[tokio::test]
async fn the_refusal_comes_before_an_approval_the_policy_would_park() {
    let e = env(|cfg| {
        cfg.approval_tools = DEFERRED.iter().map(|d| d.tool.to_string()).collect();
    });
    let me = agent("builder-1", Profile::Developer);
    for d in DEFERRED {
        let err = e.call(&me, d.tool, python_args(d.tool)).await.unwrap_err();
        assert_eq!(err.code(), "not_implemented", "{}: {err:?}", d.tool);
    }
    assert_eq!(
        e.count("SELECT COUNT(*) FROM approvals"),
        0,
        "no approval is parked for a call that cannot run"
    );
}

#[tokio::test]
async fn profiles_decide_who_reaches_the_refusal() {
    let e = env(|_| {});
    // Deny-list profiles see the tools and get the refusal.
    for profile in [Profile::Developer, Profile::Lead, Profile::Reviewer, Profile::Coordinator] {
        let me = agent("builder-1", profile.clone());
        let visible: Vec<&str> = e.reg.visible_to(&e.hub, &me).into_iter().map(|t| t.name).collect();
        for d in DEFERRED {
            assert!(visible.contains(&d.tool), "{profile:?} should list {}", d.tool);
            let err = e.call(&me, d.tool, json!({})).await.unwrap_err();
            assert_eq!(err.code(), "not_implemented", "{profile:?} {}", d.tool);
        }
    }
    // Allow-list profiles are granted none of them.
    for profile in [Profile::Operator, Profile::Research, Profile::Public] {
        let me = agent("viewer-1", profile.clone());
        for d in DEFERRED {
            let err = e.call(&me, d.tool, json!({})).await.unwrap_err();
            assert_eq!(err.code(), "denied", "{profile:?} {}: {err:?}", d.tool);
        }
    }
}

#[test]
fn deferred_tools_are_registered_read_only_in_their_own_family() {
    let reg = builtin_registry();
    for d in DEFERRED {
        let def = reg.get(d.tool).unwrap_or_else(|| panic!("{} is not registered", d.tool));
        assert_eq!(def.family, "deferred", "{}", d.tool);
        assert!(def.read_only, "{}", d.tool);
        assert!(!def.always_gated, "{}", d.tool);
        assert!(def.description.starts_with("Not built in this hub"), "{}", d.tool);
    }
}

#[tokio::test]
async fn dropped_names_give_migration_hints_outside_the_catalog() {
    let e = env(|_| {});
    let me = agent("builder-1", Profile::Developer);
    for (name, hint) in [
        ("gcloud_ops", "node_command_start"),
        ("gcloud_inventory", "gcloud"),
        ("credential_pool_list", "provider_account_list"),
        ("credential_pool_register", "provider_account_register"),
        ("credential_pool_revoke", "provider_account_disable"),
        ("model_quota_status", "provider_quota_status"),
        ("deployment_claim", "ua token issue"),
        ("gemini_ask", "no model calls"),
        ("pi_run_task", "dispatch_task"),
        ("propose_skill_clusters", "memory_search"),
        ("browser_derive_task_reference", "no replacement"),
        ("cloud_worker_recover", "gcloud"),
        ("red_team_qa", "security_audit"),
        ("synthetic_workflow", "no replacement"),
        ("org_proposal", "work_proposal_file"),
        ("zulip_send_message", "Zulip bridge was removed"),
        ("zulip_fetch_messages", "Zulip bridge was removed"),
        ("zulip_resolve_send", "Zulip bridge was removed"),
    ] {
        assert!(e.reg.get(name).is_none(), "{name}");
        let err = e.call(&me, name, json!({"prompt": "private-input"})).await.unwrap_err();
        assert_eq!(err.reason_code(), Some("tool_not_ported"), "{name}");
        let msg = err.to_string();
        assert!(msg.contains(name) && msg.contains(hint) && !msg.contains("private-input"), "{msg}");
    }
    let err = e.call(&me, "credential_pool_typo", json!({})).await.unwrap_err();
    assert_eq!(err.code(), "not_found");
    assert_eq!(e.count("SELECT COUNT(*) FROM approvals"), 0);
    assert_eq!(e.count("SELECT COUNT(*) FROM tool_calls"), 0);
}
