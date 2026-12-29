//! The policy gate: rule kinds, fail-closed loading, reload, overlay and the
//! prod-action identity checks.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::policy::parse_policy;
use ua_tools::{Hub, Registry, builtin_registry};

struct Env {
    _dir: tempfile::TempDir,
    path: PathBuf,
    hub: Hub,
    reg: Registry,
}

fn config(dir: &Path) -> Config {
    let mut cfg = Config::for_home(dir);
    cfg.human_identities = vec!["operator".into()];
    cfg.policy_file = Some(dir.join("policy.yaml"));
    cfg
}

fn setup_with(yaml: Option<&str>, tweak: impl FnOnce(&mut Config)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    tweak(&mut cfg);
    let path = cfg.policy_file.clone().unwrap_or_else(|| dir.path().join("policy.yaml"));
    if let Some(y) = yaml {
        std::fs::write(&path, y).unwrap();
    }
    let hub = Hub::in_memory(cfg).unwrap();
    Env { _dir: dir, path, hub, reg: builtin_registry() }
}

fn setup(yaml: &str) -> Env {
    setup_with(Some(yaml), |_| {})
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

fn human() -> Caller {
    Caller { kind: ActorKind::Human, ..agent("operator", Profile::Operator) }
}

fn dev(label: &str) -> Caller {
    agent(label, Profile::Developer)
}

fn reason(e: &UaError) -> String {
    match e {
        UaError::Denied { reason_code, .. } => reason_code.clone(),
        other => other.code().to_string(),
    }
}

impl Env {
    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn denied(&self, who: &Caller, tool: &str, args: Value) -> String {
        reason(&self.call(who, tool, args).await.expect_err("expected a refusal"))
    }

    async fn decisions(&self) -> Vec<Value> {
        let out = self
            .call(
                &human(),
                "event_log_query",
                json!({ "channels": ["agent.gateway.decision"], "limit": 100 }),
            )
            .await
            .unwrap();
        out["events"].as_array().cloned().unwrap_or_default()
    }

    /// Rewrite the policy and move its mtime forward so the cache reloads
    /// even on a coarse-timestamp filesystem.
    fn rewrite(&self, yaml: &str, bump_secs: u64) {
        std::fs::write(&self.path, yaml).unwrap();
        let f = std::fs::File::options().write(true).open(&self.path).unwrap();
        f.set_modified(SystemTime::now() + Duration::from_secs(bump_secs)).unwrap();
    }
}

#[tokio::test]
async fn tool_rule_denies_by_glob_and_records_the_rule() {
    let env = setup(
        "rules:\n  - name: no_profile_tools\n    type: tool\n    tool: \"profile_*\"\n    action: deny\n    description: locked down\n",
    );
    let me = dev("builder-1");
    assert_eq!(env.denied(&me, "profile_status", json!({})).await, "policy_deny");
    // Unmatched tools still run.
    env.call(&me, "approval_pending", json!({})).await.unwrap();

    let events = env.decisions().await;
    let deny =
        events.iter().find(|e| e["payload"]["reason_code"] == "policy_deny").expect("a decision event");
    assert_eq!(deny["payload"]["rule"], "no_profile_tools");
    assert_eq!(deny["payload"]["tool"], "profile_status");
}

#[tokio::test]
async fn role_rule_is_an_allow_list() {
    let env = setup(
        "rules:\n  - name: ops_only\n    type: role\n    tool: approval_pending\n    roles: [profile:operator, agent:reviewer-1]\n",
    );
    assert_eq!(env.denied(&dev("builder-1"), "approval_pending", json!({})).await, "role_denied");
    // A profile name or an identity label satisfies the list.
    env.call(&human(), "approval_pending", json!({})).await.unwrap();
    env.call(&dev("reviewer-1"), "approval_pending", json!({})).await.unwrap();

    for kind in [ActorKind::Anonymous, ActorKind::Human, ActorKind::Person] {
        let caller = Caller { kind, ..dev("reviewer-1") };
        assert_eq!(env.denied(&caller, "approval_pending", json!({})).await, "role_denied");
    }
}

#[tokio::test]
async fn a_label_that_equals_a_profile_name_is_not_that_profile() {
    // A bare profile name means the profile; an identity whose label happens
    // to be "lead" (or a legacy name like "steward") does not pass for it.
    let env = setup(
        "rules:\n  - name: leads_only\n    type: role\n    tool: approval_pending\n    roles: [lead, steward]\n",
    );
    assert_eq!(env.denied(&dev("lead"), "approval_pending", json!({})).await, "role_denied");
    assert_eq!(env.denied(&dev("steward"), "approval_pending", json!({})).await, "role_denied");
    env.call(&agent("someone", Profile::Lead), "approval_pending", json!({})).await.unwrap();
    env.call(&agent("someone-else", Profile::Reviewer), "approval_pending", json!({})).await.unwrap();

    // `agent:<label>` names the identity explicitly; `profile:<name>` the profile.
    let env = setup(
        "rules:\n  - name: one_agent\n    type: role\n    tool: approval_pending\n    roles: [\"agent:lead\"]\n",
    );
    env.call(&dev("lead"), "approval_pending", json!({})).await.unwrap();
    assert_eq!(
        env.denied(&agent("someone", Profile::Lead), "approval_pending", json!({})).await,
        "role_denied"
    );
    let env = setup(
        "rules:\n  - name: one_profile\n    type: role\n    tool: approval_pending\n    roles: [\"profile:developer\"]\n",
    );
    env.call(&dev("builder-1"), "approval_pending", json!({})).await.unwrap();
}

#[tokio::test]
async fn legacy_profile_names_keep_working_in_policy_files() {
    // A policy written for the Python hub: `chief-of-staff` in a role list
    // and `steward` in profile_defaults name the coordinator and reviewer.
    let env = setup(
        "profile_defaults:\n  builder-1: steward\nrules:\n  - name: coord_only\n    type: role\n    tool: approval_pending\n    roles: [chief-of-staff]\n",
    );
    env.call(&agent("lead-1", Profile::Coordinator), "approval_pending", json!({})).await.unwrap();
    assert_eq!(env.denied(&dev("builder-2"), "approval_pending", json!({})).await, "role_denied");
    let status = env.call(&dev("builder-1"), "profile_status", json!({})).await.unwrap();
    assert_eq!(status["profile"], "reviewer");
}

#[test]
fn profile_defaults_may_not_name_the_session_credential_profile() {
    let doc = json!({ "profile_defaults": { "builder-1": "acp-session" } });
    let err = ua_tools::policy::parse_policy_value(&doc).unwrap_err();
    assert!(err.contains("profile_defaults.builder-1") && err.contains("reserved"), "{err}");
    let doc = json!({ "profile_defaults": { "builder-1": "research" } });
    assert!(ua_tools::policy::parse_policy_value(&doc).is_ok());
}

#[tokio::test]
async fn threshold_rule_denies_breaches_and_fails_closed_on_missing_values() {
    let env = setup(
        "rules:\n  - name: small_pages\n    type: threshold\n    tool: event_log_query\n    field: limit\n    max: 10\n",
    );
    let me = dev("builder-1");
    env.call(&me, "event_log_query", json!({ "limit": 5 })).await.unwrap();
    assert_eq!(env.denied(&me, "event_log_query", json!({ "limit": 50 })).await, "threshold_breached");
    assert_eq!(env.denied(&me, "event_log_query", json!({})).await, "threshold_invalid");
    assert_eq!(env.denied(&me, "event_log_query", json!({ "limit": "many" })).await, "threshold_invalid");
}

#[tokio::test]
async fn rate_limit_counts_completed_calls_per_caller() {
    let env = setup(
        "rules:\n  - name: status_budget\n    type: rate_limit\n    tool: profile_status\n    max_calls: 2\n    window_seconds: 60\n",
    );
    let a = dev("builder-1");
    env.call(&a, "profile_status", json!({})).await.unwrap();
    env.call(&a, "profile_status", json!({})).await.unwrap();
    assert_eq!(env.denied(&a, "profile_status", json!({})).await, "rate_limited");
    // Another caller has its own budget; the refusal did not use a slot.
    env.call(&dev("builder-2"), "profile_status", json!({})).await.unwrap();
    assert_eq!(env.denied(&a, "profile_status", json!({})).await, "rate_limited");

    let counted: i64 = env
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM tool_calls WHERE tool = 'profile_status'", [], |r| {
                r.get(0)
            })?)
        })
        .unwrap();
    assert_eq!(counted, 3);
}

#[tokio::test]
async fn rate_limit_rules_are_validated() {
    for bad in [
        "rules:\n  - name: r\n    type: rate_limit\n    max_calls: 0\n    window_seconds: 60\n",
        "rules:\n  - name: r\n    type: rate_limit\n    max_calls: 5\n",
        "rules:\n  - name: r\n    type: rate_limit\n    max_calls: 5\n    window_seconds: 7200\n",
        "rules:\n  - name: r\n    type: rate_limit\n    max_calls: 5\n    window_seconds: 60\n    action: allow\n",
        "rules:\n  - {name: r, type: rate_limit, max_calls: 5, window_seconds: 60}\n  - {name: r, type: rate_limit, max_calls: 5, window_seconds: 60}\n",
    ] {
        let env = setup(bad);
        assert_eq!(
            env.denied(&dev("builder-1"), "profile_status", json!({})).await,
            "policy_unavailable",
            "{bad}"
        );
    }
}

#[tokio::test]
async fn bind_scopes_rules_to_agents_and_claims() {
    // Deny bound to one agent.
    let env = setup(
        "rules:\n  - name: not_you\n    type: tool\n    tool: profile_status\n    action: deny\n    bind: {agent: builder-1}\n",
    );
    assert_eq!(env.denied(&dev("builder-1"), "profile_status", json!({})).await, "policy_deny");
    env.call(&dev("builder-2"), "profile_status", json!({})).await.unwrap();
    for kind in [ActorKind::Human, ActorKind::Person] {
        let caller = Caller { kind, ..dev("builder-1") };
        env.call(&caller, "profile_status", json!({})).await.unwrap();
    }

    // Allow bound to a project, under default deny: only a claimant of that
    // project gets through; an unclaimed caller is not treated as inside.
    let env = setup(
        "default_action: deny\nrules:\n  - name: alpha_only\n    type: tool\n    tool: profile_status\n    action: allow\n    bind: {project: alpha}\n",
    );
    let now = ua_core::time::now();
    env.hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO tasks (title, status, created_at, updated_at, claimed_by, project) \
                 VALUES ('t', 'doing', ?1, ?1, 'builder-1', 'alpha'), ('u', 'doing', ?1, ?1, 'builder-3', 'beta')",
                [&now],
            )?;
            Ok(())
        })
        .unwrap();
    env.call(&dev("builder-1"), "profile_status", json!({})).await.unwrap();
    for kind in [ActorKind::Human, ActorKind::Person] {
        let caller = Caller { kind, ..dev("builder-1") };
        assert_eq!(env.denied(&caller, "profile_status", json!({})).await, "default_deny");
    }
    assert_eq!(env.denied(&dev("builder-2"), "profile_status", json!({})).await, "default_deny");
    assert_eq!(env.denied(&dev("builder-3"), "profile_status", json!({})).await, "default_deny");

    // A deny bound to a project matches unclaimed callers (restrictive), but
    // not a caller whose every claim is elsewhere.
    env.rewrite(
        "rules:\n  - name: alpha_locked\n    type: tool\n    tool: profile_status\n    action: deny\n    bind: {project: alpha}\n",
        5,
    );
    assert_eq!(env.denied(&dev("builder-1"), "profile_status", json!({})).await, "policy_deny");
    assert_eq!(env.denied(&dev("builder-2"), "profile_status", json!({})).await, "policy_deny");
    env.call(&dev("builder-3"), "profile_status", json!({})).await.unwrap();
}

#[tokio::test]
async fn deny_beats_allow_and_default_deny_applies() {
    let env = setup(
        "rules:\n  - {name: ok, type: tool, tool: \"*\", action: allow}\n  - {name: no, type: tool, tool: profile_status, action: deny}\n",
    );
    assert_eq!(env.denied(&dev("builder-1"), "profile_status", json!({})).await, "policy_deny");

    let env = setup(
        "default_action: deny\nrules:\n  - {name: ok, type: tool, tool: approval_pending, action: allow}\n",
    );
    env.call(&dev("builder-1"), "approval_pending", json!({})).await.unwrap();
    assert_eq!(env.denied(&dev("builder-1"), "profile_status", json!({})).await, "default_deny");

    let env = setup("enabled: false\ndefault_action: deny\nrules: []\n");
    env.call(&dev("builder-1"), "profile_status", json!({})).await.unwrap();
}

#[tokio::test]
async fn episode_rules_fail_closed_and_cooldown_spaces_calls() {
    let env =
        setup("rules:\n  - {name: once, type: max_calls_per_episode, tool: profile_status, max_calls: 1}\n");
    assert_eq!(env.denied(&dev("builder-1"), "profile_status", json!({})).await, "episode_limited");

    let env =
        setup("rules:\n  - {name: breathe, type: cooldown, tool: profile_status, cooldown_seconds: 600}\n");
    env.call(&dev("builder-1"), "profile_status", json!({})).await.unwrap();
    assert_eq!(env.denied(&dev("builder-1"), "profile_status", json!({})).await, "episode_limited");
    // Cooldowns are per caller: another identity is not held back.
    env.call(&dev("builder-2"), "profile_status", json!({})).await.unwrap();
}

#[tokio::test]
async fn same_named_person_and_agent_have_separate_policy_call_budgets() {
    let env = setup(
        "rules:\n  - {name: burst, type: rate_limit, tool: profile_status, max_calls: 1, window_seconds: 60}\n",
    );
    ua_tools::people::bootstrap(&env.hub).unwrap();
    let owner = Caller { enforce_profile: false, ..human() };
    let m =
        env.call(&owner, "org_member_add", json!({ "name": "builder-1", "role": "member" })).await.unwrap();
    let agent = dev("builder-1");
    let person = Caller {
        kind: ActorKind::Person,
        principal_kind: Some(ua_core::PrincipalKind::User),
        principal_id: Some(m["user_id"].as_str().unwrap().to_owned()),
        ..agent.clone()
    };
    env.call(&person, "profile_status", json!({})).await.unwrap();
    env.call(&agent, "profile_status", json!({})).await.unwrap();
    assert_eq!(env.denied(&person, "profile_status", json!({})).await, "rate_limited");
    assert_eq!(env.denied(&agent, "profile_status", json!({})).await, "rate_limited");
}

#[tokio::test]
async fn rate_limit_counts_calls_still_in_flight() {
    let env = setup(
        "rules:\n  - name: burst\n    type: rate_limit\n    tool: profile_status\n    max_calls: 2\n    window_seconds: 60\n",
    );
    let a = dev("builder-1");
    let (r1, r2, r3, r4, r5, r6) = tokio::join!(
        env.call(&a, "profile_status", json!({})),
        env.call(&a, "profile_status", json!({})),
        env.call(&a, "profile_status", json!({})),
        env.call(&a, "profile_status", json!({})),
        env.call(&a, "profile_status", json!({})),
        env.call(&a, "profile_status", json!({})),
    );
    let ok = [r1, r2, r3, r4, r5, r6].iter().filter(|r| r.is_ok()).count();
    assert_eq!(ok, 2, "concurrent calls must not slip past the limit");
}

#[tokio::test]
async fn unreadable_or_invalid_policy_fails_closed() {
    for bad in [
        "rules: [\n",                                                                     // broken YAML
        "- just\n- a list\n",                                                             // not a mapping
        "rules:\n  - {name: x, type: teleport}\n",                                        // unknown rule type
        "default_action: maybe\n", // bad default action
        "rules:\n  - {name: t, type: threshold, tool: x, field: n, max: .nan, min: 0}\n", // non-finite bound
        "rules:\n  - {name: r, type: role, tool: x}\n", // role without roles
    ] {
        let env = setup(bad);
        let err = env.call(&dev("builder-1"), "profile_status", json!({})).await.unwrap_err();
        assert_eq!(reason(&err), "policy_unavailable", "{bad:?}");
        assert!(err.to_string().contains("failed closed"), "{err}");
    }

    // A missing configured policy_file fails closed with policy_unavailable.
    let env = setup_with(None, |_| {});
    assert_eq!(env.denied(&dev("builder-1"), "profile_status", json!({})).await, "policy_unavailable");
    // No policy_file at all: built-in default allow policy.
    let env = setup_with(None, |c| c.policy_file = None);
    env.call(&dev("builder-1"), "profile_status", json!({})).await.unwrap();
}

/// The `policy.yaml` that `ua init --with-policy` wrote in 0.1.0: the rule lost
/// its indentation, so `type`, `tool`, `action` and `description` are top-level.
const BROKEN_STARTER: &str = "version: 1\nenabled: true\ndefault_action: allow\n\nrules:\n- name: approve-task-delete\ntype: tool\ntool: \"task_delete\"\naction: require_approval\ndescription: Deleting tasks requires human approval.\n";

#[test]
fn unknown_keys_fail_the_load_naming_each_key() {
    let err = |yaml: &str| parse_policy(yaml).unwrap_err();

    // The 0.1.0 starter: the rule's own keys landed at the top level.
    let broken = err(BROKEN_STARTER);
    assert!(broken.starts_with("unknown key(s) "), "{broken}");
    for key in ["type", "tool", "action", "description"] {
        assert!(broken.contains(key), "{broken}");
    }

    // A misspelled rule key is named by position, never with its value.
    let typo = err(
        "rules:\n  - {name: a, type: tool, tool: x}\n  - {name: b, type: tool, tool: y, aciton: secret-value}\n",
    );
    assert!(typo.starts_with("unknown key(s) rules[1].aciton: not a setting"), "{typo}");
    assert!(!typo.contains("secret-value"), "{typo}");
    // Rules a preset adds do not shift the position reported.
    let preset = err("preset: observe\nrules:\n  - {name: a, type: tool, tool: x, notes: hi}\n");
    assert!(preset.starts_with("unknown key(s) rules[0].notes:"), "{preset}");
    // A top-level typo fails even when the policy is switched off.
    let off = err("enabled: false\ndefualt_action: deny\n");
    assert!(off.starts_with("unknown key(s) defualt_action:"), "{off}");

    // Every key the file and a rule may use is known.
    let full = "version: 1\nenabled: true\ndefault_action: allow\nprofile_defaults: {builder-1: research}\n\
        budgets: []\nsync_guard: {min_removed: 5}\nrules:\n  - {name: a, description: d, type: threshold, \
        tool: x, action: deny, roles: [r], field: f, max: 2, min: 1, window_seconds: 60, max_calls: 1, \
        cooldown_seconds: 1, bands: {low: 1}, require_episode: false, bind: {agent: builder-1}}\n";
    parse_policy(full).unwrap();

    // A long key is cut, control characters are escaped and the list is capped.
    let long = err(&format!("\"a\\n{}\": 1\n", "k".repeat(200)));
    assert!(long.contains(&format!("a\\n{}...:", "k".repeat(61))), "{long}");
    let many = err(&(0..25).map(|i| format!("extra{i}: 1\n")).collect::<String>());
    assert!(many.contains(", and 5 more:"), "{many}");
}

/// A file with an unknown key fails closed, as any invalid file does.
#[tokio::test]
async fn unknown_keys_fail_closed() {
    let clean = "rules:\n  - {name: no_status, type: tool, tool: profile_status, action: deny}\n";
    let env = setup(clean);
    assert_eq!(env.denied(&dev("builder-1"), "profile_status", json!({})).await, "policy_deny");
    env.call(&dev("builder-1"), "approval_pending", json!({})).await.unwrap();

    let noisy =
        "rules:\n  - {name: no_status, type: tool, tool: profile_status, action: deny, colour: blue}\n";
    for yaml in [noisy, BROKEN_STARTER] {
        let env = setup(yaml);
        assert_eq!(env.denied(&dev("builder-1"), "approval_pending", json!({})).await, "policy_unavailable");
        assert_eq!(env.denied(&human(), "approval_pending", json!({})).await, "policy_unavailable");
    }
}

#[tokio::test]
async fn policy_reloads_when_the_file_changes() {
    let allow_all = "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n";
    let env = setup(allow_all);
    let me = dev("builder-1");
    env.call(&me, "profile_status", json!({})).await.unwrap();

    env.rewrite("rules:\n  - {name: off, type: tool, tool: profile_status, action: deny}\n", 5);
    assert_eq!(env.denied(&me, "profile_status", json!({})).await, "policy_deny");

    env.rewrite("rules: [oops\n", 10);
    assert_eq!(env.denied(&me, "profile_status", json!({})).await, "policy_unavailable");

    env.rewrite("rules: []\n", 15);
    assert_eq!(env.denied(&me, "profile_status", json!({})).await, "policy_empty");

    env.rewrite(allow_all, 20);
    env.call(&me, "profile_status", json!({})).await.unwrap();

    std::fs::remove_file(&env.path).unwrap();
    assert_eq!(env.denied(&me, "profile_status", json!({})).await, "policy_unavailable");
}

#[tokio::test]
async fn require_approval_forces_the_approval_gate() {
    let env = setup(
        "rules:\n  - {name: big_reads, type: threshold, tool: event_log_query, field: limit, max: 10, action: require_approval}\n",
    );
    let me = dev("builder-1");
    // Under the bound: no approval needed.
    env.call(&me, "event_log_query", json!({ "limit": 5 })).await.unwrap();

    let err = env.call(&me, "event_log_query", json!({ "limit": 50 })).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, tool } = err else {
        panic!("expected a pending approval: {err}")
    };
    assert_eq!(tool, "event_log_query");

    // The requester cannot approve; a human can.
    assert!(
        env.call(&dev("builder-1"), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
            .await
            .is_err()
    );
    env.call(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    env.call(&me, "event_log_query", json!({ "limit": 50 })).await.unwrap();
    // One pass, one call.
    assert_eq!(
        env.call(&me, "event_log_query", json!({ "limit": 50 })).await.unwrap_err().code(),
        "approval_required"
    );
}

#[tokio::test]
async fn rate_limit_is_checked_before_an_approval_is_parked() {
    let env = setup(
        "rules:\n  - {name: gate, type: tool, tool: profile_status, action: require_approval}\n  - {name: budget, type: rate_limit, tool: profile_status, max_calls: 1, window_seconds: 60}\n",
    );
    let me = dev("builder-1");
    let err = env.call(&me, "profile_status", json!({})).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = err else { panic!("{err}") };
    env.call(&human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    env.call(&me, "profile_status", json!({})).await.unwrap();
    assert_eq!(env.denied(&me, "profile_status", json!({})).await, "rate_limited");
}

#[tokio::test]
async fn profile_overlay_lowers_but_never_widens() {
    let env = setup(
        "profile_defaults:\n  builder-1: research\n  builder-2: operator\nrules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
    );
    // builder-1 is clamped to research: approval_pending is outside it.
    let one = dev("builder-1");
    assert_eq!(env.denied(&one, "approval_pending", json!({})).await, "profile_denied");
    let status = env.call(&one, "profile_status", json!({})).await.unwrap();
    assert_eq!(status["profile"], "research");

    // operator would grant approval_resolve, which developer refuses: ignored.
    let two = dev("builder-2");
    let status = env.call(&two, "profile_status", json!({})).await.unwrap();
    assert_eq!(status["profile"], "developer");
    assert_eq!(
        env.denied(&two, "approval_resolve", json!({ "id": 1, "decision": "approve" })).await,
        "profile_denied"
    );

    // Humans are not clamped.
    let boss = Caller { kind: ActorKind::Human, ..dev("builder-1") };
    env.call(&boss, "approval_pending", json!({})).await.unwrap();
}

fn merge_args() -> Value {
    json!({ "task_id": 999 })
}

#[tokio::test]
async fn prod_actions_refuse_revoked_unscoped_and_anonymous_callers() {
    let lead = agent("lead-1", Profile::Coordinator);

    let env = setup_with(None, |c| {
        c.policy_file = None;
        c.revoked_agents = vec!["lead-1".into()];
    });
    assert_eq!(env.denied(&lead, "git_merge_task", merge_args()).await, "agent_revoked");
    // No approval row was parked for a refused identity.
    let pending = env.call(&human(), "approval_pending", json!({})).await.unwrap();
    assert_eq!(pending["pending"].as_array().unwrap().len(), 0);

    let env = setup_with(None, |c| {
        c.policy_file = None;
        c.agent_scopes.insert("lead-1".into(), "delete".into());
        c.agent_scopes.insert("lead-2".into(), "merge|deploy".into());
    });
    assert_eq!(env.denied(&lead, "git_merge_task", merge_args()).await, "scope_denied");
    // lead-2 passes the identity checks and reaches the handler, which
    // resolves the task before it asks for an approval (task 999 is unknown).
    let lead2 = agent("lead-2", Profile::Coordinator);
    assert_eq!(env.call(&lead2, "git_merge_task", merge_args()).await.unwrap_err().code(), "not_found");

    let env = setup_with(None, |c| c.policy_file = None);
    let anon = Caller {
        kind: ActorKind::Anonymous,
        enforce_profile: false,
        transport: Transport::Http,
        ..lead.clone()
    };
    assert_eq!(env.denied(&anon, "git_merge_task", merge_args()).await, "anonymous_prod_action");
    let local = Caller { transport: Transport::Stdio, ..anon };
    assert_eq!(env.call(&local, "git_merge_task", merge_args()).await.unwrap_err().code(), "not_found");
}

#[tokio::test]
async fn a_revoked_agent_cannot_spend_an_earlier_pass() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.policy_file = None;
    cfg.db_path = Some(dir.path().join("ua.db"));
    let reg = builtin_registry();
    let lead = agent("lead-1", Profile::Coordinator);

    let id = {
        let hub = Hub::open(cfg.clone()).unwrap();
        // The merge binds values its handler resolves; park its request
        // through the gate directly, as the handler would.
        let (c, l) = (hub.cfg().clone(), lead.clone());
        let parked =
            hub.db().write(move |tx| ua_tools::approvals::gate(tx, &c, &l, "git_merge_task", &merge_args()));
        let ua_tools::approvals::GateOutcome::Pending { approval_id } = parked.unwrap() else { panic!() };
        reg.call(&hub, &human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
            .await
            .unwrap();
        approval_id
    };

    // The same database, now with the agent revoked.
    cfg.revoked_agents = vec!["lead-1".into()];
    let hub = Hub::open(cfg).unwrap();
    let err = reg.call(&hub, &lead, "git_merge_task", merge_args()).await.unwrap_err();
    assert_eq!(reason(&err), "agent_revoked");
    let pending = reg.call(&hub, &human(), "approval_pending", json!({})).await.unwrap();
    let live = pending["approved_unconsumed"].as_array().unwrap();
    assert!(live.iter().any(|a| a["id"] == id), "the pass stays unspent: {pending}");
}

#[tokio::test]
async fn platform_object_reads_evaluate_the_policy_of_the_kinds_tool() {
    // A role rule on approval_pending binds platform_object_get kind=approval.
    let env = setup(
        "rules:\n  - name: ops_only\n    type: role\n    tool: approval_pending\n    roles: [profile:operator]\n",
    );
    let read = json!({ "kind": "approval", "id": "1" });
    assert_eq!(env.denied(&dev("builder-1"), "approval_pending", json!({})).await, "role_denied");
    assert_eq!(env.denied(&dev("builder-1"), "platform_object_get", read.clone()).await, "role_denied");
    let deny = env
        .decisions()
        .await
        .into_iter()
        .find(|e| e["payload"]["tool"] == "platform_object_get")
        .expect("the refused read is recorded");
    assert_eq!(deny["payload"]["rule"], "ops_only");
    // The operator passes the gate; there is simply no approval 1.
    let err = env.call(&human(), "platform_object_get", read).await.unwrap_err();
    assert_eq!(err.code(), "not_found", "{err}");
    // Kinds behind other tools are untouched by the rule.
    let err = env.call(&dev("builder-1"), "platform_object_get", json!({ "kind": "task", "id": "1" })).await;
    assert_eq!(err.unwrap_err().code(), "not_found");

    // default_action: deny refuses a kind whose tool no rule allows.
    let env = setup(
        "default_action: deny\nrules:\n  - {name: ok, type: tool, tool: \"platform_object_get\", action: allow}\n  - {name: tasks, type: tool, tool: \"task_*\", action: allow}\n",
    );
    let me = dev("builder-1");
    let id = env.call(&me, "task_add", json!({ "title": "visible" })).await.unwrap()["id"].as_i64().unwrap();
    let v =
        env.call(&me, "platform_object_get", json!({ "kind": "task", "id": id.to_string() })).await.unwrap();
    assert_eq!(v["task"]["title"], "visible");
    for kind in ["approval", "plan", "delegation", "evidence_event"] {
        let id = if kind == "evidence_event" { "0123456789ABCDEF" } else { "1" };
        assert_eq!(
            env.denied(&me, "platform_object_get", json!({ "kind": kind, "id": id })).await,
            "default_deny",
            "{kind}"
        );
    }

    // A tool the policy parks for approval cannot be read around the gate.
    let env =
        setup("rules:\n  - {name: review_tasks, type: tool, tool: task_list, action: require_approval}\n");
    assert_eq!(
        env.denied(&dev("builder-1"), "platform_object_get", json!({ "kind": "board" })).await,
        "approval_required"
    );
}

#[tokio::test]
async fn cooldown_query_is_time_bounded_and_enforces_window() {
    let env =
        setup("rules:\n  - {name: breathe, type: cooldown, tool: profile_status, cooldown_seconds: 60}\n");

    // EXPLAIN QUERY PLAN (without ANALYZE) must seek idx_tool_calls_org_caller
    // with org_id, caller, and the lower-bound started_at predicate.
    let plan: Vec<String> = env
        .hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {}", ua_tools::policy::COOLDOWN_SQL))?;
            let rows = stmt
                .query_map(
                    rusqlite::params![
                        "profile_status",
                        "builder-1",
                        ua_core::DEFAULT_ORG,
                        "2026-01-01T00:00:00+00:00",
                        None::<&str>
                    ],
                    |r| r.get::<_, String>(3),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    let plan_text = plan.join(" | ");
    assert!(
        plan_text.contains("idx_tool_calls_org_caller")
            && plan_text.contains("org_id=?")
            && plan_text.contains("caller=?")
            && plan_text.contains("started_at>?"),
        "expected time-bounded seek on idx_tool_calls_org_caller, got: {plan_text}"
    );

    // Seed historical unrelated calls and an expired call to profile_status
    // outside the 60s cooldown window, plus calls just inside (now - 30s) and
    // just outside (now - 62s) the 60s window to discriminate cooldown_seconds
    // from a fixed lookback.
    let old_ts = "2020-01-01T00:00:00+00:00";
    let now_ts = jiff::Timestamp::now();
    let inside_window_ts = ua_core::time::format_ts(now_ts - jiff::SignedDuration::from_secs(30));
    let outside_window_ts = ua_core::time::format_ts(now_ts - jiff::SignedDuration::from_secs(62));
    env.hub
        .db()
        .write(|tx| {
            let mut stmt = tx.prepare(
                "INSERT INTO tool_calls (org_id, tool, caller, profile, transport, started_at, duration_ms, outcome) \
                 VALUES (?1, ?2, ?3, 'developer', 'mcp', ?4, 1, 'ok')",
            )?;
            for _ in 0..200 {
                stmt.execute(rusqlite::params![ua_core::DEFAULT_ORG, "approval_pending", "builder-1", old_ts])?;
            }
            stmt.execute(rusqlite::params![ua_core::DEFAULT_ORG, "profile_status", "builder-1", old_ts])?;
            stmt.execute(rusqlite::params![
                ua_core::DEFAULT_ORG,
                "profile_status",
                "builder-inside",
                inside_window_ts
            ])?;
            stmt.execute(rusqlite::params![
                ua_core::DEFAULT_ORG,
                "profile_status",
                "builder-outside",
                outside_window_ts
            ])?;
            Ok(())
        })
        .unwrap();

    // Expired history and unrelated calls do not trigger cooldown.
    let one = dev("builder-1");
    env.call(&one, "profile_status", json!({})).await.unwrap();
    // Immediate repeat is refused by cooldown.
    assert_eq!(env.denied(&one, "profile_status", json!({})).await, "episode_limited");
    // A call 30s ago is still inside the 60s cooldown window -> refused.
    assert_eq!(env.denied(&dev("builder-inside"), "profile_status", json!({})).await, "episode_limited");
    // A call 62s ago is outside the 60s cooldown window -> allowed.
    env.call(&dev("builder-outside"), "profile_status", json!({})).await.unwrap();
    // A caller that has never called profile_status is unaffected.
    env.call(&dev("builder-2"), "profile_status", json!({})).await.unwrap();
}

#[tokio::test]
async fn disconnect_after_work_starts_keeps_reservation_until_completion_and_commit() {
    #[derive(serde::Deserialize, schemars::JsonSchema)]
    #[serde(deny_unknown_fields)]
    struct SlowArgs {
        /// When true, pause after starting so the caller can disconnect mid-work.
        #[serde(default)]
        wait_for_release: bool,
    }

    let mut env = setup(
        "rules:\n  - name: slow_budget\n    type: rate_limit\n    tool: slow_test_tool\n    max_calls: 1\n    window_seconds: 60\n",
    );
    let entered = std::sync::Arc::new(tokio::sync::Notify::new());
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let committed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (entered_tx, release_rx, committed_flag) = (entered.clone(), release.clone(), committed.clone());
    env.reg.add(ua_tools::tool(
        "slow_test_tool",
        "test tool that holds open after work starts and then commits",
        move |ctx, a: SlowArgs| {
            let (entered_tx, release_rx, committed_flag) =
                (entered_tx.clone(), release_rx.clone(), committed_flag.clone());
            async move {
                if a.wait_for_release {
                    entered_tx.notify_one();
                    release_rx.notified().await;
                }
                ctx.hub
                    .db()
                    .write_async(|tx| {
                        tx.execute(
                            "INSERT INTO tasks (org_id, title, notes, status, priority, created_at, updated_at) \
                             VALUES ('default', 'committed after disconnect', '', 'open', 'med', ?1, ?1)",
                            [ua_core::time::now()],
                        )?;
                        Ok(())
                    })
                    .await?;
                committed_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(json!({ "ok": true }))
            }
        },
    ));

    let caller = Caller { enforce_profile: false, ..dev("builder-1") };
    let count_outcome = |hub: &Hub, outcome: &str| -> i64 {
        let outcome = outcome.to_string();
        hub.db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM tool_calls WHERE tool = 'slow_test_tool' AND outcome = ?1",
                    [outcome],
                    |r| r.get(0),
                )?)
            })
            .unwrap()
    };

    let hub_c = env.hub.clone();
    let reg_c = env.reg.clone();
    let caller_c = caller.clone();
    let handle = tokio::spawn(async move {
        let _ = reg_c.call(&hub_c, &caller_c, "slow_test_tool", json!({ "wait_for_release": true })).await;
    });

    // Wait until the handler is executing (ownership has transferred to the work task).
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("slow handler never started");
    assert_eq!(count_outcome(&env.hub, "running"), 1);

    // Simulate HTTP client disconnect AFTER work started.
    handle.abort();
    assert!(handle.await.unwrap_err().is_cancelled());

    // Give the runtime a moment to verify the reservation was NOT prematurely released.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        count_outcome(&env.hub, "running"),
        1,
        "disconnect after work starts must keep the running reservation until completion"
    );
    // A second call must still be blocked by the in-flight reservation.
    let err = env.reg.call(&env.hub, &caller, "slow_test_tool", json!({ "wait_for_release": false })).await;
    assert_eq!(err.unwrap_err().reason_code(), Some("rate_limited"));

    // Allow the detached work task to finish and commit its DB write.
    release.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while count_outcome(&env.hub, "running") > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(committed.load(std::sync::atomic::Ordering::SeqCst), "detached work must finish and commit");
    assert_eq!(count_outcome(&env.hub, "running"), 0, "completed work must finalize its running row");
    assert_eq!(count_outcome(&env.hub, "ok"), 1, "finalized row must record outcome='ok'");
    let committed_tasks: i64 = env
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM tasks WHERE title = 'committed after disconnect'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(committed_tasks, 1);

    // The completed call still occupies the rate-limit slot.
    let err2 = env.reg.call(&env.hub, &caller, "slow_test_tool", json!({ "wait_for_release": false })).await;
    assert_eq!(err2.unwrap_err().reason_code(), Some("rate_limited"));
}

#[tokio::test]
async fn missing_configured_policy_file_fails_closed_for_all_orgs() {
    // policy_file is Some(path), but the file does not exist on disk.
    let env = setup_with(None, |_| {});
    env.hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org', 'org-b', 'org-b', 'Org B', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();

    let default_caller = dev("builder-1");
    let org_b_caller = Caller { org_id: "org-b".into(), ..dev("builder-1") };

    let err_default = env.call(&default_caller, "profile_status", json!({})).await.unwrap_err();
    assert_eq!(reason(&err_default), "policy_unavailable", "{err_default}");

    let err_org_b = env.call(&org_b_caller, "profile_status", json!({})).await.unwrap_err();
    assert_eq!(reason(&err_org_b), "policy_unavailable", "{err_org_b}");

    // Unset policy_file (None) still uses the built-in default allow policy.
    let env_unset = setup_with(None, |c| c.policy_file = None);
    env_unset.call(&default_caller, "profile_status", json!({})).await.unwrap();
}

#[tokio::test]
async fn empty_configured_policy_file_denies_all_governed_calls() {
    let caller = dev("builder-1");
    for empty in ["", "   \n\t\n", "# comment only\n", "{}\n", "version: 1\n", "rules: []\n"] {
        let env = setup(empty);
        let err = env.call(&caller, "profile_status", json!({})).await.unwrap_err();
        assert_eq!(reason(&err), "policy_empty", "empty policy {empty:?} gave {err}");
    }

    // Explicit `enabled: false` still disables policy evaluation even with no rules.
    let env = setup("enabled: false\nrules: []\n");
    env.call(&caller, "profile_status", json!({})).await.unwrap();
}

// --- Policy presets (#3073, P1) -------------------------------------------------

#[test]
fn preset_expands_each_named_baseline_and_refuses_an_unknown_one() {
    use ua_tools::policy::Preset;

    let observe = parse_policy("version: 1\npreset: observe\n").unwrap();
    assert_eq!(observe.preset, Some(Preset::Observe));
    assert!(!observe.default_deny && observe.enabled);
    assert_eq!(observe.rules.len(), 3);
    assert!(observe.rules.iter().all(|r| r.name.starts_with("preset-observe-")));
    assert!(observe.rules.iter().all(|r| r.kind == ua_tools::policy::RuleKind::RateLimit));

    let balanced = parse_policy("version: 1\npreset: balanced\n").unwrap();
    assert_eq!(balanced.preset, Some(Preset::Balanced));
    assert!(!balanced.default_deny);
    assert_eq!(balanced.rules.len(), 10);
    let destructive = balanced
        .rules
        .iter()
        .find(|r| r.name == "preset-balanced-approve-destructive")
        .expect("destructive rule");
    assert!(destructive.matches_tool("task_delete"));
    assert_eq!(destructive.action, ua_tools::policy::RuleAction::RequireApproval);

    let locked = parse_policy("version: 1\npreset: locked\n").unwrap();
    assert_eq!(locked.preset, Some(Preset::Locked));
    assert!(locked.default_deny, "locked denies by default");
    assert_eq!(locked.rules.len(), 29);
    assert!(locked.rules.iter().all(|r| r.name.starts_with("preset-locked-")));
    assert!(locked.rules.iter().any(|r| r.name == "preset-locked-allow-reads" && r.action == ua_tools::policy::RuleAction::Allow));
    assert!(locked.rules.iter().any(|r| r.name == "preset-locked-deny-shell" && r.matches_tool("run_cmd")));
    assert!(locked.rules.iter().any(|r| r.name == "preset-locked-deny-web" && r.matches_tool("web_search")));
    // Locked blocks run-starting dispatch tools explicitly, but stopping work
    // stays possible: every stop/cancel control is allowed (a deny glob must
    // never capture them, and default-deny needs the allow).
    let allows = |tool: &str| {
        locked.rules.iter().any(|r| r.matches_tool(tool) && r.action == ua_tools::policy::RuleAction::Allow)
    };
    let denies = |tool: &str| {
        locked.rules.iter().any(|r| r.matches_tool(tool) && r.action == ua_tools::policy::RuleAction::Deny)
    };
    assert!(denies("dispatch_run") && denies("dispatch_task"));
    for stop in [
        "dispatch_kill_switch",
        "dispatch_cancel",
        "dispatch_confirm_cancellation",
        "dispatch_retry_cancellation",
    ] {
        assert!(allows(stop) && !denies(stop), "locked must allow {stop}");
    }
    // Token minting/rotation is not a coordination read: listed explicitly,
    // never admitted by an `agent_*` glob under default-deny.
    assert!(
        allows("agent_activity")
            && allows("agent_context")
            && allows("agent_list")
            && allows("agent_token_list")
    );
    assert!(!allows("agent_token_issue") && !allows("agent_token_rotate"));

    let err = parse_policy("version: 1\npreset: strict\n").unwrap_err();
    assert!(err.contains("unknown policy preset") && err.contains("observe, balanced, locked"), "{err}");
    assert!(parse_policy("version: 1\npreset: 7\n").is_err());
}

#[test]
fn preset_refuses_any_setting_that_would_loosen_it() {
    use ua_tools::policy::parse_policy;

    for (yaml, needle) in [
        ("version: 1\npreset: observe\nenabled: false\n", "enabled: false"),
        ("version: 1\npreset: locked\ndefault_action: allow\n", "loosens the locked preset"),
        (
            "version: 1\npreset: observe\nrules:\n  - name: preset-dup\n    type: tool\n    tool: export_data\n    action: deny\n",
            "reserved",
        ),
        (
            "version: 1\npreset: balanced\nrules:\n  - name: my-allow\n    type: tool\n    tool: user_delete\n    action: allow\n",
            "may not overlap preset rule",
        ),
        (
            "version: 1\npreset: locked\nrules:\n  - name: my-allow-glob\n    type: tool\n    tool: web_search\n    action: allow\n",
            "may not overlap preset rule",
        ),
        (
            "version: 1\npreset: locked\nrules:\n  - name: my-role-allow\n    type: role\n    tool: task_update\n    action: allow\n    roles: [agent]\n",
            "may not overlap preset rule",
        ),
    ] {
        let err = parse_policy(yaml).unwrap_err();
        assert!(err.contains(needle), "{yaml:?}: {err}");
    }

    // Explicit tightening is accepted: deny default, extra deny/approval, a
    // narrower rate limit, and an allow for a tool the preset neither denies
    // nor gates (including under locked).
    let tight = parse_policy(
        "version: 1\npreset: balanced\ndefault_action: deny\nrules:\n  - name: extra-export-deny\n    type: tool\n    tool: export_data\n    action: deny\n  - name: tight-web-rate\n    type: rate_limit\n    tool: web_search\n    max_calls: 5\n    window_seconds: 60\n",
    )
    .unwrap();
    assert!(tight.default_deny);
    assert_eq!(tight.rules.len(), 12, "10 preset rules plus two explicit");

    let locked_ok = parse_policy(
        "version: 1\npreset: locked\nrules:\n  - name: allow-reads-alias\n    type: tool\n    tool: fs_read\n    action: allow\n  - name: allow-builder\n    type: tool\n    tool: builder_push\n    action: allow\n",
    )
    .unwrap();
    assert_eq!(locked_ok.rules.len(), 31);

    // Absent default_action keeps the preset's default (deny for locked).
    let locked_default = parse_policy("version: 1\npreset: locked\n").unwrap();
    assert!(locked_default.default_deny);
}

#[test]
fn glob_overlap_is_exact_for_the_tool_patterns_presets_use() {
    use ua_tools::policy::globs_overlap;

    for (a, b, want) in [
        ("*_delete", "user_delete", true),
        ("*_delete", "fs_read", false),
        ("run_cmd*", "run_cmd", true),
        ("run_cmd*", "run_query", false),
        ("web_*", "web_search", true),
        ("web_*", "agent_list", false),
        ("agent_*", "message_*", false),
        ("a?c", "abc", true),
        ("a?c", "a?d", false),
        ("[ab]x", "[bc]x", true),
        ("[ab]x", "cx", false),
        ("[!a]x", "ax", false),
        ("[!a]x", "bx", true),
        ("*", "anything", true),
        ("[unclosed", "anything", true),
    ] {
        assert_eq!(globs_overlap(a, b), want, "{a:?} vs {b:?}");
    }
}
