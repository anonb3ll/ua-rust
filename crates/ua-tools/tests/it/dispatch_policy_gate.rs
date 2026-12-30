//! Policy-gate integration tests for `dispatch_task`, `dispatch_resume`, and
//! `run_cmd` (`#3488`): verifies handler-owned approval authority under
//! `preset: balanced` and custom `require_approval` rules, rule attribution,
//! SoD/policy-digest enforcement, admission denials/rate limits, node routing,
//! binding-change detection, and no blanket `HandlerGate::Always` skip.

use std::path::PathBuf;

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

struct Env {
    _dir: tempfile::TempDir,
    wt: PathBuf,
    policy_path: PathBuf,
    hub: Hub,
    reg: Registry,
}

impl Env {
    fn with_policy(policy_yaml: &str, tune: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let workspace = dir.path().join("workspace");
        let wt = workspace.join("repo");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&wt).unwrap();
        let policy_path = home.join("policy.yaml");
        std::fs::write(&policy_path, policy_yaml).unwrap();

        let mut cfg = Config::for_home(home);
        cfg.workspace = Some(workspace);
        cfg.policy_file = Some(policy_path.clone());
        cfg.human_identities = vec!["operator".into(), "approver-2".into()];
        cfg.profiles.insert("operator".into(), "coordinator".into());
        cfg.profiles.insert("approver-2".into(), "coordinator".into());
        cfg.profiles.insert("builder-1".into(), "developer".into());
        cfg.harnesses.insert(
            "echo".into(),
            ua_core::config::HarnessConfig {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
                timeout_s: 20,
                ..ua_core::config::HarnessConfig::default()
            },
        );
        tune(&mut cfg);

        let hub = Hub::open(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        Self { _dir: dir, wt, policy_path, hub, reg: builtin_registry() }
    }

    fn agent(&self, label: &str) -> Caller {
        Caller {
            label: label.into(),
            kind: ActorKind::Agent,
            profile: Profile::Developer,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Http,
            org_id: ua_core::DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        }
    }

    fn human(&self, label: &str) -> Caller {
        let uid: String = self
            .hub
            .db()
            .read(|c| {
                Ok(c.query_row("SELECT user_id FROM org_bootstrap WHERE label = ?1", [label], |r| r.get(0))?)
            })
            .unwrap();
        Caller {
            label: label.into(),
            kind: ActorKind::Human,
            profile: Profile::Coordinator,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Http,
            org_id: ua_core::DEFAULT_ORG.into(),
            principal_kind: Some(ua_core::PrincipalKind::User),
            principal_id: Some(uid),
            oauth: None,
        }
    }

    fn ui_fence_for(&self, label: &str) -> ua_tools::people::UiSessionFence {
        let c = self.human(label);
        let (_, uid) = c.principal().unwrap();
        ua_tools::people::UiSessionFence {
            id_hash: "ui-session-hash-3488".into(),
            generation: 1,
            user_id: uid.to_string(),
            org_id: ua_core::DEFAULT_ORG.into(),
            direct_owner_dispatch_self_approve: true,
            narrow_approval_resolve: false,
        }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        self.call(who, tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool}({args}) failed: {e:?}"))
    }

    async fn create_task(&self, title: &str, notes: Option<&str>) -> i64 {
        let mut args = json!({ "title": title });
        if let Some(n) = notes {
            args["notes"] = json!(n);
        }
        let added = self.ok(&self.human("operator"), "task_add", args).await;
        let tid = added["id"].as_i64().unwrap();
        let wt = self.wt.display().to_string();
        self.hub
            .db()
            .write(move |tx| {
                tx.execute("UPDATE tasks SET worktree_path = ?1 WHERE id = ?2", rusqlite::params![wt, tid])?;
                Ok(())
            })
            .unwrap();
        tid
    }

    fn approval_count(&self, tool: &str) -> i64 {
        let tool = tool.to_string();
        self.hub
            .db()
            .read(move |c| {
                Ok(c.query_row("SELECT COUNT(*) FROM approvals WHERE tool = ?1", [tool], |r| r.get(0))?)
            })
            .unwrap()
    }

    fn approval_row(&self, id: i64) -> (String, Value, Option<String>, Option<String>) {
        self.hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT status, payload, policy_rule, policy_digest FROM approvals WHERE id = ?1",
                    [id],
                    |r| {
                        let status: String = r.get(0)?;
                        let payload_s: String = r.get(1)?;
                        let rule: Option<String> = r.get(2)?;
                        let digest: Option<String> = r.get(3)?;
                        let payload: Value = serde_json::from_str(&payload_s).unwrap();
                        Ok((status, payload, rule, digest))
                    },
                )?)
            })
            .unwrap()
    }

    fn requested_event_policy_rule(&self, approval_id: i64) -> Option<String> {
        self.hub
            .db()
            .read(move |c| {
                let mut stmt = c.prepare(
                    "SELECT payload FROM event_log WHERE channel = 'agent.approval.requested' ORDER BY seq DESC",
                )?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                for raw in rows {
                    let v: Value = serde_json::from_str(&raw).unwrap();
                    if v["approval_id"].as_i64() == Some(approval_id) {
                        return Ok(v["policy_rule"].as_str().map(str::to_string));
                    }
                }
                Ok(None)
            })
            .unwrap()
    }
}

fn expect_parked(res: Result<Value, UaError>, expected_tool: &str) -> i64 {
    match res {
        Err(UaError::ApprovalRequired { tool, approval_id }) => {
            assert_eq!(tool, expected_tool);
            approval_id
        }
        other => panic!("expected ApprovalRequired({expected_tool}), got {other:?}"),
    }
}

const BALANCED_POLICY: &str = "\
version: 1
enabled: true
preset: balanced
default_action: allow
rules: []
";

#[tokio::test]
async fn preset_balanced_dispatch_task_parks_once_attributes_rule_and_launches_on_retry() {
    let e = Env::with_policy(BALANCED_POLICY, |_| {});
    let tid = e.create_task("Balanced preset dispatch", Some("Run echo check")).await;
    let args = json!({ "task_id": tid, "agent": "builder-1", "harness": "echo" });

    let aid =
        expect_parked(e.call(&e.agent("builder-1"), "dispatch_task", args.clone()).await, "dispatch_task");
    assert_eq!(e.approval_count("dispatch_task"), 1);

    let (status, payload, rule, digest) = e.approval_row(aid);
    assert_eq!(status, "pending");
    assert_eq!(rule.as_deref(), Some("preset-balanced-approve-dispatch"));
    assert!(digest.as_deref().is_some_and(|d| !d.is_empty()), "policy_digest must be stamped");
    assert!(payload["run_id"].as_str().is_some(), "resolved payload must bind run_id: {payload}");
    assert!(payload["workdir"].as_str().is_some(), "resolved payload must bind workdir: {payload}");
    assert!(
        payload["prompt_sha256"].as_str().is_some(),
        "resolved payload must bind prompt_sha256: {payload}"
    );
    assert_eq!(
        e.requested_event_policy_rule(aid).as_deref(),
        Some("preset-balanced-approve-dispatch"),
        "ledger event must carry matched policy_rule"
    );

    // Both approval_pending and needs_you surface exactly one pending approval.
    let pending = e.ok(&e.human("operator"), "approval_pending", json!({ "tool": "dispatch_task" })).await;
    assert_eq!(pending["pending"].as_array().unwrap().len(), 1, "{pending}");
    let needs = e
        .ok(&e.human("operator"), "coordination_manage", json!({ "action": "needs_you", "params": {} }))
        .await;
    let approval_rows: Vec<&Value> =
        needs["rows"].as_array().unwrap().iter().filter(|r| r["kind"] == "approval").collect();
    assert_eq!(approval_rows.len(), 1, "needs_you must show one approval: {needs}");
    assert_eq!(approval_rows[0]["id"], aid);

    // Approve once -> identical retry launches cleanly and does NOT park approval #2.
    e.ok(&e.human("operator"), "approval_resolve", json!({ "id": aid, "decision": "approve" })).await;
    let launched = e.ok(&e.agent("builder-1"), "dispatch_task", args).await;
    assert_eq!(launched["ok"], true, "{launched}");
    assert!(launched["run_id"].as_str().is_some(), "{launched}");

    assert_eq!(e.approval_count("dispatch_task"), 1, "must create exactly one approval row");
    let (after_status, _, _, _) = e.approval_row(aid);
    assert_eq!(after_status, "consumed");
}

#[tokio::test]
async fn custom_policy_require_approval_with_sod_and_policy_change_refusal() {
    let custom_policy = "\
version: 1
enabled: true
default_action: allow
rules:
  - name: custom-dispatch-sod
    type: tool
    tool: dispatch_task
    action: require_approval
    separation_of_duties: true
";
    let e = Env::with_policy(custom_policy, |cfg| {
        cfg.approval_owner_dispatch_self_approve_enabled = true;
    });
    let tid = e.create_task("Custom SoD dispatch", None).await;
    let args = json!({ "task_id": tid, "agent": "builder-1", "harness": "echo" });
    let owner = e.human("operator");
    let approver2 = e.human("approver-2");

    let aid1 = expect_parked(
        ua_tools::people::scope_ui_session(
            Some(e.ui_fence_for("operator")),
            e.call(&owner, "dispatch_task", args.clone()),
        )
        .await,
        "dispatch_task",
    );
    let (_, _, rule1, _) = e.approval_row(aid1);
    assert_eq!(rule1.as_deref(), Some("custom-dispatch-sod"));
    assert_eq!(e.requested_event_policy_rule(aid1).as_deref(), Some("custom-dispatch-sod"));

    // SoD policy rule still refuses owner self-approval even with opt-in flag + UiSessionFence.
    let self_err = ua_tools::people::scope_ui_session(
        Some(e.ui_fence_for("operator")),
        e.call(&owner, "approval_resolve", json!({ "id": aid1, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(self_err.reason_code(), Some("self_approval"), "{self_err:?}");

    // Distinct approver approves aid1.
    e.ok(&approver2, "approval_resolve", json!({ "id": aid1, "decision": "approve" })).await;

    // Change the policy file before retry -> stale pass is retired and policy_changed refuses.
    let updated_policy = "\
version: 1
enabled: true
default_action: allow
rules:
  - name: custom-dispatch-sod
    type: tool
    tool: dispatch_task
    action: require_approval
    separation_of_duties: true
    description: updated digest
";
    std::fs::write(&e.policy_path, updated_policy).unwrap();

    let changed_err = e.call(&owner, "dispatch_task", args.clone()).await.unwrap_err();
    assert_eq!(changed_err.reason_code(), Some("binding_changed"), "{changed_err:?}");
    assert!(changed_err.to_string().contains("policy_changed"), "{changed_err}");

    // A fresh approval under the new digest is now pending with rule attribution.
    assert_eq!(e.approval_count("dispatch_task"), 2);
    let pending = e.ok(&approver2, "approval_pending", json!({ "tool": "dispatch_task" })).await;
    let pending_rows = pending["pending"].as_array().unwrap();
    assert_eq!(pending_rows.len(), 1, "{pending}");
    let aid2 = pending_rows[0]["id"].as_i64().unwrap();
    assert_ne!(aid2, aid1);
    assert_eq!(e.approval_row(aid2).2.as_deref(), Some("custom-dispatch-sod"));

    e.ok(&approver2, "approval_resolve", json!({ "id": aid2, "decision": "approve" })).await;
    let launched = e.ok(&owner, "dispatch_task", args).await;
    assert_eq!(launched["ok"], true, "{launched}");
}

#[tokio::test]
async fn policy_deny_default_deny_and_rate_limit_block_before_handler_gate() {
    // 1. Explicit deny rule refuses before handler gate (zero approvals parked).
    let deny_policy = "\
version: 1
enabled: true
default_action: allow
rules:
  - name: block-dispatch
    type: tool
    tool: dispatch_task
    action: deny
";
    let e_deny = Env::with_policy(deny_policy, |_| {});
    let tid = e_deny.create_task("Denied dispatch", None).await;
    let err = e_deny
        .call(
            &e_deny.agent("builder-1"),
            "dispatch_task",
            json!({ "task_id": tid, "agent": "builder-1", "harness": "echo" }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("policy_deny"), "{err:?}");
    assert_eq!(e_deny.approval_count("dispatch_task"), 0);

    // 2. default_action: deny with no allow rule refuses before handler gate.
    let default_deny_policy = "\
version: 1
enabled: true
default_action: deny
rules:
  - name: allow-tasks
    type: tool
    tool: task_add
    action: allow
";
    let e_def = Env::with_policy(default_deny_policy, |_| {});
    let tid_def = e_def.create_task("Default-deny dispatch", None).await;
    let err_def = e_def
        .call(
            &e_def.agent("builder-1"),
            "dispatch_task",
            json!({ "task_id": tid_def, "agent": "builder-1", "harness": "echo" }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_def.reason_code(), Some("default_deny"), "{err_def:?}");
    assert_eq!(e_def.approval_count("dispatch_task"), 0);

    // 3. rate_limit rule throttles after 1 call before parking a second approval.
    let rate_policy = "\
version: 1
enabled: true
preset: balanced
default_action: allow
rules:
  - name: limit-dispatch
    type: rate_limit
    tool: dispatch_task
    max_calls: 1
    window_seconds: 300
";
    let e_rate = Env::with_policy(rate_policy, |_| {});
    let t1 = e_rate.create_task("Rate limited 1", None).await;
    let t2 = e_rate.create_task("Rate limited 2", None).await;
    let args1 = json!({ "task_id": t1, "agent": "builder-1", "harness": "echo" });
    let aid1 = expect_parked(
        e_rate.call(&e_rate.agent("builder-1"), "dispatch_task", args1.clone()).await,
        "dispatch_task",
    );
    e_rate
        .ok(&e_rate.human("operator"), "approval_resolve", json!({ "id": aid1, "decision": "approve" }))
        .await;
    e_rate.ok(&e_rate.agent("builder-1"), "dispatch_task", args1).await;
    assert_eq!(e_rate.approval_count("dispatch_task"), 1);

    let rl_err = e_rate
        .call(
            &e_rate.agent("builder-1"),
            "dispatch_task",
            json!({ "task_id": t2, "agent": "builder-1", "harness": "echo" }),
        )
        .await
        .unwrap_err();
    assert_eq!(rl_err.code(), "denied", "second dispatch must hit rate_limit: {rl_err:?}");
    assert_eq!(
        e_rate.approval_count("dispatch_task"),
        1,
        "rate-limited dispatch must not park a second approval"
    );
}

#[tokio::test]
async fn preset_balanced_node_routed_dispatch_parks_single_expanded_approval() {
    let e = Env::with_policy(BALANCED_POLICY, |_| {});
    let root = e.hub.cfg().workspace.as_ref().unwrap().display().to_string();
    let cwd = e.wt.display().to_string();
    e.ok(
        &e.agent("builder-1"),
        "node_register",
        json!({
            "node": "worker-node",
            "facts": {
                "backends": ["codex"],
                "worktree_roots": [{ "path": root, "realpath": root, "exists": true }],
            }
        }),
    )
    .await;

    let tid = e.create_task("Node routed under balanced", None).await;
    let args = json!({
        "task_id": tid,
        "agent": "builder-1",
        "node": "worker-node",
        "backend": "codex",
        "node_cwd": cwd,
        "node_timeout_s": 120,
    });
    let aid =
        expect_parked(e.call(&e.agent("builder-1"), "dispatch_task", args.clone()).await, "dispatch_task");
    let (_, payload, rule, _) = e.approval_row(aid);
    assert_eq!(rule.as_deref(), Some("preset-balanced-approve-dispatch"));
    assert_eq!(payload["node"], "worker-node");
    assert_eq!(payload["backend"], "codex");
    assert_eq!(payload["node_cwd"], cwd);
    assert_eq!(payload["node_timeout_s"], 120);
    assert!(payload["run_id"].as_str().is_some());
    assert!(payload["prompt_sha256"].as_str().is_some());

    e.ok(&e.human("operator"), "approval_resolve", json!({ "id": aid, "decision": "approve" })).await;
    let routed = e.ok(&e.agent("builder-1"), "dispatch_task", args).await;
    assert_eq!(routed["routed"], "node", "{routed}");
    assert!(routed["item_id"].as_str().is_some(), "{routed}");
    assert_eq!(e.approval_count("dispatch_task"), 1);
}

#[tokio::test]
async fn dispatch_resume_under_policy_require_approval_parks_once_with_rule_attribution() {
    let resume_policy = "\
version: 1
enabled: true
default_action: allow
rules:
  - name: custom-resume-gate
    type: tool
    tool: dispatch_resume
    action: require_approval
";
    let e = Env::with_policy(resume_policy, |_| {});
    let tid = e.create_task("Resumable stub run", None).await;
    // Dispatch a stub run (no harness), cancel it, then resume under policy.
    let dispatch_args = json!({ "task_id": tid, "agent": "builder-1" });
    let aid_d = expect_parked(
        e.call(&e.agent("builder-1"), "dispatch_task", dispatch_args.clone()).await,
        "dispatch_task",
    );
    e.ok(&e.human("operator"), "approval_resolve", json!({ "id": aid_d, "decision": "approve" })).await;
    let launched = e.ok(&e.agent("builder-1"), "dispatch_task", dispatch_args).await;
    let run_id = launched["run_id"].as_str().unwrap().to_string();

    e.ok(&e.agent("builder-1"), "dispatch_cancel", json!({ "run_id": run_id, "reason": "pause" })).await;

    let resume_args = json!({ "run_id": run_id });
    let aid_r = expect_parked(
        e.call(&e.agent("builder-1"), "dispatch_resume", resume_args.clone()).await,
        "dispatch_resume",
    );
    let (_, payload, rule, _) = e.approval_row(aid_r);
    assert_eq!(rule.as_deref(), Some("custom-resume-gate"));
    assert_eq!(e.requested_event_policy_rule(aid_r).as_deref(), Some("custom-resume-gate"));
    assert_eq!(payload["run_id"], run_id);
    assert_eq!(payload["from_fence"], 1);

    e.ok(&e.human("operator"), "approval_resolve", json!({ "id": aid_r, "decision": "approve" })).await;
    let resumed = e.ok(&e.agent("builder-1"), "dispatch_resume", resume_args).await;
    assert_eq!(resumed["resumed"], true, "{resumed}");
    assert_eq!(resumed["fence"], 2, "{resumed}");
    assert_eq!(e.approval_count("dispatch_resume"), 1);
}

#[tokio::test]
async fn run_cmd_with_policy_require_approval_gates_harmless_and_dangerous_without_double_gating() {
    let shell_policy = "\
version: 1
enabled: true
default_action: allow
rules:
  - name: custom-shell-gate
    type: tool
    tool: run_cmd
    action: require_approval
";
    let e = Env::with_policy(shell_policy, |cfg| {
        cfg.approval_tools.clear();
    });
    let dev = e.agent("builder-1");
    let op = e.human("operator");

    // 1. Harmless allowed command still requires registry approval (no blanket HandlerGate::Always skip).
    let harmless = json!({ "command": "echo hello-3488" });
    let aid_h = expect_parked(e.call(&dev, "run_cmd", harmless.clone()).await, "run_cmd");
    assert_eq!(e.approval_row(aid_h).2.as_deref(), Some("custom-shell-gate"));
    e.ok(&op, "approval_resolve", json!({ "id": aid_h, "decision": "approve" })).await;
    let out_h = e.ok(&dev, "run_cmd", harmless).await;
    assert!(out_h["stdout"].as_str().unwrap_or("").contains("hello-3488"), "{out_h}");
    assert_eq!(e.approval_count("run_cmd"), 1);

    // 2. Dangerous command (`python3 -c`, which triggers force_gate's `arbitrary-code`)
    // requires exactly ONE approval (registry gates it; force_gate skips duplicate bind).
    let dangerous = json!({ "command": "python3 -c \"print('danger-3488')\"" });
    let aid_d = expect_parked(e.call(&dev, "run_cmd", dangerous.clone()).await, "run_cmd");
    assert_eq!(e.approval_row(aid_d).2.as_deref(), Some("custom-shell-gate"));
    e.ok(&op, "approval_resolve", json!({ "id": aid_d, "decision": "approve" })).await;
    let out_d = e.ok(&dev, "run_cmd", dangerous).await;
    assert!(out_d["stdout"].as_str().unwrap_or("").contains("danger-3488"), "{out_d}");
    assert_eq!(e.approval_count("run_cmd"), 2, "one approval per command, zero double-gating");
}

#[tokio::test]
async fn preset_balanced_payload_change_between_park_and_retry_returns_binding_changed_without_loop() {
    let e = Env::with_policy(BALANCED_POLICY, |_| {});
    let tid = e.create_task("Binding change under balanced", Some("Original prompt notes")).await;
    let args = json!({ "task_id": tid, "agent": "builder-1", "harness": "echo" });
    let dev = e.agent("builder-1");
    let op = e.human("operator");

    let aid1 = expect_parked(e.call(&dev, "dispatch_task", args.clone()).await, "dispatch_task");
    e.ok(&op, "approval_resolve", json!({ "id": aid1, "decision": "approve" })).await;

    // Mutate task notes after approval so prompt_sha256 / prompt_text changes.
    e.ok(&op, "task_update", json!({ "id": tid, "notes": "Modified prompt notes after approval" })).await;

    let err = e.call(&dev, "dispatch_task", args.clone()).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("approval_binding_changed"), "{err:?}");
    assert!(err.to_string().contains("prompt_sha256"), "{err}");

    // Exactly one new pending approval (#2) bound to the new payload with policy_rule attribution.
    let pending = e.ok(&op, "approval_pending", json!({ "tool": "dispatch_task" })).await;
    let rows = pending["pending"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{pending}");
    let aid2 = rows[0]["id"].as_i64().unwrap();
    assert_ne!(aid2, aid1);
    assert_eq!(e.approval_row(aid2).2.as_deref(), Some("preset-balanced-approve-dispatch"));

    e.ok(&op, "approval_resolve", json!({ "id": aid2, "decision": "approve" })).await;
    let launched = e.ok(&dev, "dispatch_task", args).await;
    assert_eq!(launched["ok"], true, "{launched}");
    assert_eq!(e.approval_count("dispatch_task"), 2, "must not loop after binding change");
}
