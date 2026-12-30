//! #3102: `require_same_org` is organization equality, and a non-default
//! organization's own people decide its approvals through their membership
//! roles (`approval_roles`, default `[org_owner]`). Silent on the hub
//! `Authority` variants, which stay `default`-only (unit-tested in `ua-org`).
//!
//! Every value here is fake. Organization B is created at the storage level,
//! as no tool creates one yet.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::approvals::{self, GateOutcome};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";
const TOOL: &str = "task_add";

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

fn agent(org: &str, label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn human(org: &str) -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

/// A person's Control Center session for `user` named `name` in `org`.
fn person(org: &str, name: &str, user: &str) -> Caller {
    Caller {
        label: name.into(),
        kind: ActorKind::Person,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Ui,
        org_id: org.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user.into()),
        oauth: None,
    }
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

impl H {
    fn new(gated: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into()];
        if gated {
            cfg.approval_tools = vec![TOOL.into()];
        }
        let hub = Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at)
                     VALUES (?1, ?1, 'Org B', '[\"coordinator\",\"developer\"]', '2026-01-01T00:00:00+00:00')",
                    [ORG_B],
                )?;
                for (user, name, role) in [
                    ("u-b-owner", "b-owner", "org_owner"),
                    ("u-b-owner2", "b-owner2", "org_owner"),
                    ("u-b-admin", "b-admin", "org_admin"),
                    ("u-b-lead", "b-lead", "team_lead"),
                    ("u-b-member", "b-member", "member"),
                    ("u-b-auditor", "b-auditor", "auditor"),
                ] {
                    tx.execute(
                        "INSERT INTO users (id, status, bootstrap, created_at) VALUES (?1, 'active', 0, '2026-01-01T00:00:00+00:00')",
                        [user],
                    )?;
                    tx.execute(
                        "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
                         VALUES (?1, ?2, ?3, ?4, 'operator', '2026-01-01T00:00:00+00:00')",
                        rusqlite::params![ORG_B, user, name, role],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        Self { hub, reg: builtin_registry(), _dir: dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{} {tool}({args}) failed: {e:?}", who.label),
        }
    }

    async fn refused(&self, who: &Caller, tool: &str, args: Value) -> String {
        match self.call(who, tool, args).await {
            Ok(v) => panic!("{} {tool} was not refused: {v}", who.label),
            Err(e) => reason(&e),
        }
    }

    /// Park a pending `task_add` request for `who` through the gate.
    fn pending(&self, who: &Caller, title: &str) -> i64 {
        let who = who.clone();
        let hub = self.hub.clone();
        let cfg_hub = hub.clone();
        let args = json!({ "title": title });
        let outcome =
            hub.db().write(move |tx| approvals::gate(tx, cfg_hub.cfg(), &who, TOOL, &args)).unwrap();
        match outcome {
            GateOutcome::Pending { approval_id } => approval_id,
            other => panic!("expected a pending request, got {other:?}"),
        }
    }

    /// `org_settings_update` is always gated: park it, approve the pass as
    /// `approver`, then make the call again and return the handler's answer.
    async fn settings_update(&self, who: &Caller, approver: &Caller, args: Value) -> Result<Value, UaError> {
        let parked = self.call(who, "org_settings_update", args.clone()).await.unwrap_err();
        let UaError::ApprovalRequired { approval_id, .. } = parked else {
            panic!("{} org_settings_update was not gated: {parked:?}", who.label);
        };
        let approved = self
            .call(approver, "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
            .await
            .unwrap_or_else(|e| panic!("{} could not approve the settings pass: {e:?}", approver.label));
        assert_eq!(approved["approval"]["status"], "approved", "{approved}");
        self.call(who, "org_settings_update", args).await
    }

    fn status(&self, id: i64) -> String {
        self.hub
            .db()
            .read(move |c| Ok(c.query_row("SELECT status FROM approvals WHERE id = ?1", [id], |r| r.get(0))?))
            .unwrap()
    }
}

/// Slice B: `default`'s human does not decide an `org-b` approval (it cannot
/// even read the row: answers exactly as a missing one); `org-b`'s owner
/// approves and consumes it; the pending/approved row is in `org-b`.
#[tokio::test]
async fn org_b_owner_approves_org_b_approval_and_default_cannot() {
    let h = H::new(true);
    let b_agent = agent(ORG_B, "builder-b");
    let b_owner = person(ORG_B, "b-owner", "u-b-owner");
    let pending = h.pending(&b_agent, "org-b work");
    let refused = h
        .refused(&human(DEFAULT_ORG), "approval_resolve", json!({ "id": pending, "decision": "approve" }))
        .await;
    assert_eq!(refused, "not_found", "another organization's approval answers as missing");
    assert_eq!(h.status(pending), "pending");
    let resolved = h.ok(&b_owner, "approval_resolve", json!({ "id": pending, "decision": "approve" })).await;
    assert_eq!(resolved["approval"]["status"], "approved", "{resolved}");
    assert_eq!(h.status(pending), "approved");
    // The pass is consumable by org-b's agent and only there.
    let hub = h.hub.clone();
    let cfg_hub = hub.clone();
    let who = b_agent.clone();
    let args = json!({ "title": "org-b work" });
    let outcome = hub.db().write(move |tx| approvals::gate(tx, cfg_hub.cfg(), &who, TOOL, &args)).unwrap();
    assert!(matches!(outcome, GateOutcome::Pass { approval_id } if approval_id == pending), "{outcome:?}");
}

/// Slice B: the default approver roles of a non-default organization are
/// `[org_owner]`; an `org_admin`, `team_lead` or `member` is refused
/// `role_required` until the owner configures the setting, and only an owner
/// (through a second approver's one-time settings approval) changes it.
#[tokio::test]
async fn org_b_approver_roles_default_to_owner_and_only_the_owner_configures_them() {
    let h = H::new(true);
    let b_agent = agent(ORG_B, "builder-b");
    let b_owner = person(ORG_B, "b-owner", "u-b-owner");
    let b_owner2 = person(ORG_B, "b-owner2", "u-b-owner2");
    let b_admin = person(ORG_B, "b-admin", "u-b-admin");
    let b_lead = person(ORG_B, "b-lead", "u-b-lead");
    let b_member = person(ORG_B, "b-member", "u-b-member");

    let first = h.pending(&b_agent, "first");
    for who in [&b_admin, &b_lead, &b_member] {
        assert_eq!(
            h.refused(who, "approval_resolve", json!({ "id": first, "decision": "approve" })).await,
            "role_required",
            "{} must not approve by default",
            who.label
        );
    }
    h.ok(&b_owner, "approval_resolve", json!({ "id": first, "decision": "approve" })).await;

    // Only an owner changes the setting; the other writer roles are refused
    // after the settings request's one-time approval.
    for who in [&b_admin, &b_lead, &b_member] {
        let e =
            h.settings_update(who, &b_owner2, json!({ "approval_roles": ["org_admin"] })).await.unwrap_err();
        assert_eq!(reason(&e), "role_required", "{} must not change approver roles: {e:?}", who.label);
    }
    // Values are validated: unknown role, auditor, empty and duplicates refuse.
    for bad in [
        json!(["bogus"]),
        json!(["auditor"]),
        json!([]),
        json!(["member", "member"]),
        json!(["org_owner", "auditor"]),
    ] {
        let e = h.settings_update(&b_owner, &b_owner2, json!({ "approval_roles": bad })).await.unwrap_err();
        assert_eq!(reason(&e), "invalid_argument", "{bad:?}: {e:?}");
    }
    let settings = h
        .settings_update(
            &b_owner,
            &b_owner2,
            json!({ "approval_roles": ["member", "org_owner", "team_lead"] }),
        )
        .await
        .unwrap();
    assert_eq!(settings["changed"], true, "{settings}");
    assert_eq!(
        settings["settings"]["approval_roles"],
        json!(["org_owner", "team_lead", "member"]),
        "canonical order: strongest first"
    );
    // The new roles decide the next approval; an unlisted writer still cannot.
    let second = h.pending(&b_agent, "second");
    assert_eq!(
        h.refused(&b_admin, "approval_resolve", json!({ "id": second, "decision": "approve" })).await,
        "role_required"
    );
    h.ok(&b_member, "approval_resolve", json!({ "id": second, "decision": "approve" })).await;
    // Setting only the other field leaves approval_roles in place (the settings
    // pass must now be approved by one of the newly configured roles).
    let embedder =
        h.settings_update(&b_owner, &b_member, json!({ "allow_remote_embedder": true })).await.unwrap();
    assert_eq!(embedder["changed"], true, "{embedder}");
    assert_eq!(
        embedder["settings"]["approval_roles"],
        json!(["org_owner", "team_lead", "member"]),
        "{embedder}"
    );
}

/// Tasks #3456, #3457, #3458: settings under which no active member could
/// decide an approval are refused, whichever of the two lists would cause it.
#[tokio::test]
async fn settings_that_leave_nobody_to_approve_are_refused() {
    let h = H::new(true);
    let b_owner = person(ORG_B, "b-owner", "u-b-owner");
    let b_owner2 = person(ORG_B, "b-owner2", "u-b-owner2");
    // `org-b` allows `coordinator` and `developer` and has active members in
    // every role.
    for bad in [
        // No profile in `allowed_profiles` allows `approval_resolve`.
        json!({ "allowed_profiles": ["developer"] }),
        json!({ "allowed_profiles": ["developer", "lead"] }),
        // `#3457` Developer floor: omitting `developer` leaves non-owner roles
        // at `reviewer`, which never receives ephemeral `approval_resolve`.
        json!({ "allowed_profiles": ["approver", "reviewer"], "approval_roles": ["member"] }),
        json!({ "allowed_profiles": ["approver", "reviewer"], "approval_roles": ["team_lead", "member"] }),
        json!({ "allowed_profiles": ["approver", "reviewer"], "approval_roles": ["org_admin"] }),
    ] {
        let e = h.settings_update(&b_owner, &b_owner2, bad.clone()).await.unwrap_err();
        assert_eq!(reason(&e), "no_approver", "{bad}: {e:?}");
    }
    // `#3457`: non-owner roles with active holders and >= Developer base
    // profile CAN now decide under a deciding ceiling (`coordinator` or
    // `approver`).
    for good in [
        json!({ "approval_roles": ["org_admin"] }),
        json!({ "approval_roles": ["member"] }),
        json!({ "approval_roles": ["team_lead", "member"] }),
        json!({ "allowed_profiles": ["approver", "lead"], "approval_roles": ["org_admin"] }),
        json!({ "allowed_profiles": ["approver", "developer"], "approval_roles": ["org_admin"] }),
        json!({ "allowed_profiles": ["approver", "lead"], "approval_roles": ["org_owner"] }),
    ] {
        let v = h.settings_update(&b_owner, &b_owner2, good.clone()).await;
        assert_eq!(v.as_ref().map(|v| &v["changed"]).ok(), Some(&json!(true)), "{good}: {v:?}");
        h.hub
            .db()
            .write(|tx| {
                tx.execute(
                    "UPDATE orgs SET allowed_profiles = '[\"coordinator\",\"developer\"]', \
                     approval_roles = '[\"org_owner\"]' WHERE id = ?1",
                    [ORG_B],
                )?;
                Ok(())
            })
            .unwrap();
    }
    // Active-holder check (`#3457` + `#3458`): removing the only `member`
    // makes `approval_roles: ["member"]` fail closed with `no_approver`.
    h.hub
        .db()
        .write(|tx| {
            tx.execute("DELETE FROM org_memberships WHERE org_id = ?1 AND user_id = 'u-b-member'", [ORG_B])?;
            Ok(())
        })
        .unwrap();
    let e =
        h.settings_update(&b_owner, &b_owner2, json!({ "approval_roles": ["member"] })).await.unwrap_err();
    assert_eq!(reason(&e), "no_approver", "empty member role must refuse: {e:?}");
}

/// Owner decision 2026-12-16: an `org_owner` may resolve its own request in
/// its own organization, and the resolved event says `self_approved: true`.
#[tokio::test]
async fn org_b_owner_self_approves_own_request_and_event_says_so() {
    let h = H::new(true);
    let b_owner = person(ORG_B, "b-owner", "u-b-owner");
    let own = h.pending(&b_owner, "owner's own request");
    let approved = h.ok(&b_owner, "approval_resolve", json!({ "id": own, "decision": "approve" })).await;
    assert_eq!(approved["approval"]["status"], "approved", "{approved}");
    let payload: Value = h
        .hub
        .db()
        .read(|c| {
            let raw: String = c.query_row(
                "SELECT payload FROM event_log WHERE channel = 'agent.approval.resolved' ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            Ok(serde_json::from_str(&raw).unwrap())
        })
        .unwrap();
    assert_eq!(payload["self_approved"], json!(true), "{payload}");
    assert_eq!(payload["resolver_is_requester"], json!(true), "{payload}");
    // A requester still withdraws its own pending request, and the owner may
    // deny someone else's.
    let other = h.pending(&b_owner, "owner's second request");
    let withdrawn = h.ok(&b_owner, "approval_resolve", json!({ "id": other, "decision": "deny" })).await;
    assert_eq!(withdrawn["approval"]["status"], "denied", "{withdrawn}");
    let agents = h.pending(&agent(ORG_B, "builder-b"), "someone else's request");
    let denied = h.ok(&b_owner, "approval_resolve", json!({ "id": agents, "decision": "deny" })).await;
    assert_eq!(denied["approval"]["status"], "denied", "{denied}");
}

/// The self-approval exemption is only for the organization's own
/// `org_owner`: another role configured in `approval_roles` still cannot
/// approve its own request.
#[tokio::test]
async fn non_owner_role_self_approval_is_still_refused() {
    let h = H::new(true);
    let b_owner = person(ORG_B, "b-owner", "u-b-owner");
    let b_owner2 = person(ORG_B, "b-owner2", "u-b-owner2");
    let b_member = person(ORG_B, "b-member", "u-b-member");
    let settings = h
        .settings_update(&b_owner, &b_owner2, json!({ "approval_roles": ["org_owner", "member"] }))
        .await
        .unwrap();
    assert_eq!(settings["settings"]["approval_roles"], json!(["org_owner", "member"]), "{settings}");
    let own = h.pending(&b_member, "member's own request");
    assert_eq!(
        h.refused(&b_member, "approval_resolve", json!({ "id": own, "decision": "approve" })).await,
        "self_approval"
    );
    let other = h.pending(&agent(ORG_B, "builder-b"), "agent's request");
    let approved = h.ok(&b_member, "approval_resolve", json!({ "id": other, "decision": "approve" })).await;
    assert_eq!(approved["approval"]["status"], "approved", "{approved}");
}

/// `#3467` Part 1 pure hub-side test matrix:
/// - accepted only when `approval_owner_dispatch_self_approve_enabled = true`,
///   default org, tool `dispatch_task`, one-shot, same user pair, all
///   `UiSessionFence` checks pass (including direct cookie-boundary capability),
///   park-time policy digest is present and matches live policy, and live policy
///   names no SoD rule covering `dispatch_task` (records `self_approved: true`,
///   retry consumes and starts run);
/// - each fence condition removed one at a time (missing fence, missing direct
///   capability, nested tool call with a valid fence, wrong org, mismatched
///   user, not hub owner, revoked session, bumped membership generation) ->
///   `self_approval`;
/// - live policy naming `dispatch_task` in `sod_tools` or a `require_approval`
///   rule with `separation_of_duties: true` (including globs, omitted `tool`,
///   multi-key alias, and nested braces), park-vs-resolve policy drift, or
///   missing park-time `policy_digest` -> `self_approval`;
/// - config key off still parks `dispatch_task` so an independent approver can
///   approve and launch it, while refusing self-approval at resolve and consume
///   (`self_approval`);
/// - `self_approved` never appears on other tools (`plan_delete`) or an agent
///   sharing the owner's label;
/// - `pass_scope = "session"` stays refused (`self_approval`).
#[tokio::test]
async fn owner_dispatch_self_approval_hub_matrix() {
    use ua_core::config::HarnessConfig;
    use ua_tools::people::{UiSessionFence, scope_ui_session};
    use ua_tools::registry::{ToolCtx, tool};

    let dir = tempfile::tempdir().unwrap();
    let wt = dir.path().join("wt-3467");
    std::fs::create_dir_all(&wt).unwrap();

    let make_cfg = |enabled: bool, policy_file: Option<std::path::PathBuf>| {
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.enforce_auth = true;
        cfg.human_identities = vec!["operator".into()];
        cfg.approval_tools = vec!["plan_delete".into()];
        cfg.approval_reusable_passes_enabled = true;
        cfg.approval_owner_dispatch_self_approve_enabled = enabled;
        cfg.policy_file = policy_file;
        cfg.harnesses.insert(
            "echo".into(),
            HarnessConfig {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
                timeout_s: 20,
                ..HarnessConfig::default()
            },
        );
        cfg
    };

    let hub_on = Hub::in_memory(make_cfg(true, None)).unwrap();
    ua_tools::people::bootstrap(&hub_on).unwrap();
    let mut reg = builtin_registry();
    reg.add(tool(
        "nested_approve_wrapper",
        "Test-only outer tool that invokes approval_resolve nested inside a handler.",
        |ctx: ToolCtx, a: Value| async move {
            builtin_registry().call(&ctx.hub, &ctx.caller, "approval_resolve", a).await
        },
    ));

    // Look up bootstrapped hub owner user_id + generation and seed a live browser session,
    // plus a second default-org non-owner person with their own live browser session.
    let (owner_uid, owner_gen, non_owner_uid): (String, i64, String) = hub_on
        .db()
        .write(|tx| {
            let uid: String = tx.query_row(
                "SELECT user_id FROM org_memberships WHERE org_id = 'default' AND name = 'operator'",
                [],
                |r| r.get(0),
            )?;
            let generation = ua_tools::people::membership_generation(tx, DEFAULT_ORG, &uid)?.unwrap();
            tx.execute(
                "INSERT INTO ui_sessions (org_id, id_hash, label, csrf, method, created_at, expires_at, user_id) \
                 VALUES ('default', 'hash-owner-live', 'operator', 'csrf-1', 'login_link', \
                 '2026-01-01T00:00:00+00:00', '2099-01-01T00:00:00+00:00', ?1)",
                [&uid],
            )?;
            let other_uid = "u-default-member".to_string();
            tx.execute(
                "INSERT INTO users (id, status, bootstrap, created_at) \
                 VALUES (?1, 'active', 0, '2026-01-01T00:00:00+00:00')",
                [&other_uid],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES ('default', ?1, 'member-1', 'org_admin', 'operator', '2026-01-01T00:00:00+00:00')",
                [&other_uid],
            )?;
            tx.execute(
                "INSERT INTO ui_sessions (org_id, id_hash, label, csrf, method, created_at, expires_at, user_id) \
                 VALUES ('default', 'hash-member-live', 'member-1', 'csrf-2', 'login_link', \
                 '2026-01-01T00:00:00+00:00', '2099-01-01T00:00:00+00:00', ?1)",
                [&other_uid],
            )?;
            Ok((uid, generation, other_uid))
        })
        .unwrap();

    let owner = Caller {
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        transport: Transport::Http,
        ..person(DEFAULT_ORG, "operator", &owner_uid)
    };
    let non_owner = Caller {
        profile: Profile::Operator,
        enforce_profile: false,
        transport: Transport::Http,
        ..person(DEFAULT_ORG, "member-1", &non_owner_uid)
    };
    let owner_fence = UiSessionFence {
        id_hash: "hash-owner-live".into(),
        generation: owner_gen,
        user_id: owner_uid.clone(),
        org_id: DEFAULT_ORG.into(),
        narrow_approval_resolve: false,
        direct_owner_dispatch_self_approve: true,
    };

    async fn make_task(reg: &Registry, hub: &Hub, owner: &Caller, wt: &std::path::Path, title: &str) -> i64 {
        let tid = reg.call(hub, owner, "task_add", json!({ "title": title })).await.unwrap()["id"]
            .as_i64()
            .unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "UPDATE tasks SET worktree_path = ?1 WHERE id = ?2",
                    rusqlite::params![wt.display().to_string(), tid],
                )?;
                Ok(())
            })
            .unwrap();
        tid
    }

    // 1. Config OFF: hub owner with browser fence STILL parks `dispatch_task`
    // so an independent approver can approve and start it, while self-approval
    // stays refused (`self_approval`).
    let mut cfg_off_two = make_cfg(false, None);
    cfg_off_two.human_identities.push("operator-indep".into());
    let hub_off = Hub::new(cfg_off_two, hub_on.db().clone());
    let indep_uid = "u-owner-indep".to_string();
    hub_off
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO users (id, status, bootstrap, created_at) \
                 VALUES (?1, 'active', 0, '2026-01-01T00:00:00+00:00')",
                [&indep_uid],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES ('default', ?1, 'operator-indep', 'org_owner', 'operator', '2026-01-01T00:00:00+00:00')",
                [&indep_uid],
            )?;
            Ok(())
        })
        .unwrap();
    let indep_owner = Caller {
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        transport: Transport::Http,
        ..person(DEFAULT_ORG, "operator-indep", &indep_uid)
    };
    let tid_off = make_task(&reg, &hub_on, &owner, &wt, "Config off independent approver").await;
    let off_args = json!({ "task_id": tid_off, "agent": "builder-1", "harness": "echo" });
    let UaError::ApprovalRequired { approval_id: aid_off, .. } = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(&hub_off, &owner, "dispatch_task", off_args.clone()),
    )
    .await
    .unwrap_err() else {
        panic!("expected dispatch_task with config off to park an approval for an independent approver");
    };
    let self_off_err = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(&hub_off, &owner, "approval_resolve", json!({ "id": aid_off, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(
        reason(&self_off_err),
        "self_approval",
        "config off must refuse self-approval: {self_off_err:?}"
    );
    let indep_ok = reg
        .call(&hub_off, &indep_owner, "approval_resolve", json!({ "id": aid_off, "decision": "approve" }))
        .await
        .unwrap();
    assert_eq!(indep_ok["approval"]["status"], "approved", "{indep_ok}");
    let started_off = reg.call(&hub_off, &owner, "dispatch_task", off_args).await.unwrap();
    assert_eq!(started_off["ok"], true, "{started_off}");
    assert!(started_off["run_id"].as_str().is_some(), "{started_off}");

    // 2. Park with config ON -> test each removed fence condition and guardrail one at a time.
    let tid_matrix = make_task(&reg, &hub_on, &owner, &wt, "Matrix dispatch").await;
    let dispatch_args = json!({ "task_id": tid_matrix, "agent": "builder-1", "harness": "echo" });
    let UaError::ApprovalRequired { approval_id: aid_matrix, .. } =
        reg.call(&hub_on, &owner, "dispatch_task", dispatch_args.clone()).await.unwrap_err()
    else {
        panic!("expected dispatch_task to park an approval");
    };

    // 2a. Missing fence (e.g. bearer / CLI / OAuth) -> self_approval.
    let e = reg
        .call(&hub_on, &owner, "approval_resolve", json!({ "id": aid_matrix, "decision": "approve" }))
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "missing fence: {e:?}");

    // 2b. Wrong org on fence -> self_approval.
    let wrong_org_fence = UiSessionFence { org_id: ORG_B.into(), ..owner_fence.clone() };
    let e = scope_ui_session(
        Some(wrong_org_fence),
        reg.call(&hub_on, &owner, "approval_resolve", json!({ "id": aid_matrix, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "wrong org fence: {e:?}");

    // 2c. Mismatched user on fence -> self_approval.
    let wrong_user_fence = UiSessionFence { user_id: non_owner_uid.clone(), ..owner_fence.clone() };
    let e = scope_ui_session(
        Some(wrong_user_fence),
        reg.call(&hub_on, &owner, "approval_resolve", json!({ "id": aid_matrix, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "mismatched user fence: {e:?}");

    // 2c2. Valid fence without direct_owner_dispatch_self_approve capability -> self_approval.
    let no_cap_fence = UiSessionFence { direct_owner_dispatch_self_approve: false, ..owner_fence.clone() };
    let e = scope_ui_session(
        Some(no_cap_fence),
        reg.call(&hub_on, &owner, "approval_resolve", json!({ "id": aid_matrix, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "fence without direct capability: {e:?}");

    // 2c3. Nested approval_resolve invoked from inside an outer tool handler
    // with a valid live owner_fence -> capability stripped -> self_approval.
    let e = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(
            &hub_on,
            &owner,
            "nested_approve_wrapper",
            json!({ "id": aid_matrix, "decision": "approve" }),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(
        reason(&e),
        "self_approval",
        "nested approval_resolve must strip direct browser capability: {e:?}"
    );

    // 2d. Non-owner person in `default` with their own live browser session -> refused (self_approval / not_human).
    let non_owner_fence = UiSessionFence {
        id_hash: "hash-member-live".into(),
        generation: 1,
        user_id: non_owner_uid.clone(),
        org_id: DEFAULT_ORG.into(),
        narrow_approval_resolve: false,
        direct_owner_dispatch_self_approve: false,
    };
    let tid_non_owner = make_task(&reg, &hub_on, &owner, &wt, "Non owner dispatch").await;
    let aid_non_owner = match hub_on
        .db()
        .write(|tx| {
            approvals::gate(
                tx,
                hub_on.cfg(),
                &non_owner,
                "dispatch_task",
                &json!({ "task_id": tid_non_owner, "agent": "builder-1" }),
            )
        })
        .unwrap()
    {
        GateOutcome::Pending { approval_id } => approval_id,
        other => panic!("expected non-owner dispatch_task to park: {other:?}"),
    };
    let e = scope_ui_session(
        Some(non_owner_fence),
        reg.call(
            &hub_on,
            &non_owner,
            "approval_resolve",
            json!({ "id": aid_non_owner, "decision": "approve" }),
        ),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(reason(&e).as_str(), "self_approval" | "not_human"),
        "non-owner must never self-approve in default: {e:?}"
    );

    // 2e. Config key OFF at resolve (same pending approval parked while ON) -> self_approval.
    let e = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(&hub_off, &owner, "approval_resolve", json!({ "id": aid_matrix, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "config off at resolve: {e:?}");

    // 2f. Policy naming `dispatch_task` in `sod_tools` -> self_approval.
    let sod_list_path = dir.path().join("policy-sod-list.yaml");
    std::fs::write(
        &sod_list_path,
        "version: 1\nsod_tools:\n  - dispatch_task\nrules:\n  - name: allow_resolve\n    type: tool\n    tool: approval_resolve\n    action: allow\n",
    )
    .unwrap();
    let hub_sod_list = Hub::new(make_cfg(true, Some(sod_list_path)), hub_on.db().clone());
    let e = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(
            &hub_sod_list,
            &owner,
            "approval_resolve",
            json!({ "id": aid_matrix, "decision": "approve" }),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "policy sod_tools: {e:?}");

    // 2g. Policy naming `dispatch_task` in a `require_approval` rule with `separation_of_duties: true` -> self_approval.
    let sod_rule_path = dir.path().join("policy-sod-rule.yaml");
    std::fs::write(
        &sod_rule_path,
        "version: 1\nrules:\n  - name: sod_dispatch\n    type: tool\n    tool: dispatch_task\n    action: require_approval\n    separation_of_duties: true\n",
    )
    .unwrap();
    let hub_sod_rule = Hub::new(make_cfg(true, Some(sod_rule_path)), hub_on.db().clone());
    let e = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(
            &hub_sod_rule,
            &owner,
            "approval_resolve",
            json!({ "id": aid_matrix, "decision": "approve" }),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "policy separation_of_duties rule: {e:?}");

    // 2g2. Glob SoD rule (`dispatch_*`), omitted-`tool` SoD rule (`*`), and
    // multi-key alias (`separation_of_duties: false`, `require_distinct_approver: true`) -> self_approval.
    for (fname, yaml, label) in [
        (
            "policy-sod-glob.yaml",
            "version: 1\nrules:\n  - name: sod_glob\n    type: tool\n    tool: \"dispatch_*\"\n    action: require_approval\n    separation_of_duties: true\n",
            "glob SoD rule",
        ),
        (
            "policy-sod-omitted-tool.yaml",
            "version: 1\nrules:\n  - name: sod_all\n    type: tool\n    roles: [developer]\n    action: require_approval\n    separation_of_duties: true\n",
            "omitted-tool SoD rule",
        ),
        (
            "policy-sod-multi-key.yaml",
            "version: 1\nrules:\n  - name: sod_alias\n    type: tool\n    tool: dispatch_task\n    action: require_approval\n    separation_of_duties: false\n    require_distinct_approver: true\n",
            "multi-key SoD alias rule",
        ),
        (
            "policy-sod-nested-brace.yaml",
            "version: 1\nrules:\n  - name: sod_nested\n    type: tool\n    tool: \"{run_cmd,{plan_delete,dispatch_task}}\"\n    action: require_approval\n    separation_of_duties: true\n",
            "nested-brace SoD rule",
        ),
    ] {
        let p = dir.path().join(fname);
        std::fs::write(&p, yaml).unwrap();
        let h_sod = Hub::new(make_cfg(true, Some(p)), hub_on.db().clone());
        let e = scope_ui_session(
            Some(owner_fence.clone()),
            reg.call(&h_sod, &owner, "approval_resolve", json!({ "id": aid_matrix, "decision": "approve" })),
        )
        .await
        .unwrap_err();
        assert_eq!(reason(&e), "self_approval", "{label}: {e:?}");
    }

    // 2g3. Park-vs-resolve policy drift: parked under SoD policy Rev 1, swapped to clean Rev 2 at resolve -> self_approval.
    let drift_policy_path = dir.path().join("policy-drift.yaml");
    std::fs::write(
        &drift_policy_path,
        "version: 1\nsod_tools:\n  - dispatch_task\nrules:\n  - name: allow_all\n    type: tool\n    tool: \"*\"\n    action: allow\n",
    )
    .unwrap();
    let hub_drift = Hub::new(make_cfg(true, Some(drift_policy_path.clone())), hub_on.db().clone());
    let tid_drift = make_task(&reg, &hub_on, &owner, &wt, "Policy drift dispatch").await;
    let aid_drift = match hub_drift
        .db()
        .write(|tx| {
            approvals::gate(
                tx,
                hub_drift.cfg(),
                &owner,
                "dispatch_task",
                &json!({ "task_id": tid_drift, "agent": "builder-1" }),
            )
        })
        .unwrap()
    {
        GateOutcome::Pending { approval_id } => approval_id,
        other => panic!("expected drift dispatch_task to park: {other:?}"),
    };
    std::fs::write(
        &drift_policy_path,
        "version: 1\nrules:\n  - name: allow_all\n    type: tool\n    tool: \"*\"\n    action: allow\n",
    )
    .unwrap();
    let e = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(&hub_drift, &owner, "approval_resolve", json!({ "id": aid_drift, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "park-vs-resolve policy drift must refuse: {e:?}");

    // 2g4. Missing park-time policy_digest (`NULL`) must fail closed (`self_approval`).
    let saved_digest: Option<String> = hub_on
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT policy_digest FROM approvals WHERE id = ?1", [aid_matrix], |r| r.get(0))?)
        })
        .unwrap();
    assert!(saved_digest.is_some(), "newly parked row should carry a policy_digest");
    hub_on
        .db()
        .write(|tx| {
            tx.execute("UPDATE approvals SET policy_digest = NULL WHERE id = ?1", [aid_matrix])?;
            Ok(())
        })
        .unwrap();
    let e = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(&hub_on, &owner, "approval_resolve", json!({ "id": aid_matrix, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "NULL park-time policy_digest must fail closed: {e:?}");
    hub_on
        .db()
        .write(|tx| {
            tx.execute(
                "UPDATE approvals SET policy_digest = ?2 WHERE id = ?1",
                rusqlite::params![aid_matrix, saved_digest],
            )?;
            Ok(())
        })
        .unwrap();

    // 2h. `pass_scope = "session"` stays refused (`self_approval`) even with all conditions met.
    let e = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(
            &hub_on,
            &owner,
            "approval_resolve",
            json!({ "id": aid_matrix, "decision": "approve", "pass_scope": "session" }),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "reusable session pass self-grant: {e:?}");

    // 2i. Other tools (e.g. `plan_delete`) still refuse `self_approval` even with all fence conditions.
    let other_tool_aid = match hub_on
        .db()
        .write(|tx| approvals::gate(tx, hub_on.cfg(), &owner, "plan_delete", &json!({ "id": 1 })))
        .unwrap()
    {
        GateOutcome::Pending { approval_id } => approval_id,
        other => panic!("expected pending for plan_delete: {other:?}"),
    };
    let e = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(&hub_on, &owner, "approval_resolve", json!({ "id": other_tool_aid, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "other tool must not self-approve: {e:?}");

    // 2j. Agent sharing the owner's label (`requested_by_kind = 'agent'`) -> self_approval.
    let spoof_agent = agent(DEFAULT_ORG, "operator");
    let spoof_aid = match hub_on
        .db()
        .write(|tx| {
            approvals::gate(
                tx,
                hub_on.cfg(),
                &spoof_agent,
                "dispatch_task",
                &json!({ "task_id": tid_matrix, "agent": "operator" }),
            )
        })
        .unwrap()
    {
        GateOutcome::Pending { approval_id } => approval_id,
        other => panic!("expected pending for agent-labeled operator: {other:?}"),
    };
    let e = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(&hub_on, &owner, "approval_resolve", json!({ "id": spoof_aid, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "agent-requested row must not self-approve: {e:?}");

    // 2k. Revoked session -> self_approval; bumped membership generation -> self_approval.
    let stale_gen_fence = UiSessionFence { generation: owner_gen + 99, ..owner_fence.clone() };
    let e = scope_ui_session(
        Some(stale_gen_fence),
        reg.call(&hub_on, &owner, "approval_resolve", json!({ "id": aid_matrix, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "stale membership generation: {e:?}");

    hub_on
        .db()
        .write(|tx| {
            tx.execute(
                "UPDATE ui_sessions SET revoked_at = '2026-01-02T00:00:00+00:00' WHERE id_hash = 'hash-owner-live'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let e = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(&hub_on, &owner, "approval_resolve", json!({ "id": aid_matrix, "decision": "approve" })),
    )
    .await
    .unwrap_err();
    assert_eq!(reason(&e), "self_approval", "revoked browser session: {e:?}");

    // Restore live session for the accepted path.
    hub_on
        .db()
        .write(|tx| {
            tx.execute("UPDATE ui_sessions SET revoked_at = NULL WHERE id_hash = 'hash-owner-live'", [])?;
            Ok(())
        })
        .unwrap();

    // 3. Accepted path: all conditions met -> approves with `self_approved: true`!
    let approved = scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(&hub_on, &owner, "approval_resolve", json!({ "id": aid_matrix, "decision": "approve" })),
    )
    .await
    .unwrap();
    assert_eq!(approved["approval"]["status"], "approved", "{approved}");

    let resolved_payload: Value = hub_on
        .db()
        .read(|c| {
            let raw: String = c.query_row(
                "SELECT payload FROM event_log WHERE channel = 'agent.approval.resolved' ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?;
            Ok(serde_json::from_str(&raw).unwrap())
        })
        .unwrap();
    assert_eq!(resolved_payload["tool"], "dispatch_task", "{resolved_payload}");
    assert_eq!(resolved_payload["self_approved"], json!(true), "{resolved_payload}");
    assert_eq!(resolved_payload["resolver_is_requester"], json!(true), "{resolved_payload}");

    // 3b. Kill switch flipped OFF between resolve and retry -> consume refused (`self_approval`).
    let e = reg.call(&hub_off, &owner, "dispatch_task", dispatch_args.clone()).await.unwrap_err();
    assert_eq!(reason(&e), "self_approval", "config off at consume must refuse: {e:?}");

    // 3c. With config ON, identical retry consumes the pass and mints the run.
    let started = reg.call(&hub_on, &owner, "dispatch_task", dispatch_args).await.unwrap();
    assert_eq!(started["ok"], true, "{started}");
    assert!(started["run_id"].as_str().is_some(), "{started}");

    // 3d. Non-wedging consume: a disabled self-approved pass does NOT block a
    // subsequent independently-approved pass for the same payload.
    let tid_indep = make_task(&reg, &hub_on, &owner, &wt, "Independent pass after disabled self pass").await;
    let indep_args = json!({
        "task_id": tid_indep,
        "agent": "builder-1",
        "harness": "echo",
        "prompt": "independent-after-self",
    });
    let aid_self_first = match reg.call(&hub_on, &owner, "dispatch_task", indep_args.clone()).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("expected dispatch_task to park: {other:?}"),
    };
    scope_ui_session(
        Some(owner_fence.clone()),
        reg.call(&hub_on, &owner, "approval_resolve", json!({ "id": aid_self_first, "decision": "approve" })),
    )
    .await
    .unwrap();
    // Insert a second identical pending row and approve it via a distinct hub owner.
    let mut cfg_two_owners = make_cfg(false, None);
    cfg_two_owners.human_identities.push("operator-2".into());
    let hub_two_off = Hub::new(cfg_two_owners, hub_on.db().clone());
    let owner2_uid = "u-owner-2".to_string();
    let aid_indep_second: i64 = hub_two_off
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO users (id, status, bootstrap, created_at) \
                 VALUES (?1, 'active', 0, '2026-01-01T00:00:00+00:00')",
                [&owner2_uid],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES ('default', ?1, 'operator-2', 'org_owner', 'operator', '2026-01-01T00:00:00+00:00')",
                [&owner2_uid],
            )?;
            tx.execute(
                "INSERT INTO approvals (org_id, tool, payload, requested_by, requested_by_kind, requested_by_id, status, policy_digest, created_at, updated_at) \
                 SELECT org_id, tool, payload, requested_by, requested_by_kind, requested_by_id, 'pending', policy_digest, created_at, updated_at \
                 FROM approvals WHERE id = ?1",
                [aid_self_first],
            )?;
            Ok(tx.last_insert_rowid())
        })
        .unwrap();
    let owner2 = Caller {
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        transport: Transport::Http,
        ..person(DEFAULT_ORG, "operator-2", &owner2_uid)
    };
    reg.call(
        &hub_two_off,
        &owner2,
        "approval_resolve",
        json!({ "id": aid_indep_second, "decision": "approve" }),
    )
    .await
    .unwrap();
    // Flag is OFF on `hub_two_off`: disabled `aid_self_first` is skipped and `aid_indep_second` is consumed!
    let started_indep = reg.call(&hub_two_off, &owner, "dispatch_task", indep_args).await.unwrap();
    assert_eq!(started_indep["ok"], true, "{started_indep}");
    assert!(started_indep["run_id"].as_str().is_some(), "{started_indep}");
}
