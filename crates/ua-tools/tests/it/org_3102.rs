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
