//! Who decides an approval in the browser (task #3428): the approval endpoints
//! pass every verified person on, and `approval_resolve` and
//! `approval_pass_revoke` decide by the membership's role, read on every call.

use crate::common;

use common::*;
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, DEFAULT_ORG, Profile, UaError, identity::Transport};

const ORG_B: &str = "org-approvers-b";
const AT: &str = "2026-01-01T00:00:00+00:00";
const AGENT_TOKEN: &str = "builder-1-token-not-real-0123456789";

/// A person who is no hub owner, signed in to B; another person is the hub
/// owner, signed in to the default organization.
struct Env {
    hub: TestHub,
    person: String,
    owner: String,
    user: String,
}

fn exec(hub: &TestHub, sql: String) {
    hub.state.hub.db().write(move |tx| Ok(tx.execute_batch(&sql)?)).unwrap();
}

fn status_of(hub: &TestHub, id: i64) -> String {
    hub.state
        .hub
        .db()
        .read(move |c| Ok(c.query_row("SELECT status FROM approvals WHERE id = ?1", [id], |r| r.get(0))?))
        .unwrap()
}

impl Env {
    async fn new() -> Self {
        let mut cfg = config();
        cfg.approval_tools = vec!["task_delete".into()];
        cfg.profiles.insert("operator".into(), "coordinator".into());
        cfg.human_identities = vec!["person-1".into(), "operator".into()];
        cfg.agent_tokens = Some(secrecy::SecretString::from(format!("builder-1:{AGENT_TOKEN}")));
        let hub = TestHub::new(cfg.clone());
        let default_session = hub.sign_in("person-1").await;
        let owner = hub.sign_in("operator").await;
        let user: String = hub
            .state
            .hub
            .db()
            .read(|c| {
                Ok(c.query_row("SELECT user_id FROM org_memberships WHERE name = 'person-1'", [], |r| {
                    r.get(0)
                })?)
            })
            .unwrap();
        exec(
            &hub,
            format!(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('{ORG_B}', 'b', 'B', '[\"coordinator\",\"developer\",\"lead\",\"reviewer\"]', '{AT}'); \
                 INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES ('{ORG_B}', '{user}', 'b-person', 'org_owner', 'operator', '{AT}');"
            ),
        );
        let csrf = hub.csrf(&default_session).await;
        let resp =
            hub.send(form("/login/switch", &[("org", ORG_B), ("csrf", &csrf)], Some(&default_session))).await;
        let person = session_cookie(&resp).expect("the switch opens a session in B");
        // From here on the person holds no hub authority, only the membership.
        cfg.human_identities = vec!["operator".into()];
        Self { hub: hub.restarted(cfg), person, owner, user }
    }

    /// Make the person's membership in B hold `role`, under that role's own
    /// default profile.
    fn role(&self, role: &str) {
        exec(
            &self.hub,
            format!(
                "UPDATE org_memberships SET role = '{role}' WHERE org_id = '{ORG_B}' AND user_id = '{}'",
                self.user
            ),
        );
    }

    /// A pending `task_delete` that an agent of `org` asked for.
    async fn park(&self, org: &str) -> i64 {
        let who = Caller {
            org_id: org.into(),
            profile: Profile::Developer,
            kind: ActorKind::Agent,
            ..Caller::local("builder-1", Transport::Http)
        };
        let call = |tool: &'static str, args: Value| {
            self.hub.state.registry.call(&self.hub.state.hub, &who, tool, args)
        };
        let task = call("task_add", json!({ "title": "Old task" })).await.unwrap()["id"].clone();
        match call("task_delete", json!({ "id": task })).await {
            Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
            other => panic!("expected a parked call, got {other:?}"),
        }
    }

    async fn post(&self, cookie: &str, path: &str, body: Value) -> (u16, Value) {
        let csrf = self.hub.csrf(cookie).await;
        let resp =
            self.hub.send(post_json(path, &body, &[("cookie", cookie), ("x-csrf-token", &csrf)])).await;
        (resp.status().as_u16(), json_body(resp).await)
    }

    async fn decide(&self, cookie: &str, id: i64, decision: &str) -> (u16, Value) {
        self.post(cookie, "/api/action/approval", json!({ "id": id, "decision": decision })).await
    }

    /// What the approval's page says about approving it.
    async fn page(&self, cookie: &str, id: i64) -> (u16, Value) {
        let resp = self.hub.send(get(&format!("/api/approvals/{id}"), Some(cookie), None)).await;
        (resp.status().as_u16(), json_body(resp).await["approver"].clone())
    }

    /// The person is told no before and after trying, and nothing changes.
    async fn refused(&self, id: i64, reason_code: &str) {
        let (status, approver) = self.page(&self.person, id).await;
        assert_eq!((status, &approver["may_approve"]), (200, &json!("no")), "{reason_code}: {approver}");
        for decision in ["approve", "deny"] {
            let (status, v) = self.decide(&self.person, id, decision).await;
            assert_eq!((status, &v["reason_code"]), (403, &json!(reason_code)), "{decision}: {v}");
        }
        assert_eq!(status_of(&self.hub, id), "pending", "{reason_code}");
    }

    async fn needs_you(&self) -> (u16, Value) {
        self.post(
            &self.person,
            "/api/tools/coordination_manage",
            json!({ "action": "needs_you", "params": {} }),
        )
        .await
    }
}

#[tokio::test]
async fn an_organizations_owner_decides_in_the_browser() {
    let e = Env::new().await;
    let id = e.park(ORG_B).await;
    let (status, approver) = e.page(&e.person, id).await;
    assert_eq!((status, &approver["may_approve"]), (200, &json!("yes")), "{approver}");
    let (status, v) = e.needs_you().await;
    assert_eq!((status, &v["sources"]["approvals"]["total"]), (200, &json!(1)), "{v}");

    let (status, v) = e.decide(&e.person, id, "approve").await;
    assert_eq!(
        (status, &v["status"], &v["resolved_by"]),
        (200, &json!("approved"), &json!("b-person")),
        "{v}"
    );
    let (status, v) = e.decide(&e.person, id, "revoke").await;
    assert_eq!((status, &v["status"]), (200, &json!("revoked")), "{v}");

    let id = e.park(ORG_B).await;
    let (status, v) = e.decide(&e.person, id, "deny").await;
    assert_eq!((status, &v["status"]), (200, &json!("denied")), "{v}");
}

#[tokio::test]
async fn the_other_roles_are_refused_until_the_organization_names_them() {
    let e = Env::new().await;
    let id = e.park(ORG_B).await;
    // The same profile for each, so that only the role differs.
    exec(&e.hub, format!("UPDATE org_memberships SET profile = 'coordinator' WHERE org_id = '{ORG_B}'"));
    for role in ["org_admin", "team_lead", "member"] {
        e.role(role);
        e.refused(id, "role_required").await;
    }
    e.role("auditor");
    e.refused(id, "role_read_only").await;
    let (status, v) = e.needs_you().await;
    assert_eq!((status, &v["reason_code"]), (403, &json!("role_read_only")), "{v}");

    exec(
        &e.hub,
        format!("UPDATE orgs SET approval_roles = '[\"org_owner\",\"org_admin\"]' WHERE id = '{ORG_B}'"),
    );
    e.role("member");
    e.refused(id, "role_required").await;
    e.role("org_admin");
    assert_eq!(e.page(&e.person, id).await.1["may_approve"], "yes");
    let (status, v) = e.decide(&e.person, id, "approve").await;
    assert_eq!((status, &v["status"]), (200, &json!("approved")), "{v}");
}

/// The profile bounds the role, so an organization's default profiles must let
/// its owner decide (task #3448), and nobody else.
#[tokio::test]
async fn an_owner_decides_under_a_new_organizations_default_profiles() {
    let e = Env::new().await;
    let id = e.park(ORG_B).await;
    let defaults = serde_json::to_string(ua_store::org::NEW_ORG_PROFILES).unwrap();
    exec(&e.hub, format!("UPDATE orgs SET allowed_profiles = '{defaults}' WHERE id = '{ORG_B}'"));
    for role in ["org_admin", "team_lead", "member", "auditor"] {
        e.role(role);
        assert_eq!(e.page(&e.person, id).await.1["may_approve"], "no", "{role}");
        assert_eq!(e.decide(&e.person, id, "approve").await.0, 403, "{role}");
    }
    e.role("org_owner");
    assert_eq!(e.page(&e.person, id).await.1["may_approve"], "yes");
    let (status, v) = e.decide(&e.person, id, "approve").await;
    assert_eq!((status, &v["status"]), (200, &json!("approved")), "{v}");
}

/// Task #3457: naming a non-owner role in `approval_roles` under default
/// profiles lets verified browser sessions of that role decide approvals
/// (`org_admin` derives `approver` when `lead` is admitted; `team_lead` and
/// `member` receive ephemeral `approval_resolve`-only capability without
/// widening to any `LEAD_EXTRA_TOOLS` or `coordinator` tool).
#[tokio::test]
async fn an_added_approver_role_decides_under_default_profiles_without_widening() {
    let e = Env::new().await;
    let defaults = serde_json::to_string(ua_store::org::NEW_ORG_PROFILES).unwrap();
    exec(
        &e.hub,
        format!(
            "UPDATE orgs SET allowed_profiles = '{defaults}', \
             approval_roles = '[\"org_owner\",\"org_admin\",\"team_lead\",\"member\"]' WHERE id = '{ORG_B}'"
        ),
    );
    // 1. Every named writer role can inspect `/api/approvals/{id}`, see its
    //    `needs_you` approval count, and resolve another actor's approval.
    for role in ["org_admin", "team_lead", "member"] {
        e.role(role);
        let id = e.park(ORG_B).await;
        let (status, approver) = e.page(&e.person, id).await;
        assert_eq!((status, &approver["may_approve"]), (200, &json!("yes")), "{role}: {approver}");
        let (status, ny) = e.needs_you().await;
        assert_eq!((status, &ny["sources"]["approvals"]["total"]), (200, &json!(1)), "{role}: {ny}");
        let (status, v) = e.decide(&e.person, id, "approve").await;
        assert_eq!((status, &v["status"]), (200, &json!("approved")), "{role}: {v}");
    }
    // 2. `member` stays on `Profile::Developer` and is NOT widened to any
    //    other `DEVELOPER_DENIED_TOOLS` / `coordinator` tool.
    e.role("member");
    assert_eq!(
        ua_tools::people::resolve_person_profile_for(&e.hub.state.hub, ORG_B, &e.user),
        Profile::Developer
    );
    for forbidden in [
        "profile_definition_list",
        "dispatch_kill_switch",
        "budget_override_revoke",
        "managed_secret_list",
        "routine_add",
        "config_revision_manage",
    ] {
        let (status, v) = e.post(&e.person, &format!("/api/tools/{forbidden}"), json!({})).await;
        assert_eq!(status, 403, "member must not gain {forbidden}: {v}");
        assert_eq!(v["reason_code"], json!("profile_denied"), "{forbidden}: {v}");
    }
    // 3. `team_lead` stays on `Profile::Lead` and is NOT widened to
    //    `coordinator` / `DEVELOPER_DENIED_TOOLS` either.
    e.role("team_lead");
    assert_eq!(ua_tools::people::resolve_person_profile_for(&e.hub.state.hub, ORG_B, &e.user), Profile::Lead);
    let (status, v) = e.post(&e.person, "/api/tools/profile_definition_list", json!({})).await;
    assert_eq!((status, &v["reason_code"]), (403, &json!("profile_denied")), "team_lead: {v}");

    // 4. Non-owner approvers still cannot self-approve their own parked call.
    for role in ["org_admin", "team_lead", "member"] {
        e.role(role);
        let (status, task) = e.post(&e.person, "/api/tools/task_add", json!({ "title": "Self test" })).await;
        assert_eq!(status, 200, "{role} task_add: {task}");
        let (status, parked) = e.post(&e.person, "/api/tools/task_delete", json!({ "id": task["id"] })).await;
        assert_eq!(status, 202, "{role} task_delete should park: {parked}");
        let own_id = parked["approval_id"].as_i64().unwrap();
        let (status, v) = e.decide(&e.person, own_id, "approve").await;
        assert_eq!((status, &v["reason_code"]), (403, &json!("self_approval")), "{role} self-approve: {v}");
        assert_eq!(status_of(&e.hub, own_id), "pending");
    }

    // 5. `auditor` is still read-only and never receives `approval_resolve`.
    e.role("auditor");
    let id = e.park(ORG_B).await;
    e.refused(id, "role_read_only").await;
}

/// Task #3457: `org_admin` when `lead` is omitted from `allowed_profiles`
/// does NOT get promoted to `approver` (which inherits `LEAD_EXTRA_TOOLS`);
/// it gets ephemeral `approval_resolve` on top of `developer` only.
#[tokio::test]
async fn org_admin_without_lead_decides_without_gaining_lead_tools() {
    let e = Env::new().await;
    exec(
        &e.hub,
        format!(
            "UPDATE orgs SET allowed_profiles = '[\"approver\",\"developer\",\"reviewer\"]', \
             approval_roles = '[\"org_owner\",\"org_admin\"]' WHERE id = '{ORG_B}'"
        ),
    );
    e.role("org_admin");
    assert_eq!(
        ua_tools::people::resolve_person_profile_for(&e.hub.state.hub, ORG_B, &e.user),
        Profile::Developer,
        "lead-less org_admin must stay on Developer rather than promoting to Approver"
    );
    let id = e.park(ORG_B).await;
    assert_eq!(e.page(&e.person, id).await.1["may_approve"], "yes");
    let (status, v) = e.decide(&e.person, id, "approve").await;
    assert_eq!((status, &v["status"]), (200, &json!("approved")), "{v}");
    for denied in [
        "profile_definition_list",
        "dispatch_kill_switch",
        "budget_override_revoke",
        "managed_secret_list",
        "routine_add",
    ] {
        let (status, v) = e.post(&e.person, &format!("/api/tools/{denied}"), json!({})).await;
        assert_eq!((status, &v["reason_code"]), (403, &json!("profile_denied")), "{denied}: {v}");
    }
}

/// Task #3457: explicit membership profiles, the `Developer` floor, and
/// immediate revocation on role/settings changes all fail closed on the next
/// request (nothing is cached across requests).
#[tokio::test]
async fn non_owner_approval_honours_explicit_profile_developer_floor_and_revokes_immediately() {
    let e = Env::new().await;
    let defaults = serde_json::to_string(ua_store::org::NEW_ORG_PROFILES).unwrap();
    exec(
        &e.hub,
        format!(
            "UPDATE orgs SET allowed_profiles = '{defaults}', \
             approval_roles = '[\"org_owner\",\"member\"]' WHERE id = '{ORG_B}'"
        ),
    );
    e.role("member");
    let id = e.park(ORG_B).await;
    assert_eq!(e.page(&e.person, id).await.1["may_approve"], "yes");

    // 1. Explicit `org_memberships.profile = 'reviewer'` is honoured verbatim
    //    and never widened.
    exec(&e.hub, format!("UPDATE org_memberships SET profile = 'reviewer' WHERE org_id = '{ORG_B}'"));
    e.refused(id, "profile_denied").await;

    // 2. Clearing explicit profile restores role-derived access, then omitting
    //    `developer` from `allowed_profiles` drops `member` below the
    //    `Developer` floor -> refused.
    exec(&e.hub, format!("UPDATE org_memberships SET profile = NULL WHERE org_id = '{ORG_B}'"));
    assert_eq!(e.page(&e.person, id).await.1["may_approve"], "yes");
    exec(
        &e.hub,
        format!("UPDATE orgs SET allowed_profiles = '[\"approver\",\"reviewer\"]' WHERE id = '{ORG_B}'"),
    );
    e.refused(id, "profile_denied").await;

    // 3. Removing `approver` from `allowed_profiles` (no deciding profile
    //    remains in the ceiling) refuses immediately.
    exec(
        &e.hub,
        format!("UPDATE orgs SET allowed_profiles = '[\"developer\",\"lead\"]' WHERE id = '{ORG_B}'"),
    );
    e.refused(id, "profile_denied").await;

    // 4. Restoring defaults allows approval; then removing `member` from
    //    `approval_roles` revokes immediately on the next request.
    exec(&e.hub, format!("UPDATE orgs SET allowed_profiles = '{defaults}' WHERE id = '{ORG_B}'"));
    assert_eq!(e.page(&e.person, id).await.1["may_approve"], "yes");
    exec(&e.hub, format!("UPDATE orgs SET approval_roles = '[\"org_owner\"]' WHERE id = '{ORG_B}'"));
    e.refused(id, "profile_denied").await;

    // 5. Re-adding `team_lead` while demoting the user from `team_lead` to
    //    `member` revokes immediately on the next request.
    exec(
        &e.hub,
        format!("UPDATE orgs SET approval_roles = '[\"org_owner\",\"team_lead\"]' WHERE id = '{ORG_B}'"),
    );
    e.role("team_lead");
    assert_eq!(e.page(&e.person, id).await.1["may_approve"], "yes");
    e.role("member");
    e.refused(id, "profile_denied").await;
}

/// Task #3457: credential-class boundary. Only a verified Control Center
/// browser session cookie in a non-default organization receives the ephemeral
/// `approval_resolve` capability; non-cookie paths (`/mcp`, managed/static
/// agent tokens, OAuth tokens) stay refused.
#[tokio::test]
async fn non_browser_credentials_never_receive_narrow_approval_resolve() {
    let e = Env::new().await;
    let defaults = serde_json::to_string(ua_store::org::NEW_ORG_PROFILES).unwrap();
    exec(
        &e.hub,
        format!(
            "UPDATE orgs SET allowed_profiles = '{defaults}', \
             approval_roles = '[\"org_owner\",\"org_admin\",\"team_lead\",\"member\"]' WHERE id = '{ORG_B}'"
        ),
    );
    e.role("member");
    let id = e.park(ORG_B).await;

    // 1. Browser session cookie is never accepted on `/mcp`.
    let resp = e
        .hub
        .send(post_json(
            "/mcp",
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "approval_resolve", "arguments": { "id": id, "decision": "approve" } } }),
            &[("cookie", &e.person), ("accept", "application/json, text/event-stream")],
        ))
        .await;
    assert_eq!(resp.status(), 401, "browser cookie must not authenticate /mcp");

    // 2. A managed agent token in org B carrying the same label as the
    //    member-approver stays an agent and is refused at both `/api/action/approval`
    //    and `/api/tools/approval_resolve`.
    let raw_tok = "orgb-managed-token-not-real-0123456789abcdef";
    let tok_hash = ua_tools::families::tokens::digest(raw_tok);
    exec(
        &e.hub,
        format!(
            "INSERT INTO agent_tokens (org_id, agent_label, token_hash, status, issued_at) \
             VALUES ('{ORG_B}', 'b-person', '{tok_hash}', 'active', '{AT}');"
        ),
    );
    let bearer = format!("Bearer {raw_tok}");
    let resp = e
        .hub
        .send(post_json(
            "/api/action/approval",
            &json!({ "id": id, "decision": "approve" }),
            &[("authorization", &bearer)],
        ))
        .await;
    assert_eq!(resp.status(), 403, "managed token must fail at /api/action/approval");
    let resp = e
        .hub
        .send(post_json(
            "/api/tools/approval_resolve",
            &json!({ "id": id, "decision": "approve" }),
            &[("authorization", &bearer)],
        ))
        .await;
    assert_eq!(resp.status(), 403, "managed token must fail at /api/tools/approval_resolve");

    // 3. An OAuth bearer token (`uao_...`) stays refused.
    let raw_oauth = "uao_test_token_not_real_0123456789abcdef";
    let oauth_hash = ua_tools::families::tokens::digest(raw_oauth);
    exec(
        &e.hub,
        format!(
            "INSERT INTO oauth_grants (org_id, family_id, client_id, client_name, subject, approved_by, grant_type, scope, resource, created_at) \
             VALUES ('default', 'fam-1', 'cli-1', 'Client', 'remote-agent', 'operator', 'authorization_code', 'mcp', '{BASE}', '{AT}'); \
             INSERT INTO oauth_tokens (token_hash, kind, family_id, client_id, subject, scope, resource, status, issued_at, expires_at) \
             VALUES ('{oauth_hash}', 'access', 'fam-1', 'cli-1', 'remote-agent', 'mcp', '{BASE}', 'active', '{AT}', '2999-01-01T00:00:00+00:00');"
        ),
    );
    let oauth_bearer = format!("Bearer {raw_oauth}");
    let resp = e
        .hub
        .send(post_json(
            "/api/tools/approval_resolve",
            &json!({ "id": id, "decision": "approve" }),
            &[("authorization", &oauth_bearer)],
        ))
        .await;
    assert_eq!(resp.status(), 403, "OAuth token must fail at /api/tools/approval_resolve");

    // 4. Member-approver can still revoke a reusable pass when named in
    //    `approval_roles` (Developer profile already allows `approval_pass_revoke`).
    let pass = e
        .hub
        .state
        .hub
        .db()
        .write(move |tx| {
            ua_store::approvals::insert_pass(
                tx,
                &ua_store::approvals::NewApprovalPass {
                    org_id: ORG_B,
                    source_approval_id: id,
                    tool: "task_delete",
                    requester_kind: "agent",
                    requester_id: "0190a5b2-0000-7000-8000-0000000f00a2",
                    requester_label: "builder-1",
                    scope_kind: "session",
                    scope_session_key: Some("cred:test-member"),
                    scope_repo: None,
                    max_uses: 2,
                    created_at: AT,
                    expires_at: "2999-01-01T00:00:00+00:00",
                    approved_by: "b-person",
                    approved_by_kind: None,
                    approved_by_id: None,
                    approved_transport: "http",
                    reason: None,
                },
            )
        })
        .unwrap()
        .id;
    let (status, v) = e.post(&e.person, "/api/action/approval-pass", json!({ "id": pass })).await;
    assert_eq!((status, &v["ok"]), (200, &json!(true)), "member approver revokes pass: {v}");
    assert_eq!(status_of(&e.hub, id), "pending");
}

#[tokio::test]
async fn a_suspended_organization_decides_nothing() {
    let e = Env::new().await;
    let id = e.park(ORG_B).await;
    exec(&e.hub, format!("UPDATE orgs SET status = 'suspended' WHERE id = '{ORG_B}'"));
    e.refused(id, "organization_suspended").await;
    let (status, v) = e.needs_you().await;
    assert_eq!((status, &v["reason_code"]), (403, &json!("organization_suspended")), "{v}");
}

#[tokio::test]
async fn an_approval_stays_inside_its_organization() {
    let e = Env::new().await;
    let (theirs, ours) = (e.park(ORG_B).await, e.park(DEFAULT_ORG).await);
    for (cookie, id) in [(&e.person, ours), (&e.owner, theirs)] {
        assert_eq!(e.page(cookie, id).await.0, 404);
        for decision in ["approve", "deny"] {
            let (status, v) = e.decide(cookie, id, decision).await;
            assert_eq!(status, 404, "{decision} {id}: {v}");
        }
        assert_eq!(status_of(&e.hub, id), "pending");
    }
    let (status, v) = e.decide(&e.owner, ours, "approve").await;
    assert_eq!((status, &v["status"]), (200, &json!("approved")), "{v}");
}

/// In the default organization only a hub owner decides, whatever the role.
#[tokio::test]
async fn a_person_of_the_default_organization_who_is_no_hub_owner_is_refused() {
    let e = Env::new().await;
    let id = e.park(DEFAULT_ORG).await;
    let csrf = e.hub.csrf(&e.person).await;
    let resp =
        e.hub.send(form("/login/switch", &[("org", DEFAULT_ORG), ("csrf", &csrf)], Some(&e.person))).await;
    let person = session_cookie(&resp).expect("the membership in the default organization signs in");
    assert_eq!(e.page(&person, id).await.1["may_approve"], "no");
    let (status, v) = e.decide(&person, id, "approve").await;
    assert_eq!((status, &v["reason_code"]), (403, &json!("not_human")), "{v}");
    assert_eq!(status_of(&e.hub, id), "pending");
}

#[tokio::test]
async fn an_agent_stops_at_the_endpoint() {
    let e = Env::new().await;
    let id = e.park(DEFAULT_ORG).await;
    let bearer = format!("Bearer {AGENT_TOKEN}");
    for (path, body) in [
        ("/api/action/approval", json!({ "id": id, "decision": "approve" })),
        ("/api/action/approval-pass", json!({ "id": 1 })),
    ] {
        let resp = e.hub.send(post_json(path, &body, &[("authorization", &bearer)])).await;
        assert_eq!(resp.status(), 403, "{path}");
        let text = text_body(resp).await;
        assert!(text.contains("requires a human identity"), "{path}: {text}");
    }
    assert_eq!(status_of(&e.hub, id), "pending");
}

#[tokio::test]
async fn an_owner_ends_a_reusable_pass_and_a_member_does_not() {
    let e = Env::new().await;
    let source = e.park(ORG_B).await;
    let pass = e
        .hub
        .state
        .hub
        .db()
        .write(move |tx| {
            ua_store::approvals::insert_pass(
                tx,
                &ua_store::approvals::NewApprovalPass {
                    org_id: ORG_B,
                    source_approval_id: source,
                    tool: "task_delete",
                    requester_kind: "agent",
                    requester_id: "0190a5b2-0000-7000-8000-0000000f00a1",
                    requester_label: "builder-1",
                    scope_kind: "session",
                    scope_session_key: Some("cred:test"),
                    scope_repo: None,
                    max_uses: 2,
                    created_at: AT,
                    expires_at: "2999-01-01T00:00:00+00:00",
                    approved_by: "b-person",
                    approved_by_kind: None,
                    approved_by_id: None,
                    approved_transport: "http",
                    reason: None,
                },
            )
        })
        .unwrap()
        .id;
    exec(&e.hub, format!("UPDATE org_memberships SET profile = 'coordinator' WHERE org_id = '{ORG_B}'"));
    let end = || e.post(&e.person, "/api/action/approval-pass", json!({ "id": pass }));
    for (role, code) in [("member", "role_required"), ("auditor", "role_read_only")] {
        e.role(role);
        let (status, v) = end().await;
        assert_eq!((status, &v["reason_code"]), (403, &json!(code)), "{v}");
    }
    e.role("org_owner");
    let (status, v) = end().await;
    assert_eq!((status, &v["ok"]), (200, &json!(true)), "{v}");
}
