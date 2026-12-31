//! The HTTP resolver binds a caller to its credential's organization
//! (`docs/organization.md`, Resolution and the agents and sessions family):
//! a managed token resolves to its own organization, whoever holds its label
//! in another, and a static token, which is hub configuration, resolves to
//! the default organization. A static token's label is reserved for the
//! default organization, so the static token always authenticates and a
//! managed token of another organization for it never does. A stale row of
//! another organization for the label (only SQL can make one) holds nothing
//! up in the default organization (labels are local, slice I9); hub recovery
//! (`any_org`, by id) retires and forgets it without revoking the default
//! organization's OAuth grant for the label. Retiring then forgetting an agent never brings a static or managed
//! token back. Every value here is fake.

use crate::common;

use axum::http::StatusCode;
use common::{TestHub, json_body, post_json};
use secrecy::SecretString;
use serde_json::json;

const ORG_B: &str = "org-b";
const B_AGENT: &str = "osprey-agent-not-real";
const B_TOKEN: &str = "b-managed-token-not-real-0123456789abcdef";
const A_TOKEN: &str = "a-managed-token-not-real-0123456789abcdef";
const ODD_TOKEN: &str = "odd-managed-token-not-real-0123456789abcd";
const STATIC_TOKEN: &str = "static-token-not-real-0123456789abcdef01";
const SQUAT_TOKEN: &str = "squat-managed-token-not-real-0123456789ab";
const OPERATOR_TOKEN: &str = "operator-static-token-not-real-012345678";
const DEPLOY_TOKEN: &str = "deploy-static-token-not-real-0123456789ab";
const AGENT_STATIC_TOKEN: &str = "agent-static-token-not-real-0123456789ab";

fn sql(hub: &TestHub, sql: &str) {
    let sql = sql.to_string();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute_batch(&sql)?;
            Ok(())
        })
        .unwrap();
}

fn text(hub: &TestHub, sql: &str) -> String {
    let sql = sql.to_string();
    hub.state.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
}

fn digest(v: &str) -> String {
    ua_tools::families::tokens::digest(v)
}

fn hub() -> TestHub {
    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.agent_tokens = Some(SecretString::from(format!(
        "squatted-label:{STATIC_TOKEN},operator:{OPERATOR_TOKEN},static-agent:{AGENT_STATIC_TOKEN}"
    )));
    let hub = TestHub::new(cfg);
    sql(
        &hub,
        &format!(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
                 VALUES ('{ORG_B}', '{ORG_B}', 'Org', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00');
             INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES
                 ('{ORG_B}', '{B_AGENT}', '{}', 't0'),
                 ('default', 'heron-agent', '{}', 't0'),
                 ('{ORG_B}', 'odd-agent', '{}', 't0');
             INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) VALUES
                 ('default', 'odd-agent', '2026-06-01T00:00:00+00:00', '2026-06-01T00:00:00+00:00', '{}'),
                 -- Only SQL can do this: every writer refuses a label hub
                 -- configuration reserves for the default organization.
                 ('{ORG_B}', 'squatted-label', '2026-06-01T00:00:00+00:00', '2026-06-01T00:00:00+00:00', '{}');",
            digest(B_TOKEN),
            digest(A_TOKEN),
            digest(ODD_TOKEN),
            ua_store::principals::mint_agent_id(),
            ua_store::principals::mint_agent_id()
        ),
    );
    hub
}

async fn call(
    hub: &TestHub,
    token: &str,
    tool: &str,
    args: serde_json::Value,
) -> axum::http::Response<axum::body::Body> {
    let bearer = format!("Bearer {token}");
    hub.send(post_json(&format!("/api/tools/{tool}"), &args, &[("authorization", bearer.as_str())])).await
}

#[tokio::test]
async fn a_managed_token_acts_in_its_own_organization() {
    let hub = hub();
    let resp = call(&hub, B_TOKEN, "session_start", json!({ "kind": "interactive" })).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sid = json_body(resp).await["session_id"].as_str().unwrap().to_string();
    assert_eq!(text(&hub, &format!("SELECT org_id FROM agent_sessions WHERE id = '{sid}'")), ORG_B);
    assert_eq!(text(&hub, &format!("SELECT org_id FROM agents WHERE label = '{B_AGENT}'")), ORG_B);

    // Each organization's token lists only its own sessions.
    let b_list = json_body(call(&hub, B_TOKEN, "session_list", json!({})).await).await;
    assert_eq!(b_list["total"], 1, "{b_list}");
    let a_list = json_body(call(&hub, A_TOKEN, "session_list", json!({})).await).await;
    assert_eq!(a_list["total"], 0, "{a_list}");
    assert!(!a_list.to_string().contains(&sid));
}

#[tokio::test]
async fn a_token_acts_in_its_own_organization_whoever_holds_its_label_elsewhere() {
    let hub = hub();
    // `odd-agent` is an agent of the default organization, and B's token for
    // the same label is another agent's: it acts in B only.
    let resp = call(&hub, ODD_TOKEN, "session_start", json!({ "kind": "interactive" })).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sid = json_body(resp).await["session_id"].as_str().unwrap().to_string();
    assert_eq!(
        text(
            &hub,
            &format!(
                "SELECT s.org_id || ':' || (SELECT COUNT(*) FROM agents a WHERE a.org_id = 'default' \
                 AND a.agent_id = s.agent_id) FROM agent_sessions s WHERE s.id = '{sid}'"
            )
        ),
        format!("{ORG_B}:0")
    );
    // A static token is the default organization's and its label is
    // reserved: another organization's row for it (only SQL can make one)
    // does not stop it authenticating, and a managed token of that
    // organization for the reserved label never authenticates.
    let resp = call(&hub, STATIC_TOKEN, "session_list", json!({})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    sql(
        &hub,
        &format!(
            "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at)
                 VALUES ('{ORG_B}', 'squatted-label', '{}', 't0');",
            digest(SQUAT_TOKEN)
        ),
    );
    assert_eq!(call(&hub, SQUAT_TOKEN, "session_list", json!({})).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(call(&hub, STATIC_TOKEN, "session_list", json!({})).await.status(), StatusCode::OK);
    // The well-formed tokens still do.
    assert_eq!(call(&hub, A_TOKEN, "session_list", json!({})).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_stale_row_of_another_organization_blocks_nothing_and_is_recovered_by_id() {
    let hub = hub();
    // The static token records as if the org-B row were not there, before
    // and after its recovery.
    let resp = call(&hub, STATIC_TOKEN, "session_start", json!({ "kind": "interactive" })).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", json_body(resp).await);
    let body = json_body(call(&hub, STATIC_TOKEN, "agent_heartbeat", json!({})).await).await;
    assert_eq!(body["recorded"], true, "{body}");
    let row = |hub: &TestHub, org: &str| {
        text(hub, &format!("SELECT agent_id FROM agents WHERE label = 'squatted-label' AND org_id = '{org}'"))
    };
    let (own, stale) = (row(&hub, "default"), row(&hub, ORG_B));
    assert_ne!(own, stale);
    // A default-organization OAuth sign-in for the label (`oauth_grants`
    // carries no organization, so every grant is the default's).
    sql(
        &hub,
        &format!(
            "INSERT INTO oauth_grants (family_id, client_id, client_name, subject, approved_by, grant_type, \
                 scope, resource, created_at)
                 VALUES ('fam-squatted-not-real', 'client-not-real', 'Client', 'squatted-label', 'operator', \
                 'authorization_code', 'mcp', 'https://hub.example.com/mcp', 't0');
             INSERT INTO oauth_tokens (token_hash, kind, family_id, client_id, subject, scope, resource, \
                 issued_at, expires_at)
                 VALUES ('{}', 'refresh', 'fam-squatted-not-real', 'client-not-real', 'squatted-label', 'mcp', \
                 'https://hub.example.com/mcp', 't0', '9999-01-01T00:00:00Z');",
            digest("oauth-refresh-not-real")
        ),
    );
    let grant_live = |hub: &TestHub| {
        text(
            hub,
            "SELECT CAST(COUNT(*) AS TEXT) FROM oauth_grants \
             WHERE family_id = 'fam-squatted-not-real' AND revoked_at IS NULL",
        ) == "1"
    };
    // Hub recovery reaches the stale row by its id and retires, then forgets
    // it.
    let recovery = json!({ "org_id": ORG_B, "agent_id": stale, "reason": "stale", "any_org": true });
    let resp = manage(&hub, "agent_retire", recovery.clone()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(
        (body["org_id"].as_str(), body["hub_recovery"].as_bool()),
        (Some(ORG_B), Some(true)),
        "{body}"
    );
    let resp = manage(&hub, "agent_forget", recovery).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(body["forgotten"], true, "{body}");
    // Recovering organization B's row never revoked the default
    // organization's OAuth grant for the same label text.
    assert!(grant_live(&hub), "the default OAuth grant survives hub recovery of org B's row");
    assert_eq!(
        text(
            &hub,
            "SELECT CAST(COUNT(*) AS TEXT) FROM oauth_tokens WHERE family_id = 'fam-squatted-not-real' AND status = 'active'"
        ),
        "1"
    );
    // The default credential, and its agent, are as they were.
    let resp = call(&hub, STATIC_TOKEN, "session_start", json!({ "kind": "interactive" })).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", json_body(resp).await);
    let body = json_body(call(&hub, STATIC_TOKEN, "agent_heartbeat", json!({})).await).await;
    assert_eq!(body["recorded"], true, "{body}");
    assert_eq!(
        text(&hub, "SELECT org_id || agent_id FROM agents WHERE label = 'squatted-label'"),
        format!("default{own}")
    );
    // The default organization's own record of the reserved label is still
    // never forgotten.
    let resp = manage(&hub, "agent_retire", json!({ "agent": "squatted-label", "reason": "again" })).await;
    assert_eq!(resp.status(), StatusCode::OK);
    // Retiring the default organization's own row does revoke its grant.
    assert!(!grant_live(&hub), "retiring the default row revokes its OAuth grant");
    let resp = manage(&hub, "agent_forget", json!({ "agent": "squatted-label", "reason": "again" })).await;
    assert_eq!(json_body(resp).await["reason_code"], "agent_label_configured");
}

async fn manage(
    hub: &TestHub,
    action: &str,
    params: serde_json::Value,
) -> axum::http::Response<axum::body::Body> {
    call(hub, OPERATOR_TOKEN, "coordination_manage", json!({ "action": action, "params": params })).await
}

async fn issue(hub: &TestHub, label: &str, value: &str) {
    let resp =
        call(hub, OPERATOR_TOKEN, "agent_token_issue", json!({ "agent_label": label, "value": value })).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", json_body(resp).await);
}

#[tokio::test]
async fn retire_then_forget_never_revives_a_static_or_managed_token() {
    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.agent_tokens =
        Some(SecretString::from(format!("operator:{OPERATOR_TOKEN},deploy-bot:{DEPLOY_TOKEN}")));
    let hub = TestHub::new(cfg);
    let (plain_before, plain_after, deploy_after) = (
        "plain-managed-before-not-real-0123456789",
        "plain-managed-after-not-real-01234567890",
        "deploy-managed-after-not-real-0123456789",
    );
    issue(&hub, "plain-bot", plain_before).await;
    for token in [DEPLOY_TOKEN, plain_before] {
        assert_eq!(call(&hub, token, "session_list", json!({})).await.status(), StatusCode::OK);
    }
    for label in ["deploy-bot", "plain-bot"] {
        let resp = manage(&hub, "agent_retire", json!({ "agent": label, "reason": "test retire" })).await;
        assert_eq!(resp.status(), StatusCode::OK, "{}", json_body(resp).await);
    }
    // Managed tokens issued after the retire.
    issue(&hub, "plain-bot", plain_after).await;
    issue(&hub, "deploy-bot", deploy_after).await;
    let refused = [DEPLOY_TOKEN, plain_before, plain_after, deploy_after];
    for token in refused {
        assert_eq!(call(&hub, token, "session_list", json!({})).await.status(), StatusCode::UNAUTHORIZED);
    }
    // A static-token label is never forgotten while configuration names it.
    let resp = manage(&hub, "agent_forget", json!({ "agent": "deploy-bot", "reason": "test forget" })).await;
    let body = json_body(resp).await;
    assert_eq!(body["reason_code"], "agent_label_configured", "{body}");
    let resp = manage(&hub, "agent_forget", json!({ "agent": "plain-bot", "reason": "test forget" })).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", json_body(resp).await);
    // After the forget, every token is still refused.
    for token in refused {
        assert_eq!(call(&hub, token, "session_list", json!({})).await.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        text(&hub, "SELECT group_concat(status) FROM agent_tokens WHERE agent_label = 'plain-bot'"),
        "revoked,revoked"
    );
}

/// Revoking one managed token by its id ends that bearer on its next request
/// and leaves the same agent's other bearer working.
#[tokio::test]
async fn a_token_revoked_by_id_stops_authenticating_and_its_sibling_does_not() {
    let hub = hub();
    let sibling = "a-second-token-not-real-0123456789abcdef";
    issue(&hub, "heron-agent", sibling).await;
    for token in [A_TOKEN, sibling] {
        assert_eq!(call(&hub, token, "session_list", json!({})).await.status(), StatusCode::OK);
    }
    let id: i64 = text(
        &hub,
        &format!("SELECT CAST(id AS TEXT) FROM agent_tokens WHERE token_hash = '{}'", digest(A_TOKEN)),
    )
    .parse()
    .unwrap();
    // The agent cannot revoke its own or its sibling's token.
    let resp = call(&hub, sibling, "agent_token_revoke", json!({ "token_id": id })).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = call(&hub, OPERATOR_TOKEN, "agent_token_revoke", json!({ "token_id": id })).await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", json_body(resp).await);
    assert_eq!(call(&hub, A_TOKEN, "session_list", json!({})).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(call(&hub, sibling, "session_list", json!({})).await.status(), StatusCode::OK);
    // Static tokens and another organization's managed token are untouched.
    for token in [AGENT_STATIC_TOKEN, B_TOKEN] {
        assert_eq!(call(&hub, token, "session_list", json!({})).await.status(), StatusCode::OK);
    }
}

/// `(label, organization, principal)` of a resolved bearer.
type Resolved = (String, String, Option<(ua_core::PrincipalKind, String)>);

/// The principal a bearer resolves to, as `caller_for` gives it to tools.
fn principal(hub: &TestHub, token: &str) -> Option<Resolved> {
    let id = ua_server::auth::resolve_bearer_blocking(&hub.state, token, "/api/tools/session_list")?;
    let caller = ua_server::auth::caller_for(&hub.state, &id, None, ua_core::identity::Transport::Http);
    assert_eq!(
        caller.principal().map(|(k, i)| (k, i.to_string())),
        id.principal,
        "the caller carries the resolved principal, both halves"
    );
    Some((id.label, id.org_id, id.principal))
}

/// Slice I7a, condition D1: the resolver sets the caller's principal from
/// the credential row's own type. A managed token gives its row's agent id;
/// a static token the id of the default organization's agent row its label
/// names, once that row exists; a person's token none (until memberships
/// exist, a person's act is never recorded against an agent row the person
/// may have). Then a rename by SQL: the managed token keeps resolving to
/// the same principal, under the new label, and the caller acts as it.
#[tokio::test]
async fn each_token_resolves_to_its_principal_id_and_survives_a_rename() {
    use ua_core::PrincipalKind::Agent;
    let hub = hub();
    assert_eq!(call(&hub, B_TOKEN, "agent_heartbeat", json!({})).await.status(), StatusCode::OK);
    let b_id = text(&hub, &format!("SELECT agent_id FROM agents WHERE label = '{B_AGENT}'"));
    assert_eq!(
        text(&hub, &format!("SELECT agent_id FROM agent_tokens WHERE agent_label = '{B_AGENT}'")),
        b_id
    );
    assert_eq!(
        principal(&hub, B_TOKEN),
        Some((B_AGENT.to_string(), ORG_B.to_string(), Some((Agent, b_id.clone()))))
    );

    // A static token: no principal until its agent row exists, then that row's id.
    assert_eq!(principal(&hub, AGENT_STATIC_TOKEN).unwrap().2, None, "no agent row yet");
    assert_eq!(call(&hub, AGENT_STATIC_TOKEN, "agent_heartbeat", json!({})).await.status(), StatusCode::OK);
    let s_id = text(&hub, "SELECT agent_id FROM agents WHERE label = 'static-agent'");
    assert_eq!(principal(&hub, AGENT_STATIC_TOKEN).unwrap().2, Some((Agent, s_id)));

    // A person: no principal, even after a heartbeat gave the label an agents row.
    assert_eq!(call(&hub, OPERATOR_TOKEN, "agent_heartbeat", json!({})).await.status(), StatusCode::OK);
    assert_eq!(text(&hub, "SELECT COUNT(*) || '' FROM agents WHERE label = 'operator'"), "1");
    assert_eq!(principal(&hub, OPERATOR_TOKEN).unwrap().2, None);

    // Rename by SQL: the binding holds, by id, under the new label.
    let renamed = "osprey-renamed-not-real";
    sql(&hub, &format!("UPDATE agents SET label = '{renamed}' WHERE agent_id = '{b_id}'"));
    assert_eq!(
        principal(&hub, B_TOKEN),
        Some((renamed.to_string(), ORG_B.to_string(), Some((Agent, b_id.clone()))))
    );
    let resp = hub.send(common::get("/api/whoami", None, Some(B_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(json_body(resp).await["identity"], renamed);
    let resp = call(&hub, B_TOKEN, "session_start", json!({ "kind": "interactive" })).await;
    assert_eq!(resp.status(), StatusCode::OK, "the renamed agent acts with its token");
    assert_eq!(
        text(&hub, &format!("SELECT agent_id FROM agent_sessions WHERE agent = '{renamed}'")),
        b_id,
        "and its writes resolve to the same agent"
    );

    // A retirement recorded under the old label still stops the token.
    sql(
        &hub,
        &format!(
            "INSERT INTO agent_lifecycle (org_id, agent, state, action, actor, since) VALUES \
             ('{ORG_B}', '{B_AGENT}', 'retired', 'retire', 'operator', 't0')"
        ),
    );
    assert_eq!(principal(&hub, B_TOKEN), None, "retired under the label the token was issued for");
}
