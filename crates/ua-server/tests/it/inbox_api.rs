//! Bearer-only hook inbox routes: `POST /api/inbox/session`,
//! `GET /api/inbox/summary`, and `POST /api/inbox/session/owed`.

use crate::common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{TestHub, get, json_body, post_json};
use secrecy::SecretString;
use serde_json::{Value, json};
use ua_core::Config;

const BUILDER: &str = "builder-1-inbox-token-0001";
const PEER: &str = "builder-2-inbox-token-0002";
const OPERATOR: &str = "operator-inbox-token-0003";
const PUBLIC: &str = "public-inbox-token-0004";
const REVIEWER: &str = "reviewer-inbox-token-0005";
const ASSISTANT: &str = "assistant-inbox-token-0006";

fn config() -> Config {
    let mut cfg = common::config();
    cfg.agent_tokens = Some(SecretString::from(format!(
        "builder-1:{BUILDER},builder-2:{PEER},operator:{OPERATOR},viewer-1:{PUBLIC},reviewer-1:{REVIEWER},assistant-1:{ASSISTANT}"
    )));
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("builder-2".into(), "developer".into());
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.profiles.insert("viewer-1".into(), "public".into());
    cfg.profiles.insert("reviewer-1".into(), "reviewer".into());
    cfg.profiles.insert("assistant-1".into(), "remote-assistant".into());
    // An OAuth-only agent (no hub bearer token): its `uao_` token must be refused.
    cfg.profiles.insert("oauth-agent".into(), "developer".into());
    cfg
}

async fn post_inbox(hub: &TestHub, path: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    let auth = token.map(|t| format!("Bearer {t}"));
    let headers: Vec<(&str, &str)> = auth.as_deref().map(|a| vec![("authorization", a)]).unwrap_or_default();
    let resp = hub.send(post_json(path, &body, &headers)).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

async fn post_raw(hub: &TestHub, path: &str, token: &str, raw: &'static str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::HOST, "hub.example.com")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(raw))
        .unwrap();
    let resp = hub.send(req).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

async fn get_inbox(hub: &TestHub, path: &str, token: Option<&str>) -> (StatusCode, Value) {
    let resp = hub.send(get(path, None, token)).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

async fn tool(hub: &TestHub, token: &str, name: &str, args: Value) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    let resp = hub.send(post_json(&format!("/api/tools/{name}"), &args, &[("authorization", &auth)])).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

#[tokio::test]
async fn inbox_routes_require_hub_bearer_and_enforce_profiles() {
    // 1. Even with enforce_auth = false, anonymous requests are refused 401.
    let mut open_cfg = config();
    open_cfg.enforce_auth = false;
    let open_hub = TestHub::new(open_cfg);
    for (method, path) in
        [("POST", "/api/inbox/session"), ("GET", "/api/inbox/summary"), ("POST", "/api/inbox/session/owed")]
    {
        let (status, body) = if method == "GET" {
            get_inbox(&open_hub, path, None).await
        } else {
            post_inbox(&open_hub, path, None, json!({ "external_session_id": "s1", "session_id": "s1" }))
                .await
        };
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}: {body}");
        assert_eq!(body["error"], "hub bearer token required", "{method} {path}: {body}");
    }

    // 2. Browser session cookies (even with CSRF) are refused 401 on all three routes.
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;

    let resp = hub.send(get("/api/inbox/summary", Some(&cookie), None)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    for path in ["/api/inbox/session", "/api/inbox/session/owed"] {
        let resp = hub
            .send(post_json(
                path,
                &json!({ "external_session_id": "c1", "session_id": "c1" }),
                &[("cookie", &cookie), ("x-csrf-token", &csrf)],
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "cookie on {path}");
    }

    // 3. OAuth access tokens (`uao_`) are refused 401 on all three routes.
    let oauth_tok = "uao_test-inbox-oauth-token-0123456789abcdef";
    let oauth_hash = ua_tools::families::tokens::digest(oauth_tok);
    let resource = ua_server::oauth::issuer(hub.state.hub.cfg());
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO oauth_grants (family_id, client_id, client_name, subject, approved_by, grant_type, \
                 scope, resource, created_at) \
                 VALUES ('fam-inbox', 'cid-inbox', 'Client', 'oauth-agent', 'operator', \
                 'authorization_code', 'mcp', ?1, '2026-01-01T00:00:00Z')",
                [&resource],
            )?;
            tx.execute(
                "INSERT INTO oauth_tokens (token_hash, kind, family_id, client_id, subject, scope, resource, \
                 issued_at, expires_at) \
                 VALUES (?1, 'access', 'fam-inbox', 'cid-inbox', 'oauth-agent', 'mcp', ?2, \
                 '2026-01-01T00:00:00Z', '9999-01-01T00:00:00Z')",
                rusqlite::params![oauth_hash, resource],
            )?;
            Ok(())
        })
        .unwrap();
    // Sanity check: the OAuth token works on /api/whoami.
    let who = hub.send(get("/api/whoami", None, Some(oauth_tok))).await;
    assert_eq!(who.status(), StatusCode::OK);
    // But is refused on all three inbox hook routes.
    let (st, body) =
        post_inbox(&hub, "/api/inbox/session", Some(oauth_tok), json!({ "external_session_id": "o1" })).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "hub bearer token required");
    let (st, body) = get_inbox(&hub, "/api/inbox/summary", Some(oauth_tok)).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "hub bearer token required");
    let (st, body) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(oauth_tok), json!({ "session_id": "o1" })).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "hub bearer token required");

    // 3b. Session credentials (`uas_`, what a dispatched harness holds) are
    // refused on all three routes. The auth layer stops them before the
    // handler: a session credential is valid only on /mcp, /api/tools and
    // /api/whoami. `node_session.rs` repeats this with a minted credential.
    let session_tok = format!("uas_{}", "A".repeat(43));
    let (st, body) =
        post_inbox(&hub, "/api/inbox/session", Some(&session_tok), json!({ "external_session_id": "u1" }))
            .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason_code"], "session_credential_path", "{body}");
    let (st, body) = get_inbox(&hub, "/api/inbox/summary", Some(&session_tok)).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason_code"], "session_credential_path", "{body}");
    let (st, body) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(&session_tok), json!({ "session_id": "u1" })).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason_code"], "session_credential_path", "{body}");

    // 4. Profile gates:
    // - `public` has neither `session_start` nor `message_list` -> 403 on all 3.
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session", Some(PUBLIC), json!({ "external_session_id": "p1" })).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = get_inbox(&hub, "/api/inbox/summary", Some(PUBLIC)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(PUBLIC), json!({ "session_id": "p1" })).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // - `remote-assistant` allows `message_list` (200) but denies `session_start` (403).
    let (st, body) = get_inbox(&hub, "/api/inbox/summary", Some(ASSISTANT)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["agent"], "assistant-1");
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session", Some(ASSISTANT), json!({ "external_session_id": "a1" })).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(ASSISTANT), json!({ "session_id": "a1" })).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // - `reviewer` allows `session_start` (200 when wake=false), denies `coordination_manage` (403 when wake=true).
    let (st, body) =
        post_inbox(&hub, "/api/inbox/session", Some(REVIEWER), json!({ "external_session_id": "rev-1" }))
            .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["wake"], false);
    assert_eq!(body["wake_granted"], false);
    let (st, _) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(REVIEWER),
        json!({ "external_session_id": "rev-1", "wake": true }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // - The owed check is `coordination_manage:session_owed_check`, which
    //   `reviewer` does not have either: 403 (the hook fails open on it).
    let (st, body) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(REVIEWER), json!({ "session_id": "rev-1" })).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
}

/// A private directory under the system temp dir, removed on drop.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("ua-inbox-api-{}", ulid::Ulid::generate()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn owed_events(hub: &TestHub) -> i64 {
    hub.state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.session.owed.turn'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

#[tokio::test]
async fn session_owed_is_admitted_by_policy_before_it_reads_or_writes() {
    let dir = TempDir::new();
    let policy = dir.0.join("policy.yaml");
    let deny = "version: 1\nrules:\n  - name: no-owed\n    type: tool\n    tool: coordination_manage:session_owed_check\n    action: deny\n    bind:\n      agent: builder-1\n";
    std::fs::write(&policy, deny).unwrap();
    let mut cfg = config();
    cfg.policy_file = Some(policy.clone());
    let hub = TestHub::new(cfg);

    let (st, reg) =
        post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": "pol-1" }))
            .await;
    assert_eq!(st, StatusCode::OK, "{reg}");
    let sid = reg["session_id"].as_str().unwrap().to_string();
    // Something is owed: direct session mail that expects a reply.
    let (st, sent) = tool(
        &hub,
        PEER,
        "message_send",
        json!({ "to_agent": "builder-1", "to_session": sid, "act": "query", "body": "q", "expects_reply": true }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sent}");

    // Denied by the policy rule: 403 policy_denied, and no owed event written.
    let (st, body) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({ "session_id": sid })).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason_code"], "policy_deny", "{body}");
    assert_eq!(owed_events(&hub), 0, "a refused check writes nothing");
    // The refusal is a recorded gateway decision on the governed action.
    let recorded: i64 = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.gateway.decision' \
                 AND json_extract(payload, '$.action_tool') = 'coordination_manage:session_owed_check' \
                 AND json_extract(payload, '$.reason_code') = 'policy_deny'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(recorded, 1, "the denial is recorded once");

    // Permitted control: with an allow rule instead of deny, the same check reports and ledgers.
    std::fs::write(
        &policy,
        "version: 1\nrules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
    )
    .unwrap();
    ua_tools::policy::invalidate(&policy);
    let (st, report) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({ "session_id": sid })).await;
    assert_eq!(st, StatusCode::OK, "{report}");
    assert_eq!(report["count"], 1, "{report}");
    assert_eq!(owed_events(&hub), 1);

    // A policy that cannot load fails closed, before anything is read.
    std::fs::write(&policy, "version: [not yaml").unwrap();
    ua_tools::policy::invalidate(&policy);
    let (st, body) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({ "session_id": sid })).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason_code"], "policy_unavailable", "{body}");
    assert_eq!(owed_events(&hub), 1);
}

#[tokio::test]
async fn session_registration_validation_idempotency_and_wake_opt_in() {
    let hub = TestHub::new(config());

    // Validation 400s.
    let (st, body) = post_raw(&hub, "/api/inbox/session", BUILDER, "{not json").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    let (st, body) = post_raw(&hub, "/api/inbox/session", BUILDER, "[1, 2]").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    let (st, body) = post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "external_session_id is required");
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": "   " })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let too_long = "x".repeat(513);
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": too_long }))
            .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({ "external_session_id": "s1", "host": 123 }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    for bad_wake in [json!("true"), json!(1), Value::Null] {
        let (st, body) = post_inbox(
            &hub,
            "/api/inbox/session",
            Some(BUILDER),
            json!({ "external_session_id": "s1", "wake": bad_wake }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "wake must be a boolean");
    }

    // First registration creates a session with wake=false.
    let (st, reg1) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({
            "external_session_id": "ext-session-1",
            "host": "workstation-1",
            "cwd": "/srv/project"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reg1}");
    let sid = reg1["session_id"].as_str().unwrap().to_string();
    assert!(!sid.is_empty());
    assert_eq!(reg1["agent"], "builder-1");
    assert_eq!(reg1["wake"], false);
    assert_eq!(reg1["wake_granted"], false);

    // Repeat with wake=true returns the same session_id and requests wake without self-granting.
    let (st, reg2) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({
            "external_session_id": "ext-session-1",
            "wake": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reg2}");
    assert_eq!(reg2["session_id"], sid);
    assert_eq!(reg2["wake"], true);
    assert_eq!(reg2["wake_granted"], false);

    // Human operator grants wake for this session -> wake_granted becomes true.
    let (st, granted) = tool(
        &hub,
        OPERATOR,
        "coordination_manage",
        json!({ "action": "session_wake_grant", "params": { "session_id": sid, "grant": true } }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{granted}");

    let (st, reg3) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({
            "external_session_id": "ext-session-1",
            "wake": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reg3}");
    assert_eq!(reg3["wake"], true);
    assert_eq!(reg3["wake_granted"], true);

    // Re-registering without `wake` withdraws opt-in.
    let (st, reg4) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({ "external_session_id": "ext-session-1" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reg4}");
    assert_eq!(reg4["wake"], false);
    let (st, wake_status) = tool(
        &hub,
        BUILDER,
        "coordination_manage",
        json!({ "action": "session_wake_status", "params": { "session_id": sid } }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wake_status}");
    assert_eq!(wake_status["requested"], false, "{wake_status}");
}

/// The hook registers non-Claude harnesses as `<harness>:<id>`; their
/// sessions take the harness as their kind (#3308). Bare ids, and prefixes
/// that name no known harness, stay `claude_code`.
#[tokio::test]
async fn session_kind_follows_the_harness_prefix_of_the_external_id() {
    let hub = TestHub::new(config());
    let cases = [
        ("codex:0199-session", "codex"),
        ("devin:run-7", "devin"),
        ("cursor:abc", "cursor"),
        ("agy:abc", "agy"),
        ("hermes:abc", "hermes"),
        ("4f9c2a7e-claude-session", "claude_code"),
        ("other:abc", "claude_code"),
        ("Codex:abc", "claude_code"),
    ];
    for (external, kind) in cases {
        let (st, reg) =
            post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": external }))
                .await;
        assert_eq!(st, StatusCode::OK, "{external}: {reg}");
        let sid = reg["session_id"].as_str().unwrap().to_string();
        let stored: String = hub
            .state
            .hub
            .db()
            .read(move |c| {
                Ok(c.query_row("SELECT kind FROM agent_sessions WHERE id = ?1", [&sid], |r| r.get(0))?)
            })
            .unwrap();
        assert_eq!(stored, kind, "{external}");
    }
}

#[tokio::test]
async fn summary_is_read_only_newest_first_bounded_and_session_scoped() {
    let hub = TestHub::new(config());

    // Register two sessions for builder-1 and one for builder-2.
    let (_, s1) =
        post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": "b1-s1" }))
            .await;
    let sid1 = s1["session_id"].as_str().unwrap().to_string();
    let (_, s2) =
        post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": "b1-s2" }))
            .await;
    let sid2 = s2["session_id"].as_str().unwrap().to_string();
    let (_, p1) =
        post_inbox(&hub, "/api/inbox/session", Some(PEER), json!({ "external_session_id": "b2-s1" })).await;
    let peer_sid = p1["session_id"].as_str().unwrap().to_string();

    // Query parameter validation (400s).
    for bad in [
        "/api/inbox/summary?limit=abc",
        "/api/inbox/summary?limit=0",
        "/api/inbox/summary?limit=-5",
        "/api/inbox/summary?limit=99999999999999999999",
        "/api/inbox/summary?after_seq=abc",
        "/api/inbox/summary?after_seq=-1",
        "/api/inbox/summary?after_seq=99999999999999999999",
    ] {
        let (st, body) = get_inbox(&hub, bad, Some(BUILDER)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let long_sid = "a".repeat(513);
    let (st, _) = get_inbox(&hub, &format!("/api/inbox/summary?session_id={long_sid}"), Some(BUILDER)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Wrong or unknown session_id -> 403.
    let (st, body) =
        get_inbox(&hub, &format!("/api/inbox/summary?session_id={peer_sid}"), Some(BUILDER)).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    let (st, body) = get_inbox(&hub, "/api/inbox/summary?session_id=nonexistent-sid", Some(BUILDER)).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // Send 3 messages to builder-1:
    // m1: label mail with leading blank lines and >160 char line.
    let long_line = format!("\n\n  {}  \nsecond line", "Z".repeat(200));
    let (st, m1) = tool(
        &hub,
        PEER,
        "message_send",
        json!({ "to_agent": "builder-1", "act": "inform", "body": long_line }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{m1}");
    let seq1 = m1["seq"].as_i64().unwrap();

    // m2: targeted to sid2 (must NOT appear in sid1's summary).
    let (st, m2) = tool(
        &hub,
        PEER,
        "message_send",
        json!({ "to_agent": "builder-1", "to_session": sid2, "act": "query", "body": "for sid2 only" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{m2}");

    // m3: targeted to sid1 with expects_reply and task_id.
    let (st, m3) = tool(
        &hub,
        PEER,
        "message_send",
        json!({
            "to_agent": "builder-1",
            "to_session": sid1,
            "act": "request",
            "body": "please verify",
            "expects_reply": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{m3}");
    let seq3 = m3["seq"].as_i64().unwrap();

    // Backdate sid1's last_heartbeat_at to confirm summary heartbeats it.
    let sid1_copy = sid1.clone();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "UPDATE agent_sessions SET last_heartbeat_at = '2020-01-01T00:00:00+00:00' WHERE id = ?1",
                [&sid1_copy],
            )?;
            Ok(())
        })
        .unwrap();

    // Fetch summary for sid1: sees m3 then m1 (newest first), excludes m2.
    let (st, sum) =
        get_inbox(&hub, &format!("/api/inbox/summary?session_id={sid1}&limit=5"), Some(BUILDER)).await;
    assert_eq!(st, StatusCode::OK, "{sum}");
    assert_eq!(sum["agent"], "builder-1");
    assert_eq!(sum["session_id"], sid1);
    assert_eq!(sum["unread"], 2);
    assert_eq!(sum["newest_seq"], seq3);
    let msgs = sum["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0]["message_id"], m3["message_id"]);
    assert_eq!(msgs[0]["seq"], seq3);
    assert_eq!(msgs[0]["from_agent"], "builder-2");
    assert_eq!(msgs[0]["act"], "request");
    assert_eq!(msgs[0]["expects_reply"], true);
    assert_eq!(msgs[0]["preview"], "please verify");
    assert_eq!(msgs[1]["message_id"], m1["message_id"]);
    assert_eq!(msgs[1]["seq"], seq1);
    assert_eq!(msgs[1]["preview"].as_str().unwrap().chars().count(), 160);
    assert!(msgs[1]["preview"].as_str().unwrap().chars().all(|c| c == 'Z'));

    // Heartbeat was refreshed.
    let sid1_check = sid1.clone();
    let hb: String = hub
        .state
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row(
                "SELECT last_heartbeat_at FROM agent_sessions WHERE id = ?1",
                [&sid1_check],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert!(hb.as_str() > "2020-01-01T00:00:00+00:00", "expected heartbeat refresh, got {hb}");

    // Read-only guarantee: a second call still reports unread == 2.
    let (st, sum2) =
        get_inbox(&hub, &format!("/api/inbox/summary?session_id={sid1}&limit=1"), Some(BUILDER)).await;
    assert_eq!(st, StatusCode::OK, "{sum2}");
    assert_eq!(sum2["unread"], 2);
    assert_eq!(sum2["newest_seq"], seq3);
    assert_eq!(sum2["messages"].as_array().unwrap().len(), 1);
    assert_eq!(sum2["messages"][0]["message_id"], m3["message_id"]);

    // after_seq filters `messages` while `unread` and `newest_seq` still span all unread mail.
    let (st, sum_after) =
        get_inbox(&hub, &format!("/api/inbox/summary?session_id={sid1}&after_seq={seq1}"), Some(BUILDER))
            .await;
    assert_eq!(st, StatusCode::OK, "{sum_after}");
    assert_eq!(sum_after["unread"], 2);
    assert_eq!(sum_after["newest_seq"], seq3);
    let after_msgs = sum_after["messages"].as_array().unwrap();
    assert_eq!(after_msgs.len(), 1);
    assert_eq!(after_msgs[0]["message_id"], m3["message_id"]);

    let (st, sum_none) =
        get_inbox(&hub, &format!("/api/inbox/summary?session_id={sid1}&after_seq={seq3}"), Some(BUILDER))
            .await;
    assert_eq!(st, StatusCode::OK, "{sum_none}");
    assert_eq!(sum_none["unread"], 2);
    assert_eq!(sum_none["newest_seq"], seq3);
    assert!(sum_none["messages"].as_array().unwrap().is_empty());

    // Without session_id: label mail only (`m1`), session_id is null.
    let (st, sum_label) = get_inbox(&hub, "/api/inbox/summary", Some(BUILDER)).await;
    assert_eq!(st, StatusCode::OK, "{sum_label}");
    assert!(sum_label["session_id"].is_null());
    assert_eq!(sum_label["unread"], 1);
    assert_eq!(sum_label["newest_seq"], seq1);
    assert_eq!(sum_label["messages"][0]["message_id"], m1["message_id"]);
}

#[tokio::test]
async fn session_owed_reports_unanswered_next_moves_claims_and_dedupes_ledger() {
    let hub = TestHub::new(config());

    // Send an expects_reply message BEFORE the session starts (must NOT be owed).
    let (st, pre_msg) = tool(
        &hub,
        PEER,
        "message_send",
        json!({ "to_agent": "builder-1", "act": "query", "body": "before session", "expects_reply": true }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{pre_msg}");

    // Register builder-1's session and backdate pre_msg to be strictly before started_at.
    let (_, reg1) =
        post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": "owed-s1" }))
            .await;
    let sid = reg1["session_id"].as_str().unwrap().to_string();
    let pre_id = pre_msg["message_id"].as_str().unwrap().to_string();
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "UPDATE message_index SET created_at = '2020-01-01T00:00:00+00:00' WHERE message_id = ?1",
                [&pre_id],
            )?;
            Ok(())
        })
        .unwrap();

    // Validation & 404 for unknown or another agent's session.
    let (st, _) = post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({ "session_id": "no-such-sid" }))
            .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = post_inbox(&hub, "/api/inbox/session/owed", Some(PEER), json!({ "session_id": sid })).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Clean session: count == 0, no ledger event written.
    let (st, clean) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({ "session_id": sid })).await;
    assert_eq!(st, StatusCode::OK, "{clean}");
    assert_eq!(clean["count"], 0);
    assert_eq!(clean["other_open_sessions"], 0);
    assert_eq!(clean["report_only"], true);
    let events_before: i64 = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.session.owed.turn'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(events_before, 0);

    // Open a second session for builder-1 -> other_open_sessions becomes 1.
    let (_, _) =
        post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": "owed-s2" }))
            .await;

    // 1. Unanswered expects_reply mail:
    // - Label mail sent after started_at: NOT owed while unread, OWED once read.
    let (_, m_label) = tool(
        &hub,
        PEER,
        "message_send",
        json!({ "to_agent": "builder-1", "act": "request", "body": "please answer", "expects_reply": true }),
    )
    .await;
    let m_label_id = m_label["message_id"].as_str().unwrap().to_string();

    // - Direct session mail sent after started_at: OWED immediately even before read.
    let (_, m_direct) = tool(
        &hub,
        PEER,
        "message_send",
        json!({
            "to_agent": "builder-1",
            "to_session": sid,
            "act": "query",
            "body": "direct question",
            "expects_reply": true
        }),
    )
    .await;
    let m_direct_id = m_direct["message_id"].as_str().unwrap().to_string();

    // Before reading m_label: only m_direct is owed.
    let (st, r1) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({ "session_id": sid })).await;
    assert_eq!(st, StatusCode::OK, "{r1}");
    assert_eq!(r1["counts"]["unanswered"], 1);
    assert_eq!(r1["unanswered"][0]["message_id"], m_direct_id);
    assert_eq!(r1["other_open_sessions"], 1);

    // Repeating with the exact same owed set deduplicates the ledger event.
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({ "session_id": sid })).await;
    assert_eq!(st, StatusCode::OK);
    let events_after_dup: i64 = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.session.owed.turn'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(events_after_dup, 1, "identical owed set must dedupe to one event");

    // Read inbox as sid (marks both pre_msg and m_label read); pre_msg stays excluded, m_label becomes owed.
    let (st, _) = tool(
        &hub,
        BUILDER,
        "coordination_manage",
        json!({ "action": "message_inbox", "params": { "session_id": sid } }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. Next moves: unfinished task with next_owner = builder-1, not claimed by builder-1.
    let (_, t_next) = tool(&hub, PEER, "task_add", json!({ "title": "handoff to builder-1" })).await;
    let t_next_id = t_next["id"].as_i64().unwrap();
    let (st, upd) =
        tool(&hub, PEER, "task_update", json!({ "id": t_next_id, "next_owner": "builder-1" })).await;
    assert_eq!(st, StatusCode::OK, "{upd}");

    // 3. Claims:
    // - Unprotected doing claim -> OWED.
    let (_, t_claim) = tool(&hub, BUILDER, "task_add", json!({ "title": "unprotected doing claim" })).await;
    let t_claim_id = t_claim["id"].as_i64().unwrap();
    let (st, _) = tool(&hub, BUILDER, "task_claim", json!({ "id": t_claim_id })).await;
    assert_eq!(st, StatusCode::OK);

    // - Doing claim with [waiting-for: review] -> NOT owed.
    let (_, t_rev) = tool(
        &hub,
        BUILDER,
        "task_add",
        json!({ "title": "waiting on review", "notes": "ready [waiting-for: review]" }),
    )
    .await;
    let t_rev_id = t_rev["id"].as_i64().unwrap();
    let (st, _) = tool(&hub, BUILDER, "task_claim", json!({ "id": t_rev_id })).await;
    assert_eq!(st, StatusCode::OK);

    // - Doing claim with an unfinished prerequisite -> NOT owed.
    let (_, t_prereq) = tool(&hub, PEER, "task_add", json!({ "title": "unfinished prerequisite" })).await;
    let t_prereq_id = t_prereq["id"].as_i64().unwrap();
    let (_, t_blocked_dep) = tool(&hub, BUILDER, "task_add", json!({ "title": "blocked on prereq" })).await;
    let t_blocked_dep_id = t_blocked_dep["id"].as_i64().unwrap();
    let (st, _) = tool(
        &hub,
        BUILDER,
        "dependency_add",
        json!({ "task_id": t_blocked_dep_id, "depends_on_task_id": t_prereq_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = tool(&hub, BUILDER, "task_claim", json!({ "id": t_blocked_dep_id })).await;
    assert_eq!(st, StatusCode::OK);

    // Check full owed report now!
    let (st, r2) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({ "session_id": sid })).await;
    assert_eq!(st, StatusCode::OK, "{r2}");
    assert_eq!(r2["counts"]["unanswered"], 2, "{r2}");
    assert_eq!(r2["counts"]["next_moves"], 1, "{r2}");
    assert_eq!(r2["counts"]["claims"], 1, "{r2}");
    assert_eq!(r2["count"], 4, "{r2}");
    assert_eq!(r2["next_moves"][0]["id"], t_next_id);
    assert_eq!(r2["claims"][0]["id"], t_claim_id);

    // Distinct owed set wrote a second deduped ledger event.
    let events_after_new: i64 = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.session.owed.turn'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(events_after_new, 2);

    // Replying to both unanswered messages clears `unanswered`.
    for mid in [&m_label_id, &m_direct_id] {
        let (st, rep) = tool(
            &hub,
            BUILDER,
            "message_send",
            json!({ "to_agent": "builder-2", "act": "inform", "reply_to": mid, "body": "answered" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{rep}");
    }
    let (st, r3) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({ "session_id": sid })).await;
    assert_eq!(st, StatusCode::OK, "{r3}");
    assert_eq!(r3["counts"]["unanswered"], 0, "{r3}");
    assert_eq!(r3["counts"]["next_moves"], 1);
    assert_eq!(r3["counts"]["claims"], 1);
}

#[tokio::test]
async fn inbox_routes_enforce_organization_isolation() {
    const ORG_B: &str = "org-b";
    const B_AGENT: &str = "osprey-agent-not-real";
    const B_TOKEN: &str = "b-managed-inbox-token-0123456789abcdef";

    let hub = TestHub::new(config());
    let b_hash = ua_tools::families::tokens::digest(B_TOKEN);
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute_batch(&format!(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
                     VALUES ('{ORG_B}', '{ORG_B}', 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00');
                 INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at)
                     VALUES ('{ORG_B}', '{B_AGENT}', '{b_hash}', '2026-01-01T00:00:00+00:00');"
            ))?;
            Ok(())
        })
        .unwrap();

    // Register sessions in both orgs.
    let (st, def_reg) =
        post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": "iso-1" }))
            .await;
    assert_eq!(st, StatusCode::OK, "{def_reg}");
    let def_sid = def_reg["session_id"].as_str().unwrap().to_string();

    let (st, b_reg) =
        post_inbox(&hub, "/api/inbox/session", Some(B_TOKEN), json!({ "external_session_id": "iso-1" }))
            .await;
    assert_eq!(st, StatusCode::OK, "{b_reg}");
    let b_sid = b_reg["session_id"].as_str().unwrap().to_string();
    assert_ne!(def_sid, b_sid);

    // Cross-org session_id is refused on summary (403) and owed (404).
    let (st, _) = get_inbox(&hub, &format!("/api/inbox/summary?session_id={def_sid}"), Some(B_TOKEN)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = get_inbox(&hub, &format!("/api/inbox/summary?session_id={b_sid}"), Some(BUILDER)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(B_TOKEN), json!({ "session_id": def_sid })).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(BUILDER), json!({ "session_id": b_sid })).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Own org-b session works cleanly.
    let (st, b_sum) = get_inbox(&hub, &format!("/api/inbox/summary?session_id={b_sid}"), Some(B_TOKEN)).await;
    assert_eq!(st, StatusCode::OK, "{b_sum}");
    assert_eq!(b_sum["agent"], B_AGENT);
    let (st, b_owed) =
        post_inbox(&hub, "/api/inbox/session/owed", Some(B_TOKEN), json!({ "session_id": b_sid })).await;
    assert_eq!(st, StatusCode::OK, "{b_owed}");
    assert_eq!(b_owed["count"], 0);
}

#[tokio::test]
async fn session_register_compact_and_resume_deliver_full_fenced_block_with_claimed_task_first() {
    let mut cfg = config();
    cfg.human_identities = vec!["operator".into()];
    let hub = TestHub::new(cfg);
    ua_tools::people::bootstrap(&hub.state.hub).unwrap();

    // Register builder-1 and builder-2 so principal IDs exist for note ownership.
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": "seed-1" }))
            .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session", Some(PEER), json!({ "external_session_id": "seed-2" })).await;
    assert_eq!(st, StatusCode::OK);

    // Create and claim a task with PR reference, workflow focus, check, evidence, and an open error.
    let (st, task) = tool(
        &hub,
        BUILDER,
        "task_add",
        json!({
            "title": "Resume compaction live state task",
            "notes": "Tracking https://github.com/example/repo/pull/42 for compaction resume",
            "evidence_ref": "https://github.com/example/repo/pull/42"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{task}");
    let tid = task["id"].as_i64().unwrap();

    let (st, _) = tool(&hub, BUILDER, "task_claim", json!({ "id": tid })).await;
    assert_eq!(st, StatusCode::OK);
    let (st, wf) = tool(
        &hub,
        BUILDER,
        "coordination_manage",
        json!({
            "action": "task_workflow_set",
            "params": {
                "task_id": tid,
                "stage": "verify",
                "goal": "Ship compaction resume",
                "focus": "Add live state block before context pack",
                "head_sha": "abc1234",
                "expected_checks": ["unit-tests", "lint"]
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wf}");
    let (st, chk) = tool(
        &hub,
        BUILDER,
        "coordination_manage",
        json!({
            "action": "task_check_record",
            "params": {
                "task_id": tid,
                "name": "unit-tests",
                "outcome": "pass",
                "head_sha": "abc1234"
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{chk}");
    let (st, chk_fail) = tool(
        &hub,
        BUILDER,
        "coordination_manage",
        json!({
            "action": "task_check_record",
            "params": {
                "task_id": tid,
                "name": "lint",
                "outcome": "fail",
                "head_sha": "abc1234"
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{chk_fail}");

    // Save one verified-human note (injected) and one peer note (pointer-only).
    let (st, h_note) = tool(
        &hub,
        OPERATOR,
        "memory_save",
        json!({
            "title": "Compaction rule",
            "content": "VERIFIED_OPERATOR_COMPACTION_RULE",
            "tags": ["decision"],
            "visibility": "org",
            "evidence": [format!("task:{tid}")]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{h_note}");
    let h_id = h_note["id"].as_str().unwrap().to_string();

    let (st, p_note) = tool(
        &hub,
        PEER,
        "memory_save",
        json!({
            "title": "Peer compaction hint",
            "content": "PEER_BODY_MUST_STAY_POINTER_ONLY",
            "visibility": "org",
            "evidence": [format!("task:{tid}")]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p_note}");
    let p_id = p_note["id"].as_str().unwrap().to_string();

    // Trigger compaction-resume hook delivery (`source = "compact"`).
    let (st, compact) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({ "external_session_id": "seed-1", "source": "compact" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{compact}");
    assert_eq!(compact["context_pack_mode"], "compaction_resume", "{compact}");
    let marker_1 = compact["context_pack_marker"].as_str().unwrap();
    assert_eq!(marker_1.len(), 32, "{marker_1}");
    let block = compact["context_pack_block"].as_str().unwrap();
    assert!(block.starts_with(&format!("<<<UA_MEMORY_PACK:{marker_1}:BEGIN>>>\n")), "{block}");
    assert!(block.ends_with(&format!("\n<<<UA_MEMORY_PACK:{marker_1}:END>>>")), "{block}");

    // Live claimed task state appears FIRST, ahead of the context pack section.
    let task_idx = block.find("## Active Task").expect("active task header");
    let mem_idx = block.find("## Context Pack").expect("context pack header");
    assert!(task_idx < mem_idx, "claimed task must precede context pack:\n{block}");
    assert!(block.contains(&format!("task #{tid}: Resume compaction live state task")), "{block}");
    assert!(block.contains("stage=verify head=abc1234"), "{block}");
    assert!(block.contains("goal: Ship compaction resume"), "{block}");
    assert!(block.contains("focus: Add live state block before context pack"), "{block}");
    assert!(block.contains("unit-tests=attested"), "{block}");
    assert!(block.contains("failing check: lint"), "{block}");
    assert!(block.contains("https://github.com/example/repo/pull/42"), "{block}");
    assert!(block.contains("recent_evidence_events:"), "{block}");

    // Injection rule enforced inside the compaction block.
    assert!(block.contains("VERIFIED_OPERATOR_COMPACTION_RULE"), "{block}");
    assert!(!block.contains("PEER_BODY_MUST_STAY_POINTER_ONLY"), "{block}");
    assert!(block.contains(&p_id), "peer note pointer must appear:\n{block}");
    assert!(compact["injected_note_ids"].as_array().unwrap().iter().any(|v| v == &h_id), "{compact}");
    assert!(compact["pointer_note_ids"].as_array().unwrap().iter().any(|v| v == &p_id), "{compact}");

    // `source = "resume"` delivers a fresh random marker too.
    let (st, resume) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({ "external_session_id": "seed-1", "source": "resume" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resume}");
    assert_eq!(resume["context_pack_mode"], "compaction_resume", "{resume}");
    let marker_2 = resume["context_pack_marker"].as_str().unwrap();
    assert_ne!(marker_1, marker_2, "resume must generate a distinct 128-bit marker");

    // Plain startup without `include_context_pack` does not attach a compaction block.
    let (st, startup) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({ "external_session_id": "seed-1", "source": "startup" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{startup}");
    assert!(startup.get("context_pack_block").is_none(), "{startup}");
}

#[tokio::test]
async fn session_register_compact_prefers_request_and_session_task_over_other_doing_claim_and_reads_real_row()
{
    let hub = TestHub::new(config());
    let (st, _) =
        post_inbox(&hub, "/api/inbox/session", Some(BUILDER), json!({ "external_session_id": "init" })).await;
    assert_eq!(st, StatusCode::OK);

    // Builder claims two tasks: B first, then A (so A is the most recently updated `doing` claim).
    let (st, tb) = tool(
        &hub,
        BUILDER,
        "task_add",
        json!({
            "title": "Two-claim target task B",
            "priority": "high",
            "evidence_ref": "https://github.com/example/repo/pull/202"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tb}");
    let tid_b = tb["id"].as_i64().unwrap();
    let (st, _) = tool(&hub, BUILDER, "task_claim", json!({ "id": tid_b })).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = tool(
        &hub,
        BUILDER,
        "coordination_manage",
        json!({
            "action": "task_workflow_set",
            "params": { "task_id": tid_b, "stage": "implement", "focus": "Focus strictly on task B" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, ta) = tool(
        &hub,
        BUILDER,
        "task_add",
        json!({
            "title": "Two-claim newer task A",
            "priority": "low",
            "evidence_ref": "https://github.com/example/repo/pull/101"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ta}");
    let tid_a = ta["id"].as_i64().unwrap();
    let (st, _) = tool(&hub, BUILDER, "task_claim", json!({ "id": tid_a })).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = tool(
        &hub,
        BUILDER,
        "coordination_manage",
        json!({
            "action": "task_workflow_set",
            "params": { "task_id": tid_a, "stage": "review", "focus": "Focus on task A" }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Ensure A's updated_at is strictly later than B's so fallback would pick A.
    let (st, _) =
        tool(&hub, BUILDER, "task_update", json!({ "id": tid_a, "append_note": "touched later" })).await;
    assert_eq!(st, StatusCode::OK);

    // 1. Register a session bound to task B, then compact WITHOUT repeating task_id:
    //    must resume on session-bound task B, never overridden by newer claim A.
    let (st, _) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({ "external_session_id": "sess-b", "task_id": tid_b }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, compact_session_b) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({ "external_session_id": "sess-b", "source": "compact" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{compact_session_b}");
    let blk_b = compact_session_b["context_pack_block"].as_str().unwrap();
    assert!(
        blk_b.contains(&format!("task #{tid_b}: Two-claim target task B [status=doing, priority=high")),
        "{blk_b}"
    );
    assert!(blk_b.contains("Focus strictly on task B"), "{blk_b}");
    assert!(blk_b.contains("https://github.com/example/repo/pull/202"), "{blk_b}");
    assert!(
        !blk_b.contains("Two-claim newer task A"),
        "must not override session task B with claim A:\n{blk_b}"
    );

    // 2. Explicit request task_id for a `done` task reads its real row (status=done, priority=high),
    //    never synthesising status=open/priority=med.
    let (st, tc) = tool(
        &hub,
        BUILDER,
        "task_add",
        json!({ "title": "Completed historical task C", "priority": "high" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tc}");
    let tid_c = tc["id"].as_i64().unwrap();
    let (st, _) = tool(&hub, BUILDER, "task_update", json!({ "id": tid_c, "status": "done" })).await;
    assert_eq!(st, StatusCode::OK);

    let (st, compact_done) = post_inbox(
        &hub,
        "/api/inbox/session",
        Some(BUILDER),
        json!({ "external_session_id": "sess-c", "task_id": tid_c, "source": "compact" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{compact_done}");
    let blk_c = compact_done["context_pack_block"].as_str().unwrap();
    assert!(
        blk_c.contains(&format!("task #{tid_c}: Completed historical task C [status=done, priority=high")),
        "must report real status=done and priority=high:\n{blk_c}"
    );
}

/// `/api/inbox/summary` and `/ui/messages` surface verified `sender_kind`
/// (`"agent"`, `"person"`, `"hub"`, or `null` for legacy rows) so person-sent
/// mail and hub service mail stay distinct (task #3443).
#[tokio::test]
async fn inbox_summary_and_ui_messages_expose_sender_kind() {
    let hub = TestHub::new(config());

    // 1. Verified agent message -> "agent".
    let (st, m_agent) = tool(
        &hub,
        PEER,
        "message_send",
        json!({ "to_agent": "builder-1", "act": "inform", "body": "agent ping" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{m_agent}");
    assert_eq!(m_agent["sender_kind"], "agent");

    // 2. Verified person message -> "person".
    let (st, m_person) = tool(
        &hub,
        OPERATOR,
        "message_send",
        json!({ "to_agent": "builder-1", "act": "inform", "body": "person ping" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{m_person}");
    assert_eq!(m_person["sender_kind"], "person");

    // 3. Hub service message via `question_ask` + `question_answer` -> "hub" (`hub-questions`).
    let (st, asked) = tool(
        &hub,
        BUILDER,
        "coordination_manage",
        json!({
            "action": "question_ask",
            "params": {
                "question": "Ship it?",
                "why": "sender_kind check",
                "blocks": "nothing",
                "minutes": 1,
                "options": [{ "key": "yes", "label": "Yes", "effect": "ship" }]
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{asked}");
    let qid = asked["question_id"].as_str().unwrap();
    let (st, ans) = tool(
        &hub,
        OPERATOR,
        "coordination_manage",
        json!({ "action": "question_answer", "params": { "question_id": qid, "option": "yes" } }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ans}");

    // 4. Legacy row without `sender_kind` in payload -> null (no chip in HTML).
    hub.state
        .hub
        .db()
        .write(|tx| {
            let ev = ua_store::ledger::append(
                tx,
                ua_store::EventInput::new(
                    ua_core::DEFAULT_ORG,
                    "agent.message.inform",
                    json!({
                        "message_id": "legacy-ui-1",
                        "act": "inform",
                        "conversation_id": "conv-legacy-ui",
                        "from_agent": "legacy-sender",
                        "to_agent": "builder-1",
                        "body": "legacy ping",
                        "sender_verified": true
                    }),
                )
                .by("legacy-sender"),
            )?
            .unwrap();
            tx.execute(
                "INSERT INTO message_index (org_id, message_id, recipient, sender, act, \
                 conversation_id, expects_reply, event_ulid, event_seq, created_at) \
                 VALUES (?1, 'legacy-ui-1', 'builder-1', 'legacy-sender', 'inform', \
                 'conv-legacy-ui', 0, ?2, ?3, ?4)",
                rusqlite::params![ua_core::DEFAULT_ORG, ev.ulid, ev.seq, ev.created_at],
            )?;
            Ok(())
        })
        .unwrap();

    // Check `/api/inbox/summary`.
    let (st, summary) = get_inbox(&hub, "/api/inbox/summary", Some(BUILDER)).await;
    assert_eq!(st, StatusCode::OK, "{summary}");
    let msgs = summary["messages"].as_array().unwrap();
    let find = |from: &str| {
        msgs.iter()
            .find(|m| m["from_agent"] == from)
            .unwrap_or_else(|| panic!("missing {from} in /api/inbox/summary: {msgs:?}"))
    };
    assert_eq!(find("builder-2")["sender_kind"], "agent");
    assert_eq!(find("operator")["sender_kind"], "person");
    assert_eq!(find("hub-questions")["sender_kind"], "hub");
    assert_eq!(find("legacy-sender")["sender_kind"], Value::Null);

    // Legacy `/ui/messages` redirects 302 to React `/ui/app/messages` preserving query strings,
    // and the React page's `message_list` tool endpoint surfaces the exact verified `sender_kind` values.
    let cookie = hub.sign_in("operator").await;
    let resp = hub.send(get("/ui/messages?agent=builder-1", Some(&cookie), None)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/app/messages?agent=builder-1");

    let csrf = hub.csrf(&cookie).await;
    let list_resp = hub
        .send(common::post_json(
            "/api/tools/message_list",
            &json!({ "to_agent": "builder-1", "limit": 200 }),
            &[("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())],
        ))
        .await;
    assert_eq!(list_resp.status(), StatusCode::OK);
    let listed = common::json_body(list_resp).await;
    let listed_msgs = listed["messages"].as_array().unwrap();
    let find_listed = |from: &str| {
        listed_msgs
            .iter()
            .find(|m| m["from_agent"] == from)
            .unwrap_or_else(|| panic!("missing {from} in message_list: {listed_msgs:?}"))
    };
    assert_eq!(find_listed("builder-2")["sender_kind"], "agent");
    assert_eq!(find_listed("operator")["sender_kind"], "person");
    assert_eq!(find_listed("hub-questions")["sender_kind"], "hub");
    assert_eq!(find_listed("legacy-sender")["sender_kind"], Value::Null);
}
