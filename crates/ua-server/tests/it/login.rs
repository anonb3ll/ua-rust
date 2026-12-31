//! Browser sign-in: login links, the session cookie, CSRF and the `/mcp`
//! cookie refusal.

use crate::common;

use axum::http::header;
use common::*;
use serde_json::json;

#[tokio::test]
async fn login_link_is_single_use() {
    let hub = TestHub::new(config());
    let url = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
    assert!(url.starts_with("https://hub.example.com/login/link?token=ual_"));
    let token = query_param(&url, "token").unwrap();

    // A GET (a link preview) shows a button and does not consume the link.
    let page = hub.send(get(&format!("/login/link?token={token}"), None, None)).await;
    assert_eq!(page.status(), 200);
    assert!(set_cookie_header(&page).is_none());

    let first = hub.send(form("/login/link", &[("token", &token)], None)).await;
    assert!(first.status().is_redirection());
    assert_eq!(location(&first), "/login/passkeys");
    let raw = set_cookie_header(&first).unwrap();
    for attr in ["HttpOnly", "SameSite=Lax", "Secure", "Path=/"] {
        assert!(raw.contains(attr), "session cookie lacks {attr}: {raw}");
    }
    // The cookie is encrypted: it does not carry the session id in clear.
    assert!(!raw.contains("uis_"));

    let second = hub.send(form("/login/link", &[("token", &token)], None)).await;
    assert_eq!(second.status(), 400);
    assert!(set_cookie_header(&second).is_none());
}

/// A login link's POST must come from the hub's own page. A refusal does not
/// consume the link (#3205).
#[tokio::test]
async fn a_cross_site_login_link_post_is_refused_and_leaves_the_link_usable() {
    let hub = TestHub::new(config());
    let post = |token: &str, headers: &[(&'static str, &'static str)]| {
        let mut req = form("/login/link", &[("token", token)], None);
        req.headers_mut().insert(header::HOST, "hub.example.com".parse().unwrap());
        for (k, v) in headers {
            req.headers_mut().insert(*k, v.parse().unwrap());
        }
        req
    };
    let new_token = || {
        let url = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
        query_param(&url, "token").unwrap()
    };
    let (site, own, other) = ("sec-fetch-site", BASE, "https://other.example.net");

    let token = new_token();
    let refused: &[&[(&str, &str)]] = &[
        &[(site, "cross-site"), ("origin", other)],
        &[(site, "cross-site"), ("origin", "null")],
        &[(site, "cross-site")],
        &[(site, "same-site"), ("origin", "https://sub.example.com")],
        &[(site, "none")],
        &[("origin", other)],
        &[("origin", "null")],
        // Contradictory: one header says this hub, the other does not.
        &[(site, "cross-site"), ("origin", own)],
        &[(site, "same-origin"), ("origin", other)],
    ];
    for headers in refused {
        let resp = hub.send(post(&token, headers)).await;
        assert_eq!(resp.status(), 403, "{headers:?}");
        assert!(set_cookie_header(&resp).is_none(), "{headers:?}");
    }
    let resp = hub.send(post(&token, &[(site, "same-origin"), ("origin", own)])).await;
    assert_eq!(location(&resp), "/login/passkeys", "the refused posts left the link usable");
    assert!(set_cookie_header(&resp).is_some());

    let accepted: &[&[(&str, &str)]] =
        &[&[("origin", own)], &[(site, "same-origin")], &[(site, "same-origin"), ("origin", "null")], &[]];
    for headers in accepted {
        let resp = hub.send(post(&new_token(), headers)).await;
        assert!(resp.status().is_redirection(), "{headers:?}: {}", resp.status());
        assert!(set_cookie_header(&resp).is_some(), "{headers:?}");
    }

    // The page's policy makes its own form send a real `Origin`.
    let page = hub.send(get(&format!("/login/link?token={}", new_token()), None, None)).await;
    assert_eq!(page.status(), 200);
    assert_eq!(page.headers().get_all(header::REFERRER_POLICY).iter().collect::<Vec<_>>(), ["strict-origin"]);
}

/// The link page names the account the link opens, under the name it holds
/// now and HTML-escaped, and does not consume the link (#3209).
#[tokio::test]
async fn the_login_link_page_names_the_account_without_consuming_the_link() {
    let hub = TestHub::new(config());
    let url = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
    let token = query_param(&url, "token").unwrap();
    let path = format!("/login/link?token={token}");

    let page = hub.send(get(&path, None, None)).await;
    assert_eq!(page.status(), 200);
    let html = text_body(page).await;
    let named = html.find("<strong>operator</strong>").expect("the account name");
    assert!(named < html.find("<button").unwrap(), "the name comes before the button: {html}");

    exec(&hub, "UPDATE org_memberships SET name = '<b>\"x\"&' WHERE org_id = 'default'");
    let page = hub.send(get(&path, None, None)).await;
    assert_eq!(page.status(), 200);
    assert!(set_cookie_header(&page).is_none());
    let html = text_body(page).await;
    assert!(html.contains("<strong>&lt;b&gt;&quot;x&quot;&amp;</strong>"), "{html}");
    assert!(!html.contains("<b>"), "{html}");

    assert_eq!(one::<i64>(&hub, "SELECT COUNT(*) FROM login_links WHERE used_at IS NULL"), 1);
    let resp = hub.send(form("/login/link", &[("token", &token)], None)).await;
    assert_eq!(location(&resp), "/login/passkeys", "the page left the link usable");
}

/// A link that signs nobody in gets one answer, naming nobody and never
/// saying why (#3209).
#[tokio::test]
async fn the_login_link_page_answers_every_dead_link_alike() {
    let hub = TestHub::new(config());
    let new_token = || {
        let url = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
        query_param(&url, "token").unwrap()
    };
    let used = new_token();
    let resp = hub.send(form("/login/link", &[("token", &used)], None)).await;
    assert!(resp.status().is_redirection());
    let expired = new_token();
    exec(&hub, "UPDATE login_links SET expires_at = '2000-01-01T00:00:00Z' WHERE used_at IS NULL");
    let ineligible = new_token();
    let page = hub.send(get(&format!("/login/link?token={ineligible}"), None, None)).await;
    assert_eq!(page.status(), 200, "eligible until suspended");
    exec(&hub, "UPDATE users SET status = 'suspended'");

    let mut answers = Vec::new();
    for query in [
        "?token=ual_not-a-real-link".to_string(),
        format!("?token={used}"),
        format!("?token={expired}"),
        format!("?token={ineligible}"),
        "?token=".to_string(),
        String::new(),
    ] {
        let resp = hub.send(get(&format!("/login/link{query}"), None, None)).await;
        assert_eq!(resp.status(), 400);
        let headers = resp.headers().clone();
        answers.push((headers, text_body(resp).await));
    }
    assert!(!answers[0].1.contains("operator"), "{}", answers[0].1);
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
}

#[tokio::test]
async fn login_link_expires_and_is_human_only() {
    let hub = TestHub::new(config());
    assert!(ua_server::login::create_login_link(&hub.state.hub, "remote-agent", "test").is_err());

    let url = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
    let token = query_param(&url, "token").unwrap();
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute("UPDATE login_links SET expires_at = '2000-01-01T00:00:00Z'", [])?;
            Ok(())
        })
        .unwrap();
    let resp = hub.send(form("/login/link", &[("token", &token)], None)).await;
    assert_eq!(resp.status(), 400);
    assert!(set_cookie_header(&resp).is_none());

    let bogus = hub.send(form("/login/link", &[("token", "ual_not-a-real-link")], None)).await;
    assert_eq!(bogus.status(), 400);
}

#[tokio::test]
async fn insecure_cookie_flag_for_localhost() {
    let mut cfg = config();
    cfg.ui_cookie_secure = false;
    let hub = TestHub::new(cfg);
    let url = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
    let token = query_param(&url, "token").unwrap();
    let resp = hub.send(form("/login/link", &[("token", &token)], None)).await;
    let raw = set_cookie_header(&resp).unwrap();
    assert!(raw.contains("HttpOnly") && !raw.contains("Secure"));
}

#[tokio::test]
async fn session_helper_exposes_csrf_and_enforces_it() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;

    let resp = hub.send(get("/api/session", Some(&cookie), None)).await;
    assert_eq!(resp.status(), 200);
    let v = json_body(resp).await;
    assert_eq!(v["identity"], "operator");
    assert_eq!(v["kind"], "human");
    assert_eq!(v["auth"], "cookie");
    assert_eq!(v["owner_dispatch_self_approve_enabled"], false);
    assert_eq!(v["plan_start_approval_enabled"], false);
    assert_eq!(v["csrf_header"], "X-CSRF-Token");
    let csrf = v["csrf_token"].as_str().unwrap().to_string();
    assert!(csrf.len() >= 32);

    // GET needs no CSRF token.
    let who = hub.send(get("/api/whoami", Some(&cookie), None)).await;
    assert_eq!(who.status(), 200);
    assert_eq!(json_body(who).await["identity"], "operator");

    // A state-changing cookie request without the header is refused.
    let call = |h: Vec<(&'static str, String)>| {
        let mut headers: Vec<(&str, &str)> = vec![("cookie", cookie.as_str())];
        headers.extend(h.iter().map(|(k, v)| (*k, v.as_str())));
        post_json("/api/tools/agent_token_list", &json!({}), &headers)
    };
    assert_eq!(hub.send(call(vec![])).await.status(), 403);
    assert_eq!(hub.send(call(vec![("x-csrf-token", "wrong".into())])).await.status(), 403);
    let ok = hub.send(call(vec![("x-csrf-token", csrf.clone())])).await;
    assert_eq!(ok.status(), 200);
}

#[tokio::test]
async fn top_level_action_approval_allows_owner_dispatch_self_approve_over_cookie_session() {
    let dir = tempfile::tempdir().unwrap();
    let wt = dir.path().join("wt-login-3467");
    std::fs::create_dir_all(&wt).unwrap();

    let mut cfg = config();
    cfg.home = dir.path().join("home");
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg.approval_owner_dispatch_self_approve_enabled = true;
    cfg.harnesses.insert(
        "echo".into(),
        ua_core::config::HarnessConfig {
            argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
            timeout_s: 20,
            ..ua_core::config::HarnessConfig::default()
        },
    );
    let hub = TestHub::new(cfg);
    let cookie = hub.sign_in("operator").await;

    let sess_resp = hub.send(get("/api/session", Some(&cookie), None)).await;
    assert_eq!(sess_resp.status(), 200);
    let sess = json_body(sess_resp).await;
    assert_eq!(sess["owner_dispatch_self_approve_enabled"], true);
    let csrf = sess["csrf_token"].as_str().unwrap().to_string();
    let headers = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

    let created = hub
        .send(post_json("/api/tools/task_add", &json!({ "title": "HTTP self-approve dispatch" }), &headers))
        .await;
    assert_eq!(created.status(), 200);
    let tid = json_body(created).await["id"].as_i64().unwrap();
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "UPDATE tasks SET worktree_path = ?1 WHERE id = ?2",
                rusqlite::params![wt.display().to_string(), tid],
            )?;
            Ok(())
        })
        .unwrap();

    // 1. Park dispatch_task over cookie session.
    let dispatch_args = json!({ "task_id": tid, "agent": "builder-1", "harness": "echo" });
    let parked = hub.send(post_json("/api/tools/dispatch_task", &dispatch_args, &headers)).await;
    assert_eq!(parked.status(), 202);
    let aid = json_body(parked).await["approval_id"].as_i64().unwrap();

    // 2. Preview endpoint sees live cookie boundary fence -> may_approve = "yes".
    let detail_resp = hub.send(get(&format!("/api/approvals/{aid}"), Some(&cookie), None)).await;
    assert_eq!(detail_resp.status(), 200);
    let detail = json_body(detail_resp).await;
    assert_eq!(detail["approver"]["may_approve"], "yes", "{detail}");

    // 2b. `coordination_manage(action="needs_you")` (depth-0 tool call) lists
    // the parked approval over the cookie session when the setting is on.
    let needs_you_resp = hub
        .send(post_json("/api/tools/coordination_manage", &json!({ "action": "needs_you" }), &headers))
        .await;
    assert_eq!(needs_you_resp.status(), 200);
    let needs_you = json_body(needs_you_resp).await;
    let listed = needs_you["rows"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|r| r["kind"] == "approval" && r["id"] == aid));
    assert!(listed, "parked self-approvable dispatch must appear in needs_you: {needs_you}");

    // 3. Top-level POST /api/action/approval succeeds with self_approved: true.
    let approved = hub
        .send(post_json(
            "/api/action/approval",
            &json!({ "id": aid, "decision": "approve", "reason": "owner start" }),
            &headers,
        ))
        .await;
    assert_eq!(approved.status(), 200);
    let approved_body = json_body(approved).await;
    assert_eq!(approved_body["status"], "approved", "{approved_body}");

    // 4. With the setting off, a parked dispatch_task for the hub owner is
    // absent from `needs_you` (self-approval is not offered).
    let mut cfg_off = config();
    cfg_off.home = dir.path().join("home-off");
    cfg_off.profiles.insert("operator".into(), "coordinator".into());
    cfg_off.approval_owner_dispatch_self_approve_enabled = false;
    cfg_off.harnesses.insert(
        "echo".into(),
        ua_core::config::HarnessConfig {
            argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
            timeout_s: 20,
            ..ua_core::config::HarnessConfig::default()
        },
    );
    let hub_off = TestHub::new(cfg_off);
    let cookie_off = hub_off.sign_in("operator").await;
    let csrf_off = hub_off.csrf(&cookie_off).await;
    let headers_off = [("cookie", cookie_off.as_str()), ("x-csrf-token", csrf_off.as_str())];
    let created_off = hub_off
        .send(post_json("/api/tools/task_add", &json!({ "title": "HTTP self-approve off" }), &headers_off))
        .await;
    assert_eq!(created_off.status(), 200);
    let tid_off = json_body(created_off).await["id"].as_i64().unwrap();
    hub_off
        .state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "UPDATE tasks SET worktree_path = ?1 WHERE id = ?2",
                rusqlite::params![wt.display().to_string(), tid_off],
            )?;
            Ok(())
        })
        .unwrap();
    let parked_off = hub_off
        .send(post_json(
            "/api/tools/dispatch_task",
            &json!({ "task_id": tid_off, "agent": "builder-1", "harness": "echo" }),
            &headers_off,
        ))
        .await;
    assert_eq!(parked_off.status(), 202);
    let aid_off = json_body(parked_off).await["approval_id"].as_i64().unwrap();
    let needs_you_off_resp = hub_off
        .send(post_json("/api/tools/coordination_manage", &json!({ "action": "needs_you" }), &headers_off))
        .await;
    assert_eq!(needs_you_off_resp.status(), 200);
    let needs_you_off = json_body(needs_you_off_resp).await;
    let listed_off = needs_you_off["rows"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|r| r["kind"] == "approval" && r["id"] == aid_off));
    assert!(
        !listed_off,
        "parked dispatch must be absent from needs_you when setting is off: {needs_you_off}"
    );
}

/// A policy file makes the registry run every call in its own task. The hub
/// owner's direct browser approval must still count there (#3485), and a
/// separation-of-duties rule must still refuse it.
#[tokio::test]
async fn owner_dispatch_self_approve_works_with_a_policy_file_and_respects_separation_of_duties() {
    let limits = "version: 2\nrules:\n  - name: dispatch_rate\n    type: rate_limit\n    tool: dispatch_task\n    \
                  max_calls: 20\n    window_seconds: 600\n";
    let sod = "version: 1\nsod_tools:\n  - dispatch_task\nrules:\n  - name: allow_all\n    type: tool\n    \
               tool: \"*\"\n    action: allow\n";
    for (policy, allowed) in [(limits, true), (sod, false)] {
        let dir = tempfile::tempdir().unwrap();
        let wt = dir.path().join("wt");
        std::fs::create_dir_all(&wt).unwrap();
        let policy_path = dir.path().join("policy.yaml");
        std::fs::write(&policy_path, policy).unwrap();

        let mut cfg = config();
        cfg.home = dir.path().join("home");
        cfg.policy_file = Some(policy_path);
        cfg.profiles.insert("operator".into(), "coordinator".into());
        cfg.approval_owner_dispatch_self_approve_enabled = true;
        cfg.harnesses.insert(
            "echo".into(),
            ua_core::config::HarnessConfig {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
                timeout_s: 20,
                ..ua_core::config::HarnessConfig::default()
            },
        );
        let hub = TestHub::new(cfg);
        let cookie = hub.sign_in("operator").await;
        let csrf = hub.csrf(&cookie).await;
        let headers = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

        let created =
            hub.send(post_json("/api/tools/task_add", &json!({ "title": "Owner start" }), &headers)).await;
        assert_eq!(created.status(), 200);
        let tid = json_body(created).await["id"].as_i64().unwrap();
        hub.state
            .hub
            .db()
            .write(|tx| {
                tx.execute(
                    "UPDATE tasks SET worktree_path = ?1 WHERE id = ?2",
                    rusqlite::params![wt.display().to_string(), tid],
                )?;
                Ok(())
            })
            .unwrap();

        let dispatch = json!({ "task_id": tid, "agent": "builder-1", "harness": "echo" });
        let parked = hub.send(post_json("/api/tools/dispatch_task", &dispatch, &headers)).await;
        assert_eq!(parked.status(), 202);
        let aid = json_body(parked).await["approval_id"].as_i64().unwrap();

        let needs_you = hub
            .send(post_json("/api/tools/coordination_manage", &json!({ "action": "needs_you" }), &headers))
            .await;
        assert_eq!(needs_you.status(), 200);
        let needs_you = json_body(needs_you).await;
        let listed = needs_you["rows"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r["kind"] == "approval" && r["id"] == aid));
        assert_eq!(listed, allowed, "{needs_you}");

        let resolved = hub
            .send(post_json(
                "/api/action/approval",
                &json!({ "id": aid, "decision": "approve", "reason": "owner start" }),
                &headers,
            ))
            .await;
        let status = resolved.status();
        let body = json_body(resolved).await;
        if !allowed {
            assert!(status.is_client_error(), "{status} {body}");
            assert!(body.to_string().contains("must differ from the requester"), "{body}");
            continue;
        }
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["status"], "approved", "{body}");

        // The approved request starts the run.
        let started = hub.send(post_json("/api/tools/dispatch_task", &dispatch, &headers)).await;
        assert_eq!(started.status(), 200, "{}", text_body(started).await);
    }
}

#[tokio::test]
async fn logout_ends_the_session() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;

    // Logout without the CSRF token is refused.
    let refused = hub.send(form("/logout", &[], Some(&cookie))).await;
    assert_eq!(refused.status(), 403);

    let out = hub.send(form("/logout", &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(out.status().is_redirection());
    let cleared = set_cookie_header(&out).unwrap();
    assert!(cleared.contains("Max-Age=0"));

    let after = hub.send(get("/api/whoami", Some(&cookie), None)).await;
    assert_eq!(after.status(), 401);
}

fn logout_from(
    csrf: Option<&str>,
    cookie: Option<&str>,
    host: &str,
    headers: &[(&'static str, &str)],
) -> axum::http::Request<axum::body::Body> {
    let pairs: Vec<_> = csrf.iter().map(|t| ("csrf", *t)).collect();
    let mut req = form("/logout", &pairs, cookie);
    req.headers_mut().insert(header::HOST, host.parse().unwrap());
    for (k, v) in headers {
        req.headers_mut().insert(*k, v.parse().unwrap());
    }
    req
}

/// Another site's POST carries no `SameSite=Lax` cookie, so it finds no
/// session. It must not clear the browser's cookie either (#3209).
#[tokio::test]
async fn a_cross_site_logout_does_not_sign_the_browser_out() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let (site, other) = ("sec-fetch-site", "https://other.example.net");
    let refused: &[&[(&str, &str)]] = &[
        &[(site, "cross-site"), ("origin", other)],
        &[(site, "cross-site"), ("origin", "null")],
        &[(site, "same-site"), ("origin", "https://sub.example.com")],
        &[("origin", other)],
        &[("origin", "null")],
    ];
    for headers in refused {
        let resp = hub.send(logout_from(None, None, "hub.example.com", headers)).await;
        assert_eq!(resp.status(), 403, "{headers:?}");
        assert!(resp.headers().get(header::SET_COOKIE).is_none(), "{headers:?}");
    }
    assert_eq!(session_json(&hub, &cookie).await.0, 200);
}

/// Signing out from the hub's own page works with a live session and without
/// one (the stale cookie is cleared). A live session's CSRF token is enough
/// whatever the origin headers say, as before (#3209).
#[tokio::test]
async fn a_same_origin_logout_works_with_and_without_a_session() {
    let hub = TestHub::new(config());
    let own: &[&[(&str, &str)]] = &[
        &[("sec-fetch-site", "same-origin"), ("origin", BASE)],
        &[("sec-fetch-site", "same-origin"), ("origin", "null")],
        &[("origin", BASE)],
        &[],
    ];
    let signed_out = |resp: axum::http::Response<axum::body::Body>, what: &str| {
        assert!(resp.status().is_redirection(), "{what}: {}", resp.status());
        assert_eq!(location(&resp), "/login", "{what}");
        assert!(set_cookie_header(&resp).unwrap().contains("Max-Age=0"), "{what}");
    };
    for headers in own {
        let cookie = hub.sign_in("operator").await;
        let csrf = hub.csrf(&cookie).await;
        let req = || logout_from(Some(&csrf), Some(&cookie), "hub.example.com", headers);
        signed_out(hub.send(req()).await, &format!("live, {headers:?}"));
        assert_eq!(session_json(&hub, &cookie).await.0, 401);
        signed_out(hub.send(req()).await, &format!("ended, {headers:?}"));
        signed_out(
            hub.send(logout_from(None, None, "hub.example.com", headers)).await,
            &format!("no cookie, {headers:?}"),
        );
    }

    // The CSRF header alone, from a client whose `Origin` names no hub.
    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;
    let headers = [("x-csrf-token", csrf.as_str()), ("origin", "null")];
    signed_out(hub.send(logout_from(None, Some(&cookie), "hub.example.com", &headers)).await, "CSRF header");
}

/// Over plain HTTP to another name a browser sends no `Sec-Fetch-Site`, so
/// the page's referrer policy decides whether its form names its origin. Every
/// page with a sign-out form must let it, so a sign-out still clears the
/// cookie of a session that expired while the page was open (#3209).
#[tokio::test]
async fn sign_out_works_from_every_page_over_plain_http() {
    let mut cfg = config();
    cfg.public_url = Some("http://hub.example.com:8765".into());
    cfg.ui_cookie_secure = false;
    let hub = TestHub::new(cfg);
    for path in ["/login/passkeys"] {
        let cookie = hub.sign_in("operator").await;
        let page = hub.send(get(path, Some(&cookie), None)).await;
        assert_eq!(page.status(), 200, "{path}");
        let policy = page.headers()[header::REFERRER_POLICY].to_str().unwrap().to_string();
        let html = text_body(page).await;
        assert!(html.contains("action=\"/logout\""), "{path} has a sign-out form");
        // What a browser sends for this form's same-origin POST.
        let origin = if policy == "no-referrer" { "null" } else { "http://hub.example.com:8765" };

        let csrf = hub.csrf(&cookie).await;
        let post = || logout_from(Some(&csrf), Some(&cookie), "hub.example.com:8765", &[("origin", origin)]);
        exec(&hub, "UPDATE ui_sessions SET expires_at = '2000-01-01T00:00:00Z'");
        let out = hub.send(post()).await;
        assert!(out.status().is_redirection(), "{path}, expired session: {}", out.status());
        assert!(set_cookie_header(&out).unwrap().contains("Max-Age=0"), "{path}");

        exec(&hub, "UPDATE ui_sessions SET expires_at = '2999-01-01T00:00:00Z' WHERE revoked_at IS NULL");
        let out = hub.send(post()).await;
        assert!(out.status().is_redirection(), "{path}, live session: {}", out.status());
        assert_eq!(session_json(&hub, &cookie).await.0, 401, "{path}");
    }
}

#[cfg(feature = "mcp-server")]
#[tokio::test]
async fn cookie_is_never_accepted_on_mcp() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "t", "version": "0" } }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &init,
            &[
                ("cookie", &cookie),
                ("x-csrf-token", &csrf),
                ("accept", "application/json, text/event-stream"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), 401);
    let challenge = resp.headers().get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap().to_string();
    assert!(
        challenge.contains(
            "resource_metadata=\"https://hub.example.com/.well-known/oauth-protected-resource/mcp\""
        )
    );
}

#[tokio::test]
async fn ui_without_session_redirects_to_login() {
    let hub = TestHub::new(config());
    let resp = hub.send(get("/ui/tasks?x=1", None, None)).await;
    assert!(resp.status().is_redirection());
    let to = location(&resp);
    assert!(to.starts_with("/login?next="));
    assert_eq!(query_param(&to, "next").as_deref(), Some("/ui/tasks?x=1"));

    let login = hub.send(get("/login", None, None)).await;
    assert_eq!(login.status(), 200);
    let page = text_body(login).await;
    assert!(page.contains("passkey"));
}

/// `/login?next=` never leaves the site and never answers 500 (#2938):
/// `%09` decodes to a tab browsers strip (`/\t/evil` becomes `//evil`),
/// and `%00` or non-ASCII cannot go in a `Location` header.
#[tokio::test]
async fn login_next_stays_on_site_and_never_fails() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    for (next, to) in [
        ("/%00", "/ui"),
        ("/%09/evil.example.com", "/ui"),
        ("/%0a/evil.example.com", "/ui"),
        ("%2F%2Fevil.example.com", "/ui"),
        ("/%5Cevil.example.com", "/ui"),
        ("/%C3%A9", "/ui"),
        ("/%20/evil.example.com", "/ui"),
        ("%2Fui%2Fwork%3Fx%3D1", "/ui/work?x=1"),
    ] {
        let resp = hub.send(get(&format!("/login?next={next}"), Some(&cookie), None)).await;
        assert!(resp.status().is_redirection(), "{next}: {}", resp.status());
        assert_eq!(location(&resp), to, "{next}");
    }
    // Signed out, the page carries the same safe destination.
    let resp = hub.send(get("/login?next=/%09/evil.example.com", None, None)).await;
    assert_eq!(resp.status(), 200);
    let page = text_body(resp).await;
    assert!(page.contains("data-next=\"/ui\""), "{page}");
    assert!(!page.contains("evil.example.com"));
}

#[tokio::test]
async fn passkey_start_does_not_reveal_identities() {
    let hub = TestHub::new(config());
    // Neither an unknown label nor a human without passkeys gets a challenge,
    // and both get the same answer.
    let a = hub.send(post_json("/login/passkey/start", &json!({ "label": "nobody" }), &[])).await;
    let b = hub.send(post_json("/login/passkey/start", &json!({ "label": "operator" }), &[])).await;
    assert_eq!(a.status(), 400);
    assert_eq!(b.status(), 400);
    assert_eq!(json_body(a).await, json_body(b).await);

    // Registration needs a session and the CSRF header.
    let anon = hub.send(post_json("/login/passkeys/register/start", &json!({}), &[])).await;
    assert_eq!(anon.status(), 401);
    let cookie = hub.sign_in("operator").await;
    let no_csrf =
        hub.send(post_json("/login/passkeys/register/start", &json!({}), &[("cookie", &cookie)])).await;
    assert_eq!(no_csrf.status(), 403);
    let csrf = hub.csrf(&cookie).await;
    let ok = hub
        .send(post_json(
            "/login/passkeys/register/start",
            &json!({}),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        ))
        .await;
    assert_eq!(ok.status(), 200);
    let v = json_body(ok).await;
    assert!(v["state_id"].as_str().unwrap().starts_with("uaw_"));
    assert!(v["options"]["publicKey"]["challenge"].is_string());
    assert_eq!(v["options"]["publicKey"]["rp"]["id"], "hub.example.com");
}

/// The cookie key is cached in the app state: once a session exists, an
/// authenticated request does not read `ui_keys` (deleting the row changes
/// nothing), and invalidating the cache makes the hub read the table again
/// (here: mint a new key, so the old cookie no longer decrypts).
#[tokio::test]
async fn the_cookie_key_is_cached_and_invalidation_rereads_it() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let key_rows = |hub: &TestHub| -> i64 {
        hub.state
            .hub
            .db()
            .read(|c| Ok(c.query_row("SELECT COUNT(*) FROM ui_keys", [], |r| r.get(0))?))
            .unwrap()
    };
    assert_eq!(key_rows(&hub), 1);
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute("DELETE FROM ui_keys", [])?;
            Ok(())
        })
        .unwrap();

    let resp = hub.send(get("/api/session", Some(&cookie), None)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(json_body(resp).await["auth"], "cookie");
    assert_eq!(key_rows(&hub), 0, "an authenticated request served from the cache reads no key row");

    hub.state.cookie_key.invalidate();
    let resp = hub.send(get("/ui/work", Some(&cookie), None)).await;
    assert!(resp.status().is_redirection(), "a replaced key signs the browser out: {}", resp.status());
    assert!(location(&resp).starts_with("/login?next="));
    assert_eq!(key_rows(&hub), 1, "the miss re-read ui_keys and created a fresh key");
}

/// Every `<script` tag in `html` loads a file (has `src=`); none is inline.
fn no_inline_script(html: &str) -> bool {
    html.match_indices("<script").all(|(i, _)| html[i..].split('>').next().unwrap().contains(" src=\""))
}

fn assert_strict_csp(resp: &axum::http::Response<axum::body::Body>) {
    let csp = resp.headers().get(header::CONTENT_SECURITY_POLICY).expect("CSP").to_str().unwrap().to_string();
    assert!(csp.contains("script-src 'self'"), "{csp}");
    assert!(csp.contains("style-src 'self'"), "{csp}");
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(!csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"), "{csp}");
}

/// The sign-in and passkey pages run no inline script or style: the script
/// and stylesheet are files served by the hub (without a session), and the
/// page passes its values in data- attributes, HTML-escaped.
#[tokio::test]
async fn sign_in_pages_run_under_a_csp_without_inline_script() {
    let hub = TestHub::new(config());
    let resp = hub.send(get("/login?next=/ui/tasks%3Fx%3D1%22%3E%3Cb%3E", None, None)).await;
    assert_eq!(resp.status(), 200);
    assert_strict_csp(&resp);
    let html = text_body(resp).await;
    assert!(no_inline_script(&html), "{html}");
    assert!(!html.contains("<style"), "{html}");
    assert!(html.contains("<script src=\"/login/assets/login.js\" defer></script>"), "{html}");
    assert!(html.contains("data-next=\"/ui/tasks?x=1&quot;&gt;&lt;b&gt;\""), "{html}");

    let cookie = hub.sign_in("operator").await;
    let resp = hub.send(get("/login/passkeys", Some(&cookie), None)).await;
    assert_eq!(resp.status(), 200);
    assert_strict_csp(&resp);
    let html = text_body(resp).await;
    assert!(no_inline_script(&html), "{html}");
    let csrf = hub.csrf(&cookie).await;
    assert!(html.contains(&format!("data-csrf=\"{csrf}\"")), "{html}");

    for (path, mime, needle) in [
        ("/login/assets/login.js", "text/javascript", "navigator.credentials.get"),
        ("/login/assets/page.css", "text/css", ".card"),
    ] {
        let resp = hub.send(get(path, None, None)).await;
        assert_eq!(resp.status(), 200, "{path}");
        assert!(resp.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with(mime), "{path}");
        assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert!(text_body(resp).await.contains(needle), "{path}");
    }
}

/// The cached copy lapses after its TTL: a key deleted outside the hub
/// stops decrypting cookies then. A sign-in never encrypts with a cached
/// copy the table no longer holds.
#[tokio::test]
async fn the_cached_cookie_key_lapses_and_sign_in_uses_the_stored_key() {
    use std::sync::Arc;
    use std::time::Duration;
    let hub = TestHub::new(config());
    let mut state = hub.state.clone();
    state.cookie_key = Arc::new(ua_server::login::CookieKeyCache::with_ttl(Duration::from_millis(200)));
    let app = ua_server::router(state, tokio_util::sync::CancellationToken::new());
    let send = |req| {
        let app = app.clone();
        async move { tower::ServiceExt::oneshot(app, req).await.unwrap() }
    };
    let cookie = hub.sign_in("operator").await;
    assert_eq!(send(get("/api/session", Some(&cookie), None)).await.status(), 200);
    let delete_key = || {
        hub.state
            .hub
            .db()
            .write(|tx| {
                tx.execute("DELETE FROM ui_keys", [])?;
                Ok(())
            })
            .unwrap()
    };
    delete_key();
    // Within the TTL the cached copy still reads the cookie.
    assert_eq!(json_body(send(get("/api/session", Some(&cookie), None)).await).await["auth"], "cookie");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // After it, the table is read again: a new key, the old cookie is gone.
    assert_ne!(json_body(send(get("/api/session", Some(&cookie), None)).await).await["auth"], "cookie");

    // A sign-in right after the row is deleted again (the cache still holds
    // the previous key) encrypts with the key the table holds now, so the
    // new cookie keeps working once the cache lapses.
    let url = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
    let token = query_param(&url, "token").unwrap();
    delete_key();
    let resp = send(form("/login/link", &[("token", &token)], None)).await;
    let fresh = session_cookie(&resp).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(json_body(send(get("/api/session", Some(&fresh), None)).await).await["auth"], "cookie");
}

// ---------------------------------------------------------------- memberships (slice M2)

const ORG_B: &str = "org-login-b";
const PERSON_A: &str = "0190a5b2-0000-7000-8000-0000000f0001";
/// A membership added before any session these tests open.
const AT: &str = "2026-01-01T00:00:00+00:00";

fn exec(hub: &TestHub, sql: &str) {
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

fn one<T: rusqlite::types::FromSql + Send + 'static>(hub: &TestHub, sql: &str) -> T {
    let sql = sql.to_string();
    hub.state.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
}

/// The user the bootstrap created for the configured `operator`.
fn operator_id(hub: &TestHub) -> String {
    one(hub, "SELECT user_id FROM org_bootstrap")
}

fn add_org(hub: &TestHub, id: &str) {
    exec(
        hub,
        &format!(
            "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
             VALUES ('{id}', '{id}', 'Org', '[\"reviewer\"]', '{AT}')"
        ),
    );
}

/// A membership written by SQL: administering memberships is M3.
fn add_member(hub: &TestHub, org: &str, user: &str, name: &str, role: &str) {
    exec(
        hub,
        &format!(
            "INSERT INTO users (id, created_at) SELECT '{user}', '{AT}' \
             WHERE NOT EXISTS (SELECT 1 FROM users WHERE id = '{user}'); \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('{org}', '{user}', '{name}', '{role}', 'operator', '{AT}')"
        ),
    );
}

async fn session_json(hub: &TestHub, cookie: &str) -> (u16, Option<serde_json::Value>) {
    let resp = hub.send(get("/api/session", Some(cookie), None)).await;
    let status = resp.status().as_u16();
    (status, (status == 200).then_some(json_body(resp).await))
}

async fn switch(
    hub: &TestHub,
    cookie: &str,
    csrf: &str,
    org: &str,
) -> axum::http::Response<axum::body::Body> {
    hub.send(form("/login/switch", &[("org", org), ("csrf", csrf)], Some(cookie))).await
}

/// A login link names the hub owner's user; consuming it opens a session
/// bound to that user and its default-organization membership.
#[tokio::test]
async fn a_login_link_signs_in_the_hub_owners_membership_by_its_user_id() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let id = operator_id(&hub);
    assert_eq!(one::<String>(&hub, "SELECT user_id FROM login_links"), id);
    assert_eq!(
        one::<i64>(
            &hub,
            &format!(
                "SELECT COUNT(*) FROM ui_sessions WHERE org_id = 'default' AND user_id = '{id}' \
                 AND label = 'operator' AND revoked_at IS NULL"
            )
        ),
        1
    );
    let (status, v) = session_json(&hub, &cookie).await;
    assert_eq!(status, 200);
    let v = v.unwrap();
    assert_eq!(
        (v["identity"].as_str(), v["kind"].as_str(), v["org_id"].as_str()),
        (Some("operator"), Some("human"), Some("default"))
    );
    assert_eq!(
        v["memberships"],
        json!([{ "org_id": "default", "identity": "operator", "role": "org_owner" }])
    );

    // A configured label that is not a hub owner's membership gets no link,
    // and a link minted before M2 (no user) is consumed and refused.
    assert!(ua_server::login::create_login_link(&hub.state.hub, "nobody", "test").is_err());
    let legacy = "ual_minted-before-m2";
    exec(
        &hub,
        &format!(
            "INSERT INTO login_links (token_hash, label, created_by, created_at, expires_at) \
             VALUES ('{}', 'operator', 'cli', '{AT}', '2999-01-01T00:00:00+00:00')",
            ua_tools::families::tokens::digest(legacy)
        ),
    );
    let resp = hub.send(form("/login/link", &[("token", legacy)], None)).await;
    assert_eq!(resp.status(), 400);
    assert!(set_cookie_header(&resp).is_none());
}

/// Every request re-validates the membership: removing or renaming it ends
/// the session at once, with the answer a missing session gets, and adding
/// the same name back later does not revive it.
#[tokio::test]
async fn a_removed_or_renamed_membership_ends_the_session() {
    let hub = TestHub::new(config());
    let renamed = hub.sign_in("operator").await;
    assert_eq!(hub.send(get("/api/whoami", Some(&renamed), None)).await.status(), 200);
    let id = operator_id(&hub);
    exec(&hub, &format!("UPDATE org_memberships SET name = 'chief' WHERE user_id = '{id}'"));
    assert_eq!(hub.send(get("/api/whoami", Some(&renamed), None)).await.status(), 401);
    let page = hub.send(get("/ui/work", Some(&renamed), None)).await;
    assert!(page.status().is_redirection());
    assert!(location(&page).starts_with("/login?next="));

    // The hub owner signs in again under the new name; then the membership
    // is removed, and added back under the same name after the session
    // opened.
    let removed = hub.sign_in("chief").await;
    assert_eq!(hub.send(get("/api/whoami", Some(&removed), None)).await.status(), 200);
    exec(&hub, &format!("DELETE FROM org_memberships WHERE user_id = '{id}'"));
    assert_eq!(hub.send(get("/api/whoami", Some(&removed), None)).await.status(), 401);
    exec(
        &hub,
        &format!(
            "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('default', '{id}', 'chief', 'org_owner', 'operator', '2999-01-01T00:00:00+00:00')"
        ),
    );
    assert_eq!(hub.send(get("/api/whoami", Some(&removed), None)).await.status(), 401);
}

/// Switching organization chooses the person's membership there by user
/// id and replaces the session: the old cookie stops working, and the new
/// session has its own id and CSRF token.
#[tokio::test]
async fn switching_organization_rotates_the_session_id_and_the_csrf_token() {
    let hub = TestHub::new(config());
    let first = hub.sign_in("operator").await;
    let id = operator_id(&hub);
    add_org(&hub, ORG_B);
    add_member(&hub, ORG_B, &id, "builder-1", "org_owner");
    let csrf = hub.csrf(&first).await;

    assert_eq!(hub.send(form("/login/switch", &[("org", ORG_B)], Some(&first))).await.status(), 403);
    let resp = switch(&hub, &first, &csrf, ORG_B).await;
    assert_eq!(resp.status(), 200);
    let second = session_cookie(&resp).expect("a new session cookie");
    assert_ne!(second, first);
    let v = json_body(resp).await;
    assert_eq!((v["org_id"].as_str(), v["identity"].as_str()), (Some(ORG_B), Some("builder-1")));

    assert_eq!(session_json(&hub, &first).await.0, 401, "the old session is revoked");
    let (status, v) = session_json(&hub, &second).await;
    assert_eq!(status, 200);
    let v = v.unwrap();
    assert_eq!((v["org_id"].as_str(), v["identity"].as_str()), (Some(ORG_B), Some("builder-1")));
    let csrf_b = v["csrf_token"].as_str().unwrap().to_string();
    assert_ne!(csrf_b, csrf);
    assert_eq!(
        one::<i64>(
            &hub,
            &format!("SELECT COUNT(*) FROM ui_sessions WHERE org_id = '{ORG_B}' AND user_id = '{id}'")
        ),
        1
    );
    // And back: the default membership, under its own name, again rotated.
    let resp = switch(&hub, &second, &csrf_b, "default").await;
    assert_eq!(resp.status(), 200);
    let third = session_cookie(&resp).unwrap();
    assert_eq!(session_json(&hub, &second).await.0, 401);
    assert_eq!(session_json(&hub, &third).await.1.unwrap()["identity"], "operator");
}

/// A switch to an organization the person holds no signing-in membership in
/// answers exactly as one that does not exist, and leaves the session as it
/// was. Every role signs in since slice M2c, so the membership that does not
/// is a `member` of a suspended organization (only its owners and auditors
/// sign in, to read).
#[tokio::test]
async fn a_refused_switch_never_says_whether_the_organization_exists() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let id = operator_id(&hub);
    add_org(&hub, ORG_B);
    add_org(&hub, "org-login-c");
    add_member(&hub, "org-login-c", &id, "member-1", "member");
    exec(&hub, "UPDATE orgs SET status = 'suspended' WHERE id = 'org-login-c'");
    let csrf = hub.csrf(&cookie).await;
    let mut answers = Vec::new();
    for org in [ORG_B, "org-login-c", "org-login-nowhere"] {
        let resp = switch(&hub, &cookie, &csrf, org).await;
        assert!(set_cookie_header(&resp).is_none(), "{org}");
        answers.push((resp.status(), json_body(resp).await));
    }
    assert_eq!(answers[0].0, 404);
    assert!(answers.windows(2).all(|w| w[0] == w[1]), "{answers:?}");
    assert_eq!(session_json(&hub, &cookie).await.0, 200, "the session is unchanged");
}

/// §10 row 13: a person `builder-1` in B, an agent `builder-1` and a person
/// `builder-1` in A (the default organization). B's person signs in as
/// itself only: a human of B under its own user id, never A's agent (a
/// bearer of A's token) nor A's person; A's person is no hub owner and gets
/// no link; and a passkey sign-in for the name answers as for a name held
/// nowhere.
#[tokio::test]
async fn a_person_builder_1_in_b_never_authenticates_as_as_agent_or_person() {
    use secrecy::SecretString;
    let mut cfg = config();
    cfg.agent_tokens = Some(SecretString::from("builder-1:builder-a-token-0001".to_string()));
    let hub = TestHub::new(cfg);
    let cookie = hub.sign_in("operator").await;
    let id = operator_id(&hub);
    add_member(&hub, "default", PERSON_A, "builder-1", "org_admin");
    add_org(&hub, ORG_B);
    add_member(&hub, ORG_B, &id, "builder-1", "org_owner");
    let csrf = hub.csrf(&cookie).await;
    let resp = switch(&hub, &cookie, &csrf, ORG_B).await;
    let b = session_cookie(&resp).unwrap();

    let who = json_body(hub.send(get("/api/whoami", Some(&b), None)).await).await;
    assert_eq!((who["identity"].as_str(), who["kind"].as_str()), (Some("builder-1"), Some("human")));
    assert_eq!(who["profile"], "reviewer", "never a profile configured for A's name");
    let agent = json_body(hub.send(get("/api/whoami", None, Some("builder-a-token-0001"))).await).await;
    assert_eq!(agent["kind"], "agent");
    let (_, s) = session_json(&hub, &b).await;
    let s = s.unwrap();
    assert_eq!(s["org_id"], ORG_B);
    assert_eq!(
        one::<String>(
            &hub,
            &format!("SELECT user_id FROM ui_sessions WHERE org_id = '{ORG_B}' AND revoked_at IS NULL")
        ),
        id,
        "B's session is the operator's own user, not A's person"
    );
    assert!(!s.to_string().contains(PERSON_A));

    // A's person `builder-1` is no hub owner: no link. A passkey start for
    // the name gives the answer a name held nowhere gets.
    assert!(ua_server::login::create_login_link(&hub.state.hub, "builder-1", "test").is_err());
    let named = hub.send(post_json("/login/passkey/start", &json!({ "label": "builder-1" }), &[])).await;
    let nowhere =
        hub.send(post_json("/login/passkey/start", &json!({ "label": "nobody-anywhere" }), &[])).await;
    assert_eq!(
        (named.status(), nowhere.status()),
        (axum::http::StatusCode::BAD_REQUEST, axum::http::StatusCode::BAD_REQUEST)
    );
    assert_eq!(json_body(named).await, json_body(nowhere).await);
}

// ------------------------------------------- hub authority by id, generations (CTO hold on #233)

/// A configuration with two hub owners, `operator` and `second-owner`.
fn two_owners() -> ua_core::Config {
    let mut cfg = config();
    cfg.human_identities = vec!["operator".into(), "second-owner".into()];
    cfg
}

/// `POST /api/tools/<tool>` on a cookie session, with its CSRF token.
async fn cookie_call(
    hub: &TestHub,
    cookie: &str,
    tool: &str,
    args: serde_json::Value,
) -> (u16, serde_json::Value) {
    let csrf = hub.csrf(cookie).await;
    let resp = hub
        .send(post_json(&format!("/api/tools/{tool}"), &args, &[("cookie", cookie), ("x-csrf-token", &csrf)]))
        .await;
    let status = resp.status().as_u16();
    (status, json_body(resp).await)
}

/// The OAuth consent answer (`POST /oauth/authorize`) for a cookie session:
/// the status and the page text. The request id is unknown, so a hub owner
/// gets past the hub-owner check and is refused later; anyone else is
/// refused at it.
async fn consent(hub: &TestHub, cookie: &str) -> (u16, String) {
    let csrf = hub.csrf(cookie).await;
    let resp = hub
        .send(form(
            "/oauth/authorize",
            &[("request_id", "uaq_unknown"), ("csrf", &csrf), ("decision", "approve")],
            Some(cookie),
        ))
        .await;
    let status = resp.status().as_u16();
    (status, text_body(resp).await)
}

const HUB_OWNER_ONLY: &str = "only a hub owner may authorize an OAuth client";

/// CTO acceptance 1 and 2: a hub owner removed from `human_identities`
/// keeps the membership and its sessions, which now act as a member: every
/// hub (human) authority is refused by the user's id, whatever the name
/// (issuing an agent token, OAuth consent), while the membership's tenant
/// access (the session, reads of its organization) still works. The other
/// hub owner keeps its authority (control), and listing the removed owner
/// again (by label or by id) restores it to the same session.
#[tokio::test]
async fn a_removed_hub_owner_keeps_the_membership_but_no_hub_authority_by_id() {
    let hub = TestHub::new(two_owners());
    let removed = hub.sign_in("operator").await;
    let control = hub.sign_in("second-owner").await;
    let id = operator_id_of(&hub, "operator");
    assert_eq!(session_json(&hub, &removed).await.1.unwrap()["kind"], "human");

    // The operator edits the configuration and restarts the hub.
    let mut cfg = two_owners();
    cfg.human_identities = vec!["second-owner".into()];
    let hub = hub.restarted(cfg);

    // Hub authority is refused by id: issuing an agent token (human only,
    // and inside the reviewer profile, so only the kind refuses it) and
    // OAuth consent.
    let token = json!({ "agent_label": "builder-9", "value": "builder-9-token-not-real-0123456789" });
    let (status, v) = cookie_call(&hub, &removed, "agent_token_issue", token.clone()).await;
    assert_ne!(status, 200, "{v}");
    assert_eq!(v["reason_code"], "human_only", "{v}");
    let (status, page) = consent(&hub, &removed).await;
    assert_eq!(status, 403);
    assert!(page.contains(HUB_OWNER_ONLY), "{page}");
    assert_eq!(one::<i64>(&hub, "SELECT COUNT(*) FROM agent_tokens WHERE agent_label = 'builder-9'"), 0);

    // The membership row is still there and active, and its session holds.
    assert_eq!(
        one::<i64>(
            &hub,
            &format!(
                "SELECT COUNT(*) FROM org_memberships WHERE org_id = 'default' AND user_id = '{id}' \
                 AND name = 'operator' AND role = 'org_owner'"
            )
        ),
        1
    );
    let (status, v) = session_json(&hub, &removed).await;
    assert_eq!(status, 200, "the membership still signs in");
    let v = v.unwrap();
    assert_eq!(
        (v["identity"].as_str(), v["kind"].as_str(), v["hub_owner"].as_bool(), v["org_id"].as_str()),
        (Some("operator"), Some("person"), Some(false), Some("default"))
    );
    // Removed hub owner loses `human` kind and does not keep its configured
    // `profiles` entry (`operator`); its session resolves from its `org_owner`
    // membership in `default` (`coordinator`), yet hub authority (`agent_token_issue`,
    // OAuth consent) is still refused by identity (`human_only`, 403).
    let who = json_body(hub.send(get("/api/whoami", Some(&removed), None)).await).await;
    assert_eq!((who["kind"].as_str(), who["profile"].as_str()), (Some("person"), Some("coordinator")));

    // Tenant access: reads of its own organization still work.
    let (status, v) = cookie_call(&hub, &removed, "task_list", json!({})).await;
    assert_eq!(status, 200, "{v}");
    let page = hub.send(get("/ui/app", Some(&removed), None)).await;
    assert_eq!(page.status(), 200);
    let board = hub.send(get("/api/board", Some(&removed), None)).await;
    assert_eq!(board.status(), 200);

    // Control: the hub owner still listed keeps its hub authority.
    let v = session_json(&hub, &control).await.1.unwrap();
    assert_eq!((v["kind"].as_str(), v["hub_owner"].as_bool()), (Some("human"), Some(true)));
    let (status, v) = cookie_call(&hub, &control, "agent_token_issue", token).await;
    assert_eq!(status, 200, "{v}");
    let (_, page) = consent(&hub, &control).await;
    assert!(!page.contains(HUB_OWNER_ONLY), "{page}");

    // Recovery: listing the removed owner again, by its user id this time,
    // restores the authority to the same session; no new sign-in needed.
    let mut cfg = two_owners();
    cfg.human_identities = vec!["second-owner".into(), id.clone()];
    let hub = hub.restarted(cfg);
    let v = session_json(&hub, &removed).await.1.unwrap();
    assert_eq!((v["kind"].as_str(), v["hub_owner"].as_bool()), (Some("human"), Some(true)));
}

/// Slice M2c: an auditor's session reaches no write through any adapter a
/// cookie session can use. Every one of them runs the registry, whose
/// membership gate answers `role_read_only` before the tool, its profile
/// check or its approval gate: the tool endpoint, the compat task create and
/// update, the approval request (which runs the requested tool's checks
/// first) and the Control Center form. `/mcp` refuses the cookie outright
/// (`cookie_is_never_accepted_on_mcp`). Reads still work, so the refusals
/// are the role's, not a dead session's.
#[tokio::test]
async fn an_auditor_session_writes_through_no_adapter() {
    let hub = TestHub::new(two_owners());
    let auditor = hub.sign_in("operator").await;
    let control = hub.sign_in("second-owner").await;
    let id = operator_id_of(&hub, "operator");
    let mut cfg = two_owners();
    cfg.human_identities = vec!["second-owner".into()];
    let hub = hub.restarted(cfg);
    let (status, v) = cookie_call(&hub, &control, "task_add", json!({ "title": "existing" })).await;
    assert_eq!(status, 200, "{v}");
    let task = v["id"].as_i64().unwrap();
    exec(&hub, &format!("UPDATE org_memberships SET role = 'auditor' WHERE user_id = '{id}'"));
    let counts = |hub: &TestHub| {
        (
            one::<i64>(hub, "SELECT COUNT(*) FROM tasks"),
            one::<i64>(hub, "SELECT COUNT(*) FROM approvals"),
            one::<String>(hub, &format!("SELECT title FROM tasks WHERE id = {task}")),
        )
    };
    let before = counts(&hub);

    let (status, v) = cookie_call(&hub, &auditor, "task_list", json!({})).await;
    assert_eq!(status, 200, "an auditor reads: {v}");

    // The tool endpoint.
    let (status, v) = cookie_call(&hub, &auditor, "task_add", json!({ "title": "by auditor" })).await;
    assert_ne!(status, 200, "{v}");
    assert_eq!(v["reason_code"], "role_read_only", "{v}");

    // The compat API: create, update, and an approval request for a write.
    let csrf = hub.csrf(&auditor).await;
    let headers = [("cookie", auditor.as_str()), ("x-csrf-token", csrf.as_str())];
    for (path, body) in [
        ("/api/tasks", json!({ "title": "by auditor" })),
        ("/api/action/task", json!({ "id": task, "title": "renamed by auditor" })),
        ("/api/approvals/request", json!({ "tool": "task_add", "payload": { "title": "by auditor" } })),
    ] {
        let resp = hub.send(post_json(path, &body, &headers)).await;
        let status = resp.status();
        let text = text_body(resp).await;
        assert!(!status.is_success(), "{path}: {status} {text}");
        assert!(text.contains("role_read_only") || text.contains("auditor reads only"), "{path}: {text}");
    }

    // Classic KG form writes are retired (404 even with a valid `/ui` CSRF
    // token), and the React replacement's tool endpoint refuses the auditor
    // with `role_read_only`.
    let retired = hub
        .send(form(
            "/ui/kg/review/ontology/publish",
            &[("kind", "class"), ("name", "AuditorClass"), ("_csrf", &csrf)],
            Some(&auditor),
        ))
        .await;
    assert_eq!(retired.status(), axum::http::StatusCode::NOT_FOUND, "{}", retired.status());

    let (status, v) = cookie_call(
        &hub,
        &auditor,
        "kg_ontology_publish",
        json!({ "kind": "class", "name": "AuditorClass" }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["reason_code"], "role_read_only", "{v}");

    assert_eq!(counts(&hub), before, "nothing was written");
}

#[tokio::test]
async fn a_member_session_resolves_by_user_id_when_an_agent_has_the_same_name() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let user = operator_id(&hub);
    add_org(&hub, ORG_B);
    add_member(&hub, ORG_B, &user, "builder-1", "member");
    exec(
        &hub,
        &format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id)
             VALUES ('{ORG_B}', 'builder-1', '{AT}', '{AT}', '0190a5b2-0000-7000-8000-0000000f00a1')"
        ),
    );
    let resp = switch(&hub, &cookie, &hub.csrf(&cookie).await, ORG_B).await;
    assert_eq!(resp.status(), 200);
    let member_cookie = session_cookie(&resp).unwrap();
    let (status, session) = session_json(&hub, &member_cookie).await;
    assert_eq!(status, 200);
    assert_eq!(session.unwrap()["identity"], "builder-1");
}

/// The user the bootstrap created for configured `label`.
fn operator_id_of(hub: &TestHub, label: &str) -> String {
    one(hub, &format!("SELECT user_id FROM org_bootstrap WHERE label = '{label}'"))
}

/// Make the session look opened after every change these tests make, the
/// worst case for a timestamp comparison (a change in the same second as
/// the login): only the membership's generation can end it now.
fn backdate_changes(hub: &TestHub) {
    exec(hub, "UPDATE ui_sessions SET created_at = '2999-01-01T00:00:00+00:00'");
}

/// CTO acceptance 3: a rename and a rename back in one transaction (the same
/// second) ends the session, the row is revoked, and it stays ended.
#[tokio::test]
async fn a_rename_and_rename_back_in_the_same_second_ends_the_session() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let id = operator_id(&hub);
    backdate_changes(&hub);
    assert_eq!(session_json(&hub, &cookie).await.0, 200);
    exec(
        &hub,
        &format!(
            "UPDATE org_memberships SET name = 'chief' WHERE user_id = '{id}'; \
             UPDATE org_memberships SET name = 'operator' WHERE user_id = '{id}';"
        ),
    );
    assert_eq!(session_json(&hub, &cookie).await.0, 401);
    assert_eq!(hub.send(get("/api/whoami", Some(&cookie), None)).await.status(), 401);
    assert_eq!(
        one::<i64>(&hub, "SELECT COUNT(*) FROM ui_sessions WHERE revoked_at IS NULL"),
        0,
        "the ended session is revoked"
    );
    // A new sign-in under the same name works, at the new generation.
    let again = hub.sign_in("operator").await;
    assert_eq!(session_json(&hub, &again).await.0, 200);
    assert_eq!(session_json(&hub, &cookie).await.0, 401);
}

/// CTO acceptance 3: a removal and a re-add under the same name, role and
/// `added_at`, in one transaction, ends the session.
#[tokio::test]
async fn a_remove_and_re_add_in_the_same_second_ends_the_session() {
    let hub = TestHub::new(config());
    let cookie = hub.sign_in("operator").await;
    let id = operator_id(&hub);
    backdate_changes(&hub);
    exec(
        &hub,
        &format!(
            "DELETE FROM org_memberships WHERE user_id = '{id}'; \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('default', '{id}', 'operator', 'org_owner', 'bootstrap', '{AT}');"
        ),
    );
    assert_eq!(session_json(&hub, &cookie).await.0, 401);
    assert_eq!(one::<i64>(&hub, "SELECT COUNT(*) FROM ui_sessions WHERE revoked_at IS NULL"), 0);
}

/// CTO acceptance 3: a revoked session id never becomes valid again, whether
/// it was ended by logout, by a switch, or by a membership change, through
/// any later membership change.
#[tokio::test]
async fn a_revoked_session_id_never_becomes_valid_again() {
    let hub = TestHub::new(config());
    ua_tools::people::bootstrap(&hub.state.hub).unwrap();
    let id = operator_id(&hub);
    add_org(&hub, ORG_B);
    add_member(&hub, ORG_B, &id, "builder-1", "org_owner");

    let logged_out = hub.sign_in("operator").await;
    let csrf = hub.csrf(&logged_out).await;
    let out = hub.send(form("/logout", &[("csrf", &csrf)], Some(&logged_out))).await;
    assert!(out.status().is_redirection());

    let switched = hub.sign_in("operator").await;
    let csrf = hub.csrf(&switched).await;
    assert_eq!(switch(&hub, &switched, &csrf, ORG_B).await.status(), 200);

    let renamed = hub.sign_in("operator").await;
    exec(
        &hub,
        &format!("UPDATE org_memberships SET name = 'chief' WHERE org_id = 'default' AND user_id = '{id}'"),
    );
    assert_eq!(session_json(&hub, &renamed).await.0, 401);

    let dead = [&logged_out, &switched, &renamed];
    let changes = [
        format!("UPDATE org_memberships SET name = 'operator' WHERE org_id = 'default' AND user_id = '{id}'"),
        format!(
            "DELETE FROM org_memberships WHERE org_id = 'default' AND user_id = '{id}'; \
             INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
             VALUES ('default', '{id}', 'operator', 'org_owner', 'bootstrap', '{AT}');"
        ),
        "UPDATE ui_sessions SET created_at = '2999-01-01T00:00:00+00:00'".to_string(),
    ];
    for change in &changes {
        exec(&hub, change);
        for cookie in dead {
            assert_eq!(session_json(&hub, cookie).await.0, 401, "after {change}");
        }
    }
    assert_eq!(
        one::<i64>(&hub, "SELECT COUNT(*) FROM ui_sessions WHERE revoked_at IS NULL AND org_id = 'default'"),
        0
    );
}

/// CTO acceptance 4 (the supported revocation): `ua login-revoke` ends
/// every session of the person in every organization, burns unused login
/// links and pending ceremonies and, with `--passkeys`, the passkeys, by
/// user id, with one ledger event; the membership stays. A hub owner then
/// recovers with a new login link.
#[tokio::test]
async fn revoking_a_persons_credentials_ends_every_session_by_user_id() {
    let hub = TestHub::new(config());
    let first = hub.sign_in("operator").await;
    let id = operator_id(&hub);
    add_org(&hub, ORG_B);
    add_member(&hub, ORG_B, &id, "builder-1", "org_owner");
    let second = hub.sign_in("operator").await;
    let csrf = hub.csrf(&second).await;
    let in_b = session_cookie(&switch(&hub, &second, &csrf, ORG_B).await).unwrap();
    let unused = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
    exec(
        &hub,
        &format!(
            "INSERT INTO passkeys (cred_id, label, name, passkey, created_at, user_id) \
             VALUES ('cred-not-real', 'operator', 'key', '{{}}', '{AT}', '{id}')"
        ),
    );

    assert!(ua_server::login::revoke_person(&hub.state.hub, "nobody-here", false, false, "test").is_err());
    let (user, r) = ua_server::login::revoke_person(&hub.state.hub, "operator", true, false, "test").unwrap();
    assert_eq!(user, id);
    assert_eq!((r.sessions, r.login_links, r.passkeys), (2, 1, 1), "{r:?}");
    for cookie in [&first, &in_b] {
        assert_eq!(session_json(&hub, cookie).await.0, 401);
    }
    let token = query_param(&unused, "token").unwrap();
    assert_eq!(hub.send(form("/login/link", &[("token", &token)], None)).await.status(), 400);
    assert_eq!(one::<i64>(&hub, &format!("SELECT COUNT(*) FROM passkeys WHERE user_id = '{id}'")), 0);
    assert_eq!(
        one::<i64>(&hub, &format!("SELECT COUNT(*) FROM org_memberships WHERE user_id = '{id}'")),
        2,
        "the memberships stay"
    );
    let event: String =
        one(&hub, "SELECT payload FROM event_log WHERE channel = 'agent.ui.credentials_revoked'");
    assert!(event.contains(&id), "{event}");
    // By id works the same, and a second run finds nothing left.
    let (_, again) = ua_server::login::revoke_person(&hub.state.hub, &id, true, false, "test").unwrap();
    assert_eq!(again, Default::default());

    // Recovery: the hub owner gets a new login link and signs in again.
    let back = hub.sign_in("operator").await;
    assert_eq!(session_json(&hub, &back).await.1.unwrap()["kind"], "human");
}

// ------------------------------------------- revocation against issuance (CTO hold)
//
// Every credential-issuing path validates its source, then writes the
// credential in a write transaction that re-checks that source. These tests
// run the two steps apart with a revocation committed between them (the
// interleaving a concurrent `ua login-revoke` can produce), with no threads
// and no sleeps: the commit must be refused and nothing live may remain. The
// converse runs the same steps without the revocation and must issue.

use ua_server::login::{Fenced, UiSession};

/// The validate step of a session-sourced path: the request's session, as
/// the handler reads it before its write transaction.
async fn validated(hub: &TestHub, cookie: &str) -> UiSession {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    ua_server::login::session_from_headers(&hub.state, &headers).await.expect("a live session")
}

/// `ua login-revoke operator [--passkeys]`, committed between the steps.
fn revoke(hub: &TestHub, passkeys: bool) {
    ua_server::login::revoke_person(&hub.state.hub, "operator", passkeys, false, "test").unwrap();
}

fn live_sessions(hub: &TestHub, user: &str) -> i64 {
    one(
        hub,
        &format!(
            "SELECT COUNT(*) FROM ui_sessions WHERE user_id = '{user}' AND revoked_at IS NULL \
             AND expires_at > '2026-01-01'"
        ),
    )
}

fn count(hub: &TestHub, table: &str) -> i64 {
    one(hub, &format!("SELECT COUNT(*) FROM {table}"))
}

#[tokio::test]
async fn a_switch_validated_before_a_revocation_is_refused_at_commit() {
    let hub = TestHub::new(config());
    ua_tools::people::bootstrap(&hub.state.hub).unwrap();
    let id = operator_id(&hub);
    add_org(&hub, ORG_B);
    add_member(&hub, ORG_B, &id, "builder-1", "org_owner");
    let cfg = hub.state.hub.cfg();
    let db = hub.state.hub.db();

    let cookie = hub.sign_in("operator").await;
    let sess = validated(&hub, &cookie).await;
    revoke(&hub, false);
    let r = db.write(|tx| ua_server::login::commit_switch(tx, cfg, &sess, ORG_B, None)).unwrap();
    assert!(matches!(r, Fenced::SourceGone), "{r:?}");
    assert_eq!(live_sessions(&hub, &id), 0, "no session survives the revocation");

    // Converse: no revocation between the steps, and the switch goes ahead.
    let cookie = hub.sign_in("operator").await;
    let sess = validated(&hub, &cookie).await;
    let r = db.write(|tx| ua_server::login::commit_switch(tx, cfg, &sess, ORG_B, None)).unwrap();
    let Fenced::Issued(Some((_, m))) = r else { panic!("the switch was refused: {r:?}") };
    assert_eq!(m.org_id, ORG_B);
    assert_eq!(live_sessions(&hub, &id), 1, "the old session is revoked and the new one is live");
    assert_eq!(session_json(&hub, &cookie).await.0, 401);
}

#[tokio::test]
async fn a_passkey_registration_validated_before_a_revocation_is_refused_at_commit() {
    let hub = TestHub::new(config());
    ua_tools::people::bootstrap(&hub.state.hub).unwrap();
    let id = operator_id(&hub);
    let cfg = hub.state.hub.cfg();
    let db = hub.state.hub.db();
    let key = |cred: &'static str| ua_server::login::NewPasskey {
        cred_id: cred,
        passkey: "{}",
        name: Some("laptop"),
    };

    let cookie = hub.sign_in("operator").await;
    let sess = validated(&hub, &cookie).await;
    revoke(&hub, true);
    let r = db
        .write(|tx| ua_server::login::commit_passkey_registration(tx, cfg, &sess, &key("cred-race")))
        .unwrap();
    assert_eq!(r, Fenced::SourceGone);
    assert_eq!(count(&hub, "passkeys"), 0, "no passkey survives `--passkeys`");
    assert_eq!(live_sessions(&hub, &id), 0);

    // Converse: the passkey is registered to the session's user, and a
    // revocation that commits after it removes it.
    let cookie = hub.sign_in("operator").await;
    let sess = validated(&hub, &cookie).await;
    let r = db
        .write(|tx| ua_server::login::commit_passkey_registration(tx, cfg, &sess, &key("cred-ok")))
        .unwrap();
    assert_eq!(r, Fenced::Issued(()));
    assert_eq!(one::<String>(&hub, "SELECT user_id FROM passkeys WHERE cred_id = 'cred-ok'"), id);
    revoke(&hub, true);
    assert_eq!(count(&hub, "passkeys"), 0);
}

/// A sign-in ceremony and a passkey of the operator, as
/// `/login/passkey/start` and a registration leave them. The test stands in
/// for the verified assertion (no authenticator signs here): the commit step
/// is what a revocation must be serialized against.
fn ceremony_and_passkey(hub: &TestHub, id: &str, ceremony: &str, cred: &str) {
    exec(
        hub,
        &format!(
            "INSERT INTO webauthn_states (id_hash, kind, label, session_hash, state, expires_at, user_id) \
             VALUES ('{ceremony}', 'login', 'operator', NULL, '{{}}', '2999-01-01T00:00:00+00:00', '{id}'); \
             INSERT OR IGNORE INTO passkeys (cred_id, label, name, passkey, created_at, user_id) \
             VALUES ('{cred}', 'operator', 'key', '{{}}', '{AT}', '{id}');"
        ),
    );
}

fn passkey_login(
    hub: &TestHub,
    id: &str,
    ceremony: &str,
    cred: &str,
) -> Fenced<(String, ua_tools::people::Membership)> {
    let login = ua_server::login::PasskeyLogin {
        ceremony_hash: ceremony,
        org_id: ua_core::DEFAULT_ORG,
        user_id: id,
        cred_id: cred,
        passkey: None,
        user_agent: None,
    };
    let cfg = hub.state.hub.cfg();
    hub.state.hub.db().write(|tx| ua_server::login::commit_passkey_login(tx, cfg, &login)).unwrap()
}

#[tokio::test]
async fn a_passkey_login_verified_before_a_revocation_is_refused_at_commit() {
    let hub = TestHub::new(config());
    ua_tools::people::bootstrap(&hub.state.hub).unwrap();
    let id = operator_id(&hub);

    // The revocation deletes the ceremony between the assertion and the commit.
    ceremony_and_passkey(&hub, &id, "cer-revoked", "cred-1");
    revoke(&hub, false);
    assert!(matches!(passkey_login(&hub, &id, "cer-revoked", "cred-1"), Fenced::SourceGone));
    assert_eq!(live_sessions(&hub, &id), 0);

    // `--passkeys` (or any removal) deletes the passkey: the commit re-checks
    // it, and the ceremony is used up all the same.
    ceremony_and_passkey(&hub, &id, "cer-no-key", "cred-1");
    exec(&hub, "DELETE FROM passkeys");
    assert!(matches!(passkey_login(&hub, &id, "cer-no-key", "cred-1"), Fenced::SourceGone));
    assert_eq!(live_sessions(&hub, &id), 0);
    assert_eq!(count(&hub, "webauthn_states"), 0);

    // Converse: the ceremony is consumed and the session opened together,
    // once.
    ceremony_and_passkey(&hub, &id, "cer-ok", "cred-2");
    let Fenced::Issued((_, m)) = passkey_login(&hub, &id, "cer-ok", "cred-2") else {
        panic!("the passkey sign-in was refused")
    };
    assert_eq!((m.org_id.as_str(), m.name.as_str()), ("default", "operator"));
    assert_eq!(live_sessions(&hub, &id), 1);
    assert_eq!(count(&hub, "webauthn_states"), 0);
    assert!(
        one::<Option<String>>(&hub, "SELECT last_used_at FROM passkeys WHERE cred_id = 'cred-2'").is_some()
    );
    assert!(matches!(passkey_login(&hub, &id, "cer-ok", "cred-2"), Fenced::SourceGone), "single use");
    assert_eq!(live_sessions(&hub, &id), 1);
}

#[tokio::test]
async fn a_login_link_is_consumed_and_its_session_opened_in_one_transaction() {
    let hub = TestHub::new(config());
    let cfg = hub.state.hub.cfg();
    let db = hub.state.hub.db();
    let link = || {
        let url = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
        query_param(&url, "token").unwrap()
    };
    let token = link();
    let id = operator_id(&hub);

    // A revocation that commits before the consuming transaction expires the
    // link: nothing is issued.
    revoke(&hub, false);
    let r = db.write(|tx| ua_server::login::consume_login_link(tx, cfg, &token, None)).unwrap();
    assert!(matches!(r, Fenced::SourceGone));
    assert_eq!(live_sessions(&hub, &id), 0);

    // Converse: the link opens a session, and there is no point between the
    // consume and the session at which a revocation can commit, so one that
    // commits after the transaction ends that session.
    let token = link();
    let r = db.write(|tx| ua_server::login::consume_login_link(tx, cfg, &token, None)).unwrap();
    assert!(matches!(r, Fenced::Issued(_)), "{r:?}");
    assert_eq!(live_sessions(&hub, &id), 1);
    assert_eq!(
        one::<i64>(&hub, "SELECT COUNT(*) FROM login_links WHERE used_at IS NOT NULL"),
        1,
        "the second link"
    );
    revoke(&hub, false);
    assert_eq!(live_sessions(&hub, &id), 0);
}

#[tokio::test]
async fn an_oauth_consent_validated_before_a_revocation_is_refused_at_commit() {
    let hub = TestHub::new(config());
    let cfg = hub.state.hub.cfg();
    let db = hub.state.hub.db();
    let consent = |family: &'static str, code: &'static str| ua_server::oauth::Consent {
        family_id: family,
        code_hash: code,
        client_id: "client-race",
        client_name: "Race client",
        redirect_uri: "http://127.0.0.1/cb",
        code_challenge: "challenge",
        scope: "mcp",
        resource: "https://hub.example.com/mcp",
        identity: "remote-agent",
    };

    let cookie = hub.sign_in("operator").await;
    let id = operator_id(&hub);
    let sess = validated(&hub, &cookie).await;
    revoke(&hub, false);
    let r =
        db.write(|tx| ua_server::oauth::record_consent(tx, cfg, &sess, &consent("fam-1", "code-1"))).unwrap();
    assert_eq!(r, Fenced::SourceGone);
    assert_eq!((count(&hub, "oauth_grants"), count(&hub, "oauth_codes")), (0, 0), "no grant was issued");
    assert_eq!(live_sessions(&hub, &id), 0);

    // Converse: the grant and its code are written by the live session.
    let cookie = hub.sign_in("operator").await;
    let sess = validated(&hub, &cookie).await;
    let r =
        db.write(|tx| ua_server::oauth::record_consent(tx, cfg, &sess, &consent("fam-2", "code-2"))).unwrap();
    assert_eq!(r, Fenced::Issued(()));
    assert_eq!((count(&hub, "oauth_grants"), count(&hub, "oauth_codes")), (1, 1));
    assert_eq!(one::<String>(&hub, "SELECT approved_by FROM oauth_grants"), "operator");
}

/// Regression for #2909 (part 1): `ua login-revoke --oauth-grants` revokes
/// every live OAuth grant the person approved (its tokens and authorization
/// codes, via `revoke_family` in the same transaction), including grants
/// approved before a membership rename, while leaving other approvers' grants
/// untouched and leaving all grants live when `--oauth-grants` is false.
#[tokio::test]
async fn login_revoke_oauth_grants_ends_only_the_persons_grants_including_before_rename() {
    let mut cfg = config();
    cfg.human_identities = vec!["operator".into(), "other-owner".into()];
    let hub = TestHub::new(cfg);
    ua_tools::people::bootstrap(&hub.state.hub).unwrap();
    let op_id = operator_id(&hub);

    let seed_grant = |family: &str, approved_by: &str, created_at: &str| {
        exec(
            &hub,
            &format!(
                "INSERT INTO oauth_grants (org_id, family_id, client_id, client_name, subject, approved_by, \
                 grant_type, scope, resource, created_at) VALUES ('default', '{family}', 'c1', 'Client', \
                 'remote-agent', '{approved_by}', 'authorization_code', 'mcp', 'https://hub.example.com/mcp', \
                 '{created_at}');
                 INSERT INTO oauth_tokens (token_hash, kind, family_id, client_id, subject, scope, resource, \
                 status, issued_at, expires_at) VALUES ('{family}-acc', 'access', '{family}', 'c1', \
                 'remote-agent', 'mcp', 'https://hub.example.com/mcp', 'active', '{created_at}', \
                 '2999-01-01T00:00:00+00:00');
                 INSERT INTO oauth_tokens (token_hash, kind, family_id, client_id, subject, scope, resource, \
                 status, issued_at, expires_at) VALUES ('{family}-ref', 'refresh', '{family}', 'c1', \
                 'remote-agent', 'mcp', 'https://hub.example.com/mcp', 'active', '{created_at}', \
                 '2999-01-01T00:00:00+00:00');
                 INSERT INTO oauth_codes (code_hash, family_id, client_id, redirect_uri, code_challenge, \
                 scope, resource, subject, created_at, expires_at) VALUES ('{family}-code', '{family}', \
                 'c1', 'http://127.0.0.1/cb', 'ch', 'mcp', 'https://hub.example.com/mcp', 'remote-agent', \
                 '{created_at}', '2999-01-01T00:00:00+00:00');"
            ),
        );
    };

    let now = ua_core::time::now();
    // Grant approved by `operator` before rename, plus one by `other-owner`.
    seed_grant("fam-op-before", "operator", &now);
    seed_grant("fam-other", "other-owner", &now);

    // Rename `operator`'s membership and record a second grant under the new name.
    exec(
        &hub,
        &format!(
            "UPDATE org_memberships SET name = 'operator-renamed' WHERE org_id = 'default' AND user_id = '{op_id}'"
        ),
    );
    let after = "2099-01-01T00:00:00+00:00";
    seed_grant("fam-op-after", "operator-renamed", after);

    // Without `--oauth-grants`, all three grants stay live.
    let (_, without) = ua_server::login::revoke_person(&hub.state.hub, &op_id, false, false, "test").unwrap();
    assert_eq!((without.oauth_grants, without.oauth_tokens), (0, 0), "{without:?}");
    assert_eq!(one::<i64>(&hub, "SELECT COUNT(*) FROM oauth_grants WHERE revoked_at IS NULL"), 3);

    // With `--oauth-grants`, both of `operator`'s grants (before and after rename)
    // are revoked along with their tokens and codes; `other-owner`'s stays live.
    let (uid, with) = ua_server::login::revoke_person(&hub.state.hub, &op_id, false, true, "test").unwrap();
    assert_eq!(uid, op_id);
    assert_eq!((with.oauth_grants, with.oauth_tokens), (2, 4), "{with:?}");
    assert_eq!(
        one::<i64>(&hub, "SELECT COUNT(*) FROM oauth_grants WHERE revoked_at IS NULL"),
        1,
        "only other-owner's grant remains live"
    );
    assert_eq!(
        one::<String>(&hub, "SELECT family_id FROM oauth_grants WHERE revoked_at IS NULL"),
        "fam-other"
    );
    assert_eq!(
        one::<i64>(&hub, "SELECT COUNT(*) FROM oauth_grants WHERE revoked_reason = 'login_revoke'"),
        2
    );
    assert_eq!(
        one::<i64>(
            &hub,
            "SELECT COUNT(*) FROM oauth_tokens WHERE family_id = 'fam-other' AND status = 'active'"
        ),
        2
    );
    assert_eq!(
        one::<i64>(
            &hub,
            "SELECT COUNT(*) FROM oauth_tokens WHERE family_id != 'fam-other' AND status = 'revoked'"
        ),
        4
    );
    assert_eq!(
        one::<String>(&hub, "SELECT family_id FROM oauth_codes"),
        "fam-other",
        "codes for revoked grants are dropped"
    );
    let event: String = one(
        &hub,
        "SELECT payload FROM event_log WHERE channel = 'agent.ui.credentials_revoked' ORDER BY seq DESC LIMIT 1",
    );
    let ev_json: serde_json::Value = serde_json::from_str(&event).unwrap();
    assert_eq!(ev_json["oauth_grants"], 2, "{ev_json}");
    assert_eq!(ev_json["oauth_tokens"], 4, "{ev_json}");

    // Second run finds nothing left.
    let (_, again) = ua_server::login::revoke_person(&hub.state.hub, &op_id, false, true, "test").unwrap();
    assert_eq!((again.oauth_grants, again.oauth_tokens), (0, 0), "{again:?}");
}

/// Regression for #2909 (part 2): a cookie-authenticated `agent_token_issue`
/// or `agent_token_rotate` whose session was validated before `ua login-revoke`
/// committed is refused inside its committing write transaction, leaving zero
/// new tokens or events behind.
#[tokio::test]
async fn cookie_agent_token_issue_and_rotate_validated_before_a_revocation_are_refused_at_commit() {
    let hub = TestHub::new(config());
    let tok_a = "cookie-fenced-token-aaaaaaaaaaaaaaaaaaaa";
    let tok_b = "cookie-fenced-token-bbbbbbbbbbbbbbbbbbbb";
    let tok_c = "cookie-fenced-token-cccccccccccccccccccc";

    let fence_of = |s: &UiSession| s.fence();
    let caller_of = |s: &UiSession| {
        let id = ua_server::auth::AuthIdentity {
            label: s.label.clone(),
            kind: ua_core::ActorKind::Human,
            verified: true,
            grant: None,
            org_id: s.org_id.clone(),
            principal: Some((ua_core::PrincipalKind::User, s.user_id.clone())),
            hub_bearer: false,
            oauth_grant_id: None,
            oauth_client_id: None,
            transport: ua_server::uds::Transport::Tcp,
        };
        ua_server::auth::caller_for(&hub.state, &id, None, ua_core::identity::Transport::Http)
    };

    // 1. Issue race: validate cookie session, commit login-revoke, then attempt issue.
    let cookie = hub.sign_in("operator").await;
    let sess = validated(&hub, &cookie).await;
    revoke(&hub, false);
    let err = ua_tools::people::scope_ui_session(
        Some(fence_of(&sess)),
        hub.state.registry.call(
            &hub.state.hub,
            &caller_of(&sess),
            "agent_token_issue",
            serde_json::json!({ "agent_label": "builder-1", "value": tok_a }),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), "unauthenticated", "revoked session must fail closed at commit: {err:?}");
    assert_eq!(count(&hub, "agent_tokens"), 0, "no token may be minted after revocation");
    assert_eq!(one::<i64>(&hub, "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.token.issued'"), 0);

    // 2. Converse: live session succeeds.
    let cookie = hub.sign_in("operator").await;
    let sess = validated(&hub, &cookie).await;
    let issued = ua_tools::people::scope_ui_session(
        Some(fence_of(&sess)),
        hub.state.registry.call(
            &hub.state.hub,
            &caller_of(&sess),
            "agent_token_issue",
            serde_json::json!({ "agent_label": "builder-1", "value": tok_a }),
        ),
    )
    .await
    .unwrap();
    assert_eq!(issued["ok"], true, "{issued}");
    assert_eq!(count(&hub, "agent_tokens"), 1);

    // 3. Rotate race: revoke between validate and rotate -> refused, old token stays active.
    revoke(&hub, false);
    let err = ua_tools::people::scope_ui_session(
        Some(fence_of(&sess)),
        hub.state.registry.call(
            &hub.state.hub,
            &caller_of(&sess),
            "agent_token_rotate",
            serde_json::json!({ "agent_label": "builder-1", "new_value": tok_b }),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), "unauthenticated", "revoked session must fail closed on rotate: {err:?}");
    assert_eq!(count(&hub, "agent_tokens"), 1, "no replacement token may be written");
    assert_eq!(
        one::<String>(&hub, "SELECT status FROM agent_tokens WHERE agent_label = 'builder-1'"),
        "active",
        "existing token must not be marked rotated"
    );
    assert_eq!(one::<i64>(&hub, "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.token.rotated'"), 0);

    // 4. End-to-end HTTP cookie + CSRF call through auth middleware succeeds while live.
    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/tools/agent_token_rotate")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(
            serde_json::json!({ "agent_label": "builder-1", "new_value": tok_c }).to_string(),
        ))
        .unwrap();
    let resp = hub.send(req).await;
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    assert_eq!(count(&hub, "agent_tokens"), 2);
}

/// A cookie-authenticated `agent_token_revoke` re-checks its session inside
/// the committing transaction, as issue and rotate do: one whose session was
/// revoked first, or that carries no session at all, ends no token.
#[tokio::test]
async fn cookie_agent_token_revoke_needs_a_live_session_at_commit() {
    let hub = TestHub::new(config());
    let caller_of = |s: &UiSession| {
        let id = ua_server::auth::AuthIdentity {
            label: s.label.clone(),
            kind: ua_core::ActorKind::Human,
            verified: true,
            grant: None,
            org_id: s.org_id.clone(),
            principal: Some((ua_core::PrincipalKind::User, s.user_id.clone())),
            hub_bearer: false,
            oauth_grant_id: None,
            oauth_client_id: None,
            transport: ua_server::uds::Transport::Tcp,
        };
        ua_server::auth::caller_for(&hub.state, &id, None, ua_core::identity::Transport::Http)
    };
    exec(
        &hub,
        "INSERT INTO agent_tokens (agent_label, token_hash, issued_at) VALUES \
         ('builder-1', 'hash-one', 't0'), ('builder-1', 'hash-two', 't0')",
    );
    let first: i64 = one(&hub, "SELECT id FROM agent_tokens WHERE token_hash = 'hash-one'");
    let args = serde_json::json!({ "token_id": first });
    let statuses = || {
        one::<String>(&hub, "SELECT group_concat(status) FROM (SELECT status FROM agent_tokens ORDER BY id)")
    };
    let events = || one::<i64>(&hub, "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.token.revoked'");

    let cookie = hub.sign_in("operator").await;
    let sess = validated(&hub, &cookie).await;
    let who = caller_of(&sess);
    let no_fence =
        hub.state.registry.call(&hub.state.hub, &who, "agent_token_revoke", args.clone()).await.unwrap_err();
    assert_eq!(no_fence.code(), "unauthenticated", "{no_fence:?}");
    revoke(&hub, false);
    let stale = ua_tools::people::scope_ui_session(
        Some(sess.fence()),
        hub.state.registry.call(&hub.state.hub, &who, "agent_token_revoke", args.clone()),
    )
    .await
    .unwrap_err();
    assert_eq!(stale.code(), "unauthenticated", "{stale:?}");
    assert_eq!((statuses(), events()), ("active,active".to_string(), 0));

    // A live session revokes it over HTTP, and only it.
    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/tools/agent_token_revoke")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(args.to_string()))
        .unwrap();
    assert_eq!(hub.send(req).await.status(), axum::http::StatusCode::OK);
    assert_eq!((statuses(), events()), ("revoked,active".to_string(), 1));
}

/// Regression for #2909 (CTO c521, part 2): `record_consent` binds new OAuth
/// grants to the immutable `approved_by_user_id`, surviving renames and
/// same-second display-name hand-offs, while legacy (`approved_by_user_id IS
/// NULL`) grants at a hand-off second or before bootstrap are reported in
/// `ambiguous_oauth_grants` and left live so another person's grant is never
/// revoked.
#[tokio::test]
async fn oauth_grant_revocation_uses_immutable_approver_id_and_reports_ambiguous_legacy_grants() {
    let mut cfg = config();
    cfg.human_identities = vec!["operator".into(), "second-owner".into()];
    let hub = TestHub::new(cfg);
    ua_tools::people::bootstrap(&hub.state.hub).unwrap();
    let op_id = operator_id(&hub);
    let second_id: String =
        one(&hub, "SELECT user_id FROM org_memberships WHERE org_id = 'default' AND name = 'second-owner'");

    // 1. Real consent writes immutable `approved_by_user_id` = op_id.
    let cookie = hub.sign_in("operator").await;
    let sess = validated(&hub, &cookie).await;
    let consent = ua_server::oauth::Consent {
        family_id: "fam-stamped-op",
        code_hash: "code-stamped-op",
        client_id: "client-stamped",
        client_name: "Stamped client",
        redirect_uri: "http://127.0.0.1/cb",
        code_challenge: "challenge",
        scope: "mcp",
        resource: "https://hub.example.com/mcp",
        identity: "remote-agent",
    };
    let res = hub
        .state
        .hub
        .db()
        .write(|tx| ua_server::oauth::record_consent(tx, hub.state.hub.cfg(), &sess, &consent))
        .unwrap();
    assert_eq!(res, Fenced::Issued(()));
    assert_eq!(
        one::<String>(
            &hub,
            "SELECT approved_by_user_id FROM oauth_grants WHERE family_id = 'fam-stamped-op'"
        ),
        op_id
    );

    // 2. Rename `operator` -> `operator-old`, then hand the name `operator` to
    // `second-owner` in the SAME second (simulating a same-second hand-off).
    // Align away from the end of a wall-clock second so both triggers deterministically
    // stamp the exact same `YYYY-MM-DDTHH:MM:SS` second.
    if std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_millis() > 700 {
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    }
    exec(
        &hub,
        &format!(
            "UPDATE org_memberships SET name = 'operator-old' WHERE org_id = 'default' AND user_id = '{op_id}';
             UPDATE org_memberships SET name = 'operator' WHERE org_id = 'default' AND user_id = '{second_id}';"
        ),
    );
    let handoff_sec: String = one(
        &hub,
        &format!(
            "SELECT to_at FROM principal_names WHERE org_id = 'default' AND kind = 'user' \
             AND id = '{op_id}' AND label = 'operator'"
        ),
    );
    // Pin the second holder's `from_at` to the exact hand-off second if the test
    // straddled a second tick, and ensure the initial `from_at` is strictly earlier.
    let t_before_boot = "2020-01-01T00:00:00+00:00";
    let t_after_handoff = "2099-01-01T00:00:00+00:00";
    let t_op_from: String = one(
        &hub,
        &format!(
            "SELECT from_at FROM principal_names WHERE org_id = 'default' AND kind = 'user' \
             AND id = '{op_id}' AND label = 'operator'"
        ),
    );
    let t_second_from: String = one(
        &hub,
        &format!(
            "SELECT from_at FROM principal_names WHERE org_id = 'default' AND kind = 'user' \
             AND id = '{second_id}' AND label = 'operator'"
        ),
    );
    assert_eq!(
        &handoff_sec[..19],
        &t_second_from[..19],
        "handoff and reassignment should share a second (or test ran across a tick)"
    );

    let seed_legacy = |family: &str, approved_by: &str, grant_type: &str, created_at: &str| {
        exec(
            &hub,
            &format!(
                "INSERT INTO oauth_grants (org_id, family_id, client_id, client_name, subject, approved_by, \
                 grant_type, scope, resource, created_at) VALUES ('default', '{family}', 'c1', 'Client', \
                 'remote-agent', '{approved_by}', '{grant_type}', 'mcp', 'https://hub.example.com/mcp', \
                 '{created_at}');
                 INSERT INTO oauth_tokens (token_hash, kind, family_id, client_id, subject, scope, resource, \
                 status, issued_at, expires_at) VALUES ('{family}-acc', 'access', '{family}', 'c1', \
                 'remote-agent', 'mcp', 'https://hub.example.com/mcp', 'active', '{created_at}', \
                 '2999-01-01T00:00:00+00:00');"
            ),
        );
    };
    // Legacy grant at the exact hand-off second (ambiguous between op_id and second_id).
    seed_legacy("fam-boundary", "operator", "authorization_code", &handoff_sec);
    // Legacy pre-bootstrap grant (no interval covers created_at -> ambiguous).
    seed_legacy("fam-pre-boot", "operator", "authorization_code", t_before_boot);
    // Legacy grant strictly after hand-off (unambiguously second_id's).
    seed_legacy("fam-second-clear", "operator", "authorization_code", t_after_handoff);
    // Non-human client_credentials grant (never touched or flagged ambiguous).
    seed_legacy("fam-cc", "configuration", "client_credentials", &t_op_from);

    // 3. Revoking `second-owner` must NOT touch `fam-stamped-op` (even though
    // `second-owner` now holds the display name `operator` and the grant was
    // created in the same second!), must revoke `fam-second-clear`, and must
    // report `fam-boundary` and `fam-pre-boot` as ambiguous while leaving them live.
    let (_, rev_second) =
        ua_server::login::revoke_person(&hub.state.hub, &second_id, false, true, "test").unwrap();
    assert_eq!(rev_second.oauth_grants, 1, "only fam-second-clear: {rev_second:?}");
    assert_eq!(rev_second.oauth_tokens, 1, "{rev_second:?}");
    assert_eq!(
        rev_second.ambiguous_oauth_grants,
        vec!["fam-pre-boot".to_string(), "fam-boundary".to_string()],
        "ambiguous legacy grants reported explicitly without revoking"
    );
    for live_fam in ["fam-stamped-op", "fam-boundary", "fam-pre-boot", "fam-cc"] {
        assert_eq!(
            one::<i64>(
                &hub,
                &format!(
                    "SELECT COUNT(*) FROM oauth_grants WHERE family_id = '{live_fam}' AND revoked_at IS NULL"
                )
            ),
            1,
            "{live_fam} must stay live when revoking second-owner"
        );
    }

    // 4. Revoking the original approver (`op_id`) revokes `fam-stamped-op` by
    // immutable `approved_by_user_id` and leaves both ambiguous legacy grants
    // and the client_credentials grant live, reporting the ambiguous ones in
    // both the return value and the ledger event.
    let (_, rev_op) = ua_server::login::revoke_person(&hub.state.hub, &op_id, false, true, "test").unwrap();
    assert_eq!(rev_op.oauth_grants, 1, "fam-stamped-op revoked by immutable user id: {rev_op:?}");
    assert_eq!(rev_op.ambiguous_oauth_grants, vec!["fam-pre-boot".to_string(), "fam-boundary".to_string()]);
    assert_eq!(
        one::<i64>(
            &hub,
            "SELECT COUNT(*) FROM oauth_grants WHERE family_id = 'fam-stamped-op' AND revoked_at IS NOT NULL"
        ),
        1
    );
    for still_live in ["fam-boundary", "fam-pre-boot", "fam-cc"] {
        assert_eq!(
            one::<i64>(
                &hub,
                &format!(
                    "SELECT COUNT(*) FROM oauth_grants WHERE family_id = '{still_live}' AND revoked_at IS NULL"
                )
            ),
            1,
            "{still_live} must remain live"
        );
    }
    let event: String = one(
        &hub,
        "SELECT payload FROM event_log WHERE channel = 'agent.ui.credentials_revoked' ORDER BY seq DESC LIMIT 1",
    );
    let ev_json: serde_json::Value = serde_json::from_str(&event).unwrap();
    assert_eq!(
        ev_json["ambiguous_oauth_grants"],
        serde_json::json!(["fam-pre-boot", "fam-boundary"]),
        "{ev_json}"
    );
}

/// Regression for #2909 + #251 (CTO c521, part 1): when a policy file is loaded,
/// `Registry::call` spawns the handler into a dedicated work task so its
/// rate-limit reservation survives caller cancellation. The `UI_SESSION` fence
/// must propagate across that boundary, real cookie-authenticated HTTP calls
/// must enforce it, and a `PrincipalKind::User` call missing its fence must
/// fail closed with `unauthenticated`.
#[tokio::test]
async fn cookie_agent_token_fence_survives_policy_spawned_registry_call() {
    let policy = std::env::temp_dir().join(format!("ua-login-fence-policy-{}.yaml", std::process::id()));
    std::fs::write(
        &policy,
        "version: 1\nrules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
    )
    .unwrap();
    let mut cfg = config();
    cfg.policy_file = Some(policy.clone());
    let hub = TestHub::new(cfg);

    let tok_a = "cookie-policy-fenced-aaaaaaaaaaaaaaaaaaa";
    let tok_b = "cookie-policy-fenced-bbbbbbbbbbbbbbbbbbb";
    let tok_c = "cookie-policy-fenced-ccccccccccccccccccc";
    let caller_of = |s: &UiSession| {
        let id = ua_server::auth::AuthIdentity {
            label: s.label.clone(),
            kind: ua_core::ActorKind::Human,
            verified: true,
            grant: None,
            org_id: s.org_id.clone(),
            principal: Some((ua_core::PrincipalKind::User, s.user_id.clone())),
            hub_bearer: false,
            oauth_grant_id: None,
            oauth_client_id: None,
            transport: ua_server::uds::Transport::Tcp,
        };
        ua_server::auth::caller_for(&hub.state, &id, None, ua_core::identity::Transport::Http)
    };

    // 1. Real cookie-authenticated HTTP call with policy file active succeeds
    // across `Registry::call`'s spawned policy-reserved worker.
    let cookie = hub.sign_in("operator").await;
    let csrf = hub.csrf(&cookie).await;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/tools/agent_token_issue")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(
            serde_json::json!({ "agent_label": "builder-1", "value": tok_a }).to_string(),
        ))
        .unwrap();
    let resp = hub.send(req).await;
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    assert_eq!(count(&hub, "agent_tokens"), 1);

    // 2. Validate cookie session, revoke via `login-revoke`, then invoke through
    // `Registry::call` on the policy-reserved spawned worker -> fails closed.
    let sess = validated(&hub, &cookie).await;
    revoke(&hub, false);
    let err = ua_tools::people::scope_ui_session(
        Some(sess.fence()),
        hub.state.registry.call(
            &hub.state.hub,
            &caller_of(&sess),
            "agent_token_rotate",
            serde_json::json!({ "agent_label": "builder-1", "new_value": tok_b }),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), "unauthenticated", "policy-spawned task must preserve UI_SESSION fence: {err:?}");
    assert_eq!(count(&hub, "agent_tokens"), 1, "revoked session must not write a rotated token");

    // 3. Defense in depth: a `PrincipalKind::User` caller with NO `UI_SESSION`
    // task-local fails closed instead of silently treating the call as non-cookie.
    let live_cookie = hub.sign_in("operator").await;
    let live_sess = validated(&hub, &live_cookie).await;
    let missing_fence_err = hub
        .state
        .registry
        .call(
            &hub.state.hub,
            &caller_of(&live_sess),
            "agent_token_rotate",
            serde_json::json!({ "agent_label": "builder-1", "new_value": tok_c }),
        )
        .await
        .unwrap_err();
    assert_eq!(
        missing_fence_err.code(),
        "unauthenticated",
        "missing UI_SESSION fence on a cookie/user principal must fail closed: {missing_fence_err:?}"
    );
    assert_eq!(count(&hub, "agent_tokens"), 1, "missing fence must write zero tokens");
    let _ = std::fs::remove_file(&policy);
}

#[tokio::test]
async fn tenant_admin_sees_own_org_signin_and_failed_signin_telemetry_only() {
    let hub = TestHub::new(config());
    let first_cookie = hub.sign_in("operator").await;
    let op_id = operator_id(&hub);

    const ORG_A: &str = "org-a-telemetry";
    const ORG_B: &str = "org-b-telemetry";
    add_org(&hub, ORG_A);
    add_org(&hub, ORG_B);
    add_member(&hub, ORG_A, &op_id, "op-in-a", "org_owner");

    // Create a second user with an ineligible (auditor) membership in ORG_A for switch-failure testing,
    // plus an active membership in DEFAULT_ORG to hold an initial session.
    let csrf_def = hub.csrf(&first_cookie).await;

    // 1. Switch from DEFAULT_ORG -> ORG_A (opens a session in ORG_A).
    let resp = switch(&hub, &first_cookie, &csrf_def, ORG_A).await;
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let org_a_cookie = session_cookie(&resp).expect("org-a session cookie");
    let csrf_a = hub.csrf(&org_a_cookie).await;

    // 2. Register a passkey while signed into ORG_A.
    let sess_a = validated(&hub, &org_a_cookie).await;
    let reg_res = hub
        .state
        .hub
        .db()
        .write(|tx| {
            ua_server::login::commit_passkey_registration(
                tx,
                hub.state.hub.cfg(),
                &sess_a,
                &ua_server::login::NewPasskey {
                    cred_id: "cred-org-a-1",
                    passkey: "{}",
                    name: Some("org-a-key"),
                },
            )
        })
        .unwrap();
    assert!(matches!(reg_res, Fenced::Issued(())));

    // 3. Log out of ORG_A.
    let resp_out = hub.send(form("/logout", &[("csrf", &csrf_a)], Some(&org_a_cookie))).await;
    assert_eq!(resp_out.status(), axum::http::StatusCode::SEE_OTHER);

    // 4. Direct org-scoped passkey login into ORG_A (`commit_passkey_login` with `org_id = ORG_A`).
    exec(
        &hub,
        &format!(
            "INSERT INTO webauthn_states (id_hash, kind, label, session_hash, state, expires_at, user_id) \
             VALUES ('cer-org-a-ok', 'login', 'op-in-a', NULL, '{{\"org_id\":\"{ORG_A}\"}}', '2999-01-01T00:00:00+00:00', '{op_id}');"
        ),
    );
    let pk_ok = hub
        .state
        .hub
        .db()
        .write(|tx| {
            ua_server::login::commit_passkey_login(
                tx,
                hub.state.hub.cfg(),
                &ua_server::login::PasskeyLogin {
                    ceremony_hash: "cer-org-a-ok",
                    org_id: ORG_A,
                    user_id: &op_id,
                    cred_id: "cred-org-a-1",
                    passkey: None,
                    user_agent: None,
                },
            )
        })
        .unwrap();
    assert!(matches!(pk_ok, Fenced::Issued((_, ref m)) if m.org_id == ORG_A && m.name == "op-in-a"));

    // 5. Failed passkey login in ORG_A:
    //    (a) Commit-time passkey revocation refusal (`reason: "passkey_revoked"`).
    exec(
        &hub,
        &format!(
            "INSERT INTO webauthn_states (id_hash, kind, label, session_hash, state, expires_at, user_id) \
             VALUES ('cer-org-a-rev', 'login', 'op-in-a', NULL, '{{\"org_id\":\"{ORG_A}\"}}', '2999-01-01T00:00:00+00:00', '{op_id}');"
        ),
    );
    let pk_rev = hub
        .state
        .hub
        .db()
        .write(|tx| {
            ua_server::login::commit_passkey_login(
                tx,
                hub.state.hub.cfg(),
                &ua_server::login::PasskeyLogin {
                    ceremony_hash: "cer-org-a-rev",
                    org_id: ORG_A,
                    user_id: &op_id,
                    cred_id: "cred-missing",
                    passkey: None,
                    user_agent: None,
                },
            )
        })
        .unwrap();
    assert!(matches!(pk_rev, Fenced::SourceGone));

    //    (a2) Unverified WebAuthn assertion failure on `POST /login/passkey/finish` (`assertion_refused`):
    //         an unauthenticated caller can obtain a ceremony from `/login/passkey/start` knowing only a
    //         member's name, so junk assertions must discard the ceremony and write ZERO rows to `event_log`.
    let before_unverified_count: i64 =
        one(&hub, "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.ui.login_failed'");
    let raw_state_id = "uaw_test_assert_fail_org_a";
    let state_hash = ua_tools::families::tokens::digest(raw_state_id);
    exec(
        &hub,
        &format!(
            "INSERT INTO webauthn_states (id_hash, kind, label, session_hash, state, expires_at, user_id) \
             VALUES ('{state_hash}', 'login', 'op-in-a', NULL, '{{\"org_id\":\"{ORG_A}\"}}', '2999-01-01T00:00:00+00:00', '{op_id}');"
        ),
    );
    let assert_fail_resp = hub
        .send(post_json(
            "/login/passkey/finish",
            &serde_json::json!({
                "state_id": raw_state_id,
                "credential": {
                    "id": "Y3JlZA",
                    "rawId": "Y3JlZA",
                    "type": "public-key",
                    "response": {
                        "authenticatorData": "AAAA",
                        "clientDataJSON": "e30",
                        "signature": "AAAA"
                    }
                }
            }),
            &[],
        ))
        .await;
    assert_eq!(assert_fail_resp.status(), axum::http::StatusCode::UNAUTHORIZED);
    let after_unverified_count: i64 =
        one(&hub, "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.ui.login_failed'");
    assert_eq!(
        before_unverified_count, after_unverified_count,
        "unverified WebAuthn assertion failure must not append to event_log"
    );
    let remaining_ceremony: i64 =
        one(&hub, &format!("SELECT COUNT(*) FROM webauthn_states WHERE id_hash = '{state_hash}'"));
    assert_eq!(remaining_ceremony, 0, "unverified assertion failure must still discard the ceremony");

    //    (b) Failed org switch to ORG_A by a user whose ORG_A membership cannot sign in (`auditor`),
    //        plus a switch attempt to ORG_B where the user holds no membership (must NOT write to ORG_B).
    let fresh_cookie = hub.sign_in("operator").await;
    let fresh_csrf = hub.csrf(&fresh_cookie).await;
    // Switch to ORG_B (no membership) -> 404, zero events in ORG_B.
    let bad_b = switch(&hub, &fresh_cookie, &fresh_csrf, ORG_B).await;
    assert_eq!(bad_b.status(), axum::http::StatusCode::NOT_FOUND);

    // Demote to `member` and suspend ORG_A so the membership cannot sign in during suspension,
    // then attempt switch to ORG_A.
    exec(
        &hub,
        &format!(
            "UPDATE org_memberships SET role = 'member' WHERE org_id = '{ORG_A}' AND user_id = '{op_id}'; \
             UPDATE orgs SET status = 'suspended' WHERE id = '{ORG_A}';"
        ),
    );
    let bad_a = switch(&hub, &fresh_cookie, &fresh_csrf, ORG_A).await;
    assert_eq!(bad_a.status(), axum::http::StatusCode::NOT_FOUND);
    exec(&hub, &format!("UPDATE orgs SET status = 'active' WHERE id = '{ORG_A}'"));

    //    (c) Unauthenticated bogus `POST /login/passkey/start` for non-existent org/user writes zero login_failed rows.
    let before_fail_count: i64 =
        one(&hub, "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.ui.login_failed'");
    let probe_start = hub
        .send(post_json("/login/passkey/start", &serde_json::json!({ "label": "ghost", "org": ORG_B }), &[]))
        .await;
    assert_eq!(probe_start.status(), axum::http::StatusCode::BAD_REQUEST);
    let after_fail_count: i64 =
        one(&hub, "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.ui.login_failed'");
    assert_eq!(before_fail_count, after_fail_count, "unauthenticated probe must not flood event_log");

    // Helper: query `event_log_query` as a caller in `org_id`.
    let query_ui_events = |org_id: &str, label: &str, kind: ua_core::ActorKind| {
        let caller = ua_core::Caller {
            label: label.into(),
            kind,
            profile: ua_core::Profile::Operator,
            enforce_profile: false,
            session_key: Some(format!("{label}-key")),
            transport: ua_core::identity::Transport::Http,
            org_id: org_id.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };
        let hub_ref = &hub.state.hub;
        let reg_ref = &hub.state.registry;
        async move {
            reg_ref
                .call(hub_ref, &caller, "event_log_query", serde_json::json!({ "channels": ["agent.ui.*"] }))
                .await
                .unwrap()
        }
    };

    // Org A tenant admin sees Org A's logins (switch + passkey), failed logins
    // (passkey_revoked + switch membership_ineligible), passkey_registered, and logout,
    // and NEVER sees `from_org_id` or default-org login_link events.
    let ev_a = query_ui_events(ORG_A, "admin-a", ua_core::ActorKind::Agent).await;
    let list_a = ev_a["events"].as_array().unwrap();
    let channels_a: Vec<&str> = list_a.iter().filter_map(|e| e["channel"].as_str()).collect();
    assert!(
        list_a.iter().any(|e| e["channel"] == "agent.ui.login"
            && e["payload"]["method"] == "switch"
            && e["payload"]["identity"] == "op-in-a"),
        "Org A admin must see ORG_A switch login: {ev_a}"
    );
    assert!(
        list_a.iter().any(|e| e["channel"] == "agent.ui.login"
            && e["payload"]["method"] == "passkey"
            && e["payload"]["identity"] == "op-in-a"),
        "Org A admin must see ORG_A passkey login: {ev_a}"
    );
    assert!(
        list_a.iter().any(|e| e["channel"] == "agent.ui.login_failed"
            && e["payload"]["method"] == "passkey"
            && e["payload"]["reason"] == "passkey_revoked"
            && e["originator"] == "op-in-a"),
        "Org A admin must see ORG_A verified passkey_revoked login_failed: {ev_a}"
    );
    assert!(
        !list_a.iter().any(|e| e["channel"] == "agent.ui.login_failed"
            && e["payload"]["reason"] == "assertion_refused"),
        "unverified assertion_refused must never write a ledger row: {ev_a}"
    );
    assert!(
        list_a.iter().any(|e| e["channel"] == "agent.ui.login_failed"
            && e["payload"]["method"] == "switch"
            && e["payload"]["reason"] == "membership_ineligible"),
        "Org A admin must see ORG_A switch membership_ineligible login_failed: {ev_a}"
    );
    assert!(
        channels_a.contains(&"agent.ui.passkey_registered"),
        "Org A admin must see ORG_A passkey_registered: {ev_a}"
    );
    assert!(channels_a.contains(&"agent.ui.logout"), "Org A admin must see ORG_A logout: {ev_a}");
    assert!(!channels_a.contains(&"agent.ui.org_switched"), "org_switched must stay hub-global: {ev_a}");
    assert!(!ev_a.to_string().contains("from_org_id"), "source org must never leak to ORG_A: {ev_a}");
    assert!(
        !channels_a.contains(&"agent.ui.login_link_created"),
        "default-org link creation must not leak to ORG_A: {ev_a}"
    );

    // Org B tenant admin sees ZERO of Org A's or default-org's sign-in or failed-sign-in events.
    let ev_b = query_ui_events(ORG_B, "admin-b", ua_core::ActorKind::Agent).await;
    assert!(ev_b["events"].as_array().unwrap().is_empty(), "Org B admin must see zero rows: {ev_b}");

    // Hub admin sees everything: default-org login_link + org_switched + Org A logins and failed logins.
    let ev_hub = query_ui_events(ua_core::DEFAULT_ORG, "operator", ua_core::ActorKind::Human).await;
    let hub_events = ev_hub["events"].as_array().unwrap();
    let channels_hub: Vec<&str> = hub_events.iter().filter_map(|e| e["channel"].as_str()).collect();
    assert!(channels_hub.contains(&"agent.ui.login_link_created"), "{ev_hub}");
    assert!(channels_hub.contains(&"agent.ui.org_switched"), "{ev_hub}");
    assert!(
        hub_events.iter().any(|e| e["channel"] == "agent.ui.login" && e["payload"]["org_id"] == ORG_A),
        "hub admin must see ORG_A login: {ev_hub}"
    );
    assert!(
        hub_events.iter().any(|e| e["channel"] == "agent.ui.login_failed" && e["payload"]["org_id"] == ORG_A),
        "hub admin must see ORG_A login_failed: {ev_hub}"
    );
}

/// Regression coverage for #3016 CTO review findings #3 and #8:
/// - A non-default organization registering an agent with the same name as a
///   non-hub-owner `default`-org member must not lock out that member's
///   Control Center cookie session (`401 session refused`).
/// - A policy `profile_defaults` overlay for an agent named `builder-1` must
///   not demote a same-named `Person` on `/api/events/stream`.
#[tokio::test]
async fn cross_org_agent_does_not_lock_out_default_member_or_overlay_sse() {
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(
        &policy_path,
        "profile_defaults:\n  builder-1: public\nrules:\n  - name: unrelated\n    type: tool\n    action: deny\n    tool: unrelated_tool\n",
    )
    .unwrap();

    // Sign in as `builder-1` in `default`, then demote it out of
    // `human_identities` so its live Control Center cookie authenticates as a
    // non-hub-owner `ActorKind::Person` in `default`.
    let mut initial = config();
    initial.human_identities = vec!["builder-1".into(), "second-owner".into()];
    let hub = TestHub::new(initial);
    let member_cookie = hub.sign_in("builder-1").await;

    let mut restarted_cfg = config();
    restarted_cfg.human_identities = vec!["second-owner".into()];
    restarted_cfg.policy_file = Some(policy_path);
    let hub = hub.restarted(restarted_cfg);

    // Another organization registers an agent with the same name `builder-1`.
    add_org(&hub, ORG_B);
    exec(
        &hub,
        &format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
             VALUES ('{ORG_B}', 'builder-1', '{AT}', '{AT}', '0190a5b2-0000-7000-8000-0000000a00b1')"
        ),
    );

    // Finding #3: cookie session is user-bound and stays accepted (`200`).
    let who = hub.send(get("/api/whoami", Some(&member_cookie), None)).await;
    assert_eq!(who.status(), 200, "cross-org agent must not lock out default member cookie");
    let body = json_body(who).await;
    assert_eq!((body["identity"].as_str(), body["kind"].as_str()), (Some("builder-1"), Some("person")));

    // Finding #8: SSE admission must not apply agent `builder-1`'s `public`
    // policy profile overlay to the same-named `Person` (`reviewer` allows
    // `event_log_query`, whereas `public` refuses it with 403).
    let sse =
        hub.send(get("/api/events/stream?channel_prefix=agent.task.", Some(&member_cookie), None)).await;
    let status = sse.status();
    if status != 200 {
        let err_body = text_body(sse).await;
        panic!(
            "agent profile_defaults overlay must not demote same-named person on SSE: status={status} body={err_body}"
        );
    }
}

/// Task #3084: real-session (`caller_for` / `enforce_profile: true`) profile
/// reachability for non-default `org_owner` and `org_admin`, `orgs.allowed_profiles`
/// bounding, explicit `org_memberships.profile` narrowing, and hub-owner
/// `Profile::Operator` reachability for `coordination_manage`.
#[tokio::test]
async fn real_session_profile_reachability_for_non_default_org_admins_and_hub_operator() {
    use secrecy::SecretString;

    let mut cfg = two_owners();
    cfg.profiles.insert("operator".into(), "operator".into());
    cfg.managed_secret_key = Some(SecretString::from(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
    ));
    let hub = TestHub::new(cfg);

    let op_cookie = hub.sign_in("operator").await;
    let second_cookie = hub.sign_in("second-owner").await;
    let op_id = operator_id_of(&hub, "operator");
    let second_id = operator_id_of(&hub, "second-owner");

    // 1. Hub owner in `default` with `profiles["operator"] = "operator"` and
    // `enforce_profile: true` reaches `coordination_manage` lifecycle actions
    // (`agent_rename`, `agent_retire`) without widening Operator to other tools.
    let who_op = json_body(hub.send(get("/api/whoami", Some(&op_cookie), None)).await).await;
    assert_eq!((who_op["kind"].as_str(), who_op["profile"].as_str()), (Some("human"), Some("operator")));
    exec(
        &hub,
        &format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
             VALUES ('default', 'worker-a', '{AT}', '{AT}', '0190a5b2-0000-7000-8000-0000000b0001')"
        ),
    );
    let (st, v) = cookie_call(
        &hub,
        &op_cookie,
        "coordination_manage",
        json!({
            "action": "agent_rename",
            "params": { "agent": "worker-a", "new_label": "worker-a-v2", "reason": "operator test" }
        }),
    )
    .await;
    assert_eq!(st, 200, "hub owner on Operator profile must reach agent_rename: {v}");
    let (st, v) = cookie_call(
        &hub,
        &op_cookie,
        "coordination_manage",
        json!({
            "action": "agent_retire",
            "params": { "agent": "worker-a-v2", "reason": "operator retire test" }
        }),
    )
    .await;
    assert_eq!(st, 200, "hub owner on Operator profile must reach agent_retire: {v}");
    let (st, v) = cookie_call(&hub, &op_cookie, "fs_write", json!({ "path": "x", "content": "y" })).await;
    assert_eq!(st, 403, "Operator must remain narrow (not widened to fs_write): {v}");
    assert_eq!(v["reason_code"], "profile_denied", "{v}");

    // 2. Non-default Org B with `coordinator` in `allowed_profiles`:
    // both `org_owner` and `org_admin` resolve to `coordinator` when
    // `org_memberships.profile` is NULL and reach all four admin tools over
    // real cookie sessions with `enforce_profile: true`.
    exec(
        &hub,
        &format!(
            "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
             VALUES ('{ORG_B}', '{ORG_B}', 'Org B', \
                     '[\"public\",\"reviewer\",\"developer\",\"lead\",\"coordinator\"]', '{AT}')"
        ),
    );
    add_member(&hub, ORG_B, &op_id, "owner-b", "org_owner");
    add_member(&hub, ORG_B, &second_id, "admin-b", "org_admin");
    exec(
        &hub,
        &format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
             VALUES ('{ORG_B}', 'agent-b1', '{AT}', '{AT}', '0190a5b2-0000-7000-8000-0000000b0002')"
        ),
    );

    let csrf_op = hub.csrf(&op_cookie).await;
    let owner_b_cookie = session_cookie(&switch(&hub, &op_cookie, &csrf_op, ORG_B).await).unwrap();
    let csrf_second = hub.csrf(&second_cookie).await;
    let admin_b_cookie = session_cookie(&switch(&hub, &second_cookie, &csrf_second, ORG_B).await).unwrap();

    for (label, cookie) in [("owner-b", &owner_b_cookie), ("admin-b", &admin_b_cookie)] {
        let who = json_body(hub.send(get("/api/whoami", Some(cookie), None)).await).await;
        assert_eq!(who["identity"], label, "{who}");
        assert_eq!(who["profile"], "coordinator", "{label} must resolve to coordinator: {who}");
    }

    // `org_office_register` as B's org_admin.
    let (st, v) = cookie_call(
        &hub,
        &admin_b_cookie,
        "org_office_register",
        json!({ "slug": "eng-b", "name": "Engineering B", "profiles": ["developer"] }),
    )
    .await;
    assert_eq!(st, 200, "B org_admin must reach org_office_register: {v}");

    // `org_member_add` as B's org_admin (adding a member in B).
    let (st, v) =
        cookie_call(&hub, &admin_b_cookie, "org_member_add", json!({ "name": "dev-b", "role": "member" }))
            .await;
    assert_eq!(st, 200, "B org_admin must reach org_member_add: {v}");

    // `coordination_manage(action="agent_rename")` as B's org_admin.
    let (st, v) = cookie_call(
        &hub,
        &admin_b_cookie,
        "coordination_manage",
        json!({
            "action": "agent_rename",
            "params": { "agent": "agent-b1", "new_label": "agent-b1-renamed", "reason": "admin rename" }
        }),
    )
    .await;
    assert_eq!(st, 200, "B org_admin must reach coordination_manage(agent_rename): {v}");

    // `github_credential_set` as B's org_owner (passes profile + org authority;
    // parks for approval (202) or writes (200), never `profile_denied` or 403).
    let (st, v) = cookie_call(
        &hub,
        &owner_b_cookie,
        "github_credential_set",
        json!({ "kind": "webhook_secret", "value": "whsec-test-value-not-real-0123456789" }),
    )
    .await;
    assert!(
        st == 200 || st == 202,
        "B org_owner must reach github_credential_set (200 or 202 approval_required): status={st} body={v}"
    );
    assert_ne!(v["reason_code"], "profile_denied", "{v}");

    // 3. Explicit `org_memberships.profile = 'reviewer'` narrows B's org_owner immediately.
    exec(
        &hub,
        &format!(
            "UPDATE org_memberships SET profile = 'reviewer' WHERE org_id = '{ORG_B}' AND user_id = '{op_id}'"
        ),
    );
    let who = json_body(hub.send(get("/api/whoami", Some(&owner_b_cookie), None)).await).await;
    assert_eq!(who["profile"], "reviewer", "explicit membership profile must narrow org_owner: {who}");
    let (st, v) = cookie_call(
        &hub,
        &owner_b_cookie,
        "coordination_manage",
        json!({
            "action": "agent_rename",
            "params": { "agent": "agent-b1-renamed", "new_label": "agent-b1-v3", "reason": "blocked" }
        }),
    )
    .await;
    assert_eq!(st, 403, "narrowed reviewer org_owner must be refused coordination_manage: {v}");
    assert_eq!(v["reason_code"], "profile_denied", "{v}");

    // 4. `orgs.allowed_profiles` is a hard ceiling over both explicit `profile`
    // and NULL role defaults.
    exec(
        &hub,
        &format!("UPDATE orgs SET allowed_profiles = '[\"reviewer\",\"developer\"]' WHERE id = '{ORG_B}'"),
    );
    exec(
        &hub,
        &format!(
            "UPDATE org_memberships SET profile = 'coordinator' WHERE org_id = '{ORG_B}' AND user_id = '{op_id}'"
        ),
    );
    let who_bounded = json_body(hub.send(get("/api/whoami", Some(&owner_b_cookie), None)).await).await;
    assert_eq!(
        who_bounded["profile"], "developer",
        "orgs.allowed_profiles must cap membership profile: {who_bounded}"
    );

    // 5. Task #3096: `operator` is hub-owner-only and never resolved for a
    // non-default org membership via either `allowed_profiles` or explicit
    // `org_memberships.profile`.
    exec(&hub, &format!("UPDATE orgs SET allowed_profiles = '[\"operator\",\"lead\"]' WHERE id = '{ORG_B}'"));
    exec(
        &hub,
        &format!(
            "UPDATE org_memberships SET profile = 'operator' WHERE org_id = '{ORG_B}' AND user_id = '{op_id}'"
        ),
    );
    let who_no_op = json_body(hub.send(get("/api/whoami", Some(&owner_b_cookie), None)).await).await;
    assert_eq!(
        who_no_op["profile"], "lead",
        "non-default org membership must never resolve to operator: {who_no_op}"
    );
}

// ---------------------------------------------------------------- numeric loopback passkey UX (#3462)

/// On IPv4 and IPv6 numeric loopback binds without `public_url`, `/login` and
/// `/login/passkeys` omit unusable passkey buttons and explain how to configure
/// a domain origin (`http://localhost:<port>` or `https://`), `POST /login/link`
/// opens a normal session and redirects to `/ui` instead of stranding the
/// operator at passkey enrollment, and existing origin/CSRF/approval checks hold.
#[tokio::test]
async fn numeric_loopback_first_login_avoids_unusable_passkey_buttons() {
    for (bind, host_header, expected_origin) in [
        ("127.0.0.1:18765", "127.0.0.1:18765", "http://127.0.0.1:18765"),
        ("[::1]:18765", "[::1]:18765", "http://[::1]:18765"),
    ] {
        let mut cfg = ua_core::Config::for_home(std::env::temp_dir());
        cfg.bind = bind.parse().unwrap();
        cfg.public_url = None;
        cfg.webauthn_rp_id = None;
        cfg.enforce_auth = true;
        cfg.human_identities = vec!["operator".into()];
        let hub = TestHub::new(cfg);

        // GET /login: no unusable passkey button; clear origin guidance + login-link hint.
        let mut login_req = get("/login", None, None);
        login_req.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let login_resp = hub.send(login_req).await;
        assert_eq!(login_resp.status(), 200, "{bind}");
        assert_strict_csp(&login_resp);
        let login_html = text_body(login_resp).await;
        assert!(no_inline_script(&login_html), "{bind}: {login_html}");
        assert!(!login_html.contains("<style"), "{bind}: {login_html}");
        assert!(!login_html.contains("id=\"go\""), "{bind}: must omit passkey button: {login_html}");
        assert!(login_html.contains(expected_origin), "{bind}: {login_html}");
        assert!(login_html.contains("http://localhost:18765"), "{bind}: {login_html}");
        assert!(login_html.contains("ua login-link"), "{bind}: {login_html}");

        // POST /login/passkey/start answers uniformly 503 with guidance (no label enumeration).
        let mut known_req = post_json("/login/passkey/start", &json!({ "label": "operator" }), &[]);
        known_req.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let mut unknown_req = post_json("/login/passkey/start", &json!({ "label": "nobody" }), &[]);
        unknown_req.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let known = hub.send(known_req).await;
        let unknown = hub.send(unknown_req).await;
        assert_eq!(known.status(), 503, "{bind}");
        assert_eq!(unknown.status(), 503, "{bind}");
        let known_json = json_body(known).await;
        let unknown_json = json_body(unknown).await;
        assert_eq!(known_json, unknown_json, "{bind}: must not distinguish existing vs unknown label");
        assert_eq!(known_json["error"], "passkeys_unavailable");
        assert!(known_json["message"].as_str().unwrap().contains("http://localhost:18765"));

        // First login via `ua login-link`: GET previews without consuming, cross-site POST is
        // still refused 403, and same-origin POST opens a session and redirects straight to `/ui`.
        let url = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
        assert!(url.starts_with(&format!("{expected_origin}/login/link?token=ual_")), "{url}");
        let token = query_param(&url, "token").unwrap();

        let mut preview_req = get(&format!("/login/link?token={token}"), None, None);
        preview_req.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let preview = hub.send(preview_req).await;
        assert_eq!(preview.status(), 200, "{bind}");
        let preview_html = text_body(preview).await;
        assert!(preview_html.contains("<strong>operator</strong>"), "{bind}: {preview_html}");
        assert!(preview_html.contains("Control Center directly"), "{bind}: {preview_html}");

        // Cross-site POST is still refused and leaves the link usable.
        let mut xsite = form("/login/link", &[("token", &token)], None);
        xsite.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        xsite.headers_mut().insert("origin", "https://other.example.net".parse().unwrap());
        assert_eq!(hub.send(xsite).await.status(), 403, "{bind}: cross-site POST must stay refused");

        let mut consume = form("/login/link", &[("token", &token)], None);
        consume.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        consume.headers_mut().insert("origin", expected_origin.parse().unwrap());
        let consumed = hub.send(consume).await;
        assert!(consumed.status().is_redirection(), "{bind}: {}", consumed.status());
        assert_eq!(location(&consumed), "/ui", "{bind}: must route to Control Center, not enrollment");
        let raw_cookie = set_cookie_header(&consumed).unwrap();
        assert!(raw_cookie.contains("Secure") && raw_cookie.contains("HttpOnly"), "{raw_cookie}");
        let cookie = session_cookie(&consumed).unwrap();

        // Session is a verified hub owner session that can reach `/api/session`.
        let mut sess_req = get("/api/session", Some(&cookie), None);
        sess_req.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let sess = json_body(hub.send(sess_req).await).await;
        assert_eq!(sess["auth"], "cookie");
        assert_eq!(sess["identity"], "operator");
        assert_eq!(sess["hub_owner"], true);
        let csrf = sess["csrf_token"].as_str().unwrap().to_string();

        // Visiting `/login/passkeys` directly never strands the operator: no register button,
        // actionable origin guidance, and a prominent link to `/ui`.
        let mut pk_req = get("/login/passkeys", Some(&cookie), None);
        pk_req.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let pk_resp = hub.send(pk_req).await;
        assert_eq!(pk_resp.status(), 200, "{bind}");
        assert_strict_csp(&pk_resp);
        let pk_html = text_body(pk_resp).await;
        assert!(no_inline_script(&pk_html), "{bind}: {pk_html}");
        assert!(!pk_html.contains("id=\"add\""), "{bind}: must omit register button: {pk_html}");
        assert!(pk_html.contains("href=\"/ui\">Open the Control Center</a>"), "{bind}: {pk_html}");
        assert!(pk_html.contains("http://localhost:18765"), "{bind}: {pk_html}");

        // Register start still enforces auth (401) and CSRF (403) before returning 503 guidance.
        let mut anon_reg = post_json("/login/passkeys/register/start", &json!({}), &[]);
        anon_reg.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        assert_eq!(hub.send(anon_reg).await.status(), 401, "{bind}");

        let mut no_csrf = post_json("/login/passkeys/register/start", &json!({}), &[("cookie", &cookie)]);
        no_csrf.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        assert_eq!(hub.send(no_csrf).await.status(), 403, "{bind}");

        let mut with_csrf = post_json(
            "/login/passkeys/register/start",
            &json!({}),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        );
        with_csrf.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let reg_resp = hub.send(with_csrf).await;
        assert_eq!(reg_resp.status(), 503, "{bind}");
        let reg_json = json_body(reg_resp).await;
        assert_eq!(reg_json["error"], "passkeys_unavailable");
        assert!(reg_json["message"].as_str().unwrap().contains("http://localhost:18765"));
    }
}

/// With `public_url` set to `http://localhost:<port>` or a configured `https://`
/// origin, passkey sign-in and first-login enrollment stay active and report
/// the matching relying-party id.
#[tokio::test]
async fn localhost_and_https_origins_preserve_passkey_enrollment_flow() {
    for (public_url, host_header, expected_rp_id) in [
        ("http://localhost:18765", "localhost:18765", "localhost"),
        ("https://hub.example.com", "hub.example.com", "hub.example.com"),
    ] {
        let mut cfg = ua_core::Config::for_home(std::env::temp_dir());
        cfg.bind = "127.0.0.1:18765".parse().unwrap();
        cfg.public_url = Some(public_url.into());
        cfg.enforce_auth = true;
        cfg.human_identities = vec!["operator".into()];
        let hub = TestHub::new(cfg);

        // GET /login shows the enabled passkey sign-in button.
        let mut login_req = get("/login", None, None);
        login_req.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let login_resp = hub.send(login_req).await;
        assert_eq!(login_resp.status(), 200, "{public_url}");
        let login_html = text_body(login_resp).await;
        assert!(login_html.contains("id=\"go\""), "{public_url}: {login_html}");
        assert!(login_html.contains("/login/assets/login.js"), "{public_url}: {login_html}");

        // First-login link redirects to /login/passkeys for enrollment.
        let url = ua_server::login::create_login_link(&hub.state.hub, "operator", "test").unwrap();
        let token = query_param(&url, "token").unwrap();
        let mut consume = form("/login/link", &[("token", &token)], None);
        consume.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        consume.headers_mut().insert("origin", public_url.parse().unwrap());
        let consumed = hub.send(consume).await;
        assert_eq!(location(&consumed), "/login/passkeys", "{public_url}");
        let cookie = session_cookie(&consumed).unwrap();

        // /login/passkeys offers registration and the Control Center link.
        let mut pk_req = get("/login/passkeys", Some(&cookie), None);
        pk_req.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let pk_html = text_body(hub.send(pk_req).await).await;
        assert!(pk_html.contains("id=\"add\""), "{public_url}: {pk_html}");
        assert!(pk_html.contains("href=\"/ui\">Open the Control Center</a>"), "{public_url}: {pk_html}");

        // Registration ceremony starts with the expected rp_id.
        let mut sess_req = get("/api/session", Some(&cookie), None);
        sess_req.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let csrf = json_body(hub.send(sess_req).await).await["csrf_token"].as_str().unwrap().to_string();
        let mut reg_req = post_json(
            "/login/passkeys/register/start",
            &json!({}),
            &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        );
        reg_req.headers_mut().insert(header::HOST, host_header.parse().unwrap());
        let reg_resp = hub.send(reg_req).await;
        assert_eq!(reg_resp.status(), 200, "{public_url}");
        let v = json_body(reg_resp).await;
        assert_eq!(v["options"]["publicKey"]["rp"]["id"], expected_rp_id, "{public_url}: {v}");
    }
}

/// Starting from the exact `config.toml` that `ua init` generates (without
/// hand-setting `[profiles]`), both with and without a configured starter
/// `policy.yaml` file (the live setup), a real Control Center cookie session
/// with `enforce_profile` on reaches Start, Assign, Message, Send back, and
/// Accept; an existing install still configured with `operator` is refused on
/// those actions and surfaces the missing capabilities in `/api/session`.
#[tokio::test]
async fn init_generated_config_owner_cookie_session_reaches_control_center_actions_and_operator_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("init-workspace");
    std::fs::create_dir_all(&workspace).unwrap();

    async fn run_once(
        hub: &TestHub,
        headers: &[(&str, &str)],
        tid: i64,
        args: &serde_json::Value,
        expected_gen: i64,
    ) -> String {
        let parked = hub.send(post_json("/api/tools/dispatch_task", args, headers)).await;
        assert_eq!(parked.status(), 202);
        let aid = json_body(parked).await["approval_id"].as_i64().unwrap();

        let approved = hub
            .send(post_json(
                "/api/action/approval",
                &json!({ "id": aid, "decision": "approve", "reason": "owner start" }),
                headers,
            ))
            .await;
        assert_eq!(approved.status(), 200);

        let launched = hub.send(post_json("/api/tools/dispatch_task", args, headers)).await;
        assert_eq!(launched.status(), 200);
        let run_id = json_body(launched).await["run_id"].as_str().unwrap().to_string();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let state: (String, Option<String>, i64) = hub
                .state
                .hub
                .db()
                .read(|c| {
                    Ok(c.query_row(
                        "SELECT status, waiting_review_run_id, review_generation FROM tasks WHERE id = ?1",
                        rusqlite::params![tid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )?)
                })
                .unwrap();
            if state.0 == "waiting_review"
                && state.1.as_deref() == Some(run_id.as_str())
                && state.2 == expected_gen
            {
                return run_id;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for review_on_finish run {run_id}: last state={state:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    let starter_policy = concat!(
        "version: 1\n",
        "enabled: true\n",
        "default_action: allow\n",
        "rules:\n",
        "  - name: approve-task-delete\n",
        "    type: tool\n",
        "    tool: \"task_delete\"\n",
        "    action: require_approval\n",
    );

    let mut last_init_toml = String::new();
    let mut last_home = std::path::PathBuf::new();
    for with_policy in [false, true] {
        let home = dir.path().join(if with_policy { "init-home-policy" } else { "init-home" });
        std::fs::create_dir_all(&home).unwrap();
        let policy_path = with_policy.then(|| {
            let p = home.join("policy.yaml");
            std::fs::write(&p, starter_policy).unwrap();
            p
        });

        let init_toml = ua_core::config::render_init_toml(
            &home,
            &workspace,
            "operator",
            Some("builder-1"),
            policy_path.as_deref(),
        );
        let cfg_path = home.join("config.toml");
        std::fs::write(&cfg_path, &init_toml).unwrap();
        last_init_toml = init_toml;
        last_home = home;

        let mut cfg = ua_core::Config::load_from(&cfg_path).unwrap();
        assert_eq!(
            cfg.explicit_profile("operator"),
            Some(ua_core::Profile::Coordinator),
            "with_policy={with_policy}: ua init must assign coordinator to the hub owner"
        );
        assert_eq!(
            cfg.explicit_profile("builder-1"),
            Some(ua_core::Profile::Developer),
            "with_policy={with_policy}: ua init must keep the starter agent on developer"
        );
        assert_eq!(cfg.policy_file.is_some(), with_policy);
        cfg.public_url = Some("http://127.0.0.1:8765".into());
        cfg.ui_cookie_secure = false;
        cfg.approval_owner_dispatch_self_approve_enabled = true;
        cfg.harnesses.insert(
            "echo".into(),
            ua_core::config::HarnessConfig {
                argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
                timeout_s: 20,
                ..ua_core::config::HarnessConfig::default()
            },
        );

        let hub = TestHub::new(cfg);
        let cookie = hub.sign_in("operator").await;
        let sess = json_body(hub.send(get("/api/session", Some(&cookie), None)).await).await;
        assert_eq!(sess["auth"], "cookie", "with_policy={with_policy}: {sess}");
        assert_eq!(sess["hub_owner"], true, "with_policy={with_policy}: {sess}");
        assert_eq!(sess["profile"], "coordinator", "with_policy={with_policy}: {sess}");
        assert_eq!(sess["enforce_profile"], true, "with_policy={with_policy}: {sess}");
        for cap in [
            "dispatch_task",
            "dispatch_cancel",
            "task_add",
            "task_update",
            "message_send",
            "task_review_accept",
            "task_review_send_back",
        ] {
            assert_eq!(
                sess["ui_capabilities"][cap], true,
                "with_policy={with_policy}: coordinator must advertise {cap}: {sess}"
            );
        }
        let csrf = sess["csrf_token"].as_str().unwrap().to_string();
        let headers = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];

        // Assign (task_add + task_update)
        let created = hub
            .send(post_json(
                "/api/tools/task_add",
                &json!({ "title": "Init owner control center check" }),
                &headers,
            ))
            .await;
        assert_eq!(created.status(), 200, "with_policy={with_policy}");
        let tid = json_body(created).await["id"].as_i64().unwrap();

        let assigned = hub
            .send(post_json(
                "/api/tools/task_update",
                &json!({ "id": tid, "next_owner": "builder-1" }),
                &headers,
            ))
            .await;
        assert_eq!(assigned.status(), 200, "with_policy={with_policy}");

        // Message (message_send)
        let messaged = hub
            .send(post_json(
                "/api/tools/message_send",
                &json!({
                    "act": "request",
                    "to_agent": "builder-1",
                    "body": "Checking Control Center message path.",
                }),
                &headers,
            ))
            .await;
        assert_eq!(messaged.status(), 200, "with_policy={with_policy}");

        // Start (dispatch_task + self-approve + launch with review_on_finish)
        hub.state
            .hub
            .db()
            .write(|tx| {
                tx.execute(
                    "UPDATE tasks SET worktree_path = ?1 WHERE id = ?2",
                    rusqlite::params![workspace.display().to_string(), tid],
                )?;
                Ok(())
            })
            .unwrap();

        let start_args = json!({
            "task_id": tid,
            "agent": "builder-1",
            "harness": "echo",
            "review_on_finish": true,
        });

        let run1 = run_once(&hub, &headers, tid, &start_args, 1).await;

        // Send back (coordination_manage: task_review_send_back)
        let sent_back = hub
            .send(post_json(
                "/api/tools/coordination_manage",
                &json!({
                    "action": "task_review_send_back",
                    "params": {
                        "task_id": tid,
                        "run_id": run1,
                        "review_generation": 1,
                        "note": "Please verify one more detail.",
                    },
                }),
                &headers,
            ))
            .await;
        assert_eq!(sent_back.status(), 200, "with_policy={with_policy}");
        let sb_body = json_body(sent_back).await;
        assert_eq!(sb_body["status"], "open", "{sb_body}");
        assert_eq!(sb_body["review_generation"], 2, "{sb_body}");

        // Second run + Accept (coordination_manage: task_review_accept)
        let run2 = run_once(&hub, &headers, tid, &start_args, 3).await;
        let accepted = hub
            .send(post_json(
                "/api/tools/coordination_manage",
                &json!({
                    "action": "task_review_accept",
                    "params": {
                        "task_id": tid,
                        "run_id": run2,
                        "review_generation": 3,
                    },
                }),
                &headers,
            ))
            .await;
        assert_eq!(accepted.status(), 200, "with_policy={with_policy}");
        let acc_body = json_body(accepted).await;
        assert_eq!(acc_body["status"], "done", "{acc_body}");
        assert_eq!(acc_body["review_generation"], 4, "{acc_body}");
    }

    // Existing install still on `[profiles] operator = "operator"` (with policy_file
    // configured): not rewritten, `/api/session` advertises the narrower capability
    // map so the UI can warn before the click, and the backend refuses each
    // restricted action with 403.
    let op_home = dir.path().join("legacy-operator-home");
    std::fs::create_dir_all(&op_home).unwrap();
    std::fs::write(op_home.join("policy.yaml"), starter_policy).unwrap();
    let op_toml = last_init_toml
        .replace(&last_home.display().to_string(), &op_home.display().to_string())
        .replace("\"operator\" = \"coordinator\"", "\"operator\" = \"operator\"");
    let op_cfg_path = op_home.join("config.toml");
    std::fs::write(&op_cfg_path, &op_toml).unwrap();

    let mut op_cfg = ua_core::Config::load_from(&op_cfg_path).unwrap();
    assert_eq!(op_cfg.explicit_profile("operator"), Some(ua_core::Profile::Operator));
    op_cfg.public_url = Some("http://127.0.0.1:8765".into());
    op_cfg.ui_cookie_secure = false;

    let op_hub = TestHub::new(op_cfg);
    let op_cookie = op_hub.sign_in("operator").await;
    let op_sess = json_body(op_hub.send(get("/api/session", Some(&op_cookie), None)).await).await;
    assert_eq!(op_sess["profile"], "operator", "{op_sess}");
    assert_eq!(op_sess["enforce_profile"], true, "{op_sess}");
    assert_eq!(op_sess["ui_capabilities"]["dispatch_cancel"], true, "{op_sess}");
    for missing in [
        "dispatch_task",
        "task_add",
        "task_update",
        "message_send",
        "task_review_accept",
        "task_review_send_back",
    ] {
        assert_eq!(op_sess["ui_capabilities"][missing], false, "operator must lack {missing}: {op_sess}");
    }
    let op_csrf = op_sess["csrf_token"].as_str().unwrap().to_string();
    let op_headers = [("cookie", op_cookie.as_str()), ("x-csrf-token", op_csrf.as_str())];

    for (path, body) in [
        ("/api/tools/dispatch_task", json!({ "task_id": 1, "agent": "builder-1", "harness": "echo" })),
        ("/api/tools/task_add", json!({ "title": "Refused under operator" })),
        ("/api/tools/task_update", json!({ "id": 1, "next_owner": "builder-1" })),
        ("/api/tools/message_send", json!({ "act": "request", "to_agent": "builder-1", "body": "hi" })),
        (
            "/api/tools/coordination_manage",
            json!({
                "action": "task_review_accept",
                "params": { "task_id": 1, "run_id": "run-1", "review_generation": 1 },
            }),
        ),
        (
            "/api/tools/coordination_manage",
            json!({
                "action": "task_review_send_back",
                "params": {
                    "task_id": 1,
                    "run_id": "run-1",
                    "review_generation": 1,
                    "note": "feedback",
                },
            }),
        ),
    ] {
        let resp = op_hub.send(post_json(path, &body, &op_headers)).await;
        assert_eq!(resp.status(), 403, "{path} ({body}) must be refused 403 under operator");
        let err = json_body(resp).await;
        assert_eq!(err["error"], "denied", "{path}: {err}");
    }
}
