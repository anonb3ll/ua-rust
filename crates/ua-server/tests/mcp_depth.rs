//! End-to-end Streamable HTTP `/mcp` authorization-equivalence tests for
//! MCP Resources (task #2720, slice 1: tasks and memory notes):
//! - `initialize` advertises `tools` and `resources`;
//! - authorization equivalence: reading a hidden memory note (another
//!   organization, or below the caller's visibility in the same organization)
//!   via `resources/read` fails with the exact same error payload as
//!   `tools/call` `memory_get`, and reading another organization's task packet
//!   via `resources/read` answers `not_found` (`-32002`) identically to
//!   `tools/call` `session_packet` rather than `forbidden`;
//! - profile enforcement: an enforced `Profile::Operator` caller (which lacks
//!   `session_packet`) does not see `ua://tasks/{id}/packet` in
//!   `resources/templates/list` and is refused `profile_denied` on
//!   `resources/read` identically to `tools/call`;
//! - every resource read passes through `Registry::call` and leaves governed
//!   `tool_calls` audit rows.

#![cfg(feature = "mcp-server")]

mod common;

use axum::http::StatusCode;
use common::{TestHub, post_json, text_body};
use secrecy::SecretString;
use serde_json::{Value, json};

const ORG_B: &str = "org-b";
const TOKEN_A1: &str = "mcp-depth-a1-token-not-real-0123456789ab";
const TOKEN_A2: &str = "mcp-depth-a2-token-not-real-0123456789ab";
const TOKEN_OP: &str = "mcp-depth-op-token-not-real-0123456789ab";
const TOKEN_B1: &str = "mcp-depth-b1-token-not-real-0123456789ab";

const MCP_RESOURCE_NOT_FOUND: i64 = -32002;
const MCP_INVALID_REQUEST: i64 = -32600;

fn digest(v: &str) -> String {
    ua_tools::families::tokens::digest(v)
}

/// Extract the JSON-RPC response payload from either `application/json` or
/// SSE (`data: {...}`) Streamable HTTP responses.
fn parse_mcp_body(body: &str) -> Value {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).unwrap_or_else(|e| panic!("invalid JSON body ({e}): {body}"));
    }
    for line in trimmed.lines() {
        if let Some(data) = line.strip_prefix("data:").map(str::trim)
            && data.starts_with('{')
        {
            return serde_json::from_str(data).unwrap_or_else(|e| panic!("invalid SSE JSON ({e}): {body}"));
        }
    }
    panic!("no JSON-RPC payload found in /mcp response: {body:?}");
}

/// Open an MCP Streamable HTTP session (`initialize` + `notifications/initialized`)
/// and return `(session_id, initialize_result)`.
async fn mcp_open(hub: &TestHub, token: &str) -> (String, Value) {
    let auth = format!("Bearer {token}");
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "mcp-depth-test", "version": "0.1" }
        }
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &init,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sid = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("mcp-session-id header")
        .to_string();
    let init_json = parse_mcp_body(&text_body(resp).await);
    assert!(init_json.get("error").is_none(), "initialize failed: {init_json}");

    let initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    });
    let resp2 = hub
        .send(post_json(
            "/mcp",
            &initialized,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", sid.as_str()),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert!(
        resp2.status() == StatusCode::ACCEPTED || resp2.status() == StatusCode::OK,
        "notifications/initialized status: {}",
        resp2.status()
    );
    (sid, init_json["result"].clone())
}

async fn mcp_rpc(hub: &TestHub, token: &str, sid: &str, id: u64, method: &str, params: Value) -> Value {
    let auth = format!("Bearer {token}");
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    let resp = hub
        .send(post_json(
            "/mcp",
            &req,
            &[
                ("authorization", auth.as_str()),
                ("accept", "application/json, text/event-stream"),
                ("mcp-session-id", sid),
                ("host", "localhost"),
            ],
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::OK, "method={method}");
    parse_mcp_body(&text_body(resp).await)
}

/// Call a tool via MCP `tools/call` and return its structured error JSON when
/// `isError == true`.
async fn mcp_tool_err(hub: &TestHub, token: &str, sid: &str, id: u64, name: &str, arguments: Value) -> Value {
    let resp =
        mcp_rpc(hub, token, sid, id, "tools/call", json!({ "name": name, "arguments": arguments })).await;
    assert_eq!(resp["result"]["isError"], true, "expected tools/call {name} error, got: {resp}");
    resp["result"]["structuredContent"].clone()
}

async fn api_ok(hub: &TestHub, token: &str, tool: &str, args: Value) -> Value {
    let auth = format!("Bearer {token}");
    let resp =
        hub.send(post_json(&format!("/api/tools/{tool}"), &args, &[("authorization", auth.as_str())])).await;
    let status = resp.status();
    let body = text_body(resp).await;
    assert_eq!(status, StatusCode::OK, "{tool} failed ({status}): {body}");
    serde_json::from_str(&body).unwrap()
}

fn build_hub() -> TestHub {
    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("builder-2".into(), "developer".into());
    cfg.profiles.insert("restricted-op".into(), "operator".into());
    cfg.agent_tokens = Some(SecretString::from(format!(
        "builder-1:{TOKEN_A1},builder-2:{TOKEN_A2},restricted-op:{TOKEN_OP}"
    )));

    let hub = TestHub::new(cfg);
    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', 'active', '[\"developer\"]', '2026-01-01T00:00:00+00:00')",
                rusqlite::params![ORG_B],
            )?;
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
                 VALUES (?1, 'orgb-builder', ?2, '2026-01-01T00:00:00+00:00')",
                rusqlite::params![ORG_B, digest(TOKEN_B1)],
            )?;
            Ok(())
        })
        .unwrap();
    hub
}

#[tokio::test]
async fn mcp_task_and_memory_resources_match_tool_authorization_and_visibility() {
    let hub = build_hub();

    // Register real agent principal IDs for builder-1 and builder-2 so private
    // memory ownership binds to an immutable principal id.
    let _ =
        api_ok(&hub, TOKEN_A1, "session_start", json!({ "agent": "builder-1", "kind": "interactive" })).await;
    let _ =
        api_ok(&hub, TOKEN_A2, "session_start", json!({ "agent": "builder-2", "kind": "interactive" })).await;

    // Seed Org A (default): one open task, one shared memory note, one private memory note.
    let task_a = api_ok(&hub, TOKEN_A1, "task_add", json!({ "title": "Org A audit work" })).await;
    let task_a_id = task_a["id"].as_i64().unwrap();
    let mem_shared = api_ok(
        &hub,
        TOKEN_A1,
        "memory_save",
        json!({
            "title": "Architecture Decision 1",
            "content": "All harnesses route through one governed MCP door.",
            "visibility": "org"
        }),
    )
    .await;
    let mem_shared_id = mem_shared["id"].as_str().unwrap().to_string();
    let mem_private = api_ok(
        &hub,
        TOKEN_A1,
        "memory_save",
        json!({
            "title": "Builder 1 Private Scratchpad",
            "content": "Private personal draft note for builder-1 only.",
            "visibility": "private"
        }),
    )
    .await;
    let mem_private_id = mem_private["id"].as_str().unwrap().to_string();

    // Seed Org B: one open task and one shared memory note.
    let _task_b = api_ok(&hub, TOKEN_B1, "task_add", json!({ "title": "Org B secret roadmap" })).await;
    let _mem_b = api_ok(
        &hub,
        TOKEN_B1,
        "memory_save",
        json!({
            "title": "Org B Shared Note",
            "content": "Org B only operational knowledge.",
            "visibility": "org"
        }),
    )
    .await;

    // 1. Capabilities advertise tools and resources.
    let (sid_a1, init_a1) = mcp_open(&hub, TOKEN_A1).await;
    assert!(init_a1["capabilities"]["tools"].is_object(), "{init_a1}");
    assert!(init_a1["capabilities"]["resources"].is_object(), "{init_a1}");

    // 2. Equivalence: cross-org memory read via URI fails identically to `memory_get`
    //    (not_found / -32002, never forbidden).
    let (sid_b1, _) = mcp_open(&hub, TOKEN_B1).await;
    let b_tool_mem_err =
        mcp_tool_err(&hub, TOKEN_B1, &sid_b1, 2, "memory_get", json!({ "id": mem_shared_id })).await;
    let b_res_mem_err = mcp_rpc(
        &hub,
        TOKEN_B1,
        &sid_b1,
        3,
        "resources/read",
        json!({ "uri": format!("ua://memory/{mem_shared_id}") }),
    )
    .await;
    assert_eq!(b_res_mem_err["error"]["code"], MCP_RESOURCE_NOT_FOUND, "{b_res_mem_err}");
    assert_eq!(b_res_mem_err["error"]["data"], b_tool_mem_err, "resource error drifted from memory_get");
    assert_eq!(b_tool_mem_err["error"], "not_found");

    // 3. Equivalence: same-org below-visibility (private) memory read via URI
    //    fails identically to `memory_get` (not_found / -32002).
    let (sid_a2, _) = mcp_open(&hub, TOKEN_A2).await;
    let a2_tool_priv_err =
        mcp_tool_err(&hub, TOKEN_A2, &sid_a2, 2, "memory_get", json!({ "id": mem_private_id })).await;
    let a2_res_priv_err = mcp_rpc(
        &hub,
        TOKEN_A2,
        &sid_a2,
        3,
        "resources/read",
        json!({ "uri": format!("ua://memory/{mem_private_id}") }),
    )
    .await;
    assert_eq!(a2_res_priv_err["error"]["code"], MCP_RESOURCE_NOT_FOUND, "{a2_res_priv_err}");
    assert_eq!(
        a2_res_priv_err["error"]["data"], a2_tool_priv_err,
        "private-note resource error drifted from memory_get"
    );
    assert_eq!(a2_tool_priv_err["error"], "not_found");

    // Same-org peer also never sees the private note in list or search resources.
    let a2_recent =
        mcp_rpc(&hub, TOKEN_A2, &sid_a2, 4, "resources/read", json!({ "uri": "ua://memory/recent" })).await;
    let a2_recent_text = a2_recent["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(a2_recent_text.contains("Architecture Decision 1"), "{a2_recent_text}");
    assert!(!a2_recent_text.contains("Builder 1 Private Scratchpad"), "{a2_recent_text}");
    let a2_search = mcp_rpc(
        &hub,
        TOKEN_A2,
        &sid_a2,
        5,
        "resources/read",
        json!({ "uri": "ua://memory/search/Scratchpad" }),
    )
    .await;
    let a2_search_text = a2_search["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(!a2_search_text.contains("Builder 1 Private Scratchpad"), "{a2_search_text}");

    // 4. Equivalence: cross-org task packet read via URI answers `not_found`
    //    (-32002) identically to `session_packet`, never `forbidden`.
    let b_tool_task_err =
        mcp_tool_err(&hub, TOKEN_B1, &sid_b1, 4, "session_packet", json!({ "task_id": task_a_id })).await;
    let b_res_task_err = mcp_rpc(
        &hub,
        TOKEN_B1,
        &sid_b1,
        5,
        "resources/read",
        json!({ "uri": format!("ua://tasks/{task_a_id}/packet") }),
    )
    .await;
    assert_eq!(b_res_task_err["error"]["code"], MCP_RESOURCE_NOT_FOUND, "{b_res_task_err}");
    assert_eq!(
        b_res_task_err["error"]["data"], b_tool_task_err,
        "cross-org task resource error drifted from session_packet"
    );
    assert_eq!(b_tool_task_err["error"], "not_found");

    // 5. Authorized listing and scoped reads for Org A owner (builder-1) and Org B.
    let res_list = mcp_rpc(&hub, TOKEN_A1, &sid_a1, 2, "resources/list", json!({})).await;
    let uris: Vec<&str> = res_list["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["uri"].as_str())
        .collect();
    assert_eq!(uris, vec!["ua://tasks/open", "ua://tasks/doing", "ua://memory/recent"]);

    let tmpl_list = mcp_rpc(&hub, TOKEN_A1, &sid_a1, 3, "resources/templates/list", json!({})).await;
    let tmpls: Vec<&str> = tmpl_list["result"]["resourceTemplates"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["uriTemplate"].as_str())
        .collect();
    assert_eq!(tmpls, vec!["ua://tasks/{id}/packet", "ua://memory/{id}", "ua://memory/search/{query}"]);

    let a_tasks =
        mcp_rpc(&hub, TOKEN_A1, &sid_a1, 4, "resources/read", json!({ "uri": "ua://tasks/open" })).await;
    let a_tasks_text = a_tasks["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(a_tasks_text.contains("Org A audit work"), "{a_tasks_text}");
    assert!(!a_tasks_text.contains("Org B secret roadmap"), "cross-org task leaked: {a_tasks_text}");

    let a_packet = mcp_rpc(
        &hub,
        TOKEN_A1,
        &sid_a1,
        5,
        "resources/read",
        json!({ "uri": format!("ua://tasks/{task_a_id}/packet") }),
    )
    .await;
    let a_packet_text = a_packet["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(a_packet_text.contains("Org A audit work"), "{a_packet_text}");

    // Owner CAN read its own private memory note by URI.
    let a_priv = mcp_rpc(
        &hub,
        TOKEN_A1,
        &sid_a1,
        6,
        "resources/read",
        json!({ "uri": format!("ua://memory/{mem_private_id}") }),
    )
    .await;
    assert!(
        a_priv["result"]["contents"][0]["text"].as_str().unwrap().contains("Builder 1 Private Scratchpad"),
        "{a_priv}"
    );

    let a_search = mcp_rpc(
        &hub,
        TOKEN_A1,
        &sid_a1,
        7,
        "resources/read",
        json!({ "uri": "ua://memory/search/governed%20MCP" }),
    )
    .await;
    let a_search_text = a_search["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(a_search_text.contains("Architecture Decision 1"), "{a_search_text}");
    assert!(!a_search_text.contains("Org B Shared Note"), "{a_search_text}");

    let b_tasks =
        mcp_rpc(&hub, TOKEN_B1, &sid_b1, 6, "resources/read", json!({ "uri": "ua://tasks/open" })).await;
    let b_tasks_text = b_tasks["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(b_tasks_text.contains("Org B secret roadmap"), "{b_tasks_text}");
    assert!(!b_tasks_text.contains("Org A audit work"), "cross-org leak into Org B: {b_tasks_text}");

    // 6. Profile enforcement equivalence: enforced `Profile::Operator` lacks
    //    `session_packet`, so `ua://tasks/{id}/packet` is omitted from
    //    `resources/templates/list` and fails identically to `tools/call`.
    let (sid_op, _) = mcp_open(&hub, TOKEN_OP).await;
    let op_tmpls = mcp_rpc(&hub, TOKEN_OP, &sid_op, 2, "resources/templates/list", json!({})).await;
    let op_tmpl_uris: Vec<&str> = op_tmpls["result"]["resourceTemplates"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["uriTemplate"].as_str())
        .collect();
    assert!(!op_tmpl_uris.contains(&"ua://tasks/{id}/packet"), "{op_tmpl_uris:?}");
    assert!(op_tmpl_uris.contains(&"ua://memory/{id}"), "{op_tmpl_uris:?}");

    let op_tool_err =
        mcp_tool_err(&hub, TOKEN_OP, &sid_op, 3, "session_packet", json!({ "task_id": task_a_id })).await;
    let op_res_err = mcp_rpc(
        &hub,
        TOKEN_OP,
        &sid_op,
        4,
        "resources/read",
        json!({ "uri": format!("ua://tasks/{task_a_id}/packet") }),
    )
    .await;
    assert_eq!(op_res_err["error"]["code"], MCP_INVALID_REQUEST, "{op_res_err}");
    assert_eq!(
        op_res_err["error"]["data"], op_tool_err,
        "profile_denied resource error drifted from session_packet"
    );
    assert_eq!(op_tool_err["reason_code"], "profile_denied", "{op_tool_err}");

    // 7. Every resource read passed through Registry::call and left governed
    //    `tool_calls` audit rows.
    let audited_tools: Vec<String> = hub
        .state
        .hub
        .db()
        .read(|c| {
            let mut s = c.prepare(
                "SELECT DISTINCT tool FROM tool_calls WHERE caller = 'builder-1' AND transport = 'mcp'",
            )?;
            let rows = s.query_map([], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    for expected in ["task_list", "session_packet", "memory_get", "memory_search"] {
        assert!(
            audited_tools.iter().any(|t| t == expected),
            "missing governed tool_calls audit row for {expected}: {audited_tools:?}"
        );
    }
}

#[tokio::test]
async fn mcp_org_skill_prompts_enforce_isolation_yanks_profile_and_audit() {
    let mut cfg = common::config();
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("op-restricted".into(), "operator".into());
    let hub = TestHub::new(cfg);

    let seed_skill = |org: &str, name: &str, version: i64, content: &str| {
        let hash = digest(content);
        let (org, name, content) = (org.to_string(), name.to_string(), content.to_string());
        hub.state
            .hub
            .db()
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO skill_versions \
                     (org_id, name, version, content_hash, source, content, published_by, published_at) \
                     VALUES (?1, ?2, ?3, ?4, 'test', ?5, 'operator', '2026-12-12T00:00:00+00:00')",
                    rusqlite::params![org, name, version, hash, content],
                )?;
                Ok(())
            })
            .unwrap();
    };

    hub.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, memory_default_visibility, created_at) \
                 VALUES (?1, ?1, 'Org B', '[\"developer\",\"operator\"]', 'org', '2026-01-01T00:00:00+00:00')",
                [ORG_B],
            )?;
            let now = "2026-01-01T00:00:00+00:00";
            for (tok, label, org) in [
                (TOKEN_A1, "builder-1", ua_core::DEFAULT_ORG),
                (TOKEN_OP, "op-restricted", ua_core::DEFAULT_ORG),
                (TOKEN_B1, "orgb-builder", ORG_B),
            ] {
                tx.execute(
                    "INSERT INTO agent_tokens (org_id, token_hash, agent_label, issued_by, issued_at, status) \
                     VALUES (?1, ?2, ?3, 'test', ?4, 'active')",
                    rusqlite::params![org, digest(tok), label, now],
                )?;
            }
            Ok(())
        })
        .unwrap();

    // Seed Org A skills: `release-check` v1 (live), `release-check` v2 (yanked),
    // and Org B skill: `orgb-deploy` v1 + `release-check` v1 (independent org copy).
    let a_v1 = "---\nname: release-check\ndescription: Org A v1\n---\nOrg A release checklist v1.\n";
    let a_v2 = "---\nname: release-check\ndescription: Org A v2\n---\nOrg A yanked release checklist v2.\n";
    let b_only = "---\nname: orgb-deploy\ndescription: Org B only\n---\nOrg B confidential deploy guide.\n";
    let b_same =
        "---\nname: release-check\ndescription: Org B v1\n---\nOrg B independent release checklist v1.\n";
    seed_skill(ua_core::DEFAULT_ORG, "release-check", 1, a_v1);
    seed_skill(ua_core::DEFAULT_ORG, "release-check", 2, a_v2);
    seed_skill(ORG_B, "orgb-deploy", 1, b_only);
    seed_skill(ORG_B, "release-check", 1, b_same);

    // Yank Org A `release-check` v2.
    let a_v2_hash = digest(a_v2);
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO skill_version_yanks (org_id, name, version, content_hash, yanked_by, yanked_at, reason) \
                 VALUES ('default', 'release-check', 2, ?1, 'operator', '2026-12-12T00:05:00+00:00', 'superseded')",
                [a_v2_hash],
            )?;
            Ok(())
        })
        .unwrap();

    // 1. `initialize` advertises `prompts` alongside `tools` and `resources`.
    let (sid_a1, init_a1) = mcp_open(&hub, TOKEN_A1).await;
    assert!(init_a1["capabilities"]["prompts"].is_object(), "missing prompts capability: {init_a1}");

    // 2. `prompts/list` in Org A lists `skill:release-check@1` only (omits yanked v2 and Org B skills).
    let list_a = mcp_rpc(&hub, TOKEN_A1, &sid_a1, 2, "prompts/list", json!({})).await;
    let names_a: Vec<&str> =
        list_a["result"]["prompts"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
    assert_eq!(names_a, vec!["skill:release-check@1"], "Org A prompts/list wrong: {list_a}");

    // 3. `prompts/get` returns Org A's exact reviewed content for `skill:release-check@1`.
    let got_a =
        mcp_rpc(&hub, TOKEN_A1, &sid_a1, 3, "prompts/get", json!({ "name": "skill:release-check@1" })).await;
    assert!(got_a.get("error").is_none(), "prompts/get failed: {got_a}");
    assert_eq!(got_a["result"]["messages"][0]["role"], "user");
    assert_eq!(got_a["result"]["messages"][0]["content"]["text"], a_v1);

    // 4. Yanked version refusal equivalence (`prompts/get` matches `tools/call skill_registry(get)`).
    let tool_yank_err = mcp_tool_err(
        &hub,
        TOKEN_A1,
        &sid_a1,
        4,
        "skill_registry",
        json!({ "action": "get", "params": { "name": "release-check", "version": 2 } }),
    )
    .await;
    let prompt_yank_err =
        mcp_rpc(&hub, TOKEN_A1, &sid_a1, 5, "prompts/get", json!({ "name": "skill:release-check@2" })).await;
    assert_eq!(prompt_yank_err["error"]["code"], MCP_INVALID_REQUEST, "{prompt_yank_err}");
    assert_eq!(
        prompt_yank_err["error"]["data"], tool_yank_err,
        "yanked prompt error drifted from skill_registry(get)"
    );
    assert_eq!(tool_yank_err["reason_code"], "yanked", "{tool_yank_err}");

    // 5. Cross-org isolation: Org A cannot see or fetch Org B's `orgb-deploy@1`
    //    (answers `not_found` `-32002` identically to `skill_registry(get)`),
    //    and Org B's `skill:release-check@1` resolves to Org B's own content.
    let tool_cross_err = mcp_tool_err(
        &hub,
        TOKEN_A1,
        &sid_a1,
        6,
        "skill_registry",
        json!({ "action": "get", "params": { "name": "orgb-deploy", "version": 1 } }),
    )
    .await;
    let prompt_cross_err =
        mcp_rpc(&hub, TOKEN_A1, &sid_a1, 7, "prompts/get", json!({ "name": "skill:orgb-deploy@1" })).await;
    assert_eq!(prompt_cross_err["error"]["code"], MCP_RESOURCE_NOT_FOUND, "{prompt_cross_err}");
    assert_eq!(
        prompt_cross_err["error"]["data"], tool_cross_err,
        "cross-org prompt error drifted from skill_registry(get)"
    );

    let (sid_b1, _) = mcp_open(&hub, TOKEN_B1).await;
    let list_b = mcp_rpc(&hub, TOKEN_B1, &sid_b1, 2, "prompts/list", json!({})).await;
    let names_b: Vec<&str> =
        list_b["result"]["prompts"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
    assert_eq!(names_b, vec!["skill:orgb-deploy@1", "skill:release-check@1"], "{list_b}");
    let got_b =
        mcp_rpc(&hub, TOKEN_B1, &sid_b1, 3, "prompts/get", json!({ "name": "skill:release-check@1" })).await;
    assert_eq!(got_b["result"]["messages"][0]["content"]["text"], b_same);

    // 6. Profile enforcement & zero-existence-leak: enforced `Profile::Operator` lacks
    //    `skill_registry`, so `prompts/list` returns empty and `prompts/get` fails with
    //    the exact same `profile_denied` payload as `tools/call skill_registry`.
    let (sid_op, _) = mcp_open(&hub, TOKEN_OP).await;
    let list_op = mcp_rpc(&hub, TOKEN_OP, &sid_op, 2, "prompts/list", json!({})).await;
    assert!(list_op["result"]["prompts"].as_array().unwrap().is_empty(), "existence leak for op: {list_op}");

    let op_tool_err = mcp_tool_err(
        &hub,
        TOKEN_OP,
        &sid_op,
        3,
        "skill_registry",
        json!({ "action": "get", "params": { "name": "release-check", "version": 1 } }),
    )
    .await;
    let op_prompt_err =
        mcp_rpc(&hub, TOKEN_OP, &sid_op, 4, "prompts/get", json!({ "name": "skill:release-check@1" })).await;
    assert_eq!(op_prompt_err["error"]["code"], MCP_INVALID_REQUEST, "{op_prompt_err}");
    assert_eq!(
        op_prompt_err["error"]["data"], op_tool_err,
        "profile_denied prompt error drifted from skill_registry(get)"
    );
    assert_eq!(op_tool_err["reason_code"], "profile_denied", "{op_tool_err}");

    // 7. Malformed/unpinned prompt names fail closed with invalid_params (`-32602`).
    for bad in ["release-check@1", "skill:release-check", "skill:release-check@0", "skill:bad/name@1"] {
        let err = mcp_rpc(&hub, TOKEN_A1, &sid_a1, 8, "prompts/get", json!({ "name": bad })).await;
        assert_eq!(err["error"]["code"], -32602, "bad prompt {bad:?} must be invalid_params: {err}");
    }

    // 8. Governed `tool_calls` audit trail records `skill_registry` reads from `prompts/get`.
    let count: i64 = hub
        .state
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM tool_calls WHERE caller = 'builder-1' AND transport = 'mcp' AND tool = 'skill_registry'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert!(count >= 4, "expected governed skill_registry audit rows for prompts/list+get, got {count}");
}
