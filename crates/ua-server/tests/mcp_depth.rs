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

    // 4b. Equivalence: cross-org task context-pack read via URI answers `not_found`
    //     (-32002) identically to `context_pack`.
    let b_tool_cp_err = mcp_tool_err(
        &hub,
        TOKEN_B1,
        &sid_b1,
        14,
        "context_pack",
        json!({ "task_id": task_a_id, "budget": 1500 }),
    )
    .await;
    let b_res_cp_err = mcp_rpc(
        &hub,
        TOKEN_B1,
        &sid_b1,
        15,
        "resources/read",
        json!({ "uri": format!("ua://tasks/{task_a_id}/context-pack") }),
    )
    .await;
    assert_eq!(b_res_cp_err["error"]["code"], MCP_RESOURCE_NOT_FOUND, "{b_res_cp_err}");
    assert_eq!(
        b_res_cp_err["error"]["data"], b_tool_cp_err,
        "cross-org task context-pack resource error drifted from context_pack"
    );
    assert_eq!(b_tool_cp_err["error"], "not_found");

    // 5. Authorized listing and scoped reads for Org A owner (builder-1) and Org B.
    let res_list = mcp_rpc(&hub, TOKEN_A1, &sid_a1, 2, "resources/list", json!({})).await;
    let uris: Vec<&str> = res_list["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["uri"].as_str())
        .collect();
    assert_eq!(
        uris,
        vec![
            "ua://tasks/open",
            "ua://tasks/doing",
            "ua://memory/recent",
            "ua://memory/context-pack",
            "ua://plans",
            "ua://vault/notes",
            "ua://org/chart",
            "ua://org/members",
        ]
    );

    let tmpl_list = mcp_rpc(&hub, TOKEN_A1, &sid_a1, 3, "resources/templates/list", json!({})).await;
    let tmpls: Vec<&str> = tmpl_list["result"]["resourceTemplates"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["uriTemplate"].as_str())
        .collect();
    assert_eq!(
        tmpls,
        vec![
            "ua://tasks/{id}/packet",
            "ua://tasks/{id}/context-pack",
            "ua://memory/context-pack/{query}",
            "ua://memory/{id}",
            "ua://memory/search/{query}",
            "ua://plans/{id}",
            "ua://vault/notes/{path}",
        ]
    );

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

    // Context-pack MCP resources: static default (hook mode: omits raw `items`), task-scoped, and query-scoped.
    let a_cp_default =
        mcp_rpc(&hub, TOKEN_A1, &sid_a1, 8, "resources/read", json!({ "uri": "ua://memory/context-pack" }))
            .await;
    let a_cp_default_text = a_cp_default["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(a_cp_default_text.contains("\"hook_block\""), "{a_cp_default_text}");
    assert!(
        !a_cp_default_text.contains("\"items\""),
        "hook resource must not expose raw items: {a_cp_default_text}"
    );
    assert!(!a_cp_default_text.contains("Org B Shared Note"), "{a_cp_default_text}");

    let a_cp_task = mcp_rpc(
        &hub,
        TOKEN_A1,
        &sid_a1,
        9,
        "resources/read",
        json!({ "uri": format!("ua://tasks/{task_a_id}/context-pack") }),
    )
    .await;
    let a_cp_task_text = a_cp_task["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(a_cp_task_text.contains("\"items\""), "{a_cp_task_text}");
    assert!(!a_cp_task_text.contains("Org B Shared Note"), "{a_cp_task_text}");

    let a_cp_query = mcp_rpc(
        &hub,
        TOKEN_A1,
        &sid_a1,
        10,
        "resources/read",
        json!({ "uri": "ua://memory/context-pack/governed%20MCP" }),
    )
    .await;
    let a_cp_query_text = a_cp_query["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(a_cp_query_text.contains("Architecture Decision 1"), "{a_cp_query_text}");
    assert!(!a_cp_query_text.contains("Org B Shared Note"), "{a_cp_query_text}");

    // Peer in Org A does not see builder-1's private note via context-pack query resource.
    let a2_cp_query = mcp_rpc(
        &hub,
        TOKEN_A2,
        &sid_a2,
        6,
        "resources/read",
        json!({ "uri": "ua://memory/context-pack/Scratchpad" }),
    )
    .await;
    let a2_cp_query_text = a2_cp_query["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(!a2_cp_query_text.contains("Builder 1 Private Scratchpad"), "{a2_cp_query_text}");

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
    for expected in ["task_list", "session_packet", "context_pack", "memory_get", "memory_search"] {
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

#[tokio::test]
async fn mcp_plans_vault_and_org_resources_match_tool_authorization_and_visibility() {
    struct TempVault(std::path::PathBuf);
    impl Drop for TempVault {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let vault_dir =
        TempVault(std::env::temp_dir().join(format!("ua-mcp-depth-vault-{}-{nanos}", std::process::id())));
    std::fs::create_dir_all(vault_dir.0.join("Wiki")).unwrap();
    std::fs::write(vault_dir.0.join("Wiki/Architecture.md"), "# Architecture\nGoverned MCP door.\n").unwrap();

    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.vault_path = Some(vault_dir.0.clone());
    cfg.profiles.insert("builder-1".into(), "developer".into());
    cfg.profiles.insert("restricted-op".into(), "operator".into());
    cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{TOKEN_A1},restricted-op:{TOKEN_OP}")));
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

    // Seed Org A plan and Org B plan.
    let plan_a = api_ok(
        &hub,
        TOKEN_A1,
        "plan_manage",
        json!({ "action": "create", "params": { "goal": "Org A Release Plan", "steps": ["Ship MCP resources"] } }),
    )
    .await;
    let plan_a_id = plan_a["plan_id"].as_str().unwrap().to_string();
    let _plan_b = api_ok(
        &hub,
        TOKEN_B1,
        "plan_manage",
        json!({ "action": "create", "params": { "goal": "Org B Secret Plan", "steps": ["Private org B step"] } }),
    )
    .await;

    let (sid_a1, _) = mcp_open(&hub, TOKEN_A1).await;
    let (sid_b1, _) = mcp_open(&hub, TOKEN_B1).await;
    let (sid_op, _) = mcp_open(&hub, TOKEN_OP).await;

    // 1. Plans: Org A lists only Org A plans and reads its plan by URI; Org B reading Org A's plan
    //    fails with the exact same `not_found` (-32002) error as `tools/call plan_get`.
    let a_plans = mcp_rpc(&hub, TOKEN_A1, &sid_a1, 2, "resources/read", json!({ "uri": "ua://plans" })).await;
    let a_plans_text = a_plans["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(a_plans_text.contains("Org A Release Plan"), "{a_plans_text}");
    assert!(!a_plans_text.contains("Org B Secret Plan"), "cross-org plan leaked: {a_plans_text}");

    let a_plan = mcp_rpc(
        &hub,
        TOKEN_A1,
        &sid_a1,
        3,
        "resources/read",
        json!({ "uri": format!("ua://plans/{plan_a_id}") }),
    )
    .await;
    assert!(
        a_plan["result"]["contents"][0]["text"].as_str().unwrap().contains("Ship MCP resources"),
        "{a_plan}"
    );

    let b_tool_plan_err = mcp_tool_err(
        &hub,
        TOKEN_B1,
        &sid_b1,
        2,
        "plan_manage",
        json!({ "action": "get", "params": { "plan_id": plan_a_id } }),
    )
    .await;
    let b_res_plan_err = mcp_rpc(
        &hub,
        TOKEN_B1,
        &sid_b1,
        3,
        "resources/read",
        json!({ "uri": format!("ua://plans/{plan_a_id}") }),
    )
    .await;
    assert_eq!(b_res_plan_err["error"]["code"], MCP_RESOURCE_NOT_FOUND, "{b_res_plan_err}");
    assert_eq!(b_res_plan_err["error"]["data"], b_tool_plan_err, "plan resource error drifted from plan_get");
    assert_eq!(b_tool_plan_err["error"], "not_found");

    // 2. Vault notes: default-org caller lists and reads vault notes by path (raw slash and percent-encoded);
    //    path traversal fails identically to `vault_read`, and another org fails identically to `vault_list`.
    let a_vault_list =
        mcp_rpc(&hub, TOKEN_A1, &sid_a1, 4, "resources/read", json!({ "uri": "ua://vault/notes" })).await;
    let a_vault_list_text = a_vault_list["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(a_vault_list_text.contains("Wiki/Architecture.md"), "{a_vault_list_text}");

    for uri in ["ua://vault/notes/Wiki/Architecture.md", "ua://vault/notes/Wiki%2FArchitecture.md"] {
        let note = mcp_rpc(&hub, TOKEN_A1, &sid_a1, 5, "resources/read", json!({ "uri": uri })).await;
        assert!(
            note["result"]["contents"][0]["text"].as_str().unwrap().contains("Governed MCP door."),
            "uri={uri}: {note}"
        );
    }

    let trav_tool_err =
        mcp_tool_err(&hub, TOKEN_A1, &sid_a1, 6, "vault_read", json!({ "path": "../outside.md" })).await;
    let trav_res_err = mcp_rpc(
        &hub,
        TOKEN_A1,
        &sid_a1,
        7,
        "resources/read",
        json!({ "uri": "ua://vault/notes/..%2Foutside.md" }),
    )
    .await;
    assert_eq!(
        trav_res_err["error"]["data"], trav_tool_err,
        "vault traversal resource error drifted from vault_read"
    );

    let b_vault_tool_err =
        mcp_tool_err(&hub, TOKEN_B1, &sid_b1, 4, "vault_list", json!({ "glob": "**/*.md" })).await;
    let b_vault_res_err =
        mcp_rpc(&hub, TOKEN_B1, &sid_b1, 5, "resources/read", json!({ "uri": "ua://vault/notes" })).await;
    assert_eq!(
        b_vault_res_err["error"]["data"], b_vault_tool_err,
        "cross-org vault_list resource error drifted from vault_list"
    );

    // 3. Org chart and members: `ua://org/chart` succeeds for Org A and Org B scoped to their own org;
    //    `ua://org/members` refuses agent caller identically to `tools/call org_member_list`.
    let a_chart =
        mcp_rpc(&hub, TOKEN_A1, &sid_a1, 8, "resources/read", json!({ "uri": "ua://org/chart" })).await;
    assert!(a_chart.get("error").is_none(), "{a_chart}");
    let a_chart_val: Value =
        serde_json::from_str(a_chart["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert!(a_chart_val.get("offices").is_some(), "{a_chart_val}");

    let a_members_tool_err = mcp_tool_err(&hub, TOKEN_A1, &sid_a1, 9, "org_member_list", json!({})).await;
    let a_members_res_err =
        mcp_rpc(&hub, TOKEN_A1, &sid_a1, 10, "resources/read", json!({ "uri": "ua://org/members" })).await;
    assert_eq!(a_members_res_err["error"]["code"], MCP_INVALID_REQUEST, "{a_members_res_err}");
    assert_eq!(
        a_members_res_err["error"]["data"], a_members_tool_err,
        "org_members resource error drifted from org_member_list"
    );

    // 4. Profile enforcement: enforced `Profile::Operator` lacks `plan_list`, `plan_get`, `vault_list`,
    //    `vault_read`, `org_registry_read`, and `org_member_list`, so none appear in listings and
    //    reads fail with `profile_denied` identically to `tools/call`.
    let op_res = mcp_rpc(&hub, TOKEN_OP, &sid_op, 2, "resources/list", json!({})).await;
    let op_uris: Vec<&str> =
        op_res["result"]["resources"].as_array().unwrap().iter().filter_map(|r| r["uri"].as_str()).collect();
    for hidden in ["ua://plans", "ua://vault/notes", "ua://org/chart", "ua://org/members"] {
        assert!(!op_uris.contains(&hidden), "restricted-op should not see {hidden}: {op_uris:?}");
    }
    let op_tmpls_resp = mcp_rpc(&hub, TOKEN_OP, &sid_op, 3, "resources/templates/list", json!({})).await;
    let op_tmpls: Vec<&str> = op_tmpls_resp["result"]["resourceTemplates"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["uriTemplate"].as_str())
        .collect();
    for hidden in ["ua://plans/{id}", "ua://vault/notes/{path}"] {
        assert!(!op_tmpls.contains(&hidden), "restricted-op should not see {hidden}: {op_tmpls:?}");
    }

    let op_plan_tool_err = mcp_tool_err(
        &hub,
        TOKEN_OP,
        &sid_op,
        4,
        "plan_manage",
        json!({ "action": "list", "params": { "status": "active" } }),
    )
    .await;
    let op_plan_res_err =
        mcp_rpc(&hub, TOKEN_OP, &sid_op, 5, "resources/read", json!({ "uri": "ua://plans" })).await;
    assert_eq!(op_plan_res_err["error"]["code"], MCP_INVALID_REQUEST, "{op_plan_res_err}");
    assert_eq!(op_plan_res_err["error"]["data"], op_plan_tool_err);
    assert_eq!(op_plan_tool_err["reason_code"], "profile_denied", "{op_plan_tool_err}");

    // 5. Governed `tool_calls` audit trail records every new backing tool under `transport = 'mcp'`.
    for tool in ["plan_manage", "vault_list", "vault_read", "org_registry_read"] {
        let n: i64 = hub
            .state
            .hub
            .db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM tool_calls WHERE caller = 'builder-1' AND transport = 'mcp' AND tool = ?1",
                    [tool],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert!(n >= 1, "expected governed tool_calls audit row for {tool}, got {n}");
    }
}

#[cfg(feature = "otel")]
mod otel_tests {
    use std::sync::OnceLock;
    use std::time::Duration;

    use axum::body::Bytes;
    use axum::http::StatusCode;
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use opentelemetry_proto::tonic::common::v1::any_value;
    use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, Span, span::SpanKind};
    use prost::Message;
    use secrecy::SecretString;
    use serde_json::{Value, json};
    use tokio::sync::{Mutex, MutexGuard, mpsc};
    use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

    use super::{TOKEN_A1, common, mcp_open, parse_mcp_body};
    use crate::common::{TestHub, post_json, text_body};

    fn global_telemetry() -> &'static Mutex<ua_server::telemetry::Telemetry> {
        static TELEMETRY: OnceLock<Mutex<ua_server::telemetry::Telemetry>> = OnceLock::new();
        TELEMETRY.get_or_init(|| {
            // An rmcp worker is detached from the request's current span and dispatcher.
            // Install the same global subscriber topology as the CLI once per test binary.
            let (layer, telemetry) = ua_server::telemetry::layer();
            tracing_subscriber::registry().with(layer).init();
            Mutex::new(telemetry)
        })
    }

    struct OtelCollectorHarness {
        telemetry: MutexGuard<'static, ua_server::telemetry::Telemetry>,
        endpoint: String,
        receiver: mpsc::UnboundedReceiver<Bytes>,
        server: tokio::task::JoinHandle<()>,
    }

    impl OtelCollectorHarness {
        async fn start(sample_ratio: f64) -> Self {
            let mut telemetry = global_telemetry().lock().await;
            let (sender, receiver) = mpsc::unbounded_channel();
            let collector = axum::Router::new().route(
                "/collect",
                axum::routing::post(move |body: Bytes| {
                    let sender = sender.clone();
                    async move {
                        let _ = sender.send(body);
                        StatusCode::OK
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind(("localhost", 0)).await.unwrap();
            let endpoint = format!("http://{}/collect", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, collector).await.unwrap() });
            let cfg = ua_core::TelemetryConfig {
                enabled: true,
                otlp_endpoint: Some(endpoint.clone()),
                sample_ratio,
                ..Default::default()
            };
            telemetry.activate(&cfg);
            assert!(ua_tools::telemetry::active());
            Self { telemetry, endpoint, receiver, server }
        }

        fn telemetry_config(&self, sample_ratio: f64) -> ua_core::TelemetryConfig {
            ua_core::TelemetryConfig {
                enabled: true,
                otlp_endpoint: Some(self.endpoint.clone()),
                sample_ratio,
                ..Default::default()
            }
        }

        async fn finish(mut self) -> (Vec<Bytes>, Vec<ResourceSpans>, Vec<Span>) {
            self.telemetry.shutdown(Duration::from_secs(5)).await;
            self.server.abort();
            let mut raw_batches = Vec::new();
            let mut resource_spans = Vec::new();
            let mut spans = Vec::new();
            while let Ok(body) = self.receiver.try_recv() {
                let decoded = ExportTraceServiceRequest::decode(body.as_ref()).unwrap();
                raw_batches.push(body);
                for rs in decoded.resource_spans {
                    for ss in &rs.scope_spans {
                        spans.extend(ss.spans.iter().cloned());
                    }
                    resource_spans.push(rs);
                }
            }
            (raw_batches, resource_spans, spans)
        }
    }

    fn span_attr_str(span: &Span, key: &str) -> Option<String> {
        span.attributes.iter().find(|kv| kv.key == key).and_then(|kv| match &kv.value {
            Some(v) => match &v.value {
                Some(any_value::Value::StringValue(s)) => Some(s.clone()),
                _ => None,
            },
            None => None,
        })
    }

    fn span_attr_int(span: &Span, key: &str) -> Option<i64> {
        span.attributes.iter().find(|kv| kv.key == key).and_then(|kv| match &kv.value {
            Some(v) => match &v.value {
                Some(any_value::Value::IntValue(i)) => Some(*i),
                _ => None,
            },
            None => None,
        })
    }

    fn has_attr(span: &Span, key: &str) -> bool {
        span.attributes.iter().any(|kv| kv.key == key)
    }

    fn assert_bytes_exclude(batches: &[Bytes], sentinel: &str, label: &str) {
        let needle = sentinel.as_bytes();
        for batch in batches {
            assert!(
                !batch.windows(needle.len()).any(|w| w == needle),
                "forbidden sentinel ({label}) leaked into exported OTLP protobuf bytes"
            );
        }
    }

    fn meta_2026(traceparent: Option<&str>, tracestate: Option<&str>, elicit_url: bool) -> Value {
        let caps = if elicit_url { json!({ "elicitation": { "url": {} } }) } else { json!({}) };
        let mut meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": caps,
            "io.modelcontextprotocol/clientInfo": { "name": "mcp-otel-test", "version": "0.1" }
        });
        if let Some(tp) = traceparent {
            meta["traceparent"] = json!(tp);
        }
        if let Some(ts) = tracestate {
            meta["tracestate"] = json!(ts);
        }
        meta
    }

    #[tokio::test]
    async fn telemetry_mcp_tools_call_inherits_traceparent() {
        let harness = OtelCollectorHarness::start(0.0).await;
        let mut config = common::config();
        config.agent_tokens = Some(SecretString::from(format!("builder-1:{TOKEN_A1}")));
        config.telemetry = harness.telemetry_config(0.0);
        let hub = TestHub::new(config);

        // #3041: an anonymous request (a public route, no credential) and a
        // refused one (a wrong token) carry a sampled parent of another trace.
        // Neither may continue it, so under a root ratio of 0 nothing of that
        // trace is exported.
        const UNTRUSTED_PARENT: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        let mut healthz = common::get("/healthz", None, None);
        healthz.headers_mut().insert("traceparent", UNTRUSTED_PARENT.parse().unwrap());
        assert_eq!(hub.send(healthz).await.status(), StatusCode::OK);
        let refused = hub
            .send(post_json(
                "/mcp",
                &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "profile_status", "arguments": {}}}),
                &[
                    ("authorization", "Bearer wrong-token"),
                    ("accept", "application/json, text/event-stream"),
                    ("host", "localhost"),
                    ("traceparent", UNTRUSTED_PARENT),
                ],
            ))
            .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

        let (session, _) = mcp_open(&hub, TOKEN_A1).await;
        let response = hub
            .send(post_json(
                "/mcp?token=trace-query-must-stay-private",
                &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "profile_status", "arguments": {}}}),
                &[
                    ("authorization", &format!("Bearer {TOKEN_A1}")),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-session-id", &session),
                    ("host", "localhost"),
                    ("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
                    ("tracestate", "example=sampled"),
                ],
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let result = parse_mcp_body(&text_body(response).await);
        assert!(result.get("result").is_some(), "{result}");

        let (raw_batches, resource_spans, spans) = harness.finish().await;
        assert_bytes_exclude(&raw_batches, "trace-query-must-stay-private", "query param");
        assert_bytes_exclude(&raw_batches, TOKEN_A1, "bearer token");
        assert_bytes_exclude(&raw_batches, &session, "raw Mcp-Session-Id");
        assert!(!resource_spans.is_empty(), "expected exported ResourceSpans");
        for rs in &resource_spans {
            assert_eq!(rs.schema_url, ua_server::telemetry::OTEL_SEMCONV_SCHEMA_URL);
        }

        let untrusted = hex::decode("0af7651916cd43dd8448eb211c80319c").unwrap();
        assert!(
            spans.iter().all(|span| span.trace_id != untrusted),
            "an anonymous or refused request continued its caller's trace"
        );
        let trace_id = hex::decode("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
        let parent_id = hex::decode("00f067aa0ba902b7").unwrap();
        let mcp = spans
            .iter()
            .find(|span| span.name == "tools/call profile_status")
            .expect("MCP server span (tools/call profile_status)");
        let tool = spans.iter().find(|span| span.name == "execute_tool profile_status").expect("tool span");
        let http = spans.iter().find(|span| span.name == "http_request").expect("outer HTTP span");
        assert_eq!(mcp.kind, SpanKind::Server as i32);
        assert_eq!(mcp.parent_span_id, parent_id);
        assert_eq!(http.parent_span_id, parent_id);
        assert_eq!(tool.parent_span_id, mcp.span_id);
        assert_eq!(span_attr_str(mcp, "mcp.method.name").as_deref(), Some("tools/call"));
        assert_eq!(span_attr_str(mcp, "mcp.protocol.version").as_deref(), Some("2025-06-18"));
        assert_eq!(span_attr_str(mcp, "ua.mcp.mode").as_deref(), Some("sessionful"));
        assert_eq!(span_attr_str(mcp, "jsonrpc.request.id").as_deref(), Some("2"));
        assert_eq!(span_attr_str(mcp, "gen_ai.operation.name").as_deref(), Some("execute_tool"));
        assert_eq!(span_attr_str(mcp, "gen_ai.tool.name").as_deref(), Some("profile_status"));
        let session_digest =
            span_attr_str(mcp, "mcp.session.id").expect("hashed mcp.session.id on sessionful call");
        assert_eq!(session_digest.len(), 16);
        assert_ne!(session_digest, session);
        for span in [mcp, tool, http] {
            assert_eq!(span.trace_id, trace_id);
            assert_eq!(span.trace_state, "example=sampled");
        }
    }

    #[tokio::test]
    async fn telemetry_mcp_2026_sep414_meta_traceparent_precedence_and_auth_gate() {
        let harness = OtelCollectorHarness::start(0.0).await;

        let mut auth_cfg = common::config();
        auth_cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{TOKEN_A1}")));
        auth_cfg.telemetry = harness.telemetry_config(0.0);
        let auth_hub = TestHub::new(auth_cfg);

        // Separate anonymous hub (`enforce_auth = false`) to test #3041 on `_meta.traceparent`.
        let mut anon_cfg = common::config();
        anon_cfg.enforce_auth = false;
        anon_cfg.oauth_enabled = false;
        anon_cfg.telemetry = harness.telemetry_config(0.0);
        let anon_hub = TestHub::new(anon_cfg);

        let auth = format!("Bearer {TOKEN_A1}");
        const DISC_TRACE: &str = "11111111111111111111111111111111";
        const DISC_PARENT: &str = "1111111111111111";
        const META_TRACE: &str = "22222222222222222222222222222222";
        const META_PARENT: &str = "2222222222222222";
        const HTTP_OVERRIDDEN_TRACE: &str = "33333333333333333333333333333333";
        const HTTP_OVERRIDDEN_PARENT: &str = "3333333333333333";
        const HTTP_FALLBACK_TRACE: &str = "44444444444444444444444444444444";
        const HTTP_FALLBACK_PARENT: &str = "4444444444444444";
        const ANON_TRACE: &str = "55555555555555555555555555555555";
        const REFUSED_TRACE: &str = "66666666666666666666666666666666";

        // 1. 2026-07-28 `server/discover` inherits SEP-414 `_meta.traceparent` (no HTTP header).
        let resp = auth_hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": "disc-1",
                    "method": "server/discover",
                    "params": {
                        "_meta": meta_2026(
                            Some(&format!("00-{DISC_TRACE}-{DISC_PARENT}-01")),
                            Some("disc=1"),
                            false
                        )
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "server/discover"),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);

        // 2. 2026-07-28 `tools/call` with BOTH `_meta.traceparent` and HTTP `traceparent`:
        //    `_meta` MUST take precedence for MCP + `execute_tool` spans.
        let resp = auth_hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "profile_status",
                        "arguments": {},
                        "_meta": meta_2026(
                            Some(&format!("00-{META_TRACE}-{META_PARENT}-01")),
                            Some("meta=preferred"),
                            false
                        )
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tools/call"),
                    ("mcp-name", "profile_status"),
                    ("traceparent", &format!("00-{HTTP_OVERRIDDEN_TRACE}-{HTTP_OVERRIDDEN_PARENT}-01")),
                    ("tracestate", "http=overridden"),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);

        // 3. 2026-07-28 `tools/call` WITHOUT `_meta.traceparent` falls back to HTTP `traceparent`.
        let resp = auth_hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "profile_status",
                        "arguments": {},
                        "_meta": meta_2026(None, None, false)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tools/call"),
                    ("mcp-name", "profile_status"),
                    ("traceparent", &format!("00-{HTTP_FALLBACK_TRACE}-{HTTP_FALLBACK_PARENT}-01")),
                    ("tracestate", "http=fallback"),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);

        // 4. #3041: anonymous caller (`enforce_auth = false`) carrying sampled `_meta.traceparent`
        //    must NOT continue the trace on `server/discover` or `tools/call`.
        let anon_disc = anon_hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "server/discover",
                    "params": {
                        "_meta": meta_2026(Some(&format!("00-{ANON_TRACE}-5555555555555555-01")), None, false)
                    }
                }),
                &[
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "server/discover"),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(anon_disc.status(), StatusCode::OK);
        let anon_call = anon_hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {
                        "name": "profile_status",
                        "arguments": {},
                        "_meta": meta_2026(Some(&format!("00-{ANON_TRACE}-5555555555555556-01")), None, false)
                    }
                }),
                &[
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tools/call"),
                    ("mcp-name", "profile_status"),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(anon_call.status(), StatusCode::OK);

        // 5. #3041: refused caller (bad bearer token) carrying `_meta.traceparent` must NOT export.
        let refused = auth_hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 14,
                    "method": "server/discover",
                    "params": {
                        "_meta": meta_2026(Some(&format!("00-{REFUSED_TRACE}-6666666666666666-01")), None, false)
                    }
                }),
                &[
                    ("authorization", "Bearer wrong-token"),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "server/discover"),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

        let (_raw_batches, resource_spans, spans) = harness.finish().await;
        assert!(!resource_spans.is_empty());
        for rs in &resource_spans {
            assert_eq!(rs.schema_url, ua_server::telemetry::OTEL_SEMCONV_SCHEMA_URL);
        }

        // Anonymous and refused traces must never appear.
        for forbidden_hex in [ANON_TRACE, REFUSED_TRACE] {
            let forbidden = hex::decode(forbidden_hex).unwrap();
            assert!(
                spans.iter().all(|s| s.trace_id != forbidden),
                "unauthenticated/refused caller continued trace {forbidden_hex}"
            );
        }

        // Verify `server/discover` span inherited `_meta.traceparent`.
        let disc_trace = hex::decode(DISC_TRACE).unwrap();
        let disc_parent = hex::decode(DISC_PARENT).unwrap();
        let disc = spans
            .iter()
            .find(|s| s.name == "server/discover" && s.trace_id == disc_trace)
            .expect("2026-07-28 server/discover span");
        assert_eq!(disc.kind, SpanKind::Server as i32);
        assert_eq!(disc.parent_span_id, disc_parent);
        assert_eq!(disc.trace_state, "disc=1");
        assert_eq!(span_attr_str(disc, "mcp.method.name").as_deref(), Some("server/discover"));
        assert_eq!(span_attr_str(disc, "mcp.protocol.version").as_deref(), Some("2026-07-28"));
        assert_eq!(span_attr_str(disc, "ua.mcp.mode").as_deref(), Some("sessionless"));
        assert_eq!(span_attr_str(disc, "jsonrpc.request.id").as_deref(), Some("disc-1"));
        assert!(!has_attr(disc, "mcp.session.id"), "stateless discover without handle must omit session id");

        // Verify `_meta` won over HTTP header on `tools/call` -> `execute_tool`.
        let meta_trace = hex::decode(META_TRACE).unwrap();
        let meta_parent = hex::decode(META_PARENT).unwrap();
        let mcp_meta = spans
            .iter()
            .find(|s| s.name == "tools/call profile_status" && s.trace_id == meta_trace)
            .expect("tools/call span inheriting _meta.traceparent");
        let tool_meta = spans
            .iter()
            .find(|s| s.name == "execute_tool profile_status" && s.trace_id == meta_trace)
            .expect("execute_tool span inheriting _meta.traceparent");
        assert_eq!(mcp_meta.parent_span_id, meta_parent);
        assert_eq!(mcp_meta.trace_state, "meta=preferred");
        assert_eq!(tool_meta.parent_span_id, mcp_meta.span_id);
        assert_eq!(tool_meta.trace_state, "meta=preferred");
        assert_eq!(span_attr_str(mcp_meta, "mcp.protocol.version").as_deref(), Some("2026-07-28"));
        assert_eq!(span_attr_str(mcp_meta, "ua.mcp.mode").as_deref(), Some("sessionless"));

        // Overridden HTTP trace must NOT own any MCP or tool span.
        let http_overridden = hex::decode(HTTP_OVERRIDDEN_TRACE).unwrap();
        assert!(
            spans.iter().filter(|s| s.trace_id == http_overridden).all(|s| s.name == "http_request"),
            "HTTP header trace must not override valid _meta.traceparent on MCP/tool spans"
        );

        // Verify HTTP header fallback when `_meta` lacks `traceparent`.
        let fallback_trace = hex::decode(HTTP_FALLBACK_TRACE).unwrap();
        let fallback_parent = hex::decode(HTTP_FALLBACK_PARENT).unwrap();
        let mcp_fb = spans
            .iter()
            .find(|s| s.name == "tools/call profile_status" && s.trace_id == fallback_trace)
            .expect("tools/call span falling back to HTTP traceparent");
        let tool_fb = spans
            .iter()
            .find(|s| s.name == "execute_tool profile_status" && s.trace_id == fallback_trace)
            .expect("execute_tool span falling back to HTTP traceparent");
        assert_eq!(mcp_fb.parent_span_id, fallback_parent);
        assert_eq!(mcp_fb.trace_state, "http=fallback");
        assert_eq!(tool_fb.parent_span_id, mcp_fb.span_id);
    }

    #[tokio::test]
    async fn telemetry_mcp_semconv_attributes_mrtr_and_strict_redaction() {
        let harness = OtelCollectorHarness::start(1.0).await;
        let mut config = common::config();
        config.agent_tokens = Some(SecretString::from(format!("builder-1:{TOKEN_A1}")));
        config.mcp_stateless_handles_enabled = true;
        config.mcp_mrtr_approvals_enabled = true;
        config.approval_tools = vec!["task_add".into()];
        config.telemetry = harness.telemetry_config(1.0);
        let hub = TestHub::new(config);
        let auth = format!("Bearer {TOKEN_A1}");

        const ARG_SENTINEL: &str = "arg-secret-sentinel-9f8e7d";
        const QUERY_SENTINEL: &str = "super-secret-search-query-sentinel";
        const BAD_URI_SENTINEL: &str = "ua://unknown/secret-uri-sentinel";
        const UNKNOWN_TOOL_SENTINEL: &str = "unknown_secret_tool_sentinel";
        const BAD_PROMPT_SENTINEL: &str = "not-a-valid-prompt-sentinel";

        // 1. Mint a 2026-07-28 context handle via `X-UA-Context-Handle: new` and save a memory note.
        let save_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 100,
                    "method": "tools/call",
                    "params": {
                        "name": "memory_save",
                        "arguments": {
                            "title": "telemetry redaction probe",
                            "content": ARG_SENTINEL,
                            "kind": "note"
                        },
                        "_meta": meta_2026(None, None, false)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tools/call"),
                    ("mcp-name", "memory_save"),
                    ("x-ua-context-handle", "new"),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(save_resp.status(), StatusCode::OK);
        let raw_handle = save_resp
            .headers()
            .get("x-ua-context-handle")
            .and_then(|v| v.to_str().ok())
            .expect("minted X-UA-Context-Handle header")
            .to_string();
        assert!(raw_handle.starts_with("uah_"));
        let _ = text_body(save_resp).await;

        // 2. Listing handlers (`tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`).
        for (id, method) in [
            (101, "tools/list"),
            (102, "resources/list"),
            (103, "resources/templates/list"),
            (104, "prompts/list"),
        ] {
            let resp = hub
                .send(post_json(
                    "/mcp",
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": method,
                        "params": { "_meta": meta_2026(None, None, false) }
                    }),
                    &[
                        ("authorization", &auth),
                        ("accept", "application/json, text/event-stream"),
                        ("mcp-protocol-version", "2026-07-28"),
                        ("mcp-method", method),
                        ("x-ua-context-handle", &raw_handle),
                        ("host", "localhost"),
                    ],
                ))
                .await;
            assert_eq!(resp.status(), StatusCode::OK, "{method}");
        }

        // 3. `resources/read` with sensitive query param -> must record template URI only.
        let search_uri = format!("ua://memory/search/{QUERY_SENTINEL}");
        let res_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 105,
                    "method": "resources/read",
                    "params": {
                        "uri": search_uri,
                        "_meta": meta_2026(None, None, false)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "resources/read"),
                    ("mcp-name", &search_uri),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(res_resp.status(), StatusCode::OK);

        // 4. `resources/read` on unknown URI -> `<unknown>` template, raw URI never leaked.
        let bad_res_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 106,
                    "method": "resources/read",
                    "params": {
                        "uri": BAD_URI_SENTINEL,
                        "_meta": meta_2026(None, None, false)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "resources/read"),
                    ("mcp-name", BAD_URI_SENTINEL),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(bad_res_resp.status(), StatusCode::OK);

        // 5. `tools/call` on unknown tool -> `<unknown>` tool name, raw name never leaked.
        let bad_tool_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 107,
                    "method": "tools/call",
                    "params": {
                        "name": UNKNOWN_TOOL_SENTINEL,
                        "arguments": {},
                        "_meta": meta_2026(None, None, false)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tools/call"),
                    ("mcp-name", UNKNOWN_TOOL_SENTINEL),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(bad_tool_resp.status(), StatusCode::OK);

        // 6. `prompts/get` with invalid prompt name -> `<invalid>`, raw name never leaked.
        let bad_prompt_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 108,
                    "method": "prompts/get",
                    "params": {
                        "name": BAD_PROMPT_SENTINEL,
                        "_meta": meta_2026(None, None, false)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "prompts/get"),
                    ("mcp-name", BAD_PROMPT_SENTINEL),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(bad_prompt_resp.status(), StatusCode::OK);

        // 7. MRTR `input_required` approval round 1 -> emits `ua.mcp.mrtr_round = 1`,
        //    never leaks raw `requestState` or tool arguments.
        let mrtr_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 109,
                    "method": "tools/call",
                    "params": {
                        "name": "task_add",
                        "arguments": { "title": "mrtr-secret-arg-sentinel" },
                        "_meta": meta_2026(None, None, true)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tools/call"),
                    ("mcp-name", "task_add"),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(mrtr_resp.status(), StatusCode::OK);
        let mrtr_rpc = parse_mcp_body(&text_body(mrtr_resp).await);
        assert_eq!(mrtr_rpc["result"]["resultType"], "input_required", "{mrtr_rpc}");
        let raw_request_state =
            mrtr_rpc["result"]["requestState"].as_str().expect("requestState").to_string();
        assert!(!raw_request_state.is_empty());

        let (raw_batches, resource_spans, spans) = harness.finish().await;
        assert!(!resource_spans.is_empty());
        for rs in &resource_spans {
            assert_eq!(rs.schema_url, ua_server::telemetry::OTEL_SEMCONV_SCHEMA_URL);
        }

        // Strict redaction: NONE of these sentinels may appear anywhere in exported OTLP protobuf bytes.
        for (sentinel, label) in [
            (TOKEN_A1, "bearer token"),
            (raw_handle.as_str(), "raw X-UA-Context-Handle"),
            (raw_request_state.as_str(), "raw requestState"),
            (ARG_SENTINEL, "tool argument/result"),
            ("mrtr-secret-arg-sentinel", "MRTR tool argument"),
            (QUERY_SENTINEL, "resources/read search query"),
            (BAD_URI_SENTINEL, "unknown resources/read URI"),
            (UNKNOWN_TOOL_SENTINEL, "unknown tool name"),
            (BAD_PROMPT_SENTINEL, "invalid prompt name"),
        ] {
            assert_bytes_exclude(&raw_batches, sentinel, label);
        }

        // Forbidden GenAI argument/result attributes must never exist on any span.
        for span in &spans {
            assert!(!has_attr(span, "gen_ai.tool.call.arguments"), "span {} leaked arguments", span.name);
            assert!(!has_attr(span, "gen_ai.tool.call.result"), "span {} leaked result", span.name);
        }

        // Verify handle correlation digest on `memory_save` and `tools/list` matches and is 16-hex.
        let save_span =
            spans.iter().find(|s| s.name == "tools/call memory_save").expect("tools/call memory_save span");
        let list_span = spans.iter().find(|s| s.name == "tools/list").expect("tools/list span");
        let save_sid = span_attr_str(save_span, "mcp.session.id").expect("hashed handle digest on save");
        let list_sid = span_attr_str(list_span, "mcp.session.id").expect("hashed handle digest on list");
        assert_eq!(save_sid.len(), 16);
        assert_eq!(save_sid, list_sid, "same context handle must produce stable correlation digest");
        assert_ne!(save_sid, raw_handle);

        // Verify listing handlers emitted exact server spans.
        for method in ["tools/list", "resources/list", "resources/templates/list", "prompts/list"] {
            let s = spans.iter().find(|s| s.name == method).unwrap_or_else(|| panic!("missing {method}"));
            assert_eq!(s.kind, SpanKind::Server as i32);
            assert_eq!(span_attr_str(s, "mcp.method.name").as_deref(), Some(method));
            assert_eq!(span_attr_str(s, "mcp.protocol.version").as_deref(), Some("2026-07-28"));
            assert_eq!(span_attr_str(s, "ua.mcp.mode").as_deref(), Some("sessionless"));
        }

        // Verify `resources/read` template URI redaction and unknown URI handling.
        let res_span = spans
            .iter()
            .find(|s| s.name == "resources/read ua://memory/search/{query}")
            .expect("templated resources/read span");
        assert_eq!(
            span_attr_str(res_span, "mcp.resource.uri").as_deref(),
            Some("ua://memory/search/{query}")
        );
        let bad_res_span = spans
            .iter()
            .find(|s| {
                s.name == "resources/read" && span_attr_str(s, "jsonrpc.request.id").as_deref() == Some("106")
            })
            .expect("unknown resources/read span");
        assert_eq!(span_attr_str(bad_res_span, "mcp.resource.uri").as_deref(), Some("<unknown>"));
        assert_eq!(span_attr_str(bad_res_span, "error.type").as_deref(), Some("resource_not_found"));

        // Verify unknown tool and invalid prompt bounding.
        let bad_tool_span = spans
            .iter()
            .find(|s| {
                s.name == "tools/call" && span_attr_str(s, "jsonrpc.request.id").as_deref() == Some("107")
            })
            .expect("unknown tools/call span");
        assert_eq!(span_attr_str(bad_tool_span, "gen_ai.tool.name").as_deref(), Some("<unknown>"));
        assert_eq!(span_attr_str(bad_tool_span, "error.type").as_deref(), Some("not_found"));

        let bad_prompt_span = spans
            .iter()
            .find(|s| {
                s.name == "prompts/get" && span_attr_str(s, "jsonrpc.request.id").as_deref() == Some("108")
            })
            .expect("invalid prompts/get span");
        assert_eq!(span_attr_str(bad_prompt_span, "gen_ai.prompt.name").as_deref(), Some("<invalid>"));
        assert_eq!(span_attr_str(bad_prompt_span, "error.type").as_deref(), Some("invalid_params"));

        // Verify MRTR round attribute on `tools/call task_add`.
        let mrtr_span =
            spans.iter().find(|s| s.name == "tools/call task_add").expect("MRTR tools/call task_add span");
        assert_eq!(span_attr_int(mrtr_span, "ua.mcp.mrtr_round"), Some(1));
        assert_eq!(span_attr_str(mrtr_span, "error.type").as_deref(), Some("approval_required"));
    }

    #[tokio::test]
    async fn telemetry_mcp_tasks_spans_and_redaction() {
        let harness = OtelCollectorHarness::start(1.0).await;
        let ws = tempfile::tempdir().unwrap();
        let mut config = common::config();
        config.workspace = Some(ws.path().to_path_buf());
        config.shell_allowlist = vec!["sleep".into()];
        config.mcp_tasks_extension_enabled = true;
        config.agent_tokens = Some(SecretString::from(format!("builder-1:{TOKEN_A1}")));
        config.telemetry = harness.telemetry_config(1.0);
        let hub = TestHub::new(config);
        let auth = format!("Bearer {TOKEN_A1}");

        const TASK_TRACE: &str = "77777777777777777777777777777777";
        const TASK_PARENT: &str = "7777777777777777";
        const UNKNOWN_TASK_SENTINEL: &str = "task_unknown_secret_id_sentinel";
        const INPUT_RESP_SENTINEL: &str = "task-update-secret-payload-sentinel";

        let task_meta = |tp: Option<&str>| {
            let mut meta = json!({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {
                    "extensions": { "io.modelcontextprotocol/tasks": {} },
                    "elicitation": { "url": {} }
                },
                "io.modelcontextprotocol/clientInfo": { "name": "mcp-otel-tasks-test", "version": "0.1" }
            });
            if let Some(tp) = tp {
                meta["traceparent"] = json!(tp);
            }
            meta
        };

        // 1. `tools/call run_cmd` materializes a SEP-2663 task and inherits SEP-414 `_meta.traceparent`.
        let create_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 200,
                    "method": "tools/call",
                    "params": {
                        "name": "run_cmd",
                        "arguments": { "command": "sleep 10" },
                        "_meta": task_meta(Some(&format!("00-{TASK_TRACE}-{TASK_PARENT}-01")))
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tools/call"),
                    ("mcp-name", "run_cmd"),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(create_resp.status(), StatusCode::OK);
        let create_rpc = parse_mcp_body(&text_body(create_resp).await);
        assert_eq!(create_rpc["result"]["resultType"], "task", "{create_rpc}");
        let task_id = create_rpc["result"]["taskId"].as_str().expect("taskId").to_string();

        // 2. `tasks/get` while working.
        let get_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 201,
                    "method": "tasks/get",
                    "params": {
                        "taskId": task_id,
                        "_meta": task_meta(None)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tasks/get"),
                    ("mcp-name", &task_id),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(get_resp.status(), StatusCode::OK);

        // 3. `tasks/update` (no-op on working task, carries secret input response that must not leak).
        let upd_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 202,
                    "method": "tasks/update",
                    "params": {
                        "taskId": task_id,
                        "inputResponses": {
                            "k": { "action": "accept", "content": { "secret": INPUT_RESP_SENTINEL } }
                        },
                        "_meta": task_meta(None)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tasks/update"),
                    ("mcp-name", &task_id),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(upd_resp.status(), StatusCode::OK);

        // 4. `tasks/cancel` cancels the working task.
        let cancel_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 203,
                    "method": "tasks/cancel",
                    "params": {
                        "taskId": task_id,
                        "_meta": task_meta(None)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tasks/cancel"),
                    ("mcp-name", &task_id),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(cancel_resp.status(), StatusCode::OK);

        // 5. `tasks/get` on unknown task ID -> bounded `error.type = "not_found"`, no task ID leaked.
        let miss_resp = hub
            .send(post_json(
                "/mcp",
                &json!({
                    "jsonrpc": "2.0",
                    "id": 204,
                    "method": "tasks/get",
                    "params": {
                        "taskId": UNKNOWN_TASK_SENTINEL,
                        "_meta": task_meta(None)
                    }
                }),
                &[
                    ("authorization", &auth),
                    ("accept", "application/json, text/event-stream"),
                    ("mcp-protocol-version", "2026-07-28"),
                    ("mcp-method", "tasks/get"),
                    ("mcp-name", UNKNOWN_TASK_SENTINEL),
                    ("host", "localhost"),
                ],
            ))
            .await;
        assert_eq!(miss_resp.status(), StatusCode::OK);

        let (raw_batches, _resource_spans, spans) = harness.finish().await;
        for (sentinel, label) in [
            (task_id.as_str(), "task_id"),
            (UNKNOWN_TASK_SENTINEL, "unknown task_id"),
            (INPUT_RESP_SENTINEL, "tasks/update inputResponses"),
        ] {
            assert_bytes_exclude(&raw_batches, sentinel, label);
        }

        let task_trace = hex::decode(TASK_TRACE).unwrap();
        let task_parent = hex::decode(TASK_PARENT).unwrap();
        let create_span = spans
            .iter()
            .find(|s| s.name == "tools/call run_cmd" && s.trace_id == task_trace)
            .expect("tools/call run_cmd span");
        assert_eq!(create_span.kind, SpanKind::Server as i32);
        assert_eq!(create_span.parent_span_id, task_parent);
        assert_eq!(span_attr_str(create_span, "ua.mcp.task_status").as_deref(), Some("working"));
        assert_eq!(span_attr_str(create_span, "gen_ai.tool.name").as_deref(), Some("run_cmd"));

        let get_span = spans
            .iter()
            .find(|s| {
                s.name == "tasks/get" && span_attr_str(s, "jsonrpc.request.id").as_deref() == Some("201")
            })
            .expect("tasks/get span");
        assert_eq!(get_span.kind, SpanKind::Server as i32);
        assert_eq!(span_attr_str(get_span, "mcp.method.name").as_deref(), Some("tasks/get"));
        assert_eq!(span_attr_str(get_span, "mcp.protocol.version").as_deref(), Some("2026-07-28"));
        assert_eq!(span_attr_str(get_span, "ua.mcp.mode").as_deref(), Some("sessionless"));
        assert_eq!(span_attr_str(get_span, "ua.mcp.task_status").as_deref(), Some("working"));

        let upd_span = spans
            .iter()
            .find(|s| {
                s.name == "tasks/update" && span_attr_str(s, "jsonrpc.request.id").as_deref() == Some("202")
            })
            .expect("tasks/update span");
        assert_eq!(upd_span.kind, SpanKind::Server as i32);
        assert_eq!(span_attr_str(upd_span, "mcp.method.name").as_deref(), Some("tasks/update"));
        assert_eq!(span_attr_str(upd_span, "ua.mcp.task_status").as_deref(), Some("working"));

        let cancel_span = spans
            .iter()
            .find(|s| {
                s.name == "tasks/cancel" && span_attr_str(s, "jsonrpc.request.id").as_deref() == Some("203")
            })
            .expect("tasks/cancel span");
        assert_eq!(cancel_span.kind, SpanKind::Server as i32);
        assert_eq!(span_attr_str(cancel_span, "mcp.method.name").as_deref(), Some("tasks/cancel"));
        assert_eq!(span_attr_str(cancel_span, "ua.mcp.task_status").as_deref(), Some("cancelled"));

        let miss_span = spans
            .iter()
            .find(|s| {
                s.name == "tasks/get" && span_attr_str(s, "jsonrpc.request.id").as_deref() == Some("204")
            })
            .expect("missing tasks/get span");
        assert_eq!(span_attr_str(miss_span, "error.type").as_deref(), Some("not_found"));
        assert!(!has_attr(miss_span, "ua.mcp.task_status"));
    }
}
