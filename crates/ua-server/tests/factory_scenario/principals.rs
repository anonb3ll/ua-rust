//! Disposable principal seed for the factory drill. Only the managed token
//! digests are provisioned directly. Each simulated client uses the router.
use std::collections::HashSet;

use super::{
    ABSENT_ID, OTHER_ORG, SCENARIO_ORG, Scenario, StatusCode, Value, common, json, resolve_bearer_blocking,
    sha256_hex,
};

struct Client {
    org: &'static str,
    label: &'static str,
    bearer: &'static str,
}

const AUTHOR: Client =
    Client { org: SCENARIO_ORG, label: "builder-1", bearer: "factory-author-test-only-example-0001" };
const PEER: Client =
    Client { org: SCENARIO_ORG, label: "builder-2", bearer: "factory-peer-test-only-example-0002" };
const CONTROL: Client =
    Client { org: OTHER_ORG, label: "control-1", bearer: "factory-control-test-only-example-0003" };

impl Client {
    async fn call(&self, s: &Scenario, tool: &str, args: Value, expected: StatusCode) -> Value {
        let request = common::post_json(
            &format!("/api/tools/{tool}"),
            &args,
            &[("authorization", &format!("Bearer {}", self.bearer))],
        );
        let response = s.th.send(request).await;
        let status = response.status();
        let body = common::json_body(response).await;
        assert_eq!(status, expected, "{} calling {tool}: {body}", self.label);
        body
    }

    async fn ok(&self, s: &Scenario, tool: &str, args: Value) -> Value {
        self.call(s, tool, args, StatusCode::OK).await
    }

    async fn note(&self, s: &Scenario, content: &str, visibility: &str) -> String {
        let saved = self.ok(s, "memory_save", json!({"content": content, "visibility": visibility})).await;
        saved["id"].as_str().unwrap().to_owned()
    }
}

async fn seed(s: &Scenario) {
    let mut principals = HashSet::new();
    for client in [AUTHOR, PEER, CONTROL] {
        let Client { org, label, bearer } = client;
        s.th.state
            .hub
            .db()
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
                     VALUES (?1, ?2, ?3, '2026-01-01T00:00:00+00:00')",
                    rusqlite::params![org, label, sha256_hex(bearer)],
                )?;
                Ok(())
            })
            .unwrap();

        // First contact binds the token to an agent row. Resolve it again
        // so a label alone cannot satisfy the principal check.
        let heartbeat = client.ok(s, "agent_heartbeat", json!({})).await;
        assert_eq!(heartbeat["recorded"], true);
        let id = resolve_bearer_blocking(&s.th.state, bearer, "/api/tools/memory_list").unwrap();
        assert!(id.verified);
        assert_eq!(id.label, label);
        assert_eq!(id.org_id, org);
        let Some((ua_core::PrincipalKind::Agent, key)) = id.principal else {
            panic!("{label} has no agent principal");
        };
        assert!(!key.is_empty() && principals.insert(key), "missing or repeated principal for {label}");
    }
}

#[tokio::test]
async fn factory_principals_and_visibility() {
    let s = Scenario::for_org_with(SCENARIO_ORG, |cfg| {
        cfg.clock = ua_core::time::Clock::fixed("2026-02-15T12:00:00+00:00").unwrap();
    });
    seed(&s).await;
    let shared =
        AUTHOR.ok(&s, "task_add", json!({"title":"Review the release"})).await["id"].as_i64().unwrap();
    let separate =
        CONTROL.ok(&s, "task_add", json!({"title":"Check the control build"})).await["id"].as_i64().unwrap();
    assert_ne!(shared, separate);
    let notes = [
        (AUTHOR.note(&s, "Wombat release procedure for this organization", "org").await, "org"),
        (AUTHOR.note(&s, "Wombat unpublished author draft", "private").await, "private"),
        (CONTROL.note(&s, "Wombat independent control checklist", "org").await, "org"),
    ];

    // Each reader has a positive control, including the other organization.
    for (client, task, visible) in [
        (AUTHOR, shared, [true, true, false]),
        (PEER, shared, [true, false, false]),
        (CONTROL, separate, [false, false, true]),
    ] {
        let tasks = client.ok(&s, "task_list", json!({"status":"all"})).await;
        let rows = tasks["tasks"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "task list for {}", client.label);
        assert_eq!(rows[0]["id"], task);
        let list = client.ok(&s, "memory_list", json!({})).await;
        let search = client.ok(&s, "memory_search", json!({"query":"wombat"})).await;
        let count = visible.iter().filter(|&&v| v).count();
        for (surface, rows) in [("list", &list["items"]), ("search", &search["results"])] {
            let items = rows.as_array().unwrap();
            assert_eq!(items.len(), count, "{surface} for {}", client.label);
            for ((id, _), allowed) in notes.iter().zip(visible) {
                assert_eq!(
                    items.iter().any(|item| item["id"] == *id),
                    allowed,
                    "{surface} for {}",
                    client.label
                );
            }
        }

        let absent = client
            .call(&s, "memory_get", json!({"id":ABSENT_ID, "count_access":false}), StatusCode::NOT_FOUND)
            .await;
        assert_eq!(absent["error"], "not_found");
        for ((id, scope), allowed) in notes.iter().zip(visible) {
            let args = json!({"id":id, "count_access":false});
            if allowed {
                let note = client.ok(&s, "memory_get", args).await;
                assert_eq!(note["id"], *id);
                assert_eq!(note["visibility"], *scope);
            } else {
                let denied = client.call(&s, "memory_get", args, StatusCode::NOT_FOUND).await;
                assert_eq!(denied.to_string().replace(id, "ID"), absent.to_string().replace(ABSENT_ID, "ID"));
            }
        }
        println!("{} in {}: one task, {count} visible notes", client.label, client.org);
    }
    private_recall(&s).await;
}

const QUERY: &str = "quartz otter";

async fn recall(s: &Scenario, client: &Client) -> Value {
    let search = client.ok(s, "memory_search", json!({"query": QUERY})).await;
    let pack = client.ok(s, "context_pack", json!({"query": QUERY, "budget": 512})).await;
    let tight = client.ok(s, "context_pack", json!({"query": QUERY, "budget": 1})).await;
    let mut hook =
        client.ok(s, "context_pack", json!({"query": QUERY, "budget": 512, "format":"hook"})).await;

    // Validate each fresh fence, then compare the entire enclosed text and metadata.
    let marker = hook.as_object_mut().unwrap().remove("fence_marker").unwrap();
    let marker = marker.as_str().unwrap();
    assert_eq!(marker.len(), 32);
    assert!(marker.bytes().all(|b| b.is_ascii_hexdigit()));
    let block = hook["hook_block"].as_str().unwrap();
    let body = block
        .strip_prefix(&format!("<<<UA_MEMORY_PACK:{marker}:BEGIN>>>\n"))
        .unwrap()
        .strip_suffix(&format!("\n<<<UA_MEMORY_PACK:{marker}:END>>>"))
        .unwrap();
    hook["hook_block"] = json!(body);
    json!({"search":search, "pack":pack, "tight":tight, "hook":hook})
}

async fn private_recall(s: &Scenario) {
    let shared = AUTHOR.note(s, "Quartz otter release checks", "org").await;
    let peer = PEER.note(s, "Quartz otter peer checklist for the next build", "org").await;
    let first = CONTROL.note(s, "Quartz otter control notes", "org").await;
    let second = CONTROL.note(s, "Quartz otter independent test plan for the release", "org").await;
    // Keep the terms in fewer than half of each reader's notes. Otherwise
    // BM25 floors their IDF and a change in document frequency can disappear.
    for reader in [PEER, CONTROL] {
        reader.note(s, "Signing and packaging reference", "org").await;
        reader.note(s, "Build environment reference", "org").await;
    }
    let before_peer = recall(s, &PEER).await;
    let before_control = recall(s, &CONTROL).await;
    assert_eq!(before_peer["hook"]["pointer_ids"], json!([shared]));
    assert_eq!(before_peer["hook"]["injected_ids"], json!([peer]));

    let secret = "unpublished-coral-draft";
    let hidden = AUTHOR.note(s, &format!("Quartz otter quartz otter {secret}"), "private").await;
    for (client, mut expected, visible) in
        [(PEER, before_peer, [shared, peer]), (CONTROL, before_control, [first, second])]
    {
        let after = recall(s, &client).await;
        for marker in [&hidden, secret] {
            assert!(!after.to_string().contains(marker), "private recall for {}", client.label);
        }
        let absent = client
            .call(s, "memory_get", json!({"id": ABSENT_ID, "count_access": false}), StatusCode::NOT_FOUND)
            .await;
        let denied = client
            .call(s, "memory_get", json!({"id": hidden, "count_access": false}), StatusCode::NOT_FOUND)
            .await;
        assert_eq!(denied.to_string().replace(&hidden, "ID"), absent.to_string().replace(ABSENT_ID, "ID"));

        assert_eq!(expected["search"]["retrieval"]["lexical"]["matched_count"], 2);
        assert_eq!(expected["search"]["retrieval"]["lexical_truncated"], false);
        assert_eq!(expected["pack"]["candidates"], 2);
        assert_eq!(expected["pack"]["omitted"], 0);
        assert_eq!(expected["tight"]["omitted"], 2);
        assert_eq!(expected["tight"]["stopped_at"]["id"], expected["pack"]["items"][0]["id"]);
        assert_eq!(expected["hook"]["hook_truncated"], false);
        for id in &visible {
            assert!(expected["hook"]["hook_block"].as_str().unwrap().contains(id));
        }

        // Search reports the incremented counter, but explains the access
        // signal from before the read. Neither pack increments the counter.
        // Predict those changes and compare every other field unchanged.
        for (surface, key) in [("search", "results"), ("pack", "items")] {
            let items = expected[surface][key].as_array_mut().unwrap();
            assert_eq!(items.len(), 2);
            for id in &visible {
                let row = items.iter_mut().find(|row| row["id"] == *id).unwrap();
                assert_eq!(row["access_count"], 1);
                row["access_count"] = json!(2);
                if surface == "search" {
                    assert!(row["score"].as_f64().unwrap() < -0.001);
                    assert!(row["combined_score"].is_number());
                    assert!(!row["explanation"]["why"].as_array().unwrap().is_empty());
                    assert!(row["explanation"]["ranks"]["lexical"].is_number());
                    assert_eq!(row["explanation"]["access"], 0.0);
                    row["explanation"]["access"] = json!(0.231); // round4(ln(2) / 3)
                }
            }
        }
        assert_eq!(after, expected, "private note changed recall for {}", client.label);
    }
    // Read as the author last so this positive control cannot bump the
    // shared notes' counters between the two peer observations.
    let owner = recall(s, &AUTHOR).await;
    for rows in [&owner["search"]["results"], &owner["pack"]["items"]] {
        assert!(rows.as_array().unwrap().iter().any(|v| v["id"] == hidden));
    }
    assert!(owner["hook"]["injected_ids"].as_array().unwrap().contains(&json!(hidden)));
    assert!(owner["hook"]["hook_block"].as_str().unwrap().contains(secret));
}
