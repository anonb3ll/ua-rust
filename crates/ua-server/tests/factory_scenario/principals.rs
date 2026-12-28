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
    let s = Scenario::new();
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
}
