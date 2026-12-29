//! Two-organization isolation tests for the Mission Gist Board
//! (`docs/team-board-and-steering.md` §7, task #3192).
//!
//! Callers in `org-b` must never read, grep, unfold, bind to a task of, or
//! discover existence of `default` organization board entries (and vice versa).

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";

struct H {
    hub: Hub,
    reg: Registry,
}

impl H {
    fn new() -> Self {
        let cfg = Config::for_home("/tmp/ua-board-tenant-test");
        let hub = Hub::in_memory(cfg).unwrap();
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at)
                     VALUES (?1, ?1, 'Org B', '[\"developer\",\"research\"]', '2026-01-01T00:00:00+00:00')",
                    [ORG_B],
                )?;
                Ok(())
            })
            .unwrap();
        Self { hub, reg: builtin_registry() }
    }

    async fn call(&self, caller: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, caller, tool, args).await
    }
}

fn agent(label: &str, org: &str, id: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(id.into()),
        oauth: None,
    }
}

#[tokio::test]
async fn board_reads_greps_and_unfolds_are_strictly_org_isolated() {
    let h = H::new();
    let a1 = agent("builder-a", DEFAULT_ORG, "ag-a1");
    let b1 = agent("builder-b", ORG_B, "ag-b1");

    // Org A posts to shared board name `mission:shared`.
    let posted_a = h
        .call(
            &a1,
            "board_post",
            json!({
                "board_id": "mission:shared",
                "entry_type": "FACT",
                "content": "org-a confidential finding",
                "detail": "org-a full detail",
            }),
        )
        .await
        .unwrap();
    assert_eq!(posted_a["entry_seq"], 1);

    // Org B sees empty board, empty grep, and not_found on unfold for the same board_id.
    let read_b = h.call(&b1, "board_read", json!({ "board_id": "mission:shared" })).await.unwrap();
    assert_eq!(read_b["total_in_window"], 0);
    assert!(read_b["findings"].as_array().unwrap().is_empty());

    let grep_b = h
        .call(&b1, "board_grep", json!({ "board_id": "mission:shared", "query": "confidential" }))
        .await
        .unwrap();
    assert_eq!(grep_b["count"], 0);

    let err_unfold = h
        .call(&b1, "board_unfold", json!({ "board_id": "mission:shared", "handle": "G1" }))
        .await
        .unwrap_err();
    assert_eq!(err_unfold.code(), "not_found");

    // Org B can independently post to `mission:shared`; its entry_seq starts at 1 in its own org.
    let posted_b = h
        .call(
            &b1,
            "board_post",
            json!({
                "board_id": "mission:shared",
                "entry_type": "FACT",
                "content": "org-b independent finding",
                "detail": "org-b full detail",
            }),
        )
        .await
        .unwrap();
    assert_eq!(posted_b["entry_seq"], 1);

    // Each org unfolds only its own G1.
    let ua =
        h.call(&a1, "board_unfold", json!({ "board_id": "mission:shared", "handle": "G1" })).await.unwrap();
    assert_eq!(ua["detail"], "org-a full detail");
    let ub =
        h.call(&b1, "board_unfold", json!({ "board_id": "mission:shared", "handle": "G1" })).await.unwrap();
    assert_eq!(ub["detail"], "org-b full detail");

    // Ledger partitions keep each event on its own org_id.
    h.hub
        .db()
        .read(|conn| {
            let org_a: String = conn.query_row(
                "SELECT org_id FROM event_log WHERE ulid = ?1",
                [posted_a["ledger_ulid"].as_str().unwrap()],
                |r| r.get(0),
            )?;
            let org_b: String = conn.query_row(
                "SELECT org_id FROM event_log WHERE ulid = ?1",
                [posted_b["ledger_ulid"].as_str().unwrap()],
                |r| r.get(0),
            )?;
            assert_eq!(org_a, DEFAULT_ORG);
            assert_eq!(org_b, ORG_B);
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn cross_org_task_id_binding_is_refused_as_not_found() {
    let h = H::new();
    let a1 = agent("builder-a", DEFAULT_ORG, "ag-a1");
    let b1 = agent("builder-b", ORG_B, "ag-b1");

    let task_a = h.call(&a1, "task_add", json!({ "title": "org-a task" })).await.unwrap();
    let tid_a = task_a["id"].as_i64().unwrap();

    // Org B cannot post, read, grep, or unfold using Org A's task_id.
    for (tool, args) in [
        ("board_post", json!({ "task_id": tid_a, "entry_type": "FACT", "content": "cross-org probe" })),
        ("board_read", json!({ "task_id": tid_a })),
        ("board_grep", json!({ "task_id": tid_a, "query": "probe" })),
        ("board_unfold", json!({ "task_id": tid_a, "handle": "G1" })),
    ] {
        let err = h.call(&b1, tool, args).await.unwrap_err();
        assert_eq!(err.code(), "not_found", "{tool} must refuse foreign task_id as not_found");
    }
}
