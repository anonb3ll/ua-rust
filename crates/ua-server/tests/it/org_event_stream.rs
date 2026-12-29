//! HTTP `/api/events/stream?org_id=...` and `/ui/activity` redirect + backfill tests for `#3431` Part B.

use crate::common;

use std::time::Duration;

use axum::body::Body;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::json;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, identity::Transport};
use ua_store::{EventInput, ledger};
use ua_tools::Hub;

use common::{TestHub, get, json_body};

const OP_TOKEN: &str = "op-stream-test-token-0001-abcdef";
const DEFAULT_DEV_TOKEN: &str = "dev-stream-test-token-0002-abcdef";
const ORG_B_TOKEN: &str = "orgb-stream-test-token-0003-abcdef0123456789";
const ORG_B: &str = "org-b";

fn two_org_hub() -> TestHub {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.enforce_auth = true;
    // Keep `builder-1` out of static config so both `default` and `org-b` can
    // legitimately hold an agent with that same local label.
    cfg.agent_tokens = Some(SecretString::from(format!("operator:{OP_TOKEN}")));
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("operator".into(), "operator".into());
    let h = TestHub::new(cfg);
    let now = ua_core::time::now();
    h.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, 'Org B', 'active', '[\"developer\"]', ?2)",
                rusqlite::params![ORG_B, now],
            )?;
            for (org, aid, token) in [
                (DEFAULT_ORG, "01950000-0000-7000-8000-0000000000a1", DEFAULT_DEV_TOKEN),
                (ORG_B, "01950000-0000-7000-8000-0000000000b1", ORG_B_TOKEN),
            ] {
                tx.execute(
                    "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                     VALUES (?1, 'builder-1', ?2, ?3, ?3)",
                    rusqlite::params![org, aid, now],
                )?;
                let hash = ua_tools::families::tokens::digest(token);
                tx.execute(
                    "INSERT INTO agent_tokens (org_id, agent_label, agent_id, token_hash, status, issued_by, issued_at) \
                     VALUES (?1, 'builder-1', ?2, ?3, 'active', 'system', ?4)",
                    rusqlite::params![org, aid, hash, now],
                )?;
            }
            Ok(())
        })
        .unwrap();
    h
}

fn append_in(hub: &Hub, org: &str, channel: &str, originator: &str, tag: &str) -> i64 {
    hub.db()
        .write(|tx| {
            ledger::append(
                tx,
                EventInput::new(org, channel, json!({ "tag": tag })).by(originator.to_string()),
            )
        })
        .unwrap()
        .unwrap()
        .seq
}

async fn read_until_contains(body: &mut Body, needle: &str) -> String {
    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !text.contains(needle) {
        let frame = tokio::time::timeout_at(deadline, body.frame())
            .await
            .unwrap_or_else(|_| panic!("stream stalled waiting for {needle:?}; got {text:?}"))
            .unwrap_or_else(|| panic!("stream ended before {needle:?}; got {text:?}"))
            .unwrap();
        if let Ok(data) = frame.into_data() {
            text.push_str(&String::from_utf8_lossy(&data));
        }
    }
    text
}

#[tokio::test]
async fn api_event_stream_filters_org_id_and_refuses_foreign_org_with_org_forbidden() {
    let h = two_org_hub();
    let seq_default_pre = append_in(&h.state.hub, DEFAULT_ORG, "test.partb", "builder-1", "def-pre");
    let seq_orgb_pre = append_in(&h.state.hub, ORG_B, "test.partb", "builder-1", "orgb-pre");

    // Non-hub org-b caller gets identical 403 `org_forbidden` for existing & missing foreign orgs.
    let resp_def = h.send(get("/api/events/stream?org_id=default", None, Some(ORG_B_TOKEN))).await;
    assert_eq!(resp_def.status(), StatusCode::FORBIDDEN);
    let body_def = json_body(resp_def).await;

    let resp_missing = h.send(get("/api/events/stream?org_id=no-such-org", None, Some(ORG_B_TOKEN))).await;
    assert_eq!(resp_missing.status(), StatusCode::FORBIDDEN);
    let body_missing = json_body(resp_missing).await;
    assert_eq!(body_def, body_missing, "org_forbidden must not leak org existence");
    assert_eq!(body_def["reason_code"], "org_forbidden", "{body_def}");

    // Non-hub default-org caller (`Developer`) also gets 403 `org_forbidden` on foreign orgs.
    let resp_dev_foreign =
        h.send(get("/api/events/stream?org_id=org-b", None, Some(DEFAULT_DEV_TOKEN))).await;
    assert_eq!(resp_dev_foreign.status(), StatusCode::FORBIDDEN);
    let body_dev_foreign = json_body(resp_dev_foreign).await;
    assert_eq!(body_dev_foreign["reason_code"], "org_forbidden", "{body_dev_foreign}");

    // Org-b caller passing its own org_id succeeds and receives only org-b rows with `org_id`.
    let resp_b_self = h
        .send(get(
            "/api/events/stream?org_id=org-b&channel_prefix=test.partb&after_seq=0",
            None,
            Some(ORG_B_TOKEN),
        ))
        .await;
    assert_eq!(resp_b_self.status(), StatusCode::OK);
    let mut b_body = resp_b_self.into_body();
    let b_chunk = read_until_contains(&mut b_body, &format!("id: {seq_orgb_pre}\n")).await;
    assert!(!b_chunk.contains("def-pre"), "default row leaked to org-b stream: {b_chunk}");
    assert!(b_chunk.contains("\"org_id\":\"org-b\""), "missing org_id in SSE data: {b_chunk}");

    // Hub-wide operator filtering `org_id=org-b` receives only org-b rows on both backfill and live push.
    let resp_op = h
        .send(get(
            "/api/events/stream?org_id=org-b&channel_prefix=test.partb&after_seq=0",
            None,
            Some(OP_TOKEN),
        ))
        .await;
    assert_eq!(resp_op.status(), StatusCode::OK);
    let mut op_body = resp_op.into_body();
    let backfill = read_until_contains(&mut op_body, &format!("id: {seq_orgb_pre}\n")).await;
    assert!(
        !backfill.contains(&format!("id: {seq_default_pre}\n")),
        "default backfill row leaked past org_id filter: {backfill}"
    );
    assert!(backfill.contains("\"org_id\":\"org-b\""), "{backfill}");

    // Live broadcast: default row is filtered out, org-b row arrives with `"org_id":"org-b"`.
    let _seq_default_live = append_in(&h.state.hub, DEFAULT_ORG, "test.partb", "builder-1", "def-live");
    let seq_orgb_live = append_in(&h.state.hub, ORG_B, "test.partb", "builder-1", "orgb-live");
    let live = read_until_contains(&mut op_body, &format!("id: {seq_orgb_live}\n")).await;
    assert!(!live.contains("def-live"), "default live row leaked past org_id filter: {live}");
    assert!(live.contains("orgb-live") && live.contains("\"org_id\":\"org-b\""), "{live}");
}

#[tokio::test]
async fn ui_activity_prefixes_foreign_org_originator_only() {
    let h = two_org_hub();
    // Register a fresh same-named agent in default and in org-b so both emit
    // `agent.agent.registered`.
    let a_caller = Caller {
        label: "worker-2".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let b_caller = Caller { org_id: ORG_B.into(), ..a_caller.clone() };
    h.state.registry.call(&h.state.hub, &a_caller, "agent_heartbeat", json!({})).await.unwrap();
    h.state.registry.call(&h.state.hub, &b_caller, "agent_heartbeat", json!({})).await.unwrap();

    let resp = h.send(get("/ui/activity?channel_prefix=agent.agent.registered", None, Some(OP_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers()[axum::http::header::LOCATION],
        "/ui/app/activity?channel_prefix=agent.agent.registered"
    );

    // React Activity backfills via `event_log_query` and prefixes rows where `org_id != viewer_org`.
    let op_caller = Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Ui,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };
    let q = h
        .state
        .registry
        .call(
            &h.state.hub,
            &op_caller,
            "event_log_query",
            json!({ "channel_prefix": "agent.agent.registered", "limit": 50 }),
        )
        .await
        .unwrap();
    let events = q["events"].as_array().expect("events array");
    assert!(
        events.iter().any(|e| e["org_id"] == ORG_B && e["originator"] == "worker-2"),
        "expected foreign-org row with org_id and originator for React Activity prefixing: {q}"
    );
    assert!(
        events.iter().any(|e| e["org_id"] == DEFAULT_ORG && e["originator"] == "worker-2"),
        "expected default-org row with org_id and originator: {q}"
    );
}
