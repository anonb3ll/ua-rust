//! HTTP end-to-end test for `team.rotation-revokes-prior-credential`
//! (`docs/team-board-and-steering.md` §5 & §7, task #3194):
//!
//! - Generation 1 mints a real `uas_...` session credential over HTTP and uses
//!   it successfully on `/api/whoami` and `/api/tools/session_packet`.
//! - `coordination_manage(action="session_rotate")` atomically retires Gen 1,
//!   posts a board `RETIRE` gist, seals Gen 1's handoff note anchored to the
//!   workflow head, records Gen 2 lineage, terminates Gen 1's node item, and
//!   revokes Gen 1's `uas_...` credential.
//! - Gen 1's `uas_...` credential immediately fails HTTP auth (`401`), and
//!   re-minting on Gen 1's item is refused (`409`).
//! - Generation 2 mints a fresh `uas_...` credential over HTTP for the same
//!   task and calls `POST /api/tools/session_packet` with `{}` (no `session_id`,
//!   matching `SessionGrant::narrow`) — receiving Gen 1's sealed handoff note,
//!   rotation lineage, compressed board, and workflow capsule within
//!   `PACKET_BYTE_LIMIT`.
//! - Generation 2's `uas_...` credential is refused if it attempts to call
//!   `coordination_manage(action="session_rotate")` directly.

use crate::common;

use axum::http::StatusCode;
use common::{TestHub, get, json_body, post_json};
use secrecy::SecretString;
use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_tools::families::sessions_lifecycle::PACKET_BYTE_LIMIT;

const BUILDER: &str = "builder-1-test-token-0001";
const LEAD: &str = "lead-1-test-token-0002";

fn config() -> Config {
    let mut cfg = common::config();
    cfg.oauth_enabled = false;
    cfg.session_credentials_enabled = true;
    cfg.agent_tokens = Some(SecretString::from(format!("builder-1:{BUILDER},lead-1:{LEAD}")));
    cfg
}

fn human() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: Some("op-sess".into()),
        transport: Transport::Http,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

async fn post(hub: &TestHub, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    let resp = hub.send(post_json(path, &body, &[("authorization", &auth)])).await;
    let status = resp.status();
    (status, json_body(resp).await)
}

async fn dispatch_and_claim_acp(hub: &TestHub, task_id: i64, prompt: &str) -> String {
    let ask = json!({
        "node": "node-a",
        "backend": "acp:claude",
        "prompt": prompt,
        "cwd": "/srv/work/repo",
        "task_id": task_id,
    });
    let (status, v) = post(hub, "/api/node/dispatch", LEAD, ask.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{v}");
    hub.state
        .registry
        .call(
            &hub.state.hub,
            &human(),
            "approval_resolve",
            json!({ "id": v["approval_id"], "decision": "approve" }),
        )
        .await
        .unwrap();
    let (status, v) = post(hub, "/api/node/dispatch", LEAD, ask).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let item_id = v["item_id"].as_str().unwrap().to_string();
    let (status, v) = post(hub, "/api/node/claim", BUILDER, json!({ "node": "node-a" })).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["item"]["item_id"], item_id.as_str());
    item_id
}

#[tokio::test]
async fn team_rotation_revokes_prior_credential_and_gen2_reads_handoff() {
    let hub = TestHub::new(config());

    // Register node-a for builder-1.
    let facts = json!({
        "backends": ["acp:claude"],
        "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work" }],
        "node_features": ["acp_session_mcp", "session_settings"],
    });
    let (status, v) =
        post(&hub, "/api/node/register", BUILDER, json!({ "node": "node-a", "facts": facts })).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    // Create and claim task as builder-1, anchor workflow + board gist.
    let (status, t) = post(&hub, "/api/tools/task_add", LEAD, json!({ "title": "HTTP rotation E2E" })).await;
    assert_eq!(status, StatusCode::OK, "{t}");
    let task_id = t["id"].as_i64().unwrap();
    let (status, v) = post(&hub, "/api/tools/task_claim", BUILDER, json!({ "id": task_id })).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    let head_sha = "abcdef0123456789abcdef0123456789abcdef01";
    let (status, v) = post(
        &hub,
        "/api/tools/coordination_manage",
        BUILDER,
        json!({
            "action": "task_workflow_set",
            "params": {
                "task_id": task_id,
                "stage": "implement",
                "goal": "Rotate seamlessly across generations",
                "head_sha": head_sha,
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");

    let (status, v) = post(
        &hub,
        "/api/tools/board_post",
        BUILDER,
        json!({
            "task_id": task_id,
            "entry_type": "FACT",
            "content": "HTTP auth verifies session_credentials on every request",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");

    // Start Gen 1 session, claim Gen 1 node item, and mint Gen 1 uas_ credential.
    let (status, s1) =
        post(&hub, "/api/tools/session_start", BUILDER, json!({ "task_id": task_id, "kind": "acp" })).await;
    assert_eq!(status, StatusCode::OK, "{s1}");
    let gen1_id = s1["session_id"].as_str().unwrap().to_string();

    let item1 = dispatch_and_claim_acp(&hub, task_id, "gen 1 work").await;
    let (status, m1) = post(
        &hub,
        "/api/node/session_credential",
        BUILDER,
        json!({ "node": "node-a", "item_id": item1, "attempt": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{m1}");
    let cred1 = m1["credential"].as_str().unwrap().to_string();
    assert!(cred1.starts_with("uas_"));

    // Gen 1 uas_ credential works before rotation.
    let resp = hub.send(get("/api/whoami", None, Some(&cred1))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let (status, pkt_before) = post(&hub, "/api/tools/session_packet", &cred1, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{pkt_before}");
    assert!(pkt_before["handoff_note"].is_null());
    assert!(pkt_before.get("rotation").is_none());

    // Atomic rotation by builder-1's full bearer credential.
    let (status, rot) = post(
        &hub,
        "/api/tools/coordination_manage",
        BUILDER,
        json!({
            "action": "session_rotate",
            "params": {
                "session_id": gen1_id,
                "item_id": item1,
                "done": ["Completed generation 1 parsing and schema work"],
                "next_steps": ["Run generation 2 verification from session_packet"],
                "summary": "gen1 rotating to gen2",
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rot}");
    assert_eq!(rot["ok"], json!(true));
    assert_eq!(rot["old_generation"], json!(1));
    assert_eq!(rot["new_generation"], json!(2));
    assert_eq!(rot["revoked_credential_count"], json!(1));
    assert!(!rot.to_string().contains("uas_"), "no plaintext credential in response");

    // Gen 1 uas_ credential is IMMEDIATELY rejected over HTTP.
    let resp = hub.send(get("/api/whoami", None, Some(&cred1))).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let (status, _) = post(&hub, "/api/tools/session_packet", &cred1, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Re-minting on Gen 1's item is refused (`cancel_requested`), and the
    // node's next heartbeat receives `item1` in its cancel list so the node
    // stops Gen 1's process.
    let (status, remint) = post(
        &hub,
        "/api/node/session_credential",
        BUILDER,
        json!({ "node": "node-a", "item_id": item1, "attempt": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{remint}");
    assert_eq!(remint["reason"], "cancel_requested");

    let (status, hb) =
        post(&hub, "/api/node/heartbeat", BUILDER, json!({ "node": "node-a", "running": item1 })).await;
    assert_eq!(status, StatusCode::OK, "{hb}");
    assert!(
        hb["cancel"].as_array().unwrap().iter().any(|v| v.as_str() == Some(item1.as_str())),
        "node heartbeat must deliver cancel for rotated claimed item: {hb}"
    );

    // Gen 2 claims a fresh node item on the same task and mints a fresh uas_ credential.
    let item2 = dispatch_and_claim_acp(&hub, task_id, "gen 2 resume via session_packet").await;
    let (status, m2) = post(
        &hub,
        "/api/node/session_credential",
        BUILDER,
        json!({ "node": "node-a", "item_id": item2, "attempt": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{m2}");
    let cred2 = m2["credential"].as_str().unwrap().to_string();
    assert!(cred2.starts_with("uas_"));
    assert_ne!(cred1, cred2);

    // Gen 2 calls session_packet({}) with NO session_id using its real uas_ credential!
    let (status, pkt2) = post(&hub, "/api/tools/session_packet", &cred2, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{pkt2}");
    assert!(pkt2.to_string().len() <= PACKET_BYTE_LIMIT);
    assert_eq!(pkt2["rotation"]["old_session_id"], json!(gen1_id));
    assert_eq!(pkt2["rotation"]["old_generation"], json!(1));
    assert_eq!(pkt2["rotation"]["new_generation"], json!(2));
    let done = pkt2["handoff_note"]["done"].as_array().unwrap();
    assert!(
        done.iter().any(|v| v.as_str().is_some_and(|s| s.contains("generation 1 parsing"))),
        "Gen 2 must inherit Gen 1 sealed handoff done items: {done:?}"
    );
    assert!(
        done.iter().any(|v| v.as_str().is_some_and(|s| s.contains(head_sha))),
        "Gen 2 handoff must reference workflow head_sha: {done:?}"
    );
    assert!(pkt2["board"].is_object(), "Gen 2 must receive compressed mission board");
    assert_eq!(pkt2["workflow"]["head_sha"], json!(head_sha));

    // Gen 2's uas_ credential cannot invoke session_rotate directly in v1.
    let (status, denied) = post(
        &hub,
        "/api/tools/coordination_manage",
        &cred2,
        json!({ "action": "session_rotate", "params": { "session_id": rot["new_session_id"] } }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
}
