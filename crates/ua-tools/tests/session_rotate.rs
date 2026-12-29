//! End-to-end tests for atomic worker generation rotation
//! (`coordination_manage(action="session_rotate")`,
//! `docs/team-board-and-steering.md` §5, schema part `sessions.v2.lineage`,
//! task #3194).

use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use serde_json::{Value, json};
use ua_core::config::HarnessConfig;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_store::evidence::CheckpointClass;
use ua_store::evidence_bundle::export_schema::schema_stub_class;
use ua_store::ledger;
use ua_tools::families::node_queue::credentials;
use ua_tools::families::sessions_lifecycle::PACKET_BYTE_LIMIT;
use ua_tools::{Hub, Registry, builtin_registry, grant};

const NODE: &str = "node-a";
const SCRIPT: &str = "printf %s \"$UA_AGENT_BEARER_TOKEN\" > cred.txt; \
                      while [ ! -f go ]; do sleep 0.05; done; exit 0";

struct H {
    hub: Hub,
    reg: Registry,
    dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into()];
        cfg.lifecycle_operators = Some(vec!["operator".into()]);
        cfg.session_credentials_enabled = true;
        cfg.agent_tokens = Some(SecretString::from("worker-1:static-test-bearer-0001".to_string()));
        cfg.harnesses.insert(
            "cred".into(),
            HarnessConfig {
                argv: vec!["/bin/sh".into(), "-c".into(), SCRIPT.into()],
                timeout_s: 60,
                pass_agent_token: true,
                ..HarnessConfig::default()
            },
        );
        let hub = Hub::in_memory(cfg).unwrap();
        let reg = builtin_registry();
        Self { hub, reg, dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) failed: {e:?}"),
        }
    }

    async fn manage(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn gated(&self, who: &Caller, tool: &str, args: Value) -> Value {
        let parked = self.call(who, tool, args.clone()).await.unwrap_err();
        let UaError::ApprovalRequired { approval_id, .. } = parked else {
            panic!("expected approval required, got {parked:?}");
        };
        self.ok(&human(DEFAULT_ORG), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
            .await;
        self.ok(who, tool, args).await
    }

    async fn register_node(&self, who: &Caller) {
        let facts = json!({
            "backends": ["acp:claude"],
            "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
            "node_features": ["acp_session_mcp", "session_settings"],
        });
        self.ok(who, "node_register", json!({ "node": NODE, "facts": facts })).await;
    }

    async fn claimed_node_item(&self, worker: &Caller, requester: &Caller, task_id: i64) -> String {
        let args = json!({
            "node": NODE,
            "backend": "acp:claude",
            "prompt": "continue task",
            "cwd": "/srv/work/repo",
            "task_id": task_id,
        });
        let id = self.gated(requester, "node_dispatch", args).await["item_id"].as_str().unwrap().to_string();
        let claimed = self.ok(worker, "node_claim", json!({ "node": NODE })).await;
        assert_eq!(claimed["item"]["item_id"], id);
        id
    }
}

fn agent(label: &str, profile: Profile, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile,
        enforce_profile: true,
        session_key: Some(format!("{label}-{org}-sess")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn unverified_agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Anonymous,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Stdio,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn human(org: &str) -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: false,
        session_key: Some(format!("op-{org}")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn create_org(hub: &Hub, org_id: &str) {
    let oid = org_id.to_string();
    let now = ua_core::time::now();
    hub.db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, created_at) \
                 VALUES (?1, ?1, ?1, 'active', ?2)",
                rusqlite::params![oid, now],
            )?;
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn rotate_atomic_end_to_end_lineage_board_handoff_and_packet() {
    let h = H::new();
    let w1 = agent("worker-1", Profile::Developer, DEFAULT_ORG);
    let w2 = agent("worker-2", Profile::Developer, DEFAULT_ORG);
    let op = human(DEFAULT_ORG);

    // Bind project repo so we can create a commit deliverable + revision.
    h.manage(
        &op,
        "project_repo_bind",
        json!({ "project": "core", "repo": "acme/core", "default_branch": "main" }),
    )
    .await
    .unwrap();

    // Create two tasks: task1 will rotate; task2 will not rotate.
    let t1 = h.ok(&w1, "task_add", json!({ "title": "Implement rotation", "project": "core" })).await;
    let task_id = t1["id"].as_i64().unwrap();
    let t2 = h.ok(&w1, "task_add", json!({ "title": "Unrotated task", "project": "core" })).await;
    let unrotated_task_id = t2["id"].as_i64().unwrap();

    h.ok(&w1, "task_claim", json!({ "id": task_id })).await;

    // Anchor workflow head + deliverable revision + board entries on task1.
    let head_sha = "0123456789abcdef0123456789abcdef01234567";
    let deliv =
        h.ok(&w1, "deliverable_create", json!({ "task_id": task_id, "title": "Rotation slice" })).await;
    let deliv_id = deliv["deliverable"]["id"].as_i64().unwrap();
    let rev = h
        .ok(
            &w1,
            "deliverable_revise",
            json!({ "deliverable_id": deliv_id, "commit": head_sha, "summary": "Initial rotation" }),
        )
        .await;
    let rev_id = rev["latest_revision"]["id"]
        .as_i64()
        .or_else(|| rev["revision"]["id"].as_i64())
        .unwrap_or_else(|| panic!("missing revision id in {rev}"));

    h.manage(
        &w1,
        "task_workflow_set",
        json!({
            "task_id": task_id,
            "stage": "implement",
            "goal": "Ship atomic session rotation",
            "focus": "ua-store and ua-tools",
            "head_sha": head_sha,
        }),
    )
    .await
    .unwrap();

    h.ok(
        &w1,
        "board_post",
        json!({
            "task_id": task_id,
            "entry_type": "FACT",
            "content": "sessions.v2.lineage adds parent_session_id and generation",
        }),
    )
    .await;

    // Start Gen 1 session.
    let s1 = h
        .ok(&w1, "session_start", json!({ "task_id": task_id, "kind": "acp", "branch": "feat/rotation" }))
        .await;
    let gen1_id = s1["session_id"].as_str().unwrap().to_string();

    // Rotate Gen 1 -> Gen 2.
    let rot = h
        .manage(
            &w1,
            "session_rotate",
            json!({
                "session_id": gen1_id,
                "done": ["Added sessions.v2.lineage schema part"],
                "next_steps": ["Verify factory scenario over HTTP"],
                "open_questions": ["Confirm board RETIRE entry appears in lifecycle"],
                "summary": "gen1 context full; handing to gen2",
            }),
        )
        .await
        .unwrap();

    assert_eq!(rot["ok"], json!(true));
    assert_eq!(rot["old_session_id"], json!(gen1_id));
    let gen2_id = rot["new_session_id"].as_str().unwrap().to_string();
    assert_ne!(gen1_id, gen2_id);
    assert_eq!(rot["old_generation"], json!(1));
    assert_eq!(rot["new_generation"], json!(2));
    assert_eq!(rot["board_id"], json!(format!("task:{task_id}")));
    assert!(rot["board_retire_seq"].as_i64().unwrap() >= 2);
    assert_eq!(rot["workflow_head_sha"], json!(head_sha));
    assert_eq!(rot["deliverable_revision_id"], json!(rev_id));
    assert_eq!(rot["next_resume_call"]["tool"], json!("session_packet"));
    assert_eq!(rot["next_resume_call"]["args"]["task_id"], json!(task_id));
    assert!(
        rot["next_resume_call"]["args"].get("session_id").is_none(),
        "next_resume_call must not pass session_id so uas_ credentials can call it"
    );

    // Gen 1 closed with exit_status = rotated; Gen 2 starting with lineage.
    let (g1_status, g1_exit, g2_status, g2_parent, g2_gen): (
        String,
        Option<String>,
        String,
        Option<String>,
        i64,
    ) = h
        .hub
        .db()
        .read({
            let g1 = gen1_id.clone();
            let g2 = gen2_id.clone();
            move |c| {
                let (s1, e1): (String, Option<String>) = c.query_row(
                    "SELECT status, exit_status FROM agent_sessions WHERE id = ?1",
                    [&g1],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let (s2, p2, gen2): (String, Option<String>, i64) = c.query_row(
                    "SELECT status, parent_session_id, generation FROM agent_sessions WHERE id = ?1",
                    [&g2],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                Ok((s1, e1, s2, p2, gen2))
            }
        })
        .unwrap();
    assert_eq!(g1_status, "completed");
    assert_eq!(g1_exit.as_deref(), Some("rotated"));
    assert_eq!(g2_status, "starting");
    assert_eq!(g2_parent.as_deref(), Some(gen1_id.as_str()));
    assert_eq!(g2_gen, 2);

    // Task claim continuity preserved across rotation.
    let (task_status, claimed_by): (String, Option<String>) = h
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row("SELECT status, claimed_by FROM tasks WHERE id = ?1", [task_id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?)
        })
        .unwrap();
    assert_eq!(task_status, "doing");
    assert_eq!(claimed_by.as_deref(), Some("worker-1"));

    // Board has RETIRE lifecycle entry.
    let board = h.ok(&w1, "board_read", json!({ "task_id": task_id, "include_lifecycle": true })).await;
    let lifecycle = board["lifecycle"].as_array().unwrap();
    assert!(
        lifecycle.iter().any(|e| e["entry_type"] == "RETIRE"
            && e["content"].as_str().is_some_and(|s| s.contains("gen1 context full"))),
        "RETIRE gist missing: {lifecycle:?}"
    );

    // `agent.session.rotated` ledger row exports in clear (both Org and Hub classes).
    let ev = h
        .hub
        .db()
        .read(|c| {
            let page = ledger::query_filtered(
                c,
                &ledger::EventQuery {
                    channels: Some(vec!["agent.session.rotated".into()]),
                    limit: Some(5),
                    ..Default::default()
                },
                "org_id = ?",
                &[&DEFAULT_ORG],
            )?;
            Ok(page.events)
        })
        .unwrap();
    assert_eq!(ev.len(), 1);
    let payload = &ev[0].payload;
    assert_eq!(payload["old_session_id"], json!(gen1_id));
    assert_eq!(payload["new_session_id"], json!(gen2_id));
    assert_eq!(payload["old_generation"], json!(1));
    assert_eq!(payload["new_generation"], json!(2));
    assert_eq!(schema_stub_class("agent.session.rotated", payload, CheckpointClass::Org), None);
    assert_eq!(schema_stub_class("agent.session.rotated", payload, CheckpointClass::Hub), None);

    // session_packet without session_id for owning agent inherits sealed handoff + rotation + board + workflow.
    let pkt_w1 = h.ok(&w1, "session_packet", json!({ "task_id": task_id })).await;
    assert!(pkt_w1.to_string().len() <= PACKET_BYTE_LIMIT);
    assert_eq!(pkt_w1["rotation"]["old_session_id"], json!(gen1_id));
    assert_eq!(pkt_w1["rotation"]["new_session_id"], json!(gen2_id));
    assert_eq!(pkt_w1["rotation"]["old_generation"], json!(1));
    assert_eq!(pkt_w1["rotation"]["new_generation"], json!(2));
    let done_arr = pkt_w1["handoff_note"]["done"].as_array().unwrap();
    assert!(done_arr.iter().any(|v| v.as_str().is_some_and(|s| s.contains(head_sha))));
    assert!(done_arr.iter().any(|v| v.as_str().is_some_and(|s| s.contains("deliverable #"))));
    assert!(pkt_w1["board"].is_object());
    assert!(pkt_w1["workflow"].is_object());

    // Review check #1: a SECOND agent in the SAME org on the SAME task must NOT
    // see worker-1's sealed handoff note or rotation metadata when omitting session_id.
    let pkt_w2 = h.ok(&w2, "session_packet", json!({ "task_id": task_id })).await;
    assert!(
        pkt_w2["handoff_note"].is_null(),
        "second same-org agent must not see another agent's handoff note: {}",
        pkt_w2["handoff_note"]
    );
    assert!(
        pkt_w2.get("rotation").is_none(),
        "second same-org agent must not receive rotation section when note is inaccessible"
    );

    // Review check #2: an unrotated task calling session_packet without session_id
    // receives NO `rotation` section and null `handoff_note`.
    let pkt_unrotated = h.ok(&w1, "session_packet", json!({ "task_id": unrotated_task_id })).await;
    assert!(pkt_unrotated["handoff_note"].is_null());
    assert!(pkt_unrotated.get("rotation").is_none());

    // Chained rotation using an explicit draft `note_id` on Gen 2 -> Gen 3.
    let draft = h
        .manage(
            &w1,
            "session_handoff_propose",
            json!({
                "session_id": gen2_id,
                "done": ["Finished gen2 verification"],
                "next_steps": ["Open pull request"],
            }),
        )
        .await
        .unwrap();
    let draft_id = draft["id"].as_i64().unwrap();
    let rot2 =
        h.manage(&w1, "session_rotate", json!({ "session_id": gen2_id, "note_id": draft_id })).await.unwrap();
    assert_eq!(rot2["old_generation"], json!(2));
    assert_eq!(rot2["new_generation"], json!(3));
    assert_eq!(rot2["handoff_note_id"], json!(draft_id));
}

#[tokio::test]
async fn rotate_refuses_research_unverified_other_agent_and_session_credential() {
    let h = H::new();
    let w1 = agent("worker-1", Profile::Developer, DEFAULT_ORG);
    let w2 = agent("worker-2", Profile::Developer, DEFAULT_ORG);
    let researcher_own = agent("worker-1", Profile::Research, DEFAULT_ORG);
    let researcher_other = agent("researcher", Profile::Research, DEFAULT_ORG);
    let anon = unverified_agent("worker-1");
    let op = human(DEFAULT_ORG);

    let s1 = h.ok(&w1, "session_start", json!({ "kind": "acp" })).await;
    let gen1_id = s1["session_id"].as_str().unwrap().to_string();

    // Profile::Research is refused by the registry's profile action gate
    // (`action_denied`, since `session_rotate` is not in RESEARCH_ALLOWED_ACTIONS).
    for caller in [&researcher_own, &researcher_other] {
        let err = h.manage(caller, "session_rotate", json!({ "session_id": gen1_id })).await.unwrap_err();
        assert_eq!(err.code(), "denied", "expected research refusal, got {err:?}");
        assert_eq!(err.reason_code(), Some("action_denied"));
    }

    // Unverified caller refused.
    let err = h.manage(&anon, "session_rotate", json!({ "session_id": gen1_id })).await.unwrap_err();
    assert_eq!(err.code(), "denied");

    // Another verified agent refused.
    let err = h.manage(&w2, "session_rotate", json!({ "session_id": gen1_id })).await.unwrap_err();
    assert_eq!(err.code(), "denied");
    assert_eq!(err.reason_code(), Some("not_session_owner"));

    // A caller running under a `uas_...` SessionGrant is refused in v1.
    let fake_grant = Arc::new(grant::SessionGrant {
        tools: ["coordination_manage".to_string()].into_iter().collect(),
        credential_id: "0123456789abcdef".into(),
        binding: grant::GrantBinding::NodeItem { item_id: "item-1".into() },
        task_id: None,
    });
    let err = grant::scope(Some(fake_grant), async {
        h.manage(&w1, "session_rotate", json!({ "session_id": gen1_id })).await
    })
    .await
    .unwrap_err();
    assert_eq!(err.code(), "denied");
    assert!(
        matches!(err.reason_code(), Some("session_tool_unscoped" | "session_credential_forbidden")),
        "expected session grant refusal, got {err:?}"
    );

    // Org operator succeeds.
    let rot = h.manage(&op, "session_rotate", json!({ "session_id": gen1_id })).await.unwrap();
    assert_eq!(rot["ok"], json!(true));
    assert_eq!(rot["old_generation"], json!(1));
    assert_eq!(rot["new_generation"], json!(2));

    // Rotating the already-completed Gen 1 session again fails with conflict.
    let err = h.manage(&op, "session_rotate", json!({ "session_id": gen1_id })).await.unwrap_err();
    assert_eq!(err.code(), "conflict");
    assert_eq!(err.reason_code(), Some("session_not_active"));
}

#[tokio::test]
async fn rotate_terminates_node_item_revokes_credential_and_blocks_remint() {
    let h = H::new();
    let worker = agent("worker-1", Profile::Developer, DEFAULT_ORG);
    let lead = agent("lead-1", Profile::Lead, DEFAULT_ORG);

    h.register_node(&worker).await;
    let task_id =
        h.ok(&lead, "task_add", json!({ "title": "Node rotation test" })).await["id"].as_i64().unwrap();
    h.ok(&worker, "task_claim", json!({ "id": task_id })).await;

    let item_id = h.claimed_node_item(&worker, &lead, task_id).await;
    let minted = h
        .ok(&worker, "node_session_credential", json!({ "node": NODE, "item_id": item_id, "attempt": 1 }))
        .await;
    let cred = minted["credential"].as_str().unwrap().to_string();
    assert!(cred.starts_with("uas_"));
    assert!(credentials::verify(&h.hub, &cred).is_ok());

    let gen1_id =
        h.ok(&worker, "session_start", json!({ "task_id": task_id, "kind": "acp" })).await["session_id"]
            .as_str()
            .unwrap()
            .to_string();

    let rot = h
        .manage(&worker, "session_rotate", json!({ "session_id": gen1_id, "item_id": item_id }))
        .await
        .unwrap();
    assert_eq!(rot["revoked_credential_count"], json!(1));
    assert_eq!(rot["terminated_item_id"], json!(item_id));
    assert!(
        !rot.to_string().contains("uas_"),
        "rotation response must never contain a plaintext uas_ credential"
    );

    // Gen 1 credential is immediately refused.
    assert!(credentials::verify(&h.hub, &cred).is_err());

    // Claimed node item stays `claimed` with `cancel_requested = 1` so the
    // node's next heartbeat receives it in its cancel list; re-minting is refused.
    let (status, cancel_req): (String, i64) = h
        .hub
        .db()
        .read({
            let iid = item_id.clone();
            move |c| {
                Ok(c.query_row(
                    "SELECT status, cancel_requested FROM node_dispatch WHERE id = ?1",
                    [iid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            }
        })
        .unwrap();
    assert_eq!(status, "claimed");
    assert_eq!(cancel_req, 1);

    // Next heartbeat from the node includes `item_id` in its cancel list.
    let hb = h.ok(&worker, "node_heartbeat", json!({ "node": NODE, "running": item_id })).await;
    let cancel_list = hb["cancel"].as_array().unwrap();
    assert!(
        cancel_list.iter().any(|v| v.as_str() == Some(item_id.as_str())),
        "heartbeat cancel list must contain rotated claimed item: {hb}"
    );

    let remint_err = h
        .call(&worker, "node_session_credential", json!({ "node": NODE, "item_id": item_id, "attempt": 1 }))
        .await
        .unwrap_err();
    assert_eq!(remint_err.code(), "conflict");
    assert_eq!(remint_err.reason_code(), Some("cancel_requested"));

    // A queued (unclaimed) node item moves straight to `cancelled` on rotation.
    let queued_args = json!({
        "node": NODE,
        "backend": "acp:claude",
        "prompt": "queued gen2",
        "cwd": "/srv/work/repo",
        "task_id": task_id,
    });
    let queued_id =
        h.gated(&lead, "node_dispatch", queued_args).await["item_id"].as_str().unwrap().to_string();
    let gen2_id = rot["new_session_id"].as_str().unwrap().to_string();
    h.manage(&worker, "session_rotate", json!({ "session_id": gen2_id, "item_id": queued_id }))
        .await
        .unwrap();
    let q_status: String = h
        .hub
        .db()
        .read({
            let qid = queued_id.clone();
            move |c| Ok(c.query_row("SELECT status FROM node_dispatch WHERE id = ?1", [qid], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(q_status, "cancelled");
}

#[cfg(unix)]
#[tokio::test]
async fn rotate_terminates_dispatch_run_halts_revokes_credential_and_blocks_remint() {
    let h = H::new();
    let worker = agent("worker-1", Profile::Developer, DEFAULT_ORG);
    let op = human(DEFAULT_ORG);

    h.ok(&worker, "agent_heartbeat", json!({})).await;
    let task_id =
        h.ok(&worker, "task_add", json!({ "title": "Dispatch rotation test" })).await["id"].as_i64().unwrap();
    let wt = h.dir.path().join("wt");
    std::fs::create_dir_all(&wt).unwrap();
    let wt_str = wt.display().to_string();
    h.hub
        .db()
        .write(move |tx| {
            tx.execute(
                "UPDATE tasks SET worktree_path = ?1 WHERE id = ?2",
                rusqlite::params![wt_str, task_id],
            )?;
            Ok(())
        })
        .unwrap();

    let d_args = json!({ "task_id": task_id, "agent": "worker-1", "harness": "cred" });
    let out = h.gated(&worker, "dispatch_task", d_args).await;
    assert_eq!(out["state"], "running", "{out}");
    let run_id = out["run_id"].as_str().unwrap().to_string();

    // Wait for child to write its minted run credential.
    let cred_file = wt.join("cred.txt");
    for _ in 0..200 {
        if std::fs::metadata(&cred_file).is_ok_and(|m| m.len() > 0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let cred = std::fs::read_to_string(&cred_file).unwrap();
    assert!(cred.starts_with("uas_"), "expected minted dispatch credential");
    assert!(credentials::verify(&h.hub, &cred).is_ok());

    let gen1_id =
        h.ok(&worker, "session_start", json!({ "task_id": task_id, "kind": "dispatch" })).await["session_id"]
            .as_str()
            .unwrap()
            .to_string();

    // Rotate Gen 1 with run_id.
    let rot =
        h.manage(&op, "session_rotate", json!({ "session_id": gen1_id, "run_id": run_id })).await.unwrap();
    assert_eq!(rot["ok"], json!(true));
    assert_eq!(rot["terminated_run_id"], json!(run_id));
    assert_eq!(rot["revoked_credential_count"], json!(1));
    assert_eq!(rot["run_cessation"], json!("confirmed"));
    assert!(!rot.to_string().contains("uas_"));

    // Gen 1 dispatch credential immediately fails verification.
    assert!(credentials::verify(&h.hub, &cred).is_err());

    // Run row finalized via `finalize_cancellation_with_class`: terminal
    // cancelled + confirmed, receipt recorded, `tasks.current_run_id` cleared,
    // and run halt cleared once cessation is confirmed.
    let (state, outcome, reason, current_run_id, receipt_count): (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
    ) = h
        .hub
        .db()
        .read({
            let rid = run_id.clone();
            move |c| {
                let (s, o, r): (String, Option<String>, Option<String>) = c.query_row(
                    "SELECT state, termination_outcome, failure_reason FROM dispatch_runs WHERE run_id = ?1",
                    [&rid],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                let cur: Option<String> =
                    c.query_row("SELECT current_run_id FROM tasks WHERE id = ?1", [task_id], |row| {
                        row.get(0)
                    })?;
                let rc: i64 =
                    c.query_row("SELECT COUNT(*) FROM dispatch_receipts WHERE run_id = ?1", [&rid], |row| {
                        row.get(0)
                    })?;
                Ok((s, o, r, cur, rc))
            }
        })
        .unwrap();
    assert_eq!(state, "cancelled");
    assert_eq!(outcome.as_deref(), Some("confirmed"));
    assert_eq!(reason.as_deref(), Some("session_rotated"));
    assert_eq!(current_run_id, None, "finalize_cancellation_with_class must clear tasks.current_run_id");
    assert!(receipt_count >= 1, "dispatch receipt must be written");

    let halt = h
        .hub
        .db()
        .read({
            let rid = run_id.clone();
            move |c| ua_store::dispatch_halt::get_run_halt(c, DEFAULT_ORG, &rid)
        })
        .unwrap()
        .expect("run halt must be recorded");
    assert_eq!(halt.reason, "session_rotated");
    assert!(halt.cleared_at.is_some(), "run halt is cleared once cessation is confirmed");

    // Clean up child marker file if still present.
    let _ = std::fs::write(wt.join("go"), "done");
}

#[cfg(unix)]
#[tokio::test]
async fn rotate_unconfirmed_dispatch_stop_holds_live_slot() {
    let h = H::new();
    let worker = agent("worker-1", Profile::Developer, DEFAULT_ORG);
    let op = human(DEFAULT_ORG);

    h.ok(&worker, "agent_heartbeat", json!({})).await;
    let task_id = h.ok(&worker, "task_add", json!({ "title": "Unconfirmed stop slot hold" })).await["id"]
        .as_i64()
        .unwrap();
    let gen1_id =
        h.ok(&worker, "session_start", json!({ "task_id": task_id, "kind": "dispatch" })).await["session_id"]
            .as_str()
            .unwrap()
            .to_string();

    // Seed a live dispatch run with a live PID we cannot prove is ours
    // (`pgid = NULL` -> `executor::terminate` returns `"not_ours"` -> cessation `"unknown"`).
    let run_id = "run-unconfirmed-0001".to_string();
    let now = ua_core::time::now();
    let live_pid = i64::from(std::process::id());
    h.hub
        .db()
        .write({
            let rid = run_id.clone();
            let ts = now.clone();
            move |tx| {
                tx.execute(
                    "INSERT INTO dispatch_runs (org_id, run_id, task_id, agent_label, state, actor, \
                     attempt, fence, pid, pgid, created_at, updated_at, started_at) \
                     VALUES (?1, ?2, ?3, 'worker-1', 'running', 'operator', 1, 1, ?4, NULL, ?5, ?5, ?5)",
                    rusqlite::params![DEFAULT_ORG, rid, task_id, live_pid, ts],
                )?;
                Ok(())
            }
        })
        .unwrap();

    let rot =
        h.manage(&op, "session_rotate", json!({ "session_id": gen1_id, "run_id": run_id })).await.unwrap();
    assert_eq!(rot["ok"], json!(true));
    assert_eq!(rot["run_termination"], json!("not_ours"));
    assert_eq!(rot["run_cessation"], json!("unknown"));

    let (state, outcome): (String, Option<String>) = h
        .hub
        .db()
        .read({
            let rid = run_id.clone();
            move |c| {
                Ok(c.query_row(
                    "SELECT state, termination_outcome FROM dispatch_runs WHERE run_id = ?1",
                    [rid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            }
        })
        .unwrap();
    assert_eq!(state, "cancelled");
    assert_eq!(outcome.as_deref(), Some("unknown"));

    // Run halt remains uncleared while cessation is unconfirmed.
    let halt = h
        .hub
        .db()
        .read({
            let rid = run_id.clone();
            move |c| ua_store::dispatch_halt::get_run_halt(c, DEFAULT_ORG, &rid)
        })
        .unwrap()
        .expect("run halt must remain recorded");
    assert!(halt.cleared_at.is_none());

    // Live slot remains held by `idx_dispatch_runs_live_task`: a second live run
    // on the same task is refused until cessation is confirmed.
    let second_run_err = h.hub.db().write({
        let ts = now;
        move |tx| {
            tx.execute(
                "INSERT INTO dispatch_runs (org_id, run_id, task_id, agent_label, state, actor, \
                 attempt, fence, created_at, updated_at) \
                 VALUES (?1, 'run-gen2-blocked-0001', ?2, 'worker-1', 'claimed', 'operator', 1, 1, ?3, ?3)",
                rusqlite::params![DEFAULT_ORG, task_id, ts],
            )?;
            Ok(())
        }
    });
    assert!(second_run_err.is_err(), "unconfirmed cessation must keep the task's live slot held");
}

#[tokio::test]
async fn rotate_resolves_live_items_directly_and_refuses_ambiguity() {
    let h = H::new();
    let worker = agent("worker-1", Profile::Developer, DEFAULT_ORG);
    let lead = agent("lead-1", Profile::Lead, DEFAULT_ORG);

    h.register_node(&worker).await;
    let task_id =
        h.ok(&lead, "task_add", json!({ "title": "Direct lookup test" })).await["id"].as_i64().unwrap();
    h.ok(&worker, "task_claim", json!({ "id": task_id })).await;

    // Case 1: Claimed node item with NO minted credential yet; omitting `item_id`
    // must still discover and cancel it directly so a credential cannot be minted.
    let item1 = h.claimed_node_item(&worker, &lead, task_id).await;
    let gen1 =
        h.ok(&worker, "session_start", json!({ "task_id": task_id, "kind": "acp" })).await["session_id"]
            .as_str()
            .unwrap()
            .to_string();

    let rot1 = h.manage(&worker, "session_rotate", json!({ "session_id": gen1 })).await.unwrap();
    assert_eq!(rot1["terminated_item_id"], json!(item1));
    assert_eq!(rot1["revoked_credential_count"], json!(0));
    let mint_err = h
        .call(&worker, "node_session_credential", json!({ "node": NODE, "item_id": item1, "attempt": 1 }))
        .await
        .unwrap_err();
    assert_eq!(mint_err.code(), "conflict");
    assert_eq!(mint_err.reason_code(), Some("cancel_requested"));

    // Case 2: Two live node items on the same task for the same agent.
    // Omitting `item_id` must refuse (`ambiguous_live_items`) listing both ids;
    // naming one item cancels ONLY that item and leaves the sibling untouched.
    let item2 = h
        .gated(
            &lead,
            "node_dispatch",
            json!({
                "node": NODE,
                "backend": "acp:claude",
                "prompt": "sibling queued item",
                "cwd": "/srv/work/repo",
                "task_id": task_id,
            }),
        )
        .await["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    let gen2 = rot1["new_session_id"].as_str().unwrap().to_string();
    let ambig = h.manage(&worker, "session_rotate", json!({ "session_id": gen2 })).await.unwrap_err();
    assert_eq!(ambig.code(), "conflict");
    assert_eq!(ambig.reason_code(), Some("ambiguous_live_items"));
    let msg = ambig.to_string();
    assert!(msg.contains(&item1) && msg.contains(&item2), "error must list both live items: {msg}");

    // Explicitly naming `item2` rotates cleanly and leaves `item1` unchanged.
    let rot2 =
        h.manage(&worker, "session_rotate", json!({ "session_id": gen2, "item_id": item2 })).await.unwrap();
    assert_eq!(rot2["terminated_item_id"], json!(item2));
    let (s1, s2): (String, String) = h
        .hub
        .db()
        .read({
            let i1 = item1.clone();
            let i2 = item2.clone();
            move |c| {
                let s1: String =
                    c.query_row("SELECT status FROM node_dispatch WHERE id = ?1", [i1], |r| r.get(0))?;
                let s2: String =
                    c.query_row("SELECT status FROM node_dispatch WHERE id = ?1", [i2], |r| r.get(0))?;
                Ok((s1, s2))
            }
        })
        .unwrap();
    assert_eq!(s1, "claimed");
    assert_eq!(s2, "cancelled");
}

#[tokio::test]
async fn rotate_two_agent_task_handoff_preserves_newer_agents_note() {
    let h = H::new();
    let agent_a = agent("worker-1", Profile::Developer, DEFAULT_ORG);
    let agent_b = agent("worker-2", Profile::Developer, DEFAULT_ORG);
    let agent_c = agent("worker-3", Profile::Developer, DEFAULT_ORG);

    let task_id = h.ok(&agent_a, "task_add", json!({ "title": "Multi-agent handoff lineage" })).await["id"]
        .as_i64()
        .unwrap();

    // Agent A rotates twice (gen 1 -> gen 2 -> gen 3).
    let a1 =
        h.ok(&agent_a, "session_start", json!({ "task_id": task_id, "kind": "acp" })).await["session_id"]
            .as_str()
            .unwrap()
            .to_string();
    let a_rot1 = h
        .manage(
            &agent_a,
            "session_rotate",
            json!({ "session_id": a1, "done": ["agent-a gen1"], "next_steps": ["agent-a gen2"] }),
        )
        .await
        .unwrap();
    let a2 = a_rot1["new_session_id"].as_str().unwrap().to_string();
    let a_rot2 = h
        .manage(
            &agent_a,
            "session_rotate",
            json!({ "session_id": a2, "done": ["agent-a gen2"], "next_steps": ["agent-a gen3"] }),
        )
        .await
        .unwrap();
    assert_eq!(a_rot2["new_generation"], json!(3));

    // Agent B later takes the task and rotates once (gen 1 -> gen 2, lower generation number!).
    let b1 =
        h.ok(&agent_b, "session_start", json!({ "task_id": task_id, "kind": "acp" })).await["session_id"]
            .as_str()
            .unwrap()
            .to_string();
    let b_rot1 = h
        .manage(
            &agent_b,
            "session_rotate",
            json!({ "session_id": b1, "done": ["agent-b gen1 milestone"], "next_steps": ["agent-b gen2 next"] }),
        )
        .await
        .unwrap();
    assert_eq!(b_rot1["new_generation"], json!(2));

    // Agent B's session_packet (omitting session_id) must receive Agent B's own sealed handoff,
    // NOT be masked by Agent A's higher generation 3.
    let pkt_b = h.ok(&agent_b, "session_packet", json!({ "task_id": task_id })).await;
    assert_eq!(pkt_b["rotation"]["old_session_id"], json!(b1));
    assert_eq!(pkt_b["rotation"]["new_generation"], json!(2));
    assert!(
        pkt_b["handoff_note"]["done"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("agent-b gen1 milestone"))),
        "Agent B must receive its own sealed handoff: {}",
        pkt_b["handoff_note"]
    );

    // Agent A still receives its own latest sealed handoff (gen 2 -> 3).
    let pkt_a = h.ok(&agent_a, "session_packet", json!({ "task_id": task_id })).await;
    assert_eq!(pkt_a["rotation"]["old_session_id"], json!(a2));
    assert_eq!(pkt_a["rotation"]["new_generation"], json!(3));

    // A third agent in the same org still sees neither handoff nor rotation metadata.
    let pkt_c = h.ok(&agent_c, "session_packet", json!({ "task_id": task_id })).await;
    assert!(pkt_c["handoff_note"].is_null());
    assert!(pkt_c.get("rotation").is_none());
}

#[tokio::test]
async fn rotate_rolls_back_atomically_on_validation_failure() {
    let h = H::new();
    let worker = agent("worker-1", Profile::Developer, DEFAULT_ORG);
    let lead = agent("lead-1", Profile::Lead, DEFAULT_ORG);

    h.register_node(&worker).await;
    let task_id = h.ok(&lead, "task_add", json!({ "title": "Rollback proof" })).await["id"].as_i64().unwrap();
    h.ok(&worker, "task_claim", json!({ "id": task_id })).await;
    h.ok(
        &worker,
        "board_post",
        json!({ "task_id": task_id, "entry_type": "FACT", "content": "existing board fact" }),
    )
    .await;

    let item_id = h.claimed_node_item(&worker, &lead, task_id).await;
    let cred = h
        .ok(&worker, "node_session_credential", json!({ "node": NODE, "item_id": item_id, "attempt": 1 }))
        .await["credential"]
        .as_str()
        .unwrap()
        .to_string();

    let gen1_id =
        h.ok(&worker, "session_start", json!({ "task_id": task_id, "kind": "acp" })).await["session_id"]
            .as_str()
            .unwrap()
            .to_string();

    // Pass a non-existent `note_id`, which fails inside the transaction AFTER Step 1 (board RETIRE).
    let err = h
        .manage(
            &worker,
            "session_rotate",
            json!({ "session_id": gen1_id, "item_id": item_id, "note_id": 999_999 }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "not_found");

    // Verify zero partial state committed: Gen 1 still running, zero RETIRE rows,
    // zero Gen 2 rows, zero agent.session.rotated events, credential still valid.
    let (g1_status, retire_count, child_count, rot_events): (String, i64, i64, i64) = h
        .hub
        .db()
        .read({
            let g1 = gen1_id.clone();
            move |c| {
                let s: String =
                    c.query_row("SELECT status FROM agent_sessions WHERE id = ?1", [&g1], |r| r.get(0))?;
                let rc: i64 =
                    c.query_row("SELECT COUNT(*) FROM board_entries WHERE entry_type = 'RETIRE'", [], |r| {
                        r.get(0)
                    })?;
                let cc: i64 = c.query_row(
                    "SELECT COUNT(*) FROM agent_sessions WHERE parent_session_id = ?1",
                    [&g1],
                    |r| r.get(0),
                )?;
                let ec: i64 = c.query_row(
                    "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.session.rotated'",
                    [],
                    |r| r.get(0),
                )?;
                Ok((s, rc, cc, ec))
            }
        })
        .unwrap();
    assert_eq!(g1_status, "running");
    assert_eq!(retire_count, 0, "RETIRE board entry must roll back");
    assert_eq!(child_count, 0, "Gen N+1 row must roll back");
    assert_eq!(rot_events, 0, "agent.session.rotated event must roll back");
    assert!(credentials::verify(&h.hub, &cred).is_ok(), "Gen 1 credential must remain valid after rollback");
}

#[tokio::test]
async fn rotate_enforces_two_org_isolation_and_lineage_triggers() {
    let h = H::new();
    create_org(&h.hub, "org-a");
    create_org(&h.hub, "org-b");

    let a_worker = agent("worker-a", Profile::Developer, "org-a");
    let b_worker = agent("worker-b", Profile::Developer, "org-b");
    let b_op = human("org-b");

    let t_a = h.ok(&a_worker, "task_add", json!({ "title": "Org A task" })).await["id"].as_i64().unwrap();
    let s_a = h.ok(&a_worker, "session_start", json!({ "task_id": t_a, "kind": "acp" })).await["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // org-b callers (agent and operator) get not_found on org-a's session.
    for caller in [&b_worker, &b_op] {
        let err = h.manage(caller, "session_rotate", json!({ "session_id": s_a })).await.unwrap_err();
        assert_eq!(err.code(), "not_found");
    }

    // org-a rotates its own session cleanly.
    let rot = h
        .manage(
            &a_worker,
            "session_rotate",
            json!({ "session_id": s_a, "done": ["org-a secret progress"], "next_steps": ["org-a next"] }),
        )
        .await
        .unwrap();
    assert_eq!(rot["ok"], json!(true));

    // org-b cannot recover org-a's sealed handoff note.
    let err = h.manage(&b_op, "session_handoff_recover", json!({ "session_id": s_a })).await.unwrap_err();
    assert_eq!(err.code(), "not_found");

    // SQLite trigger refuses cross-org parent_session_id and self-parenting.
    let now = ua_core::time::now();
    let cross_org_err = h.hub.db().write({
        let parent = s_a.clone();
        let ts = now.clone();
        move |tx| {
            tx.execute(
                "INSERT INTO agent_sessions (org_id, id, agent, kind, status, started_at, last_heartbeat_at, \
                 parent_session_id, generation, meta) \
                 VALUES ('org-b', 'cross-child-1', 'worker-b', 'acp', 'starting', ?1, ?1, ?2, 2, '{}')",
                rusqlite::params![ts, parent],
            )?;
            Ok(())
        }
    });
    assert!(cross_org_err.is_err(), "cross-org parent_session_id must be rejected by trigger");

    let self_parent_err = h.hub.db().write({
        let ts = now;
        move |tx| {
            tx.execute(
                "INSERT INTO agent_sessions (org_id, id, agent, kind, status, started_at, last_heartbeat_at, \
                 parent_session_id, generation, meta) \
                 VALUES ('org-a', 'self-child-1', 'worker-a', 'acp', 'starting', ?1, ?1, 'self-child-1', 2, '{}')",
                rusqlite::params![ts],
            )?;
            Ok(())
        }
    });
    assert!(self_parent_err.is_err(), "self-parenting session must be rejected by trigger");

    // Verify org-a's event landed in org-a's ledger partition, invisible to org-b.
    let b_events = h
        .hub
        .db()
        .read(|c| {
            Ok(ledger::query_filtered(
                c,
                &ledger::EventQuery {
                    channels: Some(vec!["agent.session.rotated".into()]),
                    limit: Some(10),
                    ..Default::default()
                },
                "org_id = ?",
                &[&"org-b"],
            )?
            .events)
        })
        .unwrap();
    assert!(b_events.is_empty());
    let a_events = h
        .hub
        .db()
        .read(|c| {
            Ok(ledger::query_filtered(
                c,
                &ledger::EventQuery {
                    channels: Some(vec!["agent.session.rotated".into()]),
                    limit: Some(10),
                    ..Default::default()
                },
                "org_id = ?",
                &[&"org-a"],
            )?
            .events)
        })
        .unwrap();
    assert_eq!(a_events.len(), 1);
    assert_eq!(a_events[0].payload["org_id"], json!("org-a"));
    // Make sure PrincipalKind import isn't unused if we also check principal attribution.
    let _ = PrincipalKind::Agent;
}
