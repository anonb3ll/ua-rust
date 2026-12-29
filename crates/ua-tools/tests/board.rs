//! End-to-end tests for the Mission Gist Board (`docs/team-board-and-steering.md`
//! §3, slice 1, task #3192): `board_post`, `board_read`, `board_grep`,
//! `board_unfold`, `session_packet` projection, ledger attribution, evidence
//! export safety, and append-only triggers.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_store::evidence::CheckpointClass;
use ua_store::evidence_bundle::export_schema::schema_stub_class;
use ua_store::ledger;
use ua_tools::{Hub, Registry, builtin_registry};

struct H {
    hub: Hub,
    reg: Registry,
}

impl H {
    fn new() -> Self {
        let mut cfg = Config::for_home("/tmp/ua-board-test");
        cfg.human_identities = vec!["operator".into()];
        let hub = Hub::in_memory(cfg).unwrap();
        let reg = builtin_registry();
        Self { hub, reg }
    }

    async fn call(&self, caller: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, caller, tool, args).await
    }
}

fn agent(label: &str, id: &str, profile: Profile) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile,
        enforce_profile: true,
        session_key: Some(format!("{label}-sess")),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(id.into()),
        oauth: None,
    }
}

#[tokio::test]
async fn board_post_validation_caps_and_evidence_gate() {
    let h = H::new();
    let b1 = agent("builder-1", "ag-1", Profile::Developer);

    // Reject empty or placeholder content.
    for bad in ["", "   ", "(none)", "none", "-"] {
        let err = h
            .call(
                &b1,
                "board_post",
                json!({ "board_id": "mission:alpha", "entry_type": "FACT", "content": bad }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "expected invalid for {bad:?}");
    }

    // Reject content over 100 chars for FACT.
    let err = h
        .call(
            &b1,
            "board_post",
            json!({ "board_id": "mission:alpha", "entry_type": "FACT", "content": "a".repeat(101) }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");

    // Reject PATCH_SUMMARY and SUGGESTION without concrete evidence=.
    for kind in ["PATCH_SUMMARY", "SUGGESTION"] {
        for content in [
            "change=fixed timeout",
            "change=fixed timeout | evidence=",
            "change=fixed timeout | evidence=TBD",
            "change=fixed timeout | evidence=pending ci",
            "change=fixed timeout | evidence=should pass",
            "change=fixed timeout | evidence=N/A",
        ] {
            let err = h
                .call(
                    &b1,
                    "board_post",
                    json!({ "board_id": "mission:alpha", "entry_type": kind, "content": content }),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), "invalid_argument", "expected rejection for {kind}: {content}");
        }
    }

    // Reject detail > 64 KiB.
    let err = h
        .call(
            &b1,
            "board_post",
            json!({
                "board_id": "mission:alpha",
                "entry_type": "FACT",
                "content": "large detail rejected",
                "detail": "x".repeat(65_537),
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");

    // Reject ttl_seconds on non-CLAIM.
    let err = h
        .call(
            &b1,
            "board_post",
            json!({
                "board_id": "mission:alpha",
                "entry_type": "OBSERVED",
                "content": "seen panic",
                "ttl_seconds": 60,
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
}

#[tokio::test]
async fn board_lifecycle_folding_invalidation_grep_and_unfold() {
    let h = H::new();
    let b1 = agent("builder-1", "ag-1", Profile::Developer);
    let b2 = agent("builder-2", "ag-2", Profile::Developer);

    // 1. Claims and findings across two builders.
    let c1 = h
        .call(
            &b1,
            "board_post",
            json!({
                "board_id": "mission:beta",
                "entry_type": "CLAIM",
                "content": "owning parser.rs tokenization",
                "work_label": "wl-parse",
                "ttl_seconds": 1800,
            }),
        )
        .await
        .unwrap();
    assert_eq!(c1["entry_seq"], 1);
    assert!(c1["expires_at"].is_string());

    // Duplicate findings sharing a strong code anchor fold into count=2.
    let f1 = h
        .call(
            &b1,
            "board_post",
            json!({
                "board_id": "mission:beta",
                "entry_type": "FAIL",
                "content": "parser.rs:42 panics with ParseError on empty",
                "detail": "stack trace #1 from builder-1",
            }),
        )
        .await
        .unwrap();
    assert_eq!(f1["handle"], "G2");

    let f2 = h
        .call(
            &b2,
            "board_post",
            json!({
                "board_id": "mission:beta",
                "entry_type": "FAIL",
                "content": "reproduced ParseError in parser.rs:42",
                "detail": "stack trace #2 from builder-2",
            }),
        )
        .await
        .unwrap();
    assert_eq!(f2["handle"], "G3");

    // Patch summary v1 -> invalidated by subsequent FAIL on same work_label -> replaced by v2.
    let p1 = h
        .call(
            &b1,
            "board_post",
            json!({
                "board_id": "mission:beta",
                "entry_type": "PATCH_SUMMARY",
                "content": "change=handle empty input | evidence=cargo test parser passed (4/4)",
                "work_label": "wl-parse",
                "detail": "diff v1",
            }),
        )
        .await
        .unwrap();
    assert_eq!(p1["verified_checkpoint"], true);

    h.call(
        &b1,
        "board_post",
        json!({
            "board_id": "mission:beta",
            "entry_type": "FAIL",
            "content": "unicode escape fails after v1",
            "work_label": "wl-parse",
        }),
    )
    .await
    .unwrap();

    // Read snapshot right after FAIL: patch is invalidated with local_failures=1.
    // The top-level board_read response carries an untrusted trust envelope because
    // `rendered` contains agent-written text.
    let snap1 = h.call(&b2, "board_read", json!({ "board_id": "mission:beta" })).await.unwrap();
    assert_eq!(snap1["trust"]["level"], "untrusted");
    assert_eq!(snap1["trust"]["source"], "board");
    assert!(snap1["rendered"].is_string());
    assert_eq!(snap1["active_claims"].as_array().unwrap().len(), 1);
    assert_eq!(snap1["patches"].as_array().unwrap().len(), 1);
    assert_eq!(snap1["patches"][0]["verified_checkpoint"], true);
    assert_eq!(snap1["patches"][0]["invalidated_by_fail"], true);
    assert_eq!(snap1["patches"][0]["local_failures"], 1);
    assert!(snap1["patches"][0]["patch_status"].as_str().unwrap().contains("invalidated"));

    // Folded finding has count=2, keeps entry_seq on representative row (2), tracks latest_entry_seq (3),
    // and carries both G2 and G3 handles plus untrusted trust metadata.
    let findings = snap1["findings"].as_array().unwrap();
    let folded = findings.iter().find(|f| f["count"] == 2).expect("folded code-anchor finding");
    assert_eq!(folded["entry_seq"], 2);
    assert_eq!(folded["latest_entry_seq"], 3);
    assert_eq!(folded["agent_label"], "builder-1");
    assert_eq!(folded["authors"], json!(["builder-1", "builder-2"]));
    assert_eq!(folded["handles"], json!(["G2", "G3"]));
    assert_eq!(folded["trust"]["level"], "untrusted");
    assert_eq!(folded["trust"]["source"], "board");

    // Posting v2 on the same work_label supersedes v1 and clears invalidated_by_fail,
    // while retaining local_failures=1 history.
    h.call(
        &b1,
        "board_post",
        json!({
            "board_id": "mission:beta",
            "entry_type": "PATCH_SUMMARY",
            "content": "change=handle empty + escapes | evidence=cargo test parser passed (8/8)",
            "work_label": "wl-parse",
            "detail": "diff v2",
        }),
    )
    .await
    .unwrap();
    let snap2 = h.call(&b2, "board_read", json!({ "board_id": "mission:beta" })).await.unwrap();
    assert_eq!(snap2["patches"].as_array().unwrap().len(), 1);
    assert_eq!(snap2["patches"][0]["invalidated_by_fail"], false);
    assert_eq!(snap2["patches"][0]["local_failures"], 1);
    assert!(snap2["patches"][0]["content"].as_str().unwrap().contains("escapes"));

    // Unfold G2 and entry_seq 4 (superseded v1 detail is still unfoldable!).
    let u2 =
        h.call(&b2, "board_unfold", json!({ "board_id": "mission:beta", "handle": "G2" })).await.unwrap();
    assert_eq!(u2["detail"], "stack trace #1 from builder-1");
    let u4 =
        h.call(&b2, "board_unfold", json!({ "board_id": "mission:beta", "entry_seq": 4 })).await.unwrap();
    assert_eq!(u4["detail"], "diff v1");

    // Boolean grep finds superseded patches and supports & | () + type filtering.
    let g1 = h
        .call(
            &b2,
            "board_grep",
            json!({
                "board_id": "mission:beta",
                "query": "(empty & parser.rs:42) | escapes",
                "types": "FAIL|PATCH_SUMMARY",
            }),
        )
        .await
        .unwrap();
    assert_eq!(g1["count"], 2);

    // Search detail when include_detail=true, including AND spanning content + detail.
    let g2 = h
        .call(
            &b2,
            "board_grep",
            json!({
                "board_id": "mission:beta",
                "query": "stack trace #2",
                "include_detail": true,
            }),
        )
        .await
        .unwrap();
    assert_eq!(g2["count"], 1);
    assert_eq!(g2["matches"][0]["entry_seq"], 3);

    let g3_no_detail = h
        .call(
            &b2,
            "board_grep",
            json!({
                "board_id": "mission:beta",
                "query": "parser.rs:42 & stack trace #2",
            }),
        )
        .await
        .unwrap();
    assert_eq!(g3_no_detail["count"], 0);

    let g3_with_detail = h
        .call(
            &b2,
            "board_grep",
            json!({
                "board_id": "mission:beta",
                "query": "parser.rs:42 & stack trace #2",
                "include_detail": true,
            }),
        )
        .await
        .unwrap();
    assert_eq!(g3_with_detail["count"], 1);
    assert_eq!(g3_with_detail["matches"][0]["entry_seq"], 3);
}

#[tokio::test]
async fn expired_claims_hide_from_read_but_remain_in_grep() {
    let h = H::new();
    let b1 = agent("builder-1", "ag-1", Profile::Developer);

    // Insert an already-expired claim via the store helper to test expiry without sleeping.
    h.hub
        .db()
        .write(|tx| {
            let entry = ua_store::board::NewBoardEntry {
                board_id: "mission:ttl",
                task_id: None,
                principal_kind: "agent",
                principal_id: "ag-1",
                agent_label: "builder-1",
                entry_type: "CLAIM",
                content: "stale claim from yesterday",
                detail: None,
                work_label: None,
                expires_at: Some("2020-01-01T00:00:00+00:00"),
                created_at: "2020-01-01T00:00:00+00:00",
            };
            ua_store::board::insert_with_event(tx, DEFAULT_ORG, "builder-1", &entry)?;
            Ok(())
        })
        .unwrap();

    // Post a live claim alongside it.
    h.call(
        &b1,
        "board_post",
        json!({ "board_id": "mission:ttl", "entry_type": "CLAIM", "content": "fresh live claim" }),
    )
    .await
    .unwrap();

    let snap = h.call(&b1, "board_read", json!({ "board_id": "mission:ttl" })).await.unwrap();
    assert_eq!(snap["expired_claims_hidden"], 1);
    assert_eq!(snap["active_claims"].as_array().unwrap().len(), 1);
    assert_eq!(snap["active_claims"][0]["content"], "fresh live claim");

    // Full history grep still finds the expired claim.
    let grep = h
        .call(&b1, "board_grep", json!({ "board_id": "mission:ttl", "query": "yesterday", "types": "CLAIM" }))
        .await
        .unwrap();
    assert_eq!(grep["count"], 1);
}

#[tokio::test]
async fn session_packet_projects_task_board_and_omits_when_empty() {
    let h = H::new();
    let b1 = agent("builder-1", "ag-1", Profile::Developer);

    let t1 = h.call(&b1, "task_add", json!({ "title": "with board" })).await.unwrap();
    let tid1 = t1["id"].as_i64().unwrap();
    let t2 = h.call(&b1, "task_add", json!({ "title": "without board" })).await.unwrap();
    let tid2 = t2["id"].as_i64().unwrap();

    // Task without board entries has board: null.
    let pkt_empty = h.call(&b1, "session_packet", json!({ "task_id": tid2 })).await.unwrap();
    assert!(pkt_empty["board"].is_null());

    // Mismatched (board_id, task_id) pairs are refused; matching task:<tid> succeeds.
    for bad_board in [format!("task:{tid2}"), "mission:other".to_string()] {
        let err = h
            .call(
                &b1,
                "board_post",
                json!({
                    "board_id": bad_board,
                    "task_id": tid1,
                    "entry_type": "FACT",
                    "content": "should not cross-bind",
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_argument");
    }

    // Post to task:<tid1> by passing task_id only.
    let posted = h
        .call(
            &b1,
            "board_post",
            json!({
                "task_id": tid1,
                "entry_type": "FACT",
                "content": "auth middleware runs before router dispatch",
            }),
        )
        .await
        .unwrap();
    assert_eq!(posted["board_id"], format!("task:{tid1}"));

    // Passing matching board_id + task_id is accepted on read and post.
    let matched_read = h
        .call(&b1, "board_read", json!({ "board_id": format!("task:{tid1}"), "task_id": tid1 }))
        .await
        .unwrap();
    assert_eq!(matched_read["trust"]["level"], "untrusted");
    assert_eq!(matched_read["findings"].as_array().unwrap().len(), 1);

    let pkt = h.call(&b1, "session_packet", json!({ "task_id": tid1 })).await.unwrap();
    assert_eq!(pkt["board"]["board_id"], format!("task:{tid1}"));
    assert_eq!(pkt["board"]["findings"].as_array().unwrap().len(), 1);
    assert_eq!(pkt["board"]["findings"][0]["content"], "auth middleware runs before router dispatch");
    assert_eq!(pkt["board"]["findings"][0]["trust"]["level"], "untrusted");
    assert_eq!(pkt["board"]["findings"][0]["trust"]["source"], "board");
}

#[tokio::test]
async fn secrets_redacted_credentials_refused_and_grep_scan_bounded() {
    let h = H::new();
    let b1 = agent("builder-1", "ag-1", Profile::Developer);
    let fake_uas = format!("uas_{}", "A".repeat(43));

    // Credential-shaped board_id and work_label are refused outright.
    let err_bid = h
        .call(&b1, "board_post", json!({ "board_id": fake_uas, "entry_type": "FACT", "content": "ok" }))
        .await
        .unwrap_err();
    assert_eq!(err_bid.code(), "invalid_argument");

    let err_wl = h
        .call(
            &b1,
            "board_post",
            json!({
                "board_id": "mission:sec",
                "entry_type": "FACT",
                "content": "ok",
                "work_label": fake_uas,
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_wl.code(), "invalid_argument");

    // Secrets in content and detail are redacted before storage.
    let posted = h
        .call(
            &b1,
            "board_post",
            json!({
                "board_id": "mission:sec",
                "entry_type": "OBSERVED",
                "content": format!("saw token {fake_uas} in stderr"),
                "detail": format!("Authorization: Bearer {fake_uas}"),
            }),
        )
        .await
        .unwrap();
    assert!(posted["redacted_secrets"].as_u64().unwrap() >= 2);
    assert!(!posted["content"].as_str().unwrap().contains(&fake_uas));
    assert!(posted["content"].as_str().unwrap().contains("[REDACTED_SECRET]"));

    // Confirm raw token was never persisted in SQLite.
    h.hub
        .db()
        .read(|conn| {
            let row = ua_store::board::get_by_seq(conn, DEFAULT_ORG, "mission:sec", 1)?.unwrap();
            assert!(!row.content.contains(&fake_uas));
            assert!(!row.detail.as_deref().unwrap_or("").contains(&fake_uas));
            Ok(())
        })
        .unwrap();

    // Unfold and grep return redacted content + untrusted trust envelope + scan stats.
    let unfolded =
        h.call(&b1, "board_unfold", json!({ "board_id": "mission:sec", "handle": "G1" })).await.unwrap();
    assert!(!unfolded["detail"].as_str().unwrap().contains(&fake_uas));
    assert_eq!(unfolded["trust"]["level"], "untrusted");
    assert_eq!(unfolded["trust"]["source"], "board");

    for i in 2..=5 {
        h.call(
            &b1,
            "board_post",
            json!({ "board_id": "mission:sec", "entry_type": "FACT", "content": format!("entry #{i}") }),
        )
        .await
        .unwrap();
    }
    let grep =
        h.call(&b1, "board_grep", json!({ "board_id": "mission:sec", "query": "entry" })).await.unwrap();
    assert_eq!(grep["truncated"], false);
    assert!(grep["scanned"].as_u64().unwrap() >= 4);
    assert_eq!(grep["matches"][0]["trust"]["level"], "untrusted");

    // Direct store scan-cap enforcement reports truncated=true when rows exceed max_scan.
    h.hub
        .db()
        .read(|conn| {
            let res =
                ua_store::board::grep_entries(conn, DEFAULT_ORG, "mission:sec", None, &[], false, 50, 2)?;
            assert_eq!(res.scanned, 2);
            assert!(res.truncated);
            assert_eq!(res.rows.len(), 2);
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn profiles_ledger_verification_export_safety_and_append_only_triggers() {
    let h = H::new();
    let dev = agent("builder-1", "ag-1", Profile::Developer);
    let rev = agent("reviewer-1", "ag-rev", Profile::Reviewer);
    let res = agent("research-1", "ag-res", Profile::Research);

    // Reviewer and research cannot post, but can read/grep/unfold.
    for ro in [&rev, &res] {
        let err = h
            .call(
                ro,
                "board_post",
                json!({ "board_id": "mission:ro", "entry_type": "FACT", "content": "nope" }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "denied");
    }

    let posted = h
        .call(
            &dev,
            "board_post",
            json!({
                "board_id": "mission:ro",
                "entry_type": "OBSERVED",
                "content": "secret-free gist content",
                "detail": "private detail body",
            }),
        )
        .await
        .unwrap();
    let ulid = posted["ledger_ulid"].as_str().unwrap().to_string();

    for ro in [&rev, &res] {
        let r = h.call(ro, "board_read", json!({ "board_id": "mission:ro" })).await.unwrap();
        assert_eq!(r["findings"].as_array().unwrap().len(), 1);
        let u =
            h.call(ro, "board_unfold", json!({ "board_id": "mission:ro", "handle": "G1" })).await.unwrap();
        assert_eq!(u["detail"], "private detail body");
    }

    // Verify hash chain, stamped principal actor, and clear evidence-bundle schema (no free text).
    h.hub
        .db()
        .read(|conn| {
            let report = ledger::verify(conn)?;
            assert!(report.ok, "ledger verify failed: {report:?}");

            let payload_str: String = conn.query_row(
                "SELECT payload FROM event_log WHERE ulid = ?1 AND channel = 'agent.board.posted'",
                [&ulid],
                |r| r.get(0),
            )?;
            let payload: Value = serde_json::from_str(&payload_str).unwrap();
            assert_eq!(payload["actor"]["id"], "ag-1");
            assert_eq!(payload["actor"]["kind"], "agent");
            assert_eq!(payload["actor"]["org_id"], DEFAULT_ORG);
            assert!(payload.get("content").is_none(), "ledger payload must not carry free-text content");
            assert!(payload.get("detail").is_none(), "ledger payload must not carry free-text detail");
            assert_eq!(payload["has_detail"], true);

            // Clear export in both Hub and Org bundles.
            assert_eq!(schema_stub_class("agent.board.posted", &payload, CheckpointClass::Hub), None);
            assert_eq!(schema_stub_class("agent.board.posted", &payload, CheckpointClass::Org), None);
            Ok(())
        })
        .unwrap();

    // Append-only triggers abort UPDATE and DELETE.
    let upd_err = h.hub.db().write(|tx| {
        tx.execute("UPDATE board_entries SET content = 'mutated' WHERE entry_seq = 1", [])?;
        Ok(())
    });
    assert!(upd_err.is_err(), "UPDATE on board_entries must abort");

    let del_err = h.hub.db().write(|tx| {
        tx.execute("DELETE FROM board_entries WHERE entry_seq = 1", [])?;
        Ok(())
    });
    assert!(del_err.is_err(), "DELETE on board_entries must abort");
}
