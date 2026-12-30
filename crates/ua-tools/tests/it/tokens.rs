//! Credential tools: managed agent tokens and OAuth session management.

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, Profile, identity::Transport};
use ua_tools::families::tokens::digest;
use ua_tools::{Hub, builtin_registry};

const VALUE_A: &str = "test-token-value-aaaaaaaaaaaaaaaaaaaaaaaa";
const VALUE_B: &str = "test-token-value-bbbbbbbbbbbbbbbbbbbbbbbb";

fn hub() -> Hub {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.human_identities = vec!["operator".into()];
    Hub::in_memory(cfg).unwrap()
}

fn agent(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("s1".into()),
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn human() -> Caller {
    Caller { kind: ActorKind::Human, ..agent("operator") }
}

fn no_raw_value(v: &Value, raw: &str) {
    assert!(!v.to_string().contains(raw), "a tool response leaked a token value");
}

#[tokio::test]
async fn issue_is_human_only_and_never_returns_the_value() {
    let (hub, reg) = (hub(), builtin_registry());
    let err = reg
        .call(
            &hub,
            &agent("builder-1"),
            "agent_token_issue",
            json!({ "agent_label": "builder-1", "value": VALUE_A }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "denied");

    let out = reg
        .call(
            &hub,
            &human(),
            "agent_token_issue",
            json!({ "agent_label": "builder-1", "value": VALUE_A, "ttl_days": 7 }),
        )
        .await
        .unwrap();
    no_raw_value(&out, VALUE_A);
    assert_eq!(out["token_hash"], digest(VALUE_A));
    assert!(out["expires_at"].is_string());

    // The same value cannot be registered twice.
    let dup = reg
        .call(&hub, &human(), "agent_token_issue", json!({ "agent_label": "builder-2", "value": VALUE_A }))
        .await
        .unwrap_err();
    assert_eq!(dup.code(), "conflict");

    // Short values and OAuth-shaped values are refused.
    for bad in
        ["short", "uao_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "has space aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
    {
        let e = reg
            .call(&hub, &human(), "agent_token_issue", json!({ "agent_label": "builder-1", "value": bad }))
            .await
            .unwrap_err();
        assert_eq!(e.code(), "invalid_argument", "{bad}");
    }
}

#[tokio::test]
async fn rotate_links_rows_and_list_shows_metadata() {
    let (hub, reg) = (hub(), builtin_registry());
    reg.call(&hub, &human(), "agent_token_issue", json!({ "agent_label": "builder-1", "value": VALUE_A }))
        .await
        .unwrap();
    let err = reg
        .call(
            &hub,
            &agent("builder-1"),
            "agent_token_rotate",
            json!({ "agent_label": "builder-1", "new_value": VALUE_B }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "denied");

    let rot = reg
        .call(
            &hub,
            &human(),
            "agent_token_rotate",
            json!({ "agent_label": "builder-1", "new_value": VALUE_B }),
        )
        .await
        .unwrap();
    no_raw_value(&rot, VALUE_B);
    assert!(rot["previous_token_id"].is_i64());

    let all =
        reg.call(&hub, &agent("x"), "agent_token_list", json!({ "agent_label": "builder-1" })).await.unwrap();
    no_raw_value(&all, VALUE_A);
    no_raw_value(&all, VALUE_B);
    assert_eq!(all["count"], 2);
    let active =
        reg.call(&hub, &agent("x"), "agent_token_list", json!({ "status": "active" })).await.unwrap();
    assert_eq!(active["count"], 1);
    assert_eq!(active["tokens"][0]["rotated_from"], rot["previous_token_id"]);
    let bad =
        reg.call(&hub, &agent("x"), "agent_token_list", json!({ "status": "bogus" })).await.unwrap_err();
    assert_eq!(bad.code(), "invalid_argument");
}

#[tokio::test]
async fn operator_profile_allows_human_token_management_but_still_refuses_non_human() {
    let (hub, reg) = (hub(), builtin_registry());
    let human_op = Caller { profile: Profile::Operator, ..human() };
    let agent_op = Caller { profile: Profile::Operator, ..agent("bot-op") };

    // A non-human identity bound to the operator profile still fails `require_human`.
    let denied = reg
        .call(&hub, &agent_op, "agent_token_issue", json!({ "agent_label": "builder-1", "value": VALUE_A }))
        .await
        .unwrap_err();
    assert_eq!(denied.code(), "denied", "{denied:?}");

    // A verified human on the operator profile can issue, rotate, and list tokens.
    let issued = reg
        .call(&hub, &human_op, "agent_token_issue", json!({ "agent_label": "builder-1", "value": VALUE_A }))
        .await
        .unwrap();
    assert_eq!(issued["ok"], true, "{issued}");
    let rotated = reg
        .call(
            &hub,
            &human_op,
            "agent_token_rotate",
            json!({ "agent_label": "builder-1", "new_value": VALUE_B }),
        )
        .await
        .unwrap();
    assert_eq!(rotated["ok"], true, "{rotated}");
    let listed =
        reg.call(&hub, &human_op, "agent_token_list", json!({ "agent_label": "builder-1" })).await.unwrap();
    assert_eq!(listed["count"], 2, "{listed}");
}

#[tokio::test]
async fn issue_and_rotate_refuse_configured_human_labels_case_insensitively() {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.human_identities = vec!["operator".into(), "owner".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();
    let human_op = Caller { profile: Profile::Operator, ..human() };

    for target in ["operator", "owner", "OWNER", "Operator"] {
        let issue_err = reg
            .call(&hub, &human_op, "agent_token_issue", json!({ "agent_label": target, "value": VALUE_A }))
            .await
            .unwrap_err();
        assert_eq!(issue_err.code(), "denied", "{target}: {issue_err:?}");
        assert!(
            matches!(issue_err, ua_core::UaError::Denied { ref reason_code, .. } if reason_code == "human_label_refused"),
            "{target}: expected human_label_refused, got {issue_err:?}"
        );

        let rotate_err = reg
            .call(
                &hub,
                &human_op,
                "agent_token_rotate",
                json!({ "agent_label": target, "new_value": VALUE_B }),
            )
            .await
            .unwrap_err();
        assert_eq!(rotate_err.code(), "denied", "{target}: {rotate_err:?}");
        assert!(
            matches!(rotate_err, ua_core::UaError::Denied { ref reason_code, .. } if reason_code == "human_label_refused"),
            "{target}: expected human_label_refused, got {rotate_err:?}"
        );
    }

    let (tokens, events): (i64, i64) = hub
        .db()
        .read(|c| {
            let tokens = c.query_row("SELECT COUNT(*) FROM agent_tokens", [], |r| r.get(0))?;
            let events = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel IN ('agent.token.issued', 'agent.token.rotated')",
                [],
                |r| r.get(0),
            )?;
            Ok((tokens, events))
        })
        .unwrap();
    assert_eq!(tokens, 0, "no token row may be written for a refused human label");
    assert_eq!(events, 0, "no token ledger event may be written for a refused human label");
}

#[tokio::test]
async fn non_human_operator_is_refused_before_parking_an_approval_when_gated() {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.human_identities = vec!["operator".into()];
    cfg.approval_tools = vec!["agent_token_issue".into(), "agent_token_rotate".into()];
    cfg.managed_secret_key =
        Some("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".to_string().into());
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();
    let agent_op = Caller { profile: Profile::Operator, ..agent("bot-op") };
    let human_op = Caller { profile: Profile::Operator, ..human() };

    for (tool, args) in [
        ("agent_token_issue", json!({ "agent_label": "builder-1", "value": VALUE_A })),
        ("agent_token_rotate", json!({ "agent_label": "builder-1", "new_value": VALUE_B })),
    ] {
        let err = reg.call(&hub, &agent_op, tool, args.clone()).await.unwrap_err();
        assert!(
            matches!(err, ua_core::UaError::Denied { ref reason_code, .. } if reason_code == "human_only"),
            "{tool}: non-human must fail pre_gate before approval parking, got {err:?}"
        );
        let req_err = reg.approval_request(&hub, &agent_op, tool, args).await.unwrap_err();
        assert!(
            matches!(req_err, ua_core::UaError::Denied { ref reason_code, .. } if reason_code == "human_only"),
            "{tool}: approval_request must also refuse non-human before parking, got {req_err:?}"
        );
    }

    let parked_after_agent: i64 =
        hub.db().read(|c| Ok(c.query_row("SELECT COUNT(*) FROM approvals", [], |r| r.get(0))?)).unwrap();
    assert_eq!(parked_after_agent, 0, "non-human calls must never park an approval row");

    // Control: the gate itself is active and parks an approval for a verified human.
    let gated = reg
        .call(&hub, &human_op, "agent_token_issue", json!({ "agent_label": "builder-1", "value": VALUE_A }))
        .await
        .unwrap_err();
    assert!(
        matches!(gated, ua_core::UaError::ApprovalRequired { .. }),
        "verified human call should reach the approval gate, got {gated:?}"
    );
    let parked_after_human: i64 =
        hub.db().read(|c| Ok(c.query_row("SELECT COUNT(*) FROM approvals", [], |r| r.get(0))?)).unwrap();
    assert_eq!(parked_after_human, 1, "human call parked exactly one approval");
}

/// Issue a managed token as `who` and return its id.
async fn issue_as(hub: &Hub, who: &Caller, label: &str, value: &str) -> i64 {
    builtin_registry()
        .call(hub, who, "agent_token_issue", json!({ "agent_label": label, "value": value }))
        .await
        .unwrap()["token_id"]
        .as_i64()
        .unwrap()
}

fn authenticates(hub: &Hub, value: &str) -> bool {
    let reserved = ua_tools::families::agents::Reserved::of(hub.cfg());
    hub.db()
        .read(|c| ua_tools::families::tokens::resolve_managed_token(c, &reserved, value))
        .unwrap()
        .is_some()
}

fn exec(hub: &Hub, sql: &str) {
    hub.db()
        .write(|tx| {
            tx.execute_batch(sql)?;
            Ok(())
        })
        .unwrap();
}

/// `(organization, payload)` of every `agent.token.revoked` event, oldest first.
fn revocations(hub: &Hub) -> Vec<(String, Value)> {
    hub.db()
        .read(|c| {
            Ok(c.prepare(
                "SELECT org_id, payload FROM event_log WHERE channel = 'agent.token.revoked' ORDER BY seq",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get::<_, String>(1)?)))?
            .collect::<Result<Vec<(String, String)>, _>>()?)
        })
        .unwrap()
        .into_iter()
        .map(|(org, payload)| (org, serde_json::from_str(&payload).unwrap()))
        .collect()
}

/// Every column of every managed token row but `id`'s.
fn token_rows_except(hub: &Hub, id: i64) -> Vec<String> {
    hub.db()
        .read(|c| {
            Ok(c.prepare(
                "SELECT json_array(id, org_id, agent_label, agent_id, token_hash, status, issued_at, expires_at, \
                 rotated_from, rotated_at, revoked_at, issued_by, note) FROM agent_tokens WHERE id != ?1 ORDER BY id",
            )?
            .query_map([id], |r| r.get(0))?
            .collect::<Result<_, _>>()?)
        })
        .unwrap()
}

#[tokio::test]
async fn revoke_by_id_ends_that_token_only_and_records_it_once() {
    let (hub, reg) = (hub(), builtin_registry());
    reg.call(&hub, &agent("builder-1"), "agent_heartbeat", json!({})).await.unwrap();
    let older = issue_as(&hub, &human(), "builder-1", VALUE_A).await;
    let newer = issue_as(&hub, &human(), "builder-1", VALUE_B).await;
    let agent_id: String = hub
        .db()
        .read(|c| Ok(c.query_row("SELECT agent_id FROM agents WHERE label = 'builder-1'", [], |r| r.get(0))?))
        .unwrap();
    // The agent is renamed and its old name taken again: the id still names
    // the first agent's token, and the new holder's is left alone.
    exec(&hub, "UPDATE agents SET label = 'builder-9' WHERE label = 'builder-1'");
    reg.call(&hub, &agent("builder-1"), "agent_heartbeat", json!({})).await.unwrap();
    let value_c = "test-token-value-cccccccccccccccccccccccc";
    issue_as(&hub, &human(), "builder-1", value_c).await;
    let others = token_rows_except(&hub, older);

    let out = reg.call(&hub, &human(), "agent_token_revoke", json!({ "token_id": older })).await.unwrap();
    assert_eq!(out, json!({ "token_id": older, "revoked": true }));
    assert!(!authenticates(&hub, VALUE_A), "the revoked token must stop authenticating");
    assert!(authenticates(&hub, VALUE_B) && authenticates(&hub, value_c), "the others must keep working");
    assert_eq!(token_rows_except(&hub, older), others, "no other token row may change");
    assert_ne!(older, newer);

    let events = revocations(&hub);
    assert_eq!(events.len(), 1, "{events:?}");
    let (org, ev) = &events[0];
    let by: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT originator FROM event_log WHERE channel = 'agent.token.revoked'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(by, "operator");
    assert_eq!(org, ua_core::DEFAULT_ORG);
    let revoked_at: String = hub
        .db()
        .read(
            |c| Ok(c.query_row("SELECT revoked_at FROM agent_tokens WHERE id = ?1", [older], |r| r.get(0))?),
        )
        .unwrap();
    assert_eq!(ev["agent"], "builder-1", "the label the token was issued under");
    assert_eq!(ev["agent_id"], agent_id.as_str());
    assert_eq!(ev["token_ids"], json!([older]));
    assert_eq!(ev["count"], 1);
    assert_eq!(ev["revoked_at"], revoked_at.as_str());
    assert!(ev.get("reason").is_none() && ev.get("note").is_none(), "{ev}");
    no_raw_value(ev, VALUE_A);
    no_raw_value(ev, &digest(VALUE_A));

    // A retry changes nothing and records nothing.
    let again = reg.call(&hub, &human(), "agent_token_revoke", json!({ "token_id": older })).await.unwrap();
    assert_eq!(again, json!({ "token_id": older, "revoked": false }));
    assert_eq!(revocations(&hub).len(), 1);
}

#[tokio::test]
async fn revoke_by_id_reads_the_same_for_every_id_that_is_not_an_active_token_here() {
    let (hub, reg) = (hub(), builtin_registry());
    exec(
        &hub,
        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
         VALUES ('org-b', 'org-b', 'B', '[\"operator\"]', '2026-01-01T00:00:00+00:00')",
    );
    let human_b = Caller { org_id: "org-b".into(), profile: Profile::Operator, ..human() };
    let foreign = issue_as(&hub, &human_b, "worker-b", VALUE_B).await;
    let rotated = issue_as(&hub, &human(), "builder-1", VALUE_A).await;
    reg.call(
        &hub,
        &human(),
        "agent_token_rotate",
        json!({ "agent_label": "builder-1", "new_value": "test-token-value-dddddddddddddddddddddddd" }),
    )
    .await
    .unwrap();
    let expired = issue_as(&hub, &human(), "builder-2", "test-token-value-eeeeeeeeeeeeeeeeeeeeeeee").await;
    exec(
        &hub,
        &format!("UPDATE agent_tokens SET expires_at = '2020-01-01T00:00:00+00:00' WHERE id = {expired}"),
    );
    let before = token_rows_except(&hub, 0);
    for id in [foreign, rotated, expired, 9_999, i64::MAX] {
        let out = reg.call(&hub, &human(), "agent_token_revoke", json!({ "token_id": id })).await.unwrap();
        assert_eq!(out, json!({ "token_id": id, "revoked": false }));
    }
    assert_eq!(token_rows_except(&hub, 0), before);
    assert!(revocations(&hub).is_empty());

    // The other organization's own caller revokes it, on its own ledger. The
    // row is unbound (no agent registered the label), so it names no agent id.
    let out = reg.call(&hub, &human_b, "agent_token_revoke", json!({ "token_id": foreign })).await.unwrap();
    assert_eq!(out["revoked"], true, "{out}");
    let events = revocations(&hub);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].0, "org-b");
    assert_eq!(events[0].1["agent"], "worker-b");
    assert!(events[0].1["agent_id"].is_null(), "{events:?}");

    for bad in [
        json!({ "token_id": 0 }),
        json!({ "token_id": -1 }),
        json!({ "token_id": "1" }),
        json!({}),
        json!({ "token_id": 1, "agent_label": "builder-1" }),
        json!({ "token_id": 1, "org_id": "org-b" }),
    ] {
        let err = reg.call(&hub, &human(), "agent_token_revoke", bad.clone()).await.unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "{bad}: {err:?}");
    }
}

#[tokio::test]
async fn revoke_by_id_is_human_only_and_an_approval_covers_one_id() {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.human_identities = vec!["operator".into(), "second-operator".into()];
    cfg.approval_tools = vec!["agent_token_revoke".into()];
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();
    let human_op = Caller { profile: Profile::Operator, ..human() };
    let first = issue_as(&hub, &human_op, "builder-1", VALUE_A).await;
    let second = issue_as(&hub, &human_op, "builder-1", VALUE_B).await;

    // An agent is refused before anything is parked, whatever its profile,
    // including one using a person's label.
    for who in ["builder-1", "bot-op", "operator"] {
        let who = Caller { profile: Profile::Operator, ..agent(who) };
        for id in [first, 9_999] {
            let args = json!({ "token_id": id });
            let err = reg.call(&hub, &who, "agent_token_revoke", args.clone()).await.unwrap_err();
            assert_eq!(err.reason_code(), Some("human_only"), "{err:?}");
            let err = reg.approval_request(&hub, &who, "agent_token_revoke", args).await.unwrap_err();
            assert_eq!(err.reason_code(), Some("human_only"), "{err:?}");
        }
    }
    let bad = reg.call(&hub, &human_op, "agent_token_revoke", json!({ "token_id": 0 })).await.unwrap_err();
    assert_eq!(bad.code(), "invalid_argument");
    let parked = || -> i64 {
        hub.db().read(|c| Ok(c.query_row("SELECT COUNT(*) FROM approvals", [], |r| r.get(0))?)).unwrap()
    };
    assert_eq!(parked(), 0);

    let gated = |e: ua_core::UaError| match e {
        ua_core::UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    let args = json!({ "token_id": first });
    let id = gated(reg.call(&hub, &human_op, "agent_token_revoke", args.clone()).await.unwrap_err());
    let resolver = Caller { label: "second-operator".into(), ..human_op.clone() };
    reg.call(&hub, &resolver, "approval_resolve", json!({ "id": id, "decision": "approve" })).await.unwrap();
    // The approval of the first id does not carry over to the second.
    gated(reg.call(&hub, &human_op, "agent_token_revoke", json!({ "token_id": second })).await.unwrap_err());
    assert!(authenticates(&hub, VALUE_A) && authenticates(&hub, VALUE_B));
    let out = reg.call(&hub, &human_op, "agent_token_revoke", args).await.unwrap();
    assert_eq!(out["revoked"], true, "{out}");
    assert!(!authenticates(&hub, VALUE_A) && authenticates(&hub, VALUE_B));
}

#[tokio::test]
async fn a_policy_that_denies_revoke_by_id_leaves_the_token_active() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(
        &policy,
        "version: 1\nrules:\n  - {name: no_revoke, type: tool, tool: agent_token_revoke, action: deny}\n  \
         - {name: allow_all, type: tool, tool: \"*\", action: allow}\n",
    )
    .unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.human_identities = vec!["operator".into()];
    cfg.policy_file = Some(policy);
    let hub = Hub::in_memory(cfg).unwrap();
    let id = issue_as(&hub, &human(), "builder-1", VALUE_A).await;
    let err = builtin_registry()
        .call(&hub, &human(), "agent_token_revoke", json!({ "token_id": id }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "denied", "{err:?}");
    assert!(authenticates(&hub, VALUE_A));
    assert!(revocations(&hub).is_empty());
}

#[tokio::test]
async fn revoke_by_id_rolls_back_without_its_event_and_a_race_records_one() {
    let (hub, reg) = (hub(), builtin_registry());
    let id = issue_as(&hub, &human(), "builder-1", VALUE_A).await;
    exec(
        &hub,
        "CREATE TRIGGER refuse_revocation BEFORE INSERT ON event_log \
         WHEN NEW.channel = 'agent.token.revoked' BEGIN SELECT RAISE(ABORT, 'ledger refused'); END",
    );
    reg.call(&hub, &human(), "agent_token_revoke", json!({ "token_id": id })).await.unwrap_err();
    assert!(authenticates(&hub, VALUE_A), "a revocation the ledger refused must not commit");
    exec(&hub, "DROP TRIGGER refuse_revocation");

    let who = human();
    let call = || reg.call(&hub, &who, "agent_token_revoke", json!({ "token_id": id }));
    let (a, b, c) = tokio::join!(call(), call(), call());
    let won = [a, b, c].into_iter().filter(|r| r.as_ref().unwrap()["revoked"] == true).count();
    assert_eq!(won, 1);
    assert_eq!(revocations(&hub).len(), 1);
}

fn seed_grant(hub: &Hub, family: &str, subject: &str) {
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO oauth_grants (family_id, client_id, client_name, subject, approved_by, grant_type, scope, \
                 resource, created_at) VALUES (?1, 'c1', 'Client', ?2, 'operator', 'authorization_code', 'mcp', \
                 'https://hub.example.com/mcp', ?3)",
                rusqlite::params![family, subject, now],
            )?;
            for kind in ["access", "refresh"] {
                tx.execute(
                    "INSERT INTO oauth_tokens (token_hash, kind, family_id, client_id, subject, scope, resource, \
                     issued_at, expires_at) VALUES (?1, ?2, ?3, 'c1', ?4, 'mcp', 'https://hub.example.com/mcp', ?5, \
                     '9999-01-01T00:00:00Z')",
                    rusqlite::params![digest(&format!("{family}-{kind}")), kind, family, subject, now],
                )?;
            }
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn device_revoke_needs_approval() {
    let (hub, reg) = (hub(), builtin_registry());
    seed_grant(&hub, "fam1", "remote-agent");
    seed_grant(&hub, "fam2", "remote-agent");
    let me = agent("builder-1");

    let listed = reg.call(&hub, &me, "oauth_device_manage", json!({ "action": "list" })).await.unwrap();
    assert_eq!(listed["session_count"], 2);

    let bad = reg
        .call(
            &hub,
            &me,
            "oauth_device_manage",
            json!({ "action": "revoke", "session_id": "fam1", "identity": "x" }),
        )
        .await
        .unwrap_err();
    assert_eq!(bad.code(), "invalid_argument");

    let args = json!({ "action": "revoke", "session_id": "fam1" });
    let pending = reg.call(&hub, &me, "oauth_device_manage", args.clone()).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id, .. } = pending else {
        panic!("expected approval_required")
    };
    // Nothing is revoked before approval.
    let still = reg.call(&hub, &me, "oauth_device_manage", json!({})).await.unwrap();
    assert_eq!(still["session_count"], 2);

    reg.call(&hub, &human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    let done = reg.call(&hub, &me, "oauth_device_manage", args).await.unwrap();
    assert_eq!(done["revoked_sessions"], 1);
    assert_eq!(done["revoked_tokens"], 2);

    let after = reg.call(&hub, &me, "oauth_device_manage", json!({})).await.unwrap();
    assert_eq!(after["session_count"], 1);
    assert_eq!(after["sessions"][0]["session_id"], "fam2");
}

/// Slice I7a: the OAuth session reads are scoped to the caller's
/// organization (`oauth_grants.org_id`), so another organization's caller
/// neither lists nor revokes the default organization's sign-ins; and a
/// revoked grant's authorization codes are removed with it (hub #2850 item
/// 4).
#[tokio::test]
async fn oauth_sessions_are_read_and_revoked_in_the_callers_organization_only() {
    let (hub, reg) = (hub(), builtin_registry());
    seed_grant(&hub, "fam1", "remote-agent");
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'B', '[\"coordinator\"]', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            tx.execute(
                "INSERT INTO oauth_codes (code_hash, family_id, client_id, redirect_uri, code_challenge, scope, \
                 resource, subject, created_at, expires_at) VALUES ('code-1', 'fam1', 'c1', 'https://c.example.com/cb', \
                 'x', 'mcp', 'https://hub.example.com/mcp', 'remote-agent', '2026-01-01T00:00:00Z', \
                 '9999-01-01T00:00:00Z')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let b = Caller { org_id: "org-b".into(), ..agent("osprey-agent-not-real") };
    let listed = reg.call(&hub, &b, "oauth_device_manage", json!({ "action": "list" })).await.unwrap();
    assert_eq!(listed["session_count"], 0, "{listed}");
    let me = agent("builder-1");
    let listed = reg.call(&hub, &me, "oauth_device_manage", json!({ "action": "list" })).await.unwrap();
    assert_eq!(listed["session_count"], 1);

    // B's revoke of the default organization's session revokes nothing.
    let args = json!({ "action": "revoke", "session_id": "fam1" });
    let pending = reg.call(&hub, &b, "oauth_device_manage", args.clone()).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id, .. } = pending else {
        panic!("expected approval_required")
    };
    // No person of B can resolve it yet (memberships, M1): approve by SQL.
    let now = ua_core::time::now();
    hub.db()
        .write(move |tx| {
            tx.execute(
                "UPDATE approvals SET status = 'approved', resolved_by = 'operator', resolved_at = ?2, \
                 updated_at = ?2 WHERE id = ?1",
                rusqlite::params![approval_id, now],
            )?;
            Ok(())
        })
        .unwrap();
    let done = reg.call(&hub, &b, "oauth_device_manage", args.clone()).await.unwrap();
    assert_eq!(done["revoked_sessions"], 0, "{done}");
    let count = |sql: &str| -> i64 { hub.db().read(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap() };
    assert_eq!(count("SELECT COUNT(*) FROM oauth_codes WHERE family_id = 'fam1'"), 1);

    // The default organization's own revoke takes the grant's code with it.
    let pending = reg.call(&hub, &me, "oauth_device_manage", args.clone()).await.unwrap_err();
    let ua_core::UaError::ApprovalRequired { approval_id, .. } = pending else {
        panic!("expected approval_required")
    };
    reg.call(&hub, &human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
        .await
        .unwrap();
    let done = reg.call(&hub, &me, "oauth_device_manage", args).await.unwrap();
    assert_eq!(done["revoked_sessions"], 1);
    assert_eq!(count("SELECT COUNT(*) FROM oauth_codes WHERE family_id = 'fam1'"), 0);
    assert_eq!(
        count("SELECT COUNT(*) FROM oauth_tokens WHERE family_id = 'fam1' AND status != 'revoked'"),
        0
    );
}

/// Hub #2864: `oauth_codes(family_id)` is a released part of its own, and the
/// lookup the grant's rehome check performs uses it.
#[test]
fn the_oauth_codes_family_id_index_is_a_registered_part_and_the_lookup_uses_it() {
    let hub = hub();
    assert!(
        ua_tools::schema_parts().iter().any(|p| p.name == "oauth.v2.codes_family_index"),
        "the part is registered under its shipped name"
    );
    let (columns, applied): (Vec<String>, i64) = hub
        .db()
        .read(|c| {
            let columns = c
                .prepare("SELECT name FROM pragma_index_info('oauth_codes_family_id')")?
                .query_map([], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            let applied: i64 = c.query_row(
                "SELECT COUNT(*) FROM schema_parts WHERE name = 'oauth.v2.codes_family_index'",
                [],
                |r| r.get(0),
            )?;
            Ok((columns, applied))
        })
        .unwrap();
    assert_eq!(columns, ["family_id"], "the index covers exactly the lookup column");
    assert_eq!(applied, 1, "the applied schema records the part");
    let plan: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "EXPLAIN QUERY PLAN SELECT 1 FROM oauth_codes WHERE family_id = 'fam1'",
                [],
                |r| r.get(3),
            )?)
        })
        .unwrap();
    assert!(plan.contains("oauth_codes_family_id"), "the rehome lookup still scans: {plan}");
}

/// The part is additive: a store built before it gains the index when the
/// current build opens it, which is the upgrade path a released store takes.
///
/// The older store is a registration-order prefix that stops at this part
/// (`take_while`), not a filter that keeps the identity parts: the I5 parts
/// refuse a table whose `org_id` is not immutable, so a store assembled by
/// removing one family part must drop them too (`schema_part_names.rs`
/// enforces that). A prefix never reaches them.
#[test]
fn a_store_built_before_the_index_gains_it_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    let older: Vec<ua_store::Part> = ua_tools::schema_parts()
        .into_iter()
        .take_while(|p| p.name != "oauth.v2.codes_family_index")
        .collect();
    drop(ua_store::Db::open(&path, &older).unwrap());
    let before: i64 = {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'oauth_codes_family_id'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(before, 0, "the older store does not have the index");
    drop(ua_store::Db::open(&path, &ua_tools::schema_parts()).unwrap());
    let c = rusqlite::Connection::open(&path).unwrap();
    let after: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'oauth_codes_family_id'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(after, 1, "opening with the current build applies the part");
    let recorded: i64 = c
        .query_row("SELECT COUNT(*) FROM schema_parts WHERE name = 'oauth.v2.codes_family_index'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(recorded, 1, "and records it as applied");
}
