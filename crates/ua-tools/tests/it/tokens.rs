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
