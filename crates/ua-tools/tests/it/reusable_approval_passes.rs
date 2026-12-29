//! Integration tests for `#3185` Slice 1: scoped reusable approval passes
//! (`docs/approvals.md` §2).

use rusqlite::params;
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError};
use ua_tools::approvals::with_verified_session_anchor;
use ua_tools::{Hub, Registry, builtin_registry};

fn test_hub(reusable_enabled: bool, gated_tools: &[&str]) -> (Hub, Registry, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path().to_path_buf());
    cfg.enforce_auth = true;
    cfg.human_identities = vec!["operator".into()];
    cfg.approval_tools = gated_tools.iter().map(|s| (*s).to_string()).collect();
    cfg.approval_reusable_passes_enabled = reusable_enabled;
    cfg.approval_reusable_pass_max_hours = 8.0;
    cfg.approval_reusable_pass_default_max_uses = 10;
    let hub = Hub::in_memory(cfg).unwrap();
    (hub, builtin_registry(), dir)
}

fn human_default(label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Human,
        profile: Profile::Operator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn seed_agent(hub: &Hub, org_id: &str, label: &str, profile: Profile) -> Caller {
    let now = ua_core::time::now();
    let agent_id = ua_store::principals::mint_agent_id().as_str().to_string();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![org_id, label, agent_id, now],
            )?;
            Ok(())
        })
        .unwrap();
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: org_id.into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(agent_id),
        oauth: None,
    }
}

fn seed_live_session_cred(hub: &Hub, org_id: &str, agent_label: &str, cred_id: &str) -> String {
    let now = ua_core::time::now();
    let expires = "2099-01-01T00:00:00+00:00";
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO session_credentials \
                 (org_id, credential_id, token_sha256, agent_label, node, item_id, attempt, \
                  tools_json, issued_by, issued_at, idle_expires_at, expires_at, kind) \
                 VALUES (?1, ?2, ?3, ?4, 'node-1', 'item-1', 1, '[\"task_add\"]', \
                         'operator', ?5, ?6, ?6, 'node')",
                params![org_id, cred_id, format!("hash-{cred_id}"), agent_label, now, expires],
            )?;
            Ok(())
        })
        .unwrap();
    format!("cred:{cred_id}")
}

fn seed_org_with_allowlist(hub: &Hub, org_id: &str, tools: &[&str]) {
    let now = ua_core::time::now();
    let tools_json = serde_json::to_string(tools).unwrap();
    hub.db()
        .write(|tx| {
            if org_id != DEFAULT_ORG {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                     VALUES (?1, ?1, ?1, 'active', '[\"developer\",\"operator\",\"coordinator\"]', ?2)",
                    params![org_id, now],
                )?;
            }
            tx.execute(
                "UPDATE orgs SET approval_reusable_pass_tools = ?2 WHERE id = ?1",
                params![org_id, tools_json],
            )?;
            Ok(())
        })
        .unwrap();
}

fn seed_person_member(hub: &Hub, org_id: &str, user_id: &str, name: &str, role: &str) -> Caller {
    let now = ua_core::time::now();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO users (id, status, created_at) VALUES (?1, 'active', ?2)",
                params![user_id, now],
            )?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES (?1, ?2, ?3, ?4, 'operator', ?5)",
                params![org_id, user_id, name, role, now],
            )?;
            Ok(())
        })
        .unwrap();
    Caller {
        label: name.into(),
        kind: ActorKind::Person,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Ui,
        org_id: org_id.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user_id.into()),
        oauth: None,
    }
}

async fn approve_tool(reg: &Registry, hub: &Hub, approver: &Caller, id: i64, extra: Value) -> Value {
    let mut args = json!({ "id": id, "decision": "approve" });
    if let (Some(a), Some(e)) = (args.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            a.insert(k.clone(), v.clone());
        }
    }
    reg.call(hub, approver, "approval_resolve", args).await.unwrap()
}

#[tokio::test]
async fn default_off_org_allowlist_and_slice1_scope_validation() {
    // 1. Default-off config refuses `pass_scope = "session"` even when org allow-list has `task_add`.
    let (hub_off, reg, _d1) = test_hub(false, &["task_add"]);
    seed_org_with_allowlist(&hub_off, DEFAULT_ORG, &["task_add"]);
    let dev = seed_agent(&hub_off, DEFAULT_ORG, "dev-1", Profile::Developer);
    let op = human_default("operator");
    let anchor = seed_live_session_cred(&hub_off, DEFAULT_ORG, "dev-1", "cred-off-1");

    let err = with_verified_session_anchor(
        Some(anchor),
        reg.call(&hub_off, &dev, "task_add", json!({ "title": "Need pass" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id, .. } = err else { panic!("expected pending: {err:?}") };

    let refused = reg
        .call(
            &hub_off,
            &op,
            "approval_resolve",
            json!({ "id": approval_id, "decision": "approve", "pass_scope": "session" }),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.reason_code(), Some("reusable_passes_disabled"), "{refused:?}");

    // 2. Enabled hub starts with empty org allow-list (`[]`), refuses forbidden tools in org_settings_update,
    //    and refuses `repo` / `session_and_repo` in Slice 1.
    let (hub, reg, _d2) = test_hub(true, &["task_add", "task_update"]);
    let dev = seed_agent(&hub, DEFAULT_ORG, "dev-2", Profile::Developer);
    let op = human_default("operator");
    let anchor = seed_live_session_cred(&hub, DEFAULT_ORG, "dev-2", "cred-on-1");

    let err = with_verified_session_anchor(
        Some(anchor.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "Empty allowlist" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid1, .. } = err else { panic!("{err:?}") };

    // Empty org allow-list refuses `session`.
    let e_empty = reg
        .call(
            &hub,
            &op,
            "approval_resolve",
            json!({ "id": aid1, "decision": "approve", "pass_scope": "session" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e_empty.reason_code(), Some("tool_not_in_org_allowlist"), "{e_empty:?}");

    // `repo` and `session_and_repo` are refused fail-closed in Slice 1.
    for bad_scope in ["repo", "session_and_repo"] {
        let e = reg
            .call(
                &hub,
                &op,
                "approval_resolve",
                json!({ "id": aid1, "decision": "approve", "pass_scope": bad_scope }),
            )
            .await
            .unwrap_err();
        assert_eq!(e.code(), "invalid_argument", "{bad_scope}: {e:?}");
    }

    // `pass_duration_secs` or `pass_max_uses` with `pass_scope = "once"` is refused.
    let e_once = reg
        .call(
            &hub,
            &op,
            "approval_resolve",
            json!({ "id": aid1, "decision": "approve", "pass_scope": "once", "pass_max_uses": 3 }),
        )
        .await
        .unwrap_err();
    assert_eq!(e_once.code(), "invalid_argument", "{e_once:?}");

    // Non-eligible tool (`task_update`) is refused both in `org_settings_update` and in `approval_resolve`.
    let settings_res = hub.db().write(|tx| {
        ua_org::update_settings(
            tx,
            DEFAULT_ORG,
            ua_org::UpdateOrgSettings {
                approval_reusable_pass_tools: Some(vec!["task_update".into()]),
                ..Default::default()
            },
            "operator",
        )
    });
    assert_eq!(settings_res.unwrap_err().code(), "invalid_argument");

    let e_upd = with_verified_session_anchor(
        Some(anchor),
        reg.call(&hub, &dev, "task_update", json!({ "id": 1, "notes": "x" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_upd, .. } = e_upd else { panic!("{e_upd:?}") };
    let e_not_elig = reg
        .call(
            &hub,
            &op,
            "approval_resolve",
            json!({ "id": aid_upd, "decision": "approve", "pass_scope": "session" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e_not_elig.reason_code(), Some("tool_not_reusable_eligible"), "{e_not_elig:?}");
}

#[tokio::test]
async fn session_pass_cred_and_mcp_spend_caps_precedence_and_evidence_bundle() {
    let (hub, reg, _dir) = test_hub(true, &["task_add"]);
    seed_org_with_allowlist(&hub, DEFAULT_ORG, &["task_add"]);
    let dev = seed_agent(&hub, DEFAULT_ORG, "builder-1", Profile::Developer);
    let peer = seed_agent(&hub, DEFAULT_ORG, "builder-2", Profile::Developer);
    let op = human_default("operator");
    let cred_anchor = seed_live_session_cred(&hub, DEFAULT_ORG, "builder-1", "cred-live-1");

    // 1. Park with verified `cred:` anchor.
    let err = with_verified_session_anchor(
        Some(cred_anchor.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "Call One" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid1, .. } = err else { panic!("{err:?}") };

    // TTL above ceiling (8h = 28800s) is refused.
    let e_ttl = reg
        .call(
            &hub,
            &op,
            "approval_resolve",
            json!({ "id": aid1, "decision": "approve", "pass_scope": "session", "pass_duration_secs": 30_000 }),
        )
        .await
        .unwrap_err();
    assert_eq!(e_ttl.code(), "invalid_argument", "{e_ttl:?}");

    // Approve with `pass_scope = "session"`, `pass_max_uses = 3`.
    let resolved = approve_tool(
        &reg,
        &hub,
        &op,
        aid1,
        json!({ "pass_scope": "session", "pass_duration_secs": 3600, "pass_max_uses": 3 }),
    )
    .await;
    let pass_id = resolved["reusable_pass"]["id"].as_i64().unwrap();
    assert_eq!(resolved["reusable_pass"]["scope_kind"], json!("session"));
    assert_eq!(resolved["reusable_pass"]["max_uses"], json!(3));

    // `approval_pending` lists the active reusable pass.
    let pending = reg.call(&hub, &op, "approval_pending", json!({})).await.unwrap();
    assert_eq!(pending["reusable_passes"].as_array().unwrap().len(), 1);
    assert_eq!(pending["reusable_passes"][0]["id"], json!(pass_id));

    // Different session anchor or no anchor (raw X-UA-Session) MUST NOT spend the pass.
    let e_no_anchor = reg.call(&hub, &dev, "task_add", json!({ "title": "Unanchored" })).await.unwrap_err();
    assert!(matches!(e_no_anchor, UaError::ApprovalRequired { .. }), "{e_no_anchor:?}");

    let other_anchor = seed_live_session_cred(&hub, DEFAULT_ORG, "builder-1", "cred-other");
    let e_other = with_verified_session_anchor(
        Some(other_anchor),
        reg.call(&hub, &dev, "task_add", json!({ "title": "Wrong Session" })),
    )
    .await
    .unwrap_err();
    assert!(matches!(e_other, UaError::ApprovalRequired { .. }), "{e_other:?}");

    // Peer agent cannot spend `builder-1`'s pass even with same anchor string.
    let e_peer = with_verified_session_anchor(
        Some(cred_anchor.clone()),
        reg.call(&hub, &peer, "task_add", json!({ "title": "Peer hijack" })),
    )
    .await
    .unwrap_err();
    assert!(matches!(e_peer, UaError::ApprovalRequired { .. }), "{e_peer:?}");

    // Gate precedence: exact-args DENIED wins over an active reusable pass.
    let e_deny_park = reg.call(&hub, &dev, "task_add", json!({ "title": "Denied Call" })).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_deny, .. } = e_deny_park else { panic!() };
    reg.call(&hub, &op, "approval_resolve", json!({ "id": aid_deny, "decision": "deny", "reason": "nope" }))
        .await
        .unwrap();
    let e_denied = with_verified_session_anchor(
        Some(cred_anchor.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "Denied Call" })),
    )
    .await
    .unwrap_err();
    assert_eq!(e_denied.reason_code(), Some("approval_denied"), "{e_denied:?}");

    // Gate precedence: separate one-shot exact-args `approved` pass consumes BEFORE the reusable pass.
    let e_one = reg.call(&hub, &dev, "task_add", json!({ "title": "One Shot First" })).await.unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_one, .. } = e_one else { panic!() };
    approve_tool(&reg, &hub, &op, aid_one, json!({})).await;
    let one_res = with_verified_session_anchor(
        Some(cred_anchor.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "One Shot First" })),
    )
    .await
    .unwrap();
    assert!(one_res["id"].as_i64().is_some());
    // Reusable pass still has 0 uses!
    let p_check = reg.call(&hub, &op, "approval_pending", json!({})).await.unwrap();
    assert_eq!(p_check["reusable_passes"][0]["use_count"], json!(0));

    // Spend all 3 uses of the reusable pass: retry of original Call One + Call Two + Call Three!
    for title in ["Call One", "Call Two", "Call Three"] {
        let r = with_verified_session_anchor(
            Some(cred_anchor.clone()),
            reg.call(&hub, &dev, "task_add", json!({ "title": title })),
        )
        .await
        .unwrap();
        assert!(r["id"].as_i64().is_some(), "failed on {title}");
    }
    // 4th call parks because `max_uses = 3` exhausted the pass!
    let e_fourth = with_verified_session_anchor(
        Some(cred_anchor.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "Call Four" })),
    )
    .await
    .unwrap_err();
    assert!(matches!(e_fourth, UaError::ApprovalRequired { .. }), "{e_fourth:?}");

    // Verify 3 distinct `agent.approval.consumed` events carry `pass_id`, `pass_scope`, and distinct `payload_sha256`.
    let consumed: Vec<(i64, String, String)> = hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT payload FROM event_log WHERE org_id = 'default' AND channel = 'agent.approval.consumed' ORDER BY seq",
            )?;
            let mut out = Vec::new();
            for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
                let v: Value = serde_json::from_str(&row?).unwrap();
                if let Some(pid) = v.get("pass_id").and_then(Value::as_i64) {
                    out.push((
                        pid,
                        v["pass_scope"].as_str().unwrap().to_string(),
                        v["payload_sha256"].as_str().unwrap().to_string(),
                    ));
                }
            }
            Ok(out)
        })
        .unwrap();
    assert_eq!(consumed.len(), 3, "{consumed:?}");
    assert!(consumed.iter().all(|(pid, sc, _)| *pid == pass_id && sc == "session"));
    let mut shas: Vec<&str> = consumed.iter().map(|(_, _, s)| s.as_str()).collect();
    shas.sort();
    shas.dedup();
    assert_eq!(shas.len(), 3, "each reuse must bind its own call's payload_sha256");

    // 2. Verified `mcp:<sha256>` anchor works identically across differing args.
    let mcp_anchor = ua_store::approvals::mcp_session_anchor("sess-verified-001");
    let e_mcp = with_verified_session_anchor(
        Some(mcp_anchor.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "MCP One" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_mcp, .. } = e_mcp else { panic!() };
    approve_tool(&reg, &hub, &op, aid_mcp, json!({ "pass_scope": "session", "pass_max_uses": 2 })).await;
    for title in ["MCP One", "MCP Two"] {
        with_verified_session_anchor(
            Some(mcp_anchor.clone()),
            reg.call(&hub, &dev, "task_add", json!({ "title": title })),
        )
        .await
        .unwrap();
    }

    // 3. Export schema accepts all new reusable-pass events cleanly (zero unlisted payload rejections).
    let events: Vec<(String, Value)> = hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT channel, payload FROM event_log \
                 WHERE channel IN ('agent.approval.pass_granted', 'agent.approval.consumed', 'agent.approval.pass_revoked')",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    let ch: String = r.get(0)?;
                    let p: String = r.get(1)?;
                    Ok((ch, serde_json::from_str(&p).unwrap()))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    assert!(events.iter().any(|(ch, _)| ch == "agent.approval.pass_granted"));
    for (ch, payload) in &events {
        let stub = ua_store::evidence_bundle::export_schema::schema_stub_class(
            ch,
            payload,
            ua_store::evidence::CheckpointClass::Org,
        );
        assert!(stub.is_none(), "export_schema stubbed {ch} as {stub:?}: payload={payload}");
    }
}

#[tokio::test]
async fn live_authority_rechecks_no_self_grant_and_immediate_revocation() {
    let (hub, reg, _dir) = test_hub(true, &["task_add"]);
    seed_org_with_allowlist(&hub, DEFAULT_ORG, &["task_add"]);
    seed_org_with_allowlist(&hub, "org-b", &["task_add"]);

    // 1. Non-default `org_owner` CAN self-approve a one-shot pass, MUST be refused self-grant for reusable pass!
    let owner_b = seed_person_member(&hub, "org-b", "u-owner-b", "alice", "org_owner");
    let admin_b = seed_person_member(&hub, "org-b", "u-admin-b", "bob", "org_admin");
    let dev_b = seed_agent(&hub, "org-b", "dev-b", Profile::Developer);
    let anchor_owner = ua_store::approvals::mcp_session_anchor("owner-b-sess");
    let e_self = with_verified_session_anchor(
        Some(anchor_owner),
        reg.call(&hub, &owner_b, "task_add", json!({ "title": "Owner self" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_self, .. } = e_self else { panic!("{e_self:?}") };
    let self_refused = reg
        .call(
            &hub,
            &owner_b,
            "approval_resolve",
            json!({ "id": aid_self, "decision": "approve", "pass_scope": "session" }),
        )
        .await
        .unwrap_err();
    assert_eq!(self_refused.reason_code(), Some("self_approval"), "{self_refused:?}");

    // 2. Approver demotion in `org-b` immediately stops a live reusable pass on next spend!
    let anchor_b = seed_live_session_cred(&hub, "org-b", "dev-b", "cred-b-1");
    let e_b = with_verified_session_anchor(
        Some(anchor_b.clone()),
        reg.call(&hub, &dev_b, "task_add", json!({ "title": "Org B first" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_b, .. } = e_b else { panic!() };
    let res_b =
        approve_tool(&reg, &hub, &owner_b, aid_b, json!({ "pass_scope": "session", "pass_max_uses": 5 }))
            .await;
    let pass_b_id = res_b["reusable_pass"]["id"].as_i64().unwrap();

    // First spend succeeds while `owner_b` holds `org_owner`.
    with_verified_session_anchor(
        Some(anchor_b.clone()),
        reg.call(&hub, &dev_b, "task_add", json!({ "title": "Org B works" })),
    )
    .await
    .unwrap();

    // Cross-org revoke by default-org operator returns `not_found` (zero cross-org oracle leak).
    let op_default = human_default("operator");
    let cross_rev = reg
        .call(&hub, &op_default, "approval_pass_revoke", json!({ "pass_id": pass_b_id }))
        .await
        .unwrap_err();
    assert_eq!(cross_rev.code(), "not_found", "{cross_rev:?}");

    // Demote `owner_b` from `org_owner` to `member` (orgs.approval_roles is ["org_owner"]).
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE org_memberships SET role = 'member' WHERE org_id = 'org-b' AND user_id = 'u-owner-b'",
                [],
            )?;
            Ok(())
        })
        .unwrap();

    // Next spend MUST fail closed and park a fresh approval!
    let e_demoted = with_verified_session_anchor(
        Some(anchor_b.clone()),
        reg.call(&hub, &dev_b, "task_add", json!({ "title": "After demotion" })),
    )
    .await
    .unwrap_err();
    assert!(matches!(e_demoted, UaError::ApprovalRequired { .. }), "{e_demoted:?}");

    // Restore `owner_b` to `org_owner`, verify it works again, then test requester pause & cred revocation.
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE org_memberships SET role = 'org_owner' WHERE org_id = 'org-b' AND user_id = 'u-owner-b'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    with_verified_session_anchor(
        Some(anchor_b.clone()),
        reg.call(&hub, &dev_b, "task_add", json!({ "title": "After restore" })),
    )
    .await
    .unwrap();

    // Pause requester agent -> live pass stops immediately.
    let pause_now = ua_core::time::now();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO agent_lifecycle (org_id, agent, state, action, actor, since) \
                 VALUES ('org-b', 'dev-b', 'paused', 'pause', 'operator', ?1)",
                [pause_now],
            )?;
            Ok(())
        })
        .unwrap();
    let e_paused = with_verified_session_anchor(
        Some(anchor_b.clone()),
        reg.call(&hub, &dev_b, "task_add", json!({ "title": "While paused" })),
    )
    .await
    .unwrap_err();
    assert!(matches!(e_paused, UaError::ApprovalRequired { .. }), "{e_paused:?}");

    // Restore requester, revoke `session_credentials` row -> live pass stops immediately.
    hub.db()
        .write(|tx| {
            tx.execute(
                "UPDATE agent_lifecycle SET state = 'active' WHERE org_id = 'org-b' AND agent = 'dev-b'",
                [],
            )?;
            tx.execute(
                "UPDATE session_credentials SET revoked_at = '2026-12-23T00:00:00+00:00' \
                 WHERE org_id = 'org-b' AND credential_id = 'cred-b-1'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let e_cred_rev = with_verified_session_anchor(
        Some(anchor_b),
        reg.call(&hub, &dev_b, "task_add", json!({ "title": "After cred revoke" })),
    )
    .await
    .unwrap_err();
    assert!(matches!(e_cred_rev, UaError::ApprovalRequired { .. }), "{e_cred_rev:?}");

    // 3. Immediate `approval_pass_revoke` (by requester AND by approver; unauthorized non-approver refused)
    //    and revoking BEFORE any use leaves no leftover one-shot pass!
    let dev_d = seed_agent(&hub, DEFAULT_ORG, "dev-rev", Profile::Developer);
    let anchor_d = seed_live_session_cred(&hub, DEFAULT_ORG, "dev-rev", "cred-rev-1");
    let e_rev = with_verified_session_anchor(
        Some(anchor_d.clone()),
        reg.call(&hub, &dev_d, "task_add", json!({ "title": "Revoke Before Use" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_rev, .. } = e_rev else { panic!() };
    let res_rev = approve_tool(
        &reg,
        &hub,
        &op_default,
        aid_rev,
        json!({ "pass_scope": "session", "pass_max_uses": 5 }),
    )
    .await;
    let pid_rev = res_rev["reusable_pass"]["id"].as_i64().unwrap();

    // Non-approver (`admin_b` in org-b cannot touch org-b pass if not in approval_roles).
    let unauth =
        reg.call(&hub, &admin_b, "approval_pass_revoke", json!({ "pass_id": pass_b_id })).await.unwrap_err();
    assert_eq!(unauth.reason_code(), Some("role_required"), "{unauth:?}");

    // Requester (`dev_d`) can revoke its own pass!
    let revoked = reg
        .call(&hub, &dev_d, "approval_pass_revoke", json!({ "pass_id": pid_rev, "reason": "done early" }))
        .await
        .unwrap();
    assert_eq!(revoked["reusable_pass"]["status"], json!("revoked"));

    // Retrying the exact original args MUST park a fresh approval (no leftover one-shot bypass!).
    let e_after_rev = with_verified_session_anchor(
        Some(anchor_d),
        reg.call(&hub, &dev_d, "task_add", json!({ "title": "Revoke Before Use" })),
    )
    .await
    .unwrap_err();
    assert!(matches!(e_after_rev, UaError::ApprovalRequired { approval_id, .. } if approval_id != aid_rev));
}

#[tokio::test]
async fn source_approval_revoke_hides_one_shot_and_policy_rules_stay_one_shot() {
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(
        &policy_path,
        "rules:\n  - {name: big_comp, type: threshold, tool: computation_execute, field: limit, max: 10, action: require_approval}\n",
    )
    .unwrap();
    let mut cfg = Config::for_home(dir.path().to_path_buf());
    cfg.enforce_auth = true;
    cfg.human_identities = vec!["operator".into()];
    cfg.approval_tools = vec!["task_add".into(), "computation_execute".into()];
    cfg.approval_reusable_passes_enabled = true;
    // Even if config tries to raise max_hours above 8.0, the compiled hard ceiling (8.0 h) wins!
    cfg.approval_reusable_pass_max_hours = 24.0;
    cfg.policy_file = Some(policy_path);
    let hub = Hub::in_memory(cfg).unwrap();
    let reg = builtin_registry();
    seed_org_with_allowlist(&hub, DEFAULT_ORG, &["task_add", "computation_execute"]);

    let dev = seed_agent(&hub, DEFAULT_ORG, "dev-pol", Profile::Developer);
    let op = human_default("operator");
    let anchor = seed_live_session_cred(&hub, DEFAULT_ORG, "dev-pol", "cred-pol-1");

    // 1. Hard ceilings: > 8 h (28800 s) and > 100 uses are both refused.
    let e_park = with_verified_session_anchor(
        Some(anchor.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "Source Revoke Test" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_src, .. } = e_park else { panic!() };

    let e_over_8h = reg
        .call(
            &hub,
            &op,
            "approval_resolve",
            json!({ "id": aid_src, "decision": "approve", "pass_scope": "session", "pass_duration_secs": 28_801 }),
        )
        .await
        .unwrap_err();
    assert_eq!(e_over_8h.code(), "invalid_argument", "{e_over_8h:?}");

    let e_over_100 = reg
        .call(
            &hub,
            &op,
            "approval_resolve",
            json!({ "id": aid_src, "decision": "approve", "pass_scope": "session", "pass_max_uses": 101 }),
        )
        .await
        .unwrap_err();
    assert_eq!(e_over_100.code(), "invalid_argument", "{e_over_100:?}");

    // 2. Grant reusable pass on `aid_src`: source row MUST NOT appear in `approved_unconsumed`
    //    or `approvals::peek`, and revoking the source approval via `approval_resolve(revoke)`
    //    MUST revoke the linked reusable pass (with `agent.approval.pass_revoked`) in the same tx!
    let granted = approve_tool(
        &reg,
        &hub,
        &op,
        aid_src,
        json!({ "pass_scope": "session", "pass_duration_secs": 3600, "pass_max_uses": 5 }),
    )
    .await;
    let pass_src_id = granted["reusable_pass"]["id"].as_i64().unwrap();

    let pending_list = reg.call(&hub, &op, "approval_pending", json!({})).await.unwrap();
    assert!(
        pending_list["approved_unconsumed"].as_array().unwrap().is_empty(),
        "upgraded source approval must not also appear in approved_unconsumed: {pending_list}"
    );
    assert_eq!(pending_list["reusable_passes"].as_array().unwrap().len(), 1);

    let peeked = hub
        .db()
        .read(|c| {
            ua_tools::approvals::peek(
                c,
                hub.cfg(),
                DEFAULT_ORG,
                (&dev.label, Some("agent"), dev.principal_id.as_deref()),
                "task_add",
                &json!({ "title": "Source Revoke Test" }),
            )
        })
        .unwrap();
    assert!(peeked.is_none(), "peek must not report Approved for a reusable-pass source row: {peeked:?}");

    // Revoke the SOURCE approval row via `approval_resolve(decision="revoke")`!
    reg.call(
        &hub,
        &op,
        "approval_resolve",
        json!({ "id": aid_src, "decision": "revoke", "reason": "revoke source" }),
    )
    .await
    .unwrap();
    let pass_after =
        hub.db().read(|c| ua_store::approvals::get_pass(c, DEFAULT_ORG, pass_src_id)).unwrap().unwrap();
    assert_eq!(pass_after.status, "revoked", "source revoke must cascade to linked reusable pass");
    let revoked_events: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.approval.pass_revoked'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert!(revoked_events >= 1, "source revoke must emit agent.approval.pass_revoked");

    // Next call must park cleanly (pass is dead).
    let e_dead = with_verified_session_anchor(
        Some(anchor.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "After Source Revoke" })),
    )
    .await
    .unwrap_err();
    assert!(matches!(e_dead, UaError::ApprovalRequired { .. }), "{e_dead:?}");

    // 3. Policy threshold `require_approval` rule stays strictly one-shot even when the tool is
    //    also in `approval_tools` and has an active reusable session pass!
    let e_small = with_verified_session_anchor(
        Some(anchor.clone()),
        reg.call(&hub, &dev, "computation_execute", json!({ "metric": "tasks_by_status", "limit": 5 })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_small, .. } = e_small else { panic!("{e_small:?}") };
    approve_tool(&reg, &hub, &op, aid_small, json!({ "pass_scope": "session", "pass_max_uses": 5 })).await;

    // Another under-threshold call (`limit: 8 <= 10`, gated only by `approval_tools`) spends the pass!
    let ok_small = with_verified_session_anchor(
        Some(anchor.clone()),
        reg.call(
            &hub,
            &dev,
            "computation_execute",
            json!({ "metric": "approval_queue_pending", "limit": 8 }),
        ),
    )
    .await
    .unwrap();
    assert!(ok_small["computation_id"].as_str().is_some());

    // Over-threshold call (`limit: 50 > 10`, gated by policy `big_comp` rule) MUST NOT spend the pass!
    let e_big = with_verified_session_anchor(
        Some(anchor),
        reg.call(&hub, &dev, "computation_execute", json!({ "metric": "tasks_by_status", "limit": 50 })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_big, .. } = e_big else {
        panic!("policy-gated call must stay one-shot and park: {e_big:?}");
    };
    // And trying to upgrade that policy-gated approval into a reusable pass MUST fail closed!
    let e_big_pass = reg
        .call(
            &hub,
            &op,
            "approval_resolve",
            json!({ "id": aid_big, "decision": "approve", "pass_scope": "session" }),
        )
        .await
        .unwrap_err();
    assert_eq!(e_big_pass.reason_code(), Some("reusable_pass_session_unbound"), "{e_big_pass:?}");

    // 4. Verify `developer`, `reviewer`, and `operator` profiles all allow `approval_pass_revoke`
    //    through the compiled hub profile catalog so requesters can revoke their own passes.
    let reviewer = seed_agent(&hub, DEFAULT_ORG, "rev-pol", Profile::Reviewer);
    assert!(hub.allows_tool(&dev, "approval_pass_revoke"));
    assert!(hub.allows_tool(&reviewer, "approval_pass_revoke"));
    assert!(hub.allows_tool(&op, "approval_pass_revoke"));

    // 5. No tool response (`approval_resolve`, `approval_pending`, `approval_pass_revoke`) ever
    //    serializes `scope_session_key` or the session anchor.
    let list_json = reg.call(&hub, &op, "approval_pending", json!({})).await.unwrap();
    assert!(!list_json.to_string().contains("scope_session_key"), "{list_json}");
    assert!(!list_json.to_string().contains("cred-pol-1"), "{list_json}");
    let pass_to_revoke = list_json["reusable_passes"][0]["id"].as_i64().unwrap();
    let rev_json = reg
        .call(&hub, &op, "approval_pass_revoke", json!({ "pass_id": pass_to_revoke, "reason": "done" }))
        .await
        .unwrap();
    assert!(!rev_json.to_string().contains("scope_session_key"), "{rev_json}");
    assert!(!rev_json.to_string().contains("cred-pol-1"), "{rev_json}");

    // 6. Pending request anchor is never overwritten by a second session retrying the same call.
    let s1_anchor = ua_store::approvals::mcp_session_anchor("pending-sess-1");
    let s2_anchor = ua_store::approvals::mcp_session_anchor("pending-sess-2");
    let e_s1 = with_verified_session_anchor(
        Some(s1_anchor.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "Sticky Anchor" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_sticky, .. } = e_s1 else { panic!() };
    let e_s2 = with_verified_session_anchor(
        Some(s2_anchor.clone()),
        reg.call(&hub, &dev, "task_add", json!({ "title": "Sticky Anchor" })),
    )
    .await
    .unwrap_err();
    let UaError::ApprovalRequired { approval_id: aid_sticky2, .. } = e_s2 else { panic!() };
    assert_eq!(aid_sticky, aid_sticky2);
    let stored = hub
        .db()
        .read(move |c| ua_store::approvals::requested_session_anchor(c, DEFAULT_ORG, aid_sticky))
        .unwrap();
    assert_eq!(
        stored.as_deref(),
        Some(s1_anchor.as_str()),
        "second session must not overwrite pending anchor"
    );

    // 7. Direct `approvals::request(...)` (used by `harness_config` / `skill_registry`) stays
    //    strictly one-shot even if called inside a verified session anchor scope.
    let dev_clone = dev.clone();
    let cfg_clone = hub.cfg().clone();
    let hub_clone = hub.clone();
    let direct_state = with_verified_session_anchor(Some(s1_anchor), async move {
        hub_clone
            .db()
            .write_async(move |tx| {
                ua_tools::approvals::request(
                    tx,
                    &cfg_clone,
                    &dev_clone,
                    "task_add",
                    &json!({ "title": "Direct Request One Shot" }),
                )
            })
            .await
            .unwrap()
    })
    .await;
    let direct_aid = direct_state.approval_id();
    let direct_err = reg
        .call(
            &hub,
            &op,
            "approval_resolve",
            json!({ "id": direct_aid, "decision": "approve", "pass_scope": "session" }),
        )
        .await
        .unwrap_err();
    assert_eq!(direct_err.reason_code(), Some("reusable_pass_session_unbound"), "{direct_err:?}");

    // 8. Retired node is NOT live (`requester_is_live` checks `retired_at IS NULL`).
    let node_id = "0190a5b2-0000-7000-8000-000000009901";
    hub.db()
        .write(move |tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO nodes (org_id, node, agent, node_id, registered_at, updated_at) \
                 VALUES (?1, 'node-retire-test', 'dev-pol', ?2, ?3, ?3)",
                rusqlite::params![DEFAULT_ORG, node_id, now],
            )?;
            assert!(
                ua_store::approvals::requester_is_live(tx, DEFAULT_ORG, "node", node_id)?,
                "active node must be live"
            );
            tx.execute(
                "UPDATE nodes SET retired_at = ?3 WHERE org_id = ?1 AND node_id = ?2",
                rusqlite::params![DEFAULT_ORG, node_id, now],
            )?;
            assert!(
                !ua_store::approvals::requester_is_live(tx, DEFAULT_ORG, "node", node_id)?,
                "retired node must NOT be live"
            );
            Ok(())
        })
        .unwrap();
}
