//! Modeled (`canonical`) vs `learned` knowledge tier (`memory.tier.v1`,
//! task #3118, `docs/memory.md` §7):
//! - additive migration defaults every historical and newly created note to `learned`;
//! - DB triggers enforce `canonical` <-> `(promoted_by, promoted_at)` consistency;
//! - only a verified human with canonical-tier authority in the note's org can
//!   promote/demote (`memory_tier_set`), recording actor, time, reason, and an
//!   atomic `agent.memory.promoted` / `agent.memory.demoted` ledger event;
//! - non-human callers cannot edit, append, supersede, delete, or conflict-supersede
//!   a `canonical` note;
//! - `memory_search` and `context_pack` prefer `canonical` notes over conflicting
//!   `learned` notes and render the tier, while leaving scoped visibility and
//!   differential isolation unchanged.
//!
//! Every call goes through `builtin_registry().call(..)`. Every value is fake.

#[path = "../common/old_store.rs"]
mod old_store;

use rusqlite::params;
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError};
use ua_tools::families::memory::TIER_PART;
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b-tier";
const HUMAN: &str = "operator";
const AGENT_A: &str = "builder-tier-1";
const AGENT_B: &str = "builder-tier-2";
const AGENT_ORG_B: &str = "builder-tier-b1";

fn agent(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn human() -> Caller {
    Caller {
        label: HUMAN.into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn operator_human() -> Caller {
    Caller { profile: Profile::Operator, ..human() }
}

fn reviewer_human() -> Caller {
    Caller { profile: Profile::Reviewer, ..human() }
}

fn anonymous() -> Caller {
    Caller { kind: ActorKind::Anonymous, ..agent("anon-tier", DEFAULT_ORG) }
}

fn person(org: &str, label: &str, user_id: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Person,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Ui,
        org_id: org.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user_id.into()),
        oauth: None,
    }
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl H {
    fn new(second_org: bool, clock: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.embed_model = "tier-lexical-only-model".into();
        cfg.clock = ua_core::time::Clock::fixed(clock).unwrap();
        cfg.human_identities = vec![HUMAN.into()];
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
        if second_org {
            hub.db()
                .write(|tx| {
                    tx.execute(
                        "INSERT INTO orgs (id, slug, display_name, allowed_profiles, memory_default_visibility, created_at)
                         VALUES (?1, ?1, 'Org B', '[\"developer\",\"operator\"]', 'org', '2026-01-01T00:00:00+00:00')",
                        [ORG_B],
                    )?;
                    Ok(())
                })
                .unwrap();
        }
        Self { hub, reg: builtin_registry(), _dir: dir }
    }

    fn add_member(&self, org: &str, user_id: &str, name: &str, role: &str) {
        let (org, user_id, name, role) =
            (org.to_string(), user_id.to_string(), name.to_string(), role.to_string());
        self.hub
            .db()
            .write(move |tx| {
                tx.execute(
                    "INSERT OR IGNORE INTO users (id, created_at)
                     VALUES (?1, '2026-01-01T00:00:00+00:00')",
                    params![user_id],
                )?;
                tx.execute(
                    "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
                     VALUES (?1, ?2, ?3, ?4, 'operator', '2026-01-01T00:00:00+00:00')",
                    params![org, user_id, name, role],
                )?;
                Ok(())
            })
            .unwrap();
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{tool}({args}) as {}: {e:?}", who.label),
        }
    }

    async fn save(&self, who: &Caller, args: Value) -> String {
        self.ok(who, "memory_save", args).await["id"].as_str().unwrap().to_string()
    }

    fn ledger_events(&self, channel: &str) -> Vec<(String, String, Value)> {
        let ch = channel.to_string();
        self.hub
            .db()
            .read(move |c| {
                let mut stmt = c.prepare(
                    "SELECT org_id, originator, payload FROM event_log WHERE channel = ?1 ORDER BY seq ASC",
                )?;
                let rows = stmt.query_map([ch], |r| {
                    let org: String = r.get(0)?;
                    let by: String = r.get(1)?;
                    let raw: String = r.get(2)?;
                    Ok((org, by, serde_json::from_str::<Value>(&raw).unwrap_or(Value::Null)))
                })?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            })
            .unwrap()
    }
}

#[test]
fn migration_defaults_existing_notes_to_learned_and_triggers_enforce_consistency() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.human_identities = vec![HUMAN.into()];
    let path = cfg.db_path();

    // 1. Open a store before `memory.tier.v1` and insert a legacy note.
    {
        let old_parts = old_store::without(|name| name == TIER_PART.name);
        let db = ua_store::Db::open(&path, &old_parts).unwrap();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO memory (org_id, id, title, content, tags, author, updated_by, created_at, updated_at)
                 VALUES ('default', 'legacytier01', 'Legacy', 'historical body', '[]', 'builder-1', 'builder-1',
                         '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    }

    // 2. Reopen with full schema (applying `memory.tier.v1`).
    let hub = Hub::open(cfg).unwrap();
    let (tier, by, at, reas): (String, Option<String>, Option<String>, Option<String>) = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT knowledge_tier, promoted_by, promoted_at, promoted_reason
                 FROM memory WHERE id = 'legacytier01'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .unwrap();
    assert_eq!(tier, "learned", "existing rows must land in the conservative default");
    assert_eq!((by, at, reas), (None, None, None));

    // 3. DB triggers refuse canonical without promoted_by/promoted_at, and
    //    refuse learned with non-NULL promotion metadata.
    let err_missing_meta = hub
        .db()
        .write(|tx| {
            tx.execute("UPDATE memory SET knowledge_tier = 'canonical' WHERE id = 'legacytier01'", [])?;
            Ok(())
        })
        .unwrap_err();
    assert!(
        err_missing_meta.to_string().contains("canonical memory note requires promoted_by and promoted_at"),
        "unexpected error: {err_missing_meta}"
    );

    let err_stale_meta = hub
        .db()
        .write(|tx| {
            tx.execute(
                "UPDATE memory SET promoted_by = 'operator', promoted_at = '2026-06-01T00:00:00+00:00'
                 WHERE id = 'legacytier01'",
                [],
            )?;
            Ok(())
        })
        .unwrap_err();
    assert!(
        err_stale_meta.to_string().contains("learned note must not carry promotion metadata"),
        "unexpected error: {err_stale_meta}"
    );
}

#[tokio::test]
async fn agents_and_unverified_cannot_set_canonical_or_mutate_canonical_notes() {
    let h = H::new(false, "2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);
    let b = agent(AGENT_B, DEFAULT_ORG);
    let op = human();
    let anon = anonymous();

    // `memory_save` does not accept `knowledge_tier` (deny_unknown_fields).
    let err = h
        .call(&a, "memory_save", json!({ "content": "attempt", "knowledge_tier": "canonical" }))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument", "{err:?}");

    // New agent note starts as `learned`.
    let id = h.save(&a, json!({ "title": "Deploy policy", "content": "Always canary first." })).await;
    let got = h.ok(&a, "memory_get", json!({ "id": id, "count_access": false })).await;
    assert_eq!(got["knowledge_tier"], "learned");
    assert!(got.get("promoted_by").is_none());
    let rev_before = got["revision"].as_str().unwrap().to_string();

    // Agent, anonymous, and reviewer-profile human are all refused from `memory_tier_set`.
    assert_eq!(
        reason(&h.call(&a, "memory_tier_set", json!({ "id": id, "tier": "canonical" })).await.unwrap_err()),
        "human_only"
    );
    assert_eq!(
        reason(
            &h.call(&anon, "memory_tier_set", json!({ "id": id, "tier": "canonical" })).await.unwrap_err()
        ),
        "unverified"
    );
    assert_eq!(
        h.call(&reviewer_human(), "memory_tier_set", json!({ "id": id, "tier": "canonical" }))
            .await
            .unwrap_err()
            .code(),
        "denied"
    );

    // Verified human (including under strict `Profile::Operator`) promotes the
    // note with a reason; ledger event lands in the same tx.
    let promoted = h
        .ok(
            &operator_human(),
            "memory_tier_set",
            json!({ "id": id, "tier": "canonical", "reason": "Reviewed and ratified for production." }),
        )
        .await;
    assert_eq!(promoted["knowledge_tier"], "canonical");
    assert_eq!(promoted["previous_tier"], "learned");
    assert_eq!(promoted["changed"], true);
    assert_eq!(promoted["promoted_by"], HUMAN);
    assert_eq!(promoted["promoted_at"], "2026-06-01T12:00:00+00:00");
    assert_eq!(promoted["promoted_reason"], "Reviewed and ratified for production.");
    assert_ne!(promoted["revision"].as_str().unwrap(), rev_before);

    let events = h.ledger_events("agent.memory.promoted");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, DEFAULT_ORG);
    assert_eq!(events[0].1, HUMAN);
    assert_eq!(events[0].2["id"], id);
    assert_eq!(events[0].2["from_tier"], "learned");
    assert_eq!(events[0].2["to_tier"], "canonical");
    assert_eq!(events[0].2["reason"], "Reviewed and ratified for production.");

    // Idempotent repeat promotion writes no second ledger event.
    let repeat = h.ok(&op, "memory_tier_set", json!({ "id": id, "tier": "canonical" })).await;
    assert_eq!(repeat["changed"], false);
    assert_eq!(h.ledger_events("agent.memory.promoted").len(), 1);

    // Even the original agent author (and peers) cannot edit, append, supersede,
    // or delete a canonical note.
    for (label, who, tool, args) in [
        ("author replace", &a, "memory_save", json!({ "id": id, "content": "hijack" })),
        ("author append", &a, "memory_save", json!({ "id": id, "content": "extra", "append": true })),
        ("peer append", &b, "memory_save", json!({ "id": id, "content": "extra", "append": true })),
        ("author supersede", &a, "memory_save", json!({ "content": "replacement", "supersedes": id })),
        ("author delete", &a, "memory_delete", json!({ "id": id })),
    ] {
        let err = h.call(who, tool, args).await.unwrap_err();
        assert_eq!(reason(&err), "human_only", "{label}: {err:?}");
    }

    // An agent CAN still save a separate learned note contradicting the canonical one,
    // but cannot supersede the canonical note in `memory_conflict_resolve`.
    let dispute =
        h.save(&a, json!({ "title": "Alternative", "content": "Skip canary.", "contradicts": [id] })).await;
    let err = h
        .call(
            &a,
            "memory_conflict_resolve",
            json!({ "a_id": dispute, "b_id": id, "resolution": "supersede_a" }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&err), "human_only", "workbench supersede canonical: {err:?}");

    // Verified human demotes back to `learned`; promotion metadata clears and
    // `agent.memory.demoted` is appended.
    let demoted = h
        .ok(
            &op,
            "memory_tier_set",
            json!({ "id": id, "tier": "learned", "reason": "Needs revision before re-ratifying." }),
        )
        .await;
    assert_eq!(demoted["knowledge_tier"], "learned");
    assert_eq!(demoted["previous_tier"], "canonical");
    assert_eq!(demoted["changed"], true);
    assert!(demoted.get("promoted_by").is_none());
    assert!(demoted.get("promoted_at").is_none());
    assert!(demoted.get("promoted_reason").is_none());
    assert_eq!(h.ledger_events("agent.memory.demoted").len(), 1);

    // Original author can now edit the demoted note again.
    h.ok(&a, "memory_save", json!({ "id": id, "content": "Always canary first, then bake 10m." })).await;

    // Re-promote, then retire via verified-human `supersedes`.
    h.ok(&op, "memory_tier_set", json!({ "id": id, "tier": "canonical" })).await;
    let repl = h
        .save(
            &op,
            json!({ "title": "Deploy policy v2", "content": "Canary + automated rollback.", "supersedes": id, "overwrite": true }),
        )
        .await;
    let repl_note = h.ok(&op, "memory_get", json!({ "id": repl, "count_access": false })).await;
    assert_eq!(
        repl_note["knowledge_tier"], "learned",
        "replacement starts learned until explicitly promoted"
    );

    // Cannot promote a superseded or deleted note.
    let err_sup = h.call(&op, "memory_tier_set", json!({ "id": id, "tier": "canonical" })).await.unwrap_err();
    assert_eq!(err_sup.code(), "invalid_argument", "{err_sup:?}");

    let doomed = h.save(&a, json!({ "content": "temporary note" })).await;
    h.ok(&a, "memory_delete", json!({ "id": doomed })).await;
    let err_del =
        h.call(&op, "memory_tier_set", json!({ "id": doomed, "tier": "canonical" })).await.unwrap_err();
    assert_eq!(err_del.code(), "invalid_argument", "{err_del:?}");
}

#[tokio::test]
async fn non_default_org_authority_live_recheck_and_scoped_visibility() {
    let h = H::new(true, "2026-06-01T12:00:00+00:00");
    h.add_member(ORG_B, "u-owner-b", "owner-b", "org_owner");
    h.add_member(ORG_B, "u-admin-b", "admin-b", "org_admin");
    h.add_member(ORG_B, "u-member-b", "member-b", "member");
    h.add_member(ORG_B, "u-auditor-b", "auditor-b", "auditor");

    let owner_b = person(ORG_B, "owner-b", "u-owner-b");
    let admin_b = person(ORG_B, "admin-b", "u-admin-b");
    let member_b = person(ORG_B, "member-b", "u-member-b");
    let auditor_b = person(ORG_B, "auditor-b", "u-auditor-b");
    let agent_b = agent(AGENT_ORG_B, ORG_B);
    let default_op = human();

    let org_note = h
        .save(
            &agent_b,
            json!({ "title": "Org B runbook", "content": "Run migrations first.", "visibility": "org" }),
        )
        .await;
    let priv_note_admin = h
        .save(
            &admin_b,
            json!({ "title": "Admin B private", "content": "Private draft.", "visibility": "private" }),
        )
        .await;

    // Cross-org hub operator cannot see org-b's note (not_found).
    assert_eq!(
        h.call(&default_op, "memory_tier_set", json!({ "id": org_note, "tier": "canonical" }))
            .await
            .unwrap_err()
            .code(),
        "not_found"
    );

    // Lower roles and agents in org-b are refused.
    assert_eq!(
        reason(
            &h.call(&member_b, "memory_tier_set", json!({ "id": org_note, "tier": "canonical" }))
                .await
                .unwrap_err()
        ),
        "role_required"
    );
    assert_eq!(
        reason(
            &h.call(&auditor_b, "memory_tier_set", json!({ "id": org_note, "tier": "canonical" }))
                .await
                .unwrap_err()
        ),
        "role_read_only"
    );
    assert_eq!(
        reason(
            &h.call(&agent_b, "memory_tier_set", json!({ "id": org_note, "tier": "canonical" }))
                .await
                .unwrap_err()
        ),
        "human_only"
    );

    // Scoped visibility unchanged: org_owner cannot see or promote admin_b's private note.
    assert_eq!(
        h.call(&owner_b, "memory_tier_set", json!({ "id": priv_note_admin, "tier": "canonical" }))
            .await
            .unwrap_err()
            .code(),
        "not_found"
    );

    // org_admin promotes org-b's org-visible note; ledger event lands on ORG_B's own ledger.
    let res = h
        .ok(
            &admin_b,
            "memory_tier_set",
            json!({ "id": org_note, "tier": "canonical", "reason": "Org B standard" }),
        )
        .await;
    assert_eq!(res["knowledge_tier"], "canonical");
    let events = h.ledger_events("agent.memory.promoted");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, ORG_B, "event must land on org-b's own ledger");
    assert_eq!(events[0].2["reason"], "Org B standard");

    // Promoting a private note by its own admin owner keeps free-text reason out of the ledger payload.
    h.ok(
        &admin_b,
        "memory_tier_set",
        json!({ "id": priv_note_admin, "tier": "canonical", "reason": "secret private rationale" }),
    )
    .await;
    let events = h.ledger_events("agent.memory.promoted");
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].0, ORG_B);
    assert_eq!(events[1].2["id"], priv_note_admin);
    assert_eq!(events[1].2["has_reason"], true);
    assert!(events[1].2["reason"].is_null(), "private note reason must not leak into ledger");
    assert!(events[1].2["changed_by"].is_null(), "private note label must not leak into ledger");

    // Live TOCTOU re-check: demote admin-b to `member` in DB; subsequent call is refused.
    h.hub
        .db()
        .write(|tx| {
            tx.execute(
                "UPDATE org_memberships SET role = 'member' WHERE org_id = ?1 AND user_id = 'u-admin-b'",
                [ORG_B],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        reason(
            &h.call(&admin_b, "memory_tier_set", json!({ "id": org_note, "tier": "learned" }))
                .await
                .unwrap_err()
        ),
        "role_required"
    );
    // org_owner can still demote it cleanly.
    let dem = h.ok(&owner_b, "memory_tier_set", json!({ "id": org_note, "tier": "learned" })).await;
    assert_eq!(dem["knowledge_tier"], "learned");
}

#[tokio::test]
async fn memory_search_prefers_canonical_over_conflicting_learned_and_preserves_isolation() {
    let h = H::new(true, "2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);
    let op = human();

    let canon = h
        .save(
            &a,
            json!({
                "title": "Quorum timeout policy",
                "content": "Quorum timeout is 30 seconds across cluster nodes.",
                "salience": 0.5
            }),
        )
        .await;
    // Conflicting learned note with higher salience (0.8) and contradicting the canonical note.
    let learned_conflict = h
        .save(
            &a,
            json!({
                "title": "Quorum timeout policy",
                "content": "Quorum timeout is 5 seconds across cluster nodes.",
                "salience": 0.8,
                "contradicts": [canon]
            }),
        )
        .await;

    // Promote `canon` to canonical.
    h.ok(
        &op,
        "memory_tier_set",
        json!({ "id": canon, "tier": "canonical", "reason": "Verified SRE setting" }),
    )
    .await;

    let res = h.ok(&a, "memory_search", json!({ "query": "quorum timeout policy" })).await;
    let items = res["results"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], canon, "canonical note must beat conflicting higher-salience learned note");
    assert_eq!(items[0]["knowledge_tier"], "canonical");
    assert_eq!(items[0]["promoted_by"], HUMAN);
    assert_eq!(items[0]["promoted_reason"], "Verified SRE setting");
    assert_eq!(items[0]["explanation"]["knowledge_tier"], "canonical");
    assert_eq!(items[0]["explanation"]["tier_multiplier"], 1.2);
    assert!(items[0]["explanation"]["why"].as_array().unwrap().iter().any(|v| v == "canonical"));
    assert_eq!(items[1]["id"], learned_conflict);
    assert_eq!(items[1]["knowledge_tier"], "learned");
    assert_eq!(items[1]["explanation"]["tier_multiplier"], 0.65);

    // Tier filter on `memory_search` and `memory_list`.
    let only_canon_search =
        h.ok(&a, "memory_search", json!({ "query": "quorum timeout", "knowledge_tier": "canonical" })).await;
    let ids: Vec<&str> =
        only_canon_search["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![canon.as_str()]);

    let only_canon_list = h.ok(&a, "memory_list", json!({ "knowledge_tier": "canonical" })).await;
    let list_ids: Vec<&str> =
        only_canon_list["items"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(list_ids, vec![canon.as_str()]);

    // `as_of` before `promoted_at` treats the note as `learned` (multiplier 1.0),
    // respecting time-travel. (Backdate created_at/valid_from so the note existed
    // before promotion at 12:00Z.)
    h.hub
        .db()
        .write({
            let canon = canon.clone();
            let learned_conflict = learned_conflict.clone();
            move |tx| {
                tx.execute(
                    "UPDATE memory SET created_at = '2026-06-01T00:00:00+00:00', \
                     valid_from = '2026-06-01T00:00:00+00:00' WHERE id IN (?1, ?2)",
                    params![canon, learned_conflict],
                )?;
                Ok(())
            }
        })
        .unwrap();
    let before_promo = h
        .ok(
            &a,
            "memory_search",
            json!({ "query": "quorum timeout policy", "as_of": "2026-06-01T06:00:00+00:00" }),
        )
        .await;
    for r in before_promo["results"].as_array().unwrap() {
        assert_eq!(r["explanation"]["knowledge_tier"], "learned");
        assert_eq!(r["explanation"]["tier_multiplier"], 1.0);
    }

    // Differential isolation: a hidden private canonical note owned by `operator`
    // must never appear to `a` or shift `a`'s search scores.
    let baseline = h.ok(&a, "memory_search", json!({ "query": "quorum timeout policy" })).await;
    let priv_canon = h
        .save(
            &op,
            json!({
                "title": "Quorum timeout policy secret",
                "content": "Quorum timeout is 99 seconds private.",
                "visibility": "private",
                "contradicts": [learned_conflict]
            }),
        )
        .await;
    h.ok(&op, "memory_tier_set", json!({ "id": priv_canon, "tier": "canonical" })).await;
    let after_hidden = h.ok(&a, "memory_search", json!({ "query": "quorum timeout policy" })).await;
    let strip_access = |mut v: Value| {
        for r in v["results"].as_array_mut().unwrap() {
            r.as_object_mut().unwrap().remove("access_count");
            r.as_object_mut().unwrap().remove("last_accessed");
            r["explanation"].as_object_mut().unwrap().remove("access");
        }
        v
    };
    assert_eq!(
        strip_access(baseline),
        strip_access(after_hidden),
        "hidden private canonical note must not alter visible results or scores"
    );
}

#[tokio::test]
async fn context_pack_prefers_canonical_under_conflict_and_renders_tier() {
    let h = H::new(false, "2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);
    let b = agent(AGENT_B, DEFAULT_ORG);
    let op = human();

    // 1. Title section conflict: learned vs canonical matching same query.
    let canon_title = h
        .save(
            &a,
            json!({
                "title": "Release freeze window",
                "content": "Production release freeze starts Friday 18:00 UTC.",
                "salience": 0.5
            }),
        )
        .await;
    let learned_title = h
        .save(
            &a,
            json!({
                "title": "Release freeze window",
                "content": "Release freeze release freeze window starts Monday 09:00 UTC.",
                "salience": 0.8,
                "contradicts": [canon_title]
            }),
        )
        .await;
    h.ok(
        &op,
        "memory_tier_set",
        json!({ "id": canon_title, "tier": "canonical", "reason": "Ratified calendar" }),
    )
    .await;

    let pack = h.ok(&a, "context_pack", json!({ "query": "release freeze window", "budget": 4000 })).await;
    let items = pack["items"].as_array().unwrap();
    assert!(items.len() >= 2, "{items:?}");
    assert_eq!(items[0]["id"], canon_title, "canonical must lead conflicting learned note in title section");
    assert_eq!(items[0]["knowledge_tier"], "canonical");
    assert_eq!(items[0]["promoted_by"], HUMAN);
    assert_eq!(items[0]["promoted_reason"], "Ratified calendar");
    assert_eq!(items[1]["id"], learned_title);
    assert_eq!(items[1]["knowledge_tier"], "learned");

    // Tight budget that fits only the first note keeps canonical and omits learned.
    let first_cost = items[0]["tokens"].as_i64().unwrap();
    let tight =
        h.ok(&a, "context_pack", json!({ "query": "release freeze window", "budget": first_cost })).await;
    let tight_ids: Vec<&str> =
        tight["items"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(tight_ids, vec![canon_title.as_str()]);

    // 2. Task section: canonical note (salience 0.5) beats higher-salience learned note (0.8).
    let task_id = h.ok(&a, "task_add", json!({ "title": "Verify tier order" })).await["id"].as_i64().unwrap();
    let task_learned = h
        .save(
            &a,
            json!({
                "title": "Learned task note",
                "content": "Preliminary hypothesis for task.",
                "salience": 0.8,
                "evidence": [format!("task:{task_id}")]
            }),
        )
        .await;
    let task_canon = h
        .save(
            &a,
            json!({
                "title": "Canonical task note",
                "content": "Ratified spec for task.",
                "salience": 0.5,
                "evidence": [format!("task:{task_id}")]
            }),
        )
        .await;
    h.ok(&op, "memory_tier_set", json!({ "id": task_canon, "tier": "canonical" })).await;

    let task_pack = h.ok(&a, "context_pack", json!({ "task_id": task_id, "budget": 4000 })).await;
    let task_section_ids: Vec<&str> = task_pack["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["section"] == "task")
        .map(|v| v["id"].as_str().unwrap())
        .collect();
    assert_eq!(task_section_ids, vec![task_canon.as_str(), task_learned.as_str()]);

    // 3. Decisions section: agent-authored decision note enters once promoted to canonical.
    let dec = h
        .save(
            &a,
            json!({
                "title": "API versioning rule",
                "content": "All public endpoints carry a v1 path prefix.",
                "tags": ["decision"],
                "salience": 0.75
            }),
        )
        .await;
    let before_dec = h.ok(&b, "context_pack", json!({ "query": "unrelatedxyz", "budget": 4000 })).await;
    assert!(
        !before_dec["items"].as_array().unwrap().iter().any(|v| v["id"] == dec),
        "unconfirmed learned agent decision must not enter decisions section"
    );
    h.ok(&op, "memory_tier_set", json!({ "id": dec, "tier": "canonical" })).await;
    let after_dec = h.ok(&b, "context_pack", json!({ "query": "unrelatedxyz", "budget": 4000 })).await;
    let dec_item = after_dec["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == dec)
        .expect("canonical agent decision enters decisions section");
    assert_eq!(dec_item["section"], "decisions");
    assert_eq!(dec_item["knowledge_tier"], "canonical");

    // 4. Hook format injects canonical notes while keeping another agent's learned note pointer-only.
    let hook = h
        .ok(&b, "context_pack", json!({ "query": "release freeze window", "budget": 4000, "format": "hook" }))
        .await;
    let injected: Vec<&str> =
        hook["injected_ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    let pointer: Vec<&str> =
        hook["pointer_ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert!(injected.contains(&canon_title.as_str()), "canonical note should be hook-injectable: {hook:?}");
    assert!(pointer.contains(&learned_title.as_str()), "peer's learned note stays pointer-only: {hook:?}");
}
