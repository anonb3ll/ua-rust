//! Integration tests for K4 Slice 2 (`docs/knowledge-graph.md`, "Episodes
//! and ingestion", task #3146): `episode` nodes + `derived_from` lineage
//! edges, `kg_ingest_log` hash gate, `kg_ingest` tool + scheduled pass,
//! `#3119` fail-safe on episode replacement, private-note / cross-org
//! isolation, `ORG-EVENT-DEFAULT`, and per-call / per-hour bounds.

use rusqlite::params;
use serde_json::{Value, json};
use tempfile::TempDir;
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_tools::families::kg;
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b-ingest";

struct Harness {
    _dir: TempDir,
    vault_root: std::path::PathBuf,
    hub: Hub,
    reg: Registry,
}

impl Harness {
    fn new(max_per_hour: u64) -> Self {
        let dir = TempDir::new().unwrap();
        let vault_root = dir.path().join("vault");
        std::fs::create_dir_all(vault_root.join("Wiki")).unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.human_identities = vec!["operator".into()];
        cfg.vault_path = Some(vault_root.clone());
        cfg.kg_ingest_max_episodes_per_hour = max_per_hour;
        let hub = Hub::in_memory(cfg).unwrap();
        // Seed operator's user + org_membership so private memory notes have a valid owner_id.
        hub.db()
            .write(|tx| {
                let now = ua_core::time::now();
                tx.execute(
                    "INSERT OR IGNORE INTO users (id, status, bootstrap, created_at) \
                     VALUES ('u-operator', 'active', 1, ?1)",
                    params![now],
                )?;
                tx.execute(
                    "INSERT OR IGNORE INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                     VALUES (?1, 'u-operator', 'operator', 'org_owner', 'system', ?2)",
                    params![DEFAULT_ORG, now],
                )?;
                Ok(())
            })
            .unwrap();
        let reg = builtin_registry();
        Self { _dir: dir, vault_root, hub, reg }
    }

    fn put_vault(&self, rel: &str, body: &str) {
        let p = self.vault_root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, body).unwrap();
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        self.reg
            .call(&self.hub, who, tool, args)
            .await
            .unwrap_or_else(|e| panic!("{tool} failed unexpectedly: {e:?}"))
    }

    async fn err(&self, who: &Caller, tool: &str, args: Value) -> ua_core::UaError {
        self.reg.call(&self.hub, who, tool, args).await.expect_err(&format!("{tool} unexpectedly succeeded"))
    }
}

fn human() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(ua_core::PrincipalKind::User),
        principal_id: Some("u-operator".into()),
    }
}

fn agent(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
    }
}

fn seed_org_b(hub: &Hub, status: &str) -> Caller {
    let agent_id = hub
        .db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT OR IGNORE INTO orgs (id, slug, display_name, status, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![ORG_B, ORG_B, "Org B Ingest", status, now],
            )?;
            let aid = ua_store::principals::mint_agent_id().to_string();
            tx.execute(
                "INSERT INTO agents (label, kind, created_at, updated_at, org_id, agent_id) \
                 VALUES (?1, 'dev', ?2, ?2, ?3, ?4)",
                params!["orgb-builder", now, ORG_B, aid],
            )?;
            Ok(aid)
        })
        .unwrap();
    Caller {
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(agent_id),
        ..agent("orgb-builder", ORG_B)
    }
}

#[tokio::test]
async fn kg_ingest_memory_notes_creates_episodes_derived_from_entities_facts_and_is_hash_gated() {
    let h = Harness::new(200);
    let op = human();

    let note = h
        .ok(
            &op,
            "memory_save",
            json!({
                "title": "Billing API",
                "content": "---\nclass: Service\ntitle: Billing API\naliases: [BillingSvc]\ndepends_on_service:\n  - Postgres\n  - Redis\n---\n\nTracks [[Payments]] in https://github.com/acme/billing-api (#42).\n",
                "visibility": "org"
            }),
        )
        .await;
    let note_id = note["id"].as_str().unwrap().to_string();

    let first = h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [note_id] })).await;
    assert_eq!(first["episodes_processed"], 1, "{first}");
    assert_eq!(first["episodes_skipped_unchanged"], 0);
    assert!(first["entities_created"].as_u64().unwrap() >= 3, "{first}");
    assert_eq!(first["facts_asserted"], 2, "{first}");
    let ep_id = first["results"][0]["episode_id"].as_str().unwrap().to_string();

    // Episode node exists, carries NO source text, and links to the memory_note via `derived_from`.
    let ep_node = h.ok(&op, "graph_node_get", json!({ "node_id": ep_id })).await;
    assert_eq!(ep_node["node"]["kind"], "episode");
    assert!(ep_node["node"]["display_label"].is_null());
    assert!(
        !ep_node["node"]["meta_json"].as_str().unwrap().contains("Billing API"),
        "episode must store no source text"
    );

    let derived = h
        .ok(
            &op,
            "graph_neighbors",
            json!({
                "node_id": ep_id,
                "direction": "out",
                "edge_kinds": ["derived_from"],
                "node_kinds": ["memory_note"]
            }),
        )
        .await;
    assert_eq!(derived["neighbors"].as_array().unwrap().len(), 1, "{derived}");
    assert_eq!(derived["neighbors"][0]["node"]["external_id"], note_id);

    // Extracted facts are active (operator caller) and cite `ep_id`.
    let facts = h.ok(&op, "kg_facts", json!({ "predicate": "depends_on_service" })).await;
    let fact_rows = facts["facts"].as_array().unwrap();
    assert_eq!(fact_rows.len(), 2, "{facts}");
    for f in fact_rows {
        assert_eq!(f["state"], "active");
        assert_eq!(f["sources"][0]["episode_id"], ep_id);
        assert_eq!(f["sources"][0]["extractor"], "structural");
    }

    // One `agent.kg.episode_ingested` ledger event recorded.
    let ev_count: i64 = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.kg.episode_ingested'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(ev_count, 1);

    // Hash gate: second call on unchanged note is a zero-write no-op.
    let second = h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [note_id] })).await;
    assert_eq!(second["episodes_processed"], 0, "{second}");
    assert_eq!(second["episodes_skipped_unchanged"], 1);
    assert_eq!(second["results"][0]["skipped_unchanged"], true);
    assert_eq!(second["results"][0]["episode_id"], ep_id);
    let ev_count_after: i64 = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.kg.episode_ingested'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(ev_count_after, 1);
}

#[tokio::test]
async fn kg_ingest_episode_replacement_closes_removed_facts_and_enforces_3119_failsafe() {
    let h = Harness::new(200);
    let op = human();
    let dev = agent("dev-1", DEFAULT_ORG);

    // 12 `depends_on_service` facts from one memory note so removing 11 trips #3119 (>10 AND >75%).
    let mut body = String::from("---\nclass: Service\ntitle: Gateway\ndepends_on_service:\n");
    for i in 0..12 {
        body.push_str(&format!("  - Backend{i}\n"));
    }
    body.push_str("---\nGateway dependencies.\n");
    let note =
        h.ok(&op, "memory_save", json!({ "title": "Gateway", "content": body, "visibility": "org" })).await;
    let note_id = note["id"].as_str().unwrap().to_string();

    let first = h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [note_id] })).await;
    assert_eq!(first["facts_asserted"], 12, "{first}");
    let ep1 = first["results"][0]["episode_id"].as_str().unwrap().to_string();

    // Edit note to keep only `Backend0`, dropping 11 of 12 facts (91.7%).
    h.ok(
        &op,
        "memory_save",
        json!({
            "id": note_id,
            "content": "---\nclass: Service\ntitle: Gateway\ndepends_on_service:\n  - Backend0\n---\nTrimmed.\n",
            "visibility": "org"
        }),
    )
    .await;

    // Non-operator agent cannot pass `force=true`.
    let denied =
        h.err(&dev, "kg_ingest", json!({ "source": "memory", "source_ids": [note_id], "force": true })).await;
    assert_eq!(denied.reason_code(), Some("kg_curate_required"));

    // Operator without `force` trips `#3119` fail-safe and rolls back cleanly (all 12 facts stay live).
    let fs_err = h.err(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [note_id] })).await;
    assert_eq!(fs_err.reason_code(), Some("ingest_failsafe_triggered"));
    let still_live = h.ok(&op, "kg_facts", json!({ "predicate": "depends_on_service" })).await;
    assert_eq!(still_live["facts"].as_array().unwrap().len(), 12);

    // Operator with `force=true` overrides fail-safe, keeps Backend0 alive on ep2, closes Backend1..11.
    let forced =
        h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [note_id], "force": true })).await;
    assert_eq!(forced["episodes_processed"], 1, "{forced}");
    assert_eq!(forced["facts_attached"], 1, "Backend0 re-attached to ep2: {forced}");
    assert_eq!(forced["sources_closed"], 12, "all 12 ep1 sources closed: {forced}");
    assert_eq!(forced["results"][0]["failsafe_overridden"], true);
    let ep2 = forced["results"][0]["episode_id"].as_str().unwrap().to_string();
    assert_ne!(ep1, ep2);

    let after = h.ok(&op, "kg_facts", json!({ "predicate": "depends_on_service" })).await;
    let live_after = after["facts"].as_array().unwrap();
    assert_eq!(live_after.len(), 1, "only Backend0 must remain live: {after}");
    let live_sources: Vec<&str> = live_after[0]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s.get("closed_at").is_none())
        .map(|s| s["episode_id"].as_str().unwrap())
        .collect();
    assert_eq!(live_sources, vec![ep2.as_str()]);

    // Verify `kg_ingest_log` has 1 superseded row + 1 active forced row.
    let (active_forced, superseded): (i64, i64) = h
        .hub
        .db()
        .read(|c| {
            let a: i64 = c.query_row(
                "SELECT COUNT(*) FROM kg_ingest_log WHERE source_id = ?1 AND status = 'active' AND forced = 1",
                params![note_id],
                |r| r.get(0),
            )?;
            let s: i64 = c.query_row(
                "SELECT COUNT(*) FROM kg_ingest_log WHERE source_id = ?1 AND status = 'superseded'",
                params![note_id],
                |r| r.get(0),
            )?;
            Ok((a, s))
        })
        .unwrap();
    assert_eq!((active_forced, superseded), (1, 1));
}

#[tokio::test]
async fn kg_ingest_vault_notes_and_org_fence() {
    let h = Harness::new(200);
    let op = human();
    let org_b = seed_org_b(&h.hub, "active");

    h.put_vault(
        "Wiki/Alpha.md",
        "---\nclass: Service\ntitle: Alpha\ndepends_on_service:\n  - Beta\n---\n\n# Alpha\nCalls [[Beta]].\n",
    );
    h.put_vault("Wiki/Beta.md", "---\nclass: Service\ntitle: Beta\n---\n\n# Beta\nDownstream.\n");

    let res = h.ok(&op, "kg_ingest", json!({ "source": "vault" })).await;
    assert_eq!(res["episodes_processed"], 2, "{res}");
    assert_eq!(res["vault_sync_ran"], true);
    assert_eq!(res["facts_asserted"], 1, "{res}");

    let facts = h.ok(&op, "kg_facts", json!({ "predicate": "depends_on_service" })).await;
    assert_eq!(facts["facts"].as_array().unwrap().len(), 1, "{facts}");

    // Vault graph index was refreshed too, so `vault_query` runs via `seed_expand`.
    let vq = h.ok(&op, "vault_query", json!({ "query": "alpha" })).await;
    assert_eq!(vq["graph"]["source"], "graph", "{vq}");

    // Non-default organization cannot ingest vault notes.
    let err = h.err(&org_b, "kg_ingest", json!({ "source": "vault" })).await;
    assert_eq!(err.reason_code(), Some("org_unsupported"));
}

#[tokio::test]
async fn kg_ingest_private_isolation_visibility_narrowing_cross_org_rate_limit_and_scheduler() {
    let h = Harness::new(200);
    let op = human();
    let bob = agent("bob-agent", DEFAULT_ORG);
    let org_b = seed_org_b(&h.hub, "active");

    // Seed an existing org-visible entity `PublicSvc`.
    let pub_ent = h.ok(&op, "kg_entity_upsert", json!({ "class": "Service", "label": "PublicSvc" })).await;
    let pub_id = pub_ent["entity"]["id"].as_str().unwrap().to_string();

    // 1. Private note isolation: op's private note references PublicSvc (with a private alias!)
    //    and a brand-new private service SecretSvc.
    let priv_note = h
        .ok(
            &op,
            "memory_save",
            json!({
                "title": "PublicSvc",
                "content": "---\nclass: Service\ntitle: PublicSvc\naliases: [UltraSecretPrivateAlias]\ndepends_on_service:\n  - SecretSvc\n---\nPrivate architecture.\n",
                "visibility": "private"
            }),
        )
        .await;
    let priv_id = priv_note["id"].as_str().unwrap().to_string();
    let priv_res = h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [priv_id] })).await;
    assert_eq!(priv_res["episodes_processed"], 1, "{priv_res}");
    assert_eq!(priv_res["facts_asserted"], 1, "{priv_res}");
    let priv_ep = priv_res["results"][0]["episode_id"].as_str().unwrap().to_string();

    // Owner sees the private episode and private fact; Bob sees neither and PublicSvc gained NO private alias.
    assert_eq!(
        h.ok(&op, "kg_facts", json!({ "predicate": "depends_on_service" })).await["facts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        h.ok(&bob, "kg_facts", json!({ "predicate": "depends_on_service" })).await["facts"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let bob_ep = h.err(&bob, "graph_node_get", json!({ "node_id": priv_ep })).await;
    assert_eq!(bob_ep.code(), "not_found");
    let pub_after = h.ok(&bob, "kg_entity_get", json!({ "id": pub_id })).await;
    assert!(
        pub_after["entity"]["aliases"].as_array().unwrap().is_empty(),
        "private note must never attach aliases to an org-visible entity: {pub_after}"
    );

    // 2. Visibility narrowing (`org` -> `private` with identical content) busts hash gate and hides fact from Bob.
    let narrow_note = h
        .ok(
            &op,
            "memory_save",
            json!({
                "title": "NarrowSvc",
                "content": "---\nclass: Service\ntitle: NarrowSvc\ndepends_on_service:\n  - PublicSvc\n---\nShared note.\n",
                "visibility": "org"
            }),
        )
        .await;
    let narrow_id = narrow_note["id"].as_str().unwrap().to_string();
    h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [narrow_id] })).await;
    assert_eq!(
        h.ok(&bob, "kg_facts", json!({ "predicate": "depends_on_service", "object": pub_id })).await["facts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    h.ok(
        &op,
        "memory_save",
        json!({
            "id": narrow_id,
            "content": "---\nclass: Service\ntitle: NarrowSvc\ndepends_on_service:\n  - PublicSvc\n---\nShared note.\n",
            "visibility": "private"
        }),
    )
    .await;
    let narrow_re = h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [narrow_id] })).await;
    assert_eq!(narrow_re["episodes_processed"], 1, "visibility change must bust hash gate: {narrow_re}");
    assert_eq!(
        h.ok(&bob, "kg_facts", json!({ "predicate": "depends_on_service", "object": pub_id })).await["facts"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "narrowed note's fact must no longer be visible to Bob"
    );

    // 3. Cross-org isolation + ORG-EVENT-DEFAULT: ORG_B note text never leaks to default or event_log.
    let orgb_note = h
        .ok(
            &org_b,
            "memory_save",
            json!({
                "title": "OrgBSecretSvc",
                "content": "---\nclass: Service\ntitle: OrgBSecretSvc\ndepends_on_service:\n  - OrgBHiddenDb\n---\nTenant B secret.\n",
                "visibility": "org"
            }),
        )
        .await;
    let orgb_id = orgb_note["id"].as_str().unwrap().to_string();
    let orgb_res = h.ok(&org_b, "kg_ingest", json!({ "source": "memory", "source_ids": [orgb_id] })).await;
    assert_eq!(orgb_res["episodes_processed"], 1, "{orgb_res}");
    assert_eq!(orgb_res["facts_asserted"], 1, "{orgb_res}");
    // Non-curator org-b agent wrote a proposed fact readable only by org-b.
    let orgb_facts = h
        .ok(&org_b, "kg_facts", json!({ "predicate": "depends_on_service", "include_proposed": true }))
        .await;
    assert_eq!(orgb_facts["facts"].as_array().unwrap().len(), 1);
    let (leaked_text, leaked_kg_source, orgb_originator): (i64, i64, String) = h
        .hub
        .db()
        .read(|c| {
            let text: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log \
                 WHERE payload LIKE '%OrgBSecretSvc%' OR payload LIKE '%OrgBHiddenDb%'",
                [],
                |r| r.get(0),
            )?;
            let kg_src: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log \
                 WHERE (channel LIKE 'agent.kg.%' OR channel LIKE 'agent.graph.%') \
                   AND payload LIKE ?1",
                params![format!("%{orgb_id}%")],
                |r| r.get(0),
            )?;
            let orig: String = c.query_row(
                "SELECT originator FROM event_log \
                 WHERE org_id = ?1 AND channel = 'agent.kg.episode_ingested' LIMIT 1",
                params![ORG_B],
                |r| r.get(0),
            )?;
            Ok((text, kg_src, orig))
        })
        .unwrap();
    assert_eq!(leaked_text, 0, "ORG-EVENT-DEFAULT must keep org-b labels out of event_log");
    assert_eq!(leaked_kg_source, 0, "ORG-EVENT-DEFAULT must keep org-b source_id out of KG/graph events");
    assert_eq!(orgb_originator, "system");

    // 4. Per-call cap (16) refusal.
    let too_many: Vec<String> = (0..17).map(|i| format!("n-{i}")).collect();
    let cap_err = h.err(&op, "kg_ingest", json!({ "source": "memory", "source_ids": too_many })).await;
    assert_eq!(cap_err.code(), "invalid_argument");

    // 5. Scheduled pass ingests org-visible notes across active orgs and is idempotent on repeat.
    let _sched_note = h
        .ok(
            &bob,
            "memory_save",
            json!({
                "title": "ScheduledSvc",
                "content": "---\nclass: Service\ntitle: ScheduledSvc\ndepends_on_service:\n  - QueueDb\n---\nAuto-ingested.\n",
                "visibility": "org"
            }),
        )
        .await;
    let pass1 = kg::ingest_scheduled_pass(&h.hub).await.unwrap();
    assert!(pass1.episodes_processed >= 1, "{pass1:?}");
    let pass2 = kg::ingest_scheduled_pass(&h.hub).await.unwrap();
    assert_eq!(pass2.episodes_processed, 0, "second scheduled pass must be hash-gated no-op: {pass2:?}");

    // 6. Per-org hourly rate limit.
    let h_cap = Harness::new(2);
    let op2 = human();
    let mut ids = Vec::new();
    for i in 0..3 {
        let n = h_cap
            .ok(
                &op2,
                "memory_save",
                json!({
                    "title": format!("RateNote{i}"),
                    "content": format!("References [[RateConcept{i}]]."),
                    "visibility": "org"
                }),
            )
            .await;
        ids.push(n["id"].as_str().unwrap().to_string());
    }
    let rl_err = h_cap.err(&op2, "kg_ingest", json!({ "source": "memory", "source_ids": ids })).await;
    assert_eq!(rl_err.reason_code(), Some("kg_ingest_rate_limited"));
}
