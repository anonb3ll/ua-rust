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
        oauth: None,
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
        oauth: None,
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

#[tokio::test]
async fn kg_ingest_scopes_hash_gate_by_owner_preserves_team_visibility_and_skips_hidden_facts() {
    use ua_graph::ingest::{EpisodeSourceKind, IngestEpisodeRequest, ingest_episode};
    use ua_graph::{AssertedByKind, OwnerType, PrincipalId, Visibility};
    use ua_store::graph::VisibilityScope;

    let h = Harness::new(200);
    let op = human();
    let bob = agent("bob-agent", DEFAULT_ORG);
    let now = ua_core::time::now();

    // 1. Seed a team-owned episode directly via ingest_episode as team member A:
    //    episode must get Visibility::Team + team_id, be visible to team member B,
    //    hidden from non-members, and replaceable by member B after an edit.
    let scope_a = VisibilityScope::for_principal("agent", "member-a", vec!["team-eng".into()]);
    let scope_b = VisibilityScope::for_principal("agent", "member-b", vec!["team-eng".into()]);
    let scope_out = VisibilityScope::for_principal("agent", "outsider", Vec::new());

    let team_rep1 = h
        .hub
        .db()
        .write(|tx| {
            ingest_episode(
                tx,
                IngestEpisodeRequest {
                    org_id: DEFAULT_ORG.into(),
                    source_kind: EpisodeSourceKind::Import,
                    source_id: "team-note-1".into(),
                    title: Some("TeamSvc".into()),
                    content: "---\nclass: Service\ntitle: TeamSvc\ndepends_on_service:\n  - TeamDb\n---\nTeam doc.\n".into(),
                    visibility: Visibility::Team,
                    team_id: Some("team-eng".into()),
                    owner_type: None,
                    owner_id: None,
                    source_owner_type: None,
                    source_owner_id: None,
                    source_scope: Some(scope_a.clone()),
                    writer_principal: PrincipalId::new("member-a").unwrap(),
                    writer_kind: AssertedByKind::Agent,
                    scope: scope_a.clone(),
                    curator: true,
                    force: false,
                    known_agents: Vec::new(),
                    known_members: Vec::new(),
                    max_nodes_per_org: 10_000,
                    max_edges_per_org: 10_000,
                    max_live_edges_per_node: 500,
                    max_episodes_per_hour: 200,
                    now: now.clone(),
                },
            )
        })
        .unwrap();
    assert!(!team_rep1.skipped_unchanged);
    assert_eq!(team_rep1.facts_asserted, 1);

    // Verify episode node carries visibility='team' and team_id='team-eng' (not Private owned by member-a).
    let (ep_vis, ep_team, ep_owner): (String, Option<String>, Option<String>) = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT visibility, team_id, owner_id FROM graph_nodes WHERE id = ?1",
                params![team_rep1.episode_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    assert_eq!(ep_vis, "team");
    assert_eq!(ep_team.as_deref(), Some("team-eng"));
    assert_eq!(ep_owner, None);

    // Member B sees the team episode and hits the hash gate on unchanged re-ingest; outsider sees nothing.
    let vis_b = h
        .hub
        .db()
        .read(|c| ua_store::kg::episode_visible(c, DEFAULT_ORG, &team_rep1.episode_id, &scope_b))
        .unwrap();
    let vis_out = h
        .hub
        .db()
        .read(|c| ua_store::kg::episode_visible(c, DEFAULT_ORG, &team_rep1.episode_id, &scope_out))
        .unwrap();
    assert!(vis_b, "team member B must see team episode");
    assert!(!vis_out, "non-member must not see team episode");

    // 2. Owner-scoped hash gate: Member A ingests a private episode for source_id "shared-src".
    //    Member B ingesting "shared-src" privately must NEVER receive A's hidden episode_id and
    //    must NEVER close A's private episode sources.
    let priv_a = h
        .hub
        .db()
        .write(|tx| {
            ingest_episode(
                tx,
                IngestEpisodeRequest {
                    org_id: DEFAULT_ORG.into(),
                    source_kind: EpisodeSourceKind::Import,
                    source_id: "shared-src".into(),
                    title: Some("AlphaPriv".into()),
                    content: "---\nclass: Service\ntitle: AlphaPriv\ndepends_on_service:\n  - AlphaDb\n---\nA secret.\n".into(),
                    visibility: Visibility::Private,
                    team_id: None,
                    owner_type: Some(OwnerType::Agent),
                    owner_id: Some("member-a".into()),
                    source_owner_type: None,
                    source_owner_id: None,
                    source_scope: None,
                    writer_principal: PrincipalId::new("member-a").unwrap(),
                    writer_kind: AssertedByKind::Agent,
                    scope: scope_a.clone(),
                    curator: true,
                    force: false,
                    known_agents: Vec::new(),
                    known_members: Vec::new(),
                    max_nodes_per_org: 10_000,
                    max_edges_per_org: 10_000,
                    max_live_edges_per_node: 500,
                    max_episodes_per_hour: 200,
                    now: now.clone(),
                },
            )
        })
        .unwrap();
    assert_eq!(priv_a.facts_asserted, 1);

    let priv_b = h
        .hub
        .db()
        .write(|tx| {
            ingest_episode(
                tx,
                IngestEpisodeRequest {
                    org_id: DEFAULT_ORG.into(),
                    source_kind: EpisodeSourceKind::Import,
                    source_id: "shared-src".into(),
                    title: Some("AlphaPriv".into()),
                    content: "---\nclass: Service\ntitle: AlphaPriv\ndepends_on_service:\n  - AlphaDb\n---\nA secret.\n".into(),
                    visibility: Visibility::Private,
                    team_id: None,
                    owner_type: Some(OwnerType::Agent),
                    owner_id: Some("member-b".into()),
                    source_owner_type: None,
                    source_owner_id: None,
                    source_scope: None,
                    writer_principal: PrincipalId::new("member-b").unwrap(),
                    writer_kind: AssertedByKind::Agent,
                    scope: scope_b.clone(),
                    curator: true,
                    force: false,
                    known_agents: Vec::new(),
                    known_members: Vec::new(),
                    max_nodes_per_org: 10_000,
                    max_edges_per_org: 10_000,
                    max_live_edges_per_node: 500,
                    max_episodes_per_hour: 200,
                    now: now.clone(),
                },
            )
        })
        .unwrap();
    assert!(!priv_b.skipped_unchanged, "B must not hit A's private hash gate");
    assert_ne!(priv_b.episode_id, priv_a.episode_id, "B must never receive A's hidden episode_id");
    assert_eq!(priv_b.sources_closed, 0, "B must never close A's private episode sources");
    let a_live_sources: i64 = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM graph_edge_sources WHERE episode_id = ?1 AND closed_at IS NULL",
                params![priv_a.episode_id],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(a_live_sources, 1, "A's private episode source must remain open");

    // 3. Non-blocking visibility check: assert_or_attach_episode_fact must not attach Bob's org
    //    episode to an identical live fact backed solely by op's private episode.
    let s_pub1 =
        h.ok(&op, "kg_entity_upsert", json!({ "class": "Service", "label": "SharedFrontend" })).await;
    let s_pub2 = h.ok(&op, "kg_entity_upsert", json!({ "class": "Service", "label": "SharedBackend" })).await;
    let _ = (&s_pub1, &s_pub2);
    let op_priv_note = h
        .ok(
            &op,
            "memory_save",
            json!({
                "title": "SharedFrontend",
                "content": "---\nclass: Service\ntitle: SharedFrontend\ndepends_on_service:\n  - SharedBackend\n---\nPrivate note.\n",
                "visibility": "private"
            }),
        )
        .await;
    let op_priv_id = op_priv_note["id"].as_str().unwrap().to_string();
    let op_ing = h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [op_priv_id] })).await;
    assert_eq!(op_ing["facts_asserted"], 1, "{op_ing}");

    // Bob cannot ingest op's private note directly.
    let bob_denied =
        h.err(&bob, "kg_ingest", json!({ "source": "memory", "source_ids": [op_priv_id] })).await;
    assert_eq!(bob_denied.code(), "not_found");

    // Bob ingests an org note mentioning the same (SharedFrontend, depends_on_service, SharedBackend) fact:
    // it must be skipped rather than attaching Bob's org episode to op's private-backed fact.
    let bob_org_note = h
        .ok(
            &bob,
            "memory_save",
            json!({
                "title": "SharedFrontend",
                "content": "---\nclass: Service\ntitle: SharedFrontend\ndepends_on_service:\n  - SharedBackend\n---\nPublic note.\n",
                "visibility": "org"
            }),
        )
        .await;
    let bob_org_id = bob_org_note["id"].as_str().unwrap().to_string();
    let bob_ing = h.ok(&bob, "kg_ingest", json!({ "source": "memory", "source_ids": [bob_org_id] })).await;
    assert_eq!(bob_ing["facts_attached"], 0, "must not attach to hidden private fact: {bob_ing}");
    assert_eq!(bob_ing["facts_skipped"], 1, "{bob_ing}");
    let bob_sees = h
        .ok(&bob, "kg_facts", json!({ "subject": s_pub1["entity"]["id"], "predicate": "depends_on_service" }))
        .await;
    assert!(
        bob_sees["facts"].as_array().unwrap().is_empty(),
        "Bob must not inherit op's private fact metadata: {bob_sees}"
    );
}

#[tokio::test]
async fn kg_ingest_visibility_scoped_literal_attach_and_hidden_shadowing() {
    use ua_graph::facts::{AssertFactRequest, EpisodeFactWrite, FactWriter, SourceInput};
    use ua_graph::types::{AssertedByKind, PrincipalId, SourceKind, Visibility};
    use ua_store::graph::{NewGraphNode, VisibilityScope};
    use ua_store::kg::{self, KgSourceRow, NewKgLiteral};

    let h = Harness::new(200);
    let op = human();
    let bob = agent("bob-agent", DEFAULT_ORG);

    // 1. Seed an org-visible Service entity `AtlasLit`.
    let svc = h.ok(&op, "kg_entity_upsert", json!({ "class": "Service", "label": "AtlasLit" })).await;
    let svc_id = svc["entity"]["id"].as_str().unwrap().to_string();

    // Operator's private note asserts literal `homepage` on org-visible `AtlasLit`.
    let op_priv = h
        .ok(
            &op,
            "memory_save",
            json!({
                "title": "AtlasLit",
                "content": "---\nclass: Service\ntitle: AtlasLit\nhomepage: https://atlas.example.com\n---\nPrivate doc.\n",
                "visibility": "private"
            }),
        )
        .await;
    let op_priv_id = op_priv["id"].as_str().unwrap().to_string();
    let op_ing = h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [op_priv_id] })).await;
    assert_eq!(op_ing["facts_asserted"], 1, "{op_ing}");

    // Bob's org note with the identical literal must NOT attach to op's hidden private literal.
    let bob_org = h
        .ok(
            &bob,
            "memory_save",
            json!({
                "title": "AtlasLit",
                "content": "---\nclass: Service\ntitle: AtlasLit\nhomepage: https://atlas.example.com\n---\nPublic doc.\n",
                "visibility": "org"
            }),
        )
        .await;
    let bob_org_id = bob_org["id"].as_str().unwrap().to_string();
    let bob_ing = h.ok(&bob, "kg_ingest", json!({ "source": "memory", "source_ids": [bob_org_id] })).await;
    assert_eq!(bob_ing["facts_attached"], 0, "must not attach to hidden private literal: {bob_ing}");
    assert_eq!(bob_ing["facts_skipped"], 1, "{bob_ing}");
    let bob_lits = h.ok(&bob, "kg_facts", json!({ "subject": svc_id, "predicate": "homepage" })).await;
    assert!(
        bob_lits["facts"].as_array().unwrap().is_empty(),
        "Bob must not see op's private literal: {bob_lits}"
    );

    // 2. Shadowing regression: when a hidden live literal row predates a visible live literal row
    //    for the same `(node_id, predicate_id, value_json)`, `assert_or_attach_episode_fact` must
    //    locate and attach to the visible row rather than being shadowed by the earlier hidden row.
    let now = ua_core::time::now();
    let (visible_lit_id, bob_ep_id) = h
        .hub
        .db()
        .write(|tx| {
            let org_ep = "ep-org-visible-lit".to_string();
            let bob_ep = "ep-bob-attach-lit".to_string();
            for (id, ext) in [(&org_ep, "import:org-vis-lit"), (&bob_ep, "import:bob-attach-lit")] {
                ua_store::graph::GraphRepo::ensure_node(
                    tx,
                    &NewGraphNode {
                        id: id.clone(),
                        org_id: DEFAULT_ORG.into(),
                        kind: "episode".into(),
                        external_id: ext.into(),
                        display_label: None,
                        visibility: Visibility::Org.as_str().into(),
                        team_id: None,
                        owner_type: None,
                        owner_id: None,
                        asserted_by: "system".into(),
                        asserted_by_kind: "system".into(),
                        source_kind: "mirror".into(),
                        source_ref: "mirror:test".into(),
                        meta_json: "{}".into(),
                        created_at: now.clone(),
                        updated_at: now.clone(),
                    },
                )?;
            }
            let vis_lit = "lit-org-visible-row".to_string();
            kg::insert_literal(
                tx,
                &NewKgLiteral {
                    id: vis_lit.clone(),
                    org_id: DEFAULT_ORG.into(),
                    node_id: svc_id.clone(),
                    predicate_id: "core:homepage".into(),
                    value_json: "\"https://atlas.example.com\"".into(),
                    world_from: None,
                    world_to: None,
                    valid_from: now.clone(),
                    valid_to: None,
                    confidence: 1.0,
                    state: "active".into(),
                    asserted_by: "system".into(),
                    asserted_by_kind: "system".into(),
                    source_kind: "mirror".into(),
                    source_ref: "mirror:test".into(),
                    meta_json: "{}".into(),
                    created_at: now.clone(),
                },
            )?;
            kg::insert_source(
                tx,
                &KgSourceRow {
                    id: "src-org-visible-lit".into(),
                    org_id: DEFAULT_ORG.into(),
                    edge_id: None,
                    literal_id: Some(vis_lit.clone()),
                    episode_id: org_ep,
                    span_json: "{}".into(),
                    extractor: "structural".into(),
                    extractor_version: "1".into(),
                    confidence: 1.0,
                    closed_at: None,
                    created_at: now.clone(),
                },
            )?;
            Ok((vis_lit, bob_ep))
        })
        .unwrap();

    let bob_scope = VisibilityScope::for_principal("agent", "bob-agent", Vec::new());
    let outcome = h
        .hub
        .db()
        .write(|tx| {
            ua_graph::facts::assert_or_attach_episode_fact(
                tx,
                AssertFactRequest {
                    org_id: DEFAULT_ORG.into(),
                    subject: svc_id.clone(),
                    predicate: "homepage".into(),
                    object: None,
                    value: Some(json!("https://atlas.example.com")),
                    world_from: None,
                    world_to: None,
                    valid_from: None,
                    confidence: None,
                    sources: vec![SourceInput {
                        episode_id: bob_ep_id.clone(),
                        span: None,
                        extractor: "structural".into(),
                        extractor_version: "1".into(),
                        confidence: 1.0,
                    }],
                    writer: FactWriter {
                        principal: PrincipalId::system(),
                        kind: AssertedByKind::System,
                        source_kind: SourceKind::Mirror,
                        source_ref: "mirror:test".into(),
                    },
                    scope: bob_scope.clone(),
                    curator: true,
                },
            )
        })
        .unwrap();

    match outcome {
        EpisodeFactWrite::Attached { fact_id, kind, source_added } => {
            assert_eq!(fact_id, visible_lit_id, "must attach to the visible literal row, not skip on hidden");
            assert_eq!(kind, "literal");
            assert!(source_added);
        }
        other => panic!("expected Attached to visible literal, got {other:?}"),
    }
}

#[tokio::test]
async fn kg_ingest_class_aware_by_name_resolves_same_label_entities_by_predicate_domain_range() {
    let h = Harness::new(200);
    let op = human();

    // 1. Same-label entities in two classes (`Thing "Alex"` inserted BEFORE `Person "Alex"`):
    //    Front matter has no `class:` header (`subject_class = "Document"`), `about: [Alex]`
    //    extracts `Thing "Alex"` first (alphabetical key order), and `reports_to` (domain `Person`,
    //    range `Person`) extracts `Person "Alex"` + `Person "Lead"`. Class-aware `by_name` must
    //    resolve `"Alex"` by predicate domain (`Person`) to `Person "Alex"` instead of picking
    //    `Thing "Alex"` and skipping the fact.
    let note = h
        .ok(
            &op,
            "memory_save",
            json!({
                "title": "Alex",
                "content": "---\ntitle: Alex\nabout:\n  - Alex\nreports_to:\n  - Alex\n  - Lead\n---\nOrg chart note.\n",
                "visibility": "org"
            }),
        )
        .await;
    let note_id = note["id"].as_str().unwrap().to_string();
    let ing = h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [note_id] })).await;
    assert_eq!(ing["episodes_processed"], 1, "{ing}");

    let rep_facts = h.ok(&op, "kg_facts", json!({ "predicate": "reports_to" })).await;
    let rows = rep_facts["facts"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "expected Person Alex -> Person Lead fact: {rep_facts}");
    let subj = h.ok(&op, "kg_entity_get", json!({ "id": rows[0]["subject_id"] })).await;
    let obj = h.ok(&op, "kg_entity_get", json!({ "id": rows[0]["object_id"] })).await;
    assert_eq!(subj["entity"]["class"], "Person", "{subj}");
    assert_eq!(subj["entity"]["label"], "Alex", "{subj}");
    assert_eq!(obj["entity"]["class"], "Person", "{obj}");
    assert_eq!(obj["entity"]["label"], "Lead", "{obj}");

    // 2. Custom subclass + same-label collision on an org predicate: define `Microservice <: Service`
    //    and a `routes_to` predicate (`domain: Service`, `range_class: Service`). A note with
    //    `class: Microservice`, `title: Relay` plus `about: [Relay]` (`Thing "Relay"`) and
    //    `routes_to: [TargetSvc]` resolves `Microservice "Relay"` via `is_subclass_of` and
    //    asserts `routes_to` cleanly without skipping.
    h.ok(
        &op,
        "kg_ontology_propose",
        json!({
            "class": {
                "name": "Microservice",
                "parent": "Service",
                "description": "A focused microservice"
            }
        }),
    )
    .await;
    h.ok(&op, "kg_ontology_publish", json!({ "kind": "class", "name": "Microservice" })).await;
    h.ok(
        &op,
        "kg_ontology_propose",
        json!({
            "predicate": {
                "name": "routes_to",
                "domain": "Service",
                "range_class": "Service",
                "cardinality": "many",
                "description": "Service traffic routing edge"
            }
        }),
    )
    .await;
    h.ok(&op, "kg_ontology_publish", json!({ "kind": "predicate", "name": "routes_to" })).await;

    let sub_note = h
        .ok(
            &op,
            "memory_save",
            json!({
                "title": "Relay",
                "content": "---\nclass: Microservice\ntitle: Relay\nabout:\n  - Relay\nroutes_to:\n  - TargetSvc\n---\nRouting doc.\n",
                "visibility": "org"
            }),
        )
        .await;
    let sub_id = sub_note["id"].as_str().unwrap().to_string();
    let sub_ing = h.ok(&op, "kg_ingest", json!({ "source": "memory", "source_ids": [sub_id] })).await;
    assert_eq!(sub_ing["episodes_processed"], 1, "{sub_ing}");

    let route_facts = h.ok(&op, "kg_facts", json!({ "predicate": "routes_to" })).await;
    let route_rows = route_facts["facts"].as_array().unwrap();
    assert_eq!(route_rows.len(), 1, "expected Microservice Relay -> Service TargetSvc: {route_facts}");
    let r_subj = h.ok(&op, "kg_entity_get", json!({ "id": route_rows[0]["subject_id"] })).await;
    let r_obj = h.ok(&op, "kg_entity_get", json!({ "id": route_rows[0]["object_id"] })).await;
    assert_eq!(r_subj["entity"]["class"], "Microservice", "{r_subj}");
    assert_eq!(r_subj["entity"]["label"], "Relay", "{r_subj}");
    assert_eq!(r_obj["entity"]["class"], "Service", "{r_obj}");
    assert_eq!(r_obj["entity"]["label"], "TargetSvc", "{r_obj}");
}
