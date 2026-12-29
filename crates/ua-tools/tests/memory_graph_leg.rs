//! Memory §5 graph leg (`docs/memory.md` §5, task #3147 Slice 1):
//! - expands up to 5 content-leg seeds over live `memory_links` (accepted,
//!   unretired, both directions) and live `memory_entities` (skipping hubs
//!   carrying > 25 eligible notes);
//! - eligibility runs BEFORE every limit (df, hub cutoff, fanout, scan budget),
//!   so hidden notes in other orgs or private scopes never shift visible scores,
//!   counts, or order;
//! - content-leg hits receive no graph rank; graph-only discoveries join RRF at
//!   lower weight and report `retrieval.graph.status == "queried"`.
//!
//! Every call goes through `builtin_registry().call(..)`. Every value is fake.

use rusqlite::params;
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_store::memory_graph::{GRAPH_FANOUT, GRAPH_HUB_CUTOFF};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b-graph-leg";
const AGENT_A: &str = "builder-graph-1";
const AGENT_ORG_B: &str = "builder-graph-b1";
const HUMAN: &str = "operator";

fn human() -> Caller {
    Caller {
        label: HUMAN.into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: Some("operator-s".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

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

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl H {
    fn new(clock: &str) -> Self {
        Self::with(clock, |_| {})
    }

    fn with(clock: &str, tweak: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.embed_model = "graph-leg-lexical-only-model".into();
        cfg.clock = ua_core::time::Clock::fixed(clock).unwrap();
        cfg.human_identities = vec![HUMAN.into()];
        tweak(&mut cfg);
        let hub = Hub::in_memory(cfg).unwrap();
        ua_tools::people::bootstrap(&hub).unwrap();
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
        Self { hub, reg: builtin_registry(), _dir: dir }
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        self.reg
            .call(&self.hub, who, tool, args.clone())
            .await
            .unwrap_or_else(|e| panic!("{tool}({args}) as {}: {e:?}", who.label))
    }

    async fn save(&self, who: &Caller, args: Value) -> String {
        self.ok(who, "memory_save", args).await["id"].as_str().unwrap().to_string()
    }
}

fn strip_access(mut v: Value) -> Value {
    if let Some(arr) = v["results"].as_array_mut() {
        for r in arr {
            if let Some(obj) = r.as_object_mut() {
                obj.remove("access_count");
                obj.remove("last_accessed");
            }
            if let Some(expl) = r["explanation"].as_object_mut() {
                expl.remove("access");
            }
        }
    }
    v
}

#[tokio::test]
async fn graph_leg_surfaces_link_and_entity_neighbors_without_reranking_content_hits() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);

    // Link target: carries NONE of the query terms ("quartz deployment").
    let link_nb = h
        .save(&a, json!({ "title": "Rollback steps", "content": "Drain ingress before restarting workers." }))
        .await;
    // Entity neighbor: carries NONE of the query terms, shares `#901` (`task:901`).
    let entity_nb =
        h.save(&a, json!({ "title": "Migration note", "content": "Check schema checksums on #901." })).await;
    // Seed note: matches query, links to `link_nb` via `memory:<id>` evidence, and mentions `#901`.
    let seed = h
        .save(
            &a,
            json!({
                "title": "Quartz deployment checklist",
                "content": "Quartz deployment procedure for #901.",
                "evidence": [format!("memory:{link_nb}")]
            }),
        )
        .await;
    // Second content hit: matches query AND shares `#901`; must NOT receive a graph rank.
    let content_hit = h
        .save(
            &a,
            json!({
                "title": "Quartz overview",
                "content": "Quartz deployment notes for #901."
            }),
        )
        .await;

    let res = h.ok(&a, "memory_search", json!({ "query": "quartz deployment", "limit": 10 })).await;
    assert_eq!(res["retrieval"]["graph"]["status"], "queried");
    assert_eq!(res["retrieval"]["graph"]["seed_count"], 2);
    assert_eq!(res["retrieval"]["graph"]["matched_count"], 2);

    let items = res["results"].as_array().unwrap();
    let ids: Vec<&str> = items.iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&seed.as_str()));
    assert!(ids.contains(&content_hit.as_str()));
    assert!(ids.contains(&link_nb.as_str()), "link neighbor must be surfaced: {ids:?}");
    assert!(ids.contains(&entity_nb.as_str()), "shared-entity neighbor must be surfaced: {ids:?}");

    // Content hits lead and get no graph score or graph rank.
    for cid in [&seed, &content_hit] {
        let item = items.iter().find(|v| v["id"] == cid.as_str()).unwrap();
        assert!(item["explanation"]["graph"].is_null(), "content hit must not get graph score: {item}");
        assert!(item["explanation"]["ranks"]["graph"].is_null());
    }
    // Graph-only hits carry numeric graph score, graph_via, graph rank, and "graph" in why.
    for gid in [&link_nb, &entity_nb] {
        let item = items.iter().find(|v| v["id"] == gid.as_str()).unwrap();
        assert!(item["explanation"]["graph"].as_f64().unwrap_or(0.0) > 0.0, "{item}");
        assert!(item["explanation"]["ranks"]["graph"].as_u64().is_some(), "{item}");
        assert!(item["explanation"]["graph_via"].as_array().is_some_and(|v| !v.is_empty()), "{item}");
        assert!(item["explanation"]["why"].as_array().unwrap().iter().any(|v| v == "graph"), "{item}");
    }
}

#[tokio::test]
async fn proposed_contradictions_and_deleted_or_superseded_notes_are_never_walked() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);

    let seed =
        h.save(&a, json!({ "title": "Cobalt router", "content": "Cobalt routing details for #902." })).await;
    let proposed_nb =
        h.save(&a, json!({ "title": "Unrelated draft", "content": "Draft without query words." })).await;
    let deleted_nb =
        h.save(&a, json!({ "title": "Old #902 note", "content": "Deleted note on #902." })).await;
    h.ok(&a, "memory_delete", json!({ "id": deleted_nb })).await;

    // Insert a proposed contradiction link (`proposed = 1`) in `memory_links`.
    h.hub
        .db()
        .write({
            let seed = seed.clone();
            let proposed_nb = proposed_nb.clone();
            move |tx| {
                tx.execute(
                    "INSERT INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, proposed, actor, created_at)
                     VALUES ('default', ?1, ?2, 'contradicts', 'consolidator', 1, 'consolidator', '2026-06-01T11:00:00+00:00')",
                    params![seed, proposed_nb],
                )?;
                Ok(())
            }
        })
        .unwrap();

    let res = h.ok(&a, "memory_search", json!({ "query": "cobalt router", "limit": 10 })).await;
    let ids: Vec<&str> =
        res["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![seed.as_str()]);
    assert_eq!(res["retrieval"]["graph"]["matched_count"], 0);
}

#[tokio::test]
async fn hub_cutoff_and_scan_budget_count_eligible_notes_only_preserving_differential_isolation() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);
    let b = human();
    let org_b_agent = agent(AGENT_ORG_B, ORG_B);

    let seed =
        h.save(&a, json!({ "title": "Zephyr protocol", "content": "Zephyr handshake for #777." })).await;
    let neighbor =
        h.save(&a, json!({ "title": "Handshake retry", "content": "Backoff schedule for #777." })).await;

    let baseline = h.ok(&a, "memory_search", json!({ "query": "zephyr protocol", "limit": 10 })).await;
    assert_eq!(baseline["retrieval"]["graph"]["matched_count"], 1);
    assert!(
        baseline["results"].as_array().unwrap().iter().any(|v| v["id"] == neighbor.as_str()),
        "visible neighbor must be found before hidden noise"
    );

    // Insert > GRAPH_HUB_CUTOFF (30) hidden private notes owned by `b` in `default`,
    // plus 30 hidden notes in `ORG_B`, all sharing `#777` (and private notes linking
    // directly to `seed` via evidence). None are visible to `a`.
    for i in 0..30 {
        h.save(
            &b,
            json!({
                "title": format!("Private b note {i}"),
                "content": format!("Private body {i} on #777."),
                "visibility": "private",
                "evidence": [format!("memory:{seed}")]
            }),
        )
        .await;
        h.save(
            &org_b_agent,
            json!({
                "title": format!("Org B note {i}"),
                "content": format!("Other org body {i} on #777."),
                "visibility": "org"
            }),
        )
        .await;
    }

    let after_hidden = h.ok(&a, "memory_search", json!({ "query": "zephyr protocol", "limit": 10 })).await;
    assert_eq!(
        strip_access(baseline),
        strip_access(after_hidden),
        "hidden private and cross-org notes must not trip hub cutoff, alter df, or change visible output"
    );

    // Now verify that > GRAPH_HUB_CUTOFF (26) VISIBLE notes sharing `#888` DO trip the hub cutoff.
    let hub_seed =
        h.save(&a, json!({ "title": "Amber signal", "content": "Amber signal root for #888." })).await;
    for i in 0..=GRAPH_HUB_CUTOFF {
        h.save(&a, json!({ "title": format!("Hub member {i}"), "content": format!("Member {i} on #888.") }))
            .await;
    }
    let hub_res = h.ok(&a, "memory_search", json!({ "query": "amber signal", "limit": 50 })).await;
    let hub_ids: Vec<&str> =
        hub_res["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(hub_ids, vec![hub_seed.as_str()], "hub entity (>25 eligible notes) must not be walked");
    assert_eq!(hub_res["retrieval"]["graph"]["matched_count"], 0);
}

#[tokio::test]
async fn graph_leg_enforces_per_seed_fanout_cap() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);

    let seed = h.save(&a, json!({ "title": "Opal anchor", "content": "Opal anchor note." })).await;
    for i in 0..18 {
        h.save(
            &a,
            json!({
                "title": format!("Linked child {i}"),
                "content": format!("Follow-up detail {i} with unrelated vocabulary."),
                "evidence": [format!("memory:{seed}")]
            }),
        )
        .await;
    }

    let res = h.ok(&a, "memory_search", json!({ "query": "opal anchor", "limit": 50 })).await;
    assert_eq!(res["retrieval"]["graph"]["status"], "queried");
    assert_eq!(res["retrieval"]["graph"]["seed_count"], 1);
    assert_eq!(
        res["retrieval"]["graph"]["matched_count"], GRAPH_FANOUT as u64,
        "one seed must cap at GRAPH_FANOUT (10) neighbors"
    );
}

#[tokio::test]
async fn superseded_neighbors_as_of_links_and_mutual_link_dedup() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);

    let seed =
        h.save(&a, json!({ "title": "Beryl cache", "content": "Beryl caching overview for #903." })).await;
    let old_nb =
        h.save(&a, json!({ "title": "Old #903 config", "content": "Legacy cache sizing for #903." })).await;
    let new_nb = h
        .save(
            &a,
            json!({
                "title": "New #903 config",
                "content": "Updated buffer sizing without target terms.",
                "supersedes": old_nb,
                "evidence": [format!("memory:{seed}")]
            }),
        )
        .await;

    // Add a reverse evidence link (`seed -> new_nb`) so seed and new_nb are mutually linked.
    h.hub
        .db()
        .write({
            let seed = seed.clone();
            let new_nb = new_nb.clone();
            move |tx| {
                tx.execute(
                    "INSERT INTO memory_links (org_id, src_id, dst_id, rel, asserted_by, proposed, actor, created_at)
                     VALUES ('default', ?1, ?2, 'evidence', ?1, 0, 'builder-graph-1', '2026-06-01T12:00:00+00:00')",
                    params![seed, new_nb],
                )?;
                Ok(())
            }
        })
        .unwrap();

    // Live search: superseded `old_nb` is excluded; `new_nb` appears once with deduplicated graph_via.
    let live = h.ok(&a, "memory_search", json!({ "query": "beryl cache", "limit": 10 })).await;
    let live_ids: Vec<&str> =
        live["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert!(live_ids.contains(&seed.as_str()));
    assert!(live_ids.contains(&new_nb.as_str()));
    assert!(!live_ids.contains(&old_nb.as_str()), "superseded note must not be walked: {live_ids:?}");
    let new_item = live["results"].as_array().unwrap().iter().find(|v| v["id"] == new_nb.as_str()).unwrap();
    let link_vias: Vec<&Value> = new_item["explanation"]["graph_via"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v.get("rel").is_some())
        .collect();
    assert_eq!(link_vias.len(), 1, "mutual evidence link must deduplicate in graph_via: {link_vias:?}");

    // Empty seeds: retrieval.graph still reports queried with 0/0.
    let empty = h.ok(&a, "memory_search", json!({ "query": "nonexistentxyzzzy", "limit": 10 })).await;
    assert_eq!(
        empty["retrieval"]["graph"],
        json!({ "status": "queried", "seed_count": 0, "matched_count": 0 })
    );
}

// ---------------------------------------------------------------------------
// Slice 2: memory_entity projection + refers_to traversal + leak tests (#3147)
// ---------------------------------------------------------------------------

fn seed_org_b_agent(hub: &Hub) -> String {
    let agent_id = ua_store::principals::mint_agent_id().to_string();
    hub.db()
        .write({
            let agent_id = agent_id.clone();
            move |tx| {
                let now = ua_core::time::now();
                tx.execute(
                    "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                     VALUES (?1, ?2, ?3, ?3, ?4)",
                    params![ORG_B, AGENT_ORG_B, now, agent_id],
                )?;
                Ok(())
            }
        })
        .unwrap();
    agent_id
}

#[tokio::test]
async fn refers_to_bridges_cross_alias_mentions_in_both_orders_and_is_idempotent() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);

    // Order A (entity-first): create entity, then save notes using distinct mention keys.
    let repo_ent = h
        .ok(
            &a,
            "kg_entity_upsert",
            json!({
                "class": "Repository",
                "label": "ua-rust",
                "aliases": ["unified-agent-rust"],
                "keys": ["https://github.com/example/ua-rust"]
            }),
        )
        .await;
    let repo_ext = repo_ent["entity"]["external_id"].as_str().unwrap().to_string();

    let seed_a = h
        .save(
            &a,
            json!({
                "title": "Quartz telemetry guide",
                "content": "Quartz telemetry pipeline for [[ua-rust]]."
            }),
        )
        .await;
    let peer_a = h
        .save(
            &a,
            json!({
                "title": "Release checklist",
                "content": "Verify reproducible checksums for project:unified-agent-rust."
            }),
        )
        .await;

    // Projected `memory_entity` nodes are visible via `graph_node_get` and linked by `refers_to`.
    let m_wiki = h
        .ok(&a, "graph_node_get", json!({ "kind": "memory_entity", "external_id": "wikilink:ua-rust" }))
        .await;
    assert_eq!(m_wiki["node"]["kind"], "memory_entity");
    let m_proj = h
        .ok(
            &a,
            "graph_node_get",
            json!({ "kind": "memory_entity", "external_id": "project:unified-agent-rust" }),
        )
        .await;
    assert_eq!(m_proj["node"]["kind"], "memory_entity");

    let nbs = h
        .ok(
            &a,
            "graph_neighbors",
            json!({
                "kind": "memory_entity",
                "external_id": "wikilink:ua-rust",
                "direction": "out",
                "edge_kinds": ["refers_to"],
                "node_kinds": ["entity"]
            }),
        )
        .await;
    let nb_arr = nbs["neighbors"].as_array().unwrap();
    assert_eq!(nb_arr.len(), 1, "expected one refers_to target: {nbs}");
    assert_eq!(nb_arr[0]["node"]["external_id"], repo_ext.as_str());

    // `memory_search` follows `refers_to` to bridge `[[ua-rust]]` -> `project:unified-agent-rust`.
    let res_a = h.ok(&a, "memory_search", json!({ "query": "quartz telemetry", "limit": 10 })).await;
    assert_eq!(res_a["retrieval"]["graph"]["status"], "queried");
    assert_eq!(res_a["retrieval"]["graph"]["matched_count"], 1);
    let peer_item = res_a["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == peer_a.as_str())
        .expect("cross-alias neighbor must be surfaced via refers_to");
    let via = peer_item["explanation"]["graph_via"].as_array().unwrap();
    assert!(
        via.iter().any(|v| {
            v["seed"] == seed_a.as_str()
                && v["refers_to"] == repo_ext.as_str()
                && v["via"] == "wikilink:ua-rust"
                && v["matched"] == "project:unified-agent-rust"
        }),
        "expected ResolvedEntity provenance in graph_via: {via:?}"
    );

    // Order B (note-first): save notes first (unresolved), then upsert entity -> auto-links.
    let seed_b = h
        .save(
            &a,
            json!({
                "title": "Cobalt ledger design",
                "content": "Cobalt ledger invariants for [[billing-core]]."
            }),
        )
        .await;
    let peer_b = h
        .save(
            &a,
            json!({
                "title": "Failover runbook",
                "content": "Drain queues before promoting project:payments-engine."
            }),
        )
        .await;

    let before_ent = h.ok(&a, "memory_search", json!({ "query": "cobalt ledger", "limit": 10 })).await;
    let before_ids: Vec<&str> =
        before_ent["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(before_ids, vec![seed_b.as_str()], "unresolved distinct keys must not bridge yet");

    let svc_ent = h
        .ok(
            &a,
            "kg_entity_upsert",
            json!({
                "class": "Service",
                "label": "billing-core",
                "aliases": ["payments-engine"]
            }),
        )
        .await;
    let svc_ext = svc_ent["entity"]["external_id"].as_str().unwrap().to_string();

    let after_ent = h.ok(&a, "memory_search", json!({ "query": "cobalt ledger", "limit": 10 })).await;
    let after_ids: Vec<&str> =
        after_ent["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert!(after_ids.contains(&peer_b.as_str()), "entity upsert must reconcile refers_to: {after_ids:?}");
    let b_item =
        after_ent["results"].as_array().unwrap().iter().find(|v| v["id"] == peer_b.as_str()).unwrap();
    assert!(
        b_item["explanation"]["graph_via"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["refers_to"] == svc_ext.as_str()),
        "{b_item}"
    );

    // Re-running batch org projection is strictly idempotent (0 new nodes/edges/retractions).
    let report = h
        .hub
        .db()
        .write(|tx| {
            ua_graph::projection::project_org_mentions(
                tx,
                DEFAULT_ORG,
                "2026-06-01T12:00:00+00:00",
                ua_graph::projection::DEFAULT_ORG_PROJECTION_LIMIT,
                0,
                0,
                0,
            )
        })
        .unwrap();
    assert_eq!(report.nodes_created, 0, "{report:?}");
    assert_eq!(report.edges_created, 0, "{report:?}");
    assert_eq!(report.edges_retracted, 0, "{report:?}");
    assert!(report.resolved >= 4, "{report:?}");

    // Generic `graph_edge_assert` must refuse `refers_to` (domain-owned).
    let generic_err = h
        .reg
        .call(
            &h.hub,
            &a,
            "graph_edge_assert",
            json!({
                "src_id": m_wiki["node"]["id"],
                "dst_id": repo_ent["entity"]["id"],
                "kind": "refers_to"
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(generic_err.reason_code(), Some("domain_owned_edge"));
}

#[tokio::test]
async fn merged_entity_survivor_bridges_refers_to_and_ambiguity_retracts_auto_edge() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);

    // Create two separate entities and link two different mention keys to them.
    let e1 = h
        .ok(
            &a,
            "kg_entity_upsert",
            json!({ "class": "Service", "label": "star-legacy", "keys": ["svc:star-1"] }),
        )
        .await;
    let e2 = h
        .ok(
            &a,
            "kg_entity_upsert",
            json!({ "class": "Service", "label": "nebula-hub", "keys": ["svc:nebula-2"] }),
        )
        .await;
    let e1_id = e1["entity"]["id"].as_str().unwrap().to_string();
    let e2_id = e2["entity"]["id"].as_str().unwrap().to_string();
    let e2_ext = e2["entity"]["external_id"].as_str().unwrap().to_string();

    let seed = h
        .save(
            &a,
            json!({ "title": "Orion migration", "content": "Orion migration plan for [[star-legacy]]." }),
        )
        .await;
    let peer = h
        .save(
            &a,
            json!({ "title": "Traffic shift", "content": "Shift ingress gradually to project:nebula-hub." }),
        )
        .await;

    // Before merge: distinct entities -> no bridge.
    let before = h.ok(&a, "memory_search", json!({ "query": "orion migration", "limit": 10 })).await;
    let before_ids: Vec<&str> =
        before["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(before_ids, vec![seed.as_str()]);

    // Mark e1 as merged into survivor e2. Even before re-running projection,
    // `memory_graph` follows `merged_into` to the canonical visible survivor e2.
    h.hub
        .db()
        .write({
            let e1_id = e1_id.clone();
            let e2_id = e2_id.clone();
            move |tx| {
                tx.execute(
                    "UPDATE graph_nodes SET merged_into = ?1 WHERE org_id = 'default' AND id = ?2",
                    params![e2_id, e1_id],
                )?;
                Ok(())
            }
        })
        .unwrap();

    let after_merge = h.ok(&a, "memory_search", json!({ "query": "orion migration", "limit": 10 })).await;
    let peer_item = after_merge["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == peer.as_str())
        .expect("merged entity must bridge to survivor's peer mentions");
    assert!(
        peer_item["explanation"]["graph_via"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["refers_to"] == e2_ext.as_str()),
        "provenance must cite canonical survivor external_id: {peer_item}"
    );

    // Ambiguity retraction: unique name links, then a second entity with the same name
    // makes the alias ambiguous and retracts the auto-projected `refers_to` edge.
    let f1 = h
        .ok(
            &a,
            "kg_entity_upsert",
            json!({ "class": "Project", "label": "falcon", "aliases": ["raptor-ops"], "keys": ["proj:falcon-1"] }),
        )
        .await;
    assert_eq!(f1["tier"], "created");
    let f_seed = h
        .save(&a, json!({ "title": "Kestrel telemetry", "content": "Kestrel telemetry for [[falcon]]." }))
        .await;
    let f_peer = h
        .save(&a, json!({ "title": "Ops runbook", "content": "Rotation guide for project:raptor-ops." }))
        .await;

    let linked = h.ok(&a, "memory_search", json!({ "query": "kestrel telemetry", "limit": 10 })).await;
    assert!(
        linked["results"].as_array().unwrap().iter().any(|v| v["id"] == f_peer.as_str()),
        "unique alias must bridge before ambiguity"
    );

    // Create a second Project also labeled "falcon" (different key -> new entity).
    let f2 = h
        .ok(
            &a,
            "kg_entity_upsert",
            json!({ "class": "Project", "label": "falcon", "keys": ["proj:falcon-2"] }),
        )
        .await;
    assert_eq!(f2["tier"], "created");

    let ambiguous = h.ok(&a, "memory_search", json!({ "query": "kestrel telemetry", "limit": 10 })).await;
    let amb_ids: Vec<&str> =
        ambiguous["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(amb_ids, vec![f_seed.as_str()], "ambiguous alias must retract auto refers_to edge");
}

#[tokio::test]
async fn as_of_respects_historical_refers_to_validity_windows() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);

    let ent = h
        .ok(
            &a,
            "kg_entity_upsert",
            json!({ "class": "Service", "label": "aphelion-v2", "keys": ["svc:aphelion"] }),
        )
        .await;
    let ent_id = ent["entity"]["id"].as_str().unwrap().to_string();

    let seed = h
        .save(
            &a,
            json!({
                "title": "Helios benchmark",
                "content": "Helios throughput numbers for [[solaris-old]].",
                "valid_from": "2026-03-10T00:00:00+00:00"
            }),
        )
        .await;
    let peer = h
        .save(
            &a,
            json!({
                "title": "Latency budget",
                "content": "Target p99 latency for project:aphelion-v2.",
                "valid_from": "2026-03-10T00:00:00+00:00"
            }),
        )
        .await;

    // Backdate note created_at + wire historical refers_to windows:
    // - wikilink:solaris-old -> ent valid [2026-03-01, 2026-04-01) (closed!)
    // - project:aphelion-v2 -> ent valid [2026-03-01, NULL) (live)
    h.hub
        .db()
        .write({
            let seed = seed.clone();
            let peer = peer.clone();
            let ent_id = ent_id.clone();
            move |tx| {
                tx.execute(
                    "UPDATE memory SET created_at = '2026-03-10T00:00:00+00:00' WHERE id IN (?1, ?2)",
                    params![seed, peer],
                )?;
                let m_old: String = tx.query_row(
                    "SELECT id FROM graph_nodes WHERE org_id = 'default' AND kind = 'memory_entity' AND external_id = 'wikilink:solaris-old'",
                    [],
                    |r| r.get(0),
                )?;
                let m_new: String = tx.query_row(
                    "SELECT id FROM graph_nodes WHERE org_id = 'default' AND kind = 'memory_entity' AND external_id = 'project:aphelion-v2'",
                    [],
                    |r| r.get(0),
                )?;
                // Close auto edge on m_new and re-seed with historical import valid_from.
                tx.execute(
                    "UPDATE graph_edges SET valid_to = valid_from WHERE org_id = 'default' AND src_id = ?1 AND kind = 'refers_to' AND valid_to IS NULL",
                    params![m_new],
                )?;
                tx.execute(
                    "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, weight,
                        asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, valid_to, meta_json)
                     VALUES (?1, 'default', ?2, ?3, 'refers_to', 'hist', 'active', 1.0,
                        'system', 'system', '2026-06-01T12:00:00+00:00', 'import', 'import:hist',
                        '2026-03-01T00:00:00+00:00', '2026-04-01T00:00:00+00:00', '{}')",
                    params![ulid::Ulid::generate().to_string(), m_old, ent_id],
                )?;
                tx.execute(
                    "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, weight,
                        asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, valid_to, meta_json)
                     VALUES (?1, 'default', ?2, ?3, 'refers_to', 'hist', 'active', 1.0,
                        'system', 'system', '2026-06-01T12:00:00+00:00', 'import', 'import:hist',
                        '2026-03-01T00:00:00+00:00', NULL, '{}')",
                    params![ulid::Ulid::generate().to_string(), m_new, ent_id],
                )?;
                Ok(())
            }
        })
        .unwrap();

    // Live search: closed edge does not bridge.
    let live = h.ok(&a, "memory_search", json!({ "query": "helios benchmark", "limit": 10 })).await;
    let live_ids: Vec<&str> =
        live["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(live_ids, vec![seed.as_str()], "closed refers_to must not bridge live search");

    // Historical search inside [2026-03-01, 2026-04-01): DOES bridge!
    let past = h
        .ok(
            &a,
            "memory_search",
            json!({ "query": "helios benchmark", "as_of": "2026-03-15T00:00:00+00:00", "limit": 10 }),
        )
        .await;
    let past_ids: Vec<&str> =
        past["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert!(past_ids.contains(&peer.as_str()), "as_of inside validity window must bridge: {past_ids:?}");

    // Historical search after valid_to (2026-04-15): does NOT bridge.
    let after = h
        .ok(
            &a,
            "memory_search",
            json!({ "query": "helios benchmark", "as_of": "2026-04-15T00:00:00+00:00", "limit": 10 }),
        )
        .await;
    let after_ids: Vec<&str> =
        after["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(after_ids, vec![seed.as_str()], "as_of after valid_to must not bridge");
}

#[tokio::test]
async fn leak_tests_private_notes_private_entities_cross_org_and_hub_cutoff_isolation() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);
    let b = human();

    // 1. Private-note mention keys must NEVER be projected as org-visible `memory_entity` nodes.
    h.save(
        &b,
        json!({
            "title": "Private strategy",
            "content": "Confidential plan for [[ultra-secret-codename]] and project:hidden-merger.",
            "visibility": "private"
        }),
    )
    .await;
    h.hub
        .db()
        .write(|tx| {
            ua_graph::projection::project_org_mentions(
                tx,
                DEFAULT_ORG,
                "2026-06-01T12:00:00+00:00",
                ua_graph::projection::DEFAULT_ORG_PROJECTION_LIMIT,
                0,
                0,
                0,
            )
        })
        .unwrap();
    for ext in ["wikilink:ultra-secret-codename", "project:hidden-merger"] {
        let err = h
            .reg
            .call(&h.hub, &a, "graph_node_get", json!({ "kind": "memory_entity", "external_id": ext }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "not_found", "private mention {ext} leaked into graph_nodes: {err:?}");
    }

    // 2. Private entity with `refers_to` edges must NEVER bridge notes for another caller.
    let _seed_priv = h
        .save(
            &a,
            json!({
                "title": "Topaz compliance audit",
                "content": "Topaz compliance notes for [[alpha-code]]."
            }),
        )
        .await;
    let _peer_priv = h
        .save(
            &a,
            json!({
                "title": "Unrelated deployment",
                "content": "Canary rollout steps for project:beta-code."
            }),
        )
        .await;

    let baseline_priv = h.ok(&a, "memory_search", json!({ "query": "topaz compliance", "limit": 10 })).await;
    assert_eq!(baseline_priv["retrieval"]["graph"]["matched_count"], 0);

    let priv_ent = h
        .ok(
            &b,
            "kg_entity_upsert",
            json!({
                "class": "Project",
                "label": "alpha-code",
                "aliases": ["beta-code"],
                "visibility": "private"
            }),
        )
        .await;
    let priv_ent_id = priv_ent["entity"]["id"].as_str().unwrap().to_string();

    // Even if `refers_to` edges are explicitly wired to `b`'s private entity, `a` must see ZERO bridge.
    h.hub
        .db()
        .write({
            let priv_ent_id = priv_ent_id.clone();
            move |tx| {
                for ext in ["wikilink:alpha-code", "project:beta-code"] {
                    let mid: String = tx.query_row(
                        "SELECT id FROM graph_nodes WHERE org_id = 'default' AND kind = 'memory_entity' AND external_id = ?1",
                        params![ext],
                        |r| r.get(0),
                    )?;
                    tx.execute(
                        "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, assertion_scope, state, weight,
                            asserted_by, asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, valid_to, meta_json)
                         VALUES (?1, 'default', ?2, ?3, 'refers_to', 'priv-test', 'active', 1.0,
                            'operator', 'person', '2026-06-01T12:00:00+00:00', 'tool', 'tool:test',
                            '2026-06-01T12:00:00+00:00', NULL, '{}')",
                        params![ulid::Ulid::generate().to_string(), mid, priv_ent_id],
                    )?;
                }
                Ok(())
            }
        })
        .unwrap();

    let after_priv = h.ok(&a, "memory_search", json!({ "query": "topaz compliance", "limit": 10 })).await;
    assert_eq!(
        strip_access(baseline_priv),
        strip_access(after_priv),
        "private entity refers_to must never bridge notes or change visible output for another caller"
    );

    // 3. Cross-org isolation + ORG-EVENT-DEFAULT on projected nodes/edges in ORG_B.
    let org_b_id = seed_org_b_agent(&h.hub);
    let org_b_caller = Caller {
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(org_b_id),
        ..agent(AGENT_ORG_B, ORG_B)
    };
    h.ok(
        &org_b_caller,
        "kg_entity_upsert",
        json!({
            "class": "Repository",
            "label": "orgb-secret-repo",
            "aliases": ["orgb-secret-alias"]
        }),
    )
    .await;
    let _org_b_seed = h
        .save(
            &org_b_caller,
            json!({
                "title": "Org B crimson pipeline",
                "content": "Crimson build details for [[orgb-secret-repo]].",
                "visibility": "org"
            }),
        )
        .await;
    let org_b_peer = h
        .save(
            &org_b_caller,
            json!({
                "title": "Org B artifact policy",
                "content": "Signing steps for project:orgb-secret-alias.",
                "visibility": "org"
            }),
        )
        .await;

    // ORG_B bridges its own notes via refers_to.
    let org_b_res =
        h.ok(&org_b_caller, "memory_search", json!({ "query": "crimson build", "limit": 10 })).await;
    assert!(
        org_b_res["results"].as_array().unwrap().iter().any(|v| v["id"] == org_b_peer.as_str()),
        "ORG_B must bridge its own cross-alias mentions: {org_b_res}"
    );

    // Default org caller sees nothing from ORG_B and zero ORG_B text reaches default event_log.
    let default_cross = h.ok(&a, "memory_search", json!({ "query": "crimson build", "limit": 10 })).await;
    assert!(default_cross["results"].as_array().unwrap().is_empty());
    let leaked_events: i64 = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log \
                 WHERE payload LIKE '%orgb-secret-repo%' OR payload LIKE '%orgb-secret-alias%'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(leaked_events, 0, "ORG-EVENT-DEFAULT must keep ORG_B mention strings out of event_log");

    // 4. Hub cutoff over a resolved entity counts ELIGIBLE notes only (differential isolation).
    h.ok(
        &a,
        "kg_entity_upsert",
        json!({
            "class": "Service",
            "label": "garnet",
            "aliases": ["rubycube-core"]
        }),
    )
    .await;
    let garnet_seed = h
        .save(
            &a,
            json!({
                "title": "Sapphire routing table",
                "content": "Sapphire routing rules for [[garnet]]."
            }),
        )
        .await;
    let garnet_peer = h
        .save(
            &a,
            json!({
                "title": "Retry schedule",
                "content": "Exponential backoff for project:rubycube-core."
            }),
        )
        .await;

    let garnet_baseline =
        h.ok(&a, "memory_search", json!({ "query": "sapphire routing", "limit": 10 })).await;
    assert_eq!(garnet_baseline["retrieval"]["graph"]["matched_count"], 1);
    assert!(
        garnet_baseline["results"].as_array().unwrap().iter().any(|v| v["id"] == garnet_peer.as_str()),
        "garnet peer must be found via refers_to before hidden noise"
    );

    // Add 30 private notes (owned by `b`) and 30 ORG_B notes mentioning `project:rubycube-core` / `[[garnet]]`.
    for i in 0..30 {
        h.save(
            &b,
            json!({
                "title": format!("Hidden private {i}"),
                "content": format!("Private note {i} on project:rubycube-core and [[garnet]]."),
                "visibility": "private"
            }),
        )
        .await;
        h.save(
            &org_b_caller,
            json!({
                "title": format!("Hidden orgb {i}"),
                "content": format!("Org B note {i} on project:rubycube-core."),
                "visibility": "org"
            }),
        )
        .await;
    }

    let garnet_after_hidden =
        h.ok(&a, "memory_search", json!({ "query": "sapphire routing", "limit": 10 })).await;
    assert_eq!(
        strip_access(garnet_baseline),
        strip_access(garnet_after_hidden),
        "hidden notes on resolved entity aliases must never trip hub cutoff or shift visible scores"
    );

    // Now add > GRAPH_HUB_CUTOFF visible org notes mentioning `project:rubycube-core` -> hub cutoff trips!
    for i in 0..=GRAPH_HUB_CUTOFF {
        h.save(
            &a,
            json!({
                "title": format!("Visible member {i}"),
                "content": format!("Visible member {i} for project:rubycube-core.")
            }),
        )
        .await;
    }
    let garnet_hub = h.ok(&a, "memory_search", json!({ "query": "sapphire routing", "limit": 50 })).await;
    let garnet_hub_ids: Vec<&str> =
        garnet_hub["results"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(
        garnet_hub_ids,
        vec![garnet_seed.as_str()],
        "resolved entity with >25 eligible notes across aliases must trip hub cutoff"
    );
    assert_eq!(garnet_hub["retrieval"]["graph"]["matched_count"], 0);
}

#[tokio::test]
async fn mention_projection_retracts_and_archives_unbacked_keys_on_narrow_edit_delete_supersede_and_expiry() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);
    let b = human();

    let count_live_auto_refers_to = |hub: &ua_tools::Hub, ext_id: &str| -> (Option<String>, i64, i64) {
        hub.db()
            .read(|c| {
                let (node_id, archived_at): (String, Option<String>) = c.query_row(
                    "SELECT id, archived_at FROM graph_nodes \
                     WHERE org_id = 'default' AND kind = 'memory_entity' AND external_id = ?1",
                    params![ext_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let live_edges: i64 = c.query_row(
                    "SELECT COUNT(*) FROM graph_edges \
                     WHERE org_id = 'default' AND src_id = ?1 AND kind = 'refers_to' \
                       AND assertion_scope = ?2 AND valid_to IS NULL",
                    params![node_id, ua_graph::projection::AUTO_PROJECTION_SCOPE],
                    |r| r.get(0),
                )?;
                let closed_edges: i64 = c.query_row(
                    "SELECT COUNT(*) FROM graph_edges \
                     WHERE org_id = 'default' AND src_id = ?1 AND kind = 'refers_to' \
                       AND assertion_scope = ?2 AND valid_to IS NOT NULL",
                    params![node_id, ua_graph::projection::AUTO_PROJECTION_SCOPE],
                    |r| r.get(0),
                )?;
                Ok((archived_at, live_edges, closed_edges))
            })
            .unwrap()
    };

    // Canonical entity with aliases for each lifecycle case.
    h.ok(
        &b,
        "kg_entity_upsert",
        json!({
            "class": "Project",
            "label": "secret-codename",
            "aliases": [
                "public-bridge-peer",
                "removable-mention",
                "kept-mention",
                "superseded-codename",
                "deleted-codename",
                "shared-codename",
                "expiring-codename"
            ]
        }),
    )
    .await;

    // Peer org note for bridge checks.
    let _peer = h
        .save(
            &b,
            json!({
                "title": "Public bridge peer",
                "content": "Deployment checklist for project:public-bridge-peer.",
                "visibility": "org"
            }),
        )
        .await;

    // (a) Org note with [[secret-codename]] updated to visibility = "private".
    let narrow_note = h
        .save(
            &b,
            json!({
                "title": "Quartz milestone",
                "content": "Quartz milestone targets [[secret-codename]].",
                "visibility": "org"
            }),
        )
        .await;
    // Live before narrowing, and `a` can inspect & bridge via `secret-codename`.
    let node_before = h
        .ok(
            &a,
            "graph_node_get",
            json!({ "kind": "memory_entity", "external_id": "wikilink:secret-codename" }),
        )
        .await;
    assert_eq!(node_before["node"]["external_id"], "wikilink:secret-codename");
    let (arch_before, live_before, _) = count_live_auto_refers_to(&h.hub, "wikilink:secret-codename");
    assert!(arch_before.is_none());
    assert_eq!(live_before, 1);

    h.ok(
        &b,
        "memory_save",
        json!({
            "id": narrow_note,
            "content": "Quartz milestone targets [[secret-codename]].",
            "visibility": "private"
        }),
    )
    .await;

    let err_after_narrow = h
        .reg
        .call(
            &h.hub,
            &a,
            "graph_node_get",
            json!({ "kind": "memory_entity", "external_id": "wikilink:secret-codename" }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_after_narrow.code(), "not_found", "narrowed note key must be archived");
    let (arch_after, live_after, closed_after) =
        count_live_auto_refers_to(&h.hub, "wikilink:secret-codename");
    assert!(arch_after.is_some(), "memory_entity row must be archived, not deleted");
    assert_eq!(live_after, 0, "auto refers_to edge must be retracted");
    assert_eq!(closed_after, 1, "retracted edge history must be preserved");
    let search_a = h.ok(&a, "memory_search", json!({ "query": "quartz milestone", "limit": 10 })).await;
    assert!(search_a["results"].as_array().unwrap().is_empty());

    // (b) Mention removed from an org note while the note stays org-visible.
    let edit_note = h
        .save(
            &b,
            json!({
                "title": "Edited org note",
                "content": "References [[removable-mention]] and [[kept-mention]].",
                "visibility": "org"
            }),
        )
        .await;
    assert_eq!(count_live_auto_refers_to(&h.hub, "wikilink:removable-mention").1, 1);
    assert_eq!(count_live_auto_refers_to(&h.hub, "wikilink:kept-mention").1, 1);

    h.ok(
        &b,
        "memory_save",
        json!({
            "id": edit_note,
            "content": "Now references only [[kept-mention]].",
            "visibility": "org"
        }),
    )
    .await;
    let err_removed = h
        .reg
        .call(
            &h.hub,
            &a,
            "graph_node_get",
            json!({ "kind": "memory_entity", "external_id": "wikilink:removable-mention" }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_removed.code(), "not_found");
    let (arch_rem, live_rem, closed_rem) = count_live_auto_refers_to(&h.hub, "wikilink:removable-mention");
    assert!(arch_rem.is_some());
    assert_eq!(live_rem, 0);
    assert_eq!(closed_rem, 1);
    let (arch_kept, live_kept, _) = count_live_auto_refers_to(&h.hub, "wikilink:kept-mention");
    assert!(arch_kept.is_none());
    assert_eq!(live_kept, 1);

    // (c1) Note superseded via `supersedes`.
    let old_note = h
        .save(
            &b,
            json!({
                "title": "Old design",
                "content": "Design for [[superseded-codename]].",
                "visibility": "org"
            }),
        )
        .await;
    assert_eq!(count_live_auto_refers_to(&h.hub, "wikilink:superseded-codename").1, 1);
    let _replacement = h
        .save(
            &b,
            json!({
                "title": "New design",
                "content": "Design moved to [[kept-mention]].",
                "supersedes": old_note,
                "visibility": "org"
            }),
        )
        .await;
    let err_sup = h
        .reg
        .call(
            &h.hub,
            &a,
            "graph_node_get",
            json!({ "kind": "memory_entity", "external_id": "wikilink:superseded-codename" }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_sup.code(), "not_found");
    let (arch_sup, live_sup, closed_sup) = count_live_auto_refers_to(&h.hub, "wikilink:superseded-codename");
    assert!(arch_sup.is_some());
    assert_eq!(live_sup, 0);
    assert_eq!(closed_sup, 1);

    // (c2) Note deleted (tombstone) via `memory_delete`, then restored via `memory_restore`.
    let del_note = h
        .save(
            &b,
            json!({
                "title": "Deletable note",
                "content": "Notes about [[deleted-codename]].",
                "visibility": "org"
            }),
        )
        .await;
    assert_eq!(count_live_auto_refers_to(&h.hub, "wikilink:deleted-codename").1, 1);
    h.ok(&b, "memory_delete", json!({ "id": del_note })).await;
    let err_del = h
        .reg
        .call(
            &h.hub,
            &a,
            "graph_node_get",
            json!({ "kind": "memory_entity", "external_id": "wikilink:deleted-codename" }),
        )
        .await
        .unwrap_err();
    assert_eq!(err_del.code(), "not_found");
    let (arch_del, live_del, closed_del) = count_live_auto_refers_to(&h.hub, "wikilink:deleted-codename");
    assert!(arch_del.is_some());
    assert_eq!(live_del, 0);
    assert_eq!(closed_del, 1);

    // Restoring re-backs the key: memory_entity unarchives and a fresh refers_to edge is asserted!
    h.ok(&b, "memory_restore", json!({ "id": del_note })).await;
    let restored_node = h
        .ok(
            &a,
            "graph_node_get",
            json!({ "kind": "memory_entity", "external_id": "wikilink:deleted-codename" }),
        )
        .await;
    assert_eq!(restored_node["node"]["external_id"], "wikilink:deleted-codename");
    let (arch_res, live_res, closed_res) = count_live_auto_refers_to(&h.hub, "wikilink:deleted-codename");
    assert!(arch_res.is_none());
    assert_eq!(live_res, 1);
    assert_eq!(closed_res, 1, "previous retracted edge remains in history");

    // (d) Two org notes share a key; one goes private -> node and edge stay live.
    let shared_one = h
        .save(
            &b,
            json!({
                "title": "Shared note 1",
                "content": "First note on [[shared-codename]].",
                "visibility": "org"
            }),
        )
        .await;
    let _shared_two = h
        .save(
            &a,
            json!({
                "title": "Shared note 2",
                "content": "Second note on [[shared-codename]].",
                "visibility": "org"
            }),
        )
        .await;
    h.ok(
        &b,
        "memory_save",
        json!({
            "id": shared_one,
            "content": "First note on [[shared-codename]].",
            "visibility": "private"
        }),
    )
    .await;
    let shared_node = h
        .ok(
            &a,
            "graph_node_get",
            json!({ "kind": "memory_entity", "external_id": "wikilink:shared-codename" }),
        )
        .await;
    assert_eq!(shared_node["node"]["external_id"], "wikilink:shared-codename");
    let (arch_sh, live_sh, closed_sh) = count_live_auto_refers_to(&h.hub, "wikilink:shared-codename");
    assert!(arch_sh.is_none());
    assert_eq!(live_sh, 1);
    assert_eq!(closed_sh, 0);

    // (e) Expired org note pruned on batch `project_org_mentions` at a later timestamp.
    let _exp_note = h
        .save(
            &b,
            json!({
                "title": "Expiring note",
                "content": "Short-lived note for [[expiring-codename]].",
                "expires_at": "2026-06-02T00:00:00+00:00",
                "visibility": "org"
            }),
        )
        .await;
    assert_eq!(count_live_auto_refers_to(&h.hub, "wikilink:expiring-codename").1, 1);
    let report = h
        .hub
        .db()
        .write(|tx| {
            ua_graph::projection::project_org_mentions(
                tx,
                DEFAULT_ORG,
                "2026-06-03T00:00:00+00:00",
                ua_graph::projection::DEFAULT_ORG_PROJECTION_LIMIT,
                0,
                0,
                0,
            )
        })
        .unwrap();
    assert!(report.nodes_archived >= 1, "expired key must be archived by batch projection: {report:?}");
    let (arch_exp, live_exp, closed_exp) = count_live_auto_refers_to(&h.hub, "wikilink:expiring-codename");
    assert!(arch_exp.is_some());
    assert_eq!(live_exp, 0);
    assert_eq!(closed_exp, 1);
}

#[tokio::test]
async fn memory_conflict_resolve_supersede_prunes_unbacked_mention_projections() {
    let h = H::new("2026-06-01T12:00:00Z");
    let dev = agent("dev-conflict", DEFAULT_ORG);

    let count_live_auto_refers_to = |hub: &ua_tools::Hub, ext_id: &str| -> (Option<String>, i64, i64) {
        hub.db()
            .read(|c| {
                let (node_id, archived_at): (String, Option<String>) = c.query_row(
                    "SELECT id, archived_at FROM graph_nodes \
                     WHERE org_id = 'default' AND kind = 'memory_entity' AND external_id = ?1",
                    params![ext_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let live_edges: i64 = c.query_row(
                    "SELECT COUNT(*) FROM graph_edges \
                     WHERE org_id = 'default' AND src_id = ?1 AND kind = 'refers_to' \
                       AND assertion_scope = ?2 AND valid_to IS NULL",
                    params![node_id, ua_graph::projection::AUTO_PROJECTION_SCOPE],
                    |r| r.get(0),
                )?;
                let closed_edges: i64 = c.query_row(
                    "SELECT COUNT(*) FROM graph_edges \
                     WHERE org_id = 'default' AND src_id = ?1 AND kind = 'refers_to' \
                       AND assertion_scope = ?2 AND valid_to IS NOT NULL",
                    params![node_id, ua_graph::projection::AUTO_PROJECTION_SCOPE],
                    |r| r.get(0),
                )?;
                Ok((archived_at, live_edges, closed_edges))
            })
            .unwrap()
    };

    h.ok(&dev, "kg_entity_upsert", json!({ "class": "Concept", "label": "losing-codename" })).await;
    h.ok(&dev, "kg_entity_upsert", json!({ "class": "Concept", "label": "winning-codename" })).await;

    let note_a = h
        .save(
            &dev,
            json!({
                "title": "Winning decision",
                "content": "We adopted [[winning-codename]] for routing.",
                "visibility": "org"
            }),
        )
        .await;
    let note_b = h
        .save(
            &dev,
            json!({
                "title": "Losing decision",
                "content": "We adopted [[losing-codename]] for routing.",
                "contradicts": [note_a],
                "visibility": "org"
            }),
        )
        .await;

    assert_eq!(count_live_auto_refers_to(&h.hub, "wikilink:losing-codename").1, 1);
    assert_eq!(count_live_auto_refers_to(&h.hub, "wikilink:winning-codename").1, 1);

    h.ok(
        &dev,
        "memory_conflict_resolve",
        json!({ "a_id": note_a, "b_id": note_b, "resolution": "supersede_a" }),
    )
    .await;

    let (arch_l, live_l, closed_l) = count_live_auto_refers_to(&h.hub, "wikilink:losing-codename");
    assert!(arch_l.is_some(), "superseded conflict loser's mention key must be archived");
    assert_eq!(live_l, 0, "auto refers_to edge for superseded loser must be retracted");
    assert_eq!(closed_l, 1);

    let (arch_w, live_w, _) = count_live_auto_refers_to(&h.hub, "wikilink:winning-codename");
    assert!(arch_w.is_none());
    assert_eq!(live_w, 1);
}

#[tokio::test]
async fn kg_entity_merge_and_unmerge_reconcile_auto_refers_to_projections() {
    let h = H::new("2026-06-01T12:00:00Z");
    let op = human();
    let dev = agent("dev-merge", DEFAULT_ORG);

    let aurora = h
        .ok(&dev, "kg_entity_upsert", json!({ "class": "Service", "label": "Aurora" }))
        .await["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let borealis = h
        .ok(&dev, "kg_entity_upsert", json!({ "class": "Service", "label": "Borealis" }))
        .await["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    h.save(
        &dev,
        json!({
            "title": "Borealis rollout",
            "content": "Tracked deployment of [[Borealis]] in staging.",
            "visibility": "org"
        }),
    )
    .await;

    let live_targets = |hub: &Hub| -> Vec<String> {
        hub.db()
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT e.dst_id FROM graph_edges e \
                     JOIN graph_nodes n ON n.id = e.src_id \
                     WHERE n.org_id = 'default' AND n.kind = 'memory_entity' \
                       AND n.external_id = 'wikilink:borealis' \
                       AND e.kind = 'refers_to' AND e.assertion_scope = 'auto:mention_projection' \
                       AND e.state = 'active' AND e.valid_to IS NULL",
                )?;
                let rows = st.query_map([], |r| r.get::<_, String>(0))?;
                Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .unwrap()
    };

    assert_eq!(live_targets(&h.hub), vec![borealis.clone()]);

    // Merge Borealis into Aurora: auto refers_to must re-point to Aurora immediately.
    h.ok(&op, "kg_entity_merge", json!({ "survivor": aurora, "merged": borealis })).await;
    assert_eq!(
        live_targets(&h.hub),
        vec![aurora.clone()],
        "kg_entity_merge must reconcile auto refers_to edges onto survivor"
    );

    // Unmerge Borealis: auto refers_to must re-point back to Borealis immediately.
    h.ok(&op, "kg_entity_unmerge", json!({ "entity": borealis })).await;
    assert_eq!(
        live_targets(&h.hub),
        vec![borealis.clone()],
        "kg_entity_unmerge must reconcile auto refers_to edges back to restored entity"
    );
}

// ---------------------------------------------------------------------------
// Single-note mention prune (#3166)
// ---------------------------------------------------------------------------

/// Whether `org`'s `memory_entity` node for `ext_id` is live; `None` when the
/// node was never projected.
fn mention_live(hub: &Hub, org: &str, ext_id: &str) -> Option<bool> {
    use rusqlite::OptionalExtension;
    hub.db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT archived_at IS NULL FROM graph_nodes \
                 WHERE org_id = ?1 AND kind = 'memory_entity' AND external_id = ?2",
                params![org, ext_id],
                |r| r.get(0),
            )
            .optional()?)
        })
        .unwrap()
}

#[derive(Clone, Default)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// Capture this thread's events at `warn` and above until the guard drops.
    fn capture_warnings(&self) -> tracing::subscriber::DefaultGuard {
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(self.clone())
            .finish();
        tracing::subscriber::set_default(sub)
    }
}

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'w> tracing_subscriber::fmt::MakeWriter<'w> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'w self) -> LogBuf {
        self.clone()
    }
}

/// A save examines the keys its own note held, not the organization's: a key
/// another note of the organization still backs survives, another
/// organization's same key neither moves nor props it up, and an unrelated
/// unbacked key waits for the batch pass.
#[tokio::test]
async fn a_single_note_save_prunes_only_that_notes_unbacked_keys() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    seed_org_b_agent(&h.hub);
    let op = human();
    let a = agent(AGENT_A, DEFAULT_ORG);
    let b = agent(AGENT_ORG_B, ORG_B);

    let stray = h.save(&a, json!({ "content": "About [[stray-key]].", "visibility": "org" })).await;
    let narrowed = h
        .save(&op, json!({ "content": "About [[solo-key]] and [[shared-key]].", "visibility": "org" }))
        .await;
    h.save(&a, json!({ "content": "Also about [[shared-key]].", "visibility": "org" })).await;
    h.save(&b, json!({ "content": "Elsewhere: [[solo-key]], [[shared-key]].", "visibility": "org" })).await;
    // Unback the stray key behind the projection's back, as an expiry does.
    h.hub
        .db()
        .write(|tx| {
            tx.execute(
                "UPDATE memory SET expires_at = '2026-01-01T00:00:00+00:00' WHERE org_id = ?1 AND id = ?2",
                params![DEFAULT_ORG, stray],
            )?;
            Ok(())
        })
        .unwrap();

    // Drop the mentions and narrow the note in the same save.
    h.save(&op, json!({ "id": narrowed, "content": "Nothing named.", "visibility": "private" })).await;

    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:solo-key"), Some(false));
    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:shared-key"), Some(true));
    assert_eq!(mention_live(&h.hub, ORG_B, "wikilink:solo-key"), Some(true));
    assert_eq!(mention_live(&h.hub, ORG_B, "wikilink:shared-key"), Some(true));
    assert_eq!(
        mention_live(&h.hub, DEFAULT_ORG, "wikilink:stray-key"),
        Some(true),
        "a single-note save must not sweep the organization"
    );

    h.ok(&op, "recall_maintenance", json!({})).await;
    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:stray-key"), Some(false));
    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:shared-key"), Some(true));
    assert_eq!(mention_live(&h.hub, ORG_B, "wikilink:solo-key"), Some(true));
}

/// `memory_distill` rewrites its episode note through the same save path.
#[tokio::test]
async fn a_repeated_distill_prunes_the_replaced_episode_keys() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let a = agent(AGENT_A, DEFAULT_ORG);
    let session = h.ok(&a, "session_start", json!({ "kind": "executor" })).await;
    let sid = session["session_id"].as_str().unwrap().to_string();
    // The session is bound to the agent id minted for the label; act with it.
    let agent_id: String = h
        .hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT agent_id FROM agents WHERE org_id = ?1 AND label = ?2",
                params![DEFAULT_ORG, AGENT_A],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    let a = Caller { principal_kind: Some(ua_core::PrincipalKind::Agent), principal_id: Some(agent_id), ..a };

    h.ok(&a, "memory_distill", json!({ "session_id": sid, "outcome": "Built [[first-key]]." })).await;
    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:first-key"), Some(true));
    h.ok(&a, "memory_distill", json!({ "session_id": sid, "outcome": "Built [[second-key]]." })).await;
    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:first-key"), Some(false));
    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:second-key"), Some(true));
}

/// A failed prune keeps the save, is logged at `warn`, and is repaired by
/// `recall_maintenance`.
#[tokio::test]
async fn a_failed_prune_keeps_the_save_warns_and_is_repaired_by_maintenance() {
    let h = H::new("2026-06-01T12:00:00+00:00");
    let op = human();
    let id = h.save(&op, json!({ "content": "About [[narrow-key]].", "visibility": "org" })).await;
    let ddl = |sql: &'static str| {
        h.hub.db().write(move |tx| Ok(tx.execute_batch(sql)?)).unwrap();
    };
    ddl("CREATE TRIGGER test_refuse_archive BEFORE UPDATE OF archived_at ON graph_nodes \
         BEGIN SELECT RAISE(ABORT, 'forced prune failure'); END;");

    let log = LogBuf::default();
    {
        let _guard = log.capture_warnings();
        h.save(&op, json!({ "id": id, "content": "About [[narrow-key]].", "visibility": "private" })).await;
    }
    let note = h.ok(&op, "memory_get", json!({ "id": id })).await;
    assert_eq!(note["visibility"], "private", "the save stands: {note}");
    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:narrow-key"), Some(true));
    let text = log.text();
    assert!(text.contains("WARN") && text.contains("mention prune failed"), "log: {text}");

    ddl("DROP TRIGGER test_refuse_archive;");
    h.ok(&op, "recall_maintenance", json!({})).await;
    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:narrow-key"), Some(false));
}

/// A quota refusal while projecting the new keys must not undo the prune of
/// the old one.
#[tokio::test]
async fn a_projection_quota_refusal_does_not_roll_back_the_prune() {
    let h = H::with("2026-06-01T12:00:00+00:00", |cfg| cfg.graph_max_nodes_per_org = 1);
    let op = human();
    let id = h.save(&op, json!({ "content": "About [[old-key]].", "visibility": "org" })).await;
    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:old-key"), Some(true));

    let log = LogBuf::default();
    {
        let _guard = log.capture_warnings();
        h.save(&op, json!({ "id": id, "content": "Now [[new-one]] and [[new-two]]." })).await;
    }
    assert_eq!(mention_live(&h.hub, DEFAULT_ORG, "wikilink:old-key"), Some(false));
    assert_eq!(
        mention_live(&h.hub, DEFAULT_ORG, "wikilink:new-two"),
        None,
        "the quota refused the projection"
    );
    let text = log.text();
    assert!(text.contains("WARN") && text.contains("mention projection failed"), "log: {text}");
}
