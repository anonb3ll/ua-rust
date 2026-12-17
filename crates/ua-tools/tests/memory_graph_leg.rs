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
    }
}

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl H {
    fn new(clock: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.embed_model = "graph-leg-lexical-only-model".into();
        cfg.clock = ua_core::time::Clock::fixed(clock).unwrap();
        cfg.human_identities = vec![HUMAN.into()];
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
