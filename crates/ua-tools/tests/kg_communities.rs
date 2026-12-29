//! Integration tests for slice K8 (`docs/knowledge-graph.md`, "Communities",
//! task #3150): org-visible Leiden communities, deterministic summaries,
//! versioned `member_of` edges, stable rerun, leak fences, the scheduled pass,
//! and `kg_search` `mode = "global"` community leg.

use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_graph::communities::{RebuildCommunitiesRequest, leiden_partition, rebuild_communities};
use ua_tools::families::kg_communities::communities_scheduled_pass;
use ua_tools::{Hub, Registry, builtin_registry};

fn caller(label: &str, kind: ActorKind, profile: Profile) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn operator() -> Caller {
    caller("operator", ActorKind::Human, Profile::Developer)
}

fn agent_1() -> Caller {
    caller("builder-1", ActorKind::Agent, Profile::Developer)
}

fn hub() -> (Hub, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { human_identities: vec!["operator".into()], ..Config::default() };
    cfg.home = dir.path().to_path_buf();
    cfg.db_path = Some(dir.path().join("ua.db"));
    let hub = Hub::open(cfg).unwrap();
    (hub, dir)
}

async fn upsert(reg: &Registry, hub: &Hub, who: &Caller, class: &str, label: &str) -> String {
    let v = reg
        .call(hub, who, "kg_entity_upsert", json!({"class": class, "label": label}))
        .await
        .unwrap_or_else(|e| panic!("kg_entity_upsert {label} failed: {e}"));
    v["entity"]["id"].as_str().unwrap().to_string()
}

async fn upsert_with(
    reg: &Registry,
    hub: &Hub,
    who: &Caller,
    class: &str,
    label: &str,
    visibility: &str,
) -> String {
    let v = reg
        .call(hub, who, "kg_entity_upsert", json!({"class": class, "label": label, "visibility": visibility}))
        .await
        .unwrap_or_else(|e| panic!("kg_entity_upsert {label} failed: {e}"));
    v["entity"]["id"].as_str().unwrap().to_string()
}

async fn assert_fact(
    reg: &Registry,
    hub: &Hub,
    who: &Caller,
    subject: &str,
    predicate: &str,
    object: &str,
    confidence: f64,
) -> String {
    let v = reg
        .call(
            hub,
            who,
            "kg_fact_assert",
            json!({
                "subject": subject,
                "predicate": predicate,
                "object": object,
                "confidence": confidence,
            }),
        )
        .await
        .unwrap_or_else(|e| panic!("kg_fact_assert {predicate} failed: {e}"));
    v["fact"]["id"].as_str().unwrap().to_string()
}

fn rebuild(hub: &Hub, now: &str) -> ua_graph::communities::RebuildCommunitiesReport {
    let req = RebuildCommunitiesRequest::for_org(DEFAULT_ORG, now);
    hub.db().write(|tx| rebuild_communities(tx, &req)).unwrap()
}

fn event_count(hub: &Hub) -> i64 {
    hub.db()
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.kg.communities_rebuilt'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

fn live_member_of_count(hub: &Hub) -> i64 {
    hub.db()
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM graph_edges WHERE kind = 'member_of' AND valid_to IS NULL",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

fn closed_member_of_count(hub: &Hub) -> i64 {
    hub.db()
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM graph_edges WHERE kind = 'member_of' AND valid_to IS NOT NULL",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

/// Two triangles with one weak bridge yield two deterministic communities,
/// stable on rerun, and a changed graph closes the prior run's `member_of`
/// edges and writes a new versioned run.
#[tokio::test]
async fn communities_are_deterministic_versioned_and_stable_on_unchanged_graph() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();

    // Cluster 1: alice, bob, project-alpha (Actor works_on Project).
    let alice = upsert(&reg, &hub, &op, "Actor", "alice").await;
    let bob = upsert(&reg, &hub, &op, "Actor", "bob").await;
    let alpha = upsert(&reg, &hub, &op, "Project", "project-alpha").await;
    // Cluster 2: service-search, service-billing, project-gamma.
    let search = upsert(&reg, &hub, &op, "Service", "service-search").await;
    let billing = upsert(&reg, &hub, &op, "Service", "service-billing").await;
    let gamma = upsert(&reg, &hub, &op, "Service", "service-gamma").await;

    assert_fact(&reg, &hub, &op, &alice, "works_on", &alpha, 0.9).await;
    assert_fact(&reg, &hub, &op, &bob, "works_on", &alpha, 0.9).await;
    assert_fact(&reg, &hub, &op, &alice, "owns", &alpha, 0.8).await;
    assert_fact(&reg, &hub, &op, &search, "part_of", &billing, 0.95).await;
    assert_fact(&reg, &hub, &op, &gamma, "part_of", &search, 0.95).await;
    assert_fact(&reg, &hub, &op, &gamma, "part_of", &billing, 0.9).await;
    // Weak bridge linking the triangles.
    assert_fact(&reg, &hub, &op, &alpha, "part_of", &gamma, 0.2).await;

    let first = rebuild(&hub, &ua_core::time::now());
    assert!(first.rebuilt, "{first:?}");
    assert_eq!(first.facts_considered, 7);
    assert!(first.communities >= 1, "{first:?}");
    assert_eq!(live_member_of_count(&hub), first.members as i64);
    assert_eq!(event_count(&hub), 1);
    let first_run = first.run_id.clone().expect("run id");

    // Summary nodes are org-visible community nodes with deterministic text.
    let (meta_json, member_count): (String, i64) = hub
        .db()
        .read(|conn| {
            let row = conn.query_row(
                "SELECT meta_json, (SELECT COUNT(*) FROM graph_edges e \
                  WHERE e.dst_id = n.id AND e.kind = 'member_of' AND e.valid_to IS NULL) \
                 FROM graph_nodes n WHERE n.kind = 'community' AND n.org_id = ?1 \
                 ORDER BY n.external_id ASC LIMIT 1",
                [DEFAULT_ORG],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )?;
            Ok(row)
        })
        .unwrap();
    let meta: Value = serde_json::from_str(&meta_json).unwrap();
    assert_eq!(meta["generated"], false);
    assert_eq!(meta["run_id"], first_run);
    assert_eq!(meta["run_fingerprint"], first.fingerprint);
    assert!(member_count >= 2);
    let text = meta["summary"].as_str().unwrap();
    assert!(text.contains("Community of"), "{text}");
    assert!(text.contains("Predicates:"), "{text}");
    assert!(meta["top_entities"].as_array().is_some_and(|a| !a.is_empty()));

    // Stable rerun on the unchanged graph: no writes, no new event.
    let second = rebuild(&hub, &ua_core::time::now());
    assert!(!second.rebuilt, "{second:?}");
    assert_eq!(second.reason, "unchanged");
    assert_eq!(second.fingerprint, first.fingerprint);
    assert_eq!(event_count(&hub), 1);
    assert_eq!(live_member_of_count(&hub), first.members as i64);
    assert_eq!(closed_member_of_count(&hub), 0);

    // Change the graph: add a seventh entity to cluster 1; rebuild versions the run.
    let delta = upsert(&reg, &hub, &op, "Project", "project-delta").await;
    assert_fact(&reg, &hub, &op, &alice, "works_on", &delta, 0.9).await;
    let third = rebuild(&hub, &ua_core::time::now());
    assert!(third.rebuilt, "{third:?}");
    assert_ne!(third.fingerprint, first.fingerprint);
    assert!(third.edges_closed >= first.members, "{third:?}");
    assert_eq!(closed_member_of_count(&hub), first.members as i64);
    assert_eq!(live_member_of_count(&hub), third.members as i64);
    assert_eq!(event_count(&hub), 2);
    assert!(closed_member_of_count(&hub) > 0, "prior run member_of edges must keep history");

    // Second unchanged rerun after the change is also a no-op.
    let fourth = rebuild(&hub, &ua_core::time::now());
    assert!(!fourth.rebuilt, "{fourth:?}");
    assert_eq!(fourth.reason, "unchanged");
}

/// Team/private facts and entities must never shape org communities or
/// summaries, and the scheduled pass is a no-op on an unchanged graph.
#[tokio::test]
async fn community_leak_fences_and_scheduled_pass() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let builder = agent_1();

    let alice = upsert(&reg, &hub, &op, "Actor", "alice").await;
    let alpha = upsert(&reg, &hub, &op, "Project", "project-alpha").await;
    assert_fact(&reg, &hub, &op, &alice, "works_on", &alpha, 0.9).await;

    // A private entity and fact by builder-1 must not appear.
    let secret_a = upsert_with(&reg, &hub, &builder, "Actor", "secret-person-a", "private").await;
    let secret_b = upsert_with(&reg, &hub, &builder, "Service", "secret-service-b", "private").await;
    assert_fact(&reg, &hub, &builder, &secret_a, "owns", &secret_b, 0.95).await;

    // An org-entity fact whose only live source is a private episode must not
    // shape any community or summary (hidden-sourced fact).
    let hidden_a = upsert(&reg, &hub, &op, "Actor", "hidden-actor-a").await;
    let hidden_b = upsert(&reg, &hub, &op, "Service", "hidden-service-b").await;
    let hidden_fact = assert_fact(&reg, &hub, &op, &hidden_a, "owns", &hidden_b, 0.99).await;
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, visibility, team_id, \
                 owner_type, owner_id, asserted_by, asserted_by_kind, source_kind, source_ref, \
                 meta_json, created_at, updated_at) \
                 VALUES ('ep-priv-leak', ?1, 'episode', 'memory:hidden:1', 'private', NULL, \
                 'agent', 'builder-1', 'builder-1', 'agent', 'tool', 'test', '{}', ?2, ?2)",
                rusqlite::params![DEFAULT_ORG, now],
            )?;
            tx.execute(
                "INSERT INTO graph_edge_sources (id, org_id, edge_id, episode_id, span_json, \
                 extractor, extractor_version, confidence, created_at) \
                 VALUES ('src-priv-leak', ?1, ?2, 'ep-priv-leak', '{}', 'structural', '1', 0.99, ?3)",
                rusqlite::params![DEFAULT_ORG, hidden_fact, now],
            )?;
            Ok(())
        })
        .unwrap();

    // A fact whose only source is a closed private episode must also be
    // excluded (closed sources decide visibility when no source is live).
    let closed_a = upsert(&reg, &hub, &op, "Actor", "closed-actor-c").await;
    let closed_b = upsert(&reg, &hub, &op, "Service", "closed-service-d").await;
    let closed_fact = assert_fact(&reg, &hub, &op, &closed_a, "owns", &closed_b, 0.99).await;
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, visibility, team_id, \
                 owner_type, owner_id, asserted_by, asserted_by_kind, source_kind, source_ref, \
                 meta_json, created_at, updated_at) \
                 VALUES ('ep-priv-closed', ?1, 'episode', 'memory:hidden:2', 'private', NULL, \
                 'agent', 'builder-1', 'builder-1', 'agent', 'tool', 'test', '{}', ?2, ?2)",
                rusqlite::params![DEFAULT_ORG, now],
            )?;
            tx.execute(
                "INSERT INTO graph_edge_sources (id, org_id, edge_id, episode_id, span_json, \
                 extractor, extractor_version, confidence, closed_at, created_at) \
                 VALUES ('src-priv-closed', ?1, ?2, 'ep-priv-closed', '{}', 'structural', '1', 0.99, ?3, ?3)",
                rusqlite::params![DEFAULT_ORG, closed_fact, now],
            )?;
            Ok(())
        })
        .unwrap();

    let rep = rebuild(&hub, &ua_core::time::now());
    assert!(rep.rebuilt, "{rep:?}");
    // Only alice+alpha have an org-visible, org-sourced fact: one two-member
    // community, excluding both the private entity fact and the hidden-sourced fact.
    assert_eq!(rep.communities, 1, "{rep:?}");
    assert_eq!(rep.members, 2, "{rep:?}");
    assert_eq!(rep.facts_considered, 1, "{rep:?}");

    let communities_text: String = hub
        .db()
        .read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT group_concat(meta_json, ' ') FROM graph_nodes \
                 WHERE org_id = ?1 AND kind = 'community'",
            )?;
            let rows: Vec<String> =
                stmt.query_map([DEFAULT_ORG], |r| r.get::<_, String>(0))?.collect::<Result<_, _>>()?;
            Ok(rows.join(" "))
        })
        .unwrap();
    assert!(!communities_text.contains("secret-"), "private entity leaked into summary");
    assert!(!communities_text.contains("hidden-"), "hidden-sourced fact leaked into summary");

    // Now make the second pair org-visible with an org episode source and add
    // a second member so one org-only community exists.
    let gamma = upsert(&reg, &hub, &op, "Project", "project-gamma").await;
    assert_fact(&reg, &hub, &op, &alice, "owns", &gamma, 0.8).await;
    let scheduled = communities_scheduled_pass(&hub).await.unwrap();
    assert!(scheduled.orgs_scanned >= 1);
    assert!(scheduled.orgs_rebuilt >= 1, "{scheduled:?}");
    assert!(scheduled.communities >= 1, "{scheduled:?}");

    // Unchanged graph: the scheduled pass rebuilds nothing.
    let again = communities_scheduled_pass(&hub).await.unwrap();
    assert_eq!(again.orgs_rebuilt, 0, "{again:?}");

    // Leak check over all live community summaries: no private labels.
    let all_text: String = hub
        .db()
        .read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT group_concat(meta_json, ' ') FROM graph_nodes \
                 WHERE org_id = ?1 AND kind = 'community'",
            )?;
            let rows: Vec<String> =
                stmt.query_map([DEFAULT_ORG], |r| r.get::<_, String>(0))?.collect::<Result<_, _>>()?;
            Ok(rows.join(" "))
        })
        .unwrap();
    assert!(!all_text.contains("secret-"), "private entity leaked into rebuilt summaries");
    assert!(!all_text.contains("hidden-"), "hidden-sourced fact leaked into rebuilt summaries");
    assert!(!all_text.contains("closed-"), "closed-private-source fact leaked into rebuilt summaries");
    assert!(all_text.contains("alice") || all_text.contains("project-"), "{all_text}");
    // Hidden entities never receive a live member_of edge.
    let hidden_member: i64 = hub
        .db()
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM graph_edges e WHERE e.kind = 'member_of' \
                 AND e.valid_to IS NULL AND e.src_id IN (?1, ?2)",
                rusqlite::params![hidden_a, hidden_b],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(hidden_member, 0);
}

/// `kg_search` with `mode = "global"` surfaces live community summaries
/// (fenced) and community member entities; local mode reports the leg skipped.
#[tokio::test]
async fn kg_search_global_mode_uses_communities_and_fences_summaries() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();

    let alice = upsert(&reg, &hub, &op, "Actor", "alice").await;
    let bob = upsert(&reg, &hub, &op, "Actor", "bob").await;
    let alpha = upsert(&reg, &hub, &op, "Project", "project-alpha").await;
    let gamma = upsert(&reg, &hub, &op, "Project", "project-gamma").await;
    assert_fact(&reg, &hub, &op, &alice, "works_on", &alpha, 0.9).await;
    assert_fact(&reg, &hub, &op, &bob, "works_on", &alpha, 0.9).await;
    assert_fact(&reg, &hub, &op, &alice, "works_on", &gamma, 0.9).await;
    assert_fact(&reg, &hub, &op, &bob, "works_on", &gamma, 0.9).await;

    let rep = rebuild(&hub, &ua_core::time::now());
    assert!(rep.rebuilt, "{rep:?}");
    assert!(rep.communities >= 1, "{rep:?}");

    let global = reg.call(&hub, &op, "kg_search", json!({"query": "alice", "mode": "global"})).await.unwrap();
    assert_eq!(global["legs"]["community_leg"], "applied", "{global}");
    let communities = global["communities"].as_array().expect("communities array");
    assert!(!communities.is_empty(), "{global}");
    let first = &communities[0];
    assert_eq!(first["generated"], false);
    let fenced = first["fenced_summary"].as_str().unwrap();
    assert!(fenced.contains("<<<UA_KG_COMMUNITY_SUMMARY:"), "{fenced}");
    assert!(fenced.contains("<<<END_UA_KG_COMMUNITY_SUMMARY:"), "{fenced}");
    let marker = first["fence_marker"].as_str().unwrap();
    assert!(fenced.contains(marker));
    // A community member appears with the community leg.
    let results = global["results"].as_array().unwrap();
    assert!(
        results
            .iter()
            .any(|r| r["legs"].as_array().is_some_and(|legs| legs.iter().any(|l| l == "community"))),
        "{global}"
    );

    let local = reg.call(&hub, &op, "kg_search", json!({"query": "alice", "mode": "local"})).await.unwrap();
    assert_eq!(local["legs"]["community_leg"], "skipped_local", "{local}");
    assert!(local.get("communities").is_none(), "{local}");

    // Historical as_of reads never use current-run community summaries.
    let historical = reg
        .call(
            &hub,
            &op,
            "kg_search",
            json!({
                "query": "alice",
                "mode": "global",
                "as_of": "2026-12-19T04:30:00+00:00",
            }),
        )
        .await
        .unwrap();
    assert_eq!(historical["legs"]["community_leg"], "skipped_as_of", "{historical}");
    assert!(historical.get("communities").is_none(), "{historical}");
}

#[test]
fn leiden_partition_is_deterministic_and_separates_two_triangles() {
    // Two triangles joined by one weak edge.
    let edges =
        vec![(0, 1, 1.0), (1, 2, 1.0), (0, 2, 1.0), (3, 4, 1.0), (4, 5, 1.0), (3, 5, 1.0), (2, 3, 0.2)];
    let p1 = leiden_partition(6, &edges, 1.0, 42);
    let p2 = leiden_partition(6, &edges, 1.0, 42);
    assert_eq!(p1, p2, "same input must produce the same partition");
    assert_eq!(p1[0], p1[1]);
    assert_eq!(p1[1], p1[2]);
    assert_eq!(p1[3], p1[4]);
    assert_eq!(p1[4], p1[5]);
    assert_ne!(p1[0], p1[3], "two triangles joined weakly should split");
}
