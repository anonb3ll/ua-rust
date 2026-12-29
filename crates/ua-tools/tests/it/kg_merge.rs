//! Knowledge layer, slice K2b (`docs/knowledge-graph.md`, "Entities and
//! resolution"): `kg_entity_merge` and `kg_entity_unmerge`.

use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_tools::{Hub, Registry, builtin_registry};

fn caller(label: &str, kind: ActorKind, profile: Profile, org_id: &str) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: org_id.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn agent(label: &str) -> Caller {
    caller(label, ActorKind::Agent, Profile::Developer, DEFAULT_ORG)
}

fn operator() -> Caller {
    caller("operator", ActorKind::Human, Profile::Developer, DEFAULT_ORG)
}

fn hub() -> (Hub, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { human_identities: vec!["operator".into()], ..Config::default() };
    cfg.home = dir.path().to_path_buf();
    cfg.db_path = Some(dir.path().join("ua.db"));
    let hub = Hub::open(cfg).unwrap();
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, status, created_at) \
                 VALUES ('org', 'org-b', 'org-b', 'Org B', 'active', ?1)",
                [ua_core::time::now()],
            )?;
            Ok(())
        })
        .unwrap();
    (hub, dir)
}

async fn ok(reg: &Registry, hub: &Hub, who: &Caller, tool: &str, args: Value) -> Value {
    reg.call(hub, who, tool, args).await.unwrap_or_else(|e| panic!("{tool}: {e}"))
}

async fn refused(reg: &Registry, hub: &Hub, who: &Caller, tool: &str, args: Value) -> String {
    let e = reg.call(hub, who, tool, args).await.unwrap_err();
    format!("{} {e}", e.reason_code().unwrap_or("-"))
}

async fn upsert(reg: &Registry, hub: &Hub, who: &Caller, args: Value) -> Value {
    ok(reg, hub, who, "kg_entity_upsert", args).await["entity"].clone()
}

fn id_of(entity: &Value) -> String {
    entity["id"].as_str().unwrap().to_string()
}

fn names(entity: &Value, field: &str) -> Vec<String> {
    let mut out: Vec<String> =
        entity[field].as_array().unwrap().iter().map(|n| n["name"].as_str().unwrap().to_string()).collect();
    out.sort();
    out
}

async fn facts_of(reg: &Registry, hub: &Hub, who: &Caller, subject: &str) -> Vec<Value> {
    ok(reg, hub, who, "kg_facts", json!({ "subject": subject, "include_proposed": true })).await["facts"]
        .as_array()
        .unwrap()
        .clone()
}

fn seed_predicate(hub: &Hub, org: &str, name: &str, domain: &str, range_class: &str) {
    let id = format!("P-{name}");
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO kg_predicates (id, org_id, name, inverse_name, domain_class, range_class, \
                 range_datatype, cardinality, temporal, symmetric, lifecycle, auto_accept, description, state, \
                 revision, proposed_by, proposed_by_kind, created_at, updated_at, published_by, published_at) \
                 VALUES (?1, ?2, ?3, NULL, ?4, ?5, NULL, 'many', 1, 0, 'topical', 1, '', 'published', 1, \
                 'builder-1', 'agent', ?6, ?6, 'operator', ?6)",
                rusqlite::params![id, org, name, domain, range_class, now],
            )?;
            Ok(())
        })
        .unwrap();
}

fn seed_episode(hub: &Hub, org: &str, id: &str, visibility: &str, owner: Option<(&str, &str)>) {
    let (owner_type, owner_id) = match owner {
        Some((t, i)) => (Some(t), Some(i)),
        None => (None, None),
    };
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, visibility, team_id, owner_type, \
                 owner_id, asserted_by, asserted_by_kind, source_kind, source_ref, meta_json, created_at, \
                 updated_at) \
                 VALUES (?1, ?2, 'episode', ?1, ?3, NULL, ?4, ?5, 'builder-1', 'agent', 'tool', 'test', '{}', ?6, ?6)",
                rusqlite::params![id, org, visibility, owner_type, owner_id, now],
            )?;
            Ok(())
        })
        .unwrap();
}

fn events(hub: &Hub, channel: &str) -> Vec<(String, String, Option<String>)> {
    hub.db()
        .read(|c| {
            Ok(c.prepare(
                "SELECT org_id, payload, originator FROM event_log WHERE channel = ?1 ORDER BY seq",
            )?
            .query_map([channel], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?)
        })
        .unwrap()
}

fn live_same_as(hub: &Hub) -> i64 {
    hub.db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM graph_edges WHERE kind = 'same_as' AND valid_to IS NULL",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

fn predicates(facts: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = facts.iter().map(|f| f["predicate"].as_str().unwrap().to_string()).collect();
    out.sort();
    out
}

#[tokio::test]
async fn a_merge_moves_names_and_facts_and_an_unmerge_restores_them() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    seed_predicate(&hub, DEFAULT_ORG, "relates_to_project", "Project", "Project");
    seed_episode(&hub, DEFAULT_ORG, "ep-1", "org", None);

    let a = upsert(
        &reg,
        &hub,
        &op,
        json!({ "class": "Project", "label": "Atlas", "aliases": ["atlas-old"], "keys": ["jira:ATL"] }),
    )
    .await;
    let b = upsert(
        &reg,
        &hub,
        &op,
        json!({ "class": "Project", "label": "Atlas Program", "aliases": ["atlasprog"], "keys": ["jira:ATP"] }),
    )
    .await;
    let (a_id, b_id) = (id_of(&a), id_of(&b));
    let b_ext = b["external_id"].as_str().unwrap().to_string();
    let svc = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Service", "label": "billing" })).await);
    let svc2 = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Service", "label": "ledger" })).await);

    let assert = |args: Value| ok(&reg, &hub, &op, "kg_fact_assert", args);
    assert(json!({ "subject": b_id, "predicate": "depends_on_service", "object": svc })).await;
    assert(json!({
        "subject": b_id, "predicate": "depends_on_service", "object": svc2,
        "sources": [{ "episode_id": "ep-1", "extractor": "structural", "extractor_version": "1", "confidence": 0.9 }]
    }))
    .await;
    assert(json!({ "subject": b_id, "predicate": "homepage", "literal": "https://atlas.example.test" }))
        .await;
    // A fact between the two entities becomes a self-loop and is closed.
    assert(json!({ "subject": a_id, "predicate": "relates_to_project", "object": b_id })).await;

    let out = ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a_id, "merged": b_ext })).await;
    assert_eq!(out["survivor_id"], a_id.as_str());
    assert_eq!(out["merged_id"], b_id.as_str());
    assert_eq!(out["names_moved"], 3, "{out}");
    assert_eq!(out["facts_moved"], 2, "{out}");
    assert_eq!(out["literals_moved"], 1, "{out}");
    assert_eq!(out["facts_closed"], 1, "{out}");
    assert_eq!(out["collapsed"], 0, "{out}");

    // The old ids resolve to the survivor, which carries every name.
    for key in [b_id.as_str(), b_ext.as_str()] {
        let got = ok(&reg, &hub, &op, "kg_entity_get", json!({ "id": key })).await;
        assert_eq!(got["entity"]["id"], a_id.as_str());
        assert_eq!(got["resolved_from"], b_id.as_str());
    }
    let survivor = ok(&reg, &hub, &op, "kg_entity_get", json!({ "id": a_id })).await["entity"].clone();
    assert_eq!(survivor["label"], "Atlas");
    assert_eq!(names(&survivor, "aliases"), ["Atlas Program", "atlas-old", "atlasprog"]);
    assert_eq!(names(&survivor, "keys"), ["jira:ATL", "jira:ATP"]);
    // The moved key still names one entity, now the survivor.
    let by_key = ok(
        &reg,
        &hub,
        &op,
        "kg_entity_upsert",
        json!({ "class": "Project", "label": "Atlas", "keys": ["jira:ATP"] }),
    )
    .await;
    assert_eq!(by_key["tier"], "key");
    assert_eq!(by_key["names_added"], 0);
    assert_eq!(by_key["entity"]["id"], a_id.as_str());

    // The facts are on the survivor, sources copied; the self-loop is gone.
    let on_a = facts_of(&reg, &hub, &op, &a_id).await;
    assert_eq!(predicates(&on_a), ["depends_on_service", "depends_on_service", "homepage"]);
    let sourced = on_a.iter().find(|f| f["object_id"] == svc2.as_str()).unwrap();
    assert_eq!(sourced["sources"].as_array().unwrap().len(), 1);
    assert_eq!(live_same_as(&hub), 1);

    // A second merge of the merged entity is refused.
    let e = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": svc, "merged": b_id })).await;
    assert!(e.contains("already_merged") || e.contains("class_mismatch"), "{e}");

    // Unmerge restores names and facts on the merged entity, as new rows.
    let back = ok(&reg, &hub, &op, "kg_entity_unmerge", json!({ "entity": b_ext })).await;
    assert_eq!(back["entity_id"], b_id.as_str());
    assert_eq!(back["survivor_id"], a_id.as_str());
    assert_eq!(back["names_restored"], 3, "{back}");
    assert_eq!(back["facts_restored"], 3, "{back}");
    assert_eq!(back["literals_restored"], 1, "{back}");
    assert_eq!(back["facts_kept_closed"], 0, "{back}");
    assert_eq!(live_same_as(&hub), 0);

    let restored = ok(&reg, &hub, &op, "kg_entity_get", json!({ "id": b_id })).await;
    assert!(restored.get("resolved_from").is_none(), "{restored}");
    assert_eq!(restored["entity"]["label"], "Atlas Program");
    assert_eq!(names(&restored["entity"], "aliases"), ["atlasprog"]);
    assert_eq!(names(&restored["entity"], "keys"), ["jira:ATP"]);
    let survivor = ok(&reg, &hub, &op, "kg_entity_get", json!({ "id": a_id })).await["entity"].clone();
    assert_eq!(names(&survivor, "aliases"), ["atlas-old"]);
    assert_eq!(names(&survivor, "keys"), ["jira:ATL"]);

    let on_b = facts_of(&reg, &hub, &op, &b_id).await;
    assert_eq!(predicates(&on_b), ["depends_on_service", "depends_on_service", "homepage"]);
    let sourced = on_b.iter().find(|f| f["object_id"] == svc2.as_str()).unwrap();
    assert_eq!(sourced["sources"].as_array().unwrap().len(), 1);
    let on_a = facts_of(&reg, &hub, &op, &a_id).await;
    assert_eq!(predicates(&on_a), ["relates_to_project"], "the self-loop fact is back between the two");
    assert_eq!(on_a[0]["object_id"], b_id.as_str());

    let by_key = ok(
        &reg,
        &hub,
        &op,
        "kg_entity_upsert",
        json!({ "class": "Project", "label": "Atlas Program", "keys": ["jira:ATP"] }),
    )
    .await;
    assert_eq!(by_key["entity"]["id"], b_id.as_str());

    // Unmerging again is refused; the entity can be merged again.
    let e = refused(&reg, &hub, &op, "kg_entity_unmerge", json!({ "entity": b_id })).await;
    assert!(e.contains("not_merged"), "{e}");
    ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a_id, "merged": b_id })).await;

    let merged = events(&hub, "agent.kg.entity_merged");
    let unmerged = events(&hub, "agent.kg.entity_unmerged");
    assert_eq!((merged.len(), unmerged.len()), (2, 1));
    assert!(merged[0].1.contains(&b_id) && merged[0].1.contains("\"facts_moved\":2"), "{}", merged[0].1);
}

#[tokio::test]
async fn merges_are_refused_without_authority_or_across_partitions_classes_scope_and_orgs() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");
    let other = agent("builder-2");

    let a = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "Atlas" })).await);
    let b = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "Atlas 2" })).await);
    let svc = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Service", "label": "billing" })).await);
    let mine = id_of(
        &upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "Notes", "visibility": "private" }))
            .await,
    );

    // Reviewer authority.
    let e = refused(&reg, &hub, &dev, "kg_entity_merge", json!({ "survivor": a, "merged": b })).await;
    assert!(e.contains("denied") || e.contains("operator") || e.contains("owner"), "{e}");
    let e = refused(&reg, &hub, &dev, "kg_entity_unmerge", json!({ "entity": b })).await;
    assert!(e.contains("denied") || e.contains("operator") || e.contains("owner"), "{e}");

    // Shape rules.
    let e = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a, "merged": a })).await;
    assert!(e.contains("merge_same_entity"), "{e}");
    let e = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a, "merged": svc })).await;
    assert!(e.contains("class_mismatch"), "{e}");
    let e = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a, "merged": mine })).await;
    assert!(e.contains("merge_visibility_mismatch"), "{e}");
    let e = refused(&reg, &hub, &op, "kg_entity_unmerge", json!({ "entity": a })).await;
    assert!(e.contains("not_merged"), "{e}");

    // A fact whose only source the curator cannot see blocks the merge, and
    // the refusal names neither the fact nor the episode.
    seed_episode(&hub, DEFAULT_ORG, "ep-hidden", "private", Some(("agent", "builder-2")));
    let hidden = ok(
        &reg,
        &hub,
        &other,
        "kg_fact_assert",
        json!({
            "subject": b, "predicate": "depends_on_service", "object": svc,
            "sources": [{ "episode_id": "ep-hidden", "extractor": "structural", "extractor_version": "1",
                          "confidence": 0.9 }]
        }),
    )
    .await;
    let hidden_id = hidden["fact"]["id"].as_str().unwrap().to_string();
    let e = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a, "merged": b })).await;
    assert!(e.contains("merge_scope_denied"), "{e}");
    assert!(!e.contains(&hidden_id) && !e.contains("ep-hidden"), "{e}");
    assert_eq!(live_same_as(&hub), 0, "nothing was written");
    let got = ok(&reg, &hub, &op, "kg_entity_get", json!({ "id": b })).await;
    assert!(got.get("resolved_from").is_none());

    // Another organization's entity is not found.
    let (agent_id, _) = seed_org_b_people(&hub);
    let b_agent = Caller {
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(agent_id),
        ..caller("builder-b", ActorKind::Agent, Profile::Developer, "org-b")
    };
    let foreign = id_of(&upsert(&reg, &hub, &b_agent, json!({ "class": "Project", "label": "Atlas" })).await);
    let e = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a, "merged": foreign })).await;
    assert!(e.contains("not found"), "{e}");
    let e = refused(&reg, &hub, &op, "kg_entity_unmerge", json!({ "entity": foreign })).await;
    assert!(e.contains("not found"), "{e}");
}

#[tokio::test]
async fn chains_collapse_on_merge_and_unwind_on_unmerge() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let a = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "Alpha" })).await);
    let b = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "Beta" })).await);
    let c = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "Gamma" })).await);
    let resolves_to = |id: String| {
        let (reg, hub, op) = (&reg, &hub, &op);
        async move { ok(reg, hub, op, "kg_entity_get", json!({ "id": id })).await["entity"]["id"].clone() }
    };

    ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": c, "merged": b })).await;
    let out = ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a, "merged": c })).await;
    assert_eq!(out["collapsed"], 1, "{out}");
    assert_eq!(resolves_to(b.clone()).await, a.as_str(), "one hop to the final survivor");

    // B's survivor (C) is itself merged: unmerge C first.
    let e = refused(&reg, &hub, &op, "kg_entity_unmerge", json!({ "entity": b })).await;
    assert!(e.contains("survivor_merged"), "{e}");
    let back = ok(&reg, &hub, &op, "kg_entity_unmerge", json!({ "entity": c })).await;
    assert_eq!(back["redirects_restored"], 1, "{back}");
    assert_eq!(resolves_to(b.clone()).await, c.as_str());
    assert_eq!(resolves_to(c.clone()).await, c.as_str());
    ok(&reg, &hub, &op, "kg_entity_unmerge", json!({ "entity": b })).await;
    assert_eq!(resolves_to(b.clone()).await, b.as_str());
    let beta = ok(&reg, &hub, &op, "kg_entity_get", json!({ "id": b })).await;
    assert_eq!(beta["entity"]["label"], "Beta");
}

#[tokio::test]
async fn a_fact_closed_after_the_merge_stays_closed_on_unmerge() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");
    let a = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "Alpha" })).await);
    let b = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "Beta" })).await);
    let svc = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Service", "label": "billing" })).await);

    // A proposed fact on B, moved by the merge, then rejected on the survivor.
    let proposed = ok(
        &reg,
        &hub,
        &dev,
        "kg_fact_assert",
        json!({ "subject": b, "predicate": "depends_on_service", "object": svc }),
    )
    .await;
    assert_eq!(proposed["fact"]["state"], "proposed");
    ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a, "merged": b })).await;
    let moved = facts_of(&reg, &hub, &op, &a).await;
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0]["state"], "proposed");
    ok(
        &reg,
        &hub,
        &op,
        "kg_fact_review",
        json!({ "fact_id": moved[0]["id"], "decision": "reject", "reason": "duplicate" }),
    )
    .await;

    let back = ok(&reg, &hub, &op, "kg_entity_unmerge", json!({ "entity": b })).await;
    assert_eq!(back["facts_restored"], 0, "{back}");
    assert_eq!(back["facts_kept_closed"], 1, "{back}");
    assert!(facts_of(&reg, &hub, &op, &b).await.is_empty());
}

fn seed_org_b_people(hub: &Hub) -> (String, String) {
    let agent_id = ua_store::principals::mint_agent_id().to_string();
    let owner_id = hub
        .db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES ('org-b', 'builder-b', ?1, ?1, ?2)",
                rusqlite::params![now, agent_id],
            )?;
            let owner = ua_store::people::insert_user(tx)?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES ('org-b', ?1, 'owner-b', 'org_owner', 'operator', ?2)",
                rusqlite::params![owner, now],
            )?;
            Ok(owner)
        })
        .unwrap();
    (agent_id, owner_id)
}

#[tokio::test]
async fn another_organizations_merge_events_carry_ids_and_counts_only() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let (agent_id, owner_id) = seed_org_b_people(&hub);
    let b_agent = Caller {
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(agent_id),
        ..caller("builder-b", ActorKind::Agent, Profile::Developer, "org-b")
    };
    let b_owner = Caller {
        principal_kind: Some(ua_core::PrincipalKind::User),
        principal_id: Some(owner_id),
        ..caller("owner-b", ActorKind::Person, Profile::Coordinator, "org-b")
    };
    let x = id_of(&upsert(&reg, &hub, &b_agent, json!({ "class": "Project", "label": "SecretAlpha" })).await);
    let y = id_of(
        &upsert(
            &reg,
            &hub,
            &b_agent,
            json!({ "class": "Project", "label": "SecretBeta", "keys": ["SecretKey"] }),
        )
        .await,
    );
    // An agent of org-b is not a reviewer; the owner is.
    let e = refused(&reg, &hub, &b_agent, "kg_entity_merge", json!({ "survivor": x, "merged": y })).await;
    assert!(!e.is_empty());
    ok(&reg, &hub, &b_owner, "kg_entity_merge", json!({ "survivor": x, "merged": y })).await;
    ok(&reg, &hub, &b_owner, "kg_entity_unmerge", json!({ "entity": y })).await;

    for channel in ["agent.kg.entity_merged", "agent.kg.entity_unmerged"] {
        let rows = events(&hub, channel);
        assert_eq!(rows.len(), 1, "{channel}");
        for (org, payload, originator) in rows {
            assert_eq!(org, "org-b", "{channel}: {payload}");
            assert_eq!(originator.as_deref(), Some("system"), "{channel}: {payload}");
            for word in ["SecretAlpha", "SecretBeta", "SecretKey", "Project", "owner-b", "builder-b"] {
                assert!(!payload.contains(word), "{channel} leaks {word}: {payload}");
            }
            assert!(payload.contains(&x) && payload.contains(&y), "{channel}: {payload}");
        }
    }
}

#[tokio::test]
async fn survivor_hidden_facts_block_merge_without_oracle_or_visible_fact_loss() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let other = agent("builder-2");

    let svc = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Service", "label": "billing" })).await);
    let s_edge =
        id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "SurvivorEdge" })).await);
    let m_edge = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "MergedEdge" })).await);
    let probe = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "Probe" })).await);

    // Survivor holds an edge backed solely by another agent's private episode.
    seed_episode(&hub, DEFAULT_ORG, "ep-priv-edge", "private", Some(("agent", "builder-2")));
    let hidden_edge = ok(
        &reg,
        &hub,
        &other,
        "kg_fact_assert",
        json!({
            "subject": s_edge, "predicate": "depends_on_service", "object": svc,
            "sources": [{ "episode_id": "ep-priv-edge", "extractor": "structural", "extractor_version": "1",
                          "confidence": 0.9 }]
        }),
    )
    .await;
    let hidden_edge_id = hidden_edge["fact"]["id"].as_str().unwrap().to_string();

    // Curator asserts the same visible fact on M.
    ok(
        &reg,
        &hub,
        &op,
        "kg_fact_assert",
        json!({ "subject": m_edge, "predicate": "depends_on_service", "object": svc }),
    )
    .await;

    // Both the matching merge and an unrelated probe are refused identically
    // before any write, naming neither fact nor episode ids.
    let e_match =
        refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": s_edge, "merged": m_edge })).await;
    assert!(e_match.contains("merge_scope_denied"), "{e_match}");
    assert!(!e_match.contains(&hidden_edge_id) && !e_match.contains("ep-priv-edge"), "{e_match}");

    let e_probe =
        refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": s_edge, "merged": probe })).await;
    assert!(e_probe.contains("merge_scope_denied"), "{e_probe}");
    assert_eq!(e_match, e_probe, "error must not distinguish matching vs unrelated probe");

    assert_eq!(live_same_as(&hub), 0, "nothing was written");
    let visible_m = facts_of(&reg, &hub, &op, &m_edge).await;
    assert_eq!(visible_m.len(), 1, "curator's visible edge fact must not be lost");
    assert_eq!(visible_m[0]["object_id"], svc.as_str());

    // Same invariant for a hidden literal on the survivor.
    let s_lit = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "SurvivorLit" })).await);
    let m_lit = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "MergedLit" })).await);
    seed_episode(&hub, DEFAULT_ORG, "ep-priv-lit", "private", Some(("agent", "builder-2")));
    let hidden_lit = ok(
        &reg,
        &hub,
        &other,
        "kg_fact_assert",
        json!({
            "subject": s_lit, "predicate": "homepage", "literal": "https://secret.example.test",
            "sources": [{ "episode_id": "ep-priv-lit", "extractor": "structural", "extractor_version": "1",
                          "confidence": 0.9 }]
        }),
    )
    .await;
    let hidden_lit_id = hidden_lit["fact"]["id"].as_str().unwrap().to_string();
    ok(
        &reg,
        &hub,
        &op,
        "kg_fact_assert",
        json!({ "subject": m_lit, "predicate": "homepage", "literal": "https://secret.example.test" }),
    )
    .await;

    let e_lit =
        refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": s_lit, "merged": m_lit })).await;
    assert!(e_lit.contains("merge_scope_denied"), "{e_lit}");
    assert!(!e_lit.contains(&hidden_lit_id) && !e_lit.contains("ep-priv-lit"), "{e_lit}");
    let e_lit_probe =
        refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": s_lit, "merged": probe })).await;
    assert_eq!(e_lit, e_lit_probe, "error must not act as a literal-value probing oracle");

    assert_eq!(live_same_as(&hub), 0, "nothing was written");
    let visible_lit = facts_of(&reg, &hub, &op, &m_lit).await;
    assert_eq!(visible_lit.len(), 1, "curator's visible literal fact must not be lost");
    assert_eq!(visible_lit[0]["value"], "https://secret.example.test");
}

#[tokio::test]
async fn subclass_to_superclass_merge_enforces_predicate_domain_and_range() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    seed_predicate(&hub, DEFAULT_ORG, "maintains_svc", "Person", "Service");

    let thing = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Thing", "label": "GenericThing" })).await);
    let actor = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Actor", "label": "GenericActor" })).await);
    let proj = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "Atlas" })).await);
    let svc = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Service", "label": "billing" })).await);
    let alice = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Person", "label": "Alice" })).await);
    let bob = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Person", "label": "Bob" })).await);

    // 1) Object range violation: depends_on_service has range Service; merging
    //    Service into superclass Thing would leave a Thing as object.
    ok(
        &reg,
        &hub,
        &op,
        "kg_fact_assert",
        json!({ "subject": proj, "predicate": "depends_on_service", "object": svc }),
    )
    .await;
    let e = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": thing, "merged": svc })).await;
    assert!(e.contains("invalid_endpoint_class"), "{e}");
    assert_eq!(live_same_as(&hub), 0, "nothing was written");

    // 2) Subject domain violation on a core edge: reports_to requires Person.
    ok(
        &reg,
        &hub,
        &op,
        "kg_fact_assert",
        json!({ "subject": alice, "predicate": "reports_to", "object": bob }),
    )
    .await;
    let e = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": actor, "merged": alice })).await;
    assert!(e.contains("invalid_endpoint_class"), "{e}");
    assert_eq!(live_same_as(&hub), 0);

    // 3) Subject domain violation on a literal: started_on requires Work.
    ok(
        &reg,
        &hub,
        &op,
        "kg_fact_assert",
        json!({ "subject": proj, "predicate": "started_on", "literal": "2026-01-01" }),
    )
    .await;
    let e = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": thing, "merged": proj })).await;
    assert!(e.contains("invalid_endpoint_class"), "{e}");
    assert_eq!(live_same_as(&hub), 0);

    // 4) Org-defined predicate domain check: maintains_svc requires Person.
    let carol = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Person", "label": "Carol" })).await);
    ok(
        &reg,
        &hub,
        &op,
        "kg_fact_assert",
        json!({ "subject": carol, "predicate": "maintains_svc", "object": svc }),
    )
    .await;
    let e = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": actor, "merged": carol })).await;
    assert!(e.contains("invalid_endpoint_class"), "{e}");
    assert_eq!(live_same_as(&hub), 0);

    // 5) Subclass into superclass succeeds when all moved facts are valid on
    //    the superclass (homepage and depends_on_service subject have domain Thing).
    let proj_ok = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "CleanProj" })).await);
    ok(
        &reg,
        &hub,
        &op,
        "kg_fact_assert",
        json!({ "subject": proj_ok, "predicate": "homepage", "literal": "https://clean.example.test" }),
    )
    .await;
    ok(
        &reg,
        &hub,
        &op,
        "kg_fact_assert",
        json!({ "subject": proj_ok, "predicate": "depends_on_service", "object": svc }),
    )
    .await;
    let out = ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": thing, "merged": proj_ok })).await;
    assert_eq!(out["facts_moved"], 1, "{out}");
    assert_eq!(out["literals_moved"], 1, "{out}");

    // 6) Superclass into subclass (Thing -> Service) always preserves invariants.
    let thing2 = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Thing", "label": "SuperThing" })).await);
    ok(
        &reg,
        &hub,
        &op,
        "kg_fact_assert",
        json!({ "subject": thing2, "predicate": "homepage", "literal": "https://super.example.test" }),
    )
    .await;
    let out = ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": svc, "merged": thing2 })).await;
    assert_eq!(out["literals_moved"], 1, "{out}");
}

#[tokio::test]
async fn unmerge_canonicalizes_deduped_fact_endpoints_merged_since() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();

    let s = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "SurvivorProj" })).await);
    let m = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "MergedProj" })).await);
    let x = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Service", "label": "OldSvc" })).await);
    let y = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Service", "label": "NewSvc" })).await);
    let a1 = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Actor", "label": "OldOwner" })).await);
    let a2 = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Actor", "label": "NewOwner" })).await);

    // Both S and M share (depends_on_service -> X) and (A1 -> owns -> S/M), so
    // both of M's edges close on merge with new_id = None (deduped against S).
    for proj in [&s, &m] {
        ok(
            &reg,
            &hub,
            &op,
            "kg_fact_assert",
            json!({ "subject": proj, "predicate": "depends_on_service", "object": x }),
        )
        .await;
        ok(&reg, &hub, &op, "kg_fact_assert", json!({ "subject": a1, "predicate": "owns", "object": proj }))
            .await;
    }
    // Also give M a fact to Y that dedupes with S -> Y so when X later merges
    // into Y, unmerging M must not crash on duplicate (M, depends_on_service, Y).
    for proj in [&s, &m] {
        ok(
            &reg,
            &hub,
            &op,
            "kg_fact_assert",
            json!({ "subject": proj, "predicate": "depends_on_service", "object": y }),
        )
        .await;
    }

    let merged = ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": s, "merged": m })).await;
    assert_eq!(merged["facts_moved"], 0, "{merged}");
    assert_eq!(merged["facts_closed"], 3, "{merged}");

    // Merge X -> Y and A1 -> A2 while M is merged.
    ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": y, "merged": x })).await;
    ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a2, "merged": a1 })).await;

    // Unmerge M: deduped edges must restore against canonical Y and A2, and the
    // duplicate (M -> X and M -> Y both becoming M -> Y) collapses cleanly.
    let back = ok(&reg, &hub, &op, "kg_entity_unmerge", json!({ "entity": m })).await;
    assert_eq!(back["facts_restored"], 2, "{back}");
    assert_eq!(back["facts_kept_closed"], 1, "{back}");

    // Querying by either the merged id (X / A1) or canonical survivor (Y / A2)
    // finds the restored facts with canonical endpoints.
    for obj_filter in [&x, &y] {
        let rows = ok(
            &reg,
            &hub,
            &op,
            "kg_facts",
            json!({ "subject": m, "predicate": "depends_on_service", "object": obj_filter }),
        )
        .await["facts"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(rows.len(), 1, "filter object={obj_filter}: {rows:?}");
        assert_eq!(rows[0]["subject_id"], m.as_str());
        assert_eq!(rows[0]["object_id"], y.as_str());
    }
    for subj_filter in [&a1, &a2] {
        let rows = ok(
            &reg,
            &hub,
            &op,
            "kg_facts",
            json!({ "subject": subj_filter, "predicate": "owns", "object": m }),
        )
        .await["facts"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(rows.len(), 1, "filter subject={subj_filter}: {rows:?}");
        assert_eq!(rows[0]["subject_id"], a2.as_str());
        assert_eq!(rows[0]["object_id"], m.as_str());
    }
}

#[tokio::test]
async fn merge_and_unmerge_propagate_non_quota_reconcile_errors_and_tolerate_quota_limits() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();

    // Seed two org entities and an org memory note mentioning `BetaProj` (so
    // `reconcile_mentions_for_entity` attempts to assert a `refers_to` edge on
    // merge/unmerge).
    let a = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "AlphaProj" })).await);
    let b = id_of(&upsert(&reg, &hub, &op, json!({ "class": "Project", "label": "BetaProj" })).await);
    ok(
        &reg,
        &hub,
        &op,
        "memory_save",
        json!({
            "title": "Architecture note",
            "content": "Tracking project:BetaProj rollout.",
            "visibility": "org"
        }),
    )
    .await;

    // 1. Inject a non-quota SQL failure when `reconcile_mentions_for_entity`
    //    inserts a `refers_to` edge. `kg_entity_merge` must propagate the error
    //    and roll back the entire merge transaction atomically.
    hub.db()
        .write(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER test_fail_refers_to_insert \
                 BEFORE INSERT ON graph_edges \
                 WHEN NEW.kind = 'refers_to' \
                 BEGIN \
                     SELECT RAISE(ABORT, 'injected_reconcile_failure'); \
                 END;",
            )?;
            Ok(())
        })
        .unwrap();

    let err = refused(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a, "merged": b })).await;
    assert!(err.contains("injected_reconcile_failure"), "merge must propagate SQL reconcile error: {err}");
    assert_eq!(live_same_as(&hub), 0, "failed reconcile must roll back merge same_as edge");
    assert!(events(&hub, "agent.kg.entity_merged").is_empty(), "failed reconcile must roll back merge event");
    let got_b = ok(&reg, &hub, &op, "kg_entity_get", json!({ "id": b })).await;
    assert!(got_b.get("resolved_from").is_none(), "rolled-back merge must leave entity unmerged: {got_b}");

    // Drop trigger, merge cleanly, then re-install trigger to verify
    // `kg_entity_unmerge` also propagates non-quota reconcile errors and rolls back.
    hub.db()
        .write(|tx| {
            tx.execute_batch("DROP TRIGGER test_fail_refers_to_insert;")?;
            Ok(())
        })
        .unwrap();
    ok(&reg, &hub, &op, "kg_entity_merge", json!({ "survivor": a, "merged": b })).await;
    assert_eq!(live_same_as(&hub), 1);

    hub.db()
        .write(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER test_fail_refers_to_insert \
                 BEFORE INSERT ON graph_edges \
                 WHEN NEW.kind = 'refers_to' \
                 BEGIN \
                     SELECT RAISE(ABORT, 'injected_unmerge_reconcile_failure'); \
                 END;",
            )?;
            Ok(())
        })
        .unwrap();

    let unmerge_err = refused(&reg, &hub, &op, "kg_entity_unmerge", json!({ "entity": b })).await;
    assert!(
        unmerge_err.contains("injected_unmerge_reconcile_failure"),
        "unmerge must propagate SQL reconcile error: {unmerge_err}"
    );
    assert_eq!(live_same_as(&hub), 1, "failed reconcile must roll back unmerge");
    assert!(
        events(&hub, "agent.kg.entity_unmerged").is_empty(),
        "failed reconcile must roll back unmerge event"
    );

    // 2. Quota tolerance: when `graph_max_edges_per_org` is already reached by
    //    the merge's own `same_as` edge, `reconcile_mentions_for_entity` hits
    //    `graph_quota_exceeded` and is tolerated so merge and unmerge still commit.
    let dir2 = tempfile::tempdir().unwrap();
    let mut cfg2 = Config { human_identities: vec!["operator".into()], ..Config::default() };
    cfg2.home = dir2.path().to_path_buf();
    cfg2.db_path = Some(dir2.path().join("ua.db"));
    cfg2.graph_max_edges_per_org = 1;
    let hub2 = Hub::open(cfg2).unwrap();

    let a2 = id_of(&upsert(&reg, &hub2, &op, json!({ "class": "Project", "label": "QuotaAlpha" })).await);
    let b2 = id_of(&upsert(&reg, &hub2, &op, json!({ "class": "Project", "label": "QuotaBeta" })).await);
    ok(
        &reg,
        &hub2,
        &op,
        "memory_save",
        json!({
            "title": "Quota note",
            "content": "Tracking project:QuotaBeta under tight edge cap.",
            "visibility": "org"
        }),
    )
    .await;
    // Merge inserts the 1 allowed `same_as` edge, so subsequent mention reconcile
    // hits `graph_quota_exceeded` and must be skipped without aborting merge/unmerge.
    ok(&reg, &hub2, &op, "kg_entity_merge", json!({ "survivor": a2, "merged": b2 })).await;
    assert_eq!(live_same_as(&hub2), 1);
    ok(&reg, &hub2, &op, "kg_entity_unmerge", json!({ "entity": b2 })).await;
    assert_eq!(live_same_as(&hub2), 0);
}
