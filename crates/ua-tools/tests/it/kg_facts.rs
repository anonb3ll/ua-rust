//! Knowledge layer, slice K3 (`docs/knowledge-graph.md`, "Facts", "Evidence",
//! "Time and contradiction"): bitemporal facts, literals, evidence, invalidation
//! and contradiction routing, and the `kg_fact_assert` / `kg_fact_review` /
//! `kg_facts` tools.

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

async fn refused(reg: &Registry, hub: &Hub, who: &Caller, tool: &str, args: Value) -> String {
    let e = reg.call(hub, who, tool, args).await.unwrap_err();
    format!("{} {e}", e.reason_code().unwrap_or("-"))
}

async fn upsert(reg: &Registry, hub: &Hub, who: &Caller, class: &str, label: &str) -> Value {
    upsert_with(reg, hub, who, json!({ "class": class, "label": label })).await
}

async fn upsert_with(reg: &Registry, hub: &Hub, who: &Caller, args: Value) -> Value {
    reg.call(hub, who, "kg_entity_upsert", args).await.unwrap()["entity"].clone()
}

async fn assert_fact(reg: &Registry, hub: &Hub, who: &Caller, args: Value) -> Value {
    reg.call(hub, who, "kg_fact_assert", args).await.unwrap()
}

async fn read_facts(reg: &Registry, hub: &Hub, who: &Caller, args: Value) -> Vec<Value> {
    let v = reg.call(hub, who, "kg_facts", args).await.unwrap();
    v["facts"].as_array().unwrap().clone()
}

fn id_of(entity: &Value) -> String {
    entity["id"].as_str().unwrap().to_string()
}

#[allow(clippy::too_many_arguments)]
fn seed_predicate(
    hub: &Hub,
    org: &str,
    name: &str,
    domain: &str,
    range_class: Option<&str>,
    range_datatype: Option<&str>,
    cardinality: &str,
    auto_accept: bool,
) {
    let id = format!("P-{name}");
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO kg_predicates (id, org_id, name, inverse_name, domain_class, range_class, \
                 range_datatype, cardinality, temporal, symmetric, lifecycle, auto_accept, description, state, \
                 revision, proposed_by, proposed_by_kind, created_at, updated_at, published_by, published_at) \
                 VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, ?7, 1, 0, 'topical', ?8, '', 'published', 1, \
                 'builder-1', 'agent', ?9, ?9, 'operator', ?9)",
                rusqlite::params![
                    id,
                    org,
                    name,
                    domain,
                    range_class,
                    range_datatype,
                    cardinality,
                    if auto_accept { 1 } else { 0 },
                    now
                ],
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

fn near(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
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

// ---------------------------------------------------------------------------
// 1. Domains, ranges and literal datatypes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn predicate_domain_range_and_literal_types_are_enforced() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let ada = id_of(&upsert(&reg, &hub, &op, "Person", "Ada").await);
    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "migration").await);
    let svc = id_of(&upsert(&reg, &hub, &op, "Service", "billing").await);

    let bad = |args: Value| refused(&reg, &hub, &op, "kg_fact_assert", args);

    // Domain: Service is not an Actor.
    assert!(
        bad(json!({ "subject": svc, "predicate": "works_on", "object": proj }))
            .await
            .contains("invalid_endpoint_class")
    );
    // Range: Service is not Work.
    assert!(
        bad(json!({ "subject": ada, "predicate": "works_on", "object": svc }))
            .await
            .contains("invalid_endpoint_class")
    );
    // Valid, including a subclass object (Service is a Thing).
    assert_fact(&reg, &hub, &op, json!({ "subject": ada, "predicate": "works_on", "object": proj })).await;
    assert_fact(&reg, &hub, &op, json!({ "subject": ada, "predicate": "owns", "object": svc })).await;

    // depends_on_service: Thing -> Service; a Project object is refused, a
    // Service is accepted.
    assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": svc }),
    )
    .await;
    assert!(
        bad(json!({ "subject": proj, "predicate": "depends_on_service", "object": proj }))
            .await
            .contains("invalid_endpoint_class")
    );

    // Unknown/draft predicates are refused.
    assert!(
        bad(json!({ "subject": ada, "predicate": "no_such_predicate", "object": proj }))
            .await
            .contains("unknown_predicate")
    );
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO kg_predicates (id, org_id, name, domain_class, range_class, cardinality, temporal, \
                 symmetric, lifecycle, auto_accept, description, state, revision, proposed_by, proposed_by_kind, \
                 created_at, updated_at) \
                 VALUES ('P-draft', 'default', 'draft_pred', 'Thing', 'Thing', 'many', 1, 0, 'topical', 0, '', \
                 'draft', 1, 'builder-1', 'agent', ?1, ?1)",
                [now],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(
        bad(json!({ "subject": ada, "predicate": "draft_pred", "object": proj }))
            .await
            .contains("unknown_predicate")
    );

    // Wrong shape: entity predicate given a value, literal predicate given an object.
    assert!(
        bad(json!({ "subject": proj, "predicate": "depends_on_service", "literal": "x" }))
            .await
            .contains("invalid_endpoint_class")
    );
    seed_predicate(&hub, "default", "shape_string", "Thing", None, Some("string"), "many", false);
    assert!(
        bad(json!({ "subject": proj, "predicate": "shape_string", "object": svc }))
            .await
            .contains("invalid_endpoint_class")
    );

    // Every literal datatype accepts its own type and refuses another.
    let cases: &[(&str, &str, Value, Value)] = &[
        ("tag_string", "string", json!("hello"), json!(5)),
        ("tag_integer", "integer", json!(42), json!(3.5)),
        ("tag_decimal", "decimal", json!(3.5), json!("3.5")),
        ("tag_boolean", "boolean", json!(true), json!("true")),
        ("tag_date", "date", json!("2026-01-02"), json!("2026-13-45")),
        ("tag_url", "url", json!("https://example.com/page"), json!("not a url")),
        ("tag_json", "json", json!({"k": [1, 2]}), json!(null)),
    ];
    for (name, datatype, good, bad_value) in cases {
        seed_predicate(&hub, "default", name, "Thing", None, Some(datatype), "many", false);
        if *name != "tag_json" {
            assert!(
                bad(json!({ "subject": proj, "predicate": name, "literal": bad_value }))
                    .await
                    .contains("invalid_endpoint_class"),
                "{name} should refuse {bad_value}"
            );
        }
        let got =
            assert_fact(&reg, &hub, &op, json!({ "subject": proj, "predicate": name, "literal": good }))
                .await;
        assert_eq!(got["fact"]["kind"], "literal", "{name}");
        assert_eq!(got["fact"]["value"], *good, "{name}");
    }

    // Core literal predicate `homepage` (url).
    assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": svc, "predicate": "homepage", "literal": "https://example.com/billing" }),
    )
    .await;
    assert!(
        bad(json!({ "subject": svc, "predicate": "homepage", "literal": "nope" }))
            .await
            .contains("invalid_endpoint_class")
    );

    // Literals only on entity nodes: an operational task node is refused as an
    // endpoint class, not silently accepted.
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, asserted_by, asserted_by_kind, \
                 source_kind, source_ref, created_at, updated_at) \
                 VALUES ('TASK1', 'default', 'task', 'task-1', 'builder-1', 'agent', 'tool', 'test', ?1, ?1)",
                [ua_core::time::now()],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(
        bad(json!({ "subject": "TASK1", "predicate": "tag_string", "literal": "x" }))
            .await
            .contains("invalid_endpoint_class")
    );
}

// ---------------------------------------------------------------------------
// 2. World time and record time
// ---------------------------------------------------------------------------

#[tokio::test]
async fn world_time_and_record_time_filter_independently() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let ada = id_of(&upsert(&reg, &hub, &op, "Person", "Ada").await);
    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "migration").await);

    let made = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": ada, "predicate": "works_on", "object": proj,
            "world_from": "2026-01-01T00:00:00Z", "world_to": "2026-06-01T00:00:00+00:00",
            "confidence": 0.8
        }),
    )
    .await;
    assert_eq!(made["fact"]["state"], "active");
    assert_eq!(made["fact"]["world_from"], "2026-01-01T00:00:00+00:00");
    assert_eq!(made["fact"]["world_to"], "2026-06-01T00:00:00+00:00");
    let valid_from = made["fact"]["valid_from"].as_str().unwrap().to_string();
    assert!(near(made["fact"]["confidence"].as_f64().unwrap(), 0.8));

    let count = |args: Value| {
        let reg = &reg;
        let hub = &hub;
        let op = &op;
        async move { read_facts(reg, hub, op, args).await.len() }
    };

    // World-time views: inside, boundary (half-open end), before, after.
    assert_eq!(
        count(json!({ "subject": ada, "predicate": "works_on", "world_at": "2026-03-01T00:00:00Z" })).await,
        1
    );
    assert_eq!(
        count(json!({ "subject": ada, "predicate": "works_on", "world_at": "2026-01-01T00:00:00Z" })).await,
        1
    );
    assert_eq!(
        count(json!({ "subject": ada, "predicate": "works_on", "world_at": "2026-06-01T00:00:00Z" })).await,
        0
    );
    assert_eq!(
        count(json!({ "subject": ada, "predicate": "works_on", "world_at": "2026-07-01T00:00:00Z" })).await,
        0
    );
    assert_eq!(
        count(json!({ "subject": ada, "predicate": "works_on", "world_at": "2025-12-31T23:59:59Z" })).await,
        0
    );

    // Record-time views: before ua knew it, at the instant, later.
    assert_eq!(
        count(json!({ "subject": ada, "predicate": "works_on", "as_of": "2000-01-01T00:00:00Z" })).await,
        0
    );
    assert_eq!(count(json!({ "subject": ada, "predicate": "works_on", "as_of": valid_from })).await, 1);
    assert_eq!(
        count(json!({ "subject": ada, "predicate": "works_on", "as_of": "2099-01-01T00:00:00Z" })).await,
        1
    );

    // Literal facts carry the same axes and filters.
    let lit = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "started_on", "literal": "2026-01-02",
            "world_from": "2026-01-02T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(lit["fact"]["kind"], "literal");
    assert_eq!(
        count(json!({ "subject": proj, "predicate": "started_on", "literal": "2026-01-02",
                      "world_at": "2026-01-03T00:00:00Z" }))
        .await,
        1
    );
    assert_eq!(
        count(json!({ "subject": proj, "predicate": "started_on", "literal": "2026-01-02",
                      "world_at": "2026-01-01T00:00:00Z" }))
        .await,
        0
    );

    // Malformed timestamps and inverted world intervals are refused.
    let bad = |world: Value| {
        let reg = &reg;
        let hub = &hub;
        let op = &op;
        let ada = ada.clone();
        let proj = proj.clone();
        async move {
            refused(
                reg,
                hub,
                op,
                "kg_fact_assert",
                json!({ "subject": ada, "predicate": "works_on", "object": proj, "world_from": world }),
            )
            .await
        }
    };
    assert!(bad(json!("not-a-time")).await.contains("invalid"));
    let inverted = refused(
        &reg,
        &hub,
        &op,
        "kg_fact_assert",
        json!({ "subject": ada, "predicate": "owns", "object": proj,
                "world_from": "2026-06-01T00:00:00Z", "world_to": "2026-01-01T00:00:00Z" }),
    )
    .await;
    assert!(inverted.contains("world_to"), "{inverted}");
}

// ---------------------------------------------------------------------------
// 3. Confidence and evidence
// ---------------------------------------------------------------------------

#[tokio::test]
async fn confidence_is_noisy_or_and_capped_for_model_extraction() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "migration").await);
    let names = ["one", "two", "three", "four", "five"];
    let mut svcs = Vec::new();
    for name in names {
        svcs.push(id_of(&upsert(&reg, &hub, &op, "Service", name).await));
    }
    seed_episode(&hub, DEFAULT_ORG, "ep-a", "org", None);
    seed_episode(&hub, DEFAULT_ORG, "ep-b", "org", None);

    // 1 - (1-0.5)(1-0.5) = 0.75
    let f1 = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "depends_on_service", "object": svcs[0],
            "sources": [
                { "episode_id": "ep-a", "span": {"line": 1}, "extractor": "structural",
                  "extractor_version": "1", "confidence": 0.5 },
                { "episode_id": "ep-b", "span": {"line": 2}, "extractor": "structural",
                  "extractor_version": "1", "confidence": 0.5 }
            ]
        }),
    )
    .await;
    assert_eq!(f1["fact"]["state"], "active");
    assert!(near(f1["fact"]["confidence"].as_f64().unwrap(), 0.75), "{f1}");
    assert_eq!(f1["fact"]["sources"].as_array().unwrap().len(), 2);
    assert_eq!(f1["fact"]["sources"][0]["span"]["line"], 1);
    assert_eq!(f1["fact"]["sources"][0]["extractor"], "structural");

    // 1 - (1-0.9)(1-0.9) = 0.99
    let f2 = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "depends_on_service", "object": svcs[1],
            "sources": [
                { "episode_id": "ep-a", "extractor": "structural", "extractor_version": "1", "confidence": 0.9 },
                { "episode_id": "ep-b", "extractor": "structural", "extractor_version": "1", "confidence": 0.9 }
            ]
        }),
    )
    .await;
    assert!(near(f2["fact"]["confidence"].as_f64().unwrap(), 0.99), "{f2}");

    // 1 - (1-0.95)(1-0.95) = 0.9975, capped at 0.99 because a source is model.
    let f3 = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "depends_on_service", "object": svcs[2],
            "sources": [
                { "episode_id": "ep-a", "extractor": "model", "extractor_version": "m1", "confidence": 0.95 },
                { "episode_id": "ep-b", "extractor": "model", "extractor_version": "m1", "confidence": 0.95 }
            ]
        }),
    )
    .await;
    assert!(near(f3["fact"]["confidence"].as_f64().unwrap(), 0.99), "{f3}");

    // The read returns confidence and visible evidence rows.
    let listed = read_facts(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": svcs[0] }),
    )
    .await;
    assert_eq!(listed.len(), 1);
    assert!(near(listed[0]["confidence"].as_f64().unwrap(), 0.75));
    assert_eq!(listed[0]["sources"].as_array().unwrap().len(), 2);

    // Refusals: duplicate source, confidence with sources, out-of-range
    // confidence, non-object span, empty episode id.
    let bad = |args: Value| {
        let reg = &reg;
        let hub = &hub;
        let op = &op;
        async move { refused(reg, hub, op, "kg_fact_assert", args).await }
    };
    let src = |episode: &str, extractor: &str, confidence: f64| {
        json!({ "episode_id": episode, "extractor": extractor, "extractor_version": "1",
                "confidence": confidence })
    };
    assert!(
        bad(json!({ "subject": proj, "predicate": "depends_on_service", "object": svcs[3],
                    "sources": [src("ep-a", "structural", 0.5), src("ep-a", "structural", 0.5)] }))
        .await
        .contains("duplicate_source")
    );
    assert!(
        bad(json!({ "subject": proj, "predicate": "depends_on_service", "object": svcs[3],
                    "confidence": 0.5, "sources": [src("ep-a", "structural", 0.5)] }))
        .await
        .contains("either confidence or sources")
    );
    assert!(
        bad(json!({ "subject": proj, "predicate": "depends_on_service", "object": svcs[3],
                    "sources": [src("ep-a", "structural", 1.5)] }))
        .await
        .contains("confidence")
    );
    assert!(
        bad(json!({ "subject": proj, "predicate": "depends_on_service", "object": svcs[3],
                    "sources": [ { "episode_id": "ep-a", "span": [1], "extractor": "structural",
                                   "extractor_version": "1", "confidence": 0.5 } ] }))
        .await
        .contains("span")
    );
    assert!(
        bad(json!({ "subject": proj, "predicate": "depends_on_service", "object": svcs[3],
                    "sources": [src("", "structural", 0.5)] }))
        .await
        .contains("episode_id")
    );
}

// ---------------------------------------------------------------------------
// 4. State: proposed vs active vs auto_accept
// ---------------------------------------------------------------------------

#[tokio::test]
async fn agents_propose_facts_operators_assert_active_and_auto_accept_activates() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let a = agent("builder-1");
    let op = operator();
    let ada = id_of(&upsert(&reg, &hub, &a, "Person", "Ada").await);
    let proj = id_of(&upsert(&reg, &hub, &a, "Project", "migration").await);
    let s1 = id_of(&upsert(&reg, &hub, &a, "Service", "one").await);
    let s2 = id_of(&upsert(&reg, &hub, &a, "Service", "two").await);
    let s3 = id_of(&upsert(&reg, &hub, &a, "Service", "three").await);

    // An agent's direct assertion on a core predicate (auto_accept = false) is
    // proposed.
    let proposed = assert_fact(
        &reg,
        &hub,
        &a,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": s1 }),
    )
    .await;
    assert_eq!(proposed["fact"]["state"], "proposed");
    assert_eq!(proposed["fact"]["asserted_by"], "builder-1");
    assert_eq!(
        read_facts(&reg, &hub, &a, json!({ "subject": proj, "predicate": "depends_on_service" })).await.len(),
        0
    );
    let with_proposed = read_facts(
        &reg,
        &hub,
        &a,
        json!({ "subject": proj, "predicate": "depends_on_service", "include_proposed": true }),
    )
    .await;
    assert_eq!(with_proposed.len(), 1);
    assert_eq!(with_proposed[0]["state"], "proposed");

    // A verified human operator writes an active fact directly.
    let active = assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": s2 }),
    )
    .await;
    assert_eq!(active["fact"]["state"], "active");
    let live =
        read_facts(&reg, &hub, &a, json!({ "subject": proj, "predicate": "depends_on_service" })).await;
    assert_eq!(live.len(), 1);
    assert_eq!(live[0]["id"], active["fact"]["id"]);

    // A predicate with auto_accept = true activates a non-model agent fact.
    seed_predicate(&hub, DEFAULT_ORG, "relates_to", "Thing", Some("Thing"), None, "many", true);
    let auto =
        assert_fact(&reg, &hub, &a, json!({ "subject": proj, "predicate": "relates_to", "object": s1 }))
            .await;
    assert_eq!(auto["fact"]["state"], "active");

    // A model-extracted assertion stays proposed even with auto_accept.
    seed_episode(&hub, DEFAULT_ORG, "ep-m", "org", None);
    let model = assert_fact(
        &reg,
        &hub,
        &a,
        json!({
            "subject": proj, "predicate": "relates_to", "object": s2,
            "sources": [ { "episode_id": "ep-m", "extractor": "model", "extractor_version": "m1",
                           "confidence": 0.9 } ]
        }),
    )
    .await;
    assert_eq!(model["fact"]["state"], "proposed");
    assert!(near(model["fact"]["confidence"].as_f64().unwrap(), 0.9));

    // A structural-extracted assertion on an auto_accept predicate is active.
    let structural = assert_fact(
        &reg,
        &hub,
        &a,
        json!({
            "subject": proj, "predicate": "relates_to", "object": s3,
            "sources": [ { "episode_id": "ep-m", "extractor": "structural", "extractor_version": "1",
                           "confidence": 0.8 } ]
        }),
    )
    .await;
    assert_eq!(structural["fact"]["state"], "active");

    // Core works_on remains proposed for an agent.
    let proposed2 =
        assert_fact(&reg, &hub, &a, json!({ "subject": ada, "predicate": "works_on", "object": proj })).await;
    assert_eq!(proposed2["fact"]["state"], "proposed");
}

// ---------------------------------------------------------------------------
// 5. Review, self-review refusal, rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn only_a_reviewer_accepts_or_rejects_and_never_their_own_fact() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let a = agent("builder-1");
    let other = agent("builder-2");
    let op = operator();
    let proj = id_of(&upsert(&reg, &hub, &a, "Project", "migration").await);
    let s1 = id_of(&upsert(&reg, &hub, &a, "Service", "one").await);
    let s2 = id_of(&upsert(&reg, &hub, &a, "Service", "two").await);
    let s3 = id_of(&upsert(&reg, &hub, &a, "Service", "three").await);

    let p1 = assert_fact(
        &reg,
        &hub,
        &a,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": s1 }),
    )
    .await;
    let old_id = p1["fact"]["id"].as_str().unwrap().to_string();
    assert_eq!(p1["fact"]["state"], "proposed");

    // Another agent holds no reviewer authority.
    let e = reg
        .call(&hub, &other, "kg_fact_review", json!({ "fact_id": old_id, "decision": "accept" }))
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("authority_required"), "{e}");

    // The reviewer profile is denied the write tool at admission, but can read.
    let reviewer = caller("reviewer-1", ActorKind::Agent, Profile::Reviewer, DEFAULT_ORG);
    let e = reg
        .call(&hub, &reviewer, "kg_fact_review", json!({ "fact_id": old_id, "decision": "accept" }))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "denied", "{e}");
    reg.call(&hub, &reviewer, "kg_facts", json!({})).await.unwrap();

    // The operator accepts: the proposed row closes and an active successor
    // row is written with its content preserved.
    let accepted = reg
        .call(&hub, &op, "kg_fact_review", json!({ "fact_id": old_id, "decision": "accept" }))
        .await
        .unwrap();
    assert_eq!(accepted["decision"], "accepted");
    assert_eq!(accepted["fact"]["state"], "active");
    assert_eq!(accepted["accepted_from"], old_id.as_str());
    let new_id = accepted["fact"]["id"].as_str().unwrap().to_string();
    assert_ne!(new_id, old_id);
    assert_eq!(accepted["fact"]["object_id"], s1.as_str());
    let live =
        read_facts(&reg, &hub, &a, json!({ "subject": proj, "predicate": "depends_on_service" })).await;
    assert_eq!(live.len(), 1);
    assert_eq!(live[0]["id"], new_id.as_str());
    assert_eq!(live[0]["state"], "active");

    // A second proposed fact can be rejected; its row closes and disappears
    // from both live reads.
    let p2 = assert_fact(
        &reg,
        &hub,
        &a,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": s2 }),
    )
    .await;
    let p2_id = p2["fact"]["id"].as_str().unwrap().to_string();
    let rejected = reg
        .call(
            &hub,
            &op,
            "kg_fact_review",
            json!({ "fact_id": p2_id, "decision": "reject", "reason": "wrong" }),
        )
        .await
        .unwrap();
    assert_eq!(rejected["decision"], "rejected");
    assert!(rejected["fact"]["valid_to"].is_string(), "{rejected}");
    assert_eq!(
        read_facts(
            &reg,
            &hub,
            &a,
            json!({ "subject": proj, "predicate": "depends_on_service", "include_proposed": true })
        )
        .await
        .len(),
        1
    );

    // Self-review is refused: an agent under a caller label that matches the
    // reviewer's principal cannot have its own fact accepted.
    let same_label_agent = agent("operator");
    let p3 = assert_fact(
        &reg,
        &hub,
        &same_label_agent,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": s3 }),
    )
    .await;
    let p3_id = p3["fact"]["id"].as_str().unwrap().to_string();
    let e = reg
        .call(&hub, &op, "kg_fact_review", json!({ "fact_id": p3_id, "decision": "accept" }))
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("self_review_forbidden"), "{e}");

    // Reviewing a closed or missing fact is refused cleanly.
    let e = reg
        .call(&hub, &op, "kg_fact_review", json!({ "fact_id": p2_id, "decision": "accept" }))
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("fact_not_open"), "{e}");
    let e = reg
        .call(&hub, &op, "kg_fact_review", json!({ "fact_id": "NOPE", "decision": "accept" }))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "not_found", "{e}");

    // Both acceptance and rejection are in the ledger.
    assert_eq!(events(&hub, "agent.kg.fact_accepted").len(), 1);
    assert_eq!(events(&hub, "agent.kg.fact_invalidated").len(), 1);
}

// ---------------------------------------------------------------------------
// 6. Cardinality one invalidation and history
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cardinality_one_invalidates_a_later_fact_bitemporally() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "migration").await);
    let p1 = id_of(&upsert(&reg, &hub, &op, "Place", "us-east").await);
    let p2 = id_of(&upsert(&reg, &hub, &op, "Place", "eu-west").await);
    seed_episode(&hub, DEFAULT_ORG, "ep-1", "org", None);

    let old = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "located_in", "object": p1,
            "world_from": "2026-01-01T00:00:00Z",
            "sources": [ { "episode_id": "ep-1", "extractor": "structural", "extractor_version": "1",
                           "confidence": 0.8 } ]
        }),
    )
    .await;
    let old_id = old["fact"]["id"].as_str().unwrap().to_string();
    let old_valid_from = old["fact"]["valid_from"].as_str().unwrap().to_string();
    assert!(near(old["fact"]["confidence"].as_f64().unwrap(), 0.8));

    // Distinct whole-second record times so the old row's closed record
    // interval is non-empty for the as_of check.
    std::thread::sleep(std::time::Duration::from_millis(1100));

    let new = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "located_in", "object": p2,
            "world_from": "2026-03-01T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(new["fact"]["state"], "active");
    let new_id = new["fact"]["id"].as_str().unwrap().to_string();
    assert_eq!(new["invalidated"], json!([old_id.as_str()]));
    assert!(new.get("contradiction").is_none(), "{new}");

    // Live facts: the replacement copy (old object, world_to = new start) and
    // the new active fact.
    let live = read_facts(&reg, &hub, &op, json!({ "subject": proj, "predicate": "located_in" })).await;
    assert_eq!(live.len(), 2, "{live:?}");
    let copy = live.iter().find(|f| f["object_id"] == p1.as_str()).unwrap();
    assert_eq!(copy["world_from"], "2026-01-01T00:00:00+00:00");
    assert_eq!(copy["world_to"], "2026-03-01T00:00:00+00:00");
    assert_eq!(copy["state"], "active");
    assert!(copy["valid_to"].is_null());
    assert_ne!(copy["id"], old_id.as_str(), "the replacement is a new row");
    assert_eq!(copy["sources"].as_array().unwrap().len(), 1, "live sources copied");
    assert_eq!(live.iter().find(|f| f["object_id"] == p2.as_str()).unwrap()["id"], new_id.as_str());
    let copy_id = copy["id"].as_str().unwrap().to_string();

    // World-time views split cleanly at the new start.
    let feb = read_facts(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "located_in", "world_at": "2026-02-01T00:00:00Z" }),
    )
    .await;
    assert_eq!(feb.len(), 1);
    assert_eq!(feb[0]["object_id"], p1.as_str());
    let apr = read_facts(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "located_in", "world_at": "2026-04-01T00:00:00Z" }),
    )
    .await;
    assert_eq!(apr.len(), 1);
    assert_eq!(apr[0]["object_id"], p2.as_str());

    // Record-time history: as_of before the invalidation returns the original
    // closed row with its unbounded world time.
    let past = read_facts(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "located_in", "as_of": old_valid_from }),
    )
    .await;
    assert_eq!(past.len(), 1, "{past:?}");
    assert_eq!(past[0]["id"], old_id.as_str());
    assert_eq!(past[0]["object_id"], p1.as_str());
    assert!(past[0]["world_to"].is_null());

    // The invalidation event names both the old row and its replacement.
    let inv = events(&hub, "agent.kg.fact_invalidated");
    assert_eq!(inv.len(), 1);
    let payload: Value = serde_json::from_str(&inv[0].1).unwrap();
    assert_eq!(payload["fact_id"], old_id.as_str());
    assert_eq!(payload["replacement_id"], copy_id.as_str());
    assert_eq!(payload["new_fact_id"], new_id.as_str());
    assert_eq!(payload["reason"], "superseded_later_world_time");
    assert_eq!(payload["predicate"], "located_in");
}

// ---------------------------------------------------------------------------
// 7. Cardinality many never invalidates
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cardinality_many_keeps_overlapping_facts() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "migration").await);
    let s1 = id_of(&upsert(&reg, &hub, &op, "Service", "one").await);
    let s2 = id_of(&upsert(&reg, &hub, &op, "Service", "two").await);

    let a = assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": s1,
                "world_from": "2026-01-01T00:00:00Z", "world_to": "2026-12-01T00:00:00Z" }),
    )
    .await;
    let b = assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": s2,
                "world_from": "2026-01-01T00:00:00Z", "world_to": "2026-12-01T00:00:00Z" }),
    )
    .await;
    assert!(b.get("invalidated").is_none(), "{b}");
    assert!(b.get("contradiction").is_none(), "{b}");
    let live =
        read_facts(&reg, &hub, &op, json!({ "subject": proj, "predicate": "depends_on_service" })).await;
    assert_eq!(live.len(), 2);
    assert!(live.iter().any(|f| f["id"] == a["fact"]["id"]));
    let contradicts: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT count(*) FROM graph_edges WHERE kind = 'contradicts'", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(contradicts, 0);
}

// ---------------------------------------------------------------------------
// 8. Contradiction routing for same/older world starts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn same_or_older_starts_route_contradictions_instead_of_invalidating() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let a = agent("builder-1");
    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "migration").await);
    let p1 = id_of(&upsert(&reg, &hub, &op, "Place", "one").await);
    let p2 = id_of(&upsert(&reg, &hub, &op, "Place", "two").await);
    let p3 = id_of(&upsert(&reg, &hub, &op, "Place", "three").await);
    let p4 = id_of(&upsert(&reg, &hub, &op, "Place", "four").await);

    let first = assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "located_in", "object": p1,
                "world_from": "2026-06-01T00:00:00Z" }),
    )
    .await;
    let first_id = first["fact"]["id"].as_str().unwrap().to_string();

    // Same world_from: neither invalidates; a proposed contradicts edge links
    // the two object entities and records both fact ids.
    let same = assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "located_in", "object": p2,
                "world_from": "2026-06-01T00:00:00Z" }),
    )
    .await;
    let second_id = same["fact"]["id"].as_str().unwrap().to_string();
    assert!(same.get("invalidated").is_none(), "{same}");
    assert_eq!(same["contradiction"], "proposed_contradicts_edge");
    let edge_id = same["contradiction_edge_id"].as_str().unwrap().to_string();
    let (kind, state, src, dst, meta): (String, String, String, String, String) = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT kind, state, src_id, dst_id, meta_json FROM graph_edges WHERE id = ?1",
                [&edge_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?)
        })
        .unwrap();
    assert_eq!((kind.as_str(), state.as_str()), ("contradicts", "proposed"));
    assert_eq!((src.as_str(), dst.as_str()), (p2.as_str(), p1.as_str()));
    let meta: Value = serde_json::from_str(&meta).unwrap();
    assert!(meta["contradicts_facts"].as_array().unwrap().contains(&json!(first_id)));
    assert!(meta["contradicts_facts"].as_array().unwrap().contains(&json!(second_id)));
    assert_eq!(meta["predicate_id"], "core:located_in");

    // Older start: still a contradiction, not an invalidation.
    let older = assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "located_in", "object": p3,
                "world_from": "2026-02-01T00:00:00Z" }),
    )
    .await;
    assert!(older.get("invalidated").is_none(), "{older}");
    assert_eq!(older["contradiction"], "proposed_contradicts_edge");
    let all_active = read_facts(&reg, &hub, &op, json!({ "subject": proj, "predicate": "located_in" })).await;
    assert_eq!(all_active.len(), 3, "all three active facts stay live");

    // A proposed (agent) later fact does not invalidate an active one; it is
    // proposed and gets a contradiction route.
    let proposed = assert_fact(
        &reg,
        &hub,
        &a,
        json!({ "subject": proj, "predicate": "located_in", "object": p4,
                "world_from": "2027-01-01T00:00:00Z" }),
    )
    .await;
    assert_eq!(proposed["fact"]["state"], "proposed");
    assert!(proposed.get("invalidated").is_none(), "{proposed}");
    assert_eq!(proposed["contradiction"], "proposed_contradicts_edge");
    let still = read_facts(&reg, &hub, &op, json!({ "subject": proj, "predicate": "located_in" })).await;
    assert_eq!(still.len(), 3, "active facts were not invalidated by a proposed fact");

    // Literal-valued conflict: there is no object node to connect, so the new
    // literal stays (active for an operator) with a contradiction note.
    let l1 = assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "started_on", "literal": "2026-01-01",
                "world_from": "2026-01-01T00:00:00Z" }),
    )
    .await;
    let l1_id = l1["fact"]["id"].as_str().unwrap().to_string();
    let l2 = assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "started_on", "literal": "2026-02-01",
                "world_from": "2026-01-01T00:00:00Z" }),
    )
    .await;
    assert!(l2.get("invalidated").is_none(), "{l2}");
    assert_eq!(l2["contradiction"], "proposed_fact");
    let l2_id = l2["fact"]["id"].as_str().unwrap();
    let meta: String = hub
        .db()
        .read(|c| Ok(c.query_row("SELECT meta_json FROM kg_literals WHERE id = ?1", [l2_id], |r| r.get(0))?))
        .unwrap();
    let meta: Value = serde_json::from_str(&meta).unwrap();
    assert_eq!(meta["contradicts_facts"], json!([l1_id]));
}

// ---------------------------------------------------------------------------
// 9. Per-link filtering and evidence-follows-source
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hidden_endpoints_and_hidden_sources_filter_facts() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let a1 = agent("builder-1");
    let a2 = agent("builder-2");

    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "migration").await);
    let pub_svc = id_of(&upsert(&reg, &hub, &op, "Service", "public-svc").await);
    let priv_svc = id_of(
        &upsert_with(
            &reg,
            &hub,
            &op,
            json!({ "class": "Service", "label": "private-svc", "visibility": "private" }),
        )
        .await,
    );
    let pub2 = id_of(&upsert(&reg, &hub, &op, "Service", "public-two").await);
    let pub3 = id_of(&upsert(&reg, &hub, &op, "Service", "public-three").await);

    // Two active facts: one with public endpoints, one whose object is the
    // operator's private service.
    let f_pub = assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": pub_svc }),
    )
    .await;
    let f_pub_id = f_pub["fact"]["id"].as_str().unwrap().to_string();
    assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": priv_svc }),
    )
    .await;
    assert_eq!(
        read_facts(&reg, &hub, &op, json!({ "predicate": "depends_on_service" })).await.len(),
        2,
        "the operator sees both"
    );
    let theirs = read_facts(&reg, &hub, &a1, json!({ "predicate": "depends_on_service" })).await;
    assert_eq!(theirs.len(), 1, "a fact with a hidden object is hidden: {theirs:?}");
    assert_eq!(theirs[0]["id"], f_pub_id.as_str());
    let theirs2 = read_facts(&reg, &hub, &a2, json!({ "predicate": "depends_on_service" })).await;
    assert_eq!(theirs2.len(), 1);
    // A hidden private entity cannot be probed as a subject either.
    let e = refused(&reg, &hub, &a1, "kg_facts", json!({ "subject": priv_svc })).await;
    assert!(e.contains("not found"), "{e}");

    // Evidence follows its source: an episode private to builder-1 is hidden
    // from the operator.
    seed_episode(&hub, DEFAULT_ORG, "ep-agent", "private", Some(("agent", "builder-1")));
    seed_episode(&hub, DEFAULT_ORG, "ep-org", "org", None);
    let hidden_source = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "part_of", "object": pub2,
            "sources": [ { "episode_id": "ep-agent", "extractor": "structural", "extractor_version": "1",
                           "confidence": 0.7 } ]
        }),
    )
    .await;
    let hidden_id = hidden_source["fact"]["id"].as_str().unwrap().to_string();
    let mixed = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "part_of", "object": pub3,
            "sources": [
                { "episode_id": "ep-agent", "extractor": "structural", "extractor_version": "1",
                  "confidence": 0.6 },
                { "episode_id": "ep-org", "extractor": "structural", "extractor_version": "1",
                  "confidence": 0.5 }
            ]
        }),
    )
    .await;
    let mixed_id = mixed["fact"]["id"].as_str().unwrap().to_string();

    // The operator cannot see the private episode, so the all-hidden-source
    // fact is hidden and the mixed fact shows only its visible source.
    let op_sees = read_facts(&reg, &hub, &op, json!({ "subject": proj, "predicate": "part_of" })).await;
    assert_eq!(op_sees.len(), 1, "{op_sees:?}");
    assert_eq!(op_sees[0]["id"], mixed_id.as_str());
    assert_eq!(op_sees[0]["sources"].as_array().unwrap().len(), 1);
    assert_eq!(op_sees[0]["sources"][0]["episode_id"], "ep-org");
    assert_eq!(op_sees[0]["sources"][0]["confidence"], json!(0.5));

    // builder-1 can see their private episode, so both facts are visible with
    // all sources.
    let a_sees = read_facts(&reg, &hub, &a1, json!({ "subject": proj, "predicate": "part_of" })).await;
    assert_eq!(a_sees.len(), 2, "{a_sees:?}");
    let seen_hidden = a_sees.iter().find(|f| f["id"] == hidden_id.as_str()).unwrap();
    assert_eq!(seen_hidden["sources"].as_array().unwrap().len(), 1);
    let seen_mixed = a_sees.iter().find(|f| f["id"] == mixed_id.as_str()).unwrap();
    assert_eq!(seen_mixed["sources"].as_array().unwrap().len(), 2);
    // The mixed fact's confidence reflects all live sources (0.6, 0.5 -> 0.8).
    assert!(near(seen_mixed["confidence"].as_f64().unwrap(), 0.8));
}

// ---------------------------------------------------------------------------
// 9b. Conflict routing, duplicates and review respect fact visibility
// ---------------------------------------------------------------------------

#[tokio::test]
async fn conflict_routing_duplicates_and_review_ignore_hidden_facts() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let a1 = agent("builder-1");
    let a2 = agent("builder-2");

    seed_predicate(&hub, DEFAULT_ORG, "primary_service", "Project", Some("Service"), None, "one", true);
    seed_predicate(&hub, DEFAULT_ORG, "diagram_url", "Project", None, Some("string"), "one", true);
    seed_predicate(&hub, DEFAULT_ORG, "one_liner", "Project", None, Some("string"), "one", false);
    seed_predicate(&hub, DEFAULT_ORG, "backup_service", "Project", Some("Service"), None, "one", false);

    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "migration").await);
    let pub_svc = id_of(&upsert(&reg, &hub, &op, "Service", "public-svc").await);
    let priv_svc = id_of(
        &upsert_with(
            &reg,
            &hub,
            &op,
            json!({ "class": "Service", "label": "private-svc", "visibility": "private" }),
        )
        .await,
    );

    // (1) Hidden endpoint: the operator's active fact points at its own
    // private service, which builder-1 cannot see.
    let hidden_edge = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "primary_service", "object": priv_svc,
            "world_from": "2026-01-01T00:00:00Z"
        }),
    )
    .await;
    let hidden_edge_id = hidden_edge["fact"]["id"].as_str().unwrap().to_string();
    assert_eq!(hidden_edge["fact"]["state"], "active");

    // A conflicting active assertion from builder-1 must neither invalidate
    // the hidden fact nor leak its id or entity through contradiction routing.
    let by_a1 = assert_fact(
        &reg,
        &hub,
        &a1,
        json!({
            "subject": proj, "predicate": "primary_service", "object": pub_svc,
            "world_from": "2026-02-01T00:00:00Z"
        }),
    )
    .await;
    assert!(by_a1.get("invalidated").is_none(), "nothing is invalidated: {by_a1}");
    assert_eq!(by_a1["contradiction"], Value::Null, "{by_a1}");
    assert_eq!(by_a1["contradiction_edge_id"], Value::Null, "{by_a1}");
    assert_eq!(by_a1["fact"]["state"], "active");

    // Same fence on the proposed (contradicts-edge) path: builder-1's proposed
    // assertion under a non-auto-accepted predicate must not create an edge
    // touching the private service or naming the hidden fact.
    assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "backup_service", "object": priv_svc,
            "world_from": "2026-01-01T00:00:00Z"
        }),
    )
    .await;
    let proposed = assert_fact(
        &reg,
        &hub,
        &a1,
        json!({
            "subject": proj, "predicate": "backup_service", "object": pub_svc,
            "world_from": "2026-02-01T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(proposed["fact"]["state"], "proposed");
    assert!(proposed.get("invalidated").is_none(), "nothing is invalidated: {proposed}");
    assert_eq!(proposed["contradiction"], Value::Null, "{proposed}");
    assert_eq!(proposed["contradiction_edge_id"], Value::Null, "{proposed}");
    let contradicts: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM graph_edges WHERE kind = 'contradicts'", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(contradicts, 0, "no contradicts edge may touch a hidden fact");

    let op_live =
        read_facts(&reg, &hub, &op, json!({ "subject": proj, "predicate": "primary_service" })).await;
    assert_eq!(op_live.len(), 2, "both facts stay live for the operator: {op_live:?}");
    assert!(op_live.iter().any(|f| f["id"] == hidden_edge_id.as_str()));
    let a1_live =
        read_facts(&reg, &hub, &a1, json!({ "subject": proj, "predicate": "primary_service" })).await;
    assert_eq!(a1_live.len(), 1, "builder-1 sees only its own fact: {a1_live:?}");

    // (2) All-hidden sources: the operator's active literal fact rests on an
    // episode private to builder-1, so builder-2 cannot see it.
    seed_episode(&hub, DEFAULT_ORG, "ep-agent", "private", Some(("agent", "builder-1")));
    let hidden_lit = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "diagram_url", "literal": "https://example.com/private",
            "world_from": "2026-01-01T00:00:00Z",
            "sources": [ { "episode_id": "ep-agent", "extractor": "structural",
                           "extractor_version": "1", "confidence": 0.9 } ]
        }),
    )
    .await;
    let hidden_lit_id = hidden_lit["fact"]["id"].as_str().unwrap().to_string();
    assert_eq!(hidden_lit["fact"]["state"], "active");

    let by_a2 = assert_fact(
        &reg,
        &hub,
        &a2,
        json!({
            "subject": proj, "predicate": "diagram_url", "literal": "https://example.com/public",
            "world_from": "2026-02-01T00:00:00Z"
        }),
    )
    .await;
    assert!(by_a2.get("invalidated").is_none(), "nothing is invalidated: {by_a2}");
    assert_eq!(by_a2["contradiction"], Value::Null, "{by_a2}");
    assert_eq!(by_a2["contradiction_edge_id"], Value::Null, "{by_a2}");
    let new_lit_id = by_a2["fact"]["id"].as_str().unwrap();
    let meta: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT meta_json FROM kg_literals WHERE org_id = ?1 AND id = ?2",
                rusqlite::params![DEFAULT_ORG, new_lit_id],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(meta, "{}", "the new fact must not carry contradicts_facts naming a hidden fact");

    let a1_home = read_facts(&reg, &hub, &a1, json!({ "subject": proj, "predicate": "diagram_url" })).await;
    assert_eq!(a1_home.len(), 2, "builder-1 sees both its private-source fact and the new one: {a1_home:?}");
    let a2_home = read_facts(&reg, &hub, &a2, json!({ "subject": proj, "predicate": "diagram_url" })).await;
    assert_eq!(a2_home.len(), 1, "{a2_home:?}");
    let op_home = read_facts(&reg, &hub, &op, json!({ "subject": proj, "predicate": "diagram_url" })).await;
    assert_eq!(op_home.len(), 1, "the all-hidden-source fact stays hidden from the operator: {op_home:?}");

    // (3) A duplicate refusal must not name a hidden existing fact.
    let dup = refused(
        &reg,
        &hub,
        &a2,
        "kg_fact_assert",
        json!({ "subject": proj, "predicate": "diagram_url", "literal": "https://example.com/private" }),
    )
    .await;
    assert!(dup.contains("duplicate_fact"), "{dup}");
    assert!(!dup.contains(&hidden_lit_id), "the refusal must not name the hidden fact: {dup}");

    // (4) A reviewer cannot review a fact hidden from it: not_found, and the
    // proposed fact stays open.
    let hidden_prop = assert_fact(
        &reg,
        &hub,
        &a1,
        json!({
            "subject": proj, "predicate": "one_liner", "literal": "builder-one-only",
            "world_from": "2026-01-01T00:00:00Z",
            "sources": [ { "episode_id": "ep-agent", "extractor": "structural",
                           "extractor_version": "1", "confidence": 0.8 } ]
        }),
    )
    .await;
    let hidden_prop_id = hidden_prop["fact"]["id"].as_str().unwrap().to_string();
    assert_eq!(hidden_prop["fact"]["state"], "proposed");
    let e = refused(
        &reg,
        &hub,
        &op,
        "kg_fact_review",
        json!({ "fact_id": hidden_prop_id, "decision": "accept" }),
    )
    .await;
    assert!(e.contains("not found"), "a hidden fact reads as absent to the reviewer: {e}");
    let still = read_facts(
        &reg,
        &hub,
        &a1,
        json!({ "subject": proj, "predicate": "one_liner", "include_proposed": true }),
    )
    .await;
    assert_eq!(still.len(), 1);
    assert_eq!(still[0]["state"], "proposed");
}

// ---------------------------------------------------------------------------
// 10. Organization isolation and ids-only events
// ---------------------------------------------------------------------------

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

fn person_in(org: &str, label: &str, user_id: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Person,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: Some(ua_core::PrincipalKind::User),
        principal_id: Some(user_id.into()),
        oauth: None,
    }
}

#[tokio::test]
async fn organizations_are_isolated_and_org_b_events_carry_ids_only() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let (agent_id, owner_id) = seed_org_b_people(&hub);
    let b_agent = Caller {
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(agent_id.clone()),
        ..caller("builder-b", ActorKind::Agent, Profile::Developer, "org-b")
    };
    let b_owner = person_in("org-b", "owner-b", &owner_id);
    let default_agent = agent("builder-1");

    let project = id_of(&upsert(&reg, &hub, &b_agent, "Project", "SecretProject").await);
    let service = id_of(&upsert(&reg, &hub, &b_agent, "Service", "SecretService").await);
    let place_a = id_of(&upsert(&reg, &hub, &b_agent, "Place", "AlphaPlace").await);
    let place_b = id_of(&upsert(&reg, &hub, &b_agent, "Place", "BetaPlace").await);

    // A proposed fact in org-b, accepted by the org-b owner.
    let proposed = assert_fact(
        &reg,
        &hub,
        &b_agent,
        json!({ "subject": project, "predicate": "depends_on_service", "object": service }),
    )
    .await;
    assert_eq!(proposed["fact"]["state"], "proposed");
    assert_eq!(proposed["fact"]["asserted_by"], agent_id.as_str());
    let old_id = proposed["fact"]["id"].as_str().unwrap().to_string();
    let accepted = reg
        .call(&hub, &b_owner, "kg_fact_review", json!({ "fact_id": old_id, "decision": "accept" }))
        .await
        .unwrap();
    assert_eq!(accepted["decision"], "accepted");
    assert_eq!(accepted["fact"]["state"], "active");

    // An invalidation in org-b (cardinality one, later world start).
    assert_fact(
        &reg,
        &hub,
        &b_owner,
        json!({ "subject": project, "predicate": "located_in", "object": place_a,
                "world_from": "2026-01-01T00:00:00Z" }),
    )
    .await;
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let invalidating = assert_fact(
        &reg,
        &hub,
        &b_owner,
        json!({ "subject": project, "predicate": "located_in", "object": place_b,
                "world_from": "2026-03-01T00:00:00Z" }),
    )
    .await;
    assert_eq!(invalidating["invalidated"].as_array().unwrap().len(), 1);

    // Default organization sees none of it and cannot name org-b's entities.
    assert!(
        read_facts(&reg, &hub, &default_agent, json!({})).await.is_empty(),
        "the default organization sees no org-b facts"
    );
    let e = refused(&reg, &hub, &default_agent, "kg_facts", json!({ "subject": project })).await;
    assert!(e.contains("not found"), "{e}");
    assert!(!read_facts(&reg, &hub, &b_agent, json!({})).await.is_empty());

    // Every fact channel lands on org-b's ledger with ids and counts only,
    // stamped originator `system`, never labels, predicates or names.
    let forbidden = [
        "SecretProject",
        "SecretService",
        "AlphaPlace",
        "BetaPlace",
        "depends_on_service",
        "located_in",
        "builder-b",
        "owner-b",
    ];
    for channel in ["agent.kg.fact_asserted", "agent.kg.fact_accepted", "agent.kg.fact_invalidated"] {
        let rows = events(&hub, channel);
        assert!(!rows.is_empty(), "{channel} has no events");
        for (org, payload, originator) in rows {
            assert_eq!(org, "org-b", "{channel}: {payload}");
            assert_eq!(originator.as_deref(), Some("system"), "{channel}: {payload}");
            assert!(payload.contains("\"org_id\":\"org-b\""), "{channel}: {payload}");
            for word in forbidden {
                assert!(!payload.contains(word), "{channel} leaks {word}: {payload}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 11. Closing an episode closes its source rows and unbacked facts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn closing_an_episode_closes_sources_and_facts_without_person_assertion() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let a = agent("builder-1");
    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "migration").await);
    let s1 = id_of(&upsert(&reg, &hub, &op, "Service", "one").await);
    let s2 = id_of(&upsert(&reg, &hub, &op, "Service", "two").await);
    let s3 = id_of(&upsert(&reg, &hub, &op, "Service", "three").await);
    seed_episode(&hub, DEFAULT_ORG, "ep-close", "org", None);
    seed_episode(&hub, DEFAULT_ORG, "ep-keep", "org", None);

    // Agent-proposed fact whose only source is ep-close: it closes with it.
    let only_closed = assert_fact(
        &reg,
        &hub,
        &a,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": s1,
                "sources": [ { "episode_id": "ep-close", "extractor": "structural",
                               "extractor_version": "1", "confidence": 0.7 } ] }),
    )
    .await;
    let only_id = only_closed["fact"]["id"].as_str().unwrap().to_string();

    // Person-asserted (operator) fact whose only source is ep-close: the
    // source closes, the fact stays live.
    let person_fact = assert_fact(
        &reg,
        &hub,
        &op,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": s2,
                "sources": [ { "episode_id": "ep-close", "extractor": "structural",
                               "extractor_version": "1", "confidence": 0.7 } ] }),
    )
    .await;
    let person_id = person_fact["fact"]["id"].as_str().unwrap().to_string();

    // Agent fact with a second live episode source: stays live.
    let kept = assert_fact(
        &reg,
        &hub,
        &a,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": s3,
                "sources": [
                    { "episode_id": "ep-close", "extractor": "structural", "extractor_version": "1",
                      "confidence": 0.5 },
                    { "episode_id": "ep-keep", "extractor": "structural", "extractor_version": "1",
                      "confidence": 0.5 }
                ] }),
    )
    .await;
    let kept_id = kept["fact"]["id"].as_str().unwrap().to_string();

    let at = ua_core::time::now();
    let closed = hub
        .db()
        .write(|tx| ua_graph::facts::close_episode_sources(tx, DEFAULT_ORG, "ep-close", &at))
        .unwrap();
    assert_eq!(closed, 3, "three open source rows closed");

    let (agent_valid_to, person_valid_to, kept_valid_to): (Option<String>, Option<String>, Option<String>) =
        hub.db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT
                    (SELECT valid_to FROM graph_edges WHERE id = ?1),
                    (SELECT valid_to FROM graph_edges WHERE id = ?2),
                    (SELECT valid_to FROM graph_edges WHERE id = ?3)",
                    rusqlite::params![only_id, person_id, kept_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?)
            })
            .unwrap();
    assert!(agent_valid_to.is_some(), "agent fact with no live source closes");
    assert!(person_valid_to.is_none(), "a person-asserted fact stays live");
    assert!(kept_valid_to.is_none(), "a fact with another live source stays live");

    let open_sources: Vec<(String, Option<String>)> = hub
        .db()
        .read(|c| {
            Ok(c.prepare("SELECT episode_id, closed_at FROM graph_edge_sources ORDER BY id")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(open_sources.len(), 4);
    for (episode, closed_at) in open_sources {
        if episode == "ep-close" {
            assert!(closed_at.is_some(), "ep-close source closed");
        } else {
            assert!(closed_at.is_none(), "ep-keep source stays open");
        }
    }
}

// ---------------------------------------------------------------------------
// 12. Table guards
// ---------------------------------------------------------------------------

#[test]
fn fact_tables_are_closed_not_deleted_and_keep_their_checks() {
    let (hub, _dir) = hub();
    let ok = |sql: &str| hub.db().write(|tx| Ok(tx.execute_batch(sql)?)).unwrap();
    let err = |sql: &str| hub.db().write(|tx| Ok(tx.execute_batch(sql)?)).unwrap_err().to_string();
    let now = "2026-01-01T00:00:00+00:00";
    ok(&format!(
        "INSERT INTO graph_nodes (id, org_id, kind, external_id, asserted_by, asserted_by_kind, source_kind, \
             source_ref, created_at, updated_at, class_id) \
         VALUES ('E1', 'default', 'entity', 'Thing:E1', 'builder-1', 'agent', 'tool', 't', '{now}', '{now}', 'Thing');\
         INSERT INTO kg_literals (id, org_id, node_id, predicate_id, value_json, world_from, world_to, valid_from, \
             confidence, state, asserted_by, asserted_by_kind, source_kind, source_ref, created_at, updated_at) \
         VALUES ('L1', 'default', 'E1', 'core:homepage', '\"https://example.com\"', '{now}', NULL, '{now}', 1.0, \
             'active', 'builder-1', 'agent', 'tool', 't', '{now}', '{now}');\
         INSERT INTO graph_edge_sources (id, org_id, literal_id, episode_id, extractor, extractor_version, \
             confidence, created_at) \
         VALUES ('S1', 'default', 'L1', 'ep', 'structural', '1', 0.5, '{now}');"
    ));

    assert!(
        err("INSERT INTO graph_edge_sources (id, org_id, edge_id, literal_id, episode_id, extractor, \
                extractor_version, confidence, created_at) \
             VALUES ('S2', 'default', NULL, NULL, 'ep', 'x', '1', 0.5, '2026-01-01T00:00:00+00:00');")
        .contains("CHECK"),
        "a source names exactly one fact"
    );
    assert!(
        err("INSERT INTO kg_literals (id, org_id, node_id, predicate_id, value_json, valid_from, confidence, \
                state, asserted_by, asserted_by_kind, source_kind, source_ref, created_at, updated_at) \
             VALUES ('L2', 'default', 'E1', 'core:homepage', '{', '2026-01-01T00:00:00+00:00', 1.0, \
                'active', 'builder-1', 'agent', 'tool', 't', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');")
            .contains("CHECK"),
        "value_json must be valid JSON"
    );
    assert!(
        err("INSERT INTO kg_literals (id, org_id, node_id, predicate_id, value_json, world_from, world_to, \
                valid_from, confidence, state, asserted_by, asserted_by_kind, source_kind, source_ref, \
                created_at, updated_at) \
             VALUES ('L3', 'default', 'E1', 'core:homepage', '\"x\"', '2026-02-01T00:00:00+00:00', \
                '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', 1.0, 'active', 'builder-1', 'agent', \
                'tool', 't', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');")
            .contains("CHECK"),
        "world_to >= world_from"
    );
    assert!(
        err("UPDATE kg_literals SET value_json = '\"y\"' WHERE id = 'L1';").contains("immutable"),
        "literal content is immutable"
    );
    assert!(
        err("UPDATE graph_edge_sources SET extractor = 'model' WHERE id = 'S1';").contains("never edited"),
        "source content is immutable"
    );
    assert!(
        err("DELETE FROM kg_literals WHERE id = 'L1';").contains("never deleted"),
        "literal facts are never deleted"
    );
    assert!(
        err("DELETE FROM graph_edge_sources WHERE id = 'S1';").contains("never deleted"),
        "sources are never deleted"
    );
    ok("UPDATE graph_edge_sources SET closed_at = '2026-01-02T00:00:00+00:00' WHERE id = 'S1';");
    assert!(
        err("UPDATE graph_edge_sources SET closed_at = '2026-01-03T00:00:00+00:00' WHERE id = 'S1';")
            .contains("never edited"),
        "a source closes once"
    );
}

#[tokio::test]
async fn operator_profile_can_assert_review_and_read_facts() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = caller("operator", ActorKind::Human, Profile::Operator, DEFAULT_ORG);
    let dev = agent("builder-1");
    seed_predicate(&hub, DEFAULT_ORG, "depends_on_service", "Project", Some("Service"), None, "many", false);
    let proj = id_of(&upsert(&reg, &hub, &dev, "Project", "migration").await);
    let svc = id_of(&upsert(&reg, &hub, &dev, "Service", "api").await);
    // A verified human operator (Profile::Operator) writes an active fact.
    let active = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "depends_on_service", "object": svc,
            "world_from": "2026-03-01T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(active["fact"]["state"], "active", "{active}");
    // An agent's assertion is proposed; the operator profile can accept it.
    let svc2 = id_of(&upsert(&reg, &hub, &dev, "Service", "cache").await);
    let proposed = assert_fact(
        &reg,
        &hub,
        &dev,
        json!({ "subject": proj, "predicate": "depends_on_service", "object": svc2 }),
    )
    .await;
    assert_eq!(proposed["fact"]["state"], "proposed", "{proposed}");
    let fid = proposed["fact"]["id"].as_str().unwrap().to_string();
    let reviewed =
        reg.call(&hub, &op, "kg_fact_review", json!({ "fact_id": fid, "decision": "accept" })).await.unwrap();
    assert_eq!(reviewed["decision"], "accepted", "{reviewed}");
    assert_eq!(reviewed["fact"]["state"], "active", "{reviewed}");
    let facts =
        read_facts(&reg, &hub, &op, json!({ "subject": proj, "predicate": "depends_on_service" })).await;
    assert_eq!(facts.len(), 2, "{facts:?}");
}

#[tokio::test]
async fn generic_graph_tools_enforce_fact_episode_visibility() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let alice = agent("alice");
    let bob = agent("bob");
    seed_predicate(&hub, DEFAULT_ORG, "tracks_service", "Project", Some("Service"), None, "many", true);

    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "atlas").await);
    let svc_priv = id_of(&upsert(&reg, &hub, &op, "Service", "secret-svc").await);
    let svc_pub = id_of(&upsert(&reg, &hub, &op, "Service", "public-svc").await);
    seed_episode(&hub, DEFAULT_ORG, "ep-priv-alice", "private", Some(("agent", "alice")));
    seed_episode(&hub, DEFAULT_ORG, "ep-org", "org", None);

    // Active fact between two org-visible entities, backed only by alice's private episode.
    let priv_fact = assert_fact(
        &reg,
        &hub,
        &alice,
        json!({
            "subject": proj,
            "predicate": "tracks_service",
            "object": svc_priv,
            "sources": [{
                "episode_id": "ep-priv-alice",
                "extractor": "structural",
                "extractor_version": "1",
                "confidence": 0.9
            }]
        }),
    )
    .await;
    assert_eq!(priv_fact["fact"]["state"], "active", "{priv_fact}");
    let priv_fact_id = priv_fact["fact"]["id"].as_str().unwrap().to_string();

    // Active fact backed by an org-visible episode.
    let pub_fact = assert_fact(
        &reg,
        &hub,
        &alice,
        json!({
            "subject": proj,
            "predicate": "tracks_service",
            "object": svc_pub,
            "sources": [{
                "episode_id": "ep-org",
                "extractor": "structural",
                "extractor_version": "1",
                "confidence": 0.9
            }]
        }),
    )
    .await;
    let pub_fact_id = pub_fact["fact"]["id"].as_str().unwrap().to_string();

    // Bob cannot see priv_fact through any generic graph tool, only pub_fact.
    let bob_nbrs = reg.call(&hub, &bob, "graph_neighbors", json!({ "node_id": proj })).await.unwrap();
    let bob_edge_ids: Vec<&str> =
        bob_nbrs["neighbors"].as_array().unwrap().iter().map(|n| n["edge"]["id"].as_str().unwrap()).collect();
    assert!(bob_edge_ids.contains(&pub_fact_id.as_str()), "{bob_nbrs}");
    assert!(
        !bob_edge_ids.contains(&priv_fact_id.as_str()),
        "hidden fact leaked via graph_neighbors: {bob_nbrs}"
    );

    let bob_trav =
        reg.call(&hub, &bob, "graph_traverse", json!({ "seed_ids": [proj], "max_hops": 2 })).await.unwrap();
    let bob_trav_nodes: Vec<&str> =
        bob_trav["nodes"].as_array().unwrap().iter().map(|n| n["id"].as_str().unwrap()).collect();
    assert!(bob_trav_nodes.contains(&svc_pub.as_str()), "{bob_trav}");
    assert!(!bob_trav_nodes.contains(&svc_priv.as_str()), "hidden fact traversed by bob: {bob_trav}");

    let bob_sp = reg
        .call(
            &hub,
            &bob,
            "graph_shortest_path",
            json!({ "from_id": proj, "to_id": svc_priv, "max_depth": 2 }),
        )
        .await
        .unwrap();
    assert_eq!(bob_sp["found"], false, "hidden fact used in shortest path: {bob_sp}");

    let bob_exp = reg
        .call(&hub, &bob, "graph_expand", json!({ "seeds": [{ "node_id": proj, "weight": 1.0 }] }))
        .await
        .unwrap();
    let bob_exp_nodes: Vec<&str> =
        bob_exp["results"].as_array().unwrap().iter().map(|r| r["node_id"].as_str().unwrap()).collect();
    assert!(bob_exp_nodes.contains(&svc_pub.as_str()), "{bob_exp}");
    assert!(!bob_exp_nodes.contains(&svc_priv.as_str()), "hidden fact ranked by graph_expand: {bob_exp}");

    // Alice (owner of ep-priv-alice) sees both facts across generic graph tools.
    let alice_nbrs = reg.call(&hub, &alice, "graph_neighbors", json!({ "node_id": proj })).await.unwrap();
    let alice_edge_ids: Vec<&str> = alice_nbrs["neighbors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["edge"]["id"].as_str().unwrap())
        .collect();
    assert!(alice_edge_ids.contains(&priv_fact_id.as_str()), "{alice_nbrs}");
    assert!(alice_edge_ids.contains(&pub_fact_id.as_str()), "{alice_nbrs}");

    let alice_sp = reg
        .call(
            &hub,
            &alice,
            "graph_shortest_path",
            json!({ "from_id": proj, "to_id": svc_priv, "max_depth": 2 }),
        )
        .await
        .unwrap();
    assert_eq!(alice_sp["found"], true, "{alice_sp}");
}

#[tokio::test]
async fn generic_graph_tools_hide_kg_contradicts_referencing_hidden_subject_or_facts() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let alice = agent("alice");
    let bob = agent("bob");
    seed_predicate(&hub, DEFAULT_ORG, "primary_service", "Project", Some("Service"), None, "one", true);

    // Case 1: private subject owned by alice, org-visible objects o1 and o2.
    let priv_subj = id_of(
        &upsert_with(
            &reg,
            &hub,
            &alice,
            json!({ "class": "Project", "label": "secret-proj", "visibility": "private" }),
        )
        .await,
    );
    let o1 = id_of(&upsert(&reg, &hub, &op, "Service", "svc-o1").await);
    let o2 = id_of(&upsert(&reg, &hub, &op, "Service", "svc-o2").await);

    let _ = assert_fact(
        &reg,
        &hub,
        &alice,
        json!({
            "subject": priv_subj, "predicate": "primary_service", "object": o1,
            "world_from": "2026-02-01T00:00:00Z"
        }),
    )
    .await;
    let c1 = assert_fact(
        &reg,
        &hub,
        &alice,
        json!({
            "subject": priv_subj, "predicate": "primary_service", "object": o2,
            "world_from": "2026-02-01T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(c1["contradiction"], "proposed_contradicts_edge", "{c1}");
    let c1_id = c1["contradiction_edge_id"].as_str().unwrap().to_string();

    // Bob cannot see c1 through any generic graph tool (even with include_proposed=true).
    let bob_nbrs = reg
        .call(&hub, &bob, "graph_neighbors", json!({ "node_id": o2, "include_proposed": true }))
        .await
        .unwrap();
    assert!(bob_nbrs["neighbors"].as_array().unwrap().is_empty(), "contradicts leaked priv_subj: {bob_nbrs}");

    let bob_trav = reg
        .call(
            &hub,
            &bob,
            "graph_traverse",
            json!({ "seed_ids": [o2], "include_proposed": true, "max_hops": 2 }),
        )
        .await
        .unwrap();
    let bob_trav_ids: Vec<&str> =
        bob_trav["nodes"].as_array().unwrap().iter().map(|n| n["id"].as_str().unwrap()).collect();
    assert!(!bob_trav_ids.contains(&o1.as_str()), "contradicts traversed by bob: {bob_trav}");

    let bob_sp = reg
        .call(
            &hub,
            &bob,
            "graph_shortest_path",
            json!({ "from_id": o2, "to_id": o1, "include_proposed": true, "max_depth": 2 }),
        )
        .await
        .unwrap();
    assert_eq!(bob_sp["found"], false, "{bob_sp}");

    let bob_exp = reg
        .call(
            &hub,
            &bob,
            "graph_expand",
            json!({ "seeds": [{ "node_id": o2, "weight": 1.0 }], "include_proposed": true }),
        )
        .await
        .unwrap();
    let bob_exp_ids: Vec<&str> =
        bob_exp["results"].as_array().unwrap().iter().map(|r| r["node_id"].as_str().unwrap()).collect();
    assert!(!bob_exp_ids.contains(&o1.as_str()), "contradicts ranked by bob: {bob_exp}");

    // Even an operator who cannot see alice's private subject cannot retract c1 via graph_edge_retract.
    let err = refused(&reg, &hub, &op, "graph_edge_retract", json!({ "edge_id": c1_id })).await;
    assert!(err.contains("not found"), "expected not_found on hidden contradicts retract, got: {err}");

    // Alice (owner of priv_subj) CAN see c1.
    let alice_nbrs = reg
        .call(&hub, &alice, "graph_neighbors", json!({ "node_id": o2, "include_proposed": true }))
        .await
        .unwrap();
    let alice_ids1: Vec<&str> = alice_nbrs["neighbors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["edge"]["id"].as_str().unwrap())
        .collect();
    assert!(alice_ids1.contains(&c1_id.as_str()), "{alice_nbrs}");

    // Case 2: org-visible subject & objects, but conflicting facts backed by alice's private episode.
    let org_subj = id_of(&upsert(&reg, &hub, &op, "Project", "org-proj").await);
    let o3 = id_of(&upsert(&reg, &hub, &op, "Service", "svc-o3").await);
    let o4 = id_of(&upsert(&reg, &hub, &op, "Service", "svc-o4").await);
    seed_episode(&hub, DEFAULT_ORG, "ep-priv-c", "private", Some(("agent", "alice")));

    let _ = assert_fact(
        &reg,
        &hub,
        &alice,
        json!({
            "subject": org_subj, "predicate": "primary_service", "object": o3,
            "world_from": "2026-02-01T00:00:00Z",
            "sources": [{
                "episode_id": "ep-priv-c", "extractor": "structural",
                "extractor_version": "1", "confidence": 0.9
            }]
        }),
    )
    .await;
    let c2 = assert_fact(
        &reg,
        &hub,
        &alice,
        json!({
            "subject": org_subj, "predicate": "primary_service", "object": o4,
            "world_from": "2026-02-01T00:00:00Z",
            "sources": [{
                "episode_id": "ep-priv-c", "extractor": "structural",
                "extractor_version": "1", "confidence": 0.9
            }]
        }),
    )
    .await;
    assert_eq!(c2["contradiction"], "proposed_contradicts_edge", "{c2}");
    let c2_id = c2["contradiction_edge_id"].as_str().unwrap().to_string();

    let bob_nbrs2 = reg
        .call(&hub, &bob, "graph_neighbors", json!({ "node_id": o4, "include_proposed": true }))
        .await
        .unwrap();
    assert!(
        bob_nbrs2["neighbors"].as_array().unwrap().is_empty(),
        "hidden-source contradicts leaked: {bob_nbrs2}"
    );

    let alice_nbrs2 = reg
        .call(&hub, &alice, "graph_neighbors", json!({ "node_id": o4, "include_proposed": true }))
        .await
        .unwrap();
    let alice_ids2: Vec<&str> = alice_nbrs2["neighbors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["edge"]["id"].as_str().unwrap())
        .collect();
    assert!(alice_ids2.contains(&c2_id.as_str()), "{alice_nbrs2}");
}

#[tokio::test]
async fn kg_facts_enforces_source_visibility_in_sql_before_limit() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let alice = agent("alice");
    let bob = agent("bob");
    seed_predicate(&hub, DEFAULT_ORG, "tracks_service", "Project", Some("Service"), None, "many", true);
    seed_predicate(&hub, DEFAULT_ORG, "tag_label", "Project", None, Some("string"), "many", true);

    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "limit-proj").await);
    let s1 = id_of(&upsert(&reg, &hub, &op, "Service", "lim-s1").await);
    let s2 = id_of(&upsert(&reg, &hub, &op, "Service", "lim-s2").await);
    let s3 = id_of(&upsert(&reg, &hub, &op, "Service", "lim-s3").await);
    let s4 = id_of(&upsert(&reg, &hub, &op, "Service", "lim-s4").await);
    seed_episode(&hub, DEFAULT_ORG, "ep-priv-lim", "private", Some(("agent", "alice")));
    seed_episode(&hub, DEFAULT_ORG, "ep-org-lim", "org", None);

    // 3 older hidden edge facts + 3 older hidden literal facts, then 1 newer visible of each.
    for svc in [&s1, &s2, &s3] {
        assert_fact(
            &reg,
            &hub,
            &alice,
            json!({
                "subject": proj, "predicate": "tracks_service", "object": svc,
                "sources": [{ "episode_id": "ep-priv-lim", "extractor": "structural",
                              "extractor_version": "1", "confidence": 0.9 }]
            }),
        )
        .await;
    }
    for val in ["priv-1", "priv-2", "priv-3"] {
        assert_fact(
            &reg,
            &hub,
            &alice,
            json!({
                "subject": proj, "predicate": "tag_label", "literal": val,
                "sources": [{ "episode_id": "ep-priv-lim", "extractor": "structural",
                              "extractor_version": "1", "confidence": 0.9 }]
            }),
        )
        .await;
    }

    let vis_edge = assert_fact(
        &reg,
        &hub,
        &alice,
        json!({
            "subject": proj, "predicate": "tracks_service", "object": s4,
            "sources": [{ "episode_id": "ep-org-lim", "extractor": "structural",
                          "extractor_version": "1", "confidence": 0.9 }]
        }),
    )
    .await;
    let vis_lit = assert_fact(
        &reg,
        &hub,
        &alice,
        json!({
            "subject": proj, "predicate": "tag_label", "literal": "pub-visible",
            "sources": [{ "episode_id": "ep-org-lim", "extractor": "structural",
                          "extractor_version": "1", "confidence": 0.9 }]
        }),
    )
    .await;

    // With limit=2 (< 3 hidden rows), SQL must skip hidden rows before LIMIT so bob still gets vis_edge and vis_lit.
    let bob_edges =
        read_facts(&reg, &hub, &bob, json!({ "subject": proj, "predicate": "tracks_service", "limit": 2 }))
            .await;
    assert_eq!(bob_edges.len(), 1, "expected visible edge past hidden prefix: {bob_edges:?}");
    assert_eq!(bob_edges[0]["id"], vis_edge["fact"]["id"]);

    let bob_lits =
        read_facts(&reg, &hub, &bob, json!({ "subject": proj, "predicate": "tag_label", "limit": 2 })).await;
    assert_eq!(bob_lits.len(), 1, "expected visible literal past hidden prefix: {bob_lits:?}");
    assert_eq!(bob_lits[0]["id"], vis_lit["fact"]["id"]);
}

#[tokio::test]
async fn closed_visible_source_does_not_keep_hidden_sourced_fact_readable() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let alice = agent("alice");
    let bob = agent("bob");
    seed_predicate(&hub, DEFAULT_ORG, "tracks_service", "Project", Some("Service"), None, "many", true);
    seed_predicate(&hub, DEFAULT_ORG, "tag_label", "Project", None, Some("string"), "many", true);

    let proj = id_of(&upsert(&reg, &hub, &op, "Project", "close-proj").await);
    let svc = id_of(&upsert(&reg, &hub, &op, "Service", "close-svc").await);
    let svc_person = id_of(&upsert(&reg, &hub, &op, "Service", "person-priv-svc").await);
    seed_episode(&hub, DEFAULT_ORG, "ep-org-c", "org", None);
    seed_episode(&hub, DEFAULT_ORG, "ep-priv-c", "private", Some(("agent", "alice")));
    seed_episode(&hub, DEFAULT_ORG, "ep-op-priv", "private", Some(("human", "operator")));

    let edge_fact = assert_fact(
        &reg,
        &hub,
        &alice,
        json!({
            "subject": proj, "predicate": "tracks_service", "object": svc,
            "sources": [
                { "episode_id": "ep-org-c", "extractor": "structural", "extractor_version": "1", "confidence": 0.7 },
                { "episode_id": "ep-priv-c", "extractor": "structural", "extractor_version": "1", "confidence": 0.7 }
            ]
        }),
    )
    .await;
    let edge_id = edge_fact["fact"]["id"].as_str().unwrap().to_string();

    let lit_fact = assert_fact(
        &reg,
        &hub,
        &alice,
        json!({
            "subject": proj, "predicate": "tag_label", "literal": "mixed-lit",
            "sources": [
                { "episode_id": "ep-org-c", "extractor": "structural", "extractor_version": "1", "confidence": 0.7 },
                { "episode_id": "ep-priv-c", "extractor": "structural", "extractor_version": "1", "confidence": 0.7 }
            ]
        }),
    )
    .await;
    let lit_id = lit_fact["fact"]["id"].as_str().unwrap().to_string();

    // Person-asserted fact backed solely by operator's private episode: closing that episode
    // leaves the fact live, and it must remain hidden from bob.
    let person_priv = assert_fact(
        &reg,
        &hub,
        &op,
        json!({
            "subject": proj, "predicate": "tracks_service", "object": svc_person,
            "sources": [
                { "episode_id": "ep-op-priv", "extractor": "structural", "extractor_version": "1", "confidence": 0.8 }
            ]
        }),
    )
    .await;
    let person_priv_id = person_priv["fact"]["id"].as_str().unwrap().to_string();

    let t_before = ua_core::time::now();
    // Before closing ep-org-c, bob sees edge_fact and lit_fact (with only ep-org-c), not person_priv.
    let before_bob = read_facts(&reg, &hub, &bob, json!({ "subject": proj })).await;
    let before_ids: Vec<&str> = before_bob.iter().map(|f| f["id"].as_str().unwrap()).collect();
    assert!(before_ids.contains(&edge_id.as_str()), "{before_bob:?}");
    assert!(before_ids.contains(&lit_id.as_str()), "{before_bob:?}");
    assert!(!before_ids.contains(&person_priv_id.as_str()), "{before_bob:?}");

    // Close ep-org-c and ep-op-priv at a strictly later second (ua_core::time::now has 1s resolution).
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let t_close = ua_core::time::now();
    hub.db()
        .write(|tx| {
            ua_graph::facts::close_episode_sources(tx, DEFAULT_ORG, "ep-org-c", &t_close)?;
            ua_graph::facts::close_episode_sources(tx, DEFAULT_ORG, "ep-op-priv", &t_close)?;
            Ok(())
        })
        .unwrap();

    // After closing ep-org-c: only ep-priv-c remains live on edge_fact/lit_fact, so bob sees none of the 3.
    let after_bob = read_facts(&reg, &hub, &bob, json!({ "subject": proj })).await;
    assert!(after_bob.is_empty(), "closed org source kept private-backed facts readable: {after_bob:?}");

    // Generic graph_neighbors must also hide edge_fact and person_priv from bob.
    let bob_nbrs = reg.call(&hub, &bob, "graph_neighbors", json!({ "node_id": proj })).await.unwrap();
    assert!(
        bob_nbrs["neighbors"].as_array().unwrap().is_empty(),
        "closed source leaked in graph_neighbors: {bob_nbrs}"
    );

    // Alice still sees edge_fact and lit_fact, with only her live source ep-priv-c.
    let after_alice = read_facts(&reg, &hub, &alice, json!({ "subject": proj })).await;
    assert_eq!(after_alice.len(), 2, "{after_alice:?}");
    for f in &after_alice {
        let srcs = f["sources"].as_array().unwrap();
        assert_eq!(srcs.len(), 1, "closed source should not be listed alongside live source: {f}");
        assert_eq!(srcs[0]["episode_id"], "ep-priv-c");
    }

    // Operator still sees person_priv (its historical source ep-op-priv belongs to operator).
    let after_op = read_facts(&reg, &hub, &op, json!({ "subject": proj })).await;
    assert!(after_op.iter().any(|f| f["id"] == person_priv_id), "{after_op:?}");

    // Historical as_of before t_close: bob still sees edge_fact and lit_fact (ep-org-c was live then),
    // and still never sees person_priv.
    let hist_bob = read_facts(&reg, &hub, &bob, json!({ "subject": proj, "as_of": t_before })).await;
    let hist_ids: Vec<&str> = hist_bob.iter().map(|f| f["id"].as_str().unwrap()).collect();
    assert!(hist_ids.contains(&edge_id.as_str()), "{hist_bob:?}");
    assert!(hist_ids.contains(&lit_id.as_str()), "{hist_bob:?}");
    assert!(!hist_ids.contains(&person_priv_id.as_str()), "{hist_bob:?}");
}
