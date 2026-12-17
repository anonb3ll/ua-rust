//! Knowledge layer, slice K1 (`docs/knowledge-graph.md`): the one-time graph
//! rebuild (`graph.v4.knowledge_columns`) and the ontology registry tools.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_tools::{Hub, builtin_registry};

const KG_PARTS: [&str; 3] = ["graph.v4.knowledge_columns", "kg.v1.ontology", "organization.v1.kg"];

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
    }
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

fn names(v: &Value, key: &str) -> BTreeSet<String> {
    v[key].as_array().unwrap().iter().map(|x| x["name"].as_str().unwrap().to_string()).collect()
}

fn schema_names(c: &rusqlite::Connection, kind: &str) -> BTreeSet<String> {
    c.prepare("SELECT name FROM sqlite_master WHERE type = ?1 AND name NOT LIKE 'sqlite_%'")
        .unwrap()
        .query_map([kind], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

// ---------------------------------------------------------------------------
// graph.v4.knowledge_columns
// ---------------------------------------------------------------------------

#[test]
fn the_rebuild_keeps_every_row_index_and_trigger_and_admits_the_knowledge_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::for_home(dir.path());
    let old: Vec<ua_store::Part> =
        ua_tools::schema_parts().into_iter().filter(|p| !KG_PARTS.contains(&p.name)).collect();
    let (nodes_before, edges_before, triggers_before, indexes_before) = {
        let db = ua_store::Db::open(&cfg.db_path(), &old).unwrap();
        db.write(|tx| {
            tx.execute_batch(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, display_label, asserted_by,
                     asserted_by_kind, source_kind, source_ref, meta_json, created_at, updated_at)
                 VALUES ('N1', 'default', 'memory_note', 'm1', 'one', 'builder-1', 'agent', 'tool', 'tool:t',
                         '{\"k\":1}', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'),
                        ('N2', 'default', 'memory_note', 'm2', NULL, 'builder-1', 'agent', 'tool', 'tool:t',
                         '{}', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');
                 INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, state, weight, asserted_by,
                     asserted_by_kind, asserted_at, source_kind, source_ref, valid_from, valid_to)
                 VALUES ('E1', 'default', 'N1', 'N2', 'extends', 'active', 2.5, 'builder-1', 'agent',
                         '2026-01-01T00:00:00+00:00', 'tool', 'tool:t', '2026-01-01T00:00:00+00:00', NULL),
                        ('E2', 'default', 'N2', 'N1', 'contradicts', 'proposed', 1.0, 'builder-1', 'agent',
                         '2026-01-01T00:00:00+00:00', 'tool', 'tool:t', '2026-01-01T00:00:00+00:00',
                         '2026-01-02T00:00:00+00:00');",
            )?;
            Ok(())
        })
        .unwrap();
        db.read(|c| {
            let nodes: Vec<(String, String, Option<String>, String)> = c
                .prepare("SELECT id, kind, display_label, meta_json FROM graph_nodes ORDER BY id")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<_, _>>()?;
            let edges: Vec<(String, String, f64, Option<String>)> = c
                .prepare("SELECT id, state, weight, valid_to FROM graph_edges ORDER BY id")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<_, _>>()?;
            Ok((nodes, edges, schema_names(c, "trigger"), schema_names(c, "index")))
        })
        .unwrap()
    };

    for round in 0..2 {
        let hub = Hub::open(cfg.clone()).unwrap();
        hub.db()
            .read(|c| {
                let nodes: Vec<(String, String, Option<String>, String)> = c
                    .prepare("SELECT id, kind, display_label, meta_json FROM graph_nodes ORDER BY id")?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<Result<_, _>>()?;
                let edges: Vec<(String, String, f64, Option<String>)> = c
                    .prepare("SELECT id, state, weight, valid_to FROM graph_edges ORDER BY id")?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<Result<_, _>>()?;
                assert_eq!(nodes, nodes_before, "round {round}");
                assert_eq!(edges, edges_before, "round {round}");
                let triggers = schema_names(c, "trigger");
                assert!(triggers.is_superset(&triggers_before), "round {round}: a trigger was lost");
                let indexes = schema_names(c, "index");
                assert!(indexes.is_superset(&indexes_before), "round {round}: an index was lost");
                for new in
                    ["idx_graph_nodes_org_class", "idx_graph_edges_fact_out", "idx_graph_edges_fact_in"]
                {
                    assert!(indexes.contains(new), "{new}");
                }
                for part in KG_PARTS {
                    let n: i64 =
                        c.query_row("SELECT count(*) FROM schema_parts WHERE name = ?1", [part], |r| {
                            r.get(0)
                        })?;
                    assert_eq!(n, 1, "{part}");
                }
                let fk: i64 =
                    c.query_row("SELECT count(*) FROM pragma_foreign_key_check('graph_edges')", [], |r| {
                        r.get(0)
                    })?;
                assert_eq!(fk, 0);
                Ok(())
            })
            .unwrap();
        drop(hub);
    }

    // The rebuilt tables admit the knowledge kinds, with their column rules,
    // and keep the old triggers.
    let hub = Hub::open(cfg).unwrap();
    let err = |sql: &str| hub.db().write(|tx| Ok(tx.execute_batch(sql)?)).unwrap_err().to_string();
    let ok = |sql: &str| hub.db().write(|tx| Ok(tx.execute_batch(sql)?)).unwrap();
    let node = |id: &str, kind: &str, class: &str| {
        format!(
            "INSERT INTO graph_nodes (id, org_id, kind, external_id, asserted_by, asserted_by_kind, source_kind,
                 source_ref, created_at, updated_at, class_id)
             VALUES ('{id}', 'default', '{kind}', '{id}', 'builder-1', 'agent', 'tool', 'tool:t',
                     '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', {class});"
        )
    };
    assert!(err(&node("X1", "entity", "NULL")).contains("CHECK"), "an entity needs a class");
    assert!(
        err(&node("X2", "memory_note", "'core:Person'")).contains("CHECK"),
        "only entities carry a class"
    );
    ok(&node("P1", "entity", "'core:Person'"));
    ok(&node("P2", "entity", "'core:Project'"));
    ok(&node("EP", "episode", "NULL"));
    let edge = |id: &str, kind: &str, state: &str, predicate: &str| {
        format!(
            "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, state, asserted_by, asserted_by_kind,
                 asserted_at, source_kind, source_ref, valid_from, predicate_id, world_from, confidence)
             VALUES ('{id}', 'default', 'P1', 'P2', '{kind}', '{state}', 'builder-1', 'agent',
                     '2026-01-01T00:00:00+00:00', 'tool', 'tool:t', '2026-01-01T00:00:00+00:00', {predicate},
                     NULL, NULL);"
        )
    };
    assert!(err(&edge("F1", "fact", "active", "NULL")).contains("CHECK"), "a fact needs a predicate");
    assert!(
        err(&edge("F2", "extends", "active", "'core:works_on'")).contains("CHECK"),
        "only facts carry one"
    );
    assert!(err(&edge("F3", "extends", "proposed", "NULL")).contains("CHECK"), "extends is never proposed");
    ok(&edge("F4", "fact", "proposed", "'core:works_on'"));
    ok(&edge("F5", "same_as", "proposed", "NULL"));
    assert!(err("DELETE FROM graph_nodes WHERE id = 'P1';").contains("never deleted"));
    assert!(err("DELETE FROM graph_edges WHERE id = 'F4';").contains("never deleted"));
    assert!(err("UPDATE graph_nodes SET kind = 'episode' WHERE id = 'EP';").contains("immutable"));
}

// ---------------------------------------------------------------------------
// Ontology tools
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_core_pack_is_served_to_every_organization() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    for org in [DEFAULT_ORG, "org-b"] {
        let agent = caller("builder-1", ActorKind::Agent, Profile::Developer, org);
        let got = reg.call(&hub, &agent, "kg_ontology_get", json!({})).await.unwrap();
        let classes = names(&got, "classes");
        for c in ["Thing", "Person", "Service", "Task", "Repository"] {
            assert!(classes.contains(c), "{org}: {c}");
        }
        let predicates = names(&got, "predicates");
        for p in ["works_on", "owns", "depends_on_service", "homepage"] {
            assert!(predicates.contains(p), "{org}: {p}");
        }
        assert!(got["predicates"].as_array().unwrap().iter().all(|p| p["auto_accept"] == json!(false)));
        let only =
            reg.call(&hub, &agent, "kg_ontology_get", json!({ "kind": "predicate", "name": "owns" })).await;
        let only = only.unwrap();
        assert!(only["classes"].as_array().unwrap().is_empty());
        assert_eq!(only["predicates"][0]["inverse_name"], json!("owned_by"));
    }
}

#[tokio::test]
async fn drafts_are_proposed_by_agents_and_published_by_an_operator() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let agent = caller("builder-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let operator = caller("operator", ActorKind::Human, Profile::Developer, DEFAULT_ORG);

    let draft = reg
        .call(
            &hub,
            &agent,
            "kg_ontology_propose",
            json!({ "class": { "name": "Vendor", "parent": "Organization", "description": "A supplier." } }),
        )
        .await
        .unwrap();
    assert_eq!(draft["class"]["state"], json!("draft"));
    assert_eq!(draft["class"]["revision"], json!(1));

    // A predicate cannot name a draft class.
    let e = reg
        .call(
            &hub,
            &agent,
            "kg_ontology_propose",
            json!({ "predicate": { "name": "supplies", "domain": "Vendor", "range_class": "Service",
                                   "cardinality": "many" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("unknown_class"), "{e}");

    // Revising a draft bumps its revision.
    let rev = reg
        .call(
            &hub,
            &agent,
            "kg_ontology_propose",
            json!({ "class": { "name": "Vendor", "parent": "Organization", "description": "A supplier of ours." } }),
        )
        .await
        .unwrap();
    assert_eq!(rev["class"]["revision"], json!(2));

    // An agent holds no operator authority.
    let e = reg
        .call(&hub, &agent, "kg_ontology_publish", json!({ "kind": "class", "name": "Vendor" }))
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("authority_required"), "{e}");

    let published = reg
        .call(&hub, &operator, "kg_ontology_publish", json!({ "kind": "class", "name": "Vendor" }))
        .await
        .unwrap();
    assert_eq!(published["class"]["state"], json!("published"));

    // A published class is frozen.
    let e = reg
        .call(
            &hub,
            &agent,
            "kg_ontology_propose",
            json!({ "class": { "name": "Vendor", "parent": "Thing" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("ontology_frozen"), "{e}");
    let e = reg
        .call(&hub, &operator, "kg_ontology_publish", json!({ "kind": "class", "name": "Vendor" }))
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("not_a_draft"), "{e}");

    // Now the predicate can name it; until published, facts cannot use it.
    reg.call(
        &hub,
        &agent,
        "kg_ontology_propose",
        json!({ "predicate": { "name": "supplies", "inverse_name": "supplied_by", "domain": "Vendor",
                               "range_class": "Service", "cardinality": "many", "description": "Provides." } }),
    )
    .await
    .unwrap();
    let draft_err = hub
        .db()
        .read(|c| ua_graph::ontology::published_predicate(c, DEFAULT_ORG, "supplies").map(|_| ()))
        .unwrap_err();
    assert_eq!(draft_err.reason_code(), Some("unknown_predicate"));
    let unknown = hub
        .db()
        .read(|c| ua_graph::ontology::published_predicate(c, DEFAULT_ORG, "suplies").map(|_| ()))
        .unwrap_err();
    assert_eq!(unknown.reason_code(), Some("unknown_predicate"));

    reg.call(&hub, &operator, "kg_ontology_publish", json!({ "kind": "predicate", "name": "supplies" }))
        .await
        .unwrap();
    let p = hub.db().read(|c| ua_graph::ontology::published_predicate(c, DEFAULT_ORG, "supplies")).unwrap();
    assert_eq!(p.range_class.as_deref(), Some("Service"));
    assert!(!p.auto_accept);
    let chain = hub.db().read(|c| ua_graph::ontology::ancestry(c, DEFAULT_ORG, "Vendor")).unwrap();
    assert_eq!(chain, ["Vendor", "Organization", "Actor", "Thing"]);

    // Both publishes and the three proposals are in the ledger.
    let (proposed, published): (i64, i64) = hub
        .db()
        .read(|c| {
            Ok((
                c.query_row(
                    "SELECT count(*) FROM event_log WHERE channel = 'agent.kg.ontology_proposed'",
                    [],
                    |r| r.get(0),
                )?,
                c.query_row(
                    "SELECT count(*) FROM event_log WHERE channel = 'agent.kg.ontology_published'",
                    [],
                    |r| r.get(0),
                )?,
            ))
        })
        .unwrap();
    assert_eq!((proposed, published), (3, 2));
}

#[tokio::test]
async fn bad_definitions_are_refused() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let agent = caller("builder-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let propose = |args: Value| {
        let reg = &reg;
        let hub = &hub;
        let agent = &agent;
        async move { reg.call(hub, agent, "kg_ontology_propose", args).await.unwrap_err() }
    };
    let cases = [
        (json!({ "class": { "name": "Person", "parent": "Thing" } }), "core_name"),
        (json!({ "class": { "name": "vendor", "parent": "Thing" } }), "invalid_name"),
        (json!({ "class": { "name": "Vendor", "parent": "Nowhere" } }), "unknown_class"),
        (
            json!({ "predicate": { "name": "owns", "domain": "Thing", "range_class": "Thing", "cardinality": "many" } }),
            "core_name",
        ),
        (
            json!({ "predicate": { "name": "x_of", "inverse_name": "owned_by", "domain": "Thing",
                                   "range_class": "Thing", "cardinality": "many" } }),
            "core_name",
        ),
        (
            json!({ "predicate": { "name": "BadName", "domain": "Thing", "range_class": "Thing",
                                   "cardinality": "many" } }),
            "invalid_name",
        ),
    ];
    for (args, code) in cases {
        let e = propose(args.clone()).await;
        assert_eq!(e.reason_code(), Some(code), "{args}: {e}");
    }
    let plain = [
        json!({ "predicate": { "name": "p1", "domain": "Thing", "cardinality": "many" } }),
        json!({ "predicate": { "name": "p2", "domain": "Thing", "range_class": "Thing", "range_datatype": "url",
                               "cardinality": "many" } }),
        json!({ "predicate": { "name": "p3", "domain": "Thing", "range_datatype": "colour", "cardinality": "one" } }),
        json!({ "predicate": { "name": "p4", "inverse_name": "p4_of", "domain": "Thing", "range_datatype": "url",
                               "cardinality": "one" } }),
        json!({ "predicate": { "name": "p5", "domain": "Person", "range_class": "Service", "symmetric": true,
                               "cardinality": "many" } }),
        json!({ "predicate": { "name": "p6", "domain": "Thing", "range_class": "Thing", "cardinality": "some" } }),
        json!({ "class": { "name": "A", "parent": "Thing" }, "predicate": { "name": "p7", "domain": "Thing",
                "range_class": "Thing", "cardinality": "one" } }),
        json!({}),
    ];
    for args in plain {
        let e = propose(args.clone()).await;
        assert_eq!(e.code(), "invalid_argument", "{args}: {e}");
    }
    // A symmetric predicate with matching ends is fine.
    reg.call(
        &hub,
        &agent,
        "kg_ontology_propose",
        json!({ "predicate": { "name": "collaborates_with", "domain": "Person", "range_class": "Person",
                               "symmetric": true, "cardinality": "many" } }),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn organizations_do_not_see_each_others_definitions() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let agent = caller("builder-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    reg.call(
        &hub,
        &agent,
        "kg_ontology_propose",
        json!({ "class": { "name": "Vendor", "parent": "Thing" } }),
    )
    .await
    .unwrap();

    // A non-default caller without an immutable principal id cannot write.
    let other = caller("builder-1", ActorKind::Agent, Profile::Developer, "org-b");
    let e = reg
        .call(
            &hub,
            &other,
            "kg_ontology_propose",
            json!({ "class": { "name": "Vendor", "parent": "Thing" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.reason_code(), Some("principal_id_required"), "{e}");
    let seen = reg.call(&hub, &other, "kg_ontology_get", json!({ "kind": "class" })).await.unwrap();
    assert!(!names(&seen, "classes").contains("Vendor"));

    // An org_id argument is refused, never honoured.
    let e = reg.call(&hub, &other, "kg_ontology_get", json!({ "org_id": DEFAULT_ORG })).await.unwrap_err();
    assert_eq!(e.code(), "invalid_argument");
}

#[tokio::test]
async fn reviewers_read_but_do_not_write_the_ontology() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let reviewer = caller("reviewer-1", ActorKind::Agent, Profile::Reviewer, DEFAULT_ORG);
    reg.call(&hub, &reviewer, "kg_ontology_get", json!({})).await.unwrap();
    let e = reg
        .call(
            &hub,
            &reviewer,
            "kg_ontology_propose",
            json!({ "class": { "name": "Vendor", "parent": "Thing" } }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), "denied", "{e}");
}

#[test]
fn events_for_another_organization_carry_no_names() {
    use ua_graph::ontology::{ClassDraft, DefinitionKind, Writer};
    use ua_graph::{AssertedByKind, PrincipalId};
    let (hub, _dir) = hub();
    let writer = Writer {
        principal: PrincipalId::new("01JAGENT0000000000000000000").unwrap(),
        kind: AssertedByKind::Agent,
    };
    hub.db()
        .write(|tx| {
            ua_graph::ontology::propose_class(
                tx,
                "org-b",
                &writer,
                ClassDraft {
                    name: "SecretVendor".into(),
                    parent: "Thing".into(),
                    description: "hidden".into(),
                },
            )?;
            ua_graph::ontology::publish(tx, "org-b", &writer, DefinitionKind::Class, "SecretVendor")?;
            Ok(())
        })
        .unwrap();
    let events: Vec<(String, String, Option<String>)> = hub
        .db()
        .read(|c| {
            Ok(c.prepare(
                "SELECT channel, payload, originator FROM event_log WHERE channel LIKE 'agent.kg.%'",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(events.len(), 2);
    for (channel, payload, originator) in events {
        assert!(!payload.contains("SecretVendor") && !payload.contains("hidden"), "{channel}: {payload}");
        assert!(payload.contains("\"org_id\":\"org-b\""), "{channel}: {payload}");
        assert_eq!(originator.as_deref(), Some("system"), "{channel}");
    }
}
