//! Knowledge layer, slice K9 (`docs/knowledge-graph.md`, "Interchange",
//! task #3151): JSON-LD export/import (PROV-O provenance + both time axes),
//! JSONL import, versioned Apache Ossie 0.1.1 YAML/JSON vocabulary export,
//! export-only Turtle, dry-run simulation, visibility/security fences, and
//! full cross-organization round-trip equality with zero duplicates.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile};
use ua_tools::{Hub, builtin_registry};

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

fn reviewer(label: &str) -> Caller {
    caller(label, ActorKind::Agent, Profile::Reviewer, DEFAULT_ORG)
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

fn provision_org_b(hub: &Hub) -> (Caller, Caller) {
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
    let owner = Caller {
        label: "owner-b".into(),
        kind: ActorKind::Person,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("owner-b-sess".into()),
        transport: Transport::Http,
        org_id: "org-b".into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(owner_id),
        oauth: None,
    };
    let agent_b = Caller {
        label: "builder-b".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some("builder-b-sess".into()),
        transport: Transport::Http,
        org_id: "org-b".into(),
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(agent_id),
        oauth: None,
    };
    (owner, agent_b)
}

fn seed_episode(
    hub: &Hub,
    org: &str,
    id: &str,
    external_id: &str,
    visibility: &str,
    owner: Option<(&str, &str)>,
) {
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
                 VALUES (?1, ?2, 'episode', ?3, ?4, NULL, ?5, ?6, 'builder-1', 'agent', 'tool', 'test', '{}', ?7, ?7)",
                rusqlite::params![id, org, external_id, visibility, owner_type, owner_id, now],
            )?;
            Ok(())
        })
        .unwrap();
}

/// Normalize a JSON-LD export document for cross-organization round-trip
/// equality: replaces newly generated ULIDs (`@id`, `externalId`, `assertedBy`)
/// with portable canonical keys (`(class, label)` for entities, canonical
/// triples + bitemporal fields + evidence refs for facts).
fn canonical_jsonld(doc: &Value) -> Value {
    let graph = doc["@graph"].as_array().expect("@graph array");
    let mut classes = Vec::new();
    let mut predicates = Vec::new();
    let mut entity_key_by_urn: BTreeMap<String, String> = BTreeMap::new();
    let mut entities = Vec::new();

    for item in graph {
        let ty = &item["@type"];
        if ty == "Class" {
            classes.push(json!({
                "name": item["name"],
                "parent": item["parent"],
                "description": item["description"],
                "core": item["core"],
            }));
        } else if ty == "Predicate" {
            predicates.push(json!({
                "name": item["name"],
                "inverseName": item.get("inverseName"),
                "domain": item["domain"],
                "rangeClass": item.get("rangeClass"),
                "rangeDatatype": item.get("rangeDatatype"),
                "cardinality": item["cardinality"],
                "temporal": item["temporal"],
                "symmetric": item["symmetric"],
                "lifecycle": item["lifecycle"],
                "description": item["description"],
                "core": item["core"],
            }));
        } else if ty.as_array().is_some_and(|a| a.iter().any(|v| v == "Entity")) {
            let urn = item["@id"].as_str().unwrap().to_string();
            let key = format!("{}:{}", item["class"].as_str().unwrap(), item["label"].as_str().unwrap());
            entity_key_by_urn.insert(urn, key.clone());
            entities.push(json!({
                "class": item["class"],
                "label": item["label"],
                "aliases": item["aliases"],
                "keys": item["keys"],
                "visibility": item["visibility"],
            }));
        }
    }

    let mut facts = Vec::new();
    for item in graph {
        if item["@type"] == "Fact" {
            let sub = entity_key_by_urn
                .get(item["subject"].as_str().unwrap())
                .cloned()
                .expect("subject must exist in @graph");
            let obj = item
                .get("object")
                .and_then(Value::as_str)
                .map(|u| entity_key_by_urn.get(u).cloned().expect("object must exist in @graph"));
            facts.push(json!({
                "factKind": item["factKind"],
                "subject": sub,
                "predicate": item["predicate"],
                "object": obj,
                "value": item.get("value"),
                "state": item["state"],
                "confidence": item["confidence"],
                "worldFrom": item.get("worldFrom"),
                "worldTo": item.get("worldTo"),
                "validFrom": item["validFrom"],
                "validTo": item.get("validTo"),
                "evidence": item.get("evidence"),
            }));
        }
    }

    json!({
        "format": doc["format"],
        "classes": classes,
        "predicates": predicates,
        "entities": entities,
        "facts": facts,
    })
}

/// Acceptance test: export an organization (custom ontology + entities +
/// aliases + keys + bitemporal entity/literal facts + historical `valid_from`
/// + visible evidence refs) -> dry-run import -> live import into an empty
/// organization -> export again -> compares equal with zero duplicates ->
/// re-import is strictly idempotent.
#[tokio::test]
async fn jsonld_round_trip_into_empty_org_compares_equal_with_zero_duplicates() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");
    let (owner_b, _agent_b) = provision_org_b(&hub);

    // 1. Custom ontology in default org (subclass chain + entity & literal predicates).
    reg.call(
        &hub,
        &dev,
        "kg_ontology_propose",
        json!({ "class": { "name": "Microservice", "parent": "Service", "description": "An independently deployed service." } }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "kg_ontology_publish", json!({ "kind": "class", "name": "Microservice" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &dev,
        "kg_ontology_propose",
        json!({ "class": { "name": "EdgeService", "parent": "Microservice", "description": "An edge-facing microservice." } }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "kg_ontology_publish", json!({ "kind": "class", "name": "EdgeService" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &dev,
        "kg_ontology_propose",
        json!({
            "predicate": {
                "name": "deployed_in",
                "inverse_name": "hosts_service",
                "domain": "Microservice",
                "range_class": "Place",
                "cardinality": "one",
                "temporal": true,
                "description": "Region where the microservice runs."
            }
        }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "kg_ontology_publish", json!({ "kind": "predicate", "name": "deployed_in" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &dev,
        "kg_ontology_propose",
        json!({
            "predicate": {
                "name": "port_number",
                "domain": "Service",
                "range_datatype": "integer",
                "cardinality": "one",
                "temporal": false,
                "description": "Primary listening TCP port."
            }
        }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "kg_ontology_publish", json!({ "kind": "predicate", "name": "port_number" }))
        .await
        .unwrap();

    // 2. Populate entities with aliases/keys, plus a visible org episode.
    let api = reg
        .call(
            &hub,
            &dev,
            "kg_entity_upsert",
            json!({
                "class": "EdgeService",
                "label": "Gateway API",
                "aliases": ["GW", "Edge Gateway"],
                "keys": ["svc:gateway-api"]
            }),
        )
        .await
        .unwrap()["entity"]
        .clone();
    let region = reg
        .call(
            &hub,
            &dev,
            "kg_entity_upsert",
            json!({
                "class": "Place",
                "label": "us-central1",
                "aliases": ["Iowa"],
                "keys": ["region:us-central1"]
            }),
        )
        .await
        .unwrap()["entity"]
        .clone();
    seed_episode(&hub, DEFAULT_ORG, "ep-deploy-1", "doc:deploy-log-2026-01", "org", None);

    // 3. Assert entity fact with world time + evidence, and literal fact.
    reg.call(
        &hub,
        &op,
        "kg_fact_assert",
        json!({
            "subject": api["id"],
            "predicate": "deployed_in",
            "object": region["id"],
            "world_from": "2026-01-10T00:00:00Z",
            "world_to": "2026-06-01T00:00:00Z",
            "sources": [{
                "episode_id": "ep-deploy-1",
                "extractor": "structural",
                "extractor_version": "1.0",
                "confidence": 0.9,
                "span": { "line": 12 }
            }]
        }),
    )
    .await
    .unwrap();
    reg.call(
        &hub,
        &op,
        "kg_fact_assert",
        json!({
            "subject": api["id"],
            "predicate": "port_number",
            "literal": 8443,
            "confidence": 0.95
        }),
    )
    .await
    .unwrap();
    reg.call(
        &hub,
        &op,
        "kg_fact_assert",
        json!({
            "subject": api["id"],
            "predicate": "homepage",
            "literal": "https://gateway.example.com"
        }),
    )
    .await
    .unwrap();

    // 4. Export default org as JSON-LD.
    let exp_a = reg.call(&hub, &op, "kg_export", json!({ "format": "jsonld" })).await.unwrap();
    assert_eq!(exp_a["format"], "jsonld");
    assert_eq!(exp_a["content_type"], "application/ld+json");
    assert_eq!(exp_a["truncated"], false);
    assert_eq!(exp_a["counts"]["entities"], 2);
    assert_eq!(exp_a["counts"]["facts"], 3);
    let doc_a = exp_a["document"].clone();
    assert_eq!(doc_a["format"], "ua.kg.jsonld.v1");
    assert_eq!(doc_a["@context"]["validFrom"]["@id"], "prov:generatedAtTime");
    assert_eq!(doc_a["@context"]["evidence"], "prov:hadPrimarySource");

    // 5. Dry-run import into empty org-b (default dry_run = true!): zero DB writes.
    let dry = reg
        .call(
            &hub,
            &owner_b,
            "kg_import",
            json!({
                "format": "jsonld",
                "data": doc_a.clone(),
                "publish_ontology": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["created"]["classes"], 2);
    assert_eq!(dry["created"]["predicates"], 2);
    assert_eq!(dry["created"]["entities"], 2);
    assert_eq!(dry["created"]["facts"], 3);
    assert_eq!(dry["dropped"], json!([]));

    // Verify org-b is still completely empty after dry-run.
    let exp_b_empty = reg.call(&hub, &owner_b, "kg_export", json!({ "format": "jsonld" })).await.unwrap();
    assert_eq!(exp_b_empty["counts"]["entities"], 0);
    assert_eq!(exp_b_empty["counts"]["facts"], 0);
    let import_events_before: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE org_id = 'org-b' AND channel = 'agent.kg.imported'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(import_events_before, 0, "dry-run must emit zero ledger events");

    // 6. Live import into org-b.
    let live = reg
        .call(
            &hub,
            &owner_b,
            "kg_import",
            json!({
                "format": "jsonld",
                "data": doc_a.clone(),
                "dry_run": false,
                "publish_ontology": true,
                "source_ref": "migration-batch-1"
            }),
        )
        .await
        .unwrap();
    assert_eq!(live["dry_run"], false);
    assert_eq!(live["created"]["classes"], 2);
    assert_eq!(live["created"]["predicates"], 2);
    assert_eq!(live["created"]["entities"], 2);
    assert_eq!(live["created"]["facts"], 3);
    assert_eq!(live["dropped"], json!([]));

    // Verify source_kind = 'import' was stamped on imported entities and facts.
    let (import_nodes, import_edges, import_lits): (i64, i64, i64) = hub
        .db()
        .read(|c| {
            let n: i64 = c.query_row(
                "SELECT COUNT(*) FROM graph_nodes WHERE org_id = 'org-b' AND kind = 'entity' AND source_kind = 'import'",
                [],
                |r| r.get(0),
            )?;
            let e: i64 = c.query_row(
                "SELECT COUNT(*) FROM graph_edges WHERE org_id = 'org-b' AND kind = 'fact' AND source_kind = 'import'",
                [],
                |r| r.get(0),
            )?;
            let l: i64 = c.query_row(
                "SELECT COUNT(*) FROM kg_literals WHERE org_id = 'org-b' AND source_kind = 'import'",
                [],
                |r| r.get(0),
            )?;
            Ok((n, e, l))
        })
        .unwrap();
    assert_eq!((import_nodes, import_edges, import_lits), (2, 1, 2));

    // 7. Export org-b and compare canonical JSON-LD equality with org-a!
    let exp_b = reg.call(&hub, &owner_b, "kg_export", json!({ "format": "jsonld" })).await.unwrap();
    assert_eq!(
        canonical_jsonld(&exp_b["document"]),
        canonical_jsonld(&doc_a),
        "round-trip export into empty org must compare equal (including ontology, aliases, keys, bitemporal times, confidence and evidence)"
    );

    // 8. Re-import into org-b: must be strictly idempotent with ZERO duplicates.
    let reimport = reg
        .call(
            &hub,
            &owner_b,
            "kg_import",
            json!({
                "format": "jsonld",
                "data": doc_a,
                "dry_run": false,
                "publish_ontology": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(reimport["created"]["total"], 0, "re-import must create zero duplicates: {reimport}");
    assert_eq!(reimport["merged"]["entities"], 2);
    assert_eq!(reimport["merged"]["facts"], 3);
    assert_eq!(reimport["dropped"], json!([]));

    let exp_b_after = reg.call(&hub, &owner_b, "kg_export", json!({ "format": "jsonld" })).await.unwrap();
    assert_eq!(exp_b_after["counts"], exp_b["counts"]);
    assert_eq!(canonical_jsonld(&exp_b_after["document"]), canonical_jsonld(&exp_b["document"]));

    // 9. Verify ORG-EVENT-DEFAULT on org-b's `agent.kg.imported` ledger event.
    let rows: Vec<(String, String, Option<String>)> = hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT org_id, payload, originator FROM event_log WHERE channel = 'agent.kg.imported' ORDER BY seq",
            )?;
            Ok(stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?)
        })
        .unwrap();
    assert_eq!(rows.len(), 2);
    for (ev_org, payload, originator) in rows {
        assert_eq!(ev_org, "org-b");
        assert_eq!(originator.as_deref(), Some("system"));
        assert!(!payload.contains("Gateway API"), "non-default ledger event must not leak labels: {payload}");
        assert!(
            !payload.contains("migration-batch-1"),
            "non-default ledger event must not leak source_ref: {payload}"
        );
    }
}

/// Plain JSONL import (`entity`, `alias`, `fact`), historical `valid_from <= now`,
/// future `valid_from` rejection, dropped-record reasons, and non-curator governance.
#[tokio::test]
async fn jsonl_import_supports_entities_aliases_historical_valid_from_and_reports_drops() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");

    let jsonl = [
        r#"{"type":"entity","id":"e1","class":"Person","label":"Ada Lovelace","keys":["person:ada"]}"#,
        r#"{"type":"entity","id":"e2","class":"Project","label":"Analytical Engine"}"#,
        r#"{"type":"alias","entity":"e1","name":"Augusta Ada","kind":"alias","lang":"en"}"#,
        r#"{"type":"alias","entity":"person:ada","name":"Countess of Lovelace","kind":"alias"}"#,
        r#"{"type":"fact","subject":"e1","predicate":"works_on","object":"e2","world_from":"2025-01-01T00:00:00Z","valid_from":"2025-02-01T00:00:00Z","confidence":0.9}"#,
        r#"{"type":"fact","subject":"e2","predicate":"started_on","value":"2025-01-01","valid_from":"2025-02-01T00:00:00Z"}"#,
        // Invalid records that must be dropped with explicit reasons without aborting valid ones:
        r#"{"type":"fact","subject":"e1","predicate":"works_on","object":"e2","valid_from":"2099-01-01T00:00:00Z"}"#,
        r#"{"type":"fact","subject":"e1","predicate":"no_such_pred","object":"e2"}"#,
        r#"{"type":"fact","subject":"e2","predicate":"started_on","value":12345}"#,
        r#"{"type":"fact","subject":"e1","predicate":"reports_to","object":"e1"}"#,
        r#"not valid json"#,
        r#"{"type":"bogus","name":"x"}"#,
    ]
    .join("\n");

    // Non-operator cannot pass publish_ontology=true.
    let err = reg
        .call(
            &hub,
            &dev,
            "kg_import",
            json!({ "format": "jsonl", "data": jsonl, "dry_run": false, "publish_ontology": true }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("operator_required"));

    // Operator dry-run + live import.
    let dry = reg.call(&hub, &op, "kg_import", json!({ "format": "jsonl", "data": jsonl })).await.unwrap();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["created"]["entities"], 2);
    assert_eq!(dry["created"]["aliases"], 2);
    assert_eq!(dry["created"]["facts"], 2);
    assert_eq!(dry["dropped"].as_array().unwrap().len(), 6);

    let live = reg
        .call(&hub, &op, "kg_import", json!({ "format": "jsonl", "data": jsonl, "dry_run": false }))
        .await
        .unwrap();
    assert_eq!(live["dry_run"], false);
    assert_eq!(live["created"], dry["created"]);
    let dropped = live["dropped"].as_array().unwrap();
    assert_eq!(dropped.len(), 6);
    let reasons: Vec<&str> = dropped.iter().map(|d| d["reason"].as_str().unwrap()).collect();
    assert!(reasons.contains(&"invalid_argument"), "future valid_from drop missing: {dropped:?}");
    assert!(reasons.contains(&"unknown_predicate"), "unknown predicate drop missing: {dropped:?}");
    assert!(reasons.contains(&"invalid_endpoint_class"), "bad literal/self-loop drop missing: {dropped:?}");
    assert!(reasons.contains(&"invalid_json"), "malformed JSON line drop missing: {dropped:?}");
    assert!(reasons.contains(&"unknown_record_type"), "unknown record type drop missing: {dropped:?}");

    // Confirm historical `valid_from` is actually stored and queryable via `as_of`.
    let facts_at = reg.call(&hub, &op, "kg_facts", json!({ "as_of": "2025-03-01T00:00:00Z" })).await.unwrap();
    assert_eq!(facts_at["facts"].as_array().unwrap().len(), 2);
    for f in facts_at["facts"].as_array().unwrap() {
        assert_eq!(f["valid_from"], "2025-02-01T00:00:00+00:00");
    }

    // Non-curator agent importing a fact writes `proposed` (not `active`).
    let agent_jsonl = r#"{"type":"entity","id":"p1","class":"Place","label":"London"}
{"type":"fact","subject":"person:ada","predicate":"located_in","object":"p1"}"#;
    let agent_res = reg
        .call(&hub, &dev, "kg_import", json!({ "format": "jsonl", "data": agent_jsonl, "dry_run": false }))
        .await
        .unwrap();
    assert_eq!(agent_res["created"]["entities"], 1);
    assert_eq!(agent_res["created"]["facts"], 1);
    let active_only = reg.call(&hub, &dev, "kg_facts", json!({ "predicate": "located_in" })).await.unwrap();
    assert_eq!(active_only["facts"].as_array().unwrap().len(), 0);
    let with_proposed = reg
        .call(&hub, &dev, "kg_facts", json!({ "predicate": "located_in", "include_proposed": true }))
        .await
        .unwrap();
    assert_eq!(with_proposed["facts"].as_array().unwrap().len(), 1);
    assert_eq!(with_proposed["facts"][0]["state"], "proposed");
}

/// Apache Ossie 0.1.1 vocabulary export (`ossie_json` and `ossie_yaml`) behind
/// versioned adapter `ossie/0.1.1`, verifying YAML parses identically to JSON.
#[tokio::test]
async fn ossie_vocabulary_export_json_and_yaml_parse_identically_and_scope_by_class() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");

    reg.call(
        &hub,
        &dev,
        "kg_ontology_propose",
        json!({ "class": { "name": "DataPipeline", "parent": "Service", "description": "A scheduled ETL pipeline." } }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "kg_ontology_publish", json!({ "kind": "class", "name": "DataPipeline" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &dev,
        "kg_ontology_propose",
        json!({
            "predicate": {
                "name": "sla_seconds",
                "domain": "DataPipeline",
                "range_datatype": "integer",
                "cardinality": "one",
                "description": "Target latency budget in seconds."
            }
        }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "kg_ontology_publish", json!({ "kind": "predicate", "name": "sla_seconds" }))
        .await
        .unwrap();

    let ossie_json = reg.call(&hub, &dev, "kg_export", json!({ "format": "ossie_json" })).await.unwrap();
    let ossie_yaml = reg.call(&hub, &dev, "kg_export", json!({ "format": "ossie_yaml" })).await.unwrap();

    assert_eq!(ossie_json["adapter_version"], "ossie/0.1.1");
    assert_eq!(ossie_yaml["adapter_version"], "ossie/0.1.1");
    assert_eq!(ossie_json["content_type"], "application/json");
    assert_eq!(ossie_yaml["content_type"], "application/yaml");

    let doc = &ossie_json["document"];
    assert_eq!(doc["version"], "0.1.1");
    assert_eq!(doc["adapter"], "ossie/0.1.1");
    let model = &doc["semantic_model"][0];
    let datasets = model["datasets"].as_array().unwrap();
    let pipeline_ds = datasets.iter().find(|d| d["name"] == "DataPipeline").expect("DataPipeline dataset");
    let sla_field = pipeline_ds["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "sla_seconds")
        .expect("sla_seconds field");
    assert!(sla_field["custom_extensions"][0]["data"].as_str().unwrap().contains("\"Integer\""));

    let rels = model["relationships"].as_array().unwrap();
    assert!(rels.iter().any(|r| r["name"] == "works_on" && r["from"] == "Actor" && r["to"] == "Work"));

    // Emitted YAML must parse cleanly with serde_saphyr into the exact same JSON Value!
    let yaml_text = ossie_yaml["text"].as_str().unwrap();
    let parsed_yaml: Value = serde_saphyr::from_str(yaml_text).expect("valid Ossie YAML");
    assert_eq!(&parsed_yaml, doc, "ossie_yaml must round-trip identically to ossie_json");

    // Class-scoped Ossie export keeps Service, DataPipeline and ancestor Thing, excluding unrelated Person.
    let scoped = reg
        .call(&hub, &dev, "kg_export", json!({ "format": "ossie_json", "class": "Service" }))
        .await
        .unwrap();
    let scoped_names: Vec<&str> = scoped["document"]["semantic_model"][0]["datasets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert!(scoped_names.contains(&"Service"));
    assert!(scoped_names.contains(&"DataPipeline"));
    assert!(scoped_names.contains(&"Thing"));
    assert!(!scoped_names.contains(&"Person"));
}

/// Export-only Turtle formatting and special character escaping.
#[tokio::test]
async fn turtle_export_emits_escaped_prefixes_entities_and_bitemporal_facts() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();

    let svc = reg
        .call(
            &hub,
            &op,
            "kg_entity_upsert",
            json!({
                "class": "Service",
                "label": "Billing \"Core\" \\ v1",
                "aliases": ["Bill \"Alt\" Svc"],
                "keys": ["svc:billing-core"]
            }),
        )
        .await
        .unwrap()["entity"]
        .clone();
    reg.call(
        &hub,
        &op,
        "kg_fact_assert",
        json!({
            "subject": svc["id"],
            "predicate": "homepage",
            "literal": "https://billing.example.com"
        }),
    )
    .await
    .unwrap();

    let ttl_res = reg.call(&hub, &op, "kg_export", json!({ "format": "turtle" })).await.unwrap();
    assert_eq!(ttl_res["format"], "turtle");
    assert_eq!(ttl_res["content_type"], "text/turtle");
    let text = ttl_res["text"].as_str().unwrap();
    assert!(text.contains("@prefix ua: <https://unified-agent.dev/ns/kg#> ."));
    assert!(text.contains("@prefix prov: <http://www.w3.org/ns/prov#> ."));
    assert!(text.contains("rdfs:label \"Billing \\\"Core\\\" \\\\ v1\""));
    assert!(text.contains("ua:alias \"Bill \\\"Alt\\\" Svc\""));
    assert!(text.contains("prov:generatedAtTime"));

    // Turtle is export-only: kg_import refuses it.
    let err =
        reg.call(&hub, &op, "kg_import", json!({ "format": "turtle", "data": text })).await.unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
}

/// Security and visibility fence tests:
/// - Private entities and facts touching private entities never leak to peers.
/// - Facts whose only live evidence episode is private never leak to peers.
/// - Cross-org isolation: org-b export never sees default org's graph.
/// - Reviewer profile can call `kg_export` and is denied `kg_import`.
/// - Payload size & record count caps fail closed.
#[tokio::test]
async fn export_and_import_enforce_visibility_profiles_tenant_fence_and_caps() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let alice = agent("alice-1");
    let bob = agent("bob-1");
    let rev = reviewer("rev-1");
    let (owner_b, _agent_b) = provision_org_b(&hub);

    // Public org entity + Alice's private entity.
    let pub_svc = reg
        .call(&hub, &alice, "kg_entity_upsert", json!({ "class": "Service", "label": "Public Service" }))
        .await
        .unwrap()["entity"]
        .clone();
    let priv_person = reg
        .call(
            &hub,
            &alice,
            "kg_entity_upsert",
            json!({ "class": "Person", "label": "Secret Alice Contact", "visibility": "private" }),
        )
        .await
        .unwrap()["entity"]
        .clone();

    // Fact touching private entity (accepted by operator? No, operator doesn't own Alice's private entity,
    // so Alice asserts it as proposed and we test with include_proposed=true!).
    reg.call(
        &hub,
        &alice,
        "kg_fact_assert",
        json!({
            "subject": priv_person["id"],
            "predicate": "owns",
            "object": pub_svc["id"]
        }),
    )
    .await
    .unwrap();

    // Org-visible entities backed ONLY by Alice's private episode.
    let org_place = reg
        .call(&hub, &op, "kg_entity_upsert", json!({ "class": "Place", "label": "Secret Region" }))
        .await
        .unwrap()["entity"]
        .clone();
    seed_episode(
        &hub,
        DEFAULT_ORG,
        "ep-alice-priv",
        "private:alice:doc",
        "private",
        Some(("agent", "alice-1")),
    );
    // Operator can't see Alice's private episode, so Alice asserts a fact citing it:
    reg.call(
        &hub,
        &alice,
        "kg_fact_assert",
        json!({
            "subject": pub_svc["id"],
            "predicate": "located_in",
            "object": org_place["id"],
            "sources": [{
                "episode_id": "ep-alice-priv",
                "extractor": "structural",
                "extractor_version": "1.0",
                "confidence": 0.9
            }]
        }),
    )
    .await
    .unwrap();

    // Alice sees her private entity and private-episode fact when include_proposed=true.
    let alice_exp = reg
        .call(&hub, &alice, "kg_export", json!({ "format": "jsonld", "include_proposed": true }))
        .await
        .unwrap();
    let alice_text = alice_exp["document"].to_string();
    assert!(alice_text.contains("Secret Alice Contact"));
    assert!(alice_text.contains("located_in"));

    // Bob MUST NOT see Alice's private entity, private-endpoint fact, or private-episode fact!
    let bob_exp = reg
        .call(&hub, &bob, "kg_export", json!({ "format": "jsonld", "include_proposed": true }))
        .await
        .unwrap();
    let bob_text = bob_exp["document"].to_string();
    assert!(bob_text.contains("Public Service"));
    assert!(!bob_text.contains("Secret Alice Contact"), "private entity leaked to peer: {bob_text}");
    assert!(!bob_text.contains("ep-alice-priv"), "private episode leaked to peer: {bob_text}");
    assert!(!bob_text.contains("private:alice:doc"), "private episode ref leaked to peer: {bob_text}");
    assert_eq!(bob_exp["counts"]["facts"], 0, "private-backed facts leaked to peer: {bob_exp}");

    // Cross-org isolation: org-b sees zero default-org entities.
    let org_b_exp = reg
        .call(&hub, &owner_b, "kg_export", json!({ "format": "jsonld", "include_proposed": true }))
        .await
        .unwrap();
    assert_eq!(org_b_exp["counts"]["entities"], 0);
    assert!(!org_b_exp["document"].to_string().contains("Public Service"));

    // Profile enforcement: Reviewer can call kg_export and is denied kg_import.
    let rev_exp = reg.call(&hub, &rev, "kg_export", json!({ "format": "jsonld" })).await.unwrap();
    assert_eq!(rev_exp["format"], "jsonld");
    let rev_imp =
        reg.call(&hub, &rev, "kg_import", json!({ "format": "jsonl", "data": "" })).await.unwrap_err();
    assert_eq!(rev_imp.code(), "denied");

    // Payload size cap (> 2 MiB) fails closed.
    let huge = "a".repeat(2 * 1024 * 1024 + 64);
    let huge_err =
        reg.call(&hub, &op, "kg_import", json!({ "format": "jsonl", "data": huge })).await.unwrap_err();
    assert_eq!(huge_err.reason_code(), Some("import_too_large"));

    // Record count cap (> 2000 records) fails closed.
    let too_many: String = (0..2001)
        .map(|i| format!(r#"{{"type":"entity","class":"Concept","label":"C{i}"}}"#))
        .collect::<Vec<_>>()
        .join("\n");
    let count_err =
        reg.call(&hub, &op, "kg_import", json!({ "format": "jsonl", "data": too_many })).await.unwrap_err();
    assert_eq!(count_err.reason_code(), Some("import_too_many_records"));
}

/// Regression test (#457 B1): importing a fact whose evidence cites an episode
/// ref matching a hidden private episode must NEVER reveal that hidden episode's
/// existence via `external_id`, `kg_facts`, or `kg_export`. Both a colliding
/// hidden-episode ref and a nonexistent ref mint opaque `import:<ULID>` nodes
/// carrying `meta_json.import_episode_ref`, while subsequent visible imports
/// reuse the caller's own visible episode.
#[tokio::test]
async fn import_never_reveals_hidden_episode_existence_via_external_id_or_readback() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let alice = caller("alice-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let bob = caller("bob-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);

    // Seed Alice's private (hidden from Bob) episode with a guessable external_id.
    let secret_ref = "secret:alice:incident-42";
    let miss_ref = "secret:alice:nonexistent-99";
    seed_episode(&hub, DEFAULT_ORG, "ep-alice-hidden-b1", secret_ref, "private", Some(("agent", "alice-1")));

    // Bob imports two facts: one guessing Alice's hidden episode ref, one guessing
    // a ref that does not exist anywhere.
    let probe_jsonl = [
        json!({ "type": "entity", "id": "svc-hit", "class": "Service", "label": "Probe Hit Svc" }),
        json!({ "type": "entity", "id": "svc-miss", "class": "Service", "label": "Probe Miss Svc" }),
        json!({ "type": "entity", "id": "tool-a", "class": "Tool", "label": "Probe Tool A" }),
        json!({
            "type": "fact",
            "subject": "svc-hit",
            "predicate": "uses",
            "object": "tool-a",
            "evidence": [{ "episode": secret_ref, "extractor": "import", "confidence": 0.9 }]
        }),
        json!({
            "type": "fact",
            "subject": "svc-miss",
            "predicate": "uses",
            "object": "tool-a",
            "evidence": [{ "episode": miss_ref, "extractor": "import", "confidence": 0.9 }]
        }),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n");
    let imp = reg
        .call(&hub, &bob, "kg_import", json!({ "format": "jsonl", "data": probe_jsonl, "dry_run": false }))
        .await
        .unwrap();
    assert_eq!(imp["created"]["facts"], 2, "{imp}");

    // Read back both imported facts via kg_facts: neither links to Alice's hidden
    // episode id, and BOTH minted episode rows have opaque `import:<ULID>` external_ids.
    let bob_facts = reg
        .call(&hub, &bob, "kg_facts", json!({ "predicate": "uses", "include_proposed": true }))
        .await
        .unwrap();
    let facts = bob_facts["facts"].as_array().unwrap();
    assert_eq!(facts.len(), 2, "{bob_facts}");
    let mut hit_ep_id = String::new();
    let mut miss_ep_id = String::new();
    for f in facts {
        let ep_id = f["sources"][0]["episode_id"].as_str().unwrap().to_string();
        assert_ne!(ep_id, "ep-alice-hidden-b1", "import attached to hidden episode!");
        let (ext, meta): (String, String) = hub
            .db()
            .read(|c| {
                Ok(c.query_row(
                    "SELECT external_id, meta_json FROM graph_nodes WHERE org_id = ?1 AND id = ?2",
                    rusqlite::params![DEFAULT_ORG, ep_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .unwrap();
        assert!(
            ext.starts_with("import:"),
            "every newly imported episode must use opaque import:<ULID> external_id (no oracle): got {ext}"
        );
        let meta_val: Value = serde_json::from_str(&meta).unwrap();
        match meta_val["import_episode_ref"].as_str() {
            Some(r) if r == secret_ref => hit_ep_id = ep_id,
            Some(r) if r == miss_ref => miss_ep_id = ep_id,
            other => panic!("unexpected import_episode_ref: {other:?}"),
        }
    }
    assert!(!hit_ep_id.is_empty() && !miss_ep_id.is_empty());

    // Read back via kg_export: BOTH facts echo the caller's own requested ref,
    // revealing zero difference between hidden-episode-exists vs absent.
    let bob_exp = reg
        .call(&hub, &bob, "kg_export", json!({ "format": "jsonld", "include_proposed": true }))
        .await
        .unwrap();
    let exp_eps: Vec<&str> = bob_exp["document"]["@graph"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n.get("@type").and_then(Value::as_str) == Some("Fact"))
        .filter_map(|n| n["evidence"][0]["episode"].as_str())
        .collect();
    assert!(exp_eps.contains(&secret_ref), "export missing secret_ref: {bob_exp}");
    assert!(exp_eps.contains(&miss_ref), "export missing miss_ref: {bob_exp}");

    // A second import by Bob citing secret_ref reuses Bob's own visible episode
    // via `meta_json.import_episode_ref` (still never touching Alice's hidden episode).
    let second_jsonl = [
        json!({ "type": "entity", "id": "svc-hit", "class": "Service", "label": "Probe Hit Svc" }),
        json!({ "type": "entity", "id": "tool-b", "class": "Tool", "label": "Probe Tool B" }),
        json!({
            "type": "fact",
            "subject": "svc-hit",
            "predicate": "uses",
            "object": "tool-b",
            "evidence": [{ "episode": secret_ref, "extractor": "import", "confidence": 0.9 }]
        }),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n");
    let imp2 = reg
        .call(&hub, &bob, "kg_import", json!({ "format": "jsonl", "data": second_jsonl, "dry_run": false }))
        .await
        .unwrap();
    assert_eq!(imp2["created"]["facts"], 1, "{imp2}");

    let bob_facts2 = reg
        .call(&hub, &bob, "kg_facts", json!({ "predicate": "uses", "include_proposed": true }))
        .await
        .unwrap();
    let reused_count = bob_facts2["facts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["sources"][0]["episode_id"].as_str() == Some(hit_ep_id.as_str()))
        .count();
    assert_eq!(reused_count, 2, "expected Bob's visible imported episode to be reused: {bob_facts2}");

    // Meanwhile Alice (who CAN see her own private episode) still sees it untouched.
    let alice_ep_ext: String = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT external_id FROM graph_nodes WHERE org_id = ?1 AND id = 'ep-alice-hidden-b1'",
                rusqlite::params![DEFAULT_ORG],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(alice_ep_ext, secret_ref);
    let _ = alice;
}

/// Regression (#3171 item 1): re-importing an `as_of` export containing closed
/// (`validTo != null`) facts must drop them (`closed_fact_not_importable`) rather
/// than reviving them as live active facts.
#[tokio::test]
async fn import_drops_closed_facts_with_valid_to_instead_of_reviving() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();
    let (owner_b, _agent_b) = provision_org_b(&hub);

    // Import an initial historical fact (valid_from in 2025), then supersede it
    // now with a later world_from so the first row gets a non-null `valid_to`
    // strictly after `2025-07-01T00:00:00Z` with zero wall-clock sleeps.
    let seed_jsonl = [
        json!({
            "type": "entity",
            "id": "svc-billing",
            "class": "Service",
            "label": "Billing API",
            "keys": ["svc:billing"]
        }),
        json!({
            "type": "fact",
            "subject": "svc-billing",
            "predicate": "homepage",
            "value": "https://old.example.com",
            "world_from": "2025-01-01T00:00:00Z",
            "valid_from": "2025-06-01T00:00:00Z"
        }),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n");
    reg.call(&hub, &op, "kg_import", json!({ "format": "jsonl", "data": seed_jsonl, "dry_run": false }))
        .await
        .unwrap();

    let svc = reg
        .call(
            &hub,
            &op,
            "kg_entity_upsert",
            json!({ "class": "Service", "label": "Billing API", "keys": ["svc:billing"] }),
        )
        .await
        .unwrap()["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    reg.call(
        &hub,
        &op,
        "kg_fact_assert",
        json!({
            "subject": svc,
            "predicate": "homepage",
            "literal": "https://new.example.com",
            "world_from": "2026-01-01T00:00:00Z"
        }),
    )
    .await
    .unwrap();

    // Historical `as_of` export returns the now-closed record carrying `validTo`.
    let hist = reg
        .call(&hub, &op, "kg_export", json!({ "format": "jsonld", "as_of": "2025-07-01T00:00:00Z" }))
        .await
        .unwrap();
    let doc = hist["document"].clone();
    let fact_node = doc["@graph"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n.get("@type").and_then(Value::as_str) == Some("Fact"))
        .expect("exported historical fact");
    assert!(fact_node.get("validTo").and_then(Value::as_str).is_some(), "expected closed validTo: {doc}");

    // Importing into org-b under curator authority drops the closed fact rather than reviving it.
    let imp = reg
        .call(&hub, &owner_b, "kg_import", json!({ "format": "jsonld", "data": doc, "dry_run": false }))
        .await
        .unwrap();
    assert_eq!(imp["created"]["facts"], 0, "closed fact must not be imported: {imp}");
    assert!(
        imp["dropped"].as_array().unwrap().iter().any(|d| d["reason"] == "closed_fact_not_importable"),
        "expected closed_fact_not_importable drop: {imp}"
    );

    // JSONL with one live fact and one closed (`valid_to`) fact imports only the live one.
    let jsonl = [
        json!({ "type": "entity", "id": "s1", "class": "Service", "label": "Auth API" }),
        json!({
            "type": "fact",
            "subject": "s1",
            "predicate": "homepage",
            "value": "https://revived.example.com",
            "valid_to": "2026-02-01T00:00:00Z"
        }),
        json!({
            "type": "fact",
            "subject": "s1",
            "predicate": "homepage",
            "value": "https://live.example.com"
        }),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n");
    let imp2 = reg
        .call(&hub, &owner_b, "kg_import", json!({ "format": "jsonl", "data": jsonl, "dry_run": false }))
        .await
        .unwrap();
    assert_eq!(imp2["created"]["facts"], 1, "{imp2}");
    assert_eq!(imp2["dropped"].as_array().unwrap().len(), 1, "{imp2}");
    assert_eq!(imp2["dropped"][0]["reason"], "closed_fact_not_importable");

    let live_facts = reg.call(&hub, &owner_b, "kg_facts", json!({ "predicate": "homepage" })).await.unwrap();
    let vals: Vec<&str> =
        live_facts["facts"].as_array().unwrap().iter().filter_map(|f| f["value"].as_str()).collect();
    assert_eq!(vals, vec!["https://live.example.com"]);
}

/// Regression (#3171 item 2): class-filtered `kg_export` filters facts in SQL
/// before `LIMIT`, so unrelated classes cannot crowd out matching facts or cause
/// `truncated` to read `false` when matching facts were omitted.
#[tokio::test]
async fn class_filtered_export_fetches_matching_facts_and_reports_truncation_accurately() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();

    // Seed 8 unrelated Person entities + 8 facts first (earlier valid_from).
    let mut people = Vec::new();
    for i in 0..8 {
        let id = reg
            .call(&hub, &op, "kg_entity_upsert", json!({ "class": "Person", "label": format!("Person {i}") }))
            .await
            .unwrap()["entity"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        people.push(id);
    }
    for i in 0..7 {
        reg.call(
            &hub,
            &op,
            "kg_fact_assert",
            json!({ "subject": people[i], "predicate": "reports_to", "object": people[i + 1] }),
        )
        .await
        .unwrap();
    }
    for (i, p) in people.iter().enumerate() {
        reg.call(
            &hub,
            &op,
            "kg_fact_assert",
            json!({ "subject": p, "predicate": "homepage", "literal": format!("https://p{i}.example.com") }),
        )
        .await
        .unwrap();
    }

    // Now seed 5 Service entities with 4 edge facts + 2 literal facts (6 matching facts total).
    let mut svcs = Vec::new();
    for i in 0..5 {
        let id = reg
            .call(
                &hub,
                &op,
                "kg_entity_upsert",
                json!({ "class": "Service", "label": format!("Service {i}") }),
            )
            .await
            .unwrap()["entity"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        svcs.push(id);
    }
    for i in 0..4 {
        reg.call(
            &hub,
            &op,
            "kg_fact_assert",
            json!({ "subject": svcs[i], "predicate": "depends_on_service", "object": svcs[i + 1] }),
        )
        .await
        .unwrap();
    }
    for (i, svc) in svcs.iter().enumerate().take(2) {
        reg.call(
            &hub,
            &op,
            "kg_fact_assert",
            json!({ "subject": svc, "predicate": "homepage", "literal": format!("https://s{i}.example.com") }),
        )
        .await
        .unwrap();
    }

    // Cap below matching total (3 < 6): must return 3 Service facts AND truncated=true.
    let exp3 = reg
        .call(&hub, &op, "kg_export", json!({ "format": "jsonld", "class": "Service", "max_facts": 3 }))
        .await
        .unwrap();
    assert_eq!(exp3["counts"]["facts"], 3, "{exp3}");
    assert_eq!(exp3["truncated"], true, "{exp3}");

    // Cap equal to edge-fact count (4) while 2 literal facts remain: must report truncated=true.
    let exp4 = reg
        .call(&hub, &op, "kg_export", json!({ "format": "jsonld", "class": "Service", "max_facts": 4 }))
        .await
        .unwrap();
    assert_eq!(exp4["counts"]["facts"], 4, "{exp4}");
    assert_eq!(exp4["truncated"], true, "{exp4}");

    // Cap above matching total (10 >= 6): must return all 6 Service facts AND truncated=false.
    let exp10 = reg
        .call(&hub, &op, "kg_export", json!({ "format": "jsonld", "class": "Service", "max_facts": 10 }))
        .await
        .unwrap();
    assert_eq!(exp10["counts"]["facts"], 6, "{exp10}");
    assert_eq!(exp10["truncated"], false, "{exp10}");
}

/// Regression (#3171 item 4): one `kg_import` call caps total new episode node
/// inserts at `MAX_IMPORT_EPISODE_INSERTS` (2,000) so a batch cannot create tens
/// of thousands of episodes under one write lock.
#[tokio::test]
async fn import_caps_new_episode_inserts_per_call() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();

    // 1 Service + 42 distinct Tool entities + 42 facts * 50 unique episodes = 2,100 (> 2,000 cap).
    let mut lines = Vec::new();
    lines.push(
        json!({ "type": "entity", "id": "svc-cap", "class": "Service", "label": "Cap Service" }).to_string(),
    );
    for i in 0..42 {
        lines.push(
            json!({ "type": "entity", "id": format!("tool-{i}"), "class": "Tool", "label": format!("Tool {i}") })
                .to_string(),
        );
        let evidence: Vec<Value> = (0..50)
            .map(
                |j| json!({ "episode": format!("cap-ep-{i}-{j}"), "extractor": "import", "confidence": 0.8 }),
            )
            .collect();
        lines.push(
            json!({
                "type": "fact",
                "subject": "svc-cap",
                "predicate": "uses",
                "object": format!("tool-{i}"),
                "evidence": evidence,
            })
            .to_string(),
        );
    }
    let jsonl = lines.join("\n");

    let imp = reg
        .call(&hub, &op, "kg_import", json!({ "format": "jsonl", "data": jsonl, "dry_run": false }))
        .await
        .unwrap();
    assert_eq!(imp["created"]["facts"], 40, "expected 40 facts (2,000 episodes) before cap: {imp}");
    let cap_drops: Vec<&Value> = imp["dropped"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["reason"] == "import_episode_limit_exceeded")
        .collect();
    assert_eq!(cap_drops.len(), 2, "expected remaining 2 facts dropped at episode cap: {imp}");

    let ep_count: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM graph_nodes WHERE org_id = ?1 AND kind = 'episode'",
                rusqlite::params![DEFAULT_ORG],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(ep_count, ua_graph::interchange::MAX_IMPORT_EPISODE_INSERTS as i64);
}

/// Regression (#3171 review): attempted episode inserts are charged against
/// `MAX_IMPORT_EPISODE_INSERTS` even when a fact merges as `duplicate_fact` or
/// rolls back near the cap, and `{"validTo": null, "valid_to": "..."}` still
/// drops as `closed_fact_not_importable`.
#[tokio::test]
async fn import_charges_attempted_episodes_on_duplicate_facts_and_checks_both_valid_to_keys() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let op = operator();

    // 1. Seed one existing fact (svc-dup -> uses -> tool-dup).
    let seed = [
        json!({ "type": "entity", "id": "svc-dup", "class": "Service", "label": "Dup Service" }).to_string(),
        json!({ "type": "entity", "id": "tool-dup", "class": "Tool", "label": "Dup Tool" }).to_string(),
        json!({
            "type": "fact",
            "subject": "svc-dup",
            "predicate": "uses",
            "object": "tool-dup",
        })
        .to_string(),
    ]
    .join("\n");
    let seeded = reg
        .call(&hub, &op, "kg_import", json!({ "format": "jsonl", "data": seed, "dry_run": false }))
        .await
        .unwrap();
    assert_eq!(seeded["created"]["facts"], 1, "{seeded}");

    // 2. Import 42 duplicate copies of that same fact, each carrying 50 fresh
    //    episode refs (42 * 50 = 2,100 > 2,000 cap), plus one closed fact with
    //    `validTo: null` AND a real `valid_to`.
    let mut lines = Vec::new();
    lines.push(
        json!({ "type": "entity", "id": "svc-dup", "class": "Service", "label": "Dup Service" }).to_string(),
    );
    lines.push(
        json!({ "type": "entity", "id": "tool-dup", "class": "Tool", "label": "Dup Tool" }).to_string(),
    );
    lines.push(
        json!({
            "type": "fact",
            "subject": "svc-dup",
            "predicate": "uses",
            "object": "tool-dup",
            "validTo": null,
            "valid_to": "2026-01-01T00:00:00Z",
        })
        .to_string(),
    );
    for i in 0..42 {
        let evidence: Vec<Value> = (0..50)
            .map(
                |j| json!({ "episode": format!("dup-ep-{i}-{j}"), "extractor": "import", "confidence": 0.8 }),
            )
            .collect();
        lines.push(
            json!({
                "type": "fact",
                "subject": "svc-dup",
                "predicate": "uses",
                "object": "tool-dup",
                "evidence": evidence,
            })
            .to_string(),
        );
    }

    let imp = reg
        .call(
            &hub,
            &op,
            "kg_import",
            json!({ "format": "jsonl", "data": lines.join("\n"), "dry_run": false }),
        )
        .await
        .unwrap();

    // First 40 duplicate facts attempt 2,000 episode inserts (all rolled back on
    // duplicate_fact -> merged), and the remaining 2 hit the attempted-episode cap.
    assert_eq!(imp["created"]["facts"], 0, "{imp}");
    assert_eq!(imp["merged"]["facts"], 40, "expected 40 merged duplicates before attempted cap: {imp}");
    let cap_drops: Vec<&Value> = imp["dropped"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["reason"] == "import_episode_limit_exceeded")
        .collect();
    assert_eq!(cap_drops.len(), 2, "duplicate facts must still hit attempted episode cap: {imp}");
    let closed_drops: Vec<&Value> = imp["dropped"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["reason"] == "closed_fact_not_importable")
        .collect();
    assert_eq!(closed_drops.len(), 1, "validTo:null + valid_to:<ts> must drop as closed: {imp}");

    // All duplicate fact savepoints rolled back cleanly -> 0 episode rows persisted.
    let ep_count: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT COUNT(*) FROM graph_nodes WHERE org_id = ?1 AND kind = 'episode'",
                rusqlite::params![DEFAULT_ORG],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(ep_count, 0);
}
