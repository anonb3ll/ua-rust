//! Knowledge layer, slice K10 (`docs/knowledge-graph.md`, "Interchange" item 4,
//! task #3157): Open Knowledge Format (OKF) v0.3 bundle export and import —
//! lossless cross-organization round-trip with deterministic non-ULID paths,
//! structural validation + `ua_memory::okf::parse` compatibility, visible
//! memory notes & vault Wiki pages with export-only wikilink conversion,
//! newest-first `log.md`, OKF §11 tolerance for unknown types/keys/broken
//! links, and strict organization / visibility / per-link fences.

use std::collections::BTreeMap;
use std::path::PathBuf;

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

fn hub_with_vault() -> (Hub, PathBuf, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let vault_root = dir.path().join("vault");
    std::fs::create_dir_all(&vault_root).unwrap();
    let vault_root = vault_root.canonicalize().unwrap();
    let mut cfg = Config { human_identities: vec!["operator".into()], ..Config::default() };
    cfg.home = dir.path().to_path_buf();
    cfg.db_path = Some(dir.path().join("ua.db"));
    cfg.vault_path = Some(vault_root.clone());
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
    (hub, vault_root, dir)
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

fn bundle_files(resp: &Value) -> BTreeMap<String, String> {
    resp["document"]["files"]
        .as_object()
        .expect("OKF bundle document.files object")
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().expect("file body string").to_string()))
        .collect()
}

/// Strip volatile timestamps/ULIDs from entity frontmatter so Org A -> Org B
/// OKF exports can be compared structurally for exact lossless round-trip.
fn canonical_okf_entities(files: &BTreeMap<String, String>) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for (path, body) in files {
        if !path.starts_with("entities/") || path == "entities/index.md" {
            continue;
        }
        let fm_raw = body
            .strip_prefix("---\n")
            .and_then(|rest| rest.split_once("\n---\n"))
            .map(|(fm, _)| fm)
            .expect("entity concept frontmatter");
        let fm: Value = serde_saphyr::from_str(fm_raw).expect("valid YAML frontmatter");
        let facts: Vec<Value> = fm
            .get("x-ua-facts")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|f| {
                        json!({
                            "predicate": f["predicate"],
                            "object_path": f.get("object_path"),
                            "value": f.get("value"),
                            "state": f["state"],
                            "confidence": f["confidence"],
                            "world_from": f.get("world_from"),
                            "world_to": f.get("world_to"),
                            "valid_from": f["valid_from"],
                            "valid_to": f.get("valid_to"),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.insert(
            path.clone(),
            json!({
                "type": fm["type"],
                "title": fm["title"],
                "status": fm["status"],
                "aliases": fm.get("aliases"),
                "keys": fm.get("x-ua-keys"),
                "visibility": fm.get("x-ua-visibility"),
                "facts": facts,
            }),
        );
    }
    out
}

#[tokio::test]
async fn okf_round_trip_into_empty_org_compares_equal_with_zero_duplicates() {
    let (hub, _vault, _dir) = hub_with_vault();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");
    let (owner_b, agent_b) = provision_org_b(&hub);

    // 1. Custom published ontology in default org.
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
        json!({
            "predicate": {
                "name": "deployed_in",
                "inverse_name": "hosts_service",
                "domain": "Microservice",
                "range_class": "Project",
                "cardinality": "many",
                "temporal": true,
                "description": "Where a microservice is deployed."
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
                "name": "release_tag",
                "domain": "Microservice",
                "range_datatype": "string",
                "cardinality": "one",
                "temporal": true,
                "description": "Current deployed tag."
            }
        }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "kg_ontology_publish", json!({ "kind": "predicate", "name": "release_tag" }))
        .await
        .unwrap();

    // 2. Seed entities, aliases, keys, visible episode source, and bitemporal facts.
    let gw = reg
        .call(
            &hub,
            &dev,
            "kg_entity_upsert",
            json!({
                "class": "Microservice",
                "label": "Gateway API",
                "aliases": ["edge-gw", "api-gateway"],
                "keys": ["svc:gateway-v1"]
            }),
        )
        .await
        .unwrap();
    let gw_id = gw["entity"]["id"].as_str().unwrap().to_string();

    let prod = reg
        .call(
            &hub,
            &dev,
            "kg_entity_upsert",
            json!({
                "class": "Project",
                "label": "Production Cluster",
                "keys": ["cluster:prod-us"]
            }),
        )
        .await
        .unwrap();
    let prod_id = prod["entity"]["id"].as_str().unwrap().to_string();

    seed_episode(&hub, DEFAULT_ORG, "ep-okf-1", "episode:okf-1", "org", None);

    reg.call(
        &hub,
        &op,
        "kg_fact_assert",
        json!({
            "subject": gw_id,
            "predicate": "deployed_in",
            "object": prod_id,
            "world_from": "2026-01-15T00:00:00Z",
            "sources": [{
                "episode_id": "ep-okf-1",
                "extractor": "structural",
                "extractor_version": "1.0",
                "confidence": 0.92,
                "span": { "line": 4 }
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
            "subject": gw_id,
            "predicate": "release_tag",
            "literal": "v2.4.1",
            "world_from": "2026-02-01T12:00:00Z",
            "sources": [{
                "episode_id": "ep-okf-1",
                "extractor": "structural",
                "extractor_version": "1.0",
                "confidence": 0.95
            }]
        }),
    )
    .await
    .unwrap();

    // 3. Export OKF v0.3 bundle from default org.
    let exp_a = reg.call(&hub, &dev, "kg_export", json!({ "format": "okf" })).await.unwrap();
    assert_eq!(exp_a["format"], "okf");
    assert_eq!(exp_a["document"]["okf_version"], "0.3");
    assert_eq!(exp_a["document"]["adapter"], "okf/0.3");
    let files_a = bundle_files(&exp_a);
    assert!(files_a.contains_key("index.md"));
    assert!(files_a.contains_key("entities/index.md"));
    assert!(files_a.contains_key("log.md"));
    assert!(files_a.contains_key("entities/microservice-gateway-api.md"));
    assert!(files_a.contains_key("entities/project-production-cluster.md"));

    // Structural validator must pass with zero errors.
    let errs = ua_graph::okf::validate_okf_bundle(&files_a);
    assert!(errs.is_empty(), "expected valid OKF bundle, got errors: {errs:?}");

    // Every exported entity concept must also parse cleanly with `ua_memory::okf::parse` (#3156).
    let gw_md = &files_a["entities/microservice-gateway-api.md"];
    let parsed = ua_memory::okf::parse(gw_md).expect("ua_memory::okf::parse must accept exported concept");
    assert_eq!(parsed.kind, "Microservice");
    assert_eq!(parsed.status, ua_memory::okf::Lifecycle::Stable);
    assert!(parsed.source_count >= 1, "sources[] should carry visible evidence refs");
    assert!(gw_md.contains("[^src-1]:"), "body should carry matching [^src-1] footnote");

    let doc_a = exp_a["document"].clone();

    // 4. Dry-run import into empty org-b must report creates and leave org-b empty.
    let dry = reg
        .call(
            &hub,
            &owner_b,
            "kg_import",
            json!({
                "format": "okf",
                "data": doc_a,
                "dry_run": true,
                "publish_ontology": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["created"]["classes"], 1);
    assert_eq!(dry["created"]["predicates"], 2);
    assert_eq!(dry["created"]["entities"], 2);
    assert_eq!(dry["created"]["facts"], 2);

    let after_dry = reg.call(&hub, &owner_b, "kg_export", json!({ "format": "okf" })).await.unwrap();
    assert!(canonical_okf_entities(&bundle_files(&after_dry)).is_empty(), "dry-run must not write to org-b");

    // Non-operator in org-b cannot publish ontology.
    let err = reg
        .call(
            &hub,
            &agent_b,
            "kg_import",
            json!({
                "format": "okf",
                "data": doc_a,
                "dry_run": false,
                "publish_ontology": true
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "denied");

    // 5. Live import into org-b as org owner.
    let live = reg
        .call(
            &hub,
            &owner_b,
            "kg_import",
            json!({
                "format": "okf",
                "data": doc_a,
                "dry_run": false,
                "publish_ontology": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(live["dry_run"], false);
    assert_eq!(live["created"]["classes"], 1);
    assert_eq!(live["created"]["predicates"], 2);
    assert_eq!(live["created"]["entities"], 2);
    assert_eq!(live["created"]["facts"], 2);
    assert!(live["dropped"].as_array().unwrap().is_empty(), "no dropped records: {live}");

    // 6. Export org-b as OKF and assert identical paths, entities, and facts.
    let exp_b = reg.call(&hub, &owner_b, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let files_b = bundle_files(&exp_b);
    let errs_b = ua_graph::okf::validate_okf_bundle(&files_b);
    assert!(errs_b.is_empty(), "org-b OKF bundle errors: {errs_b:?}");
    assert_eq!(canonical_okf_entities(&files_a), canonical_okf_entities(&files_b));

    // 7. Re-import into org-b must be strictly idempotent (zero duplicates).
    let repeat = reg
        .call(
            &hub,
            &owner_b,
            "kg_import",
            json!({
                "format": "okf",
                "data": doc_a,
                "dry_run": false,
                "publish_ontology": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(repeat["created"]["classes"], 0);
    assert_eq!(repeat["created"]["predicates"], 0);
    assert_eq!(repeat["created"]["entities"], 0);
    assert_eq!(repeat["created"]["facts"], 0);
    assert_eq!(repeat["merged"]["entities"], 2);
    assert_eq!(repeat["merged"]["facts"], 2);
}

#[tokio::test]
async fn okf_exports_memory_notes_and_vault_wiki_with_export_only_wikilinks_and_log() {
    let (hub, vault_root, _dir) = hub_with_vault();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");

    // 1. Write two vault Wiki pages with wikilinks (vault_write indexes vault_note + links_to edges).
    let gw_raw = "# Gateway\n\nCore ingress service.\n";
    let arch_raw = "# Architecture\n\nRequests enter through [[Wiki/Gateway|API Gateway]] and [[Gateway]].\n";
    reg.call(&hub, &op, "vault_write", json!({ "path": "Wiki/Gateway.md", "content": gw_raw }))
        .await
        .unwrap();
    reg.call(&hub, &op, "vault_write", json!({ "path": "Wiki/Architecture.md", "content": arch_raw }))
        .await
        .unwrap();

    // 2. Save a visible org memory note.
    reg.call(
        &hub,
        &dev,
        "memory_save",
        json!({
            "title": "Deployment Checklist",
            "content": "Verify healthz and read [[Wiki/Gateway|Gateway Docs]] before shifting traffic.",
            "tags": ["ops", "deploy"],
            "visibility": "org"
        }),
    )
    .await
    .unwrap();

    // 3. Create two KG entities so `log.md` has multiple ordered events.
    reg.call(&hub, &dev, "kg_entity_upsert", json!({ "class": "Service", "label": "Router" })).await.unwrap();
    reg.call(&hub, &dev, "kg_entity_upsert", json!({ "class": "Service", "label": "Billing" }))
        .await
        .unwrap();

    // 4. Export OKF v0.3 bundle.
    let exp = reg.call(&hub, &dev, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let files = bundle_files(&exp);
    let errs = ua_graph::okf::validate_okf_bundle(&files);
    assert!(errs.is_empty(), "expected valid full OKF bundle, got: {errs:?}");

    // Memory notes exported under `notes/` with `notes/index.md`.
    assert!(files.contains_key("notes/index.md"));
    let note_entry = files
        .iter()
        .find(|(p, _)| p.starts_with("notes/") && p.as_str() != "notes/index.md")
        .expect("exported memory note");
    let parsed_note = ua_memory::okf::parse(note_entry.1).expect("note must parse as OKF concept");
    assert_eq!(parsed_note.kind, "memory_note");
    assert!(
        note_entry.1.contains("[Gateway Docs](/wiki/"),
        "note wikilink should be converted to bundle-relative markdown link: {}",
        note_entry.1
    );

    // Vault Wiki pages exported under `wiki/` with export-only wikilink conversion.
    assert!(files.contains_key("wiki/index.md"));
    let arch_entry = files
        .iter()
        .find(|(p, _)| p.starts_with("wiki/") && p.contains("architecture"))
        .expect("exported Wiki/Architecture.md");
    assert!(
        arch_entry.1.contains("[API Gateway](/wiki/"),
        "aliased wikilink should convert on export: {}",
        arch_entry.1
    );
    assert!(
        !arch_entry.1.contains("[[Wiki/Gateway|API Gateway]]"),
        "raw wikilink should be converted in exported OKF file: {}",
        arch_entry.1
    );
    assert!(
        arch_entry.1.contains("x-ua-edges:"),
        "indexed vault links_to edge should appear in x-ua-edges: {}",
        arch_entry.1
    );

    // Vault files on disk MUST remain byte-identical (never mutated by export).
    let on_disk_arch = std::fs::read_to_string(vault_root.join("Wiki/Architecture.md")).unwrap();
    assert_eq!(on_disk_arch, arch_raw, "OKF export must never mutate vault files on disk");
    let on_disk_gw = std::fs::read_to_string(vault_root.join("Wiki/Gateway.md")).unwrap();
    assert_eq!(on_disk_gw, gw_raw, "OKF export must never mutate vault files on disk");

    // `log.md` lists KG ledger events newest-first.
    let log_md = &files["log.md"];
    assert!(log_md.contains("agent.kg.entity_created"), "log.md should include KG events: {log_md}");
    let timestamps: Vec<&str> =
        log_md.lines().filter_map(|l| l.strip_prefix("- `").and_then(|r| r.split('`').next())).collect();
    assert!(timestamps.len() >= 2, "expected multiple log entries in log.md: {log_md}");
    for w in timestamps.windows(2) {
        assert!(w[0] >= w[1], "log.md must be ordered newest-first: {timestamps:?}");
    }
}

#[tokio::test]
async fn okf_import_tolerates_unknown_types_keys_and_broken_links_per_spec_section_11() {
    let (hub, _vault, _dir) = hub_with_vault();
    let reg = builtin_registry();
    let dev = agent("builder-1");

    let bundle = json!({
        "okf_version": "0.3",
        "files": {
            "index.md": "---\nokf_version: \"0.3\"\ntype: index\ntitle: \"Mixed\"\n---\n\n# Mixed\n",
            "log.md": "# Log\n\n- `2026-01-01T00:00:00Z` **agent.kg.imported** — seed\n",
            "README.md": "# Bundle README\n\nNo frontmatter here — OKF §11 skips non-concept files.\n",
            "entities/service-alpha.md": "---\ntype: Service\ntitle: Alpha Service\nstatus: stable\ncustom_unknown_key: true\nx-vendor-meta:\n  tier: gold\naliases:\n  - alpha-svc\nx-ua-keys:\n  - svc:alpha\nx-ua-edges:\n  - kind: refers_to\n    target: /entities/does-not-exist.md\n    label: Ghost\n---\n\n# Alpha Service\n",
            "entities/alien-mystery.md": "---\ntype: AlienArtifact\ntitle: Mystery\nstatus: stable\n---\n\n# Mystery\n",
            "entities/service-beta.md": "---\ntype: Service\ntitle: Beta Service\nx-ua-facts:\n  - predicate: depends_on\n    object_path: /entities/missing-target.md\n---\n\n# Beta Service\n"
        }
    });

    let report = reg
        .call(
            &hub,
            &dev,
            "kg_import",
            json!({
                "format": "okf",
                "data": bundle,
                "dry_run": false
            }),
        )
        .await
        .unwrap();

    // Valid entities (`Alpha Service` and `Beta Service`) were created despite unknown keys,
    // unknown `AlienArtifact` concept, broken `x-ua-edges` link, and broken fact target.
    assert_eq!(report["created"]["entities"], 2, "report: {report}");
    let dropped = report["dropped"].as_array().unwrap();
    let reasons: Vec<&str> = dropped.iter().filter_map(|d| d["reason"].as_str()).collect();
    assert!(reasons.contains(&"unknown_class"), "unknown type should be reported in dropped: {dropped:?}");
    assert!(
        reasons.contains(&"broken_link"),
        "broken x-ua-edges link should be reported in dropped: {dropped:?}"
    );
    assert!(
        reasons.contains(&"unknown_predicate"),
        "unknown predicate in x-ua-facts should be reported in dropped: {dropped:?}"
    );
}

#[tokio::test]
async fn okf_export_enforces_org_visibility_and_per_link_fences() {
    let (hub, _vault, _dir) = hub_with_vault();
    let reg = builtin_registry();
    let op = operator();
    let (dev1, dev2) = {
        let id1 = ua_store::principals::mint_agent_id().to_string();
        let id2 = ua_store::principals::mint_agent_id().to_string();
        hub.db()
            .write(|tx| {
                let now = ua_core::time::now();
                tx.execute(
                    "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                     VALUES (?1, 'builder-1', ?2, ?2, ?3)",
                    rusqlite::params![DEFAULT_ORG, now, id1],
                )?;
                tx.execute(
                    "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                     VALUES (?1, 'builder-2', ?2, ?2, ?3)",
                    rusqlite::params![DEFAULT_ORG, now, id2],
                )?;
                Ok(())
            })
            .unwrap();
        let mut a1 = agent("builder-1");
        a1.principal_kind = Some(PrincipalKind::Agent);
        a1.principal_id = Some(id1);
        let mut a2 = agent("builder-2");
        a2.principal_kind = Some(PrincipalKind::Agent);
        a2.principal_id = Some(id2);
        (a1, a2)
    };
    let (_owner_b, agent_b) = provision_org_b(&hub);

    // Org entity + private entity owned by builder-1.
    let gw = reg
        .call(
            &hub,
            &dev1,
            "kg_entity_upsert",
            json!({ "class": "Service", "label": "Public Gateway", "visibility": "org" }),
        )
        .await
        .unwrap();
    let gw_id = gw["entity"]["id"].as_str().unwrap().to_string();

    let secret = reg
        .call(
            &hub,
            &dev1,
            "kg_entity_upsert",
            json!({ "class": "Service", "label": "Secret Vault", "visibility": "private" }),
        )
        .await
        .unwrap();
    let secret_id = secret["entity"]["id"].as_str().unwrap().to_string();

    // Link Public Gateway -> Secret Vault with a typed non-fact edge (`refers_to`)
    // directly in graph_edges so we verify #3120 per-link visibility filtering.
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, state, confidence, \
                 assertion_scope, valid_from, valid_to, asserted_at, asserted_by, asserted_by_kind, \
                 source_kind, source_ref, meta_json) \
                 VALUES ('edge-priv-1', ?1, ?2, ?3, 'refers_to', 'active', NULL, 'test', ?4, NULL, ?4, \
                         'builder-1', 'agent', 'tool', 'test', '{}')",
                rusqlite::params![DEFAULT_ORG, gw_id, secret_id, now],
            )?;
            Ok(())
        })
        .unwrap();

    // Fact on Public Gateway whose ONLY source episode is private to operator
    // (active immediately because operator asserted it; hidden from peer agents).
    seed_episode(
        &hub,
        DEFAULT_ORG,
        "ep-priv-only",
        "episode:priv-only",
        "private",
        Some(("human", "operator")),
    );
    reg.call(
        &hub,
        &op,
        "kg_ontology_propose",
        json!({
            "predicate": {
                "name": "secret_note",
                "domain": "Service",
                "range_datatype": "string",
                "cardinality": "many"
            }
        }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "kg_ontology_publish", json!({ "kind": "predicate", "name": "secret_note" }))
        .await
        .unwrap();
    reg.call(
        &hub,
        &op,
        "kg_fact_assert",
        json!({
            "subject": gw_id,
            "predicate": "secret_note",
            "literal": "top-secret-token-hint",
            "sources": [{
                "episode_id": "ep-priv-only",
                "extractor": "structural",
                "extractor_version": "1.0",
                "confidence": 0.9
            }]
        }),
    )
    .await
    .unwrap();

    // Private memory note owned by builder-1.
    reg.call(
        &hub,
        &dev1,
        "memory_save",
        json!({
            "title": "Builder1 Private Scratchpad",
            "content": "PRIVATE_CANARY_STRING_999",
            "visibility": "private"
        }),
    )
    .await
    .unwrap();

    // 1. Export as builder-2 (same org, cannot see builder-1's private items).
    let exp_dev2 = reg.call(&hub, &dev2, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let dump_dev2 = serde_json::to_string(&exp_dev2).unwrap();
    assert!(dump_dev2.contains("Public Gateway"));
    assert!(!dump_dev2.contains("Secret Vault"), "private entity leaked to peer: {dump_dev2}");
    assert!(!dump_dev2.contains("secret-vault"), "private entity path/edge leaked to peer: {dump_dev2}");
    assert!(
        !dump_dev2.contains("top-secret-token-hint"),
        "private-episode-only fact leaked to peer: {dump_dev2}"
    );
    assert!(
        !dump_dev2.contains("PRIVATE_CANARY_STRING_999"),
        "private memory note leaked to peer: {dump_dev2}"
    );
    assert!(
        !dump_dev2.contains("Builder1 Private Scratchpad"),
        "private memory title leaked to peer: {dump_dev2}"
    );
    let gw_md_dev2 = exp_dev2["document"]["files"]["entities/service-public-gateway.md"].as_str().unwrap();
    assert!(
        !gw_md_dev2.contains("x-ua-edges"),
        "per-link visibility must hide edge to private neighbor: {gw_md_dev2}"
    );

    // 2. Export as builder-1 (owner): sees their own private entity, edge, and note,
    //    but still cannot see operator's private-episode fact.
    let exp_dev1 = reg.call(&hub, &dev1, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let dump_dev1 = serde_json::to_string(&exp_dev1).unwrap();
    assert!(dump_dev1.contains("Secret Vault"));
    assert!(dump_dev1.contains("PRIVATE_CANARY_STRING_999"));
    assert!(!dump_dev1.contains("top-secret-token-hint"));

    // Export as operator (owner of ep-priv-only): sees the private-episode fact.
    let exp_op = reg.call(&hub, &op, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let dump_op = serde_json::to_string(&exp_op).unwrap();
    assert!(dump_op.contains("top-secret-token-hint"));

    // 3. Export as agent_b (different org): sees ZERO default-org entities, notes, or log entries.
    let exp_b = reg.call(&hub, &agent_b, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let dump_b = serde_json::to_string(&exp_b).unwrap();
    assert!(!dump_b.contains("Public Gateway"), "default org leaked into org-b: {dump_b}");
    assert!(!dump_b.contains("Secret Vault"), "private entity leaked into org-b: {dump_b}");
    assert!(!dump_b.contains("secret_note"), "default org ontology/log leaked into org-b: {dump_b}");
}

/// Regression test for B1: concepts titled `Index` (`notes/index.md`,
/// `Wiki/Index.md`, `Wiki/Sub/Index.md`) must never be overwritten by the
/// generated directory `index.md` navigation files.
#[tokio::test]
async fn okf_reserves_index_paths_so_notes_and_wiki_titled_index_survive() {
    let (hub, _vault, _dir) = hub_with_vault();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");

    reg.call(
        &hub,
        &dev,
        "memory_save",
        json!({
            "title": "Index",
            "content": "NOTE_INDEX_BODY_SURVIVED",
            "visibility": "org"
        }),
    )
    .await
    .unwrap();
    reg.call(
        &hub,
        &op,
        "vault_write",
        json!({ "path": "Wiki/Index.md", "content": "# Index\n\nWIKI_ROOT_INDEX_BODY_SURVIVED\n" }),
    )
    .await
    .unwrap();
    reg.call(
        &hub,
        &op,
        "vault_write",
        json!({ "path": "Wiki/Sub/Index.md", "content": "# Index\n\nWIKI_SUB_INDEX_BODY_SURVIVED\n" }),
    )
    .await
    .unwrap();

    let exp = reg.call(&hub, &dev, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let files = bundle_files(&exp);
    let errs = ua_graph::okf::validate_okf_bundle(&files);
    assert!(errs.is_empty(), "bundle validation failed: {errs:?}");

    // Directory indexes exist AND are navigation files (`type: index`).
    assert!(files.contains_key("notes/index.md"));
    assert!(files.contains_key("wiki/index.md"));
    assert!(files.contains_key("wiki/sub/index.md"));

    // All three `Index` concepts got suffixed `-2.md` and preserved their bodies.
    let note_body = files.get("notes/index-2.md").expect("notes/index-2.md must exist");
    assert!(note_body.contains("NOTE_INDEX_BODY_SURVIVED"), "{note_body}");
    assert_eq!(ua_memory::okf::parse(note_body).expect("valid OKF note").kind, "memory_note");
    assert!(files["notes/index.md"].contains("(/notes/index-2.md)"), "{}", files["notes/index.md"]);

    let wiki_root_body = files.get("wiki/index-2.md").expect("wiki/index-2.md must exist");
    assert!(wiki_root_body.contains("WIKI_ROOT_INDEX_BODY_SURVIVED"), "{wiki_root_body}");
    assert!(files["wiki/index.md"].contains("(/wiki/index-2.md)"), "{}", files["wiki/index.md"]);

    let wiki_sub_body = files.get("wiki/sub/index-2.md").expect("wiki/sub/index-2.md must exist");
    assert!(wiki_sub_body.contains("WIKI_SUB_INDEX_BODY_SURVIVED"), "{wiki_sub_body}");
    assert!(files["wiki/sub/index.md"].contains("(/wiki/sub/index-2.md)"), "{}", files["wiki/sub/index.md"]);
}

/// Regression test for B2: a 3-level nested wiki page (`Wiki/A/B/C.md`) must
/// generate a clean ancestor chain of `index.md` files whose every Markdown
/// link resolves to an existing key in `files`.
#[tokio::test]
async fn okf_nested_three_level_wiki_directory_indexes_resolve_every_link() {
    let (hub, _vault, _dir) = hub_with_vault();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");

    reg.call(
        &hub,
        &op,
        "vault_write",
        json!({ "path": "Wiki/A/B/C.md", "content": "# Leaf C\n\nDeeply nested wiki page.\n" }),
    )
    .await
    .unwrap();

    let exp = reg.call(&hub, &dev, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let files = bundle_files(&exp);
    let errs = ua_graph::okf::validate_okf_bundle(&files);
    assert!(errs.is_empty(), "nested 3-level OKF bundle failed validation: {errs:?}");

    assert!(files.contains_key("wiki/a/b/c.md"), "keys: {:?}", files.keys().collect::<Vec<_>>());
    assert!(files["wiki/index.md"].contains("[A](/wiki/a/index.md)"), "{}", files["wiki/index.md"]);
    assert!(files["wiki/a/index.md"].contains("[B](/wiki/a/b/index.md)"), "{}", files["wiki/a/index.md"]);
    assert!(
        files["wiki/a/b/index.md"].contains("[Leaf C](/wiki/a/b/c.md)"),
        "{}",
        files["wiki/a/b/index.md"]
    );

    // Assert every Markdown link target `(/...)` in every `index.md` resolves to a real `files` key.
    for (path, body) in &files {
        if path == "index.md" || path.ends_with("/index.md") {
            let mut rest = body.as_str();
            while let Some(idx) = rest.find("](/") {
                let after = &rest[idx + 2..];
                let end = after.find(')').expect("closing paren on markdown link");
                let target = after[..end].trim_start_matches('/');
                assert!(
                    files.contains_key(target),
                    "{path} contains broken index link /{target} (keys={:?})",
                    files.keys().collect::<Vec<_>>()
                );
                rest = &after[end + 1..];
            }
        }
    }
}

/// Regression test for B3: bounded OKF export caps must never omit data
/// silently; every hit cap surfaces in `ExportResult.truncated`,
/// `document.truncated`, `document.truncation`, and root `index.md`
/// (`x-ua-truncated`).
#[tokio::test]
async fn okf_export_reports_explicit_truncation_markers_when_caps_hit() {
    let (hub, _vault, _dir) = hub_with_vault();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");

    // Seed 2 entities, 2 org memory notes, 2 wiki pages, and >= 2 KG ledger events.
    reg.call(&hub, &dev, "kg_entity_upsert", json!({ "class": "Service", "label": "Alpha" })).await.unwrap();
    reg.call(&hub, &dev, "kg_entity_upsert", json!({ "class": "Service", "label": "Beta" })).await.unwrap();
    reg.call(
        &hub,
        &dev,
        "memory_save",
        json!({ "title": "Note One", "content": "First note", "visibility": "org" }),
    )
    .await
    .unwrap();
    reg.call(
        &hub,
        &dev,
        "memory_save",
        json!({ "title": "Note Two", "content": "Second note", "visibility": "org" }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "vault_write", json!({ "path": "Wiki/One.md", "content": "# One\n\nBody 1\n" }))
        .await
        .unwrap();
    reg.call(&hub, &op, "vault_write", json!({ "path": "Wiki/Two.md", "content": "# Two\n\nBody 2\n" }))
        .await
        .unwrap();

    // Uncapped export reports `truncated = false` and omits `x-ua-truncated` in root `index.md`.
    let full = reg.call(&hub, &dev, "kg_export", json!({ "format": "okf" })).await.unwrap();
    assert_eq!(full["truncated"], false, "full={full}");
    assert_eq!(full["document"]["truncated"], false);
    assert!(!full["document"]["files"]["index.md"].as_str().unwrap().contains("x-ua-truncated"));

    // Capped export (`max_entities = 1`, `max_notes = 1`, `max_wiki_pages = 1`, `max_log_entries = 1`,
    // plus `as_of`) reports every truncated section explicitly and marks root `index.md`.
    let capped = reg
        .call(
            &hub,
            &dev,
            "kg_export",
            json!({
                "format": "okf",
                "max_entities": 1,
                "max_notes": 1,
                "max_wiki_pages": 1,
                "max_log_entries": 1,
                "as_of": "2099-01-01T00:00:00Z"
            }),
        )
        .await
        .unwrap();
    assert_eq!(capped["truncated"], true, "capped={capped}");
    assert_eq!(capped["document"]["truncated"], true);
    let tr = &capped["document"]["truncation"];
    assert_eq!(tr["graph"], true, "tr={tr}");
    assert_eq!(tr["notes"], true, "tr={tr}");
    assert_eq!(tr["wiki_pages"], true, "tr={tr}");
    assert_eq!(tr["log_entries"], true, "tr={tr}");
    assert_eq!(tr["as_of_note_window"], true, "tr={tr}");
    let root_idx = capped["document"]["files"]["index.md"].as_str().unwrap();
    assert!(root_idx.contains("x-ua-truncated:"), "root index.md must carry x-ua-truncated: {root_idx}");

    // Bundle still validates cleanly even when truncated.
    let errs = ua_graph::okf::validate_okf_bundle(&bundle_files(&capped));
    assert!(errs.is_empty(), "truncated OKF bundle failed validation: {errs:?}");
}

/// Security regression: `kg_export format=okf` must not expose vault file bodies
/// to a profile that is not allowed `vault_read` (Operator has kg_export but
/// not vault_read). The wiki section is omitted and the denial is explicit.
#[tokio::test]
async fn okf_wiki_export_requires_vault_read_profile() {
    let (hub, _vault, _dir) = hub_with_vault();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");
    let operator_profile = caller("operator", ActorKind::Human, Profile::Operator, DEFAULT_ORG);

    reg.call(
        &hub,
        &op,
        "vault_write",
        json!({ "path": "Wiki/VaultGate.md", "content": "# Vault Gate\n\nVAULT_BODY_CANARY_888\n" }),
    )
    .await
    .unwrap();

    // Developer (has vault_read): sees the indexed wiki page body.
    let dev_exp = reg.call(&hub, &dev, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let dev_dump = serde_json::to_string(&dev_exp).unwrap();
    assert!(dev_dump.contains("VAULT_BODY_CANARY_888"), "developer should get wiki body");
    assert!(bundle_files(&dev_exp).keys().any(|k| k.starts_with("wiki/")));

    // Operator profile (no vault_read): no wiki/ files and no body in any field.
    let op_exp = reg.call(&hub, &operator_profile, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let op_dump = serde_json::to_string(&op_exp).unwrap();
    assert_eq!(
        op_exp["document"]["truncation"]["wiki_vault_read_denied"], true,
        "denial must be explicit: {op_exp}"
    );
    assert_eq!(op_exp["truncated"], true);
    let op_files = bundle_files(&op_exp);
    assert!(
        !op_files.keys().any(|k| k.starts_with("wiki/")),
        "operator export must omit wiki/: {:?}",
        op_files.keys().collect::<Vec<_>>()
    );
    assert!(
        !op_dump.contains("VAULT_BODY_CANARY_888") && !op_dump.contains("Vault Gate"),
        "vault body/title leaked to profile without vault_read: {op_dump}"
    );
    let root_index = op_exp["document"]["files"]["index.md"].as_str().unwrap();
    assert!(root_index.contains("wiki_vault_read_denied: true"), "{root_index}");
    let errs = ua_graph::okf::validate_okf_bundle(&op_files);
    assert!(errs.is_empty(), "operator bundle should still validate: {errs:?}");
}

/// Security regression: `log.md` must not expose fact assertion/review events
/// for facts the caller cannot see (private source episode or private endpoint),
/// and must fail closed for non-org-level events with no checkable id.
#[tokio::test]
async fn okf_log_hides_fact_events_for_hidden_facts() {
    let (hub, _vault, _dir) = hub_with_vault();
    let reg = builtin_registry();
    let op = operator();
    let dev = agent("builder-1");
    let peer = agent("builder-2");

    let gw = reg
        .call(
            &hub,
            &dev,
            "kg_entity_upsert",
            json!({ "class": "Service", "label": "Public Gateway", "visibility": "org" }),
        )
        .await
        .unwrap();
    let gw_id = gw["entity"]["id"].as_str().unwrap().to_string();

    // Fact backed only by operator's private episode: visible to operator, hidden from peer.
    seed_episode(
        &hub,
        DEFAULT_ORG,
        "ep-priv-op-review",
        "episode:priv-op-review",
        "private",
        Some(("human", "operator")),
    );
    reg.call(
        &hub,
        &op,
        "kg_ontology_propose",
        json!({
            "predicate": {
                "name": "secret_review",
                "domain": "Service",
                "range_datatype": "string",
                "cardinality": "many"
            }
        }),
    )
    .await
    .unwrap();
    reg.call(&hub, &op, "kg_ontology_publish", json!({ "kind": "predicate", "name": "secret_review" }))
        .await
        .unwrap();

    let proposed = reg
        .call(
            &hub,
            &dev,
            "kg_fact_assert",
            json!({
                "subject": gw_id,
                "predicate": "secret_review",
                "literal": "HIDDEN_REVIEW_VALUE_123",
                "sources": [{
                    "episode_id": "ep-priv-op-review",
                    "extractor": "structural",
                    "extractor_version": "1.0",
                    "confidence": 0.9
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(proposed["fact"]["state"], "proposed", "{proposed}");
    let fact_id = proposed["fact"]["id"].as_str().unwrap().to_string();

    // Operator (who can see the private episode) accepts the proposed fact:
    // this emits agent.kg.fact_accepted carrying fact_id + predicate "secret_review".
    let reviewed = reg
        .call(&hub, &op, "kg_fact_review", json!({ "fact_id": fact_id, "decision": "accept" }))
        .await
        .unwrap();
    assert_eq!(reviewed["decision"], "accepted", "{reviewed}");

    // Operator's own export includes the fact assertion + review log entries.
    let op_exp = reg.call(&hub, &op, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let op_log = op_exp["document"]["files"]["log.md"].as_str().unwrap();
    assert!(
        op_log.contains("agent.kg.fact_accepted") && !op_log.contains("HIDDEN_REVIEW_VALUE_123"),
        "operator should see fact review event (summary only): {op_log}"
    );

    // Peer must not learn the hidden fact's value, id, or assertion/review events.
    let peer_exp = reg.call(&hub, &peer, "kg_export", json!({ "format": "okf" })).await.unwrap();
    let peer_dump = serde_json::to_string(&peer_exp).unwrap();
    assert!(
        !peer_dump.contains("HIDDEN_REVIEW_VALUE_123"),
        "hidden fact value leaked through export: {peer_dump}"
    );
    let peer_log = peer_exp["document"]["files"]["log.md"].as_str().unwrap();
    assert!(
        !peer_log.contains(&fact_id)
            && !peer_log.contains("fact_accepted")
            && !peer_log.contains("fact_asserted"),
        "hidden fact events leaked in peer log.md: {peer_log}"
    );
}
