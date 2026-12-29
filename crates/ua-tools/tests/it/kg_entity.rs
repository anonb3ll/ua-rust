//! Knowledge layer, slice K2a (`docs/knowledge-graph.md`, "Entities and
//! resolution"): entity names, resolution tiers 1 and 2, and the
//! `kg_entity_get` / `kg_entity_upsert` tools.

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

async fn upsert(reg: &Registry, hub: &Hub, who: &Caller, args: Value) -> Value {
    reg.call(hub, who, "kg_entity_upsert", args).await.unwrap()
}

/// The refusal's reason code (when it has one) and message.
async fn refused(reg: &Registry, hub: &Hub, who: &Caller, tool: &str, args: Value) -> String {
    let e = reg.call(hub, who, tool, args).await.unwrap_err();
    format!("{} {e}", e.reason_code().unwrap_or("-"))
}

#[tokio::test]
async fn a_key_or_one_exact_name_resolves_to_the_same_entity() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let a = agent("builder-1");

    let first = upsert(
        &reg,
        &hub,
        &a,
        json!({ "class": "Repository", "label": "ua-rust", "aliases": ["UA Rust"],
                "keys": ["https://github.com/example/ua-rust"] }),
    )
    .await;
    assert_eq!(first["tier"], "created");
    assert_eq!(first["created"], true);
    let ext = first["entity"]["external_id"].as_str().unwrap().to_string();
    let id = first["entity"]["id"].as_str().unwrap().to_string();
    assert!(ext.starts_with("Repository:") && ext.len() == "Repository:".len() + 26, "{ext}");
    assert_eq!(first["entity"]["label"], "ua-rust");
    assert_eq!(first["entity"]["class"], "Repository");

    // Tier 1: the key decides, whatever the label says; the new label is kept
    // as an alias.
    let by_key = upsert(
        &reg,
        &hub,
        &a,
        json!({ "class": "Repository", "label": "the rust hub", "keys": ["HTTPS://github.com/example/ua-rust"] }),
    )
    .await;
    assert_eq!(by_key["tier"], "key");
    assert_eq!(by_key["created"], false);
    assert_eq!(by_key["entity"]["id"], id.as_str());
    assert_eq!(by_key["names_added"], 1);

    // Tier 2: one exact normalised name within the class.
    let by_name = upsert(&reg, &hub, &a, json!({ "class": "Repository", "label": "  ua   RUST " })).await;
    assert_eq!(by_name["tier"], "alias");
    assert_eq!(by_name["entity"]["id"], id.as_str());
    assert_eq!(by_name["names_added"], 0, "the name was already carried");

    // Another class does not match by name.
    let other = upsert(&reg, &hub, &a, json!({ "class": "Project", "label": "ua-rust" })).await;
    assert_eq!(other["tier"], "created");
    assert_ne!(other["entity"]["id"], id.as_str());

    // Read by external id and by node id.
    for key in [ext.as_str(), id.as_str()] {
        let got = reg.call(&hub, &a, "kg_entity_get", json!({ "id": key })).await.unwrap();
        assert_eq!(got["entity"]["id"], id.as_str());
        let aliases: Vec<&str> = got["entity"]["aliases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap())
            .collect();
        assert_eq!(aliases, ["UA Rust", "the rust hub"]);
        assert_eq!(got["entity"]["keys"].as_array().unwrap().len(), 1);
        assert_eq!(got["class_ancestry"], json!(["Repository", "Artifact", "Thing"]));
    }

    let channels: Vec<String> = hub
        .db()
        .read(|c| {
            Ok(c.prepare(
                "SELECT channel FROM event_log WHERE channel LIKE 'agent.kg.entity_%' ORDER BY seq",
            )?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(channels, ["agent.kg.entity_created", "agent.kg.entity_named", "agent.kg.entity_created"]);
}

#[tokio::test]
async fn an_ambiguous_name_creates_a_new_entity_and_names_the_candidates() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let a = agent("builder-1");
    let one =
        upsert(&reg, &hub, &a, json!({ "class": "Person", "label": "Sam Lee", "keys": ["sam@one.example"] }))
            .await;
    let two =
        upsert(&reg, &hub, &a, json!({ "class": "Person", "label": "Sam Lee", "keys": ["sam@two.example"] }))
            .await;
    assert_eq!(two["tier"], "created", "a different key is a different person");
    let three = upsert(&reg, &hub, &a, json!({ "class": "Person", "label": "sam lee" })).await;
    assert_eq!(three["tier"], "created");
    let mut candidates: Vec<&str> =
        three["candidates"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    candidates.sort_unstable();
    let mut expected =
        vec![one["entity"]["external_id"].as_str().unwrap(), two["entity"]["external_id"].as_str().unwrap()];
    expected.sort_unstable();
    assert_eq!(candidates, expected);
}

#[tokio::test]
async fn bad_requests_are_refused() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let a = agent("builder-1");
    let up = |args: Value| refused(&reg, &hub, &a, "kg_entity_upsert", args);

    assert!(up(json!({ "class": "Gadget", "label": "x" })).await.contains("unknown_class"));
    assert!(up(json!({ "class": "Person", "label": "   " })).await.contains("label"));
    assert!(up(json!({ "class": "Person", "label": "x".repeat(257) })).await.contains("label"));
    assert!(up(json!({ "class": "Person", "label": "a\u{7}b" })).await.contains("control"));
    assert!(
        up(json!({ "class": "Person", "label": "x", "keys": ["k1"], "visibility": "private" }))
            .await
            .contains("key_requires_org_visibility")
    );
    assert!(
        up(json!({ "class": "Person", "label": "x", "visibility": "team" })).await.contains("visibility")
    );
    assert!(up(json!({ "class": "Person", "label": "x", "org_id": "org-b" })).await.contains("org_id"));

    upsert(&reg, &hub, &a, json!({ "class": "Person", "label": "Ada", "keys": ["ada@example.org"] })).await;
    upsert(&reg, &hub, &a, json!({ "class": "Service", "label": "billing", "keys": ["svc:billing"] })).await;
    assert!(
        up(json!({ "class": "Person", "label": "Ada", "keys": ["ada@example.org", "svc:billing"] }))
            .await
            .contains("key_conflict")
    );
    assert!(
        up(json!({ "class": "Repository", "label": "billing", "keys": ["svc:billing"] }))
            .await
            .contains("class_mismatch")
    );
    // A subclass is related: an Actor key resolves to the Person.
    let actor =
        upsert(&reg, &hub, &a, json!({ "class": "Actor", "label": "A.", "keys": ["ada@example.org"] })).await;
    assert_eq!(actor["tier"], "key");
    assert_eq!(actor["entity"]["class"], "Person");

    assert!(
        refused(&reg, &hub, &a, "kg_entity_get", json!({ "id": "Person:nope" })).await.contains("not found")
    );
}

#[tokio::test]
async fn private_entities_are_neither_read_nor_matched_by_others() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let owner = agent("builder-1");
    let other = agent("builder-2");

    let private = upsert(
        &reg,
        &hub,
        &owner,
        json!({ "class": "Project", "label": "Skunkworks", "aliases": ["codename falcon"], "visibility": "private" }),
    )
    .await;
    let id = private["entity"]["id"].as_str().unwrap().to_string();
    let ext = private["entity"]["external_id"].as_str().unwrap().to_string();

    // The owner reads it, and matches it with a private mention.
    let mine = upsert(
        &reg,
        &hub,
        &owner,
        json!({ "class": "Project", "label": "codename falcon", "visibility": "private" }),
    )
    .await;
    assert_eq!(mine["entity"]["id"], id.as_str());
    reg.call(&hub, &owner, "kg_entity_get", json!({ "id": ext })).await.unwrap();

    // Another agent can neither read it nor learn of it through resolution:
    // the same name makes a new entity, with no candidates.
    for key in [id.as_str(), ext.as_str()] {
        let err = refused(&reg, &hub, &other, "kg_entity_get", json!({ "id": key })).await;
        assert!(err.contains("not found"), "{err}");
    }
    let theirs = upsert(&reg, &hub, &other, json!({ "class": "Project", "label": "Skunkworks" })).await;
    assert_eq!(theirs["tier"], "created");
    assert_ne!(theirs["entity"]["id"], id.as_str());
    assert!(theirs.get("candidates").is_none(), "{theirs}");
}

#[tokio::test]
async fn tier_two_matches_only_the_requested_visibility() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let owner = agent("builder-1");
    let other = agent("builder-2");
    let private = |label: &str, aliases: &[&str]| json!({ "class": "Project", "label": label, "aliases": aliases, "visibility": "private" });

    // An organization-visible mention does not land on the caller's own
    // private namesake: shared knowledge would be hidden on it.
    let nightjar = upsert(&reg, &hub, &owner, private("Nightjar", &[])).await;
    let shared = upsert(&reg, &hub, &owner, json!({ "class": "Project", "label": "Nightjar" })).await;
    assert_eq!(shared["tier"], "created");
    assert_eq!(shared["entity"]["visibility"], "org");
    assert_ne!(shared["entity"]["id"], nightjar["entity"]["id"]);
    assert!(shared.get("candidates").is_none(), "{shared}");
    // Others now reach the shared one.
    let seen = upsert(&reg, &hub, &other, json!({ "class": "Project", "label": "nightjar" })).await;
    assert_eq!(seen["tier"], "alias");
    assert_eq!(seen["entity"]["id"], shared["entity"]["id"]);

    // A private mention does not add its names to an organization entity:
    // they would be published to the whole organization.
    let atlas = upsert(&reg, &hub, &other, json!({ "class": "Project", "label": "Atlas" })).await;
    let notes = upsert(&reg, &hub, &owner, private("Atlas", &["atlas hiring plan"])).await;
    assert_eq!(notes["tier"], "created");
    assert_eq!(notes["entity"]["visibility"], "private");
    assert_ne!(notes["entity"]["id"], atlas["entity"]["id"]);
    let read = reg.call(&hub, &other, "kg_entity_get", json!({ "id": atlas["entity"]["id"] })).await.unwrap();
    assert_eq!(read["entity"]["aliases"], json!([]), "{read}");

    // With both an organization entity and the caller's private one, a
    // private mention resolves to the private one, not ambiguously.
    let again = upsert(&reg, &hub, &owner, private("ATLAS", &[])).await;
    assert_eq!(again["tier"], "alias");
    assert_eq!(again["entity"]["id"], notes["entity"]["id"]);
    assert!(again.get("candidates").is_none(), "{again}");
}

#[tokio::test]
async fn organizations_do_not_see_each_others_entities() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let agent_id = seed_org_b_agent(&hub);
    let b = Caller {
        principal_kind: Some(ua_core::PrincipalKind::Agent),
        principal_id: Some(agent_id.clone()),
        ..caller("builder-b", ActorKind::Agent, Profile::Developer, "org-b")
    };
    let a = agent("builder-1");

    let in_default =
        upsert(&reg, &hub, &a, json!({ "class": "Service", "label": "billing", "keys": ["svc:billing"] }))
            .await;
    let in_b =
        upsert(&reg, &hub, &b, json!({ "class": "Service", "label": "billing", "keys": ["svc:billing"] }))
            .await;
    assert_eq!(in_b["tier"], "created", "keys are unique per organization");
    assert_eq!(in_b["entity"]["asserted_by"], agent_id.as_str(), "recorded by principal id");
    let id_default = in_default["entity"]["id"].as_str().unwrap();
    let err = refused(&reg, &hub, &b, "kg_entity_get", json!({ "id": id_default })).await;
    assert!(err.contains("not found"), "{err}");

    // An org-b caller without a principal id is refused.
    let anon = caller("builder-b", ActorKind::Agent, Profile::Developer, "org-b");
    let err =
        refused(&reg, &hub, &anon, "kg_entity_upsert", json!({ "class": "Service", "label": "x" })).await;
    assert!(err.contains("principal_id_required"), "{err}");

    // Events of org-b carry ids only.
    let events: Vec<(String, Option<String>)> = hub
        .db()
        .read(|c| {
            Ok(c.prepare(
                "SELECT payload, originator FROM event_log WHERE channel LIKE 'agent.kg.entity_%' \
                 AND payload LIKE '%\"org_id\":\"org-b\"%'",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert_eq!(events.len(), 1);
    for (payload, originator) in events {
        assert!(!payload.contains("billing") && !payload.contains("Service"), "{payload}");
        assert_eq!(originator.as_deref(), Some("system"));
    }
}

#[tokio::test]
async fn reviewers_read_entities_but_do_not_write_them() {
    let (hub, _dir) = hub();
    let reg = builtin_registry();
    let made =
        upsert(&reg, &hub, &agent("builder-1"), json!({ "class": "Concept", "label": "idempotency" })).await;
    let reviewer = caller("reviewer-1", ActorKind::Agent, Profile::Reviewer, DEFAULT_ORG);
    reg.call(&hub, &reviewer, "kg_entity_get", json!({ "id": made["entity"]["id"] })).await.unwrap();
    let err =
        refused(&reg, &hub, &reviewer, "kg_entity_upsert", json!({ "class": "Concept", "label": "x" })).await;
    assert!(err.contains("not allowed") || err.contains("denied") || err.contains("profile"), "{err}");
}

#[test]
fn names_are_never_edited_or_deleted_and_keys_stay_unique() {
    let (hub, _dir) = hub();
    hub.db()
        .write(|tx| {
            tx.execute_batch(
                "INSERT INTO graph_nodes (id, org_id, kind, external_id, asserted_by, asserted_by_kind,
                     source_kind, source_ref, created_at, updated_at, class_id)
                 VALUES ('E1', 'default', 'entity', 'Person:E1', 'builder-1', 'agent', 'tool', 'tool:t',
                         '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', 'Person'),
                        ('E2', 'default', 'entity', 'Person:E2', 'builder-1', 'agent', 'tool', 'tool:t',
                         '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', 'Person');
                 INSERT INTO graph_node_aliases (id, org_id, node_id, alias, alias_norm, kind, source_kind,
                     source_ref, asserted_by, asserted_by_kind, created_at)
                 VALUES ('A1', 'default', 'E1', 'Ada', 'ada', 'label', 'tool', 't', 'builder-1', 'agent',
                         '2026-01-01T00:00:00+00:00'),
                        ('K1', 'default', 'E1', 'ada@x', 'ada@x', 'key', 'tool', 't', 'builder-1', 'agent',
                         '2026-01-01T00:00:00+00:00');",
            )?;
            Ok(())
        })
        .unwrap();
    let err = |sql: &str| hub.db().write(|tx| Ok(tx.execute_batch(sql)?)).unwrap_err().to_string();
    let ok = |sql: &str| hub.db().write(|tx| Ok(tx.execute_batch(sql)?)).unwrap();
    let alias = |id: &str, node: &str, norm: &str, kind: &str| {
        format!(
            "INSERT INTO graph_node_aliases (id, org_id, node_id, alias, alias_norm, kind, source_kind, source_ref,
                 asserted_by, asserted_by_kind, created_at)
             VALUES ('{id}', 'default', '{node}', '{norm}', '{norm}', '{kind}', 'tool', 't', 'builder-1', 'agent',
                     '2026-01-01T00:00:00+00:00');"
        )
    };
    assert!(err(&alias("A2", "E1", "ada two", "label")).contains("UNIQUE"), "one live label per node");
    assert!(err(&alias("K2", "E2", "ada@x", "key")).contains("UNIQUE"), "a live key names one entity");
    assert!(err(&alias("A3", "NOPE", "x", "alias")).contains("FOREIGN KEY"), "the node must exist");
    assert!(err("UPDATE graph_node_aliases SET alias = 'Eve' WHERE id = 'A1';").contains("never edited"));
    assert!(err("DELETE FROM graph_node_aliases WHERE id = 'A1';").contains("never deleted"));
    let moved = err("UPDATE graph_node_aliases SET org_id = 'org-b' WHERE id = 'A1';");
    assert!(moved.contains("never edited") || moved.contains("org_id"), "{moved}");
    ok("UPDATE graph_node_aliases SET retired_at = '2026-01-02T00:00:00+00:00' WHERE id = 'K1';");
    assert!(
        err("UPDATE graph_node_aliases SET retired_at = '2026-01-03T00:00:00+00:00' WHERE id = 'K1';")
            .contains("never edited"),
        "retired once"
    );
    ok(&alias("K3", "E2", "ada@x", "key"));
    let hits: i64 = hub
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT count(*) FROM graph_node_aliases_fts WHERE graph_node_aliases_fts MATCH '\"da@\"'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(hits, 2, "the trigram index holds every name, retired ones too");
}

fn seed_org_b_agent(hub: &Hub) -> String {
    let agent_id = ua_store::principals::mint_agent_id().to_string();
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES ('org-b', 'builder-b', ?1, ?1, ?2)",
                rusqlite::params![now, agent_id],
            )?;
            Ok(())
        })
        .unwrap();
    agent_id
}
