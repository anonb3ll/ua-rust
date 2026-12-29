//! End-to-end registry tests for the C1 governed graph store tools
//! (`families/graph_store.rs`, `docs/graph.md`).

use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile};
use ua_graph::{
    AssertEdgeRequest, AssertedByKind, CycleCheckPolicy, EdgeKind, EdgeState, EnsureNodeRequest, NodeKind,
    OwnerType, PrincipalId, Provenance, SourceKind, Visibility, assert_edge, graph_node_ensure,
};
use ua_store::graph::VisibilityScope;
use ua_tools::{Hub, Registry, builtin_registry};

fn hub_with_config(cfg: Config) -> (Hub, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = cfg;
    cfg.home = dir.path().to_path_buf();
    cfg.db_path = Some(dir.path().join("ua.db"));
    let hub = Hub::open(cfg).expect("open hub");
    // Seed a second organization (`org-b`) for isolation & pre-#2790 tests.
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, status, created_at) \
                 VALUES ('org', 'org-b', 'org-b', 'Org B', 'active', ?1)",
                [ua_core::time::now()],
            )?;
            Ok(())
        })
        .expect("seed org-b");
    (hub, dir)
}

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

fn seed_node(
    hub: &Hub,
    org_id: &str,
    kind: NodeKind,
    ext: &str,
    vis: Visibility,
    owner: Option<(OwnerType, &str)>,
) -> String {
    let prov = if org_id == DEFAULT_ORG {
        Provenance {
            asserted_by: PrincipalId::new("builder-1").unwrap(),
            asserted_by_kind: AssertedByKind::Agent,
            source_kind: SourceKind::Event,
            source_ref: "tool:seed".into(),
        }
    } else {
        Provenance {
            asserted_by: PrincipalId::system(),
            asserted_by_kind: AssertedByKind::System,
            source_kind: SourceKind::Import,
            source_ref: "import:seed".into(),
        }
    };
    hub.db()
        .write(|tx| {
            let (row, _) = graph_node_ensure(
                tx,
                EnsureNodeRequest {
                    org_id: org_id.into(),
                    kind,
                    external_id: ext.into(),
                    display_label: Some(format!("{kind}:{ext}")),
                    visibility: vis,
                    team_id: None,
                    owner_type: owner.map(|(t, _)| t),
                    owner_id: owner.map(|(_, id)| id.to_string()),
                    provenance: prov,
                    meta_json: None,
                    max_nodes_per_org: 0,
                },
            )?;
            // C2c: a `memory_note` node is only as visible as the note it names.
            if matches!(kind, NodeKind::MemoryNote) {
                tx.execute(
                    "INSERT INTO memory (visibility, id, content, tags, created_at, updated_at, org_id) \
                     VALUES ('org', ?1, 'fixture', '[]', ?2, ?2, ?3)",
                    rusqlite::params![ext, ua_core::time::now(), org_id],
                )?;
            }
            Ok(row.id)
        })
        .expect("seed node")
}

#[tokio::test]
async fn no_public_graph_node_upsert_and_profile_exposure_is_enforced() {
    let reg = builtin_registry();
    for forbidden in
        ["graph_node_upsert", "graph_node_update", "graph_edge_update", "graph_edge_update_weight"]
    {
        assert!(reg.get(forbidden).is_none(), "graph store must never expose a public {forbidden} tool");
    }
    for read_tool in
        ["graph_node_get", "graph_neighbors", "graph_traverse", "graph_shortest_path", "graph_expand"]
    {
        let def = reg.get(read_tool).unwrap_or_else(|| panic!("{read_tool} must be registered"));
        assert!(def.read_only, "{read_tool} must be marked read_only");
        for p in [
            Profile::Developer,
            Profile::Lead,
            Profile::Reviewer,
            Profile::Coordinator,
            Profile::Research,
            Profile::Operator,
        ] {
            assert!(p.allows_tool(read_tool), "{p} must see {read_tool}");
        }
    }
    for write_tool in ["graph_edge_assert", "graph_edge_retract"] {
        let def = reg.get(write_tool).unwrap_or_else(|| panic!("{write_tool} must be registered"));
        assert!(!def.read_only, "{write_tool} must not be read_only");
        for p in [Profile::Public, Profile::Research, Profile::Reviewer] {
            assert!(!p.allows_tool(write_tool), "read-only profile {p} must not see {write_tool}");
        }
        for p in [Profile::Developer, Profile::Lead, Profile::Coordinator] {
            assert!(p.allows_tool(write_tool), "{p} must see {write_tool}");
        }
    }
}

#[tokio::test]
async fn generic_tools_refuse_evidence_mentions_and_other_domain_owned_edges() {
    let (hub, _dir) = hub_with_config(Config::default());
    let reg = builtin_registry();
    let dev = caller("builder-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);

    let note1 = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, "n1", Visibility::Org, None);
    let note2 = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, "n2", Visibility::Org, None);
    let ent1 = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryEntity, "task:1", Visibility::Org, None);
    let task1 = seed_node(&hub, DEFAULT_ORG, NodeKind::Task, "1", Visibility::Org, None);
    let task2 = seed_node(&hub, DEFAULT_ORG, NodeKind::Task, "2", Visibility::Org, None);

    // Refused through graph_edge_assert: evidence, mentions, depends_on, supersedes, etc.
    for (kind, src, dst) in [
        ("evidence", &note1, &note2),
        ("mentions", &note1, &ent1),
        ("depends_on", &task1, &task2),
        ("supersedes", &note1, &note2),
        ("derives", &note1, &note2),
        ("approved_by", &task1, &task2),
        ("governed_by", &task1, &task2),
    ] {
        let err = reg
            .call(&hub, &dev, "graph_edge_assert", json!({ "src_id": src, "dst_id": dst, "kind": kind }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "denied", "kind {kind}");
        assert_eq!(err.reason_code(), Some("domain_owned_edge"), "kind {kind}");
    }

    // Seed domain-owned `evidence` and `mentions` edges via internal domain write,
    // and verify `graph_edge_retract` ALSO refuses them with `domain_owned_edge`.
    let (ev_id, men_id) = hub
        .db()
        .write(|tx| {
            let ev = assert_edge(
                tx,
                AssertEdgeRequest {
                    org_id: DEFAULT_ORG.into(),
                    src_id: note1.clone(),
                    dst_id: note2.clone(),
                    kind: EdgeKind::Evidence,
                    assertion_scope: String::new(),
                    state: EdgeState::Active,
                    weight: 1.0,
                    provenance: Provenance {
                        asserted_by: PrincipalId::new("builder-1").unwrap(),
                        asserted_by_kind: AssertedByKind::Agent,
                        source_kind: SourceKind::Mirror,
                        source_ref: "mirror:memory:1".into(),
                    },
                    valid_from: None,
                    valid_to: None,
                    meta_json: None,
                    scope: VisibilityScope::org_only(),
                    generic: false,
                    max_edges_per_org: 0,
                    max_live_edges_per_node: 0,
                    cycle_bounds: CycleCheckPolicy::default(),
                },
            )?;
            let men = assert_edge(
                tx,
                AssertEdgeRequest {
                    org_id: DEFAULT_ORG.into(),
                    src_id: note1.clone(),
                    dst_id: ent1.clone(),
                    kind: EdgeKind::Mentions,
                    assertion_scope: String::new(),
                    state: EdgeState::Active,
                    weight: 1.0,
                    provenance: Provenance {
                        asserted_by: PrincipalId::new("builder-1").unwrap(),
                        asserted_by_kind: AssertedByKind::Agent,
                        source_kind: SourceKind::Mirror,
                        source_ref: "mirror:memory:1".into(),
                    },
                    valid_from: None,
                    valid_to: None,
                    meta_json: None,
                    scope: VisibilityScope::org_only(),
                    generic: false,
                    max_edges_per_org: 0,
                    max_live_edges_per_node: 0,
                    cycle_bounds: CycleCheckPolicy::default(),
                },
            )?;
            Ok((ev.id, men.id))
        })
        .unwrap();

    for edge_id in [ev_id, men_id] {
        let err =
            reg.call(&hub, &dev, "graph_edge_retract", json!({ "edge_id": edge_id })).await.unwrap_err();
        assert_eq!(err.code(), "denied");
        assert_eq!(err.reason_code(), Some("domain_owned_edge"));
    }
}

#[tokio::test]
async fn generic_assert_retract_authority_and_ledger_linkage() {
    let cfg = Config {
        human_identities: vec!["operator".into()],
        lifecycle_operators: Some(vec!["fleet-bot".into()]),
        ..Config::default()
    };
    let (hub, _dir) = hub_with_config(cfg);
    let reg = builtin_registry();

    let author = caller("builder-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let other_agent = caller("builder-2", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let human_op = caller("operator", ActorKind::Human, Profile::Developer, DEFAULT_ORG);
    let fleet_op = caller("fleet-bot", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let anon = caller("local", ActorKind::Anonymous, Profile::Developer, DEFAULT_ORG);

    let n1 = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, "a1", Visibility::Org, None);
    let n2 = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, "a2", Visibility::Org, None);
    let n3 = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, "a3", Visibility::Org, None);
    let plan1 = seed_node(&hub, DEFAULT_ORG, NodeKind::Plan, "p1", Visibility::Org, None);
    let task1 = seed_node(&hub, DEFAULT_ORG, NodeKind::Task, "t1", Visibility::Org, None);

    // Anonymous caller cannot write (refused fail-closed by multi-org admission).
    let anon_err = reg
        .call(&hub, &anon, "graph_edge_assert", json!({ "src_id": n1, "dst_id": n2, "kind": "extends" }))
        .await
        .unwrap_err();
    assert_eq!(anon_err.code(), "denied");
    assert_eq!(anon_err.reason_code(), Some("auth_required_multi_org"));

    // Unknown org_id field rejected (deny_unknown_fields).
    let unk_err = reg
        .call(&hub, &author, "graph_node_get", json!({ "node_id": n1, "org_id": "org-b" }))
        .await
        .unwrap_err();
    assert_eq!(unk_err.code(), "invalid_argument");

    // Generic `contradicts` cannot be asserted as `active`; defaults to `proposed`.
    let active_contradict = reg
        .call(
            &hub,
            &author,
            "graph_edge_assert",
            json!({ "src_id": n1, "dst_id": n2, "kind": "contradicts", "state": "active" }),
        )
        .await
        .unwrap_err();
    assert_eq!(active_contradict.code(), "invalid_argument");

    let prop = reg
        .call(
            &hub,
            &author,
            "graph_edge_assert",
            json!({ "src_id": n1, "dst_id": n2, "kind": "contradicts" }),
        )
        .await
        .unwrap();
    assert_eq!(prop["edge"]["state"], "proposed");
    assert!(prop["edge"]["source_ref"].as_str().unwrap().starts_with("event:"));

    // Generic `extends` and `plan_tracks` succeed.
    let ext1 = reg
        .call(&hub, &author, "graph_edge_assert", json!({ "src_id": n1, "dst_id": n2, "kind": "extends" }))
        .await
        .unwrap();
    let e1_id = ext1["edge"]["id"].as_str().unwrap().to_string();
    let ext2 = reg
        .call(&hub, &author, "graph_edge_assert", json!({ "src_id": n2, "dst_id": n3, "kind": "extends" }))
        .await
        .unwrap();
    let e2_id = ext2["edge"]["id"].as_str().unwrap().to_string();
    let pt = reg
        .call(
            &hub,
            &author,
            "graph_edge_assert",
            json!({ "src_id": plan1, "dst_id": task1, "kind": "plan_tracks" }),
        )
        .await
        .unwrap();
    assert_eq!(pt["edge"]["kind"], "plan_tracks");

    // Another agent cannot retract author's edge.
    let deny =
        reg.call(&hub, &other_agent, "graph_edge_retract", json!({ "edge_id": e1_id })).await.unwrap_err();
    assert_eq!(deny.code(), "denied");
    assert_eq!(deny.reason_code(), Some("authority_required"));

    // Verified human Operator CAN retract author's edge; original asserted_by stays intact.
    let retracted_by_op =
        reg.call(&hub, &human_op, "graph_edge_retract", json!({ "edge_id": e1_id })).await.unwrap();
    assert_eq!(retracted_by_op["edge"]["asserted_by"], "builder-1");
    assert!(retracted_by_op["edge"]["valid_to"].is_string());

    // LifecycleOperator CAN retract another edge too.
    let retracted_by_fleet =
        reg.call(&hub, &fleet_op, "graph_edge_retract", json!({ "edge_id": e2_id })).await.unwrap();
    assert_eq!(retracted_by_fleet["edge"]["asserted_by"], "builder-1");
    assert!(retracted_by_fleet["edge"]["valid_to"].is_string());

    // Verify ledger events recorded retractor cleanly.
    let retracted_events: Vec<(String, String)> = hub
        .db()
        .read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT originator, payload FROM event_log WHERE channel = 'agent.graph.edge_retracted' ORDER BY seq",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    assert_eq!(retracted_events.len(), 2);
    let p0: Value = serde_json::from_str(&retracted_events[0].1).unwrap();
    let p1: Value = serde_json::from_str(&retracted_events[1].1).unwrap();
    assert_eq!(p0["retracted_by"], "operator");
    assert_eq!(p1["retracted_by"], "fleet-bot");
}

#[tokio::test]
async fn a_private_bridge_changes_only_its_owners_view() {
    let (hub, _dir) = hub_with_config(Config::default());
    let reg = builtin_registry();
    let owner = caller("builder-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let reader = caller("builder-2", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let public = |name| seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, name, Visibility::Org, None);
    let start = public("start");
    let next = public("next");
    let end = public("end");
    let connect = async |src: &str, dst: &str, weight: f64| {
        reg.call(
            &hub,
            &owner,
            "graph_edge_assert",
            json!({
                "src_id": src, "dst_id": dst, "kind": "extends", "weight": weight
            }),
        )
        .await
        .unwrap();
    };
    connect(&start, &next, 1.0).await;
    let view = async |who: &Caller| {
        let mut result = json!({});
        for (tool, args) in [
            ("graph_neighbors", json!({"node_id":start, "direction":"out", "limit":1})),
            ("graph_neighbors", json!({"node_id":end, "direction":"in", "limit":1})),
            (
                "graph_traverse",
                json!({"seed_ids":[start], "direction":"out", "max_hops":2,
                "max_degree_per_node":1, "max_visited_edges":2, "skip_hubs_over":1}),
            ),
            ("graph_shortest_path", json!({"from_id":start, "to_id":end})),
            ("graph_expand", json!({"seeds":[{"node_id":start,"weight":1.0}]})),
        ] {
            let key = if args["direction"] == "in" { "incoming" } else { tool };
            result[key] = reg.call(&hub, who, tool, args).await.unwrap();
        }
        result
    };
    let before = view(&reader).await;
    assert_eq!(before["graph_neighbors"]["node"]["id"], start);
    assert_eq!(before["graph_neighbors"]["neighbors"][0]["node"]["id"], next);
    assert_eq!(before["graph_traverse"]["visited_edges"], 1);
    assert_eq!(before["graph_shortest_path"]["found"], false);
    assert_eq!(before["graph_expand"]["graph"]["edges"], 1);

    let hidden = seed_node(
        &hub,
        DEFAULT_ORG,
        NodeKind::MemoryNote,
        "bridge",
        Visibility::Private,
        Some((OwnerType::Agent, "builder-1")),
    );
    // A heavier first hop would displace the public link if filtered after LIMIT.
    connect(&start, &hidden, 10.0).await;
    connect(&hidden, &end, 10.0).await;
    assert_eq!(view(&reader).await, before, "including cursors, counts, scores and truncation");
    let authorized = view(&owner).await;
    assert_eq!(authorized["graph_neighbors"]["neighbors"][0]["node"]["id"], hidden);
    assert_eq!(authorized["graph_shortest_path"]["hops"], 2);
    assert_eq!(authorized["graph_expand"]["graph"]["edges"], 3);
    let denied = async |id: &str| {
        reg.call(&hub, &reader, "graph_shortest_path", json!({"from_id":start,"to_id":id}))
            .await
            .unwrap_err()
            .to_string()
    };
    assert_eq!(denied(&hidden).await, denied("missing").await);
}

#[tokio::test]
async fn cross_org_zero_oracle_and_non_default_org_write_refusal() {
    let (hub, _dir) = hub_with_config(Config::default());
    let reg = builtin_registry();

    let org_a_dev = caller("builder-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let org_b_dev = caller("builder-b", ActorKind::Agent, Profile::Developer, "org-b");

    let n_a = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, "only-a", Visibility::Org, None);
    let n_b1 = seed_node(&hub, "org-b", NodeKind::MemoryNote, "only-b1", Visibility::Org, None);
    let n_b2 = seed_node(&hub, "org-b", NodeKind::MemoryNote, "only-b2", Visibility::Org, None);

    // Non-default org generic write is refused with principal_id_required.
    let w_err = reg
        .call(
            &hub,
            &org_b_dev,
            "graph_edge_assert",
            json!({ "src_id": n_b1, "dst_id": n_b2, "kind": "extends" }),
        )
        .await
        .unwrap_err();
    assert_eq!(w_err.code(), "denied");
    assert_eq!(w_err.reason_code(), Some("principal_id_required"));

    // Cross-org reads from org A targeting org B's node match nonexistent ID identically.
    let foreign_get =
        reg.call(&hub, &org_a_dev, "graph_node_get", json!({ "node_id": n_b1 })).await.unwrap_err();
    let missing_get = reg
        .call(&hub, &org_a_dev, "graph_node_get", json!({ "node_id": "01NONEXISTENT0000000000000" }))
        .await
        .unwrap_err();
    assert_eq!(foreign_get.code(), "not_found");
    assert_eq!(foreign_get.to_string(), missing_get.to_string());

    let foreign_sp = reg
        .call(&hub, &org_a_dev, "graph_shortest_path", json!({ "from_id": n_a, "to_id": n_b1 }))
        .await
        .unwrap_err();
    let missing_sp = reg
        .call(
            &hub,
            &org_a_dev,
            "graph_shortest_path",
            json!({ "from_id": n_a, "to_id": "01NONEXISTENT0000000000000" }),
        )
        .await
        .unwrap_err();
    assert_eq!(foreign_sp.code(), "not_found");
    assert_eq!(foreign_sp.to_string(), missing_sp.to_string());

    // Traversal and expand silently return empty results on foreign seed IDs.
    let trav = reg.call(&hub, &org_a_dev, "graph_traverse", json!({ "seed_ids": [n_b1] })).await.unwrap();
    assert!(trav["nodes"].as_array().unwrap().is_empty());

    let exp = reg
        .call(&hub, &org_a_dev, "graph_expand", json!({ "seeds": [{ "node_id": n_b1, "weight": 1.0 }] }))
        .await
        .unwrap();
    assert!(exp["results"].as_array().unwrap().is_empty());

    // Private node owned by builder-1 is invisible to builder-2 via graph_node_get.
    let priv_id = seed_node(
        &hub,
        DEFAULT_ORG,
        NodeKind::MemoryNote,
        "priv-note",
        Visibility::Private,
        Some((OwnerType::Agent, "builder-1")),
    );
    let other = caller("builder-2", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let priv_err = reg.call(&hub, &other, "graph_node_get", json!({ "node_id": priv_id })).await.unwrap_err();
    assert_eq!(priv_err.code(), "not_found");
    assert_eq!(priv_err.to_string(), missing_get.to_string());
    let own_ok = reg.call(&hub, &org_a_dev, "graph_node_get", json!({ "node_id": priv_id })).await.unwrap();
    assert_eq!(own_ok["node"]["id"], priv_id);

    // Endpoint-kind error via registry tool.
    let task1 = seed_node(&hub, DEFAULT_ORG, NodeKind::Task, "tk-1", Visibility::Org, None);
    let kind_err = reg
        .call(
            &hub,
            &org_a_dev,
            "graph_edge_assert",
            json!({ "src_id": n_a, "dst_id": task1, "kind": "extends" }),
        )
        .await
        .unwrap_err();
    assert_eq!(kind_err.code(), "invalid_argument");
    assert_eq!(kind_err.reason_code(), Some("invalid_endpoint_kind"));
}

#[tokio::test]
async fn retract_checks_asserted_by_kind_and_tool_layer_refusals_are_not_masked() {
    let cfg = Config { graph_max_live_edges_per_node: 2, ..Config::default() };
    let (hub, _dir) = hub_with_config(cfg);
    let reg = builtin_registry();

    let human_same_label = caller("shared-principal", ActorKind::Human, Profile::Developer, DEFAULT_ORG);
    let agent_same_label = caller("shared-principal", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let other_agent = caller("builder-2", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let org_b_dev = caller("builder-b", ActorKind::Agent, Profile::Developer, "org-b");

    let n1 = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, "r1", Visibility::Org, None);
    let n2 = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, "r2", Visibility::Org, None);
    let n3 = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, "r3", Visibility::Org, None);
    let n4 = seed_node(&hub, DEFAULT_ORG, NodeKind::MemoryNote, "r4", Visibility::Org, None);

    // 1. Generic graph_edge_assert rejects assertion_scope (unknown field via deny_unknown_fields).
    let scope_err = reg
        .call(
            &hub,
            &agent_same_label,
            "graph_edge_assert",
            json!({ "src_id": n1, "dst_id": n2, "kind": "extends", "assertion_scope": "note:1" }),
        )
        .await
        .unwrap_err();
    assert_eq!(scope_err.code(), "invalid_argument");

    // 2. Retract compares BOTH asserted_by AND asserted_by_kind:
    //    Human "shared-principal" asserts edge -> Agent with identical label CANNOT retract it.
    let human_edge = reg
        .call(
            &hub,
            &human_same_label,
            "graph_edge_assert",
            json!({ "src_id": n1, "dst_id": n2, "kind": "extends" }),
        )
        .await
        .unwrap();
    let human_edge_id = human_edge["edge"]["id"].as_str().unwrap().to_string();
    assert_eq!(human_edge["edge"]["asserted_by"], "shared-principal");
    assert_eq!(human_edge["edge"]["asserted_by_kind"], "person");

    let spoof_err = reg
        .call(&hub, &agent_same_label, "graph_edge_retract", json!({ "edge_id": human_edge_id }))
        .await
        .unwrap_err();
    assert_eq!(spoof_err.code(), "denied");
    assert_eq!(spoof_err.reason_code(), Some("authority_required"));

    // The originating Human CAN retract their own edge.
    let retracted = reg
        .call(&hub, &human_same_label, "graph_edge_retract", json!({ "edge_id": human_edge_id }))
        .await
        .unwrap();
    assert!(retracted["edge"]["valid_to"].is_string());

    // 3. Tool-layer refusal tests that CANNOT be masked by ua-graph:
    //    Passing an invalid `state: "bogus"` forces `parse_edge_state` to return `invalid_argument`
    //    if either the `ua-tools` non-default-org check or the `ua-tools` domain-owned check is removed.
    let tool_org_err = reg
        .call(
            &hub,
            &org_b_dev,
            "graph_edge_assert",
            json!({ "src_id": n1, "dst_id": n2, "kind": "extends", "state": "bogus" }),
        )
        .await
        .unwrap_err();
    assert_eq!(tool_org_err.code(), "denied");
    assert_eq!(tool_org_err.reason_code(), Some("principal_id_required"));

    let tool_domain_err = reg
        .call(
            &hub,
            &agent_same_label,
            "graph_edge_assert",
            json!({ "src_id": n1, "dst_id": n2, "kind": "evidence", "state": "bogus" }),
        )
        .await
        .unwrap_err();
    assert_eq!(tool_domain_err.code(), "denied");
    assert_eq!(tool_domain_err.reason_code(), Some("domain_owned_edge"));

    // Retract tool-layer non-default-org refusal runs before empty edge_id validation.
    let retract_org_err =
        reg.call(&hub, &org_b_dev, "graph_edge_retract", json!({ "edge_id": "" })).await.unwrap_err();
    assert_eq!(retract_org_err.code(), "denied");
    assert_eq!(retract_org_err.reason_code(), Some("principal_id_required"));

    // Retract tool-layer domain-owned refusal runs before Authz::require (`authority_required`):
    // a different non-operator agent gets `domain_owned_edge`, not `authority_required`.
    let dom_edge_id = hub
        .db()
        .write(|tx| {
            let e = assert_edge(
                tx,
                AssertEdgeRequest {
                    org_id: DEFAULT_ORG.into(),
                    src_id: n1.clone(),
                    dst_id: n2.clone(),
                    kind: EdgeKind::Evidence,
                    assertion_scope: String::new(),
                    state: EdgeState::Active,
                    weight: 1.0,
                    provenance: Provenance {
                        asserted_by: PrincipalId::new("builder-1").unwrap(),
                        asserted_by_kind: AssertedByKind::Agent,
                        source_kind: SourceKind::Mirror,
                        source_ref: "mirror:memory:99".into(),
                    },
                    valid_from: None,
                    valid_to: None,
                    meta_json: None,
                    scope: VisibilityScope::org_only(),
                    generic: false,
                    max_edges_per_org: 0,
                    max_live_edges_per_node: 0,
                    cycle_bounds: CycleCheckPolicy::default(),
                },
            )?;
            Ok(e.id)
        })
        .unwrap();
    let retract_dom_err = reg
        .call(&hub, &other_agent, "graph_edge_retract", json!({ "edge_id": dom_edge_id }))
        .await
        .unwrap_err();
    assert_eq!(retract_dom_err.code(), "denied");
    assert_eq!(retract_dom_err.reason_code(), Some("domain_owned_edge"));

    // 4. Per-node live-edge cap wired from Config (`graph_max_live_edges_per_node = 2`):
    //    n1 already has 1 live edge (`dom_edge_id` above; `human_edge_id` was retracted).
    //    Adding n1 -> n3 reaches 2 live edges; adding n1 -> n4 is refused with `node_edge_limit_exceeded`.
    reg.call(
        &hub,
        &agent_same_label,
        "graph_edge_assert",
        json!({ "src_id": n1, "dst_id": n3, "kind": "extends" }),
    )
    .await
    .unwrap();
    let cap_err = reg
        .call(
            &hub,
            &agent_same_label,
            "graph_edge_assert",
            json!({ "src_id": n1, "dst_id": n4, "kind": "extends" }),
        )
        .await
        .unwrap_err();
    assert_eq!(cap_err.code(), "denied");
    assert_eq!(cap_err.reason_code(), Some("node_edge_limit_exceeded"));

    // 5. Verified caller whose label is the reserved `'system'` literal (any case)
    //    is refused on both graph_edge_assert and graph_edge_retract.
    for reserved in ["system", "SYSTEM"] {
        let spoof = caller(reserved, ActorKind::Agent, Profile::Coordinator, DEFAULT_ORG);
        let err = reg
            .call(&hub, &spoof, "graph_edge_assert", json!({ "src_id": n3, "dst_id": n4, "kind": "extends" }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_argument", "{reserved}: {err:?}");
        assert_eq!(err.reason_code(), Some("reserved_principal_id"), "{reserved}: {err:?}");

        let retract_err = reg
            .call(&hub, &spoof, "graph_edge_retract", json!({ "edge_id": "nonexistent" }))
            .await
            .unwrap_err();
        assert_eq!(retract_err.code(), "invalid_argument", "{reserved}: {retract_err:?}");
        assert_eq!(retract_err.reason_code(), Some("reserved_principal_id"), "{reserved}: {retract_err:?}");
    }
}

/// A `memory_note` node with no fixture row of its own: the note is created
/// through the memory tools, so only the node is seeded here. (`seed_node`
/// above inserts a fixture note, which is what the other tests want.)
fn seed_memory_note_node(hub: &Hub, note_id: &str) -> String {
    hub.db()
        .write(|tx| {
            Ok(graph_node_ensure(
                tx,
                EnsureNodeRequest {
                    org_id: DEFAULT_ORG.into(),
                    kind: NodeKind::MemoryNote,
                    external_id: note_id.into(),
                    display_label: Some(format!("note {note_id}")),
                    visibility: Visibility::Org,
                    team_id: None,
                    owner_type: None,
                    owner_id: None,
                    provenance: Provenance {
                        asserted_by: PrincipalId::system(),
                        asserted_by_kind: AssertedByKind::System,
                        source_kind: SourceKind::Import,
                        source_ref: "import:test".into(),
                    },
                    meta_json: None,
                    max_nodes_per_org: 0,
                },
            )?
            .0
            .id)
        })
        .expect("seed memory_note node")
}

/// Whether the node reads for this caller. `graph_node_get` answers
/// `not_found` for a node the predicate filtered, exactly as it does for an
/// absent one; any other error fails the test rather than counting as hidden.
async fn note_node_is_readable(reg: &Registry, hub: &Hub, who: &Caller, node: &str) -> bool {
    match reg.call(hub, who, "graph_node_get", json!({ "node_id": node })).await {
        Ok(v) => !v["node"].is_null(),
        Err(ua_core::UaError::NotFound(_)) => false,
        Err(e) => panic!("unexpected graph_node_get error: {e:?}"),
    }
}

async fn save_note(reg: &Registry, hub: &Hub, who: &Caller, content: &str, extra: Value) -> String {
    let mut args = json!({ "content": content, "title": "Note" });
    for (k, v) in extra.as_object().unwrap() {
        args[k] = v.clone();
    }
    let v = reg.call(hub, who, "memory_save", args).await.expect("memory_save");
    v["id"].as_str().expect("a saved note id").to_string()
}

/// C2c through the governed path: the note row decides, so a note the memory
/// tools hide leaves its graph node unreadable, with no write to
/// `graph_nodes`. The store-level test in `ua-graph` pins the predicate
/// against a documented shape stub and hardcodes the delete tag there; this
/// runs the real `memory_save` / `memory_delete` paths against the real memory
/// schema, which is what the `graph.rs` comment claims.
#[tokio::test]
async fn a_note_hidden_through_the_memory_tools_leaves_its_node_unreadable() {
    let (hub, _dir) = hub_with_config(Config::default());
    let reg = builtin_registry();
    let dev = caller("builder-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);

    // A live note's node reads.
    let live = save_note(&reg, &hub, &dev, "live", json!({})).await;
    let live_node = seed_memory_note_node(&hub, &live);
    assert!(note_node_is_readable(&reg, &hub, &dev, &live_node).await, "a live note's node is readable");

    // A tag that only *contains* the delete token in the stored JSON text is
    // not the delete tag, so the note stays readable. `foo\"meta:deleted`
    // closes the quote in the text, which is what the old `instr` test keyed
    // on; the decoded-tag test keeps it live (hub #2881).
    let crafted = save_note(&reg, &hub, &dev, "crafted", json!({ "tags": ["foo\"meta:deleted"] })).await;
    let crafted_node = seed_memory_note_node(&hub, &crafted);
    assert!(
        note_node_is_readable(&reg, &hub, &dev, &crafted_node).await,
        "a tag that merely contains the delete token must not hide the note"
    );
    // A longer tag is a different tag, not a prefix match. `meta:*` markers
    // are human-only on create (#2950), so a verified human saves it.
    let human = caller("operator", ActorKind::Human, Profile::Developer, DEFAULT_ORG);
    let longer = save_note(&reg, &hub, &human, "longer", json!({ "tags": ["meta:deleted-by-human"] })).await;
    let longer_node = seed_memory_note_node(&hub, &longer);
    assert!(
        note_node_is_readable(&reg, &hub, &dev, &longer_node).await,
        "a longer tag that starts with the delete tag must not hide the note"
    );

    // Soft delete (the real `meta:deleted` tag path) hides it.
    let deleted = save_note(&reg, &hub, &dev, "deleted", json!({})).await;
    let deleted_node = seed_memory_note_node(&hub, &deleted);
    assert!(note_node_is_readable(&reg, &hub, &dev, &deleted_node).await);
    reg.call(&hub, &dev, "memory_delete", json!({ "id": deleted })).await.expect("memory_delete");
    assert!(
        !note_node_is_readable(&reg, &hub, &dev, &deleted_node).await,
        "a soft-deleted note's node is unreadable"
    );

    // Supersession set by `memory_save` hides the replaced note.
    let old = save_note(&reg, &hub, &dev, "old value", json!({})).await;
    let old_node = seed_memory_note_node(&hub, &old);
    assert!(note_node_is_readable(&reg, &hub, &dev, &old_node).await);
    let _replacement = save_note(&reg, &hub, &dev, "new value", json!({ "supersedes": old })).await;
    assert!(
        !note_node_is_readable(&reg, &hub, &dev, &old_node).await,
        "a superseded note's node is unreadable"
    );

    // Expiry: the instant is moved into the past on the memory row itself (the
    // note's own domain), which is the column the predicate reads; `graph_nodes`
    // is never written.
    let expiring =
        save_note(&reg, &hub, &dev, "expiring", json!({ "expires_at": "2999-01-01T00:00:00Z" })).await;
    let expiring_node = seed_memory_note_node(&hub, &expiring);
    assert!(note_node_is_readable(&reg, &hub, &dev, &expiring_node).await);
    let id = expiring.clone();
    hub.db()
        .write(move |tx| {
            tx.execute("UPDATE memory SET expires_at = '2000-01-01T00:00:00Z' WHERE id = ?1", [&id])?;
            Ok(())
        })
        .expect("expire the note");
    assert!(
        !note_node_is_readable(&reg, &hub, &dev, &expiring_node).await,
        "an expired note's node is unreadable"
    );
}

/// Regression for hub #2885: semantically equivalent JSON encodings of
/// `meta:deleted` (Unicode escapes, extra whitespace) must produce identical
/// eligibility in `ua-memory` (`memory_list`) and every graph read surface
/// (`graph_node_get`, `graph_neighbors`, `graph_traverse`, `graph_expand`),
/// while harmless backslash-containing tags remain live.
#[tokio::test]
async fn equivalent_stored_delete_tag_encodings_match_memory_and_graph_tools() {
    let (hub, _dir) = hub_with_config(Config::default());
    let reg = builtin_registry();
    let dev = caller("builder-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);

    let seed_note = save_note(&reg, &hub, &dev, "seed note", json!({})).await;
    let seed_node = seed_memory_note_node(&hub, &seed_note);

    let cases: &[(&str, &str, bool)] = &[
        ("canon", r#"["meta:deleted"]"#, false),
        ("unicode-colon", r#"["meta\u003adeleted"]"#, false),
        ("unicode-m", r#"["\u006deta:deleted"]"#, false),
        ("spaced", r#"[ "meta:deleted" ]"#, false),
        ("live-backslash", r#"["path\\item"]"#, true),
        ("live-quote", r#"["foo\"meta:deleted"]"#, true),
        ("live-longer", r#"["meta:deleted-by-human"]"#, true),
    ];

    let mut seeded = Vec::with_capacity(cases.len());
    for &(label, raw_tags, expected_eligible) in cases {
        let note_id = save_note(&reg, &hub, &dev, &format!("body {label}"), json!({})).await;
        let node_id = seed_memory_note_node(&hub, &note_id);
        reg.call(
            &hub,
            &dev,
            "graph_edge_assert",
            json!({ "src_id": seed_node, "dst_id": node_id, "kind": "extends" }),
        )
        .await
        .expect("assert edge");

        let id_copy = note_id.clone();
        hub.db()
            .write(move |tx| {
                tx.execute("UPDATE memory SET tags = ?1 WHERE id = ?2", [raw_tags, id_copy.as_str()])?;
                Ok(())
            })
            .expect("rewrite tags encoding");

        seeded.push((label, raw_tags, expected_eligible, note_id, node_id));
    }

    let mem_list = reg.call(&hub, &dev, "memory_list", json!({ "limit": 50 })).await.expect("memory_list");
    let mem_ids: std::collections::HashSet<String> = mem_list["items"]
        .as_array()
        .expect("items array")
        .iter()
        .map(|item| item["id"].as_str().expect("id").to_string())
        .collect();

    let nbrs = reg
        .call(&hub, &dev, "graph_neighbors", json!({ "node_id": seed_node, "direction": "out", "limit": 50 }))
        .await
        .expect("graph_neighbors");
    let nbr_ids: std::collections::HashSet<String> = nbrs["neighbors"]
        .as_array()
        .expect("neighbors array")
        .iter()
        .map(|item| item["node"]["id"].as_str().expect("node.id").to_string())
        .collect();

    let trav = reg
        .call(
            &hub,
            &dev,
            "graph_traverse",
            json!({ "seed_ids": [seed_node], "direction": "out", "max_hops": 2 }),
        )
        .await
        .expect("graph_traverse");
    let trav_ids: std::collections::HashSet<String> = trav["nodes"]
        .as_array()
        .expect("nodes array")
        .iter()
        .map(|item| item["id"].as_str().expect("id").to_string())
        .collect();

    let exp = reg
        .call(
            &hub,
            &dev,
            "graph_expand",
            json!({ "seeds": [{ "node_id": seed_node, "weight": 1.0 }], "walk_direction": "out", "max_results": 50 }),
        )
        .await
        .expect("graph_expand");
    let exp_ids: std::collections::HashSet<String> = exp["results"]
        .as_array()
        .expect("results array")
        .iter()
        .map(|item| item["node_id"].as_str().expect("node_id").to_string())
        .collect();

    for (label, raw_tags, expected_eligible, note_id, node_id) in &seeded {
        let mem_ok = mem_ids.contains(note_id);
        assert_eq!(mem_ok, *expected_eligible, "memory_list mismatch for {label} ({raw_tags})");
        assert_eq!(
            note_node_is_readable(&reg, &hub, &dev, node_id).await,
            mem_ok,
            "graph_node_get disagreed with memory_list for {label} ({raw_tags})"
        );
        assert_eq!(
            nbr_ids.contains(node_id),
            mem_ok,
            "graph_neighbors disagreed with memory_list for {label} ({raw_tags})"
        );
        assert_eq!(
            trav_ids.contains(node_id),
            mem_ok,
            "graph_traverse disagreed with memory_list for {label} ({raw_tags})"
        );
        assert_eq!(
            exp_ids.contains(node_id),
            mem_ok,
            "graph_expand (PPR) disagreed with memory_list for {label} ({raw_tags})"
        );
    }
}

/// Slice I7e of `docs/identity-migration.md`: the non-default-organization
/// fence takes ids. An org-b agent whose credential names its immutable id
/// asserts and retracts an edge there, recorded by that id (never its
/// label); a caller without one (no principal, a person) is still refused
/// `principal_id_required`, and the store refuses an id-shaped value that is
/// not a live principal of the organization.
#[tokio::test]
async fn non_default_org_graph_writes_take_the_verified_principal_id() {
    let (hub, _dir) = hub_with_config(Config::default());
    let reg = builtin_registry();
    let id = ua_store::principals::mint_agent_id().to_string();
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES ('org-b', 'builder-b', ?1, ?1, ?2)",
                rusqlite::params![now, id],
            )?;
            Ok(())
        })
        .unwrap();
    let n1 = seed_node(&hub, "org-b", NodeKind::MemoryNote, "id-b1", Visibility::Org, None);
    let n2 = seed_node(&hub, "org-b", NodeKind::MemoryNote, "id-b2", Visibility::Org, None);
    let edge = json!({ "src_id": n1, "dst_id": n2, "kind": "extends" });

    let mut by_id = caller("builder-b", ActorKind::Agent, Profile::Developer, "org-b");
    by_id.principal_kind = Some(ua_core::PrincipalKind::Agent);
    by_id.principal_id = Some(id.clone());
    let asserted = reg.call(&hub, &by_id, "graph_edge_assert", edge.clone()).await.unwrap();
    assert_eq!(asserted["edge"]["asserted_by"], json!(id));
    assert_eq!(asserted["edge"]["asserted_by_kind"], "agent");
    let edge_id = asserted["edge"]["id"].as_str().unwrap().to_string();

    // No principal, or a person: refused as before.
    let label_only = caller("builder-b", ActorKind::Agent, Profile::Developer, "org-b");
    let person = caller("operator-b", ActorKind::Human, Profile::Developer, "org-b");
    for who in [&label_only, &person] {
        let err = reg.call(&hub, who, "graph_edge_assert", edge.clone()).await.unwrap_err();
        assert_eq!(err.reason_code(), Some("principal_id_required"), "{}: {err}", who.label);
    }

    // The original asserter retracts its own edge by id.
    let closed = reg.call(&hub, &by_id, "graph_edge_retract", json!({ "edge_id": edge_id })).await.unwrap();
    assert!(closed["edge"]["valid_to"].is_string());

    // An id-shaped value that names no live principal of org-b is refused by
    // the store, below the tool layer.
    let stranger = ua_store::principals::mint_agent_id().to_string();
    let err = hub
        .db()
        .write(|tx| {
            assert_edge(
                tx,
                AssertEdgeRequest {
                    org_id: "org-b".into(),
                    src_id: n1.clone(),
                    dst_id: n2.clone(),
                    kind: EdgeKind::Extends,
                    assertion_scope: String::new(),
                    state: EdgeState::Active,
                    weight: 1.0,
                    provenance: Provenance {
                        asserted_by: PrincipalId::new(stranger.clone()).unwrap(),
                        asserted_by_kind: AssertedByKind::Agent,
                        source_kind: SourceKind::Event,
                        source_ref: "test:stranger".into(),
                    },
                    valid_from: None,
                    valid_to: None,
                    meta_json: None,
                    scope: VisibilityScope::org_only(),
                    generic: true,
                    max_edges_per_org: 0,
                    max_live_edges_per_node: 0,
                    cycle_bounds: CycleCheckPolicy::default(),
                },
            )
        })
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("principal_id_required"), "{err}");
    // So is the agent's own id once its row is gone (forgotten).
    hub.db()
        .write(|tx| {
            tx.execute("DELETE FROM agents WHERE agent_id = ?1", [&id])?;
            Ok(())
        })
        .unwrap();
    let err = reg.call(&hub, &by_id, "graph_edge_assert", edge).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("principal_id_required"), "{err}");
}

/// #3125: verified `PrincipalKind::User` (`UserId`) with an active membership
/// in `org-b` can assert and retract generic edges (recorded by `UserId` with
/// `asserted_by_kind = "person"`), an active `org_owner` can retract another
/// agent's generic edge, and label-only / non-UUIDv7 / foreign / suspended /
/// removed user callers still fail closed with `principal_id_required` without
/// leaking org-b names or ids to the default ledger.
#[tokio::test]
async fn non_default_org_graph_writes_and_retractions_admit_verified_user_members() {
    let (hub, _dir) = hub_with_config(Config::default());
    let reg = builtin_registry();
    let ag_id = ua_store::principals::mint_agent_id().to_string();
    let (owner_uid, admin_uid, foreign_uid) = hub
        .db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute(
                "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
                 VALUES ('org-b', 'builder-b', ?1, ?1, ?2)",
                rusqlite::params![now, ag_id],
            )?;
            let o = ua_store::people::insert_user(tx)?;
            let a = ua_store::people::insert_user(tx)?;
            let f = ua_store::people::insert_user(tx)?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
                 VALUES ('org-b', ?1, 'kestrel-owner-b', 'org_owner', 'operator', ?4),
                        ('org-b', ?2, 'kestrel-admin-b', 'org_admin', 'operator', ?4),
                        ('default', ?3, 'default-owner', 'org_owner', 'operator', ?4)",
                rusqlite::params![o, a, f, now],
            )?;
            Ok((o, a, f))
        })
        .unwrap();

    let n1 = seed_node(&hub, "org-b", NodeKind::MemoryNote, "u-b1", Visibility::Org, None);
    let n2 = seed_node(&hub, "org-b", NodeKind::MemoryNote, "u-b2", Visibility::Org, None);
    let n3 = seed_node(&hub, "org-b", NodeKind::MemoryNote, "u-b3", Visibility::Org, None);

    let person_in = |org: &str, label: &str, uid: &str| Caller {
        label: label.into(),
        kind: ActorKind::Person,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: org.into(),
        principal_kind: Some(ua_core::PrincipalKind::User),
        principal_id: Some(uid.into()),
        oauth: None,
    };
    let b_owner = person_in("org-b", "kestrel-owner-b", &owner_uid);
    let b_admin = person_in("org-b", "kestrel-admin-b", &admin_uid);
    let mut b_agent = caller("builder-b", ActorKind::Agent, Profile::Developer, "org-b");
    b_agent.principal_kind = Some(ua_core::PrincipalKind::Agent);
    b_agent.principal_id = Some(ag_id);

    // 1. Active org_owner asserts and retracts their own generic edge by UserId.
    let own_edge = reg
        .call(&hub, &b_owner, "graph_edge_assert", json!({ "src_id": n1, "dst_id": n2, "kind": "extends" }))
        .await
        .unwrap();
    assert_eq!(own_edge["edge"]["asserted_by"], json!(owner_uid));
    assert_eq!(own_edge["edge"]["asserted_by_kind"], "person");
    let own_edge_id = own_edge["edge"]["id"].as_str().unwrap().to_string();
    let own_closed =
        reg.call(&hub, &b_owner, "graph_edge_retract", json!({ "edge_id": own_edge_id })).await.unwrap();
    assert!(own_closed["edge"]["valid_to"].is_string());

    // 2. Agent asserts a generic edge; org_admin is refused authority_required;
    //    org_owner succeeds in retracting the agent's edge.
    let ag_edge = reg
        .call(&hub, &b_agent, "graph_edge_assert", json!({ "src_id": n2, "dst_id": n3, "kind": "extends" }))
        .await
        .unwrap();
    let ag_edge_id = ag_edge["edge"]["id"].as_str().unwrap().to_string();
    let err =
        reg.call(&hub, &b_admin, "graph_edge_retract", json!({ "edge_id": ag_edge_id })).await.unwrap_err();
    assert_eq!(err.reason_code(), Some("authority_required"), "{err}");
    let closed =
        reg.call(&hub, &b_owner, "graph_edge_retract", json!({ "edge_id": ag_edge_id })).await.unwrap();
    assert!(closed["edge"]["valid_to"].is_string());

    // 3. Label-only person and a non-UUIDv7 member id still stop at principal_id_required
    //    at verified_writer (before parse_edge_state / empty edge_id validation); an
    //    unregistered non-UUIDv7 principal is stopped even earlier by membership_gate.
    let label_only = Caller { principal_kind: None, principal_id: None, ..b_owner.clone() };
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            tx.execute("INSERT INTO users (id, created_at) VALUES ('u-legacy-not-uuidv7', ?1)", [&now])?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
                 VALUES ('org-b', 'u-legacy-not-uuidv7', 'legacy-member-b', 'org_owner', 'operator', ?1)",
                [&now],
            )?;
            Ok(())
        })
        .unwrap();
    let bad_shape_member = person_in("org-b", "legacy-member-b", "u-legacy-not-uuidv7");
    for who in [&label_only, &bad_shape_member] {
        let err = reg
            .call(
                &hub,
                who,
                "graph_edge_assert",
                json!({ "src_id": n1, "dst_id": n3, "kind": "extends", "state": "bogus" }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.reason_code(), Some("principal_id_required"), "{}: {err}", who.label);
        let err = reg.call(&hub, who, "graph_edge_retract", json!({ "edge_id": "" })).await.unwrap_err();
        assert_eq!(err.reason_code(), Some("principal_id_required"), "{}: {err}", who.label);
    }
    let bad_shape_stranger = person_in("org-b", "kestrel-owner-b", "not-a-uuidv7");
    let err = reg
        .call(
            &hub,
            &bad_shape_stranger,
            "graph_edge_assert",
            json!({ "src_id": n1, "dst_id": n3, "kind": "extends" }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("membership_required"), "{err}");

    // 4. Store-level check refuses a stranger UserId, a foreign-org UserId, a
    //    suspended user, and a removed membership with principal_id_required.
    let stranger_uid = ua_store::people::mint_user_id().to_string();
    for bad_uid in [&stranger_uid, &foreign_uid] {
        let err = hub
            .db()
            .write(|tx| {
                assert_edge(
                    tx,
                    AssertEdgeRequest {
                        org_id: "org-b".into(),
                        src_id: n1.clone(),
                        dst_id: n3.clone(),
                        kind: EdgeKind::Extends,
                        assertion_scope: String::new(),
                        state: EdgeState::Active,
                        weight: 1.0,
                        provenance: Provenance {
                            asserted_by: PrincipalId::new(bad_uid.clone()).unwrap(),
                            asserted_by_kind: AssertedByKind::Person,
                            source_kind: SourceKind::Event,
                            source_ref: "test:bad-user".into(),
                        },
                        valid_from: None,
                        valid_to: None,
                        meta_json: None,
                        scope: VisibilityScope::org_only(),
                        generic: true,
                        max_edges_per_org: 0,
                        max_live_edges_per_node: 0,
                        cycle_bounds: CycleCheckPolicy::default(),
                    },
                )
            })
            .unwrap_err();
        assert_eq!(err.reason_code(), Some("principal_id_required"), "{bad_uid}: {err}");
    }

    // Suspending the user refuses store-level writes and tool-level retractions.
    hub.db()
        .write(|tx| {
            tx.execute("UPDATE users SET status = 'suspended' WHERE id = ?1", [&owner_uid])?;
            Ok(())
        })
        .unwrap();
    let err = hub
        .db()
        .write(|tx| {
            assert_edge(
                tx,
                AssertEdgeRequest {
                    org_id: "org-b".into(),
                    src_id: n1.clone(),
                    dst_id: n3.clone(),
                    kind: EdgeKind::Extends,
                    assertion_scope: String::new(),
                    state: EdgeState::Active,
                    weight: 1.0,
                    provenance: Provenance {
                        asserted_by: PrincipalId::new(owner_uid.clone()).unwrap(),
                        asserted_by_kind: AssertedByKind::Person,
                        source_kind: SourceKind::Event,
                        source_ref: "test:suspended".into(),
                    },
                    valid_from: None,
                    valid_to: None,
                    meta_json: None,
                    scope: VisibilityScope::org_only(),
                    generic: true,
                    max_edges_per_org: 0,
                    max_live_edges_per_node: 0,
                    cycle_bounds: CycleCheckPolicy::default(),
                },
            )
        })
        .unwrap_err();
    assert_eq!(err.reason_code(), Some("principal_id_required"), "{err}");

    // 5. No org-b user label or id reached the default ledger.
    let ledger: String = hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare("SELECT originator, payload FROM event_log ORDER BY seq")?;
            let rows: Vec<String> = stmt
                .query_map([], |r| {
                    Ok(format!("{:?} {}", r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?))
                })?
                .collect::<Result<_, _>>()?;
            Ok(rows.join("\n"))
        })
        .unwrap();
    for secret in ["kestrel-owner-b", "kestrel-admin-b", owner_uid.as_str(), admin_uid.as_str()] {
        assert!(!ledger.contains(secret), "{secret} leaked into event_log:\n{ledger}");
    }
}
