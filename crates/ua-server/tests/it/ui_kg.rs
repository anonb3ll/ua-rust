//! Control Center Knowledge Graph HTTP & retirement tests (`docs/knowledge-graph.md`,
//! K10 / task #2671): retired `/ui/kg*` redirects & POST removals plus full
//! `/api/tools/*` backend coverage for search & overview, entity detail (label,
//! aliases, facts, timeline, episode evidence lookup, neighbours, merged-entity
//! survivor resolution), review queue (proposed facts, proposed merges, draft
//! ontology, curator enforcement), bounded graph views (`kg_path` and `k_hop`),
//! private visibility isolation, and independent panel failure isolation.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_server::AppState;
use ua_tools::{Hub, builtin_registry};

const OPERATOR_TOKEN: &str = "operator-kg-ui-token-0001";
const BUILDER_TOKEN: &str = "builder-kg-ui-token-0002";

fn config() -> Config {
    let mut cfg = Config::for_home(std::env::temp_dir());
    cfg.enforce_auth = false;
    cfg.agent_tokens =
        Some(SecretString::from(format!("operator:{OPERATOR_TOKEN},builder-1:{BUILDER_TOKEN}")));
    cfg.human_identities = vec!["operator".into()];
    cfg.profiles.insert("operator".into(), "coordinator".into());
    cfg
}

fn app(cfg: Config) -> (Router, AppState) {
    let hub = Hub::in_memory(cfg).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    let state = AppState::new(hub, Arc::new(builtin_registry()));
    (ua_server::router(state.clone(), CancellationToken::new()), state)
}

fn operator() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn builder() -> Caller {
    Caller {
        label: "builder-1".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: ua_core::DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

async fn call(state: &AppState, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
    state.registry.call(&state.hub, who, tool, args).await
}

async fn send(app: &Router, req: Request<Body>) -> Response<Body> {
    app.clone().oneshot(req).await.unwrap()
}

async fn body_text(resp: Response<Body>) -> String {
    String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn body_json(resp: Response<Body>) -> Value {
    serde_json::from_str(&body_text(resp).await).unwrap()
}

fn get(uri: &str, token: Option<&str>) -> Request<Body> {
    let mut b = Request::get(uri);
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::empty()).unwrap()
}

fn post_tool(tool: &str, token: &str, args: Value) -> Request<Body> {
    Request::post(format!("/api/tools/{tool}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(args.to_string()))
        .unwrap()
}

async fn csrf_cookie(app: &Router, token: Option<&str>) -> String {
    let resp = send(app, get("/ui/messages", token)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp.headers().get(header::SET_COOKIE).expect("csrf cookie").to_str().unwrap().to_string();
    cookie.split(';').next().unwrap().split_once('=').unwrap().1.to_string()
}

fn form(uri: &str, token: Option<&str>, csrf: Option<&str>, body: &str) -> Request<Body> {
    let mut b = Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(c) = csrf {
        b = b.header(header::COOKIE, format!("ua_csrf={c}"));
    }
    b.body(Body::from(body.to_string())).unwrap()
}

#[tokio::test]
async fn kg_search_and_entity_http_surface_returns_facts_timeline_evidence_and_neighbours() {
    let (app, state) = app(config());
    let op = operator();

    // Save a memory note and ingest it to create a real episode node linked to the memory note.
    let note = call(
        &state,
        &op,
        "memory_save",
        json!({
            "title": "Billing API architecture",
            "content": "Service Billing API depends on Postgres Primary for invoice storage.",
            "tags": ["arch"]
        }),
    )
    .await
    .unwrap();
    let note_id = note["id"].as_str().unwrap().to_string();
    let ingest =
        call(&state, &op, "kg_ingest", json!({ "source": "memory", "source_ids": [note_id] })).await.unwrap();
    let episode_id = ingest["results"][0]["episode_id"].as_str().unwrap().to_string();

    // Upsert two entities (including an XSS-shaped alias).
    let api = call(
        &state,
        &op,
        "kg_entity_upsert",
        json!({
            "class": "Service",
            "label": "Billing API",
            "aliases": ["billing-svc", "<script>alert(1)</script>"],
            "keys": ["svc:billing-api"],
        }),
    )
    .await
    .unwrap()["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let db = call(
        &state,
        &op,
        "kg_entity_upsert",
        json!({
            "class": "Service",
            "label": "Postgres Primary",
            "keys": ["svc:pg-primary"],
        }),
    )
    .await
    .unwrap()["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Assert an entity fact with episode evidence and a literal fact.
    call(
        &state,
        &op,
        "kg_fact_assert",
        json!({
            "subject": api,
            "predicate": "depends_on_service",
            "object": db,
            "world_from": "2026-01-01T00:00:00Z",
            "sources": [{
                "episode_id": episode_id,
                "extractor": "structural",
                "extractor_version": "1",
                "confidence": 0.95,
                "span": { "line": 1 }
            }]
        }),
    )
    .await
    .unwrap();
    call(
        &state,
        &op,
        "kg_fact_assert",
        json!({
            "subject": api,
            "predicate": "homepage",
            "literal": "https://example.com/billing",
        }),
    )
    .await
    .unwrap();

    // 1. Legacy classic routes redirect to the React `/ui/app/kg*` views preserving query strings.
    for (from, to) in [
        ("/ui/kg", "/ui/app/kg"),
        ("/ui/kg?q=Billing&explain=1", "/ui/app/kg?q=Billing&explain=1"),
        (&format!("/ui/kg/entities/{api}"), &format!("/ui/app/kg/entities/{api}")),
        ("/ui/kg/entities/nonexistent-id", "/ui/app/kg/entities/nonexistent-id"),
        ("/ui/kg/review", "/ui/app/kg/review"),
        ("/ui/kg/graph?mode=khop&seed=abc", "/ui/app/kg/graph?mode=khop&seed=abc"),
    ] {
        let resp = send(&app, get(from, Some(OPERATOR_TOKEN))).await;
        assert_eq!(resp.status(), StatusCode::FOUND, "{from}");
        assert_eq!(resp.headers()[header::LOCATION], to, "{from}");
        assert_eq!(resp.headers()[header::VARY], "HX-Request", "{from}");
    }

    // 2. React overview backend (`kg_ontology_get` + `kg_review_queue`).
    let ont_resp = send(&app, post_tool("kg_ontology_get", OPERATOR_TOKEN, json!({}))).await;
    assert_eq!(ont_resp.status(), StatusCode::OK);
    let ont = body_json(ont_resp).await;
    assert!(ont["classes"].as_array().unwrap().iter().any(|c| c["name"] == "Service"), "{ont}");
    assert!(ont["predicates"].as_array().unwrap().iter().any(|p| p["name"] == "depends_on_service"), "{ont}");

    // 3. Search backend (`kg_search` with `explain: true`) finds Billing API.
    let search_resp =
        send(&app, post_tool("kg_search", OPERATOR_TOKEN, json!({ "query": "Billing", "explain": true })))
            .await;
    assert_eq!(search_resp.status(), StatusCode::OK);
    let search = body_json(search_resp).await;
    assert!(
        search["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["entity"]["id"] == api && r["entity"]["label"] == "Billing API"),
        "{search}"
    );

    // 4. Entity detail backend (`kg_entity_get`, `kg_entity_timeline`, `graph_neighbors`, `graph_node_get`).
    let ent_resp = send(&app, post_tool("kg_entity_get", OPERATOR_TOKEN, json!({ "id": api }))).await;
    assert_eq!(ent_resp.status(), StatusCode::OK);
    let ent = body_json(ent_resp).await;
    assert_eq!(ent["entity"]["label"], "Billing API");
    let aliases = ent["entity"]["aliases"].as_array().unwrap();
    assert!(aliases.iter().any(|a| a["name"] == "billing-svc"), "{ent}");
    assert!(aliases.iter().any(|a| a["name"] == "<script>alert(1)</script>"), "{ent}");
    assert!(
        ent["entity"]["keys"].as_array().unwrap().iter().any(|k| k["name"] == "svc:billing-api"),
        "{ent}"
    );

    let tl_resp =
        send(&app, post_tool("kg_entity_timeline", OPERATOR_TOKEN, json!({ "entity": api, "limit": 200 })))
            .await;
    assert_eq!(tl_resp.status(), StatusCode::OK);
    let tl = body_json(tl_resp).await;
    let entries = tl["timeline"].as_array().unwrap();
    assert!(
        entries.iter().any(|entry| {
            let f = &entry["fact"];
            f["predicate"] == "depends_on_service"
                && f["object_id"] == db
                && f["sources"].as_array().unwrap().iter().any(|s| s["episode_id"] == episode_id)
        }),
        "{tl}"
    );
    assert!(
        entries.iter().any(|entry| {
            let f = &entry["fact"];
            f["predicate"] == "homepage" && f["value"] == "https://example.com/billing"
        }),
        "{tl}"
    );

    // Episode lookup resolves to the originating memory note.
    let ep_resp =
        send(&app, post_tool("graph_node_get", OPERATOR_TOKEN, json!({ "node_id": episode_id }))).await;
    assert_eq!(ep_resp.status(), StatusCode::OK);
    let ep = body_json(ep_resp).await;
    assert!(
        ep["node"]["external_id"]
            .as_str()
            .unwrap_or_default()
            .starts_with(&format!("memory_note:{note_id}:")),
        "{ep}"
    );

    let nb_resp =
        send(&app, post_tool("graph_neighbors", OPERATOR_TOKEN, json!({ "node_id": api, "limit": 50 })))
            .await;
    assert_eq!(nb_resp.status(), StatusCode::OK);
    let nb = body_json(nb_resp).await;
    assert!(nb["neighbors"].as_array().unwrap().iter().any(|n| n["node"]["id"] == db), "{nb}");

    // 5. Missing entity returns 404 from `kg_entity_get`.
    let missing_resp =
        send(&app, post_tool("kg_entity_get", OPERATOR_TOKEN, json!({ "id": "nonexistent-id" }))).await;
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn kg_review_queue_handles_facts_merges_and_draft_ontology_over_api_and_retires_classic_posts() {
    let (app, state) = app(config());
    let op = operator();
    let dev = builder();

    let s1 = call(&state, &op, "kg_entity_upsert", json!({ "class": "Service", "label": "Auth Service" }))
        .await
        .unwrap()["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let s2 = call(&state, &op, "kg_entity_upsert", json!({ "class": "Service", "label": "Cache Service" }))
        .await
        .unwrap()["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let dup =
        call(&state, &op, "kg_entity_upsert", json!({ "class": "Service", "label": "Auth Svc Duplicate" }))
            .await
            .unwrap()["entity"]["id"]
            .as_str()
            .unwrap()
            .to_string();

    // Save & ingest a memory note so the proposed fact carries an evidence source with a span.
    let note = call(
        &state,
        &op,
        "memory_save",
        json!({
            "title": "Auth dependencies",
            "content": "Auth Service calls Cache Service on token miss.",
            "tags": ["arch"]
        }),
    )
    .await
    .unwrap();
    let note_id = note["id"].as_str().unwrap().to_string();
    let ingest =
        call(&state, &op, "kg_ingest", json!({ "source": "memory", "source_ids": [note_id] })).await.unwrap();
    let episode_id = ingest["results"][0]["episode_id"].as_str().unwrap().to_string();

    // Non-curator (developer) asserts two proposed facts.
    let f_accept = call(
        &state,
        &dev,
        "kg_fact_assert",
        json!({
            "subject": s1,
            "predicate": "depends_on_service",
            "object": s2,
            "sources": [{
                "episode_id": episode_id,
                "extractor": "structural",
                "extractor_version": "1",
                "confidence": 0.9,
                "span": { "quote": "Auth Service calls Cache Service on token miss" }
            }]
        }),
    )
    .await
    .unwrap()["fact"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let f_reject = call(
        &state,
        &dev,
        "kg_fact_assert",
        json!({ "subject": s1, "predicate": "homepage", "literal": "https://example.com/bad" }),
    )
    .await
    .unwrap()["fact"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Propose a draft ontology class and draft predicate.
    call(
        &state,
        &dev,
        "kg_ontology_propose",
        json!({ "class": { "name": "WorkerPool", "parent": "Service", "description": "Managed workers" } }),
    )
    .await
    .unwrap();
    call(
        &state,
        &dev,
        "kg_ontology_propose",
        json!({
            "predicate": {
                "name": "dispatches_to",
                "domain": "Service",
                "range_class": "Service",
                "cardinality": "many",
                "description": "Service dispatches work to another service"
            }
        }),
    )
    .await
    .unwrap();

    // Review queue lists proposed facts with spans, plus draft ontology items.
    let rq_resp = send(&app, post_tool("kg_review_queue", OPERATOR_TOKEN, json!({ "limit": 50 }))).await;
    assert_eq!(rq_resp.status(), StatusCode::OK);
    let rq = body_json(rq_resp).await;
    let proposed_facts = rq["proposed_facts"].as_array().unwrap();
    assert!(proposed_facts.iter().any(|f| f["id"] == f_accept), "{rq}");
    assert!(proposed_facts.iter().any(|f| f["id"] == f_reject), "{rq}");
    assert!(
        proposed_facts.iter().any(|f| {
            f["id"] == f_accept
                && f["sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s["span"]["quote"] == "Auth Service calls Cache Service on token miss")
        }),
        "{rq}"
    );

    let ont_resp =
        send(&app, post_tool("kg_ontology_get", OPERATOR_TOKEN, json!({ "include_drafts": true }))).await;
    assert_eq!(ont_resp.status(), StatusCode::OK);
    let ont = body_json(ont_resp).await;
    assert!(
        ont["classes"].as_array().unwrap().iter().any(|c| c["name"] == "WorkerPool" && c["state"] == "draft"),
        "{ont}"
    );
    assert!(
        ont["predicates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "dispatches_to" && p["state"] == "draft"),
        "{ont}"
    );

    // Classic POST form routes are retired: 403 without CSRF, 404 with valid CSRF.
    let op_csrf = csrf_cookie(&app, Some(OPERATOR_TOKEN)).await;
    for uri in [
        format!("/ui/kg/review/facts/{f_accept}"),
        "/ui/kg/review/merges".to_string(),
        "/ui/kg/review/ontology/publish".to_string(),
    ] {
        let no_csrf = send(&app, form(&uri, Some(OPERATOR_TOKEN), None, "decision=accept")).await;
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN, "{uri}");
        let with_csrf = send(
            &app,
            form(&uri, Some(OPERATOR_TOKEN), Some(&op_csrf), &format!("_csrf={op_csrf}&decision=accept")),
        )
        .await;
        assert_eq!(with_csrf.status(), StatusCode::NOT_FOUND, "{uri}");
    }

    // Non-curator (builder) is denied by Registry::call on `kg_fact_review`.
    let denied = send(
        &app,
        post_tool("kg_fact_review", BUILDER_TOKEN, json!({ "fact_id": f_accept, "decision": "accept" })),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    // Operator accepts fact 1 and rejects fact 2 via `/api/tools/kg_fact_review`.
    let accept_resp = send(
        &app,
        post_tool("kg_fact_review", OPERATOR_TOKEN, json!({ "fact_id": f_accept, "decision": "accept" })),
    )
    .await;
    assert_eq!(accept_resp.status(), StatusCode::OK);

    let reject_resp = send(
        &app,
        post_tool(
            "kg_fact_review",
            OPERATOR_TOKEN,
            json!({ "fact_id": f_reject, "decision": "reject", "reason": "stale" }),
        ),
    )
    .await;
    assert_eq!(reject_resp.status(), StatusCode::OK);

    // Operator merges dup into s1; `kg_entity_get` on dup resolves to canonical survivor s1.
    let merge_resp =
        send(&app, post_tool("kg_entity_merge", OPERATOR_TOKEN, json!({ "survivor": s1, "merged": dup })))
            .await;
    assert_eq!(merge_resp.status(), StatusCode::OK);

    let resolved =
        body_json(send(&app, post_tool("kg_entity_get", OPERATOR_TOKEN, json!({ "id": dup }))).await).await;
    assert_eq!(resolved["resolved_from"], dup, "{resolved}");
    assert_eq!(resolved["entity"]["id"], s1, "{resolved}");

    // Operator publishes the draft class and draft predicate via `/api/tools/kg_ontology_publish`.
    for (kind, name) in [("class", "WorkerPool"), ("predicate", "dispatches_to")] {
        let resp = send(
            &app,
            post_tool("kg_ontology_publish", OPERATOR_TOKEN, json!({ "kind": kind, "name": name })),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "{kind} {name}");
    }

    // Queue is now empty of both proposed facts and ontology drafts.
    let rq_after =
        body_json(send(&app, post_tool("kg_review_queue", OPERATOR_TOKEN, json!({ "limit": 50 }))).await)
            .await;
    assert!(rq_after["proposed_facts"].as_array().unwrap().is_empty(), "{rq_after}");

    let ont_after = body_json(
        send(&app, post_tool("kg_ontology_get", OPERATOR_TOKEN, json!({ "include_drafts": true }))).await,
    )
    .await;
    assert!(!ont_after["classes"].as_array().unwrap().iter().any(|c| c["state"] == "draft"), "{ont_after}");
    assert!(
        !ont_after["predicates"].as_array().unwrap().iter().any(|p| p["state"] == "draft"),
        "{ont_after}"
    );
}

#[tokio::test]
async fn kg_graph_tools_return_path_and_khop_and_enforce_private_visibility() {
    let (app, state) = app(config());
    let op = operator();

    let a = call(&state, &op, "kg_entity_upsert", json!({ "class": "Service", "label": "Gateway" }))
        .await
        .unwrap()["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let b = call(&state, &op, "kg_entity_upsert", json!({ "class": "Service", "label": "Router" }))
        .await
        .unwrap()["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let c = call(&state, &op, "kg_entity_upsert", json!({ "class": "Service", "label": "Ledger" }))
        .await
        .unwrap()["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let secret = call(
        &state,
        &op,
        "kg_entity_upsert",
        json!({ "class": "Concept", "label": "Private Strategy", "visibility": "private" }),
    )
    .await
    .unwrap()["entity"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    call(
        &state,
        &op,
        "kg_fact_assert",
        json!({ "subject": a, "predicate": "depends_on_service", "object": b }),
    )
    .await
    .unwrap();
    call(
        &state,
        &op,
        "kg_fact_assert",
        json!({ "subject": b, "predicate": "depends_on_service", "object": c }),
    )
    .await
    .unwrap();

    // 1. Bounded `kg_path` returns both hops.
    let path_resp =
        send(&app, post_tool("kg_path", OPERATOR_TOKEN, json!({ "from": a, "to": c, "max_hops": 4 }))).await;
    assert_eq!(path_resp.status(), StatusCode::OK);
    let path = body_json(path_resp).await;
    assert_eq!(path["found"], true, "{path}");
    assert_eq!(path["hops"], 2, "{path}");

    // 2. Bounded `k_hop` (`graph_traverse`) returns all three nodes.
    let khop_resp = send(
        &app,
        post_tool(
            "graph_traverse",
            OPERATOR_TOKEN,
            json!({ "seed_ids": [a], "max_hops": 2, "direction": "both", "max_nodes": 10 }),
        ),
    )
    .await;
    assert_eq!(khop_resp.status(), StatusCode::OK);
    let khop = body_json(khop_resp).await;
    let node_ids: Vec<&str> =
        khop["nodes"].as_array().unwrap().iter().filter_map(|n| n["id"].as_str()).collect();
    assert!(
        node_ids.contains(&a.as_str()) && node_ids.contains(&b.as_str()) && node_ids.contains(&c.as_str()),
        "{khop}"
    );

    // 3. Private entity is visible to its owner (`operator`) and hidden (404 / zero leak) from `builder-1`.
    let resp_op = send(&app, post_tool("kg_entity_get", OPERATOR_TOKEN, json!({ "id": secret }))).await;
    assert_eq!(resp_op.status(), StatusCode::OK);
    assert_eq!(body_json(resp_op).await["entity"]["label"], "Private Strategy");

    let resp_dev = send(&app, post_tool("kg_entity_get", BUILDER_TOKEN, json!({ "id": secret }))).await;
    assert_eq!(resp_dev.status(), StatusCode::NOT_FOUND);
    assert!(!body_text(resp_dev).await.contains("Private Strategy"));

    let search_dev = body_json(
        send(
            &app,
            post_tool(
                "kg_search",
                BUILDER_TOKEN,
                json!({ "query": "Private Strategy", "classes": ["Concept"] }),
            ),
        )
        .await,
    )
    .await;
    assert!(search_dev["results"].as_array().unwrap().is_empty(), "private Concept leaked: {search_dev}");

    let khop_dev = body_text(
        send(
            &app,
            post_tool("graph_traverse", BUILDER_TOKEN, json!({ "seed_ids": [secret], "max_hops": 2 })),
        )
        .await,
    )
    .await;
    assert!(!khop_dev.contains("Private Strategy"));
}

#[tokio::test]
async fn kg_overview_tools_isolate_gated_review_queue_from_ontology_read() {
    let mut cfg = config();
    cfg.approval_tools = vec!["kg_review_queue".into()];
    let (app, _state) = app(cfg);

    let rq_resp = send(&app, post_tool("kg_review_queue", BUILDER_TOKEN, json!({ "limit": 50 }))).await;
    assert_eq!(rq_resp.status(), StatusCode::ACCEPTED);
    let rq = body_json(rq_resp).await;
    assert_eq!(rq["error"], "approval_required", "{rq}");

    // Ontology read remains unaffected so the React overview can show vocabulary alongside the panel error.
    let ont_resp = send(&app, post_tool("kg_ontology_get", BUILDER_TOKEN, json!({}))).await;
    assert_eq!(ont_resp.status(), StatusCode::OK);
    let ont = body_json(ont_resp).await;
    assert!(ont["classes"].as_array().unwrap().iter().any(|c| c["name"] == "Service"), "{ont}");
}
