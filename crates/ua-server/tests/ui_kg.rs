//! Control Center `/ui/kg` tests (`docs/knowledge-graph.md`, K10 slice 2, task #3152):
//! search & overview, entity page (label, aliases, facts by predicate, timeline,
//! evidence source links, neighbours, merged-entity resolution, XSS escaping),
//! review queue (proposed facts, proposed merges, draft ontology, CSRF & curator
//! enforcement), bounded graph view (`kg_path` and `k_hop` SVG), and visibility
//! isolation.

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

fn get(uri: &str, token: Option<&str>) -> Request<Body> {
    let mut b = Request::get(uri);
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::empty()).unwrap()
}

async fn csrf_cookie(app: &Router, token: Option<&str>) -> String {
    let resp = send(app, get("/ui/kg/review", token)).await;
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
async fn kg_search_and_entity_page_render_facts_timeline_evidence_links_and_neighbours() {
    let (app, state) = app(config());
    let op = operator();

    // Save a memory note and ingest it to create a real episode node linked to `/ui/memory/{note_id}`.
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

    // Upsert two entities (including an XSS-shaped alias to prove HTML escaping).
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

    // 1. Overview page renders classes, predicates, and review summary.
    let resp = send(&app, get("/ui/kg", Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(
        html.contains("Review summary") && html.contains("Service") && html.contains("depends_on_service")
    );

    // 2. Search page finds Billing API with explain enabled.
    let resp = send(&app, get("/ui/kg?q=Billing&explain=1", Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(html.contains("Billing API") && html.contains(&format!("/ui/kg/entities/{api}")));
    assert!(html.contains("data, not instructions"));
    assert!(!html.contains("<script>alert(1)</script>"), "alias must be HTML-escaped");

    // 3. Entity page renders identity, aliases, keys, predicate groups, timeline,
    //    resolved `/ui/memory/{note_id}` source link, and neighbours.
    let resp = send(&app, get(&format!("/ui/kg/entities/{api}"), Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().to_string();
    assert!(csp.contains("script-src 'self'"), "{csp}");
    let html = body_text(resp).await;
    for needle in [
        "Billing API",
        "billing-svc",
        "&#60;script&#62;alert(1)&#60;/script&#62;",
        "svc:billing-api",
        "Facts by predicate",
        "depends_on_service",
        "homepage",
        "https://example.com/billing",
        "Postgres Primary",
        &format!("/ui/kg/entities/{db}"),
        &format!("/ui/memory/{note_id}"),
        "Timeline",
        "Neighbours",
    ] {
        assert!(html.contains(needle), "entity page missing {needle:?}");
    }
    assert!(!html.contains("<script>alert(1)</script>"), "raw script tag leaked");

    // 4. Missing entity renders 404.
    let resp = send(&app, get("/ui/kg/entities/nonexistent-id", Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn kg_review_queue_handles_facts_merges_and_draft_ontology_with_csrf_and_auth() {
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

    // Review queue lists proposed facts with resolved labels and evidence spans, plus draft ontology items.
    let resp = send(&app, get("/ui/kg/review", Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    for needle in [
        &f_accept,
        &f_reject,
        "Auth Service",
        "Cache Service",
        "Auth Service calls Cache Service on token miss",
        "<summary>Span</summary>",
        &format!("/ui/memory/{note_id}"),
        "WorkerPool",
        "dispatches_to",
        "Publish class",
        "Publish predicate",
    ] {
        assert!(html.contains(needle), "review page missing {needle:?}");
    }

    // Missing CSRF token is refused with 403.
    let resp = send(
        &app,
        form(&format!("/ui/kg/review/facts/{f_accept}"), Some(OPERATOR_TOKEN), None, "decision=accept"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Non-curator (builder) with valid CSRF is denied by Registry::call.
    let dev_csrf = csrf_cookie(&app, Some(BUILDER_TOKEN)).await;
    let resp = send(
        &app,
        form(
            &format!("/ui/kg/review/facts/{f_accept}"),
            Some(BUILDER_TOKEN),
            Some(&dev_csrf),
            &format!("_csrf={dev_csrf}&decision=accept"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Operator accepts fact 1 and rejects fact 2.
    let op_csrf = csrf_cookie(&app, Some(OPERATOR_TOKEN)).await;
    let resp = send(
        &app,
        form(
            &format!("/ui/kg/review/facts/{f_accept}"),
            Some(OPERATOR_TOKEN),
            Some(&op_csrf),
            &format!("_csrf={op_csrf}&decision=accept"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/kg/review?flash=kg_fact_accepted");

    let resp = send(
        &app,
        form(
            &format!("/ui/kg/review/facts/{f_reject}"),
            Some(OPERATOR_TOKEN),
            Some(&op_csrf),
            &format!("_csrf={op_csrf}&decision=reject&reason=stale"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/kg/review?flash=kg_fact_rejected");

    // Operator merges dup into s1; visiting dup's entity page resolves to survivor s1.
    let resp = send(
        &app,
        form(
            "/ui/kg/review/merges",
            Some(OPERATOR_TOKEN),
            Some(&op_csrf),
            &format!("_csrf={op_csrf}&survivor={s1}&merged={dup}"),
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/ui/kg/review?flash=kg_entity_merged");

    let merged_html =
        body_text(send(&app, get(&format!("/ui/kg/entities/{dup}"), Some(OPERATOR_TOKEN))).await).await;
    assert!(merged_html.contains("resolved to canonical survivor") && merged_html.contains(&s1));

    // Operator publishes the draft class and draft predicate.
    for (kind, name) in [("class", "WorkerPool"), ("predicate", "dispatches_to")] {
        let resp = send(
            &app,
            form(
                "/ui/kg/review/ontology/publish",
                Some(OPERATOR_TOKEN),
                Some(&op_csrf),
                &format!("_csrf={op_csrf}&kind={kind}&name={name}"),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::LOCATION], "/ui/kg/review?flash=kg_ontology_published");
    }

    // Queue is now empty of both proposed facts and ontology drafts.
    let html = body_text(send(&app, get("/ui/kg/review", Some(OPERATOR_TOKEN))).await).await;
    assert!(html.contains("No proposed facts waiting for review."));
    assert!(html.contains("No draft classes or predicates waiting to be published."));
}

#[tokio::test]
async fn kg_graph_view_renders_path_and_khop_and_enforces_private_visibility() {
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

    // 1. Bounded `kg_path` view renders SVG and both hops.
    let resp =
        send(&app, get(&format!("/ui/kg/graph?mode=path&from={a}&to={c}&max_hops=4"), Some(OPERATOR_TOKEN)))
            .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    for needle in ["<svg class=\"kg-svg\"", "2 hops", "Gateway", "Router", "Ledger", "depends_on_service"] {
        assert!(html.contains(needle), "path graph view missing {needle:?}");
    }

    // 2. Bounded `k_hop` view renders SVG and node/edge tables.
    let resp = send(
        &app,
        get(&format!("/ui/kg/graph?mode=khop&seed={a}&max_hops=2&max_nodes=10"), Some(OPERATOR_TOKEN)),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    for needle in ["<svg class=\"kg-svg\"", "k-hop subgraph", "Gateway", "Router", "Ledger"] {
        assert!(html.contains(needle), "khop graph view missing {needle:?}");
    }

    // 2b. Empty numeric query params fall back to defaults instead of returning 400.
    let resp_empty = send(
        &app,
        get(
            &format!("/ui/kg/graph?mode=khop&seed={a}&max_hops=&max_nodes=&max_edges="),
            Some(OPERATOR_TOKEN),
        ),
    )
    .await;
    assert_eq!(resp_empty.status(), StatusCode::OK);
    assert!(body_text(resp_empty).await.contains("k-hop subgraph"));

    // 3. Private entity is visible to its owner (`operator`) and hidden (404 / zero leak) from `builder-1`.
    let resp_op = send(&app, get(&format!("/ui/kg/entities/{secret}"), Some(OPERATOR_TOKEN))).await;
    assert_eq!(resp_op.status(), StatusCode::OK);
    assert!(body_text(resp_op).await.contains("Private Strategy"));

    let resp_dev = send(&app, get(&format!("/ui/kg/entities/{secret}"), Some(BUILDER_TOKEN))).await;
    assert_eq!(resp_dev.status(), StatusCode::NOT_FOUND);
    assert!(!body_text(resp_dev).await.contains("Private Strategy"));

    let search_dev =
        body_text(send(&app, get("/ui/kg?q=Private+Strategy&class=Concept", Some(BUILDER_TOKEN))).await)
            .await;
    assert!(
        search_dev.contains("No visible entities matched.") && !search_dev.contains(&secret),
        "private Concept leaked into builder search"
    );

    let khop_dev = body_text(
        send(&app, get(&format!("/ui/kg/graph?mode=khop&seed={secret}"), Some(BUILDER_TOKEN))).await,
    )
    .await;
    assert!(!khop_dev.contains("Private Strategy"));
}

#[tokio::test]
async fn kg_overview_reports_unavailable_when_review_queue_read_fails() {
    let mut cfg = config();
    cfg.approval_tools = vec!["kg_review_queue".into()];
    let (app, _state) = app(cfg);

    let resp = send(&app, get("/ui/kg", Some(BUILDER_TOKEN))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let html = body_text(resp).await;
    assert!(html.contains("review queue unavailable"), "expected unavailable chip: {html}");
    assert!(html.contains("class=\"error\""), "expected error banner: {html}");
    assert!(!html.contains("0 proposed facts"), "failed review queue read must not show zero counts");
}
