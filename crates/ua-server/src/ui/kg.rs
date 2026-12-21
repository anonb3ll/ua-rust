//! Knowledge Graph Control Center surfaces (`/ui/kg`, slice K10, task #3152):
//!
//! - `/ui/kg`: search (`kg_search`, local & global modes, optional `explain`)
//!   plus vocabulary and review-queue summary when no query is entered.
//! - `/ui/kg/entities/{id}`: entity page with label, aliases, keys, class
//!   ancestry, facts grouped by predicate, world-time timeline, evidence with
//!   source links, and 1-hop neighbours.
//! - `/ui/kg/review`: review queue for proposed facts, proposed `same_as`
//!   merges, proposed contradictions, and draft ontology definitions, with
//!   CSRF-protected governed actions (`kg_fact_review`, `kg_entity_merge`,
//!   `kg_ontology_publish`).
//! - `/ui/kg/graph`: bounded graph view rendering `kg_path` and `k_hop`
//!   (`graph_traverse`) results with server-rendered inline SVG and tables.
//!
//! Every read and write goes through [`Ui::call_read`] / [`Ui::call`]
//! (`Registry::call`), enforcing caller profiles, tenant isolation, visibility
//! scopes, approval gates, and ledger attribution.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::f64::consts::TAU;

use askama::Template;
use askama_web::WebTemplate;
use axum::Form;
use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};

use super::work::MissingPage;
use super::{Outcome, PageCtx, Ui, clip, int, list, non_empty, outcome, pretty, redirect, render, text};

const MAX_ENTITY_EPISODE_LOOKUPS: usize = 32;
const MAX_REVIEW_NODE_LOOKUPS: usize = 64;
const REVIEW_QUEUE_LIMIT: usize = 50;
const MAX_SVG_NODES: usize = 36;
const MAX_SVG_EDGES: usize = 72;

// ---------------------------------------------------------------------------
// Shared formatting and link helpers
// ---------------------------------------------------------------------------

fn safe_segment(s: &str) -> bool {
    !s.is_empty()
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains("..")
        && !s.contains('?')
        && !s.contains('#')
        && !s.chars().any(char::is_control)
}

fn node_href(kind: &str, id: &str, external_id: &str) -> String {
    match kind {
        "entity" if safe_segment(id) => format!("/ui/kg/entities/{id}"),
        "task" if external_id.parse::<i64>().is_ok() => format!("/ui/tasks/{external_id}"),
        "memory_note" if safe_segment(external_id) => format!("/ui/memory/{external_id}"),
        "plan" if safe_segment(external_id) => format!("/ui/plans/{external_id}"),
        "run" if safe_segment(external_id) => format!("/ui/runs/{external_id}"),
        _ => format!("/ui/kg/graph?mode=khop&seed={id}"),
    }
}

fn episode_link(episode_id: &str, node: Option<&Value>) -> (String, String) {
    let fallback_href = format!("/ui/kg/graph?mode=khop&seed={episode_id}");
    let Some(n) = node else {
        return (clip(episode_id, 28), fallback_href);
    };
    let ext = text(n, "external_id");
    let display = text(n, "display_label");
    let label = if !display.is_empty() {
        display
    } else if !ext.is_empty() {
        ext.clone()
    } else {
        episode_id.to_string()
    };

    if let Some(rest) = ext.strip_prefix("memory_note:")
        && let Some((sid, _hash)) = rest.rsplit_once(':')
        && safe_segment(sid)
    {
        return (format!("memory:{sid}"), format!("/ui/memory/{sid}"));
    }
    if let Some(rest) = ext.strip_prefix("task:")
        && let Some((sid, _hash)) = rest.rsplit_once(':')
        && sid.parse::<i64>().is_ok()
    {
        return (format!("task #{sid}"), format!("/ui/tasks/{sid}"));
    }
    if let Some(rest) = ext.strip_prefix("run:")
        && let Some((sid, _hash)) = rest.rsplit_once(':')
        && safe_segment(sid)
    {
        return (format!("run:{sid}"), format!("/ui/runs/{sid}"));
    }
    if let Some(rest) = ext.strip_prefix("vault_note:")
        && let Some((path, _hash)) = rest.rsplit_once(':')
        && !path.is_empty()
    {
        return (format!("vault:{path}"), fallback_href);
    }
    (clip(&label, 48), fallback_href)
}

fn format_confidence(v: &Value, key: &str) -> String {
    match v.get(key).and_then(Value::as_f64) {
        Some(f) => format!("{f:.2}"),
        None => String::new(),
    }
}

fn format_score(v: &Value, key: &str) -> String {
    match v.get(key).and_then(Value::as_f64) {
        Some(f) => format!("{f:.4}"),
        None => String::new(),
    }
}

fn format_literal(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn format_world_span(from: &str, to: &str) -> String {
    match (from.is_empty(), to.is_empty()) {
        (true, true) => "always".into(),
        (false, true) => format!("{from} .."),
        (true, false) => format!(".. {to}"),
        (false, false) => format!("{from} .. {to}"),
    }
}

fn split_csv(raw: &Option<String>) -> Option<Vec<String>> {
    let s = non_empty(raw)?;
    let items: Vec<String> =
        s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(str::to_string).collect();
    if items.is_empty() { None } else { Some(items) }
}

fn bool_param(raw: &Option<String>) -> bool {
    matches!(
        raw.as_deref().map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn parse_opt_usize(raw: &Option<String>, default: usize, min: usize, max: usize) -> usize {
    non_empty(raw).and_then(|s| s.parse::<usize>().ok()).unwrap_or(default).clamp(min, max)
}

fn bounded_count(len: usize, limit: usize) -> String {
    if len >= limit { format!("{limit}+") } else { len.to_string() }
}

fn node_display_label(id: &str, nodes: &HashMap<String, Value>) -> String {
    if let Some(n) = nodes.get(id) {
        let disp = text(n, "display_label");
        if !disp.is_empty() {
            return disp;
        }
        let ext = text(n, "external_id");
        if !ext.is_empty() {
            return ext;
        }
    }
    id.to_string()
}

fn display_entity_label(v: &Value) -> String {
    let lbl = text(v, "label");
    if !lbl.is_empty() {
        return lbl;
    }
    let ext = text(v, "external_id");
    if !ext.is_empty() { ext } else { text(v, "id") }
}

// ---------------------------------------------------------------------------
// View models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SourceLinkRow {
    pub label: String,
    pub href: String,
    pub extractor: String,
    pub confidence: String,
    pub span: String,
}

#[derive(Debug, Clone)]
pub struct SearchFactView {
    pub predicate: String,
    pub direction: String,
    pub counterparty_id: String,
    pub counterparty_label: String,
    pub literal_value: String,
    pub confidence: String,
    pub world_span: String,
    pub sentence: String,
}

#[derive(Debug, Clone)]
pub struct PathHopView {
    pub direction: String,
    pub subject_id: String,
    pub subject_label: String,
    pub predicate: String,
    pub object_id: String,
    pub object_label: String,
    pub state: String,
    pub confidence: String,
    pub world_span: String,
    pub evidence: Vec<SourceLinkRow>,
}

#[derive(Debug, Clone)]
pub struct SearchHitView {
    pub id: String,
    pub external_id: String,
    pub label: String,
    pub class: String,
    pub visibility: String,
    pub score: String,
    pub legs: Vec<String>,
    pub aliases: Vec<String>,
    pub facts: Vec<SearchFactView>,
    pub explain_seed_label: String,
    pub explain_hops: i64,
    pub explain_path: Vec<PathHopView>,
}

#[derive(Debug, Clone)]
pub struct CommunityView {
    pub external_id: String,
    pub member_count: i64,
    pub fact_count: i64,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct LegsView {
    pub lexical_entities: i64,
    pub lexical_facts: i64,
    pub semantic_candidates: i64,
    pub graph_candidates: i64,
    pub community_leg: String,
    pub total_candidates: i64,
}

#[derive(Debug, Clone)]
pub struct SearchView {
    pub mode: String,
    pub legs: LegsView,
    pub results: Vec<SearchHitView>,
    pub communities: Vec<CommunityView>,
}

#[derive(Debug, Clone)]
pub struct ClassRow {
    pub name: String,
    pub parent: String,
    pub description: String,
    pub state: String,
    pub revision: i64,
}

#[derive(Debug, Clone)]
pub struct PredicateRow {
    pub name: String,
    pub domain: String,
    pub range: String,
    pub cardinality: String,
    pub description: String,
    pub state: String,
    pub revision: i64,
}

#[derive(Debug, Clone)]
pub struct ReviewCountsView {
    pub proposed_facts_count: usize,
    pub proposed_facts_label: String,
    pub proposed_merges_count: usize,
    pub proposed_merges_label: String,
    pub proposed_contradictions_count: usize,
    pub proposed_contradictions_label: String,
}

#[derive(Debug, Clone)]
pub struct OverviewView {
    pub review_counts: Result<ReviewCountsView, String>,
    pub draft_ontology_count: usize,
    pub classes: Vec<ClassRow>,
    pub predicates: Vec<PredicateRow>,
}

#[derive(Debug, Default, Deserialize)]
pub struct KgSearchQuery {
    pub q: Option<String>,
    pub class: Option<String>,
    pub predicate: Option<String>,
    pub mode: Option<String>,
    pub world_at: Option<String>,
    pub as_of: Option<String>,
    pub include_proposed: Option<String>,
    pub explain: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/kg.html")]
pub struct KgIndexPage {
    pub page: PageCtx,
    pub q: String,
    pub class: String,
    pub predicate: String,
    pub mode: String,
    pub world_at: String,
    pub as_of: String,
    pub include_proposed: bool,
    pub explain: bool,
    pub search: Option<Result<SearchView, String>>,
    pub overview: Option<Result<OverviewView, String>>,
}

fn parse_classes(v: &Value) -> Vec<ClassRow> {
    list(v, "classes")
        .iter()
        .map(|c| ClassRow {
            name: text(c, "name"),
            parent: text(c, "parent"),
            description: text(c, "description"),
            state: text(c, "state"),
            revision: int(c, "revision"),
        })
        .collect()
}

fn parse_predicates(v: &Value) -> Vec<PredicateRow> {
    list(v, "predicates")
        .iter()
        .map(|p| {
            let rc = text(p, "range_class");
            let rd = text(p, "range_datatype");
            let range = if !rc.is_empty() { rc } else { rd };
            PredicateRow {
                name: text(p, "name"),
                domain: text(p, "domain"),
                range,
                cardinality: text(p, "cardinality"),
                description: text(p, "description"),
                state: text(p, "state"),
                revision: int(p, "revision"),
            }
        })
        .collect()
}

fn parse_path_hop(h: &Value, episodes: &HashMap<String, Value>) -> PathHopView {
    let evidence = list(h, "evidence")
        .iter()
        .map(|ev| {
            let ep_id = text(ev, "episode_id");
            let (label, href) = episode_link(&ep_id, episodes.get(&ep_id));
            let ext = text(ev, "extractor");
            let ver = text(ev, "extractor_version");
            let extractor = if ver.is_empty() { ext } else { format!("{ext}@{ver}") };
            let span = ev.get("span").filter(|s| !s.is_null()).map(pretty).unwrap_or_default();
            SourceLinkRow {
                label,
                href,
                extractor,
                confidence: format_confidence(ev, "confidence"),
                span: clip(&span, 180),
            }
        })
        .collect();
    PathHopView {
        direction: text(h, "direction"),
        subject_id: text(h, "subject_id"),
        subject_label: text(h, "subject_label"),
        predicate: text(h, "predicate"),
        object_id: text(h, "object_id"),
        object_label: text(h, "object_label"),
        state: text(h, "state"),
        confidence: format_confidence(h, "confidence"),
        world_span: format_world_span(&text(h, "world_from"), &text(h, "world_to")),
        evidence,
    }
}

async fn resolve_nodes(ui: &Ui, ids: impl IntoIterator<Item = String>, cap: usize) -> HashMap<String, Value> {
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for id in ids {
        if id.is_empty() {
            continue;
        }
        if seen.insert(id.clone()) {
            unique.push(id);
            if unique.len() >= cap {
                break;
            }
        }
    }
    let mut out = HashMap::new();
    for id in unique {
        if let Ok(v) = ui.call_read("graph_node_get", json!({ "node_id": id })).await
            && let Some(node) = v.get("node")
            && !node.is_null()
        {
            out.insert(id, node.clone());
        }
    }
    out
}

async fn resolve_episodes(ui: &Ui, ids: impl IntoIterator<Item = String>) -> HashMap<String, Value> {
    resolve_nodes(ui, ids, MAX_ENTITY_EPISODE_LOOKUPS).await
}

pub async fn index(ui: Ui, Query(sq): Query<KgSearchQuery>) -> KgIndexPage {
    let q = non_empty(&sq.q);
    let class = non_empty(&sq.class);
    let predicate = non_empty(&sq.predicate);
    let mode = match non_empty(&sq.mode).as_deref() {
        Some("global") => "global".to_string(),
        _ => "local".to_string(),
    };
    let world_at = non_empty(&sq.world_at);
    let as_of = non_empty(&sq.as_of);
    let include_proposed = bool_param(&sq.include_proposed);
    let explain = bool_param(&sq.explain);

    let (search, overview) = if let Some(query) = &q {
        let mut args = json!({
            "query": query,
            "mode": mode,
            "include_proposed": include_proposed,
            "explain": explain,
            "max_results": 25,
        });
        if let Some(classes) = split_csv(&class) {
            args["classes"] = json!(classes);
        }
        if let Some(preds) = split_csv(&predicate) {
            args["predicates"] = json!(preds);
        }
        if let Some(wt) = &world_at {
            args["world_at"] = json!(wt);
        }
        if let Some(ao) = &as_of {
            args["as_of"] = json!(ao);
        }
        let res = match ui.read("kg_search", args).await {
            Ok(v) => {
                let ep_ids: Vec<String> = list(&v, "results")
                    .iter()
                    .flat_map(|hit| {
                        hit.get("explain")
                            .map(|ex| list(ex, "path"))
                            .unwrap_or_default()
                            .iter()
                            .flat_map(|hop| list(hop, "evidence").iter().map(|ev| text(ev, "episode_id")))
                            .collect::<Vec<_>>()
                    })
                    .collect();
                let episodes = resolve_episodes(&ui, ep_ids).await;
                let legs_v = v.get("legs").unwrap_or(&Value::Null);
                let legs = LegsView {
                    lexical_entities: int(legs_v, "lexical_entities"),
                    lexical_facts: int(legs_v, "lexical_facts"),
                    semantic_candidates: int(legs_v, "semantic_candidates"),
                    graph_candidates: int(legs_v, "graph_candidates"),
                    community_leg: text(legs_v, "community_leg"),
                    total_candidates: int(&v, "total_candidates"),
                };
                let results = list(&v, "results")
                    .iter()
                    .map(|hit| {
                        let ent = hit.get("entity").unwrap_or(&Value::Null);
                        let aliases = list(ent, "aliases").iter().map(|a| text(a, "name")).collect();
                        let facts = list(hit, "facts")
                            .iter()
                            .map(|f| SearchFactView {
                                predicate: text(f, "predicate"),
                                direction: text(f, "direction"),
                                counterparty_id: text(f, "counterparty_id"),
                                counterparty_label: text(f, "counterparty_label"),
                                literal_value: format_literal(f.get("value")),
                                confidence: format_confidence(f, "confidence"),
                                world_span: format_world_span(&text(f, "world_from"), &text(f, "world_to")),
                                sentence: text(f, "sentence"),
                            })
                            .collect();
                        let (explain_seed_label, explain_hops, explain_path) = match hit.get("explain") {
                            Some(ex) if !ex.is_null() => (
                                text(ex, "seed_label"),
                                int(ex, "hops"),
                                list(ex, "path").iter().map(|h| parse_path_hop(h, &episodes)).collect(),
                            ),
                            _ => (String::new(), 0, Vec::new()),
                        };
                        SearchHitView {
                            id: text(ent, "id"),
                            external_id: text(ent, "external_id"),
                            label: display_entity_label(ent),
                            class: text(ent, "class"),
                            visibility: text(ent, "visibility"),
                            score: format_score(hit, "score"),
                            legs: list(hit, "legs")
                                .iter()
                                .filter_map(|l| l.as_str().map(str::to_string))
                                .collect(),
                            aliases,
                            facts,
                            explain_seed_label,
                            explain_hops,
                            explain_path,
                        }
                    })
                    .collect();
                let communities = list(&v, "communities")
                    .iter()
                    .map(|c| CommunityView {
                        external_id: text(c, "external_id"),
                        member_count: int(c, "member_count"),
                        fact_count: int(c, "fact_count"),
                        summary: text(c, "summary"),
                    })
                    .collect();
                Ok(SearchView { mode: text(&v, "mode"), legs, results, communities })
            }
            Err(e) => Err(e),
        };
        (Some(res), None)
    } else {
        let ont =
            ui.read("kg_ontology_get", json!({ "include_drafts": true, "include_retired": false })).await;
        let rq = ui.read("kg_review_queue", json!({ "limit": REVIEW_QUEUE_LIMIT })).await;
        let ov = ont.map(|o| {
            let classes = parse_classes(&o);
            let predicates = parse_predicates(&o);
            let draft_ontology_count = classes.iter().filter(|c| c.state == "draft").count()
                + predicates.iter().filter(|p| p.state == "draft").count();
            let review_counts = rq.map(|qv| {
                let pf = list(&qv, "proposed_facts").len();
                let pm = list(&qv, "proposed_merges").len();
                let pc = list(&qv, "proposed_contradictions").len();
                ReviewCountsView {
                    proposed_facts_count: pf,
                    proposed_facts_label: bounded_count(pf, REVIEW_QUEUE_LIMIT),
                    proposed_merges_count: pm,
                    proposed_merges_label: bounded_count(pm, REVIEW_QUEUE_LIMIT),
                    proposed_contradictions_count: pc,
                    proposed_contradictions_label: bounded_count(pc, REVIEW_QUEUE_LIMIT),
                }
            });
            OverviewView { review_counts, draft_ontology_count, classes, predicates }
        });
        (None, Some(ov))
    };

    KgIndexPage {
        page: ui.page("kg", "Knowledge Graph", None),
        q: q.unwrap_or_default(),
        class: class.unwrap_or_default(),
        predicate: predicate.unwrap_or_default(),
        mode,
        world_at: world_at.unwrap_or_default(),
        as_of: as_of.unwrap_or_default(),
        include_proposed,
        explain,
        search,
        overview,
    }
}

// ---------------------------------------------------------------------------
// Entity page (`/ui/kg/entities/{id}`)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct EntityQuery {
    pub predicate: Option<String>,
    pub as_of: Option<String>,
    pub include_proposed: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EntityFactRow {
    pub direction: String,
    pub predicate: String,
    pub state: String,
    pub counterparty_id: String,
    pub counterparty_label: String,
    pub literal_value: String,
    pub confidence: String,
    pub world_span: String,
    pub valid_span: String,
    pub asserted_by: String,
    pub sources: Vec<SourceLinkRow>,
}

#[derive(Debug, Clone)]
pub struct PredicateGroup {
    pub predicate: String,
    pub facts: Vec<EntityFactRow>,
}

#[derive(Debug, Clone)]
pub struct NeighborRow {
    pub direction: String,
    pub edge_kind: String,
    pub edge_state: String,
    pub weight: String,
    pub node_kind: String,
    pub node_label: String,
    pub node_href: String,
    pub visibility: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/kg_entity.html")]
pub struct EntityPage {
    pub page: PageCtx,
    pub id: String,
    pub external_id: String,
    pub label: String,
    pub class: String,
    pub class_ancestry: Vec<String>,
    pub aliases: Vec<String>,
    pub keys: Vec<String>,
    pub visibility: String,
    pub team_id: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub created_at: String,
    pub resolved_from: String,
    pub predicate_filter: String,
    pub as_of: String,
    pub include_proposed: bool,
    pub timeline_truncated: bool,
    pub predicate_groups: Result<Vec<PredicateGroup>, String>,
    pub timeline: Result<Vec<EntityFactRow>, String>,
    pub neighbors: Result<Vec<NeighborRow>, String>,
    pub neighbors_truncated: bool,
}

pub async fn entity(ui: Ui, Path(id): Path<String>, Query(eq): Query<EntityQuery>) -> Response {
    let v = match ui.call_read("kg_entity_get", json!({ "id": id })).await {
        Ok(v) => v,
        Err(e) => {
            let status = crate::api::status_for(&e);
            let page = MissingPage {
                page: ui.page("kg", "Entity unavailable", Some(super::describe("kg_entity_get", &e))),
                what: format!("entity {id}"),
                back: "/ui/kg",
            };
            return render(status, page);
        }
    };

    let ent = v.get("entity").unwrap_or(&Value::Null);
    let canonical_id = text(ent, "id");
    let label = display_entity_label(ent);
    let external_id = text(ent, "external_id");
    let class = text(ent, "class");
    let class_ancestry =
        list(&v, "class_ancestry").iter().filter_map(|c| c.as_str().map(str::to_string)).collect();
    let aliases = list(ent, "aliases").iter().map(|a| text(a, "name")).collect();
    let keys = list(ent, "keys").iter().map(|k| text(k, "name")).collect();
    let resolved_from = text(&v, "resolved_from");

    let predicate_filter = non_empty(&eq.predicate);
    let as_of = non_empty(&eq.as_of);
    let include_proposed = bool_param(&eq.include_proposed);

    let mut tl_args = json!({
        "entity": canonical_id,
        "include_proposed": include_proposed,
        "limit": 200,
    });
    if let Some(preds) = split_csv(&predicate_filter) {
        tl_args["predicates"] = json!(preds);
    }
    if let Some(ao) = &as_of {
        tl_args["as_of"] = json!(ao);
    }

    let mut timeline_truncated = false;
    let (predicate_groups, timeline) = match ui.read("kg_entity_timeline", tl_args).await {
        Ok(tl) => {
            timeline_truncated = tl.get("truncated").and_then(Value::as_bool).unwrap_or(false);
            let entries = list(&tl, "timeline");
            let ep_ids: Vec<String> = entries
                .iter()
                .flat_map(|entry| {
                    let fact = entry.get("fact").unwrap_or(&Value::Null);
                    list(fact, "sources").iter().map(|s| text(s, "episode_id")).collect::<Vec<_>>()
                })
                .collect();
            let episodes = resolve_episodes(&ui, ep_ids).await;

            let mut rows = Vec::with_capacity(entries.len());
            let mut by_pred: BTreeMap<String, Vec<EntityFactRow>> = BTreeMap::new();
            for entry in entries {
                let direction = text(entry, "direction");
                let fact = entry.get("fact").unwrap_or(&Value::Null);
                let counterparty_id = match direction.as_str() {
                    "out" => text(fact, "object_id"),
                    "in" => text(fact, "subject_id"),
                    _ => String::new(),
                };
                let cp_label = text(entry, "counterparty_label");
                let cp_ext = text(entry, "counterparty_external_id");
                let counterparty_label = if !cp_label.is_empty() {
                    cp_label
                } else if !cp_ext.is_empty() {
                    cp_ext
                } else {
                    counterparty_id.clone()
                };
                let sources = list(fact, "sources")
                    .iter()
                    .map(|s| {
                        let ep_id = text(s, "episode_id");
                        let (lbl, href) = episode_link(&ep_id, episodes.get(&ep_id));
                        let ext = text(s, "extractor");
                        let ver = text(s, "extractor_version");
                        let extractor = if ver.is_empty() { ext } else { format!("{ext}@{ver}") };
                        let span = s.get("span").filter(|sp| !sp.is_null()).map(pretty).unwrap_or_default();
                        SourceLinkRow {
                            label: lbl,
                            href,
                            extractor,
                            confidence: format_confidence(s, "confidence"),
                            span: clip(&span, 180),
                        }
                    })
                    .collect();
                let pred = text(fact, "predicate");
                let row = EntityFactRow {
                    direction,
                    predicate: pred.clone(),
                    state: text(fact, "state"),
                    counterparty_id,
                    counterparty_label,
                    literal_value: format_literal(fact.get("value")),
                    confidence: format_confidence(fact, "confidence"),
                    world_span: format_world_span(&text(fact, "world_from"), &text(fact, "world_to")),
                    valid_span: format_world_span(&text(fact, "valid_from"), &text(fact, "valid_to")),
                    asserted_by: text(fact, "asserted_by"),
                    sources,
                };
                by_pred.entry(pred).or_default().push(row.clone());
                rows.push(row);
            }
            let groups =
                by_pred.into_iter().map(|(predicate, facts)| PredicateGroup { predicate, facts }).collect();
            (Ok(groups), Ok(rows))
        }
        Err(e) => (Err(e.clone()), Err(e)),
    };

    let mut nb_args = json!({
        "node_id": canonical_id,
        "direction": "both",
        "include_proposed": include_proposed,
        "limit": 50,
    });
    if let Some(ao) = &as_of {
        nb_args["as_of"] = json!(ao);
    }
    let mut neighbors_truncated = false;
    let neighbors = ui.read("graph_neighbors", nb_args).await.map(|nv| {
        neighbors_truncated = nv.get("truncated").and_then(Value::as_bool).unwrap_or(false);
        list(&nv, "neighbors")
            .iter()
            .map(|item| {
                let node = item.get("node").unwrap_or(&Value::Null);
                let edge = item.get("edge").unwrap_or(&Value::Null);
                let n_id = text(node, "id");
                let n_kind = text(node, "kind");
                let n_ext = text(node, "external_id");
                let n_disp = text(node, "display_label");
                let n_label = if !n_disp.is_empty() {
                    n_disp
                } else if !n_ext.is_empty() {
                    n_ext.clone()
                } else {
                    n_id.clone()
                };
                NeighborRow {
                    direction: text(item, "direction"),
                    edge_kind: text(edge, "kind"),
                    edge_state: text(edge, "state"),
                    weight: format_confidence(edge, "weight"),
                    node_href: node_href(&n_kind, &n_id, &n_ext),
                    node_kind: n_kind,
                    node_label: n_label,
                    visibility: text(node, "visibility"),
                }
            })
            .collect()
    });

    let page = EntityPage {
        page: ui.page("kg", format!("{label} · Knowledge"), None),
        id: canonical_id,
        external_id,
        label,
        class,
        class_ancestry,
        aliases,
        keys,
        visibility: text(ent, "visibility"),
        team_id: text(ent, "team_id"),
        asserted_by: text(ent, "asserted_by"),
        asserted_by_kind: text(ent, "asserted_by_kind"),
        created_at: text(ent, "created_at"),
        resolved_from,
        predicate_filter: predicate_filter.unwrap_or_default(),
        as_of: as_of.unwrap_or_default(),
        include_proposed,
        timeline_truncated,
        predicate_groups,
        timeline,
        neighbors,
        neighbors_truncated,
    };
    render(StatusCode::OK, page)
}

// ---------------------------------------------------------------------------
// Review queue (`/ui/kg/review` + governed POST actions)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ProposedFactRow {
    pub id: String,
    pub kind: String,
    pub subject_id: String,
    pub subject_label: String,
    pub predicate: String,
    pub object_id: String,
    pub object_label: String,
    pub literal_value: String,
    pub confidence: String,
    pub world_span: String,
    pub asserted_by: String,
    pub sources: Vec<SourceLinkRow>,
}

#[derive(Debug, Clone)]
pub struct ProposedMergeRow {
    pub edge_id: String,
    pub src_id: String,
    pub src_label: String,
    pub dst_id: String,
    pub dst_label: String,
    pub score: String,
    pub asserted_by: String,
    pub valid_from: String,
    pub details: String,
}

#[derive(Debug, Clone)]
pub struct ProposedContradictionRow {
    pub edge_id: String,
    pub src_id: String,
    pub src_external_id: String,
    pub dst_id: String,
    pub dst_external_id: String,
    pub asserted_by: String,
    pub valid_from: String,
    pub details: String,
}

#[derive(Debug, Clone)]
pub struct ReviewData {
    pub proposed_facts: Vec<ProposedFactRow>,
    pub proposed_facts_label: String,
    pub proposed_merges: Vec<ProposedMergeRow>,
    pub proposed_merges_label: String,
    pub proposed_contradictions: Vec<ProposedContradictionRow>,
    pub proposed_contradictions_label: String,
}

#[derive(Debug, Clone)]
pub struct DraftOntologyData {
    pub classes: Vec<ClassRow>,
    pub predicates: Vec<PredicateRow>,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/kg_review.html")]
pub struct ReviewPage {
    pub page: PageCtx,
    pub queue: Result<ReviewData, String>,
    pub drafts: Result<DraftOntologyData, String>,
}

async fn build_review(ui: &Ui, error: Option<String>) -> ReviewPage {
    let queue = match ui.read("kg_review_queue", json!({ "limit": REVIEW_QUEUE_LIMIT })).await {
        Ok(v) => {
            let raw_facts = list(&v, "proposed_facts");
            let ep_ids: Vec<String> = raw_facts
                .iter()
                .flat_map(|f| list(f, "sources").iter().map(|s| text(s, "episode_id")).collect::<Vec<_>>())
                .collect();
            let episodes = resolve_episodes(ui, ep_ids).await;
            let fact_node_ids: Vec<String> = raw_facts
                .iter()
                .flat_map(|f| [text(f, "subject_id"), text(f, "object_id")])
                .filter(|id| !id.is_empty())
                .collect();
            let fact_nodes = resolve_nodes(ui, fact_node_ids, MAX_REVIEW_NODE_LOOKUPS).await;
            let proposed_facts: Vec<ProposedFactRow> = raw_facts
                .iter()
                .map(|f| {
                    let sources = list(f, "sources")
                        .iter()
                        .map(|s| {
                            let ep_id = text(s, "episode_id");
                            let (lbl, href) = episode_link(&ep_id, episodes.get(&ep_id));
                            let ext = text(s, "extractor");
                            let ver = text(s, "extractor_version");
                            let extractor = if ver.is_empty() { ext } else { format!("{ext}@{ver}") };
                            let span =
                                s.get("span").filter(|sp| !sp.is_null()).map(pretty).unwrap_or_default();
                            SourceLinkRow {
                                label: lbl,
                                href,
                                extractor,
                                confidence: format_confidence(s, "confidence"),
                                span: clip(&span, 180),
                            }
                        })
                        .collect();
                    let subject_id = text(f, "subject_id");
                    let object_id = text(f, "object_id");
                    let subject_label = node_display_label(&subject_id, &fact_nodes);
                    let object_label = if object_id.is_empty() {
                        String::new()
                    } else {
                        node_display_label(&object_id, &fact_nodes)
                    };
                    ProposedFactRow {
                        id: text(f, "id"),
                        kind: text(f, "kind"),
                        subject_id,
                        subject_label,
                        predicate: text(f, "predicate"),
                        object_id,
                        object_label,
                        literal_value: format_literal(f.get("value")),
                        confidence: format_confidence(f, "confidence"),
                        world_span: format_world_span(&text(f, "world_from"), &text(f, "world_to")),
                        asserted_by: text(f, "asserted_by"),
                        sources,
                    }
                })
                .collect();
            let proposed_merges: Vec<ProposedMergeRow> = list(&v, "proposed_merges")
                .iter()
                .map(|m| {
                    let src_l = text(m, "src_label");
                    let src_ext = text(m, "src_external_id");
                    let dst_l = text(m, "dst_label");
                    let dst_ext = text(m, "dst_external_id");
                    ProposedMergeRow {
                        edge_id: text(m, "edge_id"),
                        src_id: text(m, "src_id"),
                        src_label: if src_l.is_empty() { src_ext } else { src_l },
                        dst_id: text(m, "dst_id"),
                        dst_label: if dst_l.is_empty() { dst_ext } else { dst_l },
                        score: format_score(m, "score"),
                        asserted_by: text(m, "asserted_by"),
                        valid_from: text(m, "valid_from"),
                        details: clip(&pretty(m.get("details").unwrap_or(&Value::Null)), 240),
                    }
                })
                .collect();
            let proposed_contradictions: Vec<ProposedContradictionRow> = list(&v, "proposed_contradictions")
                .iter()
                .map(|c| ProposedContradictionRow {
                    edge_id: text(c, "edge_id"),
                    src_id: text(c, "src_id"),
                    src_external_id: text(c, "src_external_id"),
                    dst_id: text(c, "dst_id"),
                    dst_external_id: text(c, "dst_external_id"),
                    asserted_by: text(c, "asserted_by"),
                    valid_from: text(c, "valid_from"),
                    details: clip(&pretty(c.get("details").unwrap_or(&Value::Null)), 240),
                })
                .collect();
            let proposed_facts_label = bounded_count(proposed_facts.len(), REVIEW_QUEUE_LIMIT);
            let proposed_merges_label = bounded_count(proposed_merges.len(), REVIEW_QUEUE_LIMIT);
            let proposed_contradictions_label =
                bounded_count(proposed_contradictions.len(), REVIEW_QUEUE_LIMIT);
            Ok(ReviewData {
                proposed_facts,
                proposed_facts_label,
                proposed_merges,
                proposed_merges_label,
                proposed_contradictions,
                proposed_contradictions_label,
            })
        }
        Err(e) => Err(e),
    };

    let drafts = ui
        .read("kg_ontology_get", json!({ "include_drafts": true, "include_retired": false }))
        .await
        .map(|o| DraftOntologyData {
            classes: parse_classes(&o).into_iter().filter(|c| c.state == "draft").collect(),
            predicates: parse_predicates(&o).into_iter().filter(|p| p.state == "draft").collect(),
        });

    ReviewPage { page: ui.page("kg", "Knowledge Review Queue", error), queue, drafts }
}

pub async fn review(ui: Ui) -> ReviewPage {
    build_review(&ui, None).await
}

#[derive(Debug, Deserialize)]
pub struct ReviewFactForm {
    pub decision: String,
    pub reason: Option<String>,
}

pub async fn review_fact(ui: Ui, Path(fact_id): Path<String>, Form(f): Form<ReviewFactForm>) -> Response {
    let flash = match f.decision.as_str() {
        "accept" => "kg_fact_accepted",
        "reject" => "kg_fact_rejected",
        _ => {
            let page = build_review(&ui, Some("decision must be accept or reject".into())).await;
            return render(StatusCode::BAD_REQUEST, page);
        }
    };
    let mut args = json!({ "fact_id": fact_id, "decision": f.decision });
    if let Some(r) = non_empty(&f.reason) {
        args["reason"] = json!(r);
    }
    match outcome("kg_fact_review", ui.call("kg_fact_review", args).await) {
        Outcome::Done(_) => redirect("/ui/kg/review", flash, None),
        Outcome::Parked(a) => redirect("/ui/kg/review", "parked", Some(a)),
        Outcome::Failed(status, msg) => render(status, build_review(&ui, Some(msg)).await),
    }
}

#[derive(Debug, Deserialize)]
pub struct MergeForm {
    pub survivor: String,
    pub merged: String,
}

pub async fn review_merge(ui: Ui, Form(f): Form<MergeForm>) -> Response {
    let survivor = f.survivor.trim().to_string();
    let merged = f.merged.trim().to_string();
    if survivor.is_empty() || merged.is_empty() {
        let page = build_review(&ui, Some("survivor and merged entity ids are required".into())).await;
        return render(StatusCode::BAD_REQUEST, page);
    }
    let args = json!({ "survivor": survivor, "merged": merged });
    match outcome("kg_entity_merge", ui.call("kg_entity_merge", args).await) {
        Outcome::Done(_) => redirect("/ui/kg/review", "kg_entity_merged", None),
        Outcome::Parked(a) => redirect("/ui/kg/review", "parked", Some(a)),
        Outcome::Failed(status, msg) => render(status, build_review(&ui, Some(msg)).await),
    }
}

#[derive(Debug, Deserialize)]
pub struct PublishOntologyForm {
    pub kind: String,
    pub name: String,
}

pub async fn publish_ontology(ui: Ui, Form(f): Form<PublishOntologyForm>) -> Response {
    let kind = f.kind.trim().to_string();
    let name = f.name.trim().to_string();
    if !matches!(kind.as_str(), "class" | "predicate") || name.is_empty() {
        let page =
            build_review(&ui, Some("kind must be 'class' or 'predicate' and name is required".into())).await;
        return render(StatusCode::BAD_REQUEST, page);
    }
    let args = json!({ "kind": kind, "name": name });
    match outcome("kg_ontology_publish", ui.call("kg_ontology_publish", args).await) {
        Outcome::Done(_) => redirect("/ui/kg/review", "kg_ontology_published", None),
        Outcome::Parked(a) => redirect("/ui/kg/review", "parked", Some(a)),
        Outcome::Failed(status, msg) => render(status, build_review(&ui, Some(msg)).await),
    }
}

// ---------------------------------------------------------------------------
// Bounded graph view (`/ui/kg/graph`: `kg_path` and `k_hop`)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct GraphQuery {
    pub mode: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub seed: Option<String>,
    pub predicate: Option<String>,
    pub direction: Option<String>,
    pub edge_kind: Option<String>,
    pub node_kind: Option<String>,
    pub max_hops: Option<String>,
    pub max_nodes: Option<String>,
    pub max_edges: Option<String>,
    pub world_at: Option<String>,
    pub as_of: Option<String>,
    pub include_proposed: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SvgNode {
    pub x: i32,
    pub y: i32,
    pub label: String,
    pub kind: String,
    pub href: String,
    pub highlight: bool,
}

#[derive(Debug, Clone)]
pub struct SvgEdge {
    pub x1: i32,
    pub y1: i32,
    pub x2: i32,
    pub y2: i32,
    pub mx: i32,
    pub my: i32,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct SvgDiagram {
    pub width: i32,
    pub height: i32,
    pub nodes: Vec<SvgNode>,
    pub edges: Vec<SvgEdge>,
    pub omitted_nodes: usize,
    pub omitted_edges: usize,
}

#[derive(Debug, Clone)]
pub struct PathView {
    pub found: bool,
    pub from_id: String,
    pub from_label: String,
    pub to_id: String,
    pub to_label: String,
    pub hops: i64,
    pub truncated: bool,
    pub path: Vec<PathHopView>,
    pub svg: Option<SvgDiagram>,
}

#[derive(Debug, Clone)]
pub struct GraphNodeView {
    pub id: String,
    pub kind: String,
    pub external_id: String,
    pub label: String,
    pub visibility: String,
    pub href: String,
}

#[derive(Debug, Clone)]
pub struct GraphEdgeView {
    pub src_id: String,
    pub src_label: String,
    pub src_href: String,
    pub kind: String,
    pub dst_id: String,
    pub dst_label: String,
    pub dst_href: String,
    pub state: String,
    pub weight: String,
}

#[derive(Debug, Clone)]
pub struct KHopView {
    pub nodes: Vec<GraphNodeView>,
    pub edges: Vec<GraphEdgeView>,
    pub hops_completed: i64,
    pub visited_edges: i64,
    pub truncated: bool,
    pub truncation_reason: String,
    pub svg: Option<SvgDiagram>,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/kg_graph.html")]
pub struct GraphPage {
    pub page: PageCtx,
    pub mode: String,
    pub from: String,
    pub to: String,
    pub seed: String,
    pub predicate: String,
    pub direction: String,
    pub edge_kind: String,
    pub node_kind: String,
    pub max_hops: usize,
    pub max_nodes: usize,
    pub max_edges: usize,
    pub world_at: String,
    pub as_of: String,
    pub include_proposed: bool,
    pub path_result: Option<Result<PathView, String>>,
    pub khop_result: Option<Result<KHopView, String>>,
}

fn layout_path_svg(from_id: &str, from_label: &str, hops: &[PathHopView]) -> Option<SvgDiagram> {
    if hops.is_empty() {
        return None;
    }
    let mut chain: Vec<(String, String)> = vec![(from_id.to_string(), from_label.to_string())];
    for hop in hops {
        let next = if hop.direction == "in" {
            (hop.subject_id.clone(), hop.subject_label.clone())
        } else {
            (hop.object_id.clone(), hop.object_label.clone())
        };
        chain.push(next);
    }
    let step_x: i32 = 210;
    let margin_x: i32 = 95;
    let cy: i32 = 76;
    let width = ((chain.len() as i32 - 1) * step_x + margin_x * 2).max(360);
    let height = 148;

    let nodes: Vec<SvgNode> = chain
        .iter()
        .enumerate()
        .map(|(i, (nid, lbl))| SvgNode {
            x: margin_x + (i as i32) * step_x,
            y: cy,
            label: clip(lbl, 22),
            kind: "entity".into(),
            href: node_href("entity", nid, nid),
            highlight: i == 0 || i + 1 == chain.len(),
        })
        .collect();

    let edges: Vec<SvgEdge> = hops
        .iter()
        .enumerate()
        .map(|(i, hop)| {
            let x1 = nodes[i].x + 68;
            let x2 = nodes[i + 1].x - 68;
            let label = if hop.direction == "in" {
                format!("\u{2190} {}", clip(&hop.predicate, 18))
            } else {
                format!("{} \u{2192}", clip(&hop.predicate, 18))
            };
            SvgEdge { x1, y1: cy, x2, y2: cy, mx: (x1 + x2) / 2, my: cy - 12, label }
        })
        .collect();

    Some(SvgDiagram { width, height, nodes, edges, omitted_nodes: 0, omitted_edges: 0 })
}

fn layout_khop_svg(
    nodes: &[GraphNodeView],
    edges: &[GraphEdgeView],
    seeds: &HashSet<String>,
) -> Option<SvgDiagram> {
    if nodes.is_empty() {
        return None;
    }
    let shown_nodes = &nodes[..nodes.len().min(MAX_SVG_NODES)];
    let omitted_nodes = nodes.len().saturating_sub(shown_nodes.len());

    let width: i32 = 820;
    let height: i32 = 420;
    let cx = width as f64 / 2.0;
    let cy = height as f64 / 2.0;

    let mut coords: HashMap<&str, (i32, i32)> = HashMap::new();
    let mut svg_nodes = Vec::with_capacity(shown_nodes.len());

    if shown_nodes.len() == 1 {
        let n = &shown_nodes[0];
        let x = cx as i32;
        let y = cy as i32;
        coords.insert(n.id.as_str(), (x, y));
        svg_nodes.push(SvgNode {
            x,
            y,
            label: clip(&n.label, 20),
            kind: n.kind.clone(),
            href: n.href.clone(),
            highlight: seeds.contains(&n.id),
        });
    } else {
        let rx = 310.0_f64;
        let ry = 155.0_f64;
        let count = shown_nodes.len() as f64;
        for (i, n) in shown_nodes.iter().enumerate() {
            let angle = (i as f64 / count) * TAU - std::f64::consts::FRAC_PI_2;
            let x = (cx + rx * angle.cos()).round() as i32;
            let y = (cy + ry * angle.sin()).round() as i32;
            coords.insert(n.id.as_str(), (x, y));
            svg_nodes.push(SvgNode {
                x,
                y,
                label: clip(&n.label, 20),
                kind: n.kind.clone(),
                href: n.href.clone(),
                highlight: seeds.contains(&n.id),
            });
        }
    }

    let mut svg_edges = Vec::new();
    let mut visible_edge_total = 0usize;
    for e in edges {
        let (Some(&(x1, y1)), Some(&(x2, y2))) =
            (coords.get(e.src_id.as_str()), coords.get(e.dst_id.as_str()))
        else {
            continue;
        };
        visible_edge_total += 1;
        if svg_edges.len() < MAX_SVG_EDGES {
            svg_edges.push(SvgEdge {
                x1,
                y1,
                x2,
                y2,
                mx: (x1 + x2) / 2,
                my: (y1 + y2) / 2 - 4,
                label: clip(&e.kind, 16),
            });
        }
    }
    let omitted_edges =
        edges.len().saturating_sub(visible_edge_total) + visible_edge_total.saturating_sub(svg_edges.len());

    Some(SvgDiagram { width, height, nodes: svg_nodes, edges: svg_edges, omitted_nodes, omitted_edges })
}

pub async fn graph(ui: Ui, Query(gq): Query<GraphQuery>) -> GraphPage {
    let from = non_empty(&gq.from);
    let to = non_empty(&gq.to);
    let seed = non_empty(&gq.seed);
    let mode = match non_empty(&gq.mode).as_deref() {
        Some("path") => "path".to_string(),
        Some("khop") => "khop".to_string(),
        _ => {
            if from.is_some() || to.is_some() {
                "path".to_string()
            } else {
                "khop".to_string()
            }
        }
    };
    let predicate = non_empty(&gq.predicate);
    let direction = match non_empty(&gq.direction).as_deref() {
        Some("out") => "out".to_string(),
        Some("in") => "in".to_string(),
        _ => "both".to_string(),
    };
    let edge_kind = non_empty(&gq.edge_kind);
    let node_kind = non_empty(&gq.node_kind);
    let max_hops = if mode == "path" {
        parse_opt_usize(&gq.max_hops, 4, 1, 6)
    } else {
        parse_opt_usize(&gq.max_hops, 2, 1, 4)
    };
    let max_nodes = parse_opt_usize(&gq.max_nodes, 50, 1, 200);
    let max_edges = parse_opt_usize(&gq.max_edges, 120, 1, 500);
    let world_at = non_empty(&gq.world_at);
    let as_of = non_empty(&gq.as_of);
    let include_proposed = bool_param(&gq.include_proposed);

    let mut path_result = None;
    let mut khop_result = None;

    if mode == "path" {
        if let (Some(f), Some(t)) = (&from, &to) {
            let mut args = json!({
                "from": f,
                "to": t,
                "max_hops": max_hops,
                "include_proposed": include_proposed,
            });
            if let Some(preds) = split_csv(&predicate) {
                args["predicates"] = json!(preds);
            }
            if let Some(wt) = &world_at {
                args["world_at"] = json!(wt);
            }
            if let Some(ao) = &as_of {
                args["as_of"] = json!(ao);
            }
            let res = match ui.read("kg_path", args).await {
                Ok(v) => {
                    let ep_ids: Vec<String> = list(&v, "path")
                        .iter()
                        .flat_map(|h| {
                            list(h, "evidence").iter().map(|ev| text(ev, "episode_id")).collect::<Vec<_>>()
                        })
                        .collect();
                    let episodes = resolve_episodes(&ui, ep_ids).await;
                    let from_v = v.get("from").unwrap_or(&Value::Null);
                    let to_v = v.get("to").unwrap_or(&Value::Null);
                    let from_id = text(from_v, "id");
                    let from_label = display_entity_label(from_v);
                    let to_id = text(to_v, "id");
                    let to_label = display_entity_label(to_v);
                    let path: Vec<PathHopView> =
                        list(&v, "path").iter().map(|h| parse_path_hop(h, &episodes)).collect();
                    let svg = layout_path_svg(&from_id, &from_label, &path);
                    Ok(PathView {
                        found: v.get("found").and_then(Value::as_bool).unwrap_or(false),
                        from_id,
                        from_label,
                        to_id,
                        to_label,
                        hops: int(&v, "hops"),
                        truncated: v.get("truncated").and_then(Value::as_bool).unwrap_or(false),
                        path,
                        svg,
                    })
                }
                Err(e) => Err(e),
            };
            path_result = Some(res);
        }
    } else if let Some(seeds) = split_csv(&seed) {
        let seed_set: HashSet<String> = seeds.iter().cloned().collect();
        let mut args = json!({
            "seed_ids": seeds,
            "max_hops": max_hops,
            "direction": direction,
            "max_nodes": max_nodes,
            "max_edges": max_edges,
            "include_proposed": include_proposed,
        });
        if let Some(eks) = split_csv(&edge_kind) {
            args["edge_kinds"] = json!(eks);
        }
        if let Some(nks) = split_csv(&node_kind) {
            args["node_kinds"] = json!(nks);
        }
        if let Some(ao) = &as_of {
            args["as_of"] = json!(ao);
        }
        let res = ui.read("graph_traverse", args).await.map(|v| {
            let nodes: Vec<GraphNodeView> = list(&v, "nodes")
                .iter()
                .map(|n| {
                    let id = text(n, "id");
                    let kind = text(n, "kind");
                    let ext = text(n, "external_id");
                    let disp = text(n, "display_label");
                    let label = if !disp.is_empty() {
                        disp
                    } else if !ext.is_empty() {
                        ext.clone()
                    } else {
                        id.clone()
                    };
                    GraphNodeView {
                        href: node_href(&kind, &id, &ext),
                        id,
                        kind,
                        external_id: ext,
                        label,
                        visibility: text(n, "visibility"),
                    }
                })
                .collect();
            let by_id: HashMap<&str, (&str, &str)> =
                nodes.iter().map(|n| (n.id.as_str(), (n.label.as_str(), n.href.as_str()))).collect();
            let edges: Vec<GraphEdgeView> = list(&v, "edges")
                .iter()
                .map(|e| {
                    let src_id = text(e, "src_id");
                    let dst_id = text(e, "dst_id");
                    let (src_label, src_href) = by_id
                        .get(src_id.as_str())
                        .map(|(l, h)| ((*l).to_string(), (*h).to_string()))
                        .unwrap_or_else(|| (src_id.clone(), format!("/ui/kg/graph?mode=khop&seed={src_id}")));
                    let (dst_label, dst_href) = by_id
                        .get(dst_id.as_str())
                        .map(|(l, h)| ((*l).to_string(), (*h).to_string()))
                        .unwrap_or_else(|| (dst_id.clone(), format!("/ui/kg/graph?mode=khop&seed={dst_id}")));
                    GraphEdgeView {
                        src_id,
                        src_label,
                        src_href,
                        kind: text(e, "kind"),
                        dst_id,
                        dst_label,
                        dst_href,
                        state: text(e, "state"),
                        weight: format_confidence(e, "weight"),
                    }
                })
                .collect();
            let svg = layout_khop_svg(&nodes, &edges, &seed_set);
            KHopView {
                nodes,
                edges,
                hops_completed: int(&v, "hops_completed"),
                visited_edges: int(&v, "visited_edges"),
                truncated: v.get("truncated").and_then(Value::as_bool).unwrap_or(false),
                truncation_reason: text(&v, "truncation_reason"),
                svg,
            }
        });
        khop_result = Some(res);
    }

    GraphPage {
        page: ui.page("kg", "Knowledge Graph View", None),
        mode,
        from: from.unwrap_or_default(),
        to: to.unwrap_or_default(),
        seed: seed.unwrap_or_default(),
        predicate: predicate.unwrap_or_default(),
        direction,
        edge_kind: edge_kind.unwrap_or_default(),
        node_kind: node_kind.unwrap_or_default(),
        max_hops,
        max_nodes,
        max_edges,
        world_at: world_at.unwrap_or_default(),
        as_of: as_of.unwrap_or_default(),
        include_proposed,
        path_result,
        khop_result,
    }
}
