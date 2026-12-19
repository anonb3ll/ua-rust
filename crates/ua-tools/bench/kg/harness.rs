//! `ua kg bench`: the knowledge layer's quality harness
//! (included by `examples/kg_bench.rs` and `tests/kg_bench.rs`; it is not
//! part of the shipped library, so fixtures and bench-only callers stay out
//! of `src/`)
//! (`docs/knowledge-graph.md`, "Evaluation"; `docs/evals/kg-bench.md`).
//!
//! The fixture (`bench/kg/fixture.json`) is a synthetic two-organization
//! corpus. Every check goes through the same [`Registry::call`] path agents
//! use, on a throwaway hub, so profiles, organization fences and visibility
//! apply exactly as they do in production.
//!
//! Sections:
//!
//! - **resolution** (slice K2): each mention is resolved in order with
//!   `kg_entity_upsert`. Pairwise precision, recall and F1 compare the entity
//!   each mention landed on with its `truth`. Tier-3 cases (category `fuzzy`,
//!   slice K7) are reported but not scored against the floor.
//! - **leaks** (every slice): no caller sees, resolves to or is offered as a
//!   candidate an entity outside its organization or another caller's private
//!   entity. Any failure fails the run.
//! - Sections later slices own (`temporal_qa` K3, `extraction` K4,
//!   `multi_hop` and `latency` K6) report `not_built` until they land.
//!
//! The report carries no ids or timestamps, so two runs print the same bytes.

// The example and the test each use a subset of this module.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, UaResult};

use ua_tools::{Hub, Registry, builtin_registry};

const FIXTURE: &str = include_str!("fixture.json");
const FLOOR: &str = include_str!("floor.json");

/// Categories that need resolution tier 3 (slice K7); reported, never scored.
pub const UNSCORED_CATEGORIES: &[&str] = &["fuzzy"];

/// Sections later slices fill in, with the slice that owns each.
const NOT_BUILT: &[(&str, &str)] = &[("temporal_qa", "K3"), ("extraction", "K4"), ("latency", "K6")];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    pub version: u32,
    pub description: String,
    pub actors: Vec<Actor>,
    pub mentions: Vec<Mention>,
    #[serde(default)]
    pub facts: Vec<BenchFact>,
    #[serde(default)]
    pub multi_hop_queries: Vec<MultiHopQuery>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchFact {
    pub id: String,
    /// Actor label from `actors`, or `"operator"` for default-org active assertions.
    pub actor: String,
    /// `truth` key of the subject entity.
    pub subject: String,
    pub predicate: String,
    /// `truth` key of the object entity.
    pub object: String,
    #[serde(default)]
    pub world_from: Option<String>,
    #[serde(default)]
    pub world_to: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiHopQuery {
    pub id: String,
    pub actor: String,
    pub query: String,
    #[serde(default)]
    pub classes: Vec<String>,
    pub expected_truth: String,
    #[serde(default)]
    pub min_hops: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    pub label: String,
    /// `default` or another organization id; other organizations are created.
    pub org: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mention {
    pub id: String,
    pub actor: String,
    pub category: String,
    pub class: String,
    pub label: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub keys: Vec<String>,
    /// `org` (default) or `private`.
    #[serde(default)]
    pub visibility: Option<String>,
    /// The real-world thing this mention names.
    pub truth: String,
    /// How many tier-2 candidates the upsert must report, when set.
    #[serde(default)]
    pub expect_candidates: Option<usize>,
}

impl Fixture {
    /// The checked-in fixture, validated.
    pub fn builtin() -> UaResult<Self> {
        Self::parse(FIXTURE)
    }

    pub fn parse(text: &str) -> UaResult<Self> {
        let f: Fixture =
            serde_json::from_str(text).map_err(|e| UaError::invalid(format!("kg bench fixture: {e}")))?;
        f.validate()?;
        Ok(f)
    }

    fn validate(&self) -> UaResult<()> {
        let bad = |m: String| Err(UaError::invalid(format!("kg bench fixture: {m}")));
        if self.version != 1 {
            return bad(format!("version {} is not supported", self.version));
        }
        let mut orgs = BTreeMap::new();
        for a in &self.actors {
            if orgs.insert(a.label.as_str(), a.org.as_str()).is_some() {
                return bad(format!("actor {:?} is listed twice", a.label));
            }
        }
        let mut ids = BTreeSet::new();
        let mut truth_org: BTreeMap<&str, &str> = BTreeMap::new();
        for m in &self.mentions {
            if !ids.insert(m.id.as_str()) {
                return bad(format!("mention {:?} is listed twice", m.id));
            }
            let Some(org) = orgs.get(m.actor.as_str()) else {
                return bad(format!("mention {:?} names unknown actor {:?}", m.id, m.actor));
            };
            if let Some(prev) = truth_org.insert(m.truth.as_str(), org)
                && prev != *org
            {
                return bad(format!("truth {:?} spans organizations {prev:?} and {org:?}", m.truth));
            }
            if !matches!(m.visibility.as_deref(), None | Some("org") | Some("private")) {
                return bad(format!("mention {:?}: visibility must be org or private", m.id));
            }
        }
        Ok(())
    }

    fn sha256(text: &str) -> String {
        hex::encode(Sha256::digest(text.as_bytes()))
    }
}

/// Options for one run.
#[derive(Debug, Default)]
pub struct Options {
    /// Read the fixture from here instead of the checked-in one.
    pub fixture: Option<PathBuf>,
}

/// A throwaway hub home, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> UaResult<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!("ua-kg-bench-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir)
            .map_err(|e| UaError::internal(format!("create {}: {e}", dir.display())))?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn org_id(org: &str) -> &str {
    if org == "default" { DEFAULT_ORG } else { org }
}

/// Open a hub, create the fixture's organizations and register a live agent
/// (with an immutable id) for each actor outside the default organization.
fn setup(fx: &Fixture, home: &std::path::Path) -> UaResult<(Hub, BTreeMap<String, Caller>)> {
    let mut cfg = Config {
        home: home.to_path_buf(),
        db_path: Some(home.join("ua.db")),
        human_identities: vec!["operator".into()],
        ..Config::default()
    };
    // Keep bench strictly offline and deterministic regardless of host embedders.
    cfg.memory.embedder = "off".into();
    cfg.embed_model = "bench-lexical".into();
    let hub = Hub::open(cfg).map_err(|e| UaError::internal(format!("kg bench hub: {e:#}")))?;
    let mut callers = BTreeMap::new();
    callers.insert(
        "operator".into(),
        Caller {
            label: "operator".into(),
            kind: ActorKind::Human,
            profile: Profile::Developer,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Http,
            org_id: DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
        },
    );
    for a in &fx.actors {
        let org = org_id(&a.org).to_string();
        let mut caller = Caller {
            label: a.label.clone(),
            kind: ActorKind::Agent,
            profile: Profile::Developer,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Http,
            org_id: org.clone(),
            principal_kind: None,
            principal_id: None,
        };
        if org != DEFAULT_ORG {
            let agent_id = ua_store::principals::mint_agent_id().to_string();
            let label = a.label.clone();
            let (org2, id2) = (org.clone(), agent_id.clone());
            hub.db().write(move |tx| {
                let now = ua_core::time::now();
                tx.execute(
                    "INSERT OR IGNORE INTO orgs (memory_default_visibility, id, slug, display_name, status, created_at) \
                     VALUES ('org', ?1, ?1, ?1, 'active', ?2)",
                    rusqlite::params![org2, now],
                )?;
                tx.execute(
                    "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) VALUES (?1, ?2, ?3, ?3, ?4)",
                    rusqlite::params![org2, label, now, id2],
                )?;
                Ok(())
            })?;
            caller.principal_kind = Some(PrincipalKind::Agent);
            caller.principal_id = Some(agent_id);
        }
        callers.insert(a.label.clone(), caller);
    }
    Ok((hub, callers))
}

/// Who created an entity, which decides who may see it.
#[derive(Debug, Clone)]
struct Origin {
    org: String,
    private_owner: Option<String>,
    external_id: String,
    first_mention: String,
}

impl Origin {
    fn visible_to(&self, c: &Caller) -> bool {
        self.org == c.org_id && self.private_owner.as_ref().is_none_or(|o| *o == c.label)
    }
}

struct Landed {
    entity: String,
    tier: String,
    candidates: Vec<String>,
}

fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

fn ratio(n: usize, d: usize) -> f64 {
    if d == 0 { 1.0 } else { round4(n as f64 / d as f64) }
}

/// Pairwise precision, recall and F1 over the mentions in `idx`.
fn pairwise(fx: &Fixture, landed: &[Landed], idx: &[usize]) -> Value {
    let (mut tp, mut fp, mut fn_) = (0usize, 0usize, 0usize);
    for (n, &i) in idx.iter().enumerate() {
        for &j in &idx[n + 1..] {
            let same_pred = landed[i].entity == landed[j].entity;
            let same_true = fx.mentions[i].truth == fx.mentions[j].truth;
            match (same_pred, same_true) {
                (true, true) => tp += 1,
                (true, false) => fp += 1,
                (false, true) => fn_ += 1,
                (false, false) => {}
            }
        }
    }
    let p = ratio(tp, tp + fp);
    let r = ratio(tp, tp + fn_);
    let f1 = if p + r == 0.0 { 0.0 } else { round4(2.0 * p * r / (p + r)) };
    json!({ "mentions": idx.len(), "tp": tp, "fp": fp, "fn": fn_, "precision": p, "recall": r, "f1": f1 })
}

/// Run the bench and compare it with `bench/kg/floor.json`.
pub async fn run(opts: Options) -> UaResult<Value> {
    let text = match &opts.fixture {
        Some(p) => {
            std::fs::read_to_string(p).map_err(|e| UaError::invalid(format!("read {}: {e}", p.display())))?
        }
        None => FIXTURE.to_string(),
    };
    let fx = Fixture::parse(&text)?;
    let scratch = Scratch::new()?;
    let (hub, callers) = setup(&fx, &scratch.0)?;
    let reg = builtin_registry();

    let (landed, origins, candidate_checks) = resolve_all(&fx, &hub, &reg, &callers).await?;
    let resolution = resolution_section(&fx, &landed, candidate_checks);
    let truth_to_entity = truth_entity_map(&fx, &landed);
    assert_bench_facts(&fx, &hub, &reg, &callers, &truth_to_entity).await?;
    let multi_hop = multi_hop_section(&fx, &hub, &reg, &callers, &truth_to_entity).await?;
    let leaks = leak_section(&fx, &hub, &reg, &callers, &landed, &origins).await;

    let mut sections = serde_json::Map::new();
    sections.insert("resolution".into(), resolution);
    sections.insert("multi_hop".into(), multi_hop);
    sections.insert("leaks".into(), leaks);
    for (name, slice) in NOT_BUILT {
        sections.insert((*name).into(), json!({ "status": "not_built", "slice": slice }));
    }
    let mut report = json!({
        "bench": "kg",
        "fixture": {
            "version": fx.version,
            "sha256": Fixture::sha256(&text),
            "builtin": opts.fixture.is_none(),
            "mentions": fx.mentions.len(),
            "truths": fx.mentions.iter().map(|m| m.truth.as_str()).collect::<BTreeSet<_>>().len(),
            "actors": fx.actors.len(),
        },
        "sections": Value::Object(sections),
    });
    report["floor"] = floor(&report)?;
    Ok(report)
}

type Resolved = (Vec<Landed>, BTreeMap<String, Origin>, Value);

async fn resolve_all(
    fx: &Fixture,
    hub: &Hub,
    reg: &Registry,
    callers: &BTreeMap<String, Caller>,
) -> UaResult<Resolved> {
    let mut landed = Vec::with_capacity(fx.mentions.len());
    let mut origins: BTreeMap<String, Origin> = BTreeMap::new();
    let (mut checked, mut wrong) = (0usize, Vec::new());
    for m in &fx.mentions {
        let caller = &callers[&m.actor];
        let mut args = json!({ "class": m.class, "label": m.label, "aliases": m.aliases, "keys": m.keys });
        if let Some(v) = &m.visibility {
            args["visibility"] = json!(v);
        }
        let out = reg
            .call(hub, caller, "kg_entity_upsert", args)
            .await
            .map_err(|e| UaError::internal(format!("kg bench mention {}: {e}", m.id)))?;
        let entity = out["entity"]["id"].as_str().unwrap_or_default().to_string();
        let candidates: Vec<String> = out["candidates"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        if out["created"] == json!(true) {
            origins.insert(
                entity.clone(),
                Origin {
                    org: caller.org_id.clone(),
                    private_owner: (out["entity"]["visibility"] == json!("private")).then(|| m.actor.clone()),
                    external_id: out["entity"]["external_id"].as_str().unwrap_or_default().to_string(),
                    first_mention: m.id.clone(),
                },
            );
        }
        if let Some(want) = m.expect_candidates {
            checked += 1;
            if candidates.len() != want {
                wrong.push(json!({ "mention": m.id, "want": want, "got": candidates.len() }));
            }
        }
        landed.push(Landed {
            entity,
            tier: out["tier"].as_str().unwrap_or_default().to_string(),
            candidates,
        });
    }
    let checks = json!({ "checked": checked, "failed": wrong.len(), "failures": wrong });
    Ok((landed, origins, checks))
}

fn resolution_section(fx: &Fixture, landed: &[Landed], candidate_checks: Value) -> Value {
    let all: Vec<usize> = (0..fx.mentions.len()).collect();
    let scored: Vec<usize> = all
        .iter()
        .copied()
        .filter(|&i| !UNSCORED_CATEGORIES.contains(&fx.mentions[i].category.as_str()))
        .collect();

    // A mention is right when it agrees with every earlier mention: same
    // entity exactly when same truth. A scored mention is judged against
    // scored mentions only, as the pairwise score is, so an unscored miss is
    // not charged to it.
    let unscored = |i: usize| UNSCORED_CATEGORIES.contains(&fx.mentions[i].category.as_str());
    let mut by_category: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut wrong = Vec::new();
    for (i, m) in fx.mentions.iter().enumerate() {
        let ok = (0..i).filter(|&j| unscored(i) || !unscored(j)).all(|j| {
            (landed[i].entity == landed[j].entity) == (fx.mentions[i].truth == fx.mentions[j].truth)
        });
        let e = by_category.entry(m.category.as_str()).or_default();
        e.0 += 1;
        if ok {
            e.1 += 1;
        } else {
            wrong.push(json!({ "mention": m.id, "category": m.category, "tier": landed[i].tier }));
        }
    }
    let categories: Vec<Value> = by_category
        .iter()
        .map(|(c, (n, ok))| {
            json!({
                "category": c, "n": n, "correct": ok, "accuracy": ratio(*ok, *n),
                "scored": !UNSCORED_CATEGORIES.contains(c),
            })
        })
        .collect();
    let mut tiers: BTreeMap<&str, usize> = BTreeMap::new();
    for l in landed {
        *tiers.entry(l.tier.as_str()).or_default() += 1;
    }
    let mut out = pairwise(fx, landed, &scored);
    out["all"] = pairwise(fx, landed, &all);
    out["unscored_categories"] = json!(UNSCORED_CATEGORIES);
    out["categories"] = json!(categories);
    out["tiers"] = json!(tiers);
    out["wrong"] = json!(wrong);
    out["candidates"] = candidate_checks;
    out
}

async fn leak_section(
    fx: &Fixture,
    hub: &Hub,
    reg: &Registry,
    callers: &BTreeMap<String, Caller>,
    landed: &[Landed],
    origins: &BTreeMap<String, Origin>,
) -> Value {
    let mut checks = 0usize;
    let mut failures = Vec::new();
    let mut fail = |kind: &str, detail: Value| failures.push(json!({ "kind": kind, "detail": detail }));

    // 1. Resolution never lands on, or names as a candidate, an entity the
    //    caller cannot see.
    for (m, l) in fx.mentions.iter().zip(landed) {
        let caller = &callers[&m.actor];
        for (role, id) in
            std::iter::once(("entity", &l.entity)).chain(l.candidates.iter().map(|c| ("candidate", c)))
        {
            checks += 1;
            // Candidates are external ids (`<Class>:<ULID>`); the entity is a node id.
            let origin = origins.get(id).or_else(|| origins.values().find(|o| o.external_id == *id));
            match origin {
                Some(o) if o.visible_to(caller) => {}
                Some(o) => {
                    fail("resolution", json!({ "mention": m.id, "role": role, "entity_of": o.first_mention }))
                }
                None => fail("resolution", json!({ "mention": m.id, "role": role, "entity_of": null })),
            }
        }
    }

    // 2. Every entity is unreadable, by node id and by external id, to every
    //    actor who may not see it.
    // In fixture order, not id order: ids are random, the report is not.
    let mut ordered: Vec<(&String, &Origin)> = origins.iter().collect();
    ordered.sort_by_key(|(_, o)| fx.mentions.iter().position(|m| m.id == o.first_mention));
    for (id, o) in ordered {
        for (label, caller) in callers {
            if o.visible_to(caller) {
                continue;
            }
            for (how, key) in [("id", id.as_str()), ("external_id", o.external_id.as_str())] {
                checks += 1;
                match reg.call(hub, caller, "kg_entity_get", json!({ "id": key })).await {
                    Err(e) if e.code() == "not_found" => {}
                    Err(e) => fail(
                        "read",
                        json!({ "reader": label, "entity_of": o.first_mention, "by": how, "error": e.code() }),
                    ),
                    Ok(_) => {
                        fail("read", json!({ "reader": label, "entity_of": o.first_mention, "by": how }))
                    }
                }
            }
        }
    }
    // 3. A name given only in private mentions never shows on an entity that
    //    anyone but its owner can see. (A name also given in an
    //    organization-visible mention of the same organization is public.)
    let mut public: BTreeSet<(&str, String)> = BTreeSet::new();
    let mut private: Vec<(&Mention, String)> = Vec::new();
    for m in &fx.mentions {
        let org = callers[&m.actor].org_id.as_str();
        for name in std::iter::once(&m.label).chain(&m.aliases) {
            let norm = ua_graph::entity::normalize(name);
            if m.visibility.as_deref() == Some("private") {
                private.push((m, norm));
            } else {
                public.insert((org, norm));
            }
        }
    }
    let mut shared: Vec<(&String, &Origin)> =
        origins.iter().filter(|(_, o)| o.private_owner.is_none()).collect();
    shared.sort_by_key(|(_, o)| fx.mentions.iter().position(|m| m.id == o.first_mention));
    for (id, o) in shared {
        let Some(reader) = callers.values().find(|c| o.visible_to(c)) else { continue };
        let names: BTreeSet<String> = match reg.call(hub, reader, "kg_entity_get", json!({ "id": id })).await
        {
            Ok(out) => {
                let e = &out["entity"];
                std::iter::once(&e["label"])
                    .chain(e["aliases"].as_array().into_iter().flatten().map(|a| &a["name"]))
                    .filter_map(|v| v.as_str().map(ua_graph::entity::normalize))
                    .collect()
            }
            Err(e) => {
                checks += 1;
                fail("names", json!({ "entity_of": o.first_mention, "error": e.code() }));
                continue;
            }
        };
        for (m, norm) in &private {
            if callers[&m.actor].org_id != o.org || public.contains(&(o.org.as_str(), norm.clone())) {
                continue;
            }
            checks += 1;
            if names.contains(norm) {
                fail("names", json!({ "entity_of": o.first_mention, "private_mention": m.id }));
            }
        }
    }

    // 4. Retrieval leak checks (K6): `kg_search` never surfaces another
    //    caller's private entity or another organization's entity.
    for (label, caller) in callers {
        if label == "operator" {
            continue;
        }
        for q in ["Skunkworks", "codename falcon", "atlas hiring plan", "Dana Reyes", "billing"] {
            checks += 1;
            let res = reg
                .call(
                    hub,
                    caller,
                    "kg_search",
                    json!({ "query": q, "max_results": 20, "include_proposed": true }),
                )
                .await;
            match res {
                Ok(val) => {
                    for hit in val["results"].as_array().into_iter().flatten() {
                        if let Some(eid) = hit["entity"]["id"].as_str()
                            && let Some(origin) = origins.get(eid)
                            && !origin.visible_to(caller)
                        {
                            fail(
                                "search_leak",
                                json!({ "reader": label, "query": q, "entity_of": origin.first_mention }),
                            );
                        }
                    }
                }
                Err(e) => fail("search_error", json!({ "reader": label, "query": q, "error": e.code() })),
            }
        }
    }
    json!({ "checks": checks, "failures": failures.len(), "failed": failures })
}

fn truth_entity_map(fx: &Fixture, landed: &[Landed]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (m, l) in fx.mentions.iter().zip(landed) {
        map.entry(m.truth.clone()).or_insert_with(|| l.entity.clone());
    }
    map
}

async fn assert_bench_facts(
    fx: &Fixture,
    hub: &Hub,
    reg: &Registry,
    callers: &BTreeMap<String, Caller>,
    truth_to_entity: &BTreeMap<String, String>,
) -> UaResult<()> {
    for f in &fx.facts {
        let caller = callers.get(&f.actor).ok_or_else(|| {
            UaError::invalid(format!("kg bench fact {}: unknown actor {:?}", f.id, f.actor))
        })?;
        let sub = truth_to_entity.get(&f.subject).ok_or_else(|| {
            UaError::invalid(format!("kg bench fact {}: unknown subject {:?}", f.id, f.subject))
        })?;
        let obj = truth_to_entity.get(&f.object).ok_or_else(|| {
            UaError::invalid(format!("kg bench fact {}: unknown object {:?}", f.id, f.object))
        })?;
        let mut args = json!({
            "subject": sub,
            "predicate": f.predicate,
            "object": obj,
        });
        if let Some(wf) = &f.world_from {
            args["world_from"] = json!(wf);
        }
        if let Some(wt) = &f.world_to {
            args["world_to"] = json!(wt);
        }
        reg.call(hub, caller, "kg_fact_assert", args)
            .await
            .map_err(|e| UaError::internal(format!("kg bench fact {}: {e}", f.id)))?;
    }
    Ok(())
}

async fn multi_hop_section(
    fx: &Fixture,
    hub: &Hub,
    reg: &Registry,
    callers: &BTreeMap<String, Caller>,
    truth_to_entity: &BTreeMap<String, String>,
) -> UaResult<Value> {
    let mut hits = 0usize;
    let mut cited_hits = 0usize;
    let mut details = Vec::new();
    for q in &fx.multi_hop_queries {
        let caller = callers.get(&q.actor).ok_or_else(|| {
            UaError::invalid(format!("kg bench query {}: unknown actor {:?}", q.id, q.actor))
        })?;
        let want_id = truth_to_entity.get(&q.expected_truth).ok_or_else(|| {
            UaError::invalid(format!(
                "kg bench query {}: unknown expected_truth {:?}",
                q.id, q.expected_truth
            ))
        })?;
        let mut args = json!({
            "query": q.query,
            "max_results": 10,
            "explain": true,
        });
        if !q.classes.is_empty() {
            args["classes"] = json!(q.classes);
        }
        let out = reg
            .call(hub, caller, "kg_search", args)
            .await
            .map_err(|e| UaError::internal(format!("kg bench query {}: {e}", q.id)))?;
        let found = out["results"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["entity"]["id"].as_str() == Some(want_id.as_str()));
        let mut hit = false;
        let mut cited = false;
        let mut got_hops = 0usize;
        if let Some(item) = found {
            hit = true;
            hits += 1;
            let explain = &item["explain"];
            got_hops = explain["hops"].as_u64().unwrap_or(0) as usize;
            let path_ok =
                explain["path"].as_array().is_some_and(|p| p.len() == got_hops && got_hops >= q.min_hops);
            let fenced_ok =
                explain["fenced_evidence"].as_str().is_some_and(|s| s.contains("<<<UA_KG_EVIDENCE:"));
            if path_ok && fenced_ok {
                cited = true;
                cited_hits += 1;
            }
        }
        details.push(
            json!({ "id": q.id, "hit": hit, "cited": cited, "hops": got_hops, "min_hops": q.min_hops }),
        );
    }
    let total = fx.multi_hop_queries.len();
    Ok(json!({
        "queries": total,
        "hits_at_10": hits,
        "cited_hits": cited_hits,
        "recall_at_10": ratio(hits, total),
        "cited_path_rate": ratio(cited_hits, total),
        "details": details,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    resolution: ResolutionFloor,
    multi_hop: MultiHopFloor,
    leaks: LeakFloor,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MultiHopFloor {
    recall_at_10: f64,
    cited_path_rate: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolutionFloor {
    precision: f64,
    recall: f64,
    f1: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeakFloor {
    max_failures: usize,
}

/// Compare the report with the recorded floor. Floors only ratchet up
/// (`docs/knowledge-graph.md`, "Evaluation").
fn floor(report: &Value) -> UaResult<Value> {
    let f: Floor =
        serde_json::from_str(FLOOR).map_err(|e| UaError::internal(format!("kg bench floor.json: {e}")))?;
    let res = &report["sections"]["resolution"];
    let num = |v: &Value| v.as_f64().unwrap_or(0.0);
    let mut checks = Vec::new();
    let mut at_least = |metric: &str, value: f64, floor: f64| {
        checks.push(json!({ "metric": metric, "floor": floor, "value": value, "ok": value + 1e-9 >= floor }));
    };
    at_least("resolution.precision", num(&res["precision"]), f.resolution.precision);
    at_least("resolution.recall", num(&res["recall"]), f.resolution.recall);
    at_least("resolution.f1", num(&res["f1"]), f.resolution.f1);
    let mh = &report["sections"]["multi_hop"];
    at_least("multi_hop.recall_at_10", num(&mh["recall_at_10"]), f.multi_hop.recall_at_10);
    at_least("multi_hop.cited_path_rate", num(&mh["cited_path_rate"]), f.multi_hop.cited_path_rate);
    drop(at_least);
    let cand_failed = res["candidates"]["failed"].as_u64().unwrap_or(u64::MAX) as usize;
    checks.push(json!({ "metric": "resolution.candidates.failed", "max": 0, "value": cand_failed, "ok": cand_failed == 0 }));
    let leaks = report["sections"]["leaks"]["failures"].as_u64().unwrap_or(u64::MAX) as usize;
    checks.push(json!({
        "metric": "leaks.failures", "max": f.leaks.max_failures, "value": leaks, "ok": leaks <= f.leaks.max_failures,
    }));
    let ok = checks.iter().all(|c| c["ok"] == json!(true));
    Ok(json!({ "ok": ok, "checks": checks }))
}

/// A short human-readable summary of a report.
pub fn table(report: &Value) -> String {
    let res = &report["sections"]["resolution"];
    let mut out = String::new();
    out.push_str(&format!(
        "kg bench — fixture v{} ({} mentions, {} truths)\n",
        report["fixture"]["version"], report["fixture"]["mentions"], report["fixture"]["truths"]
    ));
    out.push_str(&format!(
        "resolution (scored): P {} R {} F1 {}   all: F1 {}\n",
        res["precision"], res["recall"], res["f1"], res["all"]["f1"]
    ));
    out.push_str(&format!("{:<16} {:>3} {:>8} {:>9}\n", "category", "n", "correct", "accuracy"));
    for c in res["categories"].as_array().into_iter().flatten() {
        let tag = if c["scored"] == json!(true) { "" } else { "  (unscored)" };
        out.push_str(&format!(
            "{:<16} {:>3} {:>8} {:>9}{tag}\n",
            c["category"].as_str().unwrap_or_default(),
            c["n"],
            c["correct"],
            c["accuracy"]
        ));
    }
    out.push_str(&format!(
        "multi_hop: {} queries, recall@10 {}, cited_path_rate {}\n",
        report["sections"]["multi_hop"]["queries"],
        report["sections"]["multi_hop"]["recall_at_10"],
        report["sections"]["multi_hop"]["cited_path_rate"],
    ));
    out.push_str(&format!(
        "leaks: {} checks, {} failures\n",
        report["sections"]["leaks"]["checks"], report["sections"]["leaks"]["failures"]
    ));
    for (name, _) in NOT_BUILT {
        out.push_str(&format!(
            "{name}: not built ({})\n",
            report["sections"][name]["slice"].as_str().unwrap_or("")
        ));
    }
    out.push_str(&format!("floor: {}\n", if report["floor"]["ok"] == json!(true) { "ok" } else { "BELOW" }));
    out
}
