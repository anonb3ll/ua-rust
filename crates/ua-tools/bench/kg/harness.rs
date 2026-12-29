//! `ua kg bench`: the knowledge layer's quality harness
//! (included by `examples/kg_bench.rs` and `tests/it/kg_bench.rs`; it is not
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
//! - **temporal_qa** (slice K3): asserts the fixture's facts through
//!   `kg_fact_assert` / `kg_fact_review`, then scores `world_at` and `as_of`
//!   question sets (`kg_facts`) against exact expected fixture fact keys.
//! - **extraction** (slice K4): saves each fixture document (`memory_save` or
//!   vault file) on a fresh throwaway hub, runs `kg_ingest` (plus an unchanged
//!   re-ingest hash-gate check), scores extracted entities and episode-cited
//!   facts against the fixture ground truth, and verifies private and
//!   cross-organization isolation.
//! - **multi_hop** & **latency** (slice K6): multi-hop QA (`kg_search` recall@10
//!   with cited paths) and warm `kg_search` latency percentiles (including
//!   `--latency-100k`).
//! - **leaks** (every slice): no caller sees, resolves to or is offered as a
//!   candidate an entity outside its organization or another caller's private
//!   entity; no hidden or cross-organization fact or ingested episode is
//!   readable or touched by conflict routing. Any failure fails the run.
//!
//! The report carries no ids or timestamps, so two runs print the same bytes.

// The example and the test each use a subset of this module.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Instant;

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

/// Warm-up and measured query counts for the `latency` section.
const LATENCY_WARMUP_QUERIES: usize = 5;
const LATENCY_MEASURED_QUERIES: usize = 25;
const LATENCY_100K_ENTITIES: usize = 5_000;
const LATENCY_100K_FACTS: usize = 100_000;

/// Internal human operator caller the bench adds alongside fixture actors.
const OPERATOR: &str = "operator";

/// Episodes the bench seeds (there is no episode tool until K4). `None` is
/// organization-visible; `Some(label)` is private to that agent in the
/// default organization.
const BENCH_EPISODES: &[(&str, Option<&str>)] = &[("ep-org", None), ("ep-builder-1", Some("builder-1"))];

/// Custom predicates seeded for the temporal-QA cases. `kg_ontology_propose`
/// has no `auto_accept` argument yet, so both are seeded the way
/// `tests/it/kg_facts.rs` seeds predicates: published rows in `kg_predicates`.
struct BenchPredicate {
    name: &'static str,
    domain: &'static str,
    range_class: Option<&'static str>,
    range_datatype: Option<&'static str>,
    cardinality: &'static str,
    temporal: bool,
    auto_accept: bool,
}

const BENCH_PREDICATES: &[BenchPredicate] = &[
    BenchPredicate {
        name: "primary_service",
        domain: "Project",
        range_class: Some("Service"),
        range_datatype: None,
        cardinality: "one",
        temporal: true,
        auto_accept: false,
    },
    BenchPredicate {
        name: "linked_thing",
        domain: "Thing",
        range_class: Some("Thing"),
        range_datatype: None,
        cardinality: "one",
        temporal: true,
        auto_accept: true,
    },
];

/// `Some(true)` for a known literal-valued predicate, `Some(false)` for a
/// known entity-valued one, `None` when the name is unknown.
fn predicate_is_literal(name: &str) -> Option<bool> {
    if let Some(is_lit) = ua_tools::families::kg::core_predicate_is_literal(name) {
        return Some(is_lit);
    }
    BENCH_PREDICATES.iter().find(|p| p.name == name).map(|p| p.range_class.is_none())
}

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
    pub temporal_facts: Vec<Fact>,
    #[serde(default)]
    pub questions: Vec<Question>,
    #[serde(default)]
    pub multi_hop_queries: Vec<MultiHopQuery>,
    #[serde(default)]
    pub extraction_docs: Vec<ExtractionDoc>,
}

fn default_extraction_source() -> String {
    "memory".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractionDoc {
    pub id: String,
    /// Actor label from `actors`, or `"operator"`.
    pub actor: String,
    /// `"memory"` (default) or `"vault"` (default organization only).
    #[serde(default = "default_extraction_source")]
    pub source: String,
    pub title: String,
    /// Vault-relative path when `source == "vault"`.
    #[serde(default)]
    pub path: Option<String>,
    pub content: String,
    /// `"org"` (default) or `"private"` (memory notes only).
    #[serde(default)]
    pub visibility: Option<String>,
    #[serde(default)]
    pub expect_entities: Vec<ExpectedExtractedEntity>,
    #[serde(default)]
    pub expect_facts: Vec<ExpectedExtractedFact>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedExtractedEntity {
    pub class: String,
    pub label: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedExtractedFact {
    pub subject: String,
    pub predicate: String,
    #[serde(default)]
    pub object: Option<String>,
    #[serde(default)]
    pub literal: Option<String>,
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
pub struct Fact {
    pub id: String,
    pub actor: String,
    /// Mention id of the subject entity.
    pub subject: String,
    /// Published predicate name (a core predicate or a bench predicate).
    pub predicate: String,
    /// Mention id of the object entity, for an entity-valued predicate.
    #[serde(default)]
    pub object: Option<String>,
    /// Literal value, for a literal-valued predicate.
    #[serde(default)]
    pub literal: Option<Value>,
    #[serde(default)]
    pub world_from: Option<String>,
    #[serde(default)]
    pub world_to: Option<String>,
    #[serde(default)]
    pub confidence: Option<f64>,
    #[serde(default)]
    pub sources: Vec<FactSource>,
    /// Review the operator applies after the assertion: `accept` or `reject`.
    #[serde(default)]
    pub review: Option<String>,
    /// Expected assertion state (`active` or `proposed`).
    #[serde(default)]
    pub expect_state: Option<String>,
    /// Fixture fact ids the assertion must invalidate.
    #[serde(default)]
    pub expect_invalidated: Vec<String>,
    /// Expected contradiction route: `proposed_contradicts_edge` or `proposed_fact`.
    #[serde(default)]
    pub expect_contradiction: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactSource {
    pub episode: String,
    pub extractor: String,
    pub extractor_version: String,
    pub confidence: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    pub id: String,
    /// `world_at` or `as_of`.
    pub kind: String,
    /// Fixture actor or `operator` reading the facts.
    pub reader: String,
    /// RFC 3339 instant for `world_at`, or a literal instant for `as_of`.
    #[serde(default)]
    pub at: Option<String>,
    /// Fixture fact id whose first record time supplies `as_of`.
    #[serde(default)]
    pub at_fact: Option<String>,
    /// Mention id of the subject entity filter.
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub predicate: Option<String>,
    /// Mention id of the object entity filter.
    #[serde(default)]
    pub object: Option<String>,
    #[serde(default)]
    pub literal: Option<Value>,
    #[serde(default)]
    pub include_proposed: bool,
    /// Exact fixture fact ids expected, in fixture order.
    pub expect: Vec<String>,
    /// Fixture fact ids that must not be returned.
    #[serde(default)]
    pub absent: Vec<String>,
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
        let mut mention_org: BTreeMap<&str, &str> = BTreeMap::new();
        for m in &self.mentions {
            if !ids.insert(m.id.as_str()) {
                return bad(format!("mention {:?} is listed twice", m.id));
            }
            let Some(org) = orgs.get(m.actor.as_str()) else {
                return bad(format!("mention {:?} names unknown actor {:?}", m.id, m.actor));
            };
            mention_org.insert(m.id.as_str(), *org);
            if let Some(prev) = truth_org.insert(m.truth.as_str(), org)
                && prev != *org
            {
                return bad(format!("truth {:?} spans organizations {prev:?} and {org:?}", m.truth));
            }
            if !matches!(m.visibility.as_deref(), None | Some("org") | Some("private")) {
                return bad(format!("mention {:?}: visibility must be org or private", m.id));
            }
        }
        let known_actor = |label: &str| label == OPERATOR || orgs.contains_key(label);

        let mut bench_fact_ids = BTreeSet::new();
        let truth_keys: BTreeSet<&str> = self.mentions.iter().map(|m| m.truth.as_str()).collect();
        for f in &self.facts {
            if !bench_fact_ids.insert(f.id.as_str()) {
                return bad(format!("fact {:?} is listed twice", f.id));
            }
            if !known_actor(&f.actor) {
                return bad(format!("fact {:?} names unknown actor {:?}", f.id, f.actor));
            }
            if !truth_keys.contains(f.subject.as_str()) {
                return bad(format!("fact {:?}: unknown subject {:?}", f.id, f.subject));
            }
            if !truth_keys.contains(f.object.as_str()) {
                return bad(format!("fact {:?}: unknown object {:?}", f.id, f.object));
            }
            match predicate_is_literal(&f.predicate) {
                None => return bad(format!("fact {:?}: unknown predicate {:?}", f.id, f.predicate)),
                Some(true) => {
                    return bad(format!(
                        "fact {:?}: literal predicate {:?} must be asserted in temporal_facts",
                        f.id, f.predicate
                    ));
                }
                Some(false) => {}
            }
        }

        let mut fact_ids = BTreeSet::new();
        for f in &self.temporal_facts {
            if !fact_ids.insert(f.id.as_str()) {
                return bad(format!("fact {:?} is listed twice", f.id));
            }
            if !known_actor(&f.actor) {
                return bad(format!("fact {:?} names unknown actor {:?}", f.id, f.actor));
            }
            let Some(fact_org) =
                orgs.get(f.actor.as_str()).copied().or((f.actor == OPERATOR).then_some("default"))
            else {
                return bad(format!("fact {:?} names unknown actor {:?}", f.id, f.actor));
            };
            let Some(subject_org) = mention_org.get(f.subject.as_str()) else {
                return bad(format!("fact {:?} names unknown subject entity {:?}", f.id, f.subject));
            };
            if *subject_org != fact_org {
                return bad(format!(
                    "fact {:?}: subject {:?} is in organization {subject_org:?}, not {fact_org:?}",
                    f.id, f.subject
                ));
            }
            let Some(literal) = predicate_is_literal(&f.predicate) else {
                return bad(format!("fact {:?} names unknown predicate {:?}", f.id, f.predicate));
            };
            if literal {
                if f.literal.is_none() || f.object.is_some() {
                    return bad(format!(
                        "fact {:?}: literal predicate {:?} needs a literal and no object",
                        f.id, f.predicate
                    ));
                }
            } else {
                let Some(object) = &f.object else {
                    return bad(format!(
                        "fact {:?}: entity predicate {:?} needs an object",
                        f.id, f.predicate
                    ));
                };
                let Some(object_org) = mention_org.get(object.as_str()) else {
                    return bad(format!("fact {:?} names unknown object entity {object:?}", f.id));
                };
                if *object_org != fact_org {
                    return bad(format!(
                        "fact {:?}: object {object:?} is in organization {object_org:?}, not {fact_org:?}",
                        f.id
                    ));
                }
                if f.literal.is_some() {
                    return bad(format!(
                        "fact {:?}: entity predicate {:?} takes an object, not a literal",
                        f.id, f.predicate
                    ));
                }
            }
            if let Some(state) = &f.expect_state
                && !matches!(state.as_str(), "active" | "proposed")
            {
                return bad(format!("fact {:?}: expect_state must be active or proposed", f.id));
            }
            if let Some(route) = &f.expect_contradiction
                && !matches!(route.as_str(), "proposed_contradicts_edge" | "proposed_fact")
            {
                return bad(format!("fact {:?}: unknown expect_contradiction {route:?}", f.id));
            }
            if let Some(review) = &f.review {
                if !matches!(review.as_str(), "accept" | "reject") {
                    return bad(format!("fact {:?}: review must be accept or reject", f.id));
                }
                if f.actor == OPERATOR || fact_org != "default" {
                    return bad(format!(
                        "fact {:?}: only a default-organization agent fact can be reviewed by the operator",
                        f.id
                    ));
                }
            }
            if f.confidence.is_some() && !f.sources.is_empty() {
                return bad(format!("fact {:?}: give either confidence or sources, not both", f.id));
            }
            if !f.sources.is_empty() && fact_org != "default" {
                return bad(format!("fact {:?}: evidence episodes are in the default organization", f.id));
            }
            for s in &f.sources {
                let Some((_, owner)) = BENCH_EPISODES.iter().find(|(id, _)| *id == s.episode) else {
                    return bad(format!("fact {:?}: unknown episode {:?}", f.id, s.episode));
                };
                if let Some(owner) = owner
                    && !orgs.contains_key(owner)
                {
                    return bad(format!(
                        "fact {:?}: episode {:?} owner {:?} is not an actor",
                        f.id, s.episode, owner
                    ));
                }
                if s.extractor.trim().is_empty() || s.extractor_version.trim().is_empty() {
                    return bad(format!("fact {:?}: source extractor and version are required", f.id));
                }
                if !s.confidence.is_finite() || !(0.0..=1.0).contains(&s.confidence) {
                    return bad(format!("fact {:?}: source confidence must be in [0, 1]", f.id));
                }
            }
        }
        for f in &self.temporal_facts {
            for old in &f.expect_invalidated {
                if !fact_ids.contains(old.as_str()) {
                    return bad(format!("fact {:?}: expect_invalidated names unknown fact {old:?}", f.id));
                }
                if old == &f.id {
                    return bad(format!("fact {:?}: cannot invalidate itself", f.id));
                }
            }
        }

        let mut question_ids = BTreeSet::new();
        for q in &self.questions {
            if !question_ids.insert(q.id.as_str()) {
                return bad(format!("question {:?} is listed twice", q.id));
            }
            if !known_actor(&q.reader) {
                return bad(format!("question {:?} names unknown reader {:?}", q.id, q.reader));
            }
            match q.kind.as_str() {
                "world_at" => {
                    if q.at.is_none() || q.at_fact.is_some() {
                        return bad(format!("question {:?}: world_at needs at and no at_fact", q.id));
                    }
                }
                "as_of" => {
                    if q.at.is_some() == q.at_fact.is_some() {
                        return bad(format!(
                            "question {:?}: as_of needs exactly one of at and at_fact",
                            q.id
                        ));
                    }
                    if let Some(fact) = &q.at_fact
                        && !fact_ids.contains(fact.as_str())
                    {
                        return bad(format!("question {:?}: at_fact names unknown fact {fact:?}", q.id));
                    }
                }
                other => {
                    return bad(format!(
                        "question {:?}: kind must be world_at or as_of, not {other:?}",
                        q.id
                    ));
                }
            }
            for (field, value) in [("subject", &q.subject), ("object", &q.object)] {
                if let Some(id) = value
                    && !ids.contains(id.as_str())
                {
                    return bad(format!("question {:?}: {field} names unknown entity {id:?}", q.id));
                }
            }
            if let Some(predicate) = &q.predicate
                && predicate_is_literal(predicate).is_none()
            {
                return bad(format!("question {:?}: unknown predicate {predicate:?}", q.id));
            }
            for key in q.expect.iter().chain(q.absent.iter()) {
                if !fact_ids.contains(key.as_str()) {
                    return bad(format!("question {:?}: names unknown fact {key:?}", q.id));
                }
            }
            for key in &q.expect {
                if q.absent.contains(key) {
                    return bad(format!("question {:?}: fact {key:?} is both expected and absent", q.id));
                }
            }
        }
        let mut mh_ids = BTreeSet::new();
        for q in &self.multi_hop_queries {
            if !mh_ids.insert(q.id.as_str()) {
                return bad(format!("multi_hop query {:?} is listed twice", q.id));
            }
            if !known_actor(&q.actor) {
                return bad(format!("multi_hop query {:?} names unknown actor {:?}", q.id, q.actor));
            }
            if q.query.trim().is_empty() || q.query.len() > 1000 {
                return bad(format!("multi_hop query {:?}: query must be 1-1000 bytes", q.id));
            }
            if !self.mentions.iter().any(|m| m.truth == q.expected_truth) {
                return bad(format!(
                    "multi_hop query {:?}: unknown expected_truth {:?}",
                    q.id, q.expected_truth
                ));
            }
        }
        let mut ext_ids = BTreeSet::new();
        let mut vault_paths = BTreeSet::new();
        for d in &self.extraction_docs {
            if !ext_ids.insert(d.id.as_str()) {
                return bad(format!("extraction doc {:?} is listed twice", d.id));
            }
            if !known_actor(&d.actor) {
                return bad(format!("extraction doc {:?} names unknown actor {:?}", d.id, d.actor));
            }
            let doc_org = orgs.get(d.actor.as_str()).copied().unwrap_or("default");
            if d.title.trim().is_empty() {
                return bad(format!("extraction doc {:?}: title must be non-empty", d.id));
            }
            if !matches!(d.visibility.as_deref(), None | Some("org") | Some("private")) {
                return bad(format!("extraction doc {:?}: visibility must be org or private", d.id));
            }
            match d.source.as_str() {
                "memory" => {
                    if d.path.is_some() {
                        return bad(format!("extraction doc {:?}: memory doc must not set path", d.id));
                    }
                }
                "vault" => {
                    if doc_org != "default" {
                        return bad(format!(
                            "extraction doc {:?}: vault source is only supported in the default organization",
                            d.id
                        ));
                    }
                    if d.visibility.as_deref() == Some("private") {
                        return bad(format!(
                            "extraction doc {:?}: vault doc cannot have private visibility",
                            d.id
                        ));
                    }
                    let Some(path) = d.path.as_deref().map(str::trim).filter(|p| !p.is_empty()) else {
                        return bad(format!("extraction doc {:?}: vault doc requires path", d.id));
                    };
                    if path.starts_with('/') || path.split('/').any(|seg| seg == "..") {
                        return bad(format!(
                            "extraction doc {:?}: vault path {path:?} must be relative without '..'",
                            d.id
                        ));
                    }
                    if !vault_paths.insert(path) {
                        return bad(format!("extraction doc {:?}: duplicate vault path {path:?}", d.id));
                    }
                }
                other => {
                    return bad(format!(
                        "extraction doc {:?}: source must be memory or vault, not {other:?}",
                        d.id
                    ));
                }
            }
            for e in &d.expect_entities {
                if e.class.trim().is_empty() || e.label.trim().is_empty() {
                    return bad(format!(
                        "extraction doc {:?}: expected entity needs non-empty class and label",
                        d.id
                    ));
                }
            }
            for f in &d.expect_facts {
                if f.subject.trim().is_empty() {
                    return bad(format!("extraction doc {:?}: expected fact needs subject", d.id));
                }
                let Some(is_lit) = predicate_is_literal(&f.predicate) else {
                    return bad(format!("extraction doc {:?}: unknown predicate {:?}", d.id, f.predicate));
                };
                if is_lit {
                    if f.literal.is_none() || f.object.is_some() {
                        return bad(format!(
                            "extraction doc {:?}: literal predicate {:?} needs literal and no object",
                            d.id, f.predicate
                        ));
                    }
                } else if f.object.is_none() || f.literal.is_some() {
                    return bad(format!(
                        "extraction doc {:?}: entity predicate {:?} needs object and no literal",
                        d.id, f.predicate
                    ));
                }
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
    /// Seed a separate 5,000-entity / 100,000-fact synthetic hub for the
    /// `latency` section instead of timing warm `kg_search` on the fixture.
    pub latency_100k: bool,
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
    setup_with_vault(fx, home, None, false)
}

fn setup_with_vault(
    fx: &Fixture,
    home: &std::path::Path,
    vault_path: Option<PathBuf>,
    register_all_agents: bool,
) -> UaResult<(Hub, BTreeMap<String, Caller>)> {
    let mut cfg = Config {
        home: home.to_path_buf(),
        db_path: Some(home.join("ua.db")),
        human_identities: vec![OPERATOR.to_string()],
        vault_path,
        ..Config::default()
    };
    // Keep bench strictly offline and deterministic regardless of host embedders.
    cfg.memory.embedder = "off".into();
    cfg.embed_model = "bench-lexical".into();
    let hub = Hub::open(cfg).map_err(|e| UaError::internal(format!("kg bench hub: {e:#}")))?;
    let mut callers = BTreeMap::new();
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
            oauth: None,
        };
        if org != DEFAULT_ORG || register_all_agents {
            let agent_id = ua_store::principals::mint_agent_id().to_string();
            let label = a.label.clone();
            let (org2, id2) = (org.clone(), agent_id.clone());
            hub.db().write(move |tx| {
                let now = ua_core::time::now();
                ua_store::kg::bench_support::seed_org_agent(tx, &org2, &label, &id2, &now)
            })?;
            caller.principal_kind = Some(PrincipalKind::Agent);
            caller.principal_id = Some(agent_id);
        }
        callers.insert(a.label.clone(), caller);
    }
    callers.insert(
        OPERATOR.to_string(),
        Caller {
            label: OPERATOR.to_string(),
            kind: ActorKind::Human,
            profile: Profile::Operator,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Http,
            org_id: DEFAULT_ORG.to_string(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        },
    );
    Ok((hub, callers))
}

/// Seed the bench episodes and custom predicates. Everything else drives the
/// shipped tools through [`Registry::call`]; episodes have no tool until K4
/// and the ontology tools do not expose `auto_accept` yet, so these rows are
/// inserted the way `tests/it/kg_facts.rs` seeds them.
fn seed_fact_support(hub: &Hub) -> UaResult<()> {
    hub.db()
        .write(|tx| {
            let now = ua_core::time::now();
            for (id, owner) in BENCH_EPISODES {
                let (visibility, owner_type, owner_id) = match owner {
                    None => ("org", None, None),
                    Some(label) => ("private", Some("agent"), Some(*label)),
                };
                ua_store::kg::bench_support::seed_episode(tx, id, visibility, owner_type, owner_id, &now)?;
            }
            for org in ["default", "org-b"] {
                for definition in BENCH_PREDICATES {
                    let id = if org == DEFAULT_ORG {
                        format!("P-{}", definition.name)
                    } else {
                        format!("P-{org}-{}", definition.name)
                    };
                    ua_store::kg::bench_support::seed_predicate(
                        tx,
                        &id,
                        org,
                        definition.name,
                        definition.domain,
                        definition.range_class,
                        definition.range_datatype,
                        definition.cardinality,
                        definition.temporal,
                        definition.auto_accept,
                        &now,
                    )?;
                }
            }
            Ok(())
        })
        .map_err(|e| UaError::internal(format!("kg bench fact support: {e:#}")))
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
    seed_fact_support(&hub)?;
    let reg = builtin_registry();

    let (landed, origins, candidate_checks) = resolve_all(&fx, &hub, &reg, &callers).await?;
    let resolution = resolution_section(&fx, &landed, candidate_checks);
    let fact_state = setup_facts(&fx, &hub, &reg, &callers, &landed).await?;
    let truth_to_entity = truth_entity_map(&fx, &landed);
    assert_bench_facts(&fx, &hub, &reg, &callers, &truth_to_entity).await?;
    let multi_hop = multi_hop_section(&fx, &hub, &reg, &callers, &truth_to_entity).await?;
    let mut leaks = leak_section(&fx, &hub, &reg, &callers, &landed, &origins, &fact_state).await;
    let temporal_qa = temporal_qa_section(&fx, &hub, &reg, &callers, &landed, &fact_state).await?;
    let (extraction, ext_leak_checks, ext_leak_failures) = extraction_section(&fx, &reg).await?;
    if let Some(obj) = leaks.as_object_mut() {
        let prev_checks = obj.get("checks").and_then(Value::as_u64).unwrap_or(0) as usize;
        obj.insert("checks".into(), json!(prev_checks + ext_leak_checks));
        let new_failures = obj.get_mut("failed").and_then(Value::as_array_mut).map(|arr| {
            arr.extend(ext_leak_failures);
            arr.len()
        });
        if let Some(n) = new_failures {
            obj.insert("failures".into(), json!(n));
        }
    }
    let latency = latency_section(&fx, &hub, &reg, &callers, &truth_to_entity, opts.latency_100k).await?;

    let mut sections = serde_json::Map::new();
    sections.insert("resolution".into(), resolution);
    sections.insert("multi_hop".into(), multi_hop);
    sections.insert("leaks".into(), leaks);
    sections.insert("temporal_qa".into(), temporal_qa);
    sections.insert("extraction".into(), extraction);
    sections.insert("latency".into(), latency);
    let mut report = json!({
        "bench": "kg",
        "fixture": {
            "version": fx.version,
            "sha256": Fixture::sha256(&text),
            "builtin": opts.fixture.is_none(),
            "mentions": fx.mentions.len(),
            "truths": fx.mentions.iter().map(|m| m.truth.as_str()).collect::<BTreeSet<_>>().len(),
            "actors": fx.actors.len(),
            "facts": fx.facts.len(),
            "temporal_facts": fx.temporal_facts.len(),
            "questions": fx.questions.len(),
            "extraction_docs": fx.extraction_docs.len(),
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

/// Fact rows recorded by the temporal-QA setup, keyed by fixture fact id.
#[derive(Debug, Default)]
struct FactState {
    /// Fixture fact id -> every row id that represents it (assertion,
    /// replacement copy, accepted successor).
    rows: BTreeMap<String, Vec<String>>,
    /// Row id -> fixture fact id.
    row_to_key: BTreeMap<String, String>,
    /// Fixture fact id -> the first asserted row id.
    asserted_row: BTreeMap<String, String>,
    /// Fixture fact id -> the first assertion's `valid_from` (as_of anchor).
    valid_from: BTreeMap<String, String>,
}

impl FactState {
    fn record(&mut self, key: &str, row_id: String) {
        self.row_to_key.insert(row_id.clone(), key.to_string());
        let rows = self.rows.entry(key.to_string()).or_default();
        if !rows.contains(&row_id) {
            rows.push(row_id);
        }
    }

    fn keys_for_rows(&self, ids: &BTreeSet<String>) -> Vec<String> {
        let mut keys: BTreeSet<String> = BTreeSet::new();
        for id in ids {
            if let Some(key) = self.row_to_key.get(id) {
                keys.insert(key.clone());
            }
        }
        keys.into_iter().collect()
    }
}

fn mention_entities<'a>(fx: &'a Fixture, landed: &'a [Landed]) -> BTreeMap<&'a str, &'a str> {
    fx.mentions.iter().zip(landed).map(|(m, l)| (m.id.as_str(), l.entity.as_str())).collect()
}

fn sort_fact_keys(fx: &Fixture, keys: &mut [String]) {
    let order: BTreeMap<&str, usize> =
        fx.temporal_facts.iter().enumerate().map(|(i, f)| (f.id.as_str(), i)).collect();
    keys.sort_by_key(|k| order.get(k.as_str()).copied().unwrap_or(usize::MAX));
}

fn fact_error(id: &str, message: impl std::fmt::Display) -> UaError {
    UaError::internal(format!("kg bench fact {id}: {message}"))
}

/// Assert every fixture fact through `kg_fact_assert` (and apply any
/// `kg_fact_review`), recording row ids so reports can name fixture fact keys.
async fn setup_facts(
    fx: &Fixture,
    hub: &Hub,
    reg: &Registry,
    callers: &BTreeMap<String, Caller>,
    landed: &[Landed],
) -> UaResult<FactState> {
    let mention_entity = mention_entities(fx, landed);
    let fact_by_id: BTreeMap<&str, &Fact> = fx.temporal_facts.iter().map(|f| (f.id.as_str(), f)).collect();
    let mut state = FactState::default();

    for f in &fx.temporal_facts {
        let caller = &callers[&f.actor];
        if !f.expect_invalidated.is_empty() {
            // Record time is whole seconds; the old row's closed interval must
            // be non-empty for the as_of history question.
            std::thread::sleep(std::time::Duration::from_millis(1100));
        }
        let mut args = json!({
            "subject": mention_entity[f.subject.as_str()],
            "predicate": f.predicate,
        });
        if let Some(object) = &f.object {
            args["object"] = json!(mention_entity[object.as_str()]);
        }
        if let Some(literal) = &f.literal {
            args["literal"] = literal.clone();
        }
        if let Some(from) = &f.world_from {
            args["world_from"] = json!(from);
        }
        if let Some(to) = &f.world_to {
            args["world_to"] = json!(to);
        }
        if let Some(confidence) = f.confidence {
            args["confidence"] = json!(confidence);
        }
        if !f.sources.is_empty() {
            let sources: Vec<Value> = f
                .sources
                .iter()
                .map(|s| {
                    json!({
                        "episode_id": s.episode,
                        "extractor": s.extractor,
                        "extractor_version": s.extractor_version,
                        "confidence": s.confidence,
                    })
                })
                .collect();
            args["sources"] = json!(sources);
        }
        let out = reg.call(hub, caller, "kg_fact_assert", args).await.map_err(|e| fact_error(&f.id, e))?;
        let row_id = out["fact"]["id"].as_str().unwrap_or_default().to_string();
        if row_id.is_empty() {
            return Err(fact_error(&f.id, "assert returned no fact id"));
        }
        state.record(&f.id, row_id.clone());
        state.asserted_row.insert(f.id.clone(), row_id.clone());
        let valid_from = out["fact"]["valid_from"].as_str().unwrap_or_default().to_string();
        state.valid_from.insert(f.id.clone(), valid_from);

        if let Some(want) = &f.expect_state {
            let got = out["fact"]["state"].as_str().unwrap_or_default();
            if got != want {
                return Err(fact_error(&f.id, format!("state {got:?} != expected {want:?}")));
            }
        }

        let invalidated_rows: Vec<String> = out["invalidated"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        let mut got_invalidated = Vec::new();
        for old_row in &invalidated_rows {
            let Some(old_key) = state.row_to_key.get(old_row).cloned() else {
                return Err(fact_error(&f.id, "assert invalidated an unknown fact row"));
            };
            got_invalidated.push(old_key);
        }
        let mut want_invalidated = f.expect_invalidated.clone();
        sort_fact_keys(fx, &mut got_invalidated);
        sort_fact_keys(fx, &mut want_invalidated);
        if got_invalidated != want_invalidated {
            return Err(fact_error(
                &f.id,
                format!("invalidated {got_invalidated:?} != expected {want_invalidated:?}"),
            ));
        }

        // The replacement copy is a new row the assert outcome does not name:
        // find it through the tool as the old fact's author and map it to the
        // old fixture key.
        for old_row in &invalidated_rows {
            let old_key = state.row_to_key[old_row].clone();
            let old_fact = fact_by_id[old_key.as_str()];
            let old_caller = &callers[&old_fact.actor];
            let mut read_args = json!({
                "subject": mention_entity[old_fact.subject.as_str()],
                "predicate": old_fact.predicate,
                "include_proposed": true,
                "limit": 200,
            });
            if let Some(object) = &old_fact.object {
                read_args["object"] = json!(mention_entity[object.as_str()]);
            }
            if let Some(literal) = &old_fact.literal {
                read_args["literal"] = literal.clone();
            }
            let read = reg
                .call(hub, old_caller, "kg_facts", read_args)
                .await
                .map_err(|e| fact_error(&f.id, format!("replacement read: {e}")))?;
            let rows = read["facts"].as_array().cloned().unwrap_or_default();
            let copy_ids: Vec<String> = rows
                .iter()
                .filter_map(|r| r["id"].as_str())
                .filter(|id| !state.row_to_key.contains_key(*id))
                .map(str::to_string)
                .collect();
            if copy_ids.len() != 1 {
                return Err(fact_error(
                    &f.id,
                    format!("expected one replacement copy for {old_key}, found {}", copy_ids.len()),
                ));
            }
            state.record(&old_key, copy_ids[0].clone());
        }

        let got_contradiction = out.get("contradiction").and_then(Value::as_str).map(str::to_string);
        if got_contradiction != f.expect_contradiction {
            return Err(fact_error(
                &f.id,
                format!("contradiction {got_contradiction:?} != expected {:?}", f.expect_contradiction),
            ));
        }

        if let Some(decision) = &f.review {
            let reviewed = reg
                .call(
                    hub,
                    &callers[OPERATOR],
                    "kg_fact_review",
                    json!({ "fact_id": row_id, "decision": decision }),
                )
                .await
                .map_err(|e| fact_error(&f.id, format!("review: {e}")))?;
            let want = if decision == "accept" { "accepted" } else { "rejected" };
            if reviewed["decision"] != json!(want) {
                return Err(fact_error(
                    &f.id,
                    format!("review returned {:?}, expected {want:?}", reviewed["decision"]),
                ));
            }
            if decision == "accept" {
                let new_row = reviewed["fact"]["id"].as_str().unwrap_or_default().to_string();
                if new_row.is_empty() {
                    return Err(fact_error(&f.id, "accepted fact returned no id"));
                }
                state.record(&f.id, new_row);
            }
        }
    }
    Ok(state)
}

async fn temporal_qa_section(
    fx: &Fixture,
    hub: &Hub,
    reg: &Registry,
    callers: &BTreeMap<String, Caller>,
    landed: &[Landed],
    facts: &FactState,
) -> UaResult<Value> {
    let mention_entity = mention_entities(fx, landed);
    let mut total = 0usize;
    let mut correct = 0usize;
    let mut by_kind: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut failed = Vec::new();

    for q in &fx.questions {
        total += 1;
        let entry = by_kind.entry(q.kind.as_str()).or_default();
        entry.0 += 1;
        let caller = &callers[&q.reader];
        let mut args = json!({
            "include_proposed": q.include_proposed,
            "limit": 200,
        });
        if let Some(subject) = &q.subject {
            args["subject"] = json!(mention_entity[subject.as_str()]);
        }
        if let Some(predicate) = &q.predicate {
            args["predicate"] = json!(predicate);
        }
        if let Some(object) = &q.object {
            args["object"] = json!(mention_entity[object.as_str()]);
        }
        if let Some(literal) = &q.literal {
            args["literal"] = literal.clone();
        }
        match q.kind.as_str() {
            "world_at" => {
                args["world_at"] = json!(q.at.as_deref().unwrap_or_default());
            }
            "as_of" => {
                let at = match (&q.at, &q.at_fact) {
                    (Some(at), None) => at.clone(),
                    (None, Some(fact)) => {
                        let Some(anchor) = facts.valid_from.get(fact) else {
                            return Err(UaError::internal(format!(
                                "kg bench question {}: fact {fact:?} has no recording time",
                                q.id
                            )));
                        };
                        anchor.clone()
                    }
                    _ => {
                        return Err(UaError::internal(format!(
                            "kg bench question {}: malformed as_of",
                            q.id
                        )));
                    }
                };
                args["as_of"] = json!(at);
            }
            other => {
                return Err(UaError::internal(format!("kg bench question {}: unknown kind {other:?}", q.id)));
            }
        }

        let mut want = q.expect.clone();
        sort_fact_keys(fx, &mut want);
        let mut absent = q.absent.clone();
        sort_fact_keys(fx, &mut absent);

        let response = reg.call(hub, caller, "kg_facts", args).await;
        let ok = match response {
            Err(e) => {
                failed.push(json!({
                    "question": q.id,
                    "kind": q.kind,
                    "reader": q.reader,
                    "want": want,
                    "got": null,
                    "error": e.code(),
                }));
                false
            }
            Ok(out) => {
                let returned: BTreeSet<String> = out["facts"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|r| r["id"].as_str().map(str::to_string))
                    .collect();
                let mut got = facts.keys_for_rows(&returned);
                let unmapped = returned.len() > got.len();
                sort_fact_keys(fx, &mut got);
                let absent_hit = absent.iter().any(|k| got.contains(k));
                let ok = got == want && !absent_hit && !unmapped;
                if !ok {
                    let mut got_report = got.clone();
                    if unmapped {
                        got_report.push("(unmapped)".to_string());
                    }
                    failed.push(json!({
                        "question": q.id,
                        "kind": q.kind,
                        "reader": q.reader,
                        "want": want,
                        "got": got_report,
                    }));
                }
                ok
            }
        };
        if ok {
            correct += 1;
            entry.1 += 1;
        }
    }

    let by_kind: BTreeMap<&str, Value> = by_kind
        .into_iter()
        .map(|(kind, (n, ok))| (kind, json!({ "total": n, "correct": ok, "accuracy": ratio(ok, n) })))
        .collect();
    Ok(json!({
        "status": "ok",
        "total": total,
        "correct": correct,
        "accuracy": ratio(correct, total),
        "by_kind": by_kind,
        "failed": failed,
    }))
}

fn fact_org<'a>(fx: &'a Fixture, f: &Fact) -> &'a str {
    if f.actor == OPERATOR {
        "default"
    } else {
        fx.actors.iter().find(|a| a.label == f.actor).map(|a| a.org.as_str()).unwrap_or("")
    }
}

fn fact_visible_to(
    fx: &Fixture,
    landed: &[Landed],
    origins: &BTreeMap<String, Origin>,
    f: &Fact,
    reader: &Caller,
) -> bool {
    let mention_entity = mention_entities(fx, landed);
    let Some(subject) = mention_entity.get(f.subject.as_str()).and_then(|e| origins.get(*e)) else {
        return false;
    };
    if !subject.visible_to(reader) {
        return false;
    }
    if let Some(object) = &f.object {
        let Some(origin) = mention_entity.get(object.as_str()).and_then(|e| origins.get(*e)) else {
            return false;
        };
        if !origin.visible_to(reader) {
            return false;
        }
    }
    f.sources.is_empty() || f.sources.iter().any(|s| episode_visible(&s.episode, reader))
}

fn fact_private_endpoints(
    fx: &Fixture,
    landed: &[Landed],
    origins: &BTreeMap<String, Origin>,
    f: &Fact,
) -> Vec<String> {
    let mention_entity = mention_entities(fx, landed);
    let mut out = Vec::new();
    for mention in std::iter::once(&f.subject).chain(f.object.iter()) {
        let Some(entity) = mention_entity.get(mention.as_str()) else { continue };
        if let Some(origin) = origins.get(*entity)
            && origin.private_owner.is_some()
        {
            out.push((*entity).to_string());
        }
    }
    out
}

fn episode_visible(episode: &str, reader: &Caller) -> bool {
    match BENCH_EPISODES.iter().find(|(id, _)| *id == episode) {
        Some((_, None)) => reader.org_id == DEFAULT_ORG,
        Some((_, Some(owner))) => reader.org_id == DEFAULT_ORG && reader.label == *owner,
        None => false,
    }
}

async fn leak_section(
    fx: &Fixture,
    hub: &Hub,
    reg: &Registry,
    callers: &BTreeMap<String, Caller>,
    landed: &[Landed],
    origins: &BTreeMap<String, Origin>,
    facts: &FactState,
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
            let norm = ua_tools::families::kg::normalize_entity_name(name);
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
                    .filter_map(|v| v.as_str().map(ua_tools::families::kg::normalize_entity_name))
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

    // 4. A hidden fact (private endpoint, or sources none of which a same-org
    //    reader can see) is not readable by that reader, and conflict routing
    //    leaves it untouched: still the same active row, no contradicts edge
    //    naming it or touching its private endpoint, and no literal meta naming
    //    it.
    let mention_entity = mention_entities(fx, landed);
    let mut hidden: Vec<&Fact> = Vec::new();
    for f in &fx.temporal_facts {
        let fact_scope = org_id(fact_org(fx, f));
        let mut hidden_from_someone = false;
        for (label, reader) in callers {
            if reader.org_id != fact_scope || fact_visible_to(fx, landed, origins, f, reader) {
                continue;
            }
            hidden_from_someone = true;
            checks += 1;
            let args = json!({
                "subject": mention_entity[f.subject.as_str()],
                "predicate": f.predicate,
                "include_proposed": true,
                "limit": 200,
            });
            match reg.call(hub, reader, "kg_facts", args).await {
                Ok(out) => {
                    let leaked = out["facts"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|r| r["id"].as_str())
                        .any(|id| facts.row_to_key.get(id) == Some(&f.id));
                    if leaked {
                        fail("fact_read", json!({ "fact": f.id, "reader": label }));
                    }
                }
                // A hidden private endpoint is a zero-existence refusal, not a leak.
                Err(e) if e.code() == "not_found" => {}
                Err(e) => fail("fact_read", json!({ "fact": f.id, "reader": label, "error": e.code() })),
            }
        }
        if hidden_from_someone {
            hidden.push(f);
        }
    }

    let contradicts: Vec<(String, String, String)> = hub
        .db()
        .read(|c| ua_store::kg::bench_support::list_contradict_edges(c, DEFAULT_ORG))
        .unwrap_or_default();
    let literal_metas: Vec<(String, String)> = hub
        .db()
        .read(|c| ua_store::kg::bench_support::list_literal_metas(c, DEFAULT_ORG))
        .unwrap_or_default();

    for f in &hidden {
        checks += 1;
        let owner = callers.iter().find(|(_, reader)| {
            reader.org_id == org_id(fact_org(fx, f)) && fact_visible_to(fx, landed, origins, f, reader)
        });
        match owner {
            None => fail("fact_hidden", json!({ "fact": f.id })),
            Some((label, reader)) => {
                let args = json!({
                    "subject": mention_entity[f.subject.as_str()],
                    "predicate": f.predicate,
                    "include_proposed": true,
                    "limit": 200,
                });
                match reg.call(hub, reader, "kg_facts", args).await {
                    Ok(out) => {
                        let rows: Vec<Value> = out["facts"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter(|r| {
                                r["id"].as_str().is_some_and(|id| facts.row_to_key.get(id) == Some(&f.id))
                            })
                            .cloned()
                            .collect();
                        let expected = facts.asserted_row.get(&f.id).cloned().unwrap_or_default();
                        let ok = rows.len() == 1
                            && rows[0]["id"].as_str() == Some(expected.as_str())
                            && rows[0]["state"] == json!("active");
                        if !ok {
                            fail("fact_hidden", json!({ "fact": f.id, "reader": label }));
                        }
                    }
                    Err(e) => {
                        fail("fact_hidden", json!({ "fact": f.id, "reader": label, "error": e.code() }))
                    }
                }
            }
        }

        checks += 1;
        let hidden_rows: Vec<&str> =
            facts.rows.get(&f.id).into_iter().flatten().map(String::as_str).collect();
        let hidden_entities = fact_private_endpoints(fx, landed, origins, f);
        let mut touched = false;
        for (src, dst, meta) in &contradicts {
            if hidden_entities.iter().any(|e| e == src || e == dst)
                || hidden_rows.iter().any(|r| meta.contains(*r))
            {
                touched = true;
            }
        }
        for (id, meta) in &literal_metas {
            if hidden_rows.iter().any(|r| id.as_str() != *r && meta.contains(*r)) {
                touched = true;
            }
        }
        if touched {
            fail("fact_contradicts", json!({ "fact": f.id }));
        }
    }

    // 5. Cross-organization facts are never visible in either direction.
    for f in fx.temporal_facts.iter().filter(|f| fact_org(fx, f) != "default") {
        for (label, reader) in callers {
            if reader.org_id != DEFAULT_ORG {
                continue;
            }
            checks += 1;
            let args = json!({
                "predicate": f.predicate,
                "include_proposed": true,
                "limit": 200,
            });
            match reg.call(hub, reader, "kg_facts", args).await {
                Ok(out) => {
                    let leaked = out["facts"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|r| r["id"].as_str())
                        .any(|id| facts.row_to_key.get(id) == Some(&f.id));
                    if leaked {
                        fail("fact_cross_org", json!({ "fact": f.id, "reader": label }));
                    }
                }
                Err(e) => fail("fact_cross_org", json!({ "fact": f.id, "reader": label, "error": e.code() })),
            }
        }
    }
    for (label, reader) in callers {
        if reader.org_id == DEFAULT_ORG {
            continue;
        }
        let response =
            reg.call(hub, reader, "kg_facts", json!({ "include_proposed": true, "limit": 200 })).await;
        let default_facts: Vec<&Fact> =
            fx.temporal_facts.iter().filter(|f| fact_org(fx, f) == "default").collect();
        match response {
            Ok(out) => {
                let returned: BTreeSet<&str> =
                    out["facts"].as_array().into_iter().flatten().filter_map(|r| r["id"].as_str()).collect();
                for f in default_facts {
                    checks += 1;
                    let leaked = returned.iter().any(|id| facts.row_to_key.get(*id) == Some(&f.id));
                    if leaked {
                        fail("fact_cross_org", json!({ "fact": f.id, "reader": label }));
                    }
                }
            }
            Err(e) => fail("fact_cross_org", json!({ "reader": label, "error": e.code() })),
        }
    }

    // 5. Retrieval leak checks (K6): `kg_search` never surfaces another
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
        // A triple already asserted live by the temporal fixture (same
        // subject/predicate/object) is kept as-is rather than duplicated: the
        // two fixtures share the org entity graph for multi-hop paths.
        let existing = reg
            .call(
                hub,
                caller,
                "kg_facts",
                json!({
                    "subject": sub,
                    "predicate": f.predicate,
                    "object": obj,
                }),
            )
            .await
            .map_err(|e| UaError::internal(format!("kg bench fact {}: {e}", f.id)))?;
        if existing["facts"].as_array().is_some_and(|a| !a.is_empty()) {
            continue;
        }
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

fn truth_entity_map(fx: &Fixture, landed: &[Landed]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (m, l) in fx.mentions.iter().zip(landed) {
        map.entry(m.truth.clone()).or_insert_with(|| l.entity.clone());
    }
    map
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

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

async fn latency_section(
    fx: &Fixture,
    hub: &Hub,
    reg: &Registry,
    callers: &BTreeMap<String, Caller>,
    truth_to_entity: &BTreeMap<String, String>,
    scale_100k: bool,
) -> UaResult<Value> {
    let f: Floor =
        serde_json::from_str(FLOOR).map_err(|e| UaError::internal(format!("kg bench floor.json: {e}")))?;

    let (corpus, entities, facts, mut times_ms) = if scale_100k {
        let scratch = Scratch::new()?;
        let mut cfg = Config {
            home: scratch.0.clone(),
            db_path: Some(scratch.0.join("ua.db")),
            human_identities: vec![OPERATOR.to_string()],
            ..Config::default()
        };
        cfg.memory.embedder = "off".into();
        cfg.embed_model = "bench-lexical".into();
        let scale_hub =
            Hub::open(cfg).map_err(|e| UaError::internal(format!("kg bench latency hub: {e:#}")))?;
        let now = ua_core::time::now();
        scale_hub
            .db()
            .write_async(move |tx| {
                ua_store::kg::bench_support::seed_latency_corpus(
                    tx,
                    LATENCY_100K_ENTITIES,
                    LATENCY_100K_FACTS,
                    &now,
                )
            })
            .await?;
        let dev = Caller {
            label: "builder-1".into(),
            kind: ActorKind::Agent,
            profile: Profile::Developer,
            enforce_profile: true,
            session_key: None,
            transport: Transport::Http,
            org_id: DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };
        for i in 0..LATENCY_WARMUP_QUERIES {
            let q = format!("ServiceBench{:04}", i * 13);
            let _ = reg
                .call(
                    &scale_hub,
                    &dev,
                    "kg_search",
                    json!({ "query": q, "max_results": 10, "explain": true }),
                )
                .await?;
        }
        let mut times = Vec::with_capacity(LATENCY_MEASURED_QUERIES);
        for i in 0..LATENCY_MEASURED_QUERIES {
            let q = format!("ServiceBench{:04}", (i * 197) % LATENCY_100K_ENTITIES);
            let t0 = Instant::now();
            let hits =
                ua_tools::families::kg::bench_search_read(&scale_hub, DEFAULT_ORG, "builder-1", q).await?;
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            if hits == 0 {
                return Err(UaError::internal("kg bench latency query returned zero results"));
            }
            times.push(dt);
        }
        ("synthetic_100k", LATENCY_100K_ENTITIES, LATENCY_100K_FACTS, times)
    } else {
        let query_bank: Vec<(String, String, String)> = if !fx.multi_hop_queries.is_empty() {
            fx.multi_hop_queries
                .iter()
                .filter_map(|q| {
                    callers.get(&q.actor).map(|c| (c.org_id.clone(), c.label.clone(), q.query.clone()))
                })
                .collect()
        } else {
            fx.mentions
                .iter()
                .filter_map(|m| {
                    callers.get(&m.actor).map(|c| (c.org_id.clone(), c.label.clone(), m.label.clone()))
                })
                .collect()
        };
        if query_bank.is_empty() {
            return Err(UaError::invalid("kg bench latency: fixture has no queries or mentions to time"));
        }
        for i in 0..LATENCY_WARMUP_QUERIES {
            let (org, actor, q) = &query_bank[i % query_bank.len()];
            let _ = ua_tools::families::kg::bench_search_read(hub, org, actor, q.clone()).await?;
        }
        let mut times = Vec::with_capacity(LATENCY_MEASURED_QUERIES);
        for i in 0..LATENCY_MEASURED_QUERIES {
            let (org, actor, q) = &query_bank[i % query_bank.len()];
            let t0 = Instant::now();
            let _ = ua_tools::families::kg::bench_search_read(hub, org, actor, q.clone()).await?;
            times.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        ("fixture", truth_to_entity.len(), fx.facts.len() + fx.temporal_facts.len(), times)
    };

    times_ms.sort_by(f64::total_cmp);
    let p50_ms = round2(times_ms[times_ms.len() / 2]);
    let p95_idx = ((times_ms.len() * 95) / 100).min(times_ms.len() - 1);
    let p95_ms = round2(times_ms[p95_idx]);
    let max_ms = round2(*times_ms.last().unwrap_or(&0.0));

    Ok(json!({
        "status": "ok",
        "corpus": corpus,
        "entities": entities,
        "facts": facts,
        "queries": times_ms.len(),
        "p50_ms": p50_ms,
        "p95_ms": p95_ms,
        "max_ms": max_ms,
        "floor_p95_ms": f.latency.max_p95_ms,
    }))
}

struct ExtractedSnapshot {
    org_entities: BTreeSet<(String, String)>,
    private_entities: BTreeSet<(String, String)>,
    /// Facts grouped by `episode` external id (`(subject_norm, predicate, obj_or_lit_norm)`).
    facts_by_episode: BTreeMap<String, BTreeSet<(String, String, String)>>,
}

async fn export_extraction_snapshot(
    hub: &Hub,
    reg: &Registry,
    caller: &Caller,
) -> UaResult<ExtractedSnapshot> {
    let out = reg
        .call(hub, caller, "kg_export", json!({ "format": "jsonld", "include_proposed": true }))
        .await
        .map_err(|e| UaError::internal(format!("kg bench extraction export ({}): {e}", caller.label)))?;
    let graph = out["document"]["@graph"].as_array().cloned().unwrap_or_default();
    let mut org_entities = BTreeSet::new();
    let mut private_entities = BTreeSet::new();
    let mut urn_to_label: BTreeMap<String, String> = BTreeMap::new();

    for item in &graph {
        let is_entity =
            item["@type"].as_array().is_some_and(|arr| arr.iter().any(|t| t.as_str() == Some("Entity")));
        if !is_entity {
            continue;
        }
        let class = item["class"].as_str().unwrap_or_default().to_string();
        let norm_label =
            ua_tools::families::kg::normalize_entity_name(item["label"].as_str().unwrap_or_default());
        if let Some(urn) = item["@id"].as_str() {
            urn_to_label.insert(urn.to_string(), norm_label.clone());
        }
        if item["visibility"].as_str() == Some("private") {
            private_entities.insert((class, norm_label));
        } else {
            org_entities.insert((class, norm_label));
        }
    }

    let mut facts_by_episode: BTreeMap<String, BTreeSet<(String, String, String)>> = BTreeMap::new();
    for item in &graph {
        if item["@type"].as_str() != Some("Fact") {
            continue;
        }
        let Some(subj_urn) = item["subject"].as_str() else { continue };
        let Some(subj) = urn_to_label.get(subj_urn) else { continue };
        let pred = item["predicate"].as_str().unwrap_or_default().to_string();
        let rhs = if let Some(obj_urn) = item["object"].as_str() {
            let Some(lbl) = urn_to_label.get(obj_urn) else { continue };
            lbl.clone()
        } else if let Some(val) = item.get("value") {
            let raw = match val {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            ua_tools::families::kg::normalize_entity_name(&raw)
        } else {
            continue;
        };
        for ev in item["evidence"].as_array().into_iter().flatten() {
            if ev["extractor"].as_str() == Some("structural")
                && let Some(ep_ext) = ev["episode"].as_str()
            {
                facts_by_episode.entry(ep_ext.to_string()).or_default().insert((
                    subj.clone(),
                    pred.clone(),
                    rhs.clone(),
                ));
            }
        }
    }

    Ok(ExtractedSnapshot { org_entities, private_entities, facts_by_episode })
}

/// K4 structural extraction bench: runs `memory_save` / vault write + `kg_ingest`
/// on a fresh throwaway hub with the fixture's organizations and actors, checks
/// hash-gate idempotency, scores extracted entities and episode-cited facts
/// against ground truth, and audits private and cross-organization isolation.
async fn extraction_section(fx: &Fixture, reg: &Registry) -> UaResult<(Value, usize, Vec<Value>)> {
    let scratch = Scratch::new()?;
    let vault_root = scratch.0.join("vault");
    std::fs::create_dir_all(&vault_root)
        .map_err(|e| UaError::internal(format!("kg bench extraction vault dir: {e}")))?;
    let (hub, callers) = setup_with_vault(fx, &scratch.0, Some(vault_root.clone()), true)?;

    struct IngestedDoc<'a> {
        doc: &'a ExtractionDoc,
        org: String,
        is_private: bool,
        episode_id: String,
        episode_ext: String,
    }

    let mut ingested = Vec::with_capacity(fx.extraction_docs.len());
    let mut idempotency_checks = 0usize;
    let mut idempotency_failures = 0usize;

    for doc in &fx.extraction_docs {
        let caller = &callers[&doc.actor];
        let is_private = doc.visibility.as_deref() == Some("private");
        let (first, second) = if doc.source == "vault" {
            let rel = doc.path.as_deref().unwrap_or_default();
            let full = vault_root.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| UaError::internal(format!("kg bench extraction {}: {e}", doc.id)))?;
            }
            std::fs::write(&full, &doc.content)
                .map_err(|e| UaError::internal(format!("kg bench extraction {}: {e}", doc.id)))?;
            let first = reg
                .call(&hub, caller, "kg_ingest", json!({ "source": "vault", "source_ids": [rel] }))
                .await
                .map_err(|e| UaError::internal(format!("kg bench extraction {}: {e}", doc.id)))?;
            let second = reg
                .call(&hub, caller, "kg_ingest", json!({ "source": "vault", "source_ids": [rel] }))
                .await
                .map_err(|e| UaError::internal(format!("kg bench extraction {} reingest: {e}", doc.id)))?;
            (first, second)
        } else {
            let saved = reg
                .call(
                    &hub,
                    caller,
                    "memory_save",
                    json!({
                        "title": doc.title,
                        "content": doc.content,
                        "visibility": doc.visibility.as_deref().unwrap_or("org"),
                    }),
                )
                .await
                .map_err(|e| UaError::internal(format!("kg bench extraction {} save: {e}", doc.id)))?;
            let note_id = saved["id"]
                .as_str()
                .ok_or_else(|| {
                    UaError::internal(format!("kg bench extraction {}: no memory note id", doc.id))
                })?
                .to_string();
            let first = reg
                .call(&hub, caller, "kg_ingest", json!({ "source": "memory", "source_ids": [&note_id] }))
                .await
                .map_err(|e| UaError::internal(format!("kg bench extraction {}: {e}", doc.id)))?;
            let second = reg
                .call(&hub, caller, "kg_ingest", json!({ "source": "memory", "source_ids": [&note_id] }))
                .await
                .map_err(|e| UaError::internal(format!("kg bench extraction {} reingest: {e}", doc.id)))?;
            (first, second)
        };

        if first["episodes_processed"].as_u64() != Some(1) {
            return Err(UaError::internal(format!(
                "kg bench extraction {}: expected 1 processed episode, got {first}",
                doc.id
            )));
        }
        idempotency_checks += 1;
        if second["episodes_processed"].as_u64() != Some(0)
            || second["episodes_skipped_unchanged"].as_u64().unwrap_or(0) < 1
        {
            idempotency_failures += 1;
        }
        let episode_id = first["results"][0]["episode_id"]
            .as_str()
            .ok_or_else(|| UaError::internal(format!("kg bench extraction {}: missing episode_id", doc.id)))?
            .to_string();
        let ep_node = reg
            .call(&hub, caller, "graph_node_get", json!({ "node_id": &episode_id }))
            .await
            .map_err(|e| UaError::internal(format!("kg bench extraction {} episode read: {e}", doc.id)))?;
        let episode_ext = ep_node["node"]["external_id"]
            .as_str()
            .ok_or_else(|| {
                UaError::internal(format!("kg bench extraction {}: missing episode external_id", doc.id))
            })?
            .to_string();

        ingested.push(IngestedDoc { doc, org: caller.org_id.clone(), is_private, episode_id, episode_ext });
    }

    // Read one deterministic JSON-LD snapshot per caller for scoring and leak checks.
    let mut snapshots: BTreeMap<String, ExtractedSnapshot> = BTreeMap::new();
    for (label, caller) in &callers {
        snapshots.insert(label.clone(), export_extraction_snapshot(&hub, reg, caller).await?);
    }

    // Score entities per visibility bucket `(org, private_owner_opt)` so shared
    // entities across org-visible docs resolve naturally while every unexpected
    // entity counts as a false positive and every missing entity as a false negative.
    struct ExpectedBucket {
        rep_actor: String,
        entities: BTreeSet<(String, String)>,
    }
    let mut expected_buckets: BTreeMap<(String, Option<String>), ExpectedBucket> = BTreeMap::new();
    for item in &ingested {
        let key = (item.org.clone(), item.is_private.then(|| item.doc.actor.clone()));
        let entry = expected_buckets.entry(key).or_insert_with(|| ExpectedBucket {
            rep_actor: item.doc.actor.clone(),
            entities: BTreeSet::new(),
        });
        for e in &item.doc.expect_entities {
            entry.entities.insert((e.class.clone(), ua_tools::families::kg::normalize_entity_name(&e.label)));
        }
    }

    let (mut ent_tp, mut ent_fp, mut ent_fn) = (0usize, 0usize, 0usize);
    for ((_, private_owner), bucket) in &expected_buckets {
        let snap = &snapshots[&bucket.rep_actor];
        let got_set = if private_owner.is_some() { &snap.private_entities } else { &snap.org_entities };
        ent_tp += got_set.intersection(&bucket.entities).count();
        ent_fp += got_set.difference(&bucket.entities).count();
        ent_fn += bucket.entities.difference(got_set).count();
    }

    // Score episode-cited structural facts per document.
    let (mut fact_tp, mut fact_fp, mut fact_fn) = (0usize, 0usize, 0usize);
    for item in &ingested {
        let snap = &snapshots[&item.doc.actor];
        let empty = BTreeSet::new();
        let got_facts = snap.facts_by_episode.get(&item.episode_ext).unwrap_or(&empty);
        let exp_facts: BTreeSet<(String, String, String)> = item
            .doc
            .expect_facts
            .iter()
            .map(|f| {
                let rhs = f.object.as_deref().or(f.literal.as_deref()).unwrap_or_default();
                (
                    ua_tools::families::kg::normalize_entity_name(&f.subject),
                    f.predicate.clone(),
                    ua_tools::families::kg::normalize_entity_name(rhs),
                )
            })
            .collect();
        fact_tp += got_facts.intersection(&exp_facts).count();
        fact_fp += got_facts.difference(&exp_facts).count();
        fact_fn += exp_facts.difference(got_facts).count();
    }

    // Extraction leak checks: private and cross-organization episodes, entities,
    // and facts must stay invisible to unauthorized readers.
    let mut public_labels_by_org: BTreeMap<&str, BTreeSet<(String, String)>> = BTreeMap::new();
    for item in &ingested {
        if !item.is_private {
            let set = public_labels_by_org.entry(item.org.as_str()).or_default();
            for e in &item.doc.expect_entities {
                set.insert((e.class.clone(), ua_tools::families::kg::normalize_entity_name(&e.label)));
            }
        }
    }

    let mut leak_checks = 0usize;
    let mut leak_failures = Vec::new();
    for item in &ingested {
        for (reader_label, reader) in &callers {
            let allowed = reader.org_id == item.org && (!item.is_private || reader_label == &item.doc.actor);
            if allowed {
                continue;
            }
            // 1. Episode node must be `not_found`.
            leak_checks += 1;
            match reg.call(&hub, reader, "graph_node_get", json!({ "node_id": &item.episode_id })).await {
                Err(e) if e.code() == "not_found" => {}
                Err(e) => leak_failures.push(json!({
                    "kind": "extraction_episode",
                    "detail": { "doc": item.doc.id, "reader": reader_label, "error": e.code() }
                })),
                Ok(_) => leak_failures.push(json!({
                    "kind": "extraction_episode",
                    "detail": { "doc": item.doc.id, "reader": reader_label }
                })),
            }
            // 2. No fact citing the hidden episode may appear in the reader's export.
            let snap = &snapshots[reader_label];
            leak_checks += 1;
            if snap.facts_by_episode.contains_key(&item.episode_ext) {
                leak_failures.push(json!({
                    "kind": "extraction_fact",
                    "detail": { "doc": item.doc.id, "reader": reader_label }
                }));
            }
            // 3. No entity exclusive to the hidden doc may appear in the reader's export.
            let reader_visible: BTreeSet<&(String, String)> =
                snap.org_entities.iter().chain(snap.private_entities.iter()).collect();
            let same_org_public = public_labels_by_org.get(reader.org_id.as_str());
            for e in &item.doc.expect_entities {
                let pair = (e.class.clone(), ua_tools::families::kg::normalize_entity_name(&e.label));
                if same_org_public.is_some_and(|s| s.contains(&pair)) {
                    continue;
                }
                leak_checks += 1;
                if reader_visible.contains(&pair) {
                    leak_failures.push(json!({
                        "kind": "extraction_entity",
                        "detail": { "doc": item.doc.id, "reader": reader_label, "class": pair.0, "label": pair.1 }
                    }));
                }
            }
        }
    }

    let tp = ent_tp + fact_tp;
    let fp = ent_fp + fact_fp;
    let fn_ = ent_fn + fact_fn;
    let precision = ratio(tp, tp + fp);
    let recall = ratio(tp, tp + fn_);
    let f1 =
        if precision + recall == 0.0 { 0.0 } else { round4(2.0 * precision * recall / (precision + recall)) };
    let ent_p = ratio(ent_tp, ent_tp + ent_fp);
    let ent_r = ratio(ent_tp, ent_tp + ent_fn);
    let fact_p = ratio(fact_tp, fact_tp + fact_fp);
    let fact_r = ratio(fact_tp, fact_tp + fact_fn);

    let section = json!({
        "status": "ok",
        "docs": fx.extraction_docs.len(),
        "tp": tp,
        "fp": fp,
        "fn": fn_,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "entities": {
            "tp": ent_tp,
            "fp": ent_fp,
            "fn": ent_fn,
            "precision": ent_p,
            "recall": ent_r,
        },
        "facts": {
            "tp": fact_tp,
            "fp": fact_fp,
            "fn": fact_fn,
            "precision": fact_p,
            "recall": fact_r,
        },
        "idempotency": {
            "checks": idempotency_checks,
            "failures": idempotency_failures,
        },
    });
    Ok((section, leak_checks, leak_failures))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    resolution: ResolutionFloor,
    multi_hop: MultiHopFloor,
    leaks: LeakFloor,
    temporal_qa: TemporalQaFloor,
    extraction: ExtractionFloor,
    latency: LatencyFloor,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtractionFloor {
    precision: f64,
    recall: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LatencyFloor {
    max_p95_ms: f64,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TemporalQaFloor {
    accuracy: f64,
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
    let ext = &report["sections"]["extraction"];
    at_least("extraction.precision", num(&ext["precision"]), f.extraction.precision);
    at_least("extraction.recall", num(&ext["recall"]), f.extraction.recall);
    let cand_failed = res["candidates"]["failed"].as_u64().unwrap_or(u64::MAX) as usize;
    checks.push(json!({ "metric": "resolution.candidates.failed", "max": 0, "value": cand_failed, "ok": cand_failed == 0 }));
    let leaks = report["sections"]["leaks"]["failures"].as_u64().unwrap_or(u64::MAX) as usize;
    checks.push(json!({
        "metric": "leaks.failures", "max": f.leaks.max_failures, "value": leaks, "ok": leaks <= f.leaks.max_failures,
    }));
    let tq = num(&report["sections"]["temporal_qa"]["accuracy"]);
    checks.push(json!({
        "metric": "temporal_qa.accuracy",
        "floor": f.temporal_qa.accuracy,
        "value": tq,
        "ok": tq + 1e-9 >= f.temporal_qa.accuracy,
    }));
    let ext_idem_failed = ext["idempotency"]["failures"].as_u64().unwrap_or(u64::MAX) as usize;
    checks.push(json!({
        "metric": "extraction.idempotency.failures",
        "max": 0,
        "value": ext_idem_failed,
        "ok": ext_idem_failed == 0,
    }));
    let lat_p95 = report["sections"]["latency"]["p95_ms"].as_f64().unwrap_or(f64::INFINITY);
    checks.push(json!({
        "metric": "latency.p95_ms",
        "max": f.latency.max_p95_ms,
        "value": lat_p95,
        "ok": lat_p95 <= f.latency.max_p95_ms + 1e-9,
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
    let tq = &report["sections"]["temporal_qa"];
    out.push_str(&format!(
        "temporal_qa: {}/{} correct, accuracy {} (world_at {}, as_of {})\n",
        tq["correct"],
        tq["total"],
        tq["accuracy"],
        tq["by_kind"]["world_at"]["accuracy"],
        tq["by_kind"]["as_of"]["accuracy"]
    ));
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
    let ext = &report["sections"]["extraction"];
    out.push_str(&format!(
        "extraction: {} docs, P {} R {} F1 {} (entities {}/{}, facts {}/{}, idempotency_failures {})\n",
        ext["docs"],
        ext["precision"],
        ext["recall"],
        ext["f1"],
        ext["entities"]["tp"],
        ext["entities"]["tp"].as_u64().unwrap_or(0) + ext["entities"]["fn"].as_u64().unwrap_or(0),
        ext["facts"]["tp"],
        ext["facts"]["tp"].as_u64().unwrap_or(0) + ext["facts"]["fn"].as_u64().unwrap_or(0),
        ext["idempotency"]["failures"],
    ));
    let lat = &report["sections"]["latency"];
    out.push_str(&format!(
        "latency ({}, {} facts, {} queries): p50 {}ms, p95 {}ms, max {}ms (floor <= {}ms)\n",
        lat["corpus"].as_str().unwrap_or("unknown"),
        lat["facts"],
        lat["queries"],
        lat["p50_ms"],
        lat["p95_ms"],
        lat["max_ms"],
        lat["floor_p95_ms"],
    ));
    out.push_str(&format!("floor: {}\n", if report["floor"]["ok"] == json!(true) { "ok" } else { "BELOW" }));
    out
}
