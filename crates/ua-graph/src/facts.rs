//! Bitemporal facts, literals, evidence and contradiction routing
//! (`docs/knowledge-graph.md`, "Facts", "Evidence", "Time and contradiction";
//! slice K3).
//!
//! # Model
//!
//! An entity-valued fact is a `graph_edges` row of kind `fact` carrying
//! `predicate_id`, `world_from`, `world_to` and `confidence`; its
//! `assertion_scope` carries the predicate id so the live-uniqueness index
//! separates different predicates between the same endpoints. A literal-valued
//! fact lives in `kg_literals` with the same columns. Evidence lives in
//! `graph_edge_sources`, one row per `(fact, episode, extractor)`.
//!
//! Record time is `valid_from`/`valid_to`; world time is
//! `world_from`/`world_to` and is independent of it. Both are RFC 3339 UTC
//! strings in the storage form, so lexical comparison is chronological.
//!
//! # State
//!
//! `kg_fact_assert` writes a fact `active` when the caller holds reviewer
//! authority (`curator = true`, checked in `ua-tools`: operator authority, or
//! an organization's owner/admin person session) or when its predicate has
//! `auto_accept` and the assertion is not model-extracted. Every other write
//! is `proposed` until `kg_fact_review` accepts it.
//!
//! A proposed fact is accepted by closing its record time and writing an
//! active successor row (same content, new id, live sources copied):
//! `graph_edges` rows are closed, never flipped, and the evidence guard does
//! not admit a new `UPDATE graph_edges`. Rejection closes the proposed row;
//! the event is `agent.kg.fact_invalidated` with `reason = "rejected"`.
//!
//! # Confidence
//!
//! With evidence sources, confidence is `1 - Π(1 - c_i)` over the live source
//! rows, capped at `0.99` when any source's extractor is `model`. A direct
//! assertion without sources carries the caller's confidence (default `1.0`).
//!
//! # Time and contradiction
//!
//! On an active assertion for a `cardinality = one` predicate, every live
//! active fact for the same subject and predicate with a different object and
//! an overlapping world interval is examined:
//!
//! - If the new fact's `world_from` is later than the old fact's (a `NULL`
//!   old start counts as earlier), the old fact is invalidated bitemporally:
//!   its record time closes at now, and a new row with
//!   `world_to = new.world_from`, `valid_from = now` replaces it, with its
//!   live sources copied so evidence stays attached. History stays readable
//!   with `as_of`. The event is `agent.kg.fact_invalidated`.
//! - Otherwise (same start, older start, or the new fact is still proposed)
//!   both facts stay. For entity-valued facts a proposed `contradicts` edge
//!   is written from the new object entity to the old object entity, with both
//!   fact ids and the predicate id in `meta_json`: fact rows are not nodes, so
//!   the edge relates the two object entities and records the facts it is
//!   about. For literal-valued facts there is no object node; the new row
//!   carries `{"contradicts_facts": [old ids]}` in `meta_json`, and a proposed
//!   new fact is surfaced by the proposed-fact review queue (K7).
//!
//! # Reads
//!
//! `read_facts` applies visibility before returning rows: both endpoints of
//! an entity fact (or the subject of a literal) must be visible, and each
//! source row is returned only when its episode node is visible. A fact that
//! has source rows and none visible is hidden from that reader; a fact with no
//! sources is visible when its endpoints are. `as_of` filters record time and
//! `world_at` filters world time.

use std::collections::BTreeSet;

use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Value, json};
use ua_core::{DEFAULT_ORG, UaError, UaResult};
use ua_store::WriteTx;
use ua_store::graph::{GraphRead, GraphRepo, VisibilityScope};
use ua_store::kg::{
    self, KgFactEdgeRow, KgLiteralRow, KgSourceRow, NewContradictsEdge, NewFactEdge, NewKgLiteral,
};
use ulid::Ulid;

use crate::entity;
use crate::ontology;
use crate::types::{AssertedByKind, PrincipalId, SourceKind, normalize_timestamp};

/// Ledger channel for a fact assertion.
pub const EVENT_FACT_ASSERTED: &str = "agent.kg.fact_asserted";
/// Ledger channel for an accepted proposed fact.
pub const EVENT_FACT_ACCEPTED: &str = "agent.kg.fact_accepted";
/// Ledger channel for an invalidated or rejected fact.
pub const EVENT_FACT_INVALIDATED: &str = "agent.kg.fact_invalidated";

/// Most bytes in an episode id.
pub const MAX_EPISODE_ID_BYTES: usize = 128;
/// Most bytes in one `span_json`.
pub const MAX_SPAN_BYTES: usize = 16_384;
/// Most facts one read returns.
pub const MAX_FACTS: usize = 200;
/// Most sources one assertion may carry.
pub const MAX_SOURCES: usize = 64;

/// Who writes a fact, and where the write comes from.
#[derive(Debug, Clone)]
pub struct FactWriter {
    pub principal: PrincipalId,
    pub kind: AssertedByKind,
    pub source_kind: SourceKind,
    pub source_ref: String,
}

/// One evidence source supplied to [`assert_fact`].
#[derive(Debug, Clone)]
pub struct SourceInput {
    pub episode_id: String,
    pub span: Option<Value>,
    pub extractor: String,
    pub extractor_version: String,
    pub confidence: f64,
}

/// One call to [`assert_fact`].
#[derive(Debug, Clone)]
pub struct AssertFactRequest {
    pub org_id: String,
    /// Entity node id or external id.
    pub subject: String,
    /// Published predicate name.
    pub predicate: String,
    /// Entity object id or external id (entity-valued predicates).
    pub object: Option<String>,
    /// Literal value (literal-valued predicates).
    pub value: Option<Value>,
    pub world_from: Option<String>,
    pub world_to: Option<String>,
    /// Historical record-time start (RFC 3339, `<= now`); accepted only when
    /// `writer.source_kind == SourceKind::Import` (`docs/graph.md`).
    pub valid_from: Option<String>,
    /// Confidence for a direct assertion without sources.
    pub confidence: Option<f64>,
    pub sources: Vec<SourceInput>,
    pub writer: FactWriter,
    pub scope: VisibilityScope,
    /// Caller holds reviewer authority (operator, or org owner/admin).
    pub curator: bool,
}

/// One call to [`review_fact`].
#[derive(Debug, Clone)]
pub struct ReviewFactRequest {
    pub org_id: String,
    pub fact_id: String,
    pub accept: bool,
    pub reason: Option<String>,
    pub actor: FactWriter,
    pub scope: VisibilityScope,
}

/// One evidence source as tool callers see it.
#[derive(Debug, Clone, Serialize)]
pub struct SourceView {
    pub id: String,
    pub episode_id: String,
    pub span: Value,
    pub extractor: String,
    pub extractor_version: String,
    pub confidence: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<String>,
}

/// A fact as tool callers see it.
#[derive(Debug, Clone, Serialize)]
pub struct FactView {
    pub id: String,
    /// `edge` for an entity-valued fact, `literal` for a literal-valued one.
    pub kind: String,
    pub subject_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    pub predicate: String,
    pub predicate_id: String,
    pub state: String,
    pub world_from: Option<String>,
    pub world_to: Option<String>,
    pub valid_from: String,
    pub valid_to: Option<String>,
    pub confidence: f64,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub sources: Vec<SourceView>,
}

/// The result of [`assert_fact`].
#[derive(Debug, Clone, Serialize)]
pub struct AssertOutcome {
    pub fact: FactView,
    /// Old fact ids invalidated by this assertion (their record time closed).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub invalidated: Vec<String>,
    /// How a non-invalidating cardinality-one conflict was routed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contradiction: Option<String>,
    /// The proposed `contradicts` edge written between the two object
    /// entities, when one was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contradiction_edge_id: Option<String>,
}

/// The result of [`review_fact`].
#[derive(Debug, Clone, Serialize)]
pub struct ReviewOutcome {
    /// `accepted` or `rejected`.
    pub decision: String,
    pub fact: FactView,
    /// The closed proposed row's id when acceptance wrote an active successor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted_from: Option<String>,
}

/// Filters for [`read_facts`].
#[derive(Debug, Clone)]
pub struct ReadFactsRequest {
    pub org_id: String,
    pub subject: Option<String>,
    pub predicate: Option<String>,
    pub object: Option<String>,
    pub value: Option<Value>,
    pub as_of: Option<String>,
    pub world_at: Option<String>,
    pub include_proposed: bool,
    pub scope: VisibilityScope,
    pub limit: Option<usize>,
}

fn check_writer(conn: &Connection, org_id: &str, w: &FactWriter) -> UaResult<()> {
    let sr = w.source_ref.trim();
    if sr.is_empty() || sr.len() > 256 || sr.chars().any(char::is_control) {
        return Err(UaError::invalid("source_ref must be 1-256 bytes without control characters"));
    }
    if w.kind == AssertedByKind::System {
        if !w.principal.is_system() || !matches!(w.source_kind, SourceKind::Mirror | SourceKind::Import) {
            return Err(UaError::invalid("system fact writes are mirrors or imports"));
        }
        return Ok(());
    }
    if org_id != DEFAULT_ORG
        && !ua_store::graph::holds_principal_id(conn, org_id, w.kind.as_str(), w.principal.as_str())?
    {
        return Err(UaError::denied(
            "principal_id_required",
            format!(
                "fact writes in organization {org_id:?} need the immutable id of a live agent, node or active \
                 member of that organization"
            ),
        ));
    }
    Ok(())
}

fn invalid_endpoint(message: impl Into<String>) -> UaError {
    UaError::invalid_code("invalid_endpoint_class", message)
}

fn parse_ts_field(raw: Option<&str>, field: &str) -> UaResult<Option<String>> {
    match raw {
        Some(v) => Ok(Some(normalize_timestamp(v, field)?)),
        None => Ok(None),
    }
}

fn valid_date(s: &str) -> bool {
    ua_core::time::parse_ts(s).is_some() || s.parse::<jiff::civil::Date>().is_ok()
}

fn valid_url(s: &str) -> bool {
    if s.is_empty() || s.len() > 2048 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some((scheme, rest)) = s.split_once("://") else { return false };
    !scheme.is_empty()
        && scheme.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        && !rest.is_empty()
}

pub(crate) fn validate_literal(datatype: &str, value: &Value) -> UaResult<()> {
    let ok = match datatype {
        "string" => value.is_string(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "decimal" => value.as_f64().is_some_and(f64::is_finite),
        "boolean" => value.is_boolean(),
        "date" => value.as_str().is_some_and(valid_date),
        "url" => value.as_str().is_some_and(valid_url),
        "json" => true,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(invalid_endpoint("the value's type does not match the predicate's range_datatype"))
    }
}

struct PreparedSource {
    episode_id: String,
    span_json: String,
    extractor: String,
    extractor_version: String,
    confidence: f64,
}

fn prepare_sources(inputs: &[SourceInput]) -> UaResult<(Vec<PreparedSource>, f64, bool)> {
    if inputs.len() > MAX_SOURCES {
        return Err(UaError::invalid(format!("at most {MAX_SOURCES} sources per assertion")));
    }
    let mut seen = BTreeSet::new();
    let mut prepared = Vec::with_capacity(inputs.len());
    let mut model = false;
    for s in inputs {
        let episode_id = s.episode_id.trim();
        if episode_id.is_empty()
            || episode_id.len() > MAX_EPISODE_ID_BYTES
            || episode_id.chars().any(char::is_control)
        {
            return Err(UaError::invalid(format!(
                "episode_id must be 1-{MAX_EPISODE_ID_BYTES} bytes without control characters"
            )));
        }
        let extractor = s.extractor.trim();
        if extractor.is_empty() || extractor.len() > 64 || extractor.chars().any(char::is_control) {
            return Err(UaError::invalid("extractor must be 1-64 bytes without control characters"));
        }
        let extractor_version = s.extractor_version.trim();
        if extractor_version.is_empty()
            || extractor_version.len() > 64
            || extractor_version.chars().any(char::is_control)
        {
            return Err(UaError::invalid("extractor_version must be 1-64 bytes without control characters"));
        }
        if !s.confidence.is_finite() || !(0.0..=1.0).contains(&s.confidence) {
            return Err(UaError::invalid("source confidence must be in [0, 1]"));
        }
        let span = match &s.span {
            Some(v) if !v.is_object() => return Err(UaError::invalid("span must be a JSON object")),
            Some(v) => v.clone(),
            None => json!({}),
        };
        let span_json = serde_json::to_string(&span)?;
        if span_json.len() > MAX_SPAN_BYTES {
            return Err(UaError::invalid(format!("span_json exceeds {MAX_SPAN_BYTES} bytes")));
        }
        if !seen.insert((episode_id.to_string(), extractor.to_string())) {
            return Err(UaError::conflict_code(
                "duplicate_source",
                format!("duplicate source for episode {episode_id:?} and extractor {extractor:?}"),
            ));
        }
        if extractor == "model" {
            model = true;
        }
        prepared.push(PreparedSource {
            episode_id: episode_id.to_string(),
            span_json,
            extractor: extractor.to_string(),
            extractor_version: extractor_version.to_string(),
            confidence: s.confidence,
        });
    }
    let product: f64 = prepared.iter().map(|s| 1.0 - s.confidence).product();
    let mut confidence = if prepared.is_empty() { 1.0 } else { 1.0 - product };
    if !prepared.is_empty() && model && confidence > 0.99 {
        confidence = 0.99;
    }
    Ok((prepared, confidence, model))
}

fn source_rows(
    org_id: &str,
    prepared: &[PreparedSource],
    edge_id: Option<&str>,
    literal_id: Option<&str>,
    at: &str,
) -> Vec<KgSourceRow> {
    prepared
        .iter()
        .map(|s| KgSourceRow {
            id: Ulid::generate().to_string(),
            org_id: org_id.to_string(),
            edge_id: edge_id.map(str::to_string),
            literal_id: literal_id.map(str::to_string),
            episode_id: s.episode_id.clone(),
            span_json: s.span_json.clone(),
            extractor: s.extractor.clone(),
            extractor_version: s.extractor_version.clone(),
            confidence: s.confidence,
            closed_at: None,
            created_at: at.to_string(),
        })
        .collect()
}

/// Whether the two world intervals overlap. A `NULL` start is open-ended in
/// the past and a `NULL` end is open-ended in the future.
fn overlap(a_from: Option<&str>, a_to: Option<&str>, b_from: Option<&str>, b_to: Option<&str>) -> bool {
    let a_starts_before_b_ends = match (a_from, b_to) {
        (Some(af), Some(bt)) => af < bt,
        _ => true,
    };
    let b_starts_before_a_ends = match (b_from, a_to) {
        (Some(bf), Some(at)) => bf < at,
        _ => true,
    };
    a_starts_before_b_ends && b_starts_before_a_ends
}

/// Whether `new_from` is strictly later than `old_from`; a `NULL` old start
/// counts as earlier than any known start.
fn strictly_later(new_from: Option<&str>, old_from: Option<&str>) -> bool {
    match (new_from, old_from) {
        (Some(n), Some(o)) => n > o,
        (Some(_), None) => true,
        _ => false,
    }
}

fn predicate_name(conn: &Connection, org_id: &str, predicate_id: &str) -> UaResult<String> {
    if let Some(name) = predicate_id.strip_prefix("core:") {
        return Ok(name.to_string());
    }
    for p in kg::list_predicates(conn, org_id)? {
        if p.id == predicate_id {
            return Ok(p.name);
        }
    }
    Ok(predicate_id.to_string())
}

fn resolve_predicate_filter(conn: &Connection, org_id: &str, raw: &str) -> UaResult<String> {
    let raw = raw.trim();
    if let Some(p) = ontology::CORE_PREDICATES.iter().find(|p| p.name == raw) {
        return Ok(format!("core:{}", p.name));
    }
    if let Some(name) = raw.strip_prefix("core:") {
        if ontology::CORE_PREDICATES.iter().any(|p| p.name == name) {
            return Ok(raw.to_string());
        }
        return Err(UaError::invalid_code("unknown_predicate", format!("no predicate named {raw:?}")));
    }
    if let Some(r) = kg::find_predicate(conn, org_id, raw)? {
        return Ok(r.id);
    }
    if let Some(r) = kg::list_predicates(conn, org_id)?.into_iter().find(|p| p.id == raw) {
        return Ok(r.id);
    }
    Err(UaError::invalid_code("unknown_predicate", format!("no predicate named {raw:?}")))
}

fn source_view(row: &KgSourceRow) -> SourceView {
    SourceView {
        id: row.id.clone(),
        episode_id: row.episode_id.clone(),
        span: serde_json::from_str(&row.span_json).unwrap_or_else(|_| json!({})),
        extractor: row.extractor.clone(),
        extractor_version: row.extractor_version.clone(),
        confidence: row.confidence,
        closed_at: row.closed_at.clone(),
    }
}

/// The visible sources of a fact at `as_of` (or live when `as_of` is `None`),
/// and whether the fact is hidden from the reader because it has relevant
/// sources and none of them are visible.
///
/// When at least one source is active at `as_of` (`closed_at IS NULL` for
/// current reads; `created_at <= as_of AND (closed_at IS NULL OR as_of < closed_at)`
/// for historical reads), only active sources count toward visibility so a
/// closed visible source never keeps a fact readable when only hidden live
/// sources remain (#3173). When all relevant sources are closed (e.g. a
/// person-asserted fact whose episode closed), visibility falls back to the
/// closed sources so closing a private episode never reveals a hidden fact.
fn fact_sources(
    conn: &Connection,
    org_id: &str,
    edge_id: Option<&str>,
    literal_id: Option<&str>,
    as_of: Option<&str>,
    scope: &VisibilityScope,
) -> UaResult<(Vec<SourceView>, bool)> {
    let rows = match (edge_id, literal_id) {
        (Some(e), _) => kg::sources_for_edge(conn, org_id, e)?,
        (None, Some(l)) => kg::sources_for_literal(conn, org_id, l)?,
        (None, None) => Vec::new(),
    };
    let relevant: Vec<&KgSourceRow> =
        rows.iter().filter(|r| as_of.is_none_or(|t| r.created_at.as_str() <= t)).collect();
    let active: Vec<&KgSourceRow> = relevant
        .iter()
        .copied()
        .filter(|r| match as_of {
            None => r.closed_at.is_none(),
            Some(t) => r.closed_at.as_deref().is_none_or(|c| t < c),
        })
        .collect();
    let pool = if !active.is_empty() { active } else { relevant };
    let total = pool.len();
    let mut visible = Vec::new();
    for row in pool {
        if kg::episode_visible(conn, org_id, &row.episode_id, scope)? {
            visible.push(source_view(row));
        }
    }
    let hidden = total > 0 && visible.is_empty();
    Ok((visible, hidden))
}

pub(crate) fn visible_edge_fact(
    conn: &Connection,
    org_id: &str,
    row: &KgFactEdgeRow,
    as_of: Option<&str>,
    scope: &VisibilityScope,
) -> UaResult<Option<FactView>> {
    let (view, hidden) = edge_view(conn, org_id, row, as_of, scope)?;
    Ok((!hidden).then_some(view))
}

pub(crate) fn visible_literal_fact(
    conn: &Connection,
    org_id: &str,
    row: &KgLiteralRow,
    as_of: Option<&str>,
    scope: &VisibilityScope,
) -> UaResult<Option<FactView>> {
    let (view, hidden) = literal_view(conn, org_id, row, as_of, scope)?;
    Ok((!hidden).then_some(view))
}

pub(crate) fn edge_view(
    conn: &Connection,
    org_id: &str,
    row: &KgFactEdgeRow,
    as_of: Option<&str>,
    scope: &VisibilityScope,
) -> UaResult<(FactView, bool)> {
    let (sources, hidden) = fact_sources(conn, org_id, Some(&row.id), None, as_of, scope)?;
    let predicate = predicate_name(conn, org_id, &row.predicate_id)?;
    let view = FactView {
        id: row.id.clone(),
        kind: "edge".to_string(),
        subject_id: row.src_id.clone(),
        object_id: Some(row.dst_id.clone()),
        value: None,
        predicate,
        predicate_id: row.predicate_id.clone(),
        state: row.state.clone(),
        world_from: row.world_from.clone(),
        world_to: row.world_to.clone(),
        valid_from: row.valid_from.clone(),
        valid_to: row.valid_to.clone(),
        confidence: row.confidence,
        asserted_by: row.asserted_by.clone(),
        asserted_by_kind: row.asserted_by_kind.clone(),
        sources,
    };
    Ok((view, hidden))
}

pub(crate) fn literal_view(
    conn: &Connection,
    org_id: &str,
    row: &KgLiteralRow,
    as_of: Option<&str>,
    scope: &VisibilityScope,
) -> UaResult<(FactView, bool)> {
    let (sources, hidden) = fact_sources(conn, org_id, None, Some(&row.id), as_of, scope)?;
    let predicate = predicate_name(conn, org_id, &row.predicate_id)?;
    let view = FactView {
        id: row.id.clone(),
        kind: "literal".to_string(),
        subject_id: row.node_id.clone(),
        object_id: None,
        value: Some(serde_json::from_str(&row.value_json).unwrap_or(Value::Null)),
        predicate,
        predicate_id: row.predicate_id.clone(),
        state: row.state.clone(),
        world_from: row.world_from.clone(),
        world_to: row.world_to.clone(),
        valid_from: row.valid_from.clone(),
        valid_to: row.valid_to.clone(),
        confidence: row.confidence,
        asserted_by: row.asserted_by.clone(),
        asserted_by_kind: row.asserted_by_kind.clone(),
        sources,
    };
    Ok((view, hidden))
}

/// Whether the caller's visibility scope may see the fact at all: both
/// endpoints must be visible (one node for a literal) and a fact with sources
/// must have at least one visible source, the same rule `edge_view`,
/// `literal_view` and `read_facts` apply. Conflict routing, duplicate detection
/// and review gating use this so hidden facts neither leak ids nor get
/// rewritten.
pub(crate) fn fact_visible(
    conn: &Connection,
    org_id: &str,
    edge: Option<&KgFactEdgeRow>,
    literal: Option<&KgLiteralRow>,
    scope: &VisibilityScope,
) -> UaResult<bool> {
    if let Some(row) = edge {
        if kg::visible_node_kind(conn, org_id, &row.src_id, scope)?.is_none()
            || kg::visible_node_kind(conn, org_id, &row.dst_id, scope)?.is_none()
        {
            return Ok(false);
        }
        let (_, hidden) = fact_sources(conn, org_id, Some(&row.id), None, None, scope)?;
        return Ok(!hidden);
    }
    if let Some(row) = literal {
        if kg::visible_node_kind(conn, org_id, &row.node_id, scope)?.is_none() {
            return Ok(false);
        }
        let (_, hidden) = fact_sources(conn, org_id, None, Some(&row.id), None, scope)?;
        return Ok(!hidden);
    }
    Ok(false)
}

fn originator<'a>(org_id: &str, w: &'a FactWriter) -> &'a str {
    if org_id == DEFAULT_ORG { w.principal.as_str() } else { "system" }
}

#[allow(clippy::too_many_arguments)]
fn assert_event_payload(
    org_id: &str,
    fact_id: &str,
    fact_kind: &str,
    subject_id: &str,
    object_id: Option<&str>,
    predicate: &str,
    state: &str,
    confidence: f64,
    source_count: usize,
    w: &FactWriter,
) -> Value {
    // ORG-EVENT-DEFAULT: another organization's events carry ids and counts
    // only, never vocabulary text, labels or confidence.
    if org_id == DEFAULT_ORG {
        json!({
            "org_id": org_id,
            "fact_id": fact_id,
            "fact_kind": fact_kind,
            "subject_id": subject_id,
            "object_id": object_id,
            "predicate": predicate,
            "state": state,
            "confidence": confidence,
            "source_count": source_count,
            "asserted_by": w.principal.as_str(),
            "asserted_by_kind": w.kind.as_str(),
        })
    } else {
        json!({
            "org_id": org_id,
            "fact_id": fact_id,
            "fact_kind": fact_kind,
            "subject_id": subject_id,
            "object_id": object_id,
            "state": state,
            "source_count": source_count,
        })
    }
}

fn invalidation_payload(
    org_id: &str,
    fact_id: &str,
    replacement_id: &str,
    new_fact_id: &str,
    fact_kind: &str,
    reason: &str,
    predicate: Option<&str>,
) -> Value {
    if org_id == DEFAULT_ORG {
        json!({
            "org_id": org_id,
            "fact_id": fact_id,
            "replacement_id": replacement_id,
            "new_fact_id": new_fact_id,
            "fact_kind": fact_kind,
            "reason": reason,
            "predicate": predicate,
        })
    } else {
        json!({
            "org_id": org_id,
            "fact_id": fact_id,
            "replacement_id": replacement_id,
            "new_fact_id": new_fact_id,
            "fact_kind": fact_kind,
        })
    }
}

fn review_event_payload(
    org_id: &str,
    fact_id: &str,
    fact_kind: &str,
    state: &str,
    previous_id: Option<&str>,
    predicate: Option<&str>,
    actor: &FactWriter,
) -> Value {
    if org_id == DEFAULT_ORG {
        json!({
            "org_id": org_id,
            "fact_id": fact_id,
            "fact_kind": fact_kind,
            "state": state,
            "previous_id": previous_id,
            "predicate": predicate,
            "reviewed_by": actor.principal.as_str(),
            "reviewed_by_kind": actor.kind.as_str(),
        })
    } else {
        json!({
            "org_id": org_id,
            "fact_id": fact_id,
            "fact_kind": fact_kind,
            "state": state,
            "previous_id": previous_id,
        })
    }
}

/// Whether the fact with `fact_id` (an edge or literal fact) is visible to
/// `scope`: both endpoints (or the literal's subject) must be visible, and a
/// fact with source rows must have at least one visible source. Unknown ids
/// are hidden. Used by adapters that must not leak ledger events about facts
/// the caller cannot read.
pub fn fact_visible_by_id(
    conn: &Connection,
    org_id: &str,
    fact_id: &str,
    scope: &VisibilityScope,
) -> UaResult<bool> {
    let fact_id = fact_id.trim();
    if fact_id.is_empty() {
        return Ok(false);
    }
    if let Some(edge) = kg::fetch_fact_edge(conn, org_id, fact_id)? {
        return fact_visible(conn, org_id, Some(&edge), None, scope);
    }
    if let Some(literal) = kg::fetch_literal(conn, org_id, fact_id)? {
        return fact_visible(conn, org_id, None, Some(&literal), scope);
    }
    Ok(false)
}

/// The fact with `fact_id` as `scope` sees it, when it is current (its record
/// interval is open) and visible under [`fact_visible_by_id`]'s rule.
pub fn visible_live_fact(
    conn: &Connection,
    org_id: &str,
    fact_id: &str,
    scope: &VisibilityScope,
) -> UaResult<Option<FactView>> {
    if let Some(edge) = kg::fetch_fact_edge(conn, org_id, fact_id)? {
        if edge.valid_to.is_some() || !fact_visible(conn, org_id, Some(&edge), None, scope)? {
            return Ok(None);
        }
        return Ok(Some(edge_view(conn, org_id, &edge, None, scope)?.0));
    }
    if let Some(literal) = kg::fetch_literal(conn, org_id, fact_id)? {
        if literal.valid_to.is_some() || !fact_visible(conn, org_id, None, Some(&literal), scope)? {
            return Ok(None);
        }
        return Ok(Some(literal_view(conn, org_id, &literal, None, scope)?.0));
    }
    Ok(None)
}

/// Assert a fact, its sources, and its invalidation or contradiction routes,
/// inside the caller's write transaction.
pub fn assert_fact(tx: &mut WriteTx<'_>, req: AssertFactRequest) -> UaResult<AssertOutcome> {
    assert_fact_with_model_threshold(tx, req, None)
}

/// Assert a fact with an optional K7 model-extraction `accept_threshold`.
///
/// Direct assertions (`model_accept_threshold = None`) keep K3's rule: a
/// model-extracted fact is never auto-accepted by `predicate.auto_accept`.
/// The K7 model-extraction pipeline passes `curator = false` and
/// `Some(effective_threshold)` so a model-extracted fact becomes `active`
/// only when its predicate explicitly opted into `auto_accept = true` AND
/// its confidence meets or exceeds `effective_threshold`.
pub fn assert_fact_with_model_threshold(
    tx: &mut WriteTx<'_>,
    req: AssertFactRequest,
    model_accept_threshold: Option<f64>,
) -> UaResult<AssertOutcome> {
    let org_id = req.org_id.as_str();
    tx.require_org_exists(org_id)?;
    check_writer(tx, org_id, &req.writer)?;

    // Resolve the subject inside this transaction with the caller's scope, so
    // a hidden or merged subject never accepts a fact.
    let subject = match kg::get_entity(tx, org_id, req.subject.trim(), &req.scope)? {
        Some(row) => entity::canonical(tx, org_id, row, &req.scope)?,
        None => {
            if kg::visible_node_kind(tx, org_id, req.subject.trim(), &req.scope)?.is_some() {
                return Err(invalid_endpoint(
                    "facts can only connect entity nodes; subject is not an entity",
                ));
            }
            return Err(UaError::not_found("subject entity not found"));
        }
    };

    let predicate = ontology::published_predicate(tx, org_id, req.predicate.trim())?;
    if !ontology::is_subclass_of(tx, org_id, &subject.class_id, &predicate.domain)? {
        return Err(invalid_endpoint(format!(
            "subject class {:?} is not a {:?} (predicate {:?} domain)",
            subject.class_id, predicate.domain, predicate.name
        )));
    }

    let object = if let Some(range_class) = &predicate.range_class {
        if req.value.is_some() {
            return Err(invalid_endpoint(format!(
                "predicate {:?} is entity-valued; give object, not value",
                predicate.name
            )));
        }
        let key = req.object.as_deref().ok_or_else(|| {
            invalid_endpoint(format!("predicate {:?} is entity-valued; give object", predicate.name))
        })?;
        let object = match kg::get_entity(tx, org_id, key.trim(), &req.scope)? {
            Some(row) => entity::canonical(tx, org_id, row, &req.scope)?,
            None => {
                if kg::visible_node_kind(tx, org_id, key.trim(), &req.scope)?.is_some() {
                    return Err(invalid_endpoint(
                        "facts can only connect entity nodes; object is not an entity",
                    ));
                }
                return Err(UaError::not_found("object entity not found"));
            }
        };
        if !ontology::is_subclass_of(tx, org_id, &object.class_id, range_class)? {
            return Err(invalid_endpoint(format!(
                "object class {:?} is not a {range_class:?} (predicate {:?} range)",
                object.class_id, predicate.name
            )));
        }
        if object.node.id == subject.node.id {
            return Err(invalid_endpoint("a fact cannot relate an entity to itself"));
        }
        Some(object)
    } else {
        if req.object.is_some() {
            return Err(invalid_endpoint(format!(
                "predicate {:?} is literal-valued; give value, not object",
                predicate.name
            )));
        }
        let value = req.value.as_ref().ok_or_else(|| {
            invalid_endpoint(format!("predicate {:?} is literal-valued; give value", predicate.name))
        })?;
        let datatype = predicate.range_datatype.as_deref().unwrap_or("string");
        validate_literal(datatype, value)?;
        None
    };

    let world_from = parse_ts_field(req.world_from.as_deref(), "world_from")?;
    let world_to = parse_ts_field(req.world_to.as_deref(), "world_to")?;
    if let (Some(f), Some(t)) = (&world_from, &world_to)
        && t < f
    {
        return Err(UaError::invalid("world_to must be >= world_from"));
    }

    let now = ua_core::time::now();
    let valid_from = match req.valid_from.as_deref() {
        Some(raw) => {
            if req.writer.source_kind != SourceKind::Import {
                return Err(UaError::invalid_code(
                    "valid_from_import_only",
                    "historical valid_from is only accepted on import writes",
                ));
            }
            let ts = normalize_timestamp(raw, "valid_from")?;
            if ts > now {
                return Err(UaError::invalid("valid_from must not be in the future"));
            }
            ts
        }
        None => now.clone(),
    };

    let (prepared, computed_confidence, model_extracted) = if req.sources.is_empty() {
        let conf = req.confidence.unwrap_or(1.0);
        if !conf.is_finite() || !(0.0..=1.0).contains(&conf) {
            return Err(UaError::invalid("confidence must be in [0, 1]"));
        }
        (Vec::new(), conf, false)
    } else {
        if req.confidence.is_some() {
            return Err(UaError::invalid("give either confidence or sources, not both"));
        }
        prepare_sources(&req.sources)?
    };

    let state = if req.curator
        || (predicate.auto_accept && !model_extracted)
        || (model_extracted
            && predicate.auto_accept
            && model_accept_threshold.is_some_and(|threshold| computed_confidence >= threshold))
    {
        "active"
    } else {
        "proposed"
    };

    let value_json = match &req.value {
        Some(v) => Some(serde_json::to_string(v)?),
        None => None,
    };

    // A live duplicate is refused rather than silently merged or duplicated.
    // The refusal never names a fact the caller cannot see.
    if let Some(object) = &object {
        if let Some(existing) =
            kg::find_live_fact_edge(tx, org_id, &subject.node.id, &object.node.id, &predicate.id)?
        {
            let message = if fact_visible(tx, org_id, Some(&existing), None, &req.scope)? {
                format!(
                    "a live fact with this subject, predicate and object already exists ({})",
                    existing.id
                )
            } else {
                "a live fact with this subject, predicate and object already exists".to_string()
            };
            return Err(UaError::conflict_code("duplicate_fact", message));
        }
    } else if let Some(vj) = &value_json
        && let Some(existing) = kg::find_live_literal(tx, org_id, &subject.node.id, &predicate.id, vj)?
    {
        let message = if fact_visible(tx, org_id, None, Some(&existing), &req.scope)? {
            format!("a live fact with this subject, predicate and value already exists ({})", existing.id)
        } else {
            "a live fact with this subject, predicate and value already exists".to_string()
        };
        return Err(UaError::conflict_code("duplicate_fact", message));
    }

    let fact_id = Ulid::generate().to_string();
    let fact_kind = if object.is_some() { "edge" } else { "literal" };
    let source_ref = req.writer.source_ref.trim().to_string();
    let asserted_by = req.writer.principal.as_str().to_string();
    let asserted_by_kind = req.writer.kind.as_str().to_string();
    let source_kind = req.writer.source_kind.as_str().to_string();

    if let Some(object) = &object {
        kg::insert_fact_edge(
            tx,
            &NewFactEdge {
                id: fact_id.clone(),
                org_id: org_id.to_string(),
                src_id: subject.node.id.clone(),
                dst_id: object.node.id.clone(),
                state: state.to_string(),
                predicate_id: predicate.id.clone(),
                world_from: world_from.clone(),
                world_to: world_to.clone(),
                valid_from: valid_from.clone(),
                valid_to: None,
                confidence: computed_confidence,
                asserted_by: asserted_by.clone(),
                asserted_by_kind: asserted_by_kind.clone(),
                source_kind: source_kind.clone(),
                source_ref: source_ref.clone(),
                meta_json: "{}".to_string(),
                asserted_at: now.clone(),
            },
        )?;
    } else {
        kg::insert_literal(
            tx,
            &NewKgLiteral {
                id: fact_id.clone(),
                org_id: org_id.to_string(),
                node_id: subject.node.id.clone(),
                predicate_id: predicate.id.clone(),
                value_json: value_json.clone().unwrap_or_else(|| "null".to_string()),
                world_from: world_from.clone(),
                world_to: world_to.clone(),
                valid_from: valid_from.clone(),
                valid_to: None,
                confidence: computed_confidence,
                state: state.to_string(),
                asserted_by: asserted_by.clone(),
                asserted_by_kind: asserted_by_kind.clone(),
                source_kind: source_kind.clone(),
                source_ref: source_ref.clone(),
                meta_json: "{}".to_string(),
                created_at: now.clone(),
            },
        )?;
    }

    let edge_id = (object.is_some()).then_some(fact_id.as_str());
    let literal_id = (object.is_none()).then_some(fact_id.as_str());
    for row in source_rows(org_id, &prepared, edge_id, literal_id, &now) {
        kg::insert_source(tx, &row)?;
    }

    let payload = assert_event_payload(
        org_id,
        &fact_id,
        fact_kind,
        &subject.node.id,
        object.as_ref().map(|o| o.node.id.as_str()),
        &predicate.name,
        state,
        computed_confidence,
        prepared.len(),
        &req.writer,
    );
    kg::record_kg_event(tx, org_id, EVENT_FACT_ASSERTED, payload, originator(org_id, &req.writer))?;

    let mut invalidated = Vec::new();
    let mut contradiction = None;
    let mut contradiction_edge_id = None;

    if predicate.cardinality == "one" {
        if let Some(object) = &object {
            let olds = kg::live_active_fact_edges(tx, org_id, &subject.node.id, &predicate.id)?;
            for old in olds {
                // Hidden facts (private endpoint, or sources none of which the
                // caller can see) neither leak into the response nor get
                // closed or linked by a caller who cannot read them.
                if !fact_visible(tx, org_id, Some(&old), None, &req.scope)? {
                    continue;
                }
                if old.dst_id == object.node.id {
                    continue;
                }
                if !overlap(
                    old.world_from.as_deref(),
                    old.world_to.as_deref(),
                    world_from.as_deref(),
                    world_to.as_deref(),
                ) {
                    continue;
                }
                if state == "active" && strictly_later(world_from.as_deref(), old.world_from.as_deref()) {
                    if tx.close_edge(org_id, &old.id, &now)?.is_some() {
                        let copy_id = Ulid::generate().to_string();
                        kg::insert_fact_edge(
                            tx,
                            &NewFactEdge {
                                id: copy_id.clone(),
                                org_id: org_id.to_string(),
                                src_id: old.src_id.clone(),
                                dst_id: old.dst_id.clone(),
                                state: old.state.clone(),
                                predicate_id: old.predicate_id.clone(),
                                world_from: old.world_from.clone(),
                                world_to: world_from.clone(),
                                valid_from: now.clone(),
                                valid_to: None,
                                confidence: old.confidence,
                                asserted_by: old.asserted_by.clone(),
                                asserted_by_kind: old.asserted_by_kind.clone(),
                                source_kind: old.source_kind.clone(),
                                source_ref: old.source_ref.clone(),
                                meta_json: old.meta_json.clone(),
                                asserted_at: old.asserted_at.clone(),
                            },
                        )?;
                        for s in kg::sources_for_edge(tx, org_id, &old.id)? {
                            if s.closed_at.is_none() {
                                kg::insert_source(
                                    tx,
                                    &KgSourceRow {
                                        id: Ulid::generate().to_string(),
                                        org_id: org_id.to_string(),
                                        edge_id: Some(copy_id.clone()),
                                        literal_id: None,
                                        episode_id: s.episode_id.clone(),
                                        span_json: s.span_json.clone(),
                                        extractor: s.extractor.clone(),
                                        extractor_version: s.extractor_version.clone(),
                                        confidence: s.confidence,
                                        closed_at: None,
                                        created_at: now.clone(),
                                    },
                                )?;
                            }
                        }
                        let msg = invalidation_payload(
                            org_id,
                            &old.id,
                            &copy_id,
                            &fact_id,
                            "edge",
                            "superseded_later_world_time",
                            Some(&predicate.name),
                        );
                        kg::record_kg_event(
                            tx,
                            org_id,
                            EVENT_FACT_INVALIDATED,
                            msg,
                            originator(org_id, &req.writer),
                        )?;
                        invalidated.push(old.id.clone());
                    }
                } else {
                    contradiction = Some("proposed_contradicts_edge".to_string());
                    let c_scope = format!("kg:{fact_id}:{}", old.id);
                    let edge_id = match kg::live_proposed_contradicts_edge(
                        tx,
                        org_id,
                        &object.node.id,
                        &old.dst_id,
                        &c_scope,
                    )? {
                        Some(id) => id,
                        None => {
                            let id = Ulid::generate().to_string();
                            let meta = json!({
                                "contradicts_facts": [&fact_id, &old.id],
                                "predicate_id": predicate.id,
                                "subject_id": subject.node.id,
                            })
                            .to_string();
                            kg::insert_contradicts_edge(
                                tx,
                                &NewContradictsEdge {
                                    id: id.clone(),
                                    org_id: org_id.to_string(),
                                    src_id: object.node.id.clone(),
                                    dst_id: old.dst_id.clone(),
                                    assertion_scope: c_scope,
                                    asserted_by: asserted_by.clone(),
                                    asserted_by_kind: asserted_by_kind.clone(),
                                    source_kind: source_kind.clone(),
                                    source_ref: source_ref.clone(),
                                    meta_json: meta,
                                    at: now.clone(),
                                },
                            )?;
                            id
                        }
                    };
                    if contradiction_edge_id.is_none() {
                        contradiction_edge_id = Some(edge_id);
                    }
                }
            }
        } else {
            let olds = kg::live_active_literals(tx, org_id, &subject.node.id, &predicate.id)?;
            let mut conflicting = Vec::new();
            for old in olds {
                // Same visibility fence as entity-valued facts above.
                if !fact_visible(tx, org_id, None, Some(&old), &req.scope)? {
                    continue;
                }
                if old.value_json == value_json.clone().unwrap_or_default() {
                    continue;
                }
                if !overlap(
                    old.world_from.as_deref(),
                    old.world_to.as_deref(),
                    world_from.as_deref(),
                    world_to.as_deref(),
                ) {
                    continue;
                }
                if state == "active" && strictly_later(world_from.as_deref(), old.world_from.as_deref()) {
                    if kg::close_literal(tx, org_id, &old.id, &now)? {
                        let copy_id = Ulid::generate().to_string();
                        kg::insert_literal(
                            tx,
                            &NewKgLiteral {
                                id: copy_id.clone(),
                                org_id: org_id.to_string(),
                                node_id: old.node_id.clone(),
                                predicate_id: old.predicate_id.clone(),
                                value_json: old.value_json.clone(),
                                world_from: old.world_from.clone(),
                                world_to: world_from.clone(),
                                valid_from: now.clone(),
                                valid_to: None,
                                confidence: old.confidence,
                                state: old.state.clone(),
                                asserted_by: old.asserted_by.clone(),
                                asserted_by_kind: old.asserted_by_kind.clone(),
                                source_kind: old.source_kind.clone(),
                                source_ref: old.source_ref.clone(),
                                meta_json: old.meta_json.clone(),
                                created_at: now.clone(),
                            },
                        )?;
                        for s in kg::sources_for_literal(tx, org_id, &old.id)? {
                            if s.closed_at.is_none() {
                                kg::insert_source(
                                    tx,
                                    &KgSourceRow {
                                        id: Ulid::generate().to_string(),
                                        org_id: org_id.to_string(),
                                        edge_id: None,
                                        literal_id: Some(copy_id.clone()),
                                        episode_id: s.episode_id.clone(),
                                        span_json: s.span_json.clone(),
                                        extractor: s.extractor.clone(),
                                        extractor_version: s.extractor_version.clone(),
                                        confidence: s.confidence,
                                        closed_at: None,
                                        created_at: now.clone(),
                                    },
                                )?;
                            }
                        }
                        let msg = invalidation_payload(
                            org_id,
                            &old.id,
                            &copy_id,
                            &fact_id,
                            "literal",
                            "superseded_later_world_time",
                            Some(&predicate.name),
                        );
                        kg::record_kg_event(
                            tx,
                            org_id,
                            EVENT_FACT_INVALIDATED,
                            msg,
                            originator(org_id, &req.writer),
                        )?;
                        invalidated.push(old.id.clone());
                    }
                } else {
                    conflicting.push(old.id.clone());
                }
            }
            if !conflicting.is_empty() {
                contradiction = Some("proposed_fact".to_string());
                let meta = json!({ "contradicts_facts": conflicting }).to_string();
                kg::set_literal_meta(tx, org_id, &fact_id, &meta, &now)?;
            }
        }
    }

    let (fact, _) = if object.is_some() {
        let row = kg::fetch_fact_edge(tx, org_id, &fact_id)?
            .ok_or_else(|| UaError::internal("the fact vanished after insert"))?;
        edge_view(tx, org_id, &row, None, &req.scope)?
    } else {
        let row = kg::fetch_literal(tx, org_id, &fact_id)?
            .ok_or_else(|| UaError::internal("the fact vanished after insert"))?;
        literal_view(tx, org_id, &row, None, &req.scope)?
    };

    Ok(AssertOutcome { fact, invalidated, contradiction, contradiction_edge_id })
}

/// Accept or reject a proposed fact. The caller has already checked reviewer
/// authority in `ua-tools`; a reviewer still cannot review a fact they
/// asserted.
pub fn review_fact(tx: &mut WriteTx<'_>, req: ReviewFactRequest) -> UaResult<ReviewOutcome> {
    let org_id = req.org_id.as_str();
    tx.require_org_exists(org_id)?;
    check_writer(tx, org_id, &req.actor)?;
    let fact_id = req.fact_id.trim();
    let now = ua_core::time::now();

    if let Some(old) = kg::fetch_fact_edge(tx, org_id, fact_id)? {
        if !fact_visible(tx, org_id, Some(&old), None, &req.scope)? {
            return Err(UaError::not_found("fact not found"));
        }
        if old.valid_to.is_some() {
            return Err(UaError::conflict_code("fact_not_open", "this fact is already closed"));
        }
        if old.state != "proposed" {
            return Err(UaError::conflict_code("not_proposed", "only a proposed fact can be reviewed"));
        }
        if old.asserted_by == req.actor.principal.as_str() {
            return Err(UaError::denied(
                "self_review_forbidden",
                "a reviewer cannot review a fact they asserted",
            ));
        }
        if req.accept {
            tx.close_edge(org_id, &old.id, &now)?
                .ok_or_else(|| UaError::internal("the proposed fact could not be closed"))?;
            let new_id = Ulid::generate().to_string();
            kg::insert_fact_edge(
                tx,
                &NewFactEdge {
                    id: new_id.clone(),
                    org_id: org_id.to_string(),
                    src_id: old.src_id.clone(),
                    dst_id: old.dst_id.clone(),
                    state: "active".to_string(),
                    predicate_id: old.predicate_id.clone(),
                    world_from: old.world_from.clone(),
                    world_to: old.world_to.clone(),
                    valid_from: now.clone(),
                    valid_to: None,
                    confidence: old.confidence,
                    asserted_by: old.asserted_by.clone(),
                    asserted_by_kind: old.asserted_by_kind.clone(),
                    source_kind: old.source_kind.clone(),
                    source_ref: old.source_ref.clone(),
                    meta_json: old.meta_json.clone(),
                    asserted_at: old.asserted_at.clone(),
                },
            )?;
            for s in kg::sources_for_edge(tx, org_id, &old.id)? {
                if s.closed_at.is_none() {
                    kg::insert_source(
                        tx,
                        &KgSourceRow {
                            id: Ulid::generate().to_string(),
                            org_id: org_id.to_string(),
                            edge_id: Some(new_id.clone()),
                            literal_id: None,
                            episode_id: s.episode_id.clone(),
                            span_json: s.span_json.clone(),
                            extractor: s.extractor.clone(),
                            extractor_version: s.extractor_version.clone(),
                            confidence: s.confidence,
                            closed_at: None,
                            created_at: now.clone(),
                        },
                    )?;
                }
            }
            let payload = review_event_payload(
                org_id,
                &new_id,
                "edge",
                "active",
                Some(&old.id),
                Some(&predicate_name(tx, org_id, &old.predicate_id)?),
                &req.actor,
            );
            kg::record_kg_event(tx, org_id, EVENT_FACT_ACCEPTED, payload, originator(org_id, &req.actor))?;
            let updated = kg::fetch_fact_edge(tx, org_id, &new_id)?
                .ok_or_else(|| UaError::internal("the accepted fact vanished"))?;
            let (fact, _) = edge_view(tx, org_id, &updated, None, &req.scope)?;
            return Ok(ReviewOutcome { decision: "accepted".to_string(), fact, accepted_from: Some(old.id) });
        }
        tx.close_edge(org_id, &old.id, &now)?
            .ok_or_else(|| UaError::internal("the proposed fact could not be closed"))?;
        let payload = review_event_payload(
            org_id,
            &old.id,
            "edge",
            "proposed",
            None,
            Some(&predicate_name(tx, org_id, &old.predicate_id)?),
            &req.actor,
        );
        kg::record_kg_event(tx, org_id, EVENT_FACT_INVALIDATED, payload, originator(org_id, &req.actor))?;
        let closed = kg::fetch_fact_edge(tx, org_id, &old.id)?.unwrap_or(old);
        let (fact, _) = edge_view(tx, org_id, &closed, None, &req.scope)?;
        return Ok(ReviewOutcome { decision: "rejected".to_string(), fact, accepted_from: None });
    }

    if let Some(old) = kg::fetch_literal(tx, org_id, fact_id)? {
        if !fact_visible(tx, org_id, None, Some(&old), &req.scope)? {
            return Err(UaError::not_found("fact not found"));
        }
        if old.valid_to.is_some() {
            return Err(UaError::conflict_code("fact_not_open", "this fact is already closed"));
        }
        if old.state != "proposed" {
            return Err(UaError::conflict_code("not_proposed", "only a proposed fact can be reviewed"));
        }
        if old.asserted_by == req.actor.principal.as_str() {
            return Err(UaError::denied(
                "self_review_forbidden",
                "a reviewer cannot review a fact they asserted",
            ));
        }
        if req.accept {
            if !kg::close_literal(tx, org_id, &old.id, &now)? {
                return Err(UaError::internal("the proposed fact could not be closed"));
            }
            let new_id = Ulid::generate().to_string();
            kg::insert_literal(
                tx,
                &NewKgLiteral {
                    id: new_id.clone(),
                    org_id: org_id.to_string(),
                    node_id: old.node_id.clone(),
                    predicate_id: old.predicate_id.clone(),
                    value_json: old.value_json.clone(),
                    world_from: old.world_from.clone(),
                    world_to: old.world_to.clone(),
                    valid_from: now.clone(),
                    valid_to: None,
                    confidence: old.confidence,
                    state: "active".to_string(),
                    asserted_by: old.asserted_by.clone(),
                    asserted_by_kind: old.asserted_by_kind.clone(),
                    source_kind: old.source_kind.clone(),
                    source_ref: old.source_ref.clone(),
                    meta_json: old.meta_json.clone(),
                    created_at: now.clone(),
                },
            )?;
            for s in kg::sources_for_literal(tx, org_id, &old.id)? {
                if s.closed_at.is_none() {
                    kg::insert_source(
                        tx,
                        &KgSourceRow {
                            id: Ulid::generate().to_string(),
                            org_id: org_id.to_string(),
                            edge_id: None,
                            literal_id: Some(new_id.clone()),
                            episode_id: s.episode_id.clone(),
                            span_json: s.span_json.clone(),
                            extractor: s.extractor.clone(),
                            extractor_version: s.extractor_version.clone(),
                            confidence: s.confidence,
                            closed_at: None,
                            created_at: now.clone(),
                        },
                    )?;
                }
            }
            let payload = review_event_payload(
                org_id,
                &new_id,
                "literal",
                "active",
                Some(&old.id),
                Some(&predicate_name(tx, org_id, &old.predicate_id)?),
                &req.actor,
            );
            kg::record_kg_event(tx, org_id, EVENT_FACT_ACCEPTED, payload, originator(org_id, &req.actor))?;
            let updated = kg::fetch_literal(tx, org_id, &new_id)?
                .ok_or_else(|| UaError::internal("the accepted fact vanished"))?;
            let (fact, _) = literal_view(tx, org_id, &updated, None, &req.scope)?;
            return Ok(ReviewOutcome { decision: "accepted".to_string(), fact, accepted_from: Some(old.id) });
        }
        if !kg::close_literal(tx, org_id, &old.id, &now)? {
            return Err(UaError::internal("the proposed fact could not be closed"));
        }
        let payload = review_event_payload(
            org_id,
            &old.id,
            "literal",
            "proposed",
            None,
            Some(&predicate_name(tx, org_id, &old.predicate_id)?),
            &req.actor,
        );
        kg::record_kg_event(tx, org_id, EVENT_FACT_INVALIDATED, payload, originator(org_id, &req.actor))?;
        let closed = kg::fetch_literal(tx, org_id, &old.id)?.unwrap_or(old);
        let (fact, _) = literal_view(tx, org_id, &closed, None, &req.scope)?;
        return Ok(ReviewOutcome { decision: "rejected".to_string(), fact, accepted_from: None });
    }

    Err(UaError::not_found("fact not found"))
}

/// Close the live source rows of `episode_id` in `org_id`. A fact whose last
/// live source closes is closed with it unless a person asserted it directly.
/// Returns the number of source rows closed. Intended for episode replacement
/// (K4).
pub fn close_episode_sources(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    episode_id: &str,
    at: &str,
) -> UaResult<usize> {
    tx.require_org_exists(org_id)?;
    let episode_id = episode_id.trim();
    if episode_id.is_empty()
        || episode_id.len() > MAX_EPISODE_ID_BYTES
        || episode_id.chars().any(char::is_control)
    {
        return Err(UaError::invalid(format!(
            "episode_id must be 1-{MAX_EPISODE_ID_BYTES} bytes without control characters"
        )));
    }
    let at = normalize_timestamp(at, "at")?;
    let closed = kg::close_episode_sources(tx, org_id, episode_id, &at)?;
    let closed_count = closed.len();
    let mut edges = BTreeSet::new();
    let mut literals = BTreeSet::new();
    for row in &closed {
        if let Some(edge_id) = &row.edge_id {
            edges.insert(edge_id.clone());
        }
        if let Some(literal_id) = &row.literal_id {
            literals.insert(literal_id.clone());
        }
    }
    for edge_id in edges {
        let Some(old) = kg::fetch_fact_edge(tx, org_id, &edge_id)? else { continue };
        if old.valid_to.is_some() {
            continue;
        }
        let live = kg::sources_for_edge(tx, org_id, &edge_id)?.into_iter().any(|s| s.closed_at.is_none());
        if live || old.asserted_by_kind == "person" {
            continue;
        }
        if tx.close_edge(org_id, &edge_id, &at)?.is_some() {
            let payload = invalidation_payload(
                org_id,
                &edge_id,
                "",
                "",
                "edge",
                "sources_closed",
                Some(&predicate_name(tx, org_id, &old.predicate_id)?),
            );
            kg::record_kg_event(tx, org_id, EVENT_FACT_INVALIDATED, payload, "system")?;
        }
    }
    for literal_id in literals {
        let Some(old) = kg::fetch_literal(tx, org_id, &literal_id)? else { continue };
        if old.valid_to.is_some() {
            continue;
        }
        let live =
            kg::sources_for_literal(tx, org_id, &literal_id)?.into_iter().any(|s| s.closed_at.is_none());
        if live || old.asserted_by_kind == "person" {
            continue;
        }
        if kg::close_literal(tx, org_id, &literal_id, &at)? {
            let payload = invalidation_payload(
                org_id,
                &literal_id,
                "",
                "",
                "literal",
                "sources_closed",
                Some(&predicate_name(tx, org_id, &old.predicate_id)?),
            );
            kg::record_kg_event(tx, org_id, EVENT_FACT_INVALIDATED, payload, "system")?;
        }
    }
    Ok(closed_count)
}

/// Outcome of [`assert_or_attach_episode_fact`] (K4 ingestion).
#[derive(Debug, Clone)]
pub enum EpisodeFactWrite {
    /// A new fact row was inserted and its episode sources attached.
    Asserted(Box<AssertOutcome>),
    /// An identical live fact already existed; the new episode's source row(s)
    /// were attached idempotently without creating a duplicate fact.
    Attached { fact_id: String, kind: &'static str, source_added: bool },
    /// An identical live fact already existed, but it is hidden from the caller's
    /// visibility scope; never attach the new episode to it or expose its metadata.
    SkippedHidden,
}

/// Assert a fact extracted from an episode, or — if an identical live
/// `(subject, predicate, object|value)` fact already exists in `org_id` —
/// attach the episode's source row(s) idempotently to that live fact so
/// episode replacement preserves unchanged facts without churn.
pub fn assert_or_attach_episode_fact(
    tx: &mut WriteTx<'_>,
    req: AssertFactRequest,
) -> UaResult<EpisodeFactWrite> {
    let org_id = req.org_id.as_str();
    tx.require_org_exists(org_id)?;
    check_writer(tx, org_id, &req.writer)?;

    let subject = match kg::get_entity(tx, org_id, req.subject.trim(), &req.scope)? {
        Some(row) => entity::canonical(tx, org_id, row, &req.scope)?,
        None => {
            if kg::visible_node_kind(tx, org_id, req.subject.trim(), &req.scope)?.is_some() {
                return Err(invalid_endpoint(
                    "facts can only connect entity nodes; subject is not an entity",
                ));
            }
            return Err(UaError::not_found("subject entity not found"));
        }
    };
    let predicate = ontology::published_predicate(tx, org_id, req.predicate.trim())?;
    if !ontology::is_subclass_of(tx, org_id, &subject.class_id, &predicate.domain)? {
        return Err(invalid_endpoint(format!(
            "subject class {:?} is not a {:?} (predicate {:?} domain)",
            subject.class_id, predicate.domain, predicate.name
        )));
    }

    if let Some(range_class) = &predicate.range_class {
        let Some(key) = req.object.as_deref() else {
            return Err(invalid_endpoint(format!(
                "predicate {:?} is entity-valued; give object",
                predicate.name
            )));
        };
        if req.value.is_some() {
            return Err(invalid_endpoint(format!(
                "predicate {:?} is entity-valued; give object, not value",
                predicate.name
            )));
        }
        let object = match kg::get_entity(tx, org_id, key.trim(), &req.scope)? {
            Some(row) => entity::canonical(tx, org_id, row, &req.scope)?,
            None => {
                if kg::visible_node_kind(tx, org_id, key.trim(), &req.scope)?.is_some() {
                    return Err(invalid_endpoint(
                        "facts can only connect entity nodes; object is not an entity",
                    ));
                }
                return Err(UaError::not_found("object entity not found"));
            }
        };
        if !ontology::is_subclass_of(tx, org_id, &object.class_id, range_class)? {
            return Err(invalid_endpoint(format!(
                "object class {:?} is not a {range_class:?} (predicate {:?} range)",
                object.class_id, predicate.name
            )));
        }
        if object.node.id == subject.node.id {
            return Err(invalid_endpoint("a fact cannot relate an entity to itself"));
        }
        if let Some(existing) = kg::find_visible_live_fact_edge(
            tx,
            org_id,
            &subject.node.id,
            &object.node.id,
            &predicate.id,
            &req.scope,
        )? {
            let (prepared, _, _) = prepare_sources(&req.sources)?;
            let now = ua_core::time::now();
            let mut added = false;
            for row in source_rows(org_id, &prepared, Some(&existing.id), None, &now) {
                if kg::insert_source_if_absent(tx, &row)? {
                    added = true;
                }
            }
            return Ok(EpisodeFactWrite::Attached {
                fact_id: existing.id,
                kind: "edge",
                source_added: added,
            });
        }
        if kg::find_live_fact_edge(tx, org_id, &subject.node.id, &object.node.id, &predicate.id)?.is_some() {
            return Ok(EpisodeFactWrite::SkippedHidden);
        }
    } else if let Some(val) = &req.value {
        if req.object.is_some() {
            return Err(invalid_endpoint(format!(
                "predicate {:?} is literal-valued; give value, not object",
                predicate.name
            )));
        }
        let datatype = predicate.range_datatype.as_deref().unwrap_or("string");
        validate_literal(datatype, val)?;
        let vj = serde_json::to_string(val)?;
        if let Some(existing) =
            kg::find_visible_live_literal(tx, org_id, &subject.node.id, &predicate.id, &vj, &req.scope)?
        {
            let (prepared, _, _) = prepare_sources(&req.sources)?;
            let now = ua_core::time::now();
            let mut added = false;
            for row in source_rows(org_id, &prepared, None, Some(&existing.id), &now) {
                if kg::insert_source_if_absent(tx, &row)? {
                    added = true;
                }
            }
            return Ok(EpisodeFactWrite::Attached {
                fact_id: existing.id,
                kind: "literal",
                source_added: added,
            });
        }
        if kg::find_live_literal(tx, org_id, &subject.node.id, &predicate.id, &vj)?.is_some() {
            return Ok(EpisodeFactWrite::SkippedHidden);
        }
    }

    assert_fact(tx, req).map(|out| EpisodeFactWrite::Asserted(Box::new(out)))
}

/// Read the visible facts matching `req`, with per-link filtering and
/// evidence-follows-source applied before returning rows.
pub fn read_facts(conn: &Connection, req: ReadFactsRequest) -> UaResult<Vec<FactView>> {
    let org_id = req.org_id.as_str();
    let subject_id = match req.subject.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let row = kg::get_entity(conn, org_id, raw, &req.scope)?
                .ok_or_else(|| UaError::not_found("subject entity not found"))?;
            let row = entity::canonical(conn, org_id, row, &req.scope)?;
            Some(row.node.id)
        }
        None => None,
    };
    let object_id = match req.object.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let row = kg::get_entity(conn, org_id, raw, &req.scope)?
                .ok_or_else(|| UaError::not_found("object entity not found"))?;
            let row = entity::canonical(conn, org_id, row, &req.scope)?;
            Some(row.node.id)
        }
        None => None,
    };
    let predicate_id = match req.predicate.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(resolve_predicate_filter(conn, org_id, raw)?),
        None => None,
    };
    let as_of = parse_ts_field(req.as_of.as_deref(), "as_of")?;
    let world_at = parse_ts_field(req.world_at.as_deref(), "world_at")?;
    let limit = req.limit.unwrap_or(100).clamp(1, MAX_FACTS);
    let value_json = match &req.value {
        Some(v) => Some(serde_json::to_string(v)?),
        None => None,
    };

    let mut out = Vec::new();
    if value_json.is_none() {
        let edges = kg::list_fact_edges(
            conn,
            org_id,
            subject_id.as_deref(),
            predicate_id.as_deref(),
            object_id.as_deref(),
            as_of.as_deref(),
            world_at.as_deref(),
            req.include_proposed,
            &req.scope,
            limit,
        )?;
        for e in &edges {
            let (view, hidden) = edge_view(conn, org_id, e, as_of.as_deref(), &req.scope)?;
            if !hidden {
                out.push(view);
            }
        }
    }
    if object_id.is_none() {
        let literals = kg::list_literals(
            conn,
            org_id,
            subject_id.as_deref(),
            predicate_id.as_deref(),
            value_json.as_deref(),
            as_of.as_deref(),
            world_at.as_deref(),
            req.include_proposed,
            &req.scope,
            limit,
        )?;
        for l in &literals {
            let (view, hidden) = literal_view(conn, org_id, l, as_of.as_deref(), &req.scope)?;
            if !hidden {
                out.push(view);
            }
        }
    }
    out.sort_by(|a, b| (a.valid_from.as_str(), a.id.as_str()).cmp(&(b.valid_from.as_str(), b.id.as_str())));
    out.truncate(limit);
    Ok(out)
}
