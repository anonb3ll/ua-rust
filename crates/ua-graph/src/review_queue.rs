//! Visibility-filtered review queue for proposed knowledge-graph facts,
//! proposed `same_as` entity merges, and proposed `contradicts` edges
//! (`docs/knowledge-graph.md`, slice K7, task #3149).

use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Value, json};
use ua_core::UaResult;
use ua_store::graph::VisibilityScope;
use ua_store::kg::{self, KgProposedEdgeRow};

use crate::facts::{self, FactView};

/// Default per-section limit for [`read_review_queue`].
pub const DEFAULT_REVIEW_QUEUE_LIMIT: usize = 50;
/// Maximum per-section limit for [`read_review_queue`].
pub const MAX_REVIEW_QUEUE_LIMIT: usize = 200;

/// Filters for [`read_review_queue`].
#[derive(Debug, Clone)]
pub struct ReviewQueueRequest {
    pub org_id: String,
    pub include_facts: bool,
    pub include_merges: bool,
    pub include_contradictions: bool,
    pub scope: VisibilityScope,
    pub limit: Option<usize>,
}

/// One proposed `same_as` merge awaiting review.
#[derive(Debug, Clone, Serialize)]
pub struct ProposedMergeView {
    pub edge_id: String,
    pub src_id: String,
    pub src_external_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_label: Option<String>,
    pub dst_id: String,
    pub dst_external_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_label: Option<String>,
    pub valid_from: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub details: Value,
}

/// One proposed `contradicts` edge awaiting review.
#[derive(Debug, Clone, Serialize)]
pub struct ProposedContradictionView {
    pub edge_id: String,
    pub src_id: String,
    pub src_external_id: String,
    pub dst_id: String,
    pub dst_external_id: String,
    pub valid_from: String,
    pub asserted_by: String,
    pub asserted_by_kind: String,
    pub details: Value,
}

/// Review-queue snapshot for one caller in one organization.
#[derive(Debug, Clone, Serialize)]
pub struct ReviewQueueView {
    pub proposed_facts: Vec<FactView>,
    pub proposed_merges: Vec<ProposedMergeView>,
    pub proposed_contradictions: Vec<ProposedContradictionView>,
}

fn entity_label(conn: &Connection, org_id: &str, node_id: &str) -> UaResult<Option<String>> {
    let aliases = kg::live_aliases(conn, org_id, node_id)?;
    Ok(aliases.into_iter().find(|a| a.kind == "label").map(|a| a.alias))
}

fn proposed_merge_view(
    conn: &Connection,
    org_id: &str,
    row: KgProposedEdgeRow,
    scope: &VisibilityScope,
) -> UaResult<Option<ProposedMergeView>> {
    let Some(src) = kg::get_entity(conn, org_id, &row.src_id, scope)? else { return Ok(None) };
    let Some(dst) = kg::get_entity(conn, org_id, &row.dst_id, scope)? else { return Ok(None) };
    let details: Value = serde_json::from_str(&row.meta_json).unwrap_or_else(|_| json!({}));
    let score = details.get("score").and_then(Value::as_f64);
    Ok(Some(ProposedMergeView {
        edge_id: row.id,
        src_id: src.node.id.clone(),
        src_external_id: src.node.external_id,
        src_label: entity_label(conn, org_id, &src.node.id)?,
        dst_id: dst.node.id.clone(),
        dst_external_id: dst.node.external_id,
        dst_label: entity_label(conn, org_id, &dst.node.id)?,
        valid_from: row.valid_from,
        asserted_by: row.asserted_by,
        asserted_by_kind: row.asserted_by_kind,
        score,
        details,
    }))
}

fn proposed_contradiction_view(
    conn: &Connection,
    org_id: &str,
    row: KgProposedEdgeRow,
    scope: &VisibilityScope,
) -> UaResult<Option<ProposedContradictionView>> {
    let Some(src) = kg::get_entity(conn, org_id, &row.src_id, scope)? else { return Ok(None) };
    let Some(dst) = kg::get_entity(conn, org_id, &row.dst_id, scope)? else { return Ok(None) };
    let details: Value = serde_json::from_str(&row.meta_json).unwrap_or_else(|_| json!({}));
    Ok(Some(ProposedContradictionView {
        edge_id: row.id,
        src_id: src.node.id,
        src_external_id: src.node.external_id,
        dst_id: dst.node.id,
        dst_external_id: dst.node.external_id,
        valid_from: row.valid_from,
        asserted_by: row.asserted_by,
        asserted_by_kind: row.asserted_by_kind,
        details,
    }))
}

/// Read the caller's visibility-filtered review queue.
///
/// Endpoint visibility and source-episode visibility are enforced in SQL
/// before `LIMIT`, so hidden rows never leak and never crowd out visible rows.
pub fn read_review_queue(conn: &Connection, req: ReviewQueueRequest) -> UaResult<ReviewQueueView> {
    let limit = req.limit.unwrap_or(DEFAULT_REVIEW_QUEUE_LIMIT).clamp(1, MAX_REVIEW_QUEUE_LIMIT);
    let org_id = req.org_id.as_str();

    let mut proposed_facts = Vec::new();
    if req.include_facts {
        let edges = kg::list_proposed_fact_edges(conn, org_id, &req.scope, limit)?;
        for row in edges {
            let (view, hidden) = facts::edge_view(conn, org_id, &row, None, &req.scope)?;
            if !hidden {
                proposed_facts.push(view);
            }
        }
        let literals = kg::list_proposed_literals(conn, org_id, &req.scope, limit)?;
        for row in literals {
            let (view, hidden) = facts::literal_view(conn, org_id, &row, None, &req.scope)?;
            if !hidden {
                proposed_facts.push(view);
            }
        }
        proposed_facts.sort_by(|a, b| b.valid_from.cmp(&a.valid_from).then_with(|| b.id.cmp(&a.id)));
        proposed_facts.truncate(limit);
    }

    let mut proposed_merges = Vec::new();
    if req.include_merges {
        for row in kg::list_proposed_review_edges(conn, org_id, "same_as", &req.scope, limit)? {
            if let Some(v) = proposed_merge_view(conn, org_id, row, &req.scope)? {
                proposed_merges.push(v);
            }
        }
    }

    let mut proposed_contradictions = Vec::new();
    if req.include_contradictions {
        for row in kg::list_proposed_review_edges(conn, org_id, "contradicts", &req.scope, limit)? {
            if let Some(v) = proposed_contradiction_view(conn, org_id, row, &req.scope)? {
                proposed_contradictions.push(v);
            }
        }
    }

    Ok(ReviewQueueView { proposed_facts, proposed_merges, proposed_contradictions })
}
