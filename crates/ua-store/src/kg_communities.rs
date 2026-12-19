//! Knowledge-graph community reads for slice K8 (`docs/knowledge-graph.md`,
//! "Communities", task #3150).
//!
//! All SQL here is constant text so `ua-store` owns the database access and
//! `ua-graph::communities` stays free of SQL. Every read is organization
//! scoped and filters to **org-visible** entities and facts whose live
//! sources are all org-visible, so team and private facts can never shape an
//! organization-wide community or its summary.

use rusqlite::{Connection, params};
use serde::Serialize;
use ua_core::UaResult;

/// One active, organization-wide entity-to-entity fact considered by the
/// community builder.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CommunityFactEdge {
    pub edge_id: String,
    pub src_id: String,
    pub dst_id: String,
    pub predicate_id: String,
    pub predicate_name: String,
    /// Confidence weight from the fact row (`confidence`, defaulting to 1.0).
    pub confidence: f64,
    /// Record time start (`valid_from`) and optional world-time window.
    pub valid_from: String,
    pub world_from: Option<String>,
    pub world_to: Option<String>,
}

/// One live (`valid_to IS NULL`) `member_of` edge: entity -> community.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveMemberOfEdge {
    pub edge_id: String,
    pub entity_id: String,
    pub community_id: String,
    pub valid_from: String,
}

/// One current community membership joined with the community node's
/// summary metadata (`meta_json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveCommunityMembership {
    pub community_id: String,
    pub community_external_id: String,
    pub meta_json: String,
    pub valid_from: String,
    pub entity_id: String,
}

/// Active organization ids in `orgs`, ordered deterministically (never
/// suspended organizations), used by the scheduled community rebuild job.
pub fn list_active_org_ids(conn: &Connection) -> UaResult<Vec<String>> {
    let mut stmt = conn.prepare_cached("SELECT id FROM orgs WHERE status = 'active' ORDER BY id ASC")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn json_ids(ids: &[String]) -> String {
    serde_json::to_string(ids).unwrap_or_else(|_| "[]".to_string())
}

/// Active, current (`visible`, `active`, `valid_to IS NULL`) entity-to-entity
/// facts readable by the whole organization, ordered deterministically by
/// edge id and bounded by `max_facts` (the returned bool is `truncated`).
///
/// A fact is included only when both endpoint entities are org-visible,
/// unarchived and unmerged, and every live source episode is org-visible
/// (a fact with no live sources is included when its endpoints are
/// org-visible, matching the fact-read visibility rule).
pub fn org_visible_fact_graph(
    conn: &Connection,
    org_id: &str,
    max_facts: usize,
) -> UaResult<(Vec<CommunityFactEdge>, bool)> {
    let limit = i64::try_from(max_facts.saturating_add(1)).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT e.id, e.src_id, e.dst_id, e.predicate_id, \
                CASE WHEN e.predicate_id LIKE 'core:%' THEN substr(e.predicate_id, 6) \
                     ELSE COALESCE(p.name, e.predicate_id) END, \
                COALESCE(e.confidence, 1.0), e.valid_from, e.world_from, e.world_to \
         FROM graph_edges e \
         JOIN graph_nodes s ON s.org_id = e.org_id AND s.id = e.src_id \
         JOIN graph_nodes d ON d.org_id = e.org_id AND d.id = e.dst_id \
         LEFT JOIN kg_predicates p ON p.org_id = e.org_id AND p.id = e.predicate_id \
         WHERE e.org_id = ?1 AND e.kind = 'fact' AND e.state = 'active' AND e.valid_to IS NULL \
           AND e.predicate_id IS NOT NULL \
           AND s.kind = 'entity' AND s.visibility = 'org' AND s.archived_at IS NULL AND s.merged_into IS NULL \
           AND d.kind = 'entity' AND d.visibility = 'org' AND d.archived_at IS NULL AND d.merged_into IS NULL \
           AND e.src_id != e.dst_id \
           AND NOT EXISTS ( \
               SELECT 1 FROM graph_edge_sources so \
               LEFT JOIN graph_nodes ep ON ep.org_id = so.org_id AND ep.id = so.episode_id \
               WHERE so.org_id = e.org_id AND so.edge_id = e.id AND so.closed_at IS NULL \
                 AND (ep.id IS NULL OR ep.kind != 'episode' OR ep.visibility != 'org' \
                      OR ep.archived_at IS NOT NULL) \
           ) \
           AND ( \
               NOT EXISTS ( \
                   SELECT 1 FROM graph_edge_sources sx \
                   WHERE sx.org_id = e.org_id AND sx.edge_id = e.id AND sx.closed_at IS NULL \
               ) \
               OR EXISTS ( \
                   SELECT 1 FROM graph_edge_sources sv \
                   JOIN graph_nodes ep ON ep.org_id = sv.org_id AND ep.id = sv.episode_id \
                   WHERE sv.org_id = e.org_id AND sv.edge_id = e.id AND sv.closed_at IS NULL \
                     AND ep.kind = 'episode' AND ep.visibility = 'org' AND ep.archived_at IS NULL \
               ) \
           ) \
           AND ( \
               EXISTS ( \
                   SELECT 1 FROM graph_edge_sources sl \
                   WHERE sl.org_id = e.org_id AND sl.edge_id = e.id AND sl.closed_at IS NULL \
               ) \
               OR NOT EXISTS ( \
                   SELECT 1 FROM graph_edge_sources sc \
                   LEFT JOIN graph_nodes ep ON ep.org_id = sc.org_id AND ep.id = sc.episode_id \
                   WHERE sc.org_id = e.org_id AND sc.edge_id = e.id \
                     AND (ep.id IS NULL OR ep.kind != 'episode' OR ep.visibility != 'org' \
                          OR ep.archived_at IS NOT NULL) \
               ) \
           ) \
         ORDER BY e.id ASC LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![org_id, limit], |r| {
        Ok(CommunityFactEdge {
            edge_id: r.get(0)?,
            src_id: r.get(1)?,
            dst_id: r.get(2)?,
            predicate_id: r.get(3)?,
            predicate_name: r.get(4)?,
            confidence: r.get(5)?,
            valid_from: r.get(6)?,
            world_from: r.get(7)?,
            world_to: r.get(8)?,
        })
    })?;
    let mut facts = Vec::new();
    let mut truncated = false;
    for row in rows {
        facts.push(row?);
    }
    if facts.len() > max_facts {
        facts.truncate(max_facts);
        truncated = true;
    }
    Ok((facts, truncated))
}

/// Labels (`display_label`, falling back to `external_id`) of org-visible,
/// unarchived, unmerged entity nodes among `ids`.
pub fn entity_labels(conn: &Connection, org_id: &str, ids: &[String]) -> UaResult<Vec<(String, String)>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let encoded = json_ids(ids);
    let mut stmt = conn.prepare_cached(
        "SELECT n.id, COALESCE(n.display_label, n.external_id) \
         FROM graph_nodes n \
         WHERE n.org_id = ?1 AND n.kind = 'entity' AND n.visibility = 'org' \
           AND n.archived_at IS NULL AND n.merged_into IS NULL \
           AND n.id IN (SELECT value FROM json_each(?2)) \
         ORDER BY n.id ASC",
    )?;
    let rows =
        stmt.query_map(params![org_id, encoded], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Live (`valid_to IS NULL`) `member_of` edges of `org_id`, ordered by edge id.
pub fn live_member_of_edges(conn: &Connection, org_id: &str) -> UaResult<Vec<LiveMemberOfEdge>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, src_id, dst_id, valid_from FROM graph_edges \
         WHERE org_id = ?1 AND kind = 'member_of' AND state = 'active' AND valid_to IS NULL \
         ORDER BY id ASC",
    )?;
    let rows = stmt.query_map(params![org_id], |r| {
        Ok(LiveMemberOfEdge {
            edge_id: r.get(0)?,
            entity_id: r.get(1)?,
            community_id: r.get(2)?,
            valid_from: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Current organization-wide community memberships with each community
/// node's summary metadata, ordered by community id then entity id.
pub fn live_community_memberships(conn: &Connection, org_id: &str) -> UaResult<Vec<LiveCommunityMembership>> {
    let mut stmt = conn.prepare_cached(
        "SELECT e.dst_id, c.external_id, c.meta_json, e.valid_from, e.src_id \
         FROM graph_edges e \
         JOIN graph_nodes c ON c.org_id = e.org_id AND c.id = e.dst_id \
         JOIN graph_nodes m ON m.org_id = e.org_id AND m.id = e.src_id \
         WHERE e.org_id = ?1 AND e.kind = 'member_of' AND e.state = 'active' AND e.valid_to IS NULL \
           AND c.kind = 'community' AND c.visibility = 'org' AND c.archived_at IS NULL \
           AND m.kind = 'entity' AND m.visibility = 'org' AND m.archived_at IS NULL AND m.merged_into IS NULL \
         ORDER BY e.dst_id ASC, e.src_id ASC",
    )?;
    let rows = stmt.query_map(params![org_id], |r| {
        Ok(LiveCommunityMembership {
            community_id: r.get(0)?,
            community_external_id: r.get(1)?,
            meta_json: r.get(2)?,
            valid_from: r.get(3)?,
            entity_id: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// `member_of` edge history for one entity in `org_id`, ordered by
/// `valid_from` then edge id, for `as_of`-style assertions.
pub fn member_of_history(
    conn: &Connection,
    org_id: &str,
    entity_id: &str,
) -> UaResult<Vec<LiveMemberOfEdge>> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, src_id, dst_id, valid_from FROM graph_edges \
         WHERE org_id = ?1 AND kind = 'member_of' AND src_id = ?2 \
         ORDER BY valid_from ASC, id ASC",
    )?;
    let rows = stmt.query_map(params![org_id, entity_id], |r| {
        Ok(LiveMemberOfEdge {
            edge_id: r.get(0)?,
            entity_id: r.get(1)?,
            community_id: r.get(2)?,
            valid_from: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
