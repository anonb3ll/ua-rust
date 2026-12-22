//! Mention-key projection (`memory_entity` nodes + `refers_to` edges) for
//! the knowledge layer (`docs/knowledge-graph.md`, slice K5, task #3147).
//!
//! `memory_entities` remains authoritative for which memory note mentions
//! which `(kind, value)` key. This module projects distinct live keys backed
//! by at least one live, organization-visible note into `graph_nodes` rows of
//! kind `memory_entity` (`external_id = "<kind>:<value>"`, `visibility =
//! "org"`) and maintains deterministic `refers_to` edges to canonical,
//! organization-visible `entity` nodes under [`AUTO_PROJECTION_SCOPE`].
//!
//! Security & leak invariants:
//! - Keys appearing only on `private` (or deleted/superseded/expired) notes
//!   are never projected into `org`-visible `memory_entity` nodes.
//! - Automatic resolution reads only `org`-visible `entity` nodes
//!   (`VisibilityScope::org_only()`); `private` and `team` entities are
//!   never matched or linked by projection.
//! - Ambiguous alias matches (>= 2 live entities) are never guessed; if a
//!   previously unique alias becomes ambiguous, its auto-projected `refers_to`
//!   edge is retracted (`valid_to = now`), preserving `as_of` history.
//! - Explicit non-auto `refers_to` edges (other `assertion_scope` values) are
//!   never modified by automatic reconciliation.

use std::collections::BTreeSet;

use rusqlite::Connection;
use serde::Serialize;
use ua_core::{UaError, UaResult};
use ua_store::graph::{GraphEdgeRow, VisibilityScope};
use ua_store::{WriteTx, kg, memory_entities};

use crate::entity;
use crate::ontology::{self, ListFilter};
use crate::types::{
    AssertedByKind, DISPLAY_LABEL_MAX_BYTES, EXTERNAL_ID_MAX_BYTES, EdgeKind, EdgeState, NodeKind,
    PrincipalId, Provenance, SOURCE_REF_MAX_BYTES, SourceKind, Visibility,
};
use crate::write::{
    AssertEdgeRequest, CycleCheckPolicy, EnsureNodeRequest, FieldPatch, RetractEdgeRequest,
    UpdateNodeRequest, assert_edge, graph_node_ensure, graph_node_update, retract_edge,
};

/// `assertion_scope` stamped on automatically reconciled `refers_to` edges so
/// reconciliation stays idempotent and never disturbs explicitly asserted
/// `refers_to` edges.
pub const AUTO_PROJECTION_SCOPE: &str = "auto:mention_projection";

/// Default upper bound on distinct live `org`-backed mention keys scanned by
/// one [`project_org_mentions`] or [`prune_org_mentions`] batch pass.
pub const DEFAULT_ORG_PROJECTION_LIMIT: usize = 4_096;

/// Default upper bound on affected mention keys reconciled after one entity
/// upsert in [`reconcile_mentions_for_entity`].
pub const DEFAULT_ENTITY_RECONCILE_LIMIT: usize = 256;

/// Summary returned by a mention-projection pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ProjectionReport {
    pub keys_seen: usize,
    pub nodes_created: usize,
    pub nodes_unarchived: usize,
    pub nodes_archived: usize,
    pub edges_created: usize,
    pub edges_retracted: usize,
    pub resolved: usize,
    pub unresolved: usize,
}

impl ProjectionReport {
    fn merge(&mut self, other: Self) {
        self.keys_seen += other.keys_seen;
        self.nodes_created += other.nodes_created;
        self.nodes_unarchived += other.nodes_unarchived;
        self.nodes_archived += other.nodes_archived;
        self.edges_created += other.edges_created;
        self.edges_retracted += other.edges_retracted;
        self.resolved += other.resolved;
        self.unresolved += other.unresolved;
    }
}

/// Canonical `graph_nodes.external_id` (`"<kind>:<value>"`) for a
/// `memory_entities` `(kind, value)` key, or `None` if empty, overlong, or
/// containing control characters.
pub fn mention_external_id(kind: &str, value: &str) -> Option<String> {
    let k = kind.trim().to_ascii_lowercase();
    let v = value.trim().to_lowercase();
    if k.is_empty() || v.is_empty() || k.contains(':') {
        return None;
    }
    if k.chars().any(char::is_control) || v.chars().any(char::is_control) {
        return None;
    }
    let ext = format!("{k}:{v}");
    if ext.len() > EXTERNAL_ID_MAX_BYTES {
        return None;
    }
    Some(ext)
}

fn mirror_provenance(external_id: &str) -> Provenance {
    let candidate = format!("mirror:memory_entities:{external_id}");
    let source_ref = if candidate.len() <= SOURCE_REF_MAX_BYTES {
        candidate
    } else {
        "mirror:memory_entities".to_string()
    };
    Provenance {
        asserted_by: PrincipalId::system(),
        asserted_by_kind: AssertedByKind::System,
        source_kind: SourceKind::Mirror,
        source_ref,
    }
}

fn published_subclasses(conn: &Connection, org_id: &str, root: &str) -> UaResult<Vec<String>> {
    let listing = ontology::list(
        conn,
        org_id,
        &ListFilter {
            name: None,
            include_classes: true,
            include_predicates: false,
            include_drafts: false,
            include_retired: false,
        },
    )?;
    let mut out = Vec::new();
    for cls in listing.classes {
        if cls.name == root || ontology::is_subclass_of(conn, org_id, &cls.name, root)? {
            out.push(cls.name);
        }
    }
    if out.is_empty() {
        out.push(root.to_string());
    }
    Ok(out)
}

fn canonical_org_entity_id(conn: &Connection, org_id: &str, node_id: &str) -> UaResult<Option<String>> {
    let org_scope = VisibilityScope::org_only();
    let Some(row) = kg::get_entity(conn, org_id, node_id, &org_scope)? else {
        return Ok(None);
    };
    match entity::canonical(conn, org_id, row, &org_scope) {
        Ok(survivor) => Ok(Some(survivor.node.id)),
        Err(UaError::NotFound(_)) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Deterministically resolve a live `(kind, value)` mention key against
/// organization-visible `entity` nodes in `org_id`, stopping at the first
/// tier that decides and refusing to guess on ambiguity:
///
/// 1. **Tier 1 (exact live `key`):** matches typed key `normalize("{kind}:{value}")`
///    first, and for non-`task` kinds also bare `normalize(value)`. Keys are
///    unique per organization and restricted to `org`-visible entities.
/// 2. **Tier 2 (unique exact normalised `label` or `alias`):**
///    - `task`: exact match on `task:{value}`, `#{value}`, or `{value}` among
///      published `Task` (or subclass) `org`-visible entities.
///    - `project`: exact match on `normalize(value)` among published `Project`
///      (or subclass) `org`-visible entities first; if none exist there, falls
///      back to a unique match across all `org`-visible entity classes.
///    - Other kinds (`wikilink`, `branch`, …): unique match on
///      `normalize(value)` (else `normalize("{kind}:{value}")`) across all
///      `org`-visible entity classes.
///
/// Always follows `merged_into` to the canonical `org`-visible survivor.
pub fn resolve_mention_to_org_entity(
    conn: &Connection,
    org_id: &str,
    kind: &str,
    value: &str,
) -> UaResult<Option<String>> {
    let k = kind.trim().to_ascii_lowercase();
    let v = value.trim();
    if k.is_empty() || v.is_empty() {
        return Ok(None);
    }
    let norm_val = entity::normalize(v);
    let norm_typed = entity::normalize(&format!("{k}:{v}"));
    if norm_val.is_empty() || norm_typed.is_empty() {
        return Ok(None);
    }

    // Tier 1: live unique key match.
    if let Some(holder) = kg::find_key_holder(conn, org_id, &norm_typed)? {
        return canonical_org_entity_id(conn, org_id, &holder);
    }
    if k != "task"
        && let Some(holder) = kg::find_key_holder(conn, org_id, &norm_val)?
    {
        return canonical_org_entity_id(conn, org_id, &holder);
    }

    // Tier 2: unique exact normalised label/alias among org-visible entities.
    let matched_id = match k.as_str() {
        "task" => {
            let classes = published_subclasses(conn, org_id, "Task")?;
            let mut found = BTreeSet::new();
            for cand in [norm_typed, entity::normalize(&format!("#{v}")), norm_val] {
                for id in kg::find_org_entities_by_alias_in_classes(conn, org_id, &classes, &cand, 2)? {
                    found.insert(id);
                }
            }
            if found.len() == 1 { found.into_iter().next() } else { None }
        }
        "project" => {
            let classes = published_subclasses(conn, org_id, "Project")?;
            let scoped = kg::find_org_entities_by_alias_in_classes(conn, org_id, &classes, &norm_val, 2)?;
            match scoped.len() {
                1 => scoped.into_iter().next(),
                n if n > 1 => None,
                _ => {
                    let any = kg::find_org_entities_by_alias_any_class(conn, org_id, &norm_val, 2)?;
                    if any.len() == 1 { any.into_iter().next() } else { None }
                }
            }
        }
        _ => {
            let by_val = kg::find_org_entities_by_alias_any_class(conn, org_id, &norm_val, 2)?;
            match by_val.len() {
                1 => by_val.into_iter().next(),
                n if n > 1 => None,
                _ => {
                    let by_typed = kg::find_org_entities_by_alias_any_class(conn, org_id, &norm_typed, 2)?;
                    if by_typed.len() == 1 { by_typed.into_iter().next() } else { None }
                }
            }
        }
    };

    match matched_id {
        Some(id) => canonical_org_entity_id(conn, org_id, &id),
        None => Ok(None),
    }
}

/// Project `keys` (distinct `(kind, value)` pairs already verified to be
/// `org`-visible) as `memory_entity` nodes in `org_id` and reconcile their
/// [`AUTO_PROJECTION_SCOPE`] `refers_to` edges.
pub fn project_mention_keys(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    keys: &[(String, String)],
    max_nodes_per_org: u64,
    max_edges_per_org: u64,
    max_live_edges_per_node: u64,
) -> UaResult<ProjectionReport> {
    let mut report = ProjectionReport::default();
    let mut seen = BTreeSet::new();

    for (raw_kind, raw_value) in keys {
        let Some(ext_id) = mention_external_id(raw_kind, raw_value) else {
            continue;
        };
        if !seen.insert(ext_id.clone()) {
            continue;
        }
        report.keys_seen += 1;
        let Some((kind, value)) = ext_id.split_once(':') else {
            continue;
        };
        let display = (value.len() <= DISPLAY_LABEL_MAX_BYTES).then(|| value.to_string());
        let prov = mirror_provenance(&ext_id);

        let (mut node, created) = graph_node_ensure(
            tx,
            EnsureNodeRequest {
                org_id: org_id.to_string(),
                kind: NodeKind::MemoryEntity,
                external_id: ext_id.clone(),
                display_label: display,
                visibility: Visibility::Org,
                team_id: None,
                owner_type: None,
                owner_id: None,
                provenance: prov.clone(),
                meta_json: None,
                max_nodes_per_org,
            },
        )?;
        if created {
            report.nodes_created += 1;
        } else if node.archived_at.is_some() {
            let (updated, changed) = graph_node_update(
                tx,
                UpdateNodeRequest {
                    org_id: org_id.to_string(),
                    node_id: node.id.clone(),
                    actor: PrincipalId::system(),
                    actor_kind: AssertedByKind::System,
                    visibility: None,
                    team_id: FieldPatch::Unchanged,
                    owner_type: FieldPatch::Unchanged,
                    owner_id: FieldPatch::Unchanged,
                    display_label: FieldPatch::Unchanged,
                    meta_json: None,
                    archived_at: FieldPatch::Clear,
                },
            )?;
            node = updated;
            if changed {
                report.nodes_unarchived += 1;
            }
        }

        let target = resolve_mention_to_org_entity(tx, org_id, kind, value)?;
        let existing = kg::live_refers_to_edges(tx, org_id, &node.id, AUTO_PROJECTION_SCOPE)?;

        match target {
            Some(target_id) => {
                let mut already_linked = false;
                for (edge_id, dst_id) in existing {
                    if dst_id == target_id && !already_linked {
                        already_linked = true;
                    } else {
                        retract_edge(
                            tx,
                            RetractEdgeRequest {
                                org_id: org_id.to_string(),
                                edge_id,
                                retractor: PrincipalId::system(),
                                retractor_kind: AssertedByKind::System,
                                valid_to: None,
                                generic: false,
                            },
                        )?;
                        report.edges_retracted += 1;
                    }
                }
                if !already_linked {
                    assert_edge(
                        tx,
                        AssertEdgeRequest {
                            org_id: org_id.to_string(),
                            src_id: node.id,
                            dst_id: target_id,
                            kind: EdgeKind::RefersTo,
                            assertion_scope: AUTO_PROJECTION_SCOPE.to_string(),
                            state: EdgeState::Active,
                            weight: 1.0,
                            provenance: prov,
                            valid_from: None,
                            valid_to: None,
                            meta_json: None,
                            scope: VisibilityScope::org_only(),
                            generic: false,
                            max_edges_per_org,
                            max_live_edges_per_node,
                            cycle_bounds: CycleCheckPolicy::default(),
                        },
                    )?;
                    report.edges_created += 1;
                }
                report.resolved += 1;
            }
            None => {
                for (edge_id, _) in existing {
                    retract_edge(
                        tx,
                        RetractEdgeRequest {
                            org_id: org_id.to_string(),
                            edge_id,
                            retractor: PrincipalId::system(),
                            retractor_kind: AssertedByKind::System,
                            valid_to: None,
                            generic: false,
                        },
                    )?;
                    report.edges_retracted += 1;
                }
                report.unresolved += 1;
            }
        }
    }

    Ok(report)
}

fn archive_unbacked_memory_entity_node(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    node_id: &str,
    report: &mut ProjectionReport,
) -> UaResult<()> {
    let existing = kg::live_refers_to_edges(tx, org_id, node_id, AUTO_PROJECTION_SCOPE)?;
    for (edge_id, _) in existing {
        retract_edge(
            tx,
            RetractEdgeRequest {
                org_id: org_id.to_string(),
                edge_id,
                retractor: PrincipalId::system(),
                retractor_kind: AssertedByKind::System,
                valid_to: None,
                generic: false,
            },
        )?;
        report.edges_retracted += 1;
    }
    let (_, changed) = graph_node_update(
        tx,
        UpdateNodeRequest {
            org_id: org_id.to_string(),
            node_id: node_id.to_string(),
            actor: PrincipalId::system(),
            actor_kind: AssertedByKind::System,
            visibility: None,
            team_id: FieldPatch::Unchanged,
            owner_type: FieldPatch::Unchanged,
            owner_id: FieldPatch::Unchanged,
            display_label: FieldPatch::Unchanged,
            meta_json: None,
            archived_at: FieldPatch::Set(ua_core::time::now()),
        },
    )?;
    if changed {
        report.nodes_archived += 1;
    }
    Ok(())
}

/// Retract `auto:mention_projection` edges of, and archive, the `memory_entity`
/// nodes of one changed note's keys that no live, `org`-visible note of
/// `org_id` backs any more.
///
/// `previous` holds the keys the change replaced; the note's stored rows are
/// added to them, because deleting or superseding a note keeps its rows as
/// retired. Only these keys are examined; the whole-organization sweep is
/// [`prune_org_mentions`].
///
/// Run this in its own transaction, before [`project_note_mentions`]: a quota
/// refusal while projecting new keys must not roll the prune back.
pub fn prune_note_mentions(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    note_id: &str,
    previous: &[(String, String)],
    now: &str,
) -> UaResult<ProjectionReport> {
    let stored = memory_entities::keys_for_note(tx, org_id, note_id)?;
    let external_ids: BTreeSet<String> =
        previous.iter().chain(&stored).filter_map(|(k, v)| mention_external_id(k, v)).collect();
    let external_ids: Vec<String> = external_ids.into_iter().collect();
    let mut report = ProjectionReport::default();
    for node_id in kg::unbacked_live_memory_entity_nodes_among(tx, org_id, &external_ids, now)? {
        archive_unbacked_memory_entity_node(tx, org_id, &node_id, &mut report)?;
    }
    Ok(report)
}

/// Project all live mention keys of one note if (and only if) that note is
/// live, non-deleted, non-superseded, non-expired, and `org`-visible. Keys the
/// note no longer backs are [`prune_note_mentions`]' job.
pub fn project_note_mentions(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    note_id: &str,
    now: &str,
    max_nodes_per_org: u64,
    max_edges_per_org: u64,
    max_live_edges_per_node: u64,
) -> UaResult<ProjectionReport> {
    let live_keys = kg::live_org_note_mentions(tx, org_id, note_id, now)?;
    project_mention_keys(
        tx,
        org_id,
        &live_keys,
        max_nodes_per_org,
        max_edges_per_org,
        max_live_edges_per_node,
    )
}

/// Archive up to `limit` `memory_entity` nodes of `org_id`, oldest first, that
/// no live, `org`-visible note backs. This catches what no note change reports:
/// a note that expired, or a [`prune_note_mentions`] that failed.
pub fn prune_org_mentions(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    now: &str,
    limit: usize,
) -> UaResult<ProjectionReport> {
    let mut report = ProjectionReport::default();
    for node_id in kg::unbacked_live_memory_entity_nodes(tx, org_id, now, limit)? {
        archive_unbacked_memory_entity_node(tx, org_id, &node_id, &mut report)?;
    }
    Ok(report)
}

/// Batch-project distinct live `org`-backed mention keys of `org_id` into
/// `memory_entity` nodes, reconcile their `refers_to` edges, and prune any
/// live `memory_entity` nodes that are no longer backed by a live,
/// `org`-visible note (e.g. after expiry or out-of-band updates).
pub fn project_org_mentions(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    now: &str,
    limit: usize,
    max_nodes_per_org: u64,
    max_edges_per_org: u64,
    max_live_edges_per_node: u64,
) -> UaResult<ProjectionReport> {
    let mut report = prune_org_mentions(tx, org_id, now, limit)?;
    let keys = kg::distinct_live_org_mentions(tx, org_id, now, limit)?;
    if !keys.is_empty() {
        let projected = project_mention_keys(
            tx,
            org_id,
            &keys,
            max_nodes_per_org,
            max_edges_per_org,
            max_live_edges_per_node,
        )?;
        report.merge(projected);
    }
    Ok(report)
}

/// Incrementally reconcile live `org`-backed mention keys whose value or
/// `kind:value` matches any live name (`label`, `alias`, `key`) of
/// `entity_id`. Called after an `org`-visible entity is created or gains new
/// names so both note-first and entity-first write orders stay linked and
/// newly ambiguous names retract stale auto-projected edges.
pub fn reconcile_mentions_for_entity(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    entity_id: &str,
    now: &str,
    max_nodes_per_org: u64,
    max_edges_per_org: u64,
    max_live_edges_per_node: u64,
) -> UaResult<ProjectionReport> {
    let aliases = kg::live_aliases(tx, org_id, entity_id)?;
    if aliases.is_empty() {
        return Ok(ProjectionReport::default());
    }
    let mut candidates = BTreeSet::new();
    for a in aliases {
        let lower = a.alias.trim().to_lowercase();
        if !lower.is_empty() {
            if let Some(stripped) = lower.strip_prefix('#')
                && !stripped.is_empty()
            {
                candidates.insert(stripped.to_string());
            }
            if let Some((_, rest)) = lower.split_once(':')
                && !rest.is_empty()
            {
                candidates.insert(rest.to_string());
            }
            candidates.insert(lower);
        }
        if !a.alias_norm.is_empty() {
            if let Some(stripped) = a.alias_norm.strip_prefix('#')
                && !stripped.is_empty()
            {
                candidates.insert(stripped.to_string());
            }
            if let Some((_, rest)) = a.alias_norm.split_once(':')
                && !rest.is_empty()
            {
                candidates.insert(rest.to_string());
            }
            candidates.insert(a.alias_norm);
        }
    }
    let cand_vec: Vec<String> = candidates.into_iter().collect();
    let keys =
        kg::live_org_mentions_matching_values(tx, org_id, &cand_vec, now, DEFAULT_ENTITY_RECONCILE_LIMIT)?;
    if keys.is_empty() {
        return Ok(ProjectionReport::default());
    }
    project_mention_keys(tx, org_id, &keys, max_nodes_per_org, max_edges_per_org, max_live_edges_per_node)
}

/// Domain primitive to explicitly assert a `refers_to` edge from a visible
/// `memory_entity` node to a visible `entity` node (following `merged_into`
/// to its canonical survivor within `scope`).
#[allow(clippy::too_many_arguments)]
pub fn link_mention_to_entity(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    mention_node_id: &str,
    entity_id_or_external: &str,
    assertion_scope: String,
    provenance: Provenance,
    scope: &VisibilityScope,
    max_edges_per_org: u64,
    max_live_edges_per_node: u64,
) -> UaResult<GraphEdgeRow> {
    let row = kg::get_entity(tx, org_id, entity_id_or_external.trim(), scope)?
        .ok_or_else(|| UaError::not_found("entity not found"))?;
    let survivor = entity::canonical(tx, org_id, row, scope)?;
    assert_edge(
        tx,
        AssertEdgeRequest {
            org_id: org_id.to_string(),
            src_id: mention_node_id.to_string(),
            dst_id: survivor.node.id,
            kind: EdgeKind::RefersTo,
            assertion_scope,
            state: EdgeState::Active,
            weight: 1.0,
            provenance,
            valid_from: None,
            valid_to: None,
            meta_json: None,
            scope: scope.clone(),
            generic: false,
            max_edges_per_org,
            max_live_edges_per_node,
            cycle_bounds: CycleCheckPolicy::default(),
        },
    )
}
