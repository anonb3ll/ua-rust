//! Entity merge and unmerge (`docs/knowledge-graph.md`, "Entities and
//! resolution"), slice K2b.
//!
//! [`merge`] folds one entity (the merged entity) into another (the
//! survivor) in one transaction:
//!
//! - an active `same_as` edge from the merged entity to the survivor is
//!   written; its id identifies the merge;
//! - `merged_into` is set on the merged entity, so reads of its node id or
//!   external id resolve to the survivor; entities already merged into it are
//!   pointed at the survivor (chains stay one hop);
//! - its live names are retired and copied to the survivor (its label becomes
//!   an alias there; a name the survivor already carries is not copied);
//! - its live facts (entity-valued facts with it at either end, and its
//!   literal facts) are closed and re-written on the survivor with their live
//!   sources copied. A fact between the two entities, or one the survivor
//!   already carries, is closed without a successor.
//!
//! Every row the merge closed or redirected is recorded in `kg_merge_moves`,
//! so [`unmerge`] restores exactly that: it closes the `same_as` edge, clears
//! `merged_into`, points redirected entities back, retires the copied names on
//! the survivor and re-writes the merged entity's names and facts on it as new
//! rows (names, facts and sources are never reopened). A successor fact that
//! was closed after the merge (invalidated, rejected) stays closed history
//! and is not restored; facts asserted on the survivor after the merge stay
//! on the survivor. If a restored edge's other endpoint has since merged into
//! another entity, the restored edge points at that endpoint's canonical
//! survivor (or stays closed if that endpoint was archived, collapsed into a
//! self-loop, already has a live duplicate, or no longer satisfies the
//! predicate's class).
//!
//! Rules:
//!
//! - Both entities are live, visible to the caller, of related classes (the
//!   same class or one a subclass of the other) and in the same visibility
//!   partition (visibility, team, owner): a merge never publishes a private
//!   entity's names or facts, nor hides shared ones (`merge_visibility_mismatch`).
//! - When the survivor is a strict superclass of the merged entity, every
//!   moved fact must also satisfy its predicate's domain and range on the
//!   survivor's class (`invalid_endpoint_class`), or the merge is refused
//!   before anything is written.
//! - Every live fact on either entity in a merge, and every fact an unmerge
//!   restores, must be visible to the caller, or the call is refused before
//!   anything is written (`merge_scope_denied`, naming no ids), so a merge
//!   cannot probe hidden facts or drop visible facts against hidden duplicates.
//! - Reviewer authority is checked by the tool layer (`ua-tools`).
//! - Cardinality-one conflict routing is not run on moved facts; reviewing
//!   conflicts the merge brings together is slice K7.
//! - Outside the default organization the ledger events carry ids and counts
//!   only.

use std::collections::HashMap;

use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Value, json};
use ua_core::{DEFAULT_ORG, UaError, UaResult};
use ua_store::WriteTx;
use ua_store::graph::{GraphRead, GraphRepo, VisibilityScope};
use ua_store::kg::{
    self, EntityRow, KgAliasRow, KgFactEdgeRow, KgLiteralRow, KgSourceRow, NewFactEdge, NewKgLiteral,
    NewSameAsEdge,
};
use ulid::Ulid;

use crate::entity::{self, EntityWriter};
use crate::facts;
use crate::ontology;

/// Ledger channel for a merge.
pub const EVENT_ENTITY_MERGED: &str = "agent.kg.entity_merged";
/// Ledger channel for an unmerge.
pub const EVENT_ENTITY_UNMERGED: &str = "agent.kg.entity_unmerged";

/// Most live facts (entity-valued plus literal) one merge moves.
pub const MAX_MERGE_FACTS: usize = 1000;
/// Most live names one merge moves.
pub const MAX_MERGE_NAMES: usize = 1000;

/// Most bytes in a fact row's `meta_json`.
const FACT_META_MAX_BYTES: usize = 4096;

/// One call to [`merge`].
#[derive(Debug, Clone)]
pub struct MergeRequest {
    pub org_id: String,
    /// The entity that stays (node id or external id).
    pub survivor: String,
    /// The entity folded into it (node id or external id).
    pub merged: String,
    pub writer: EntityWriter,
    pub scope: VisibilityScope,
}

/// One call to [`unmerge`].
#[derive(Debug, Clone)]
pub struct UnmergeRequest {
    pub org_id: String,
    /// The merged entity (node id or external id).
    pub entity: String,
    pub writer: EntityWriter,
    pub scope: VisibilityScope,
}

/// The result of [`merge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MergeOutcome {
    /// The `same_as` edge that records the merge.
    pub merge_id: String,
    pub survivor_id: String,
    pub merged_id: String,
    /// Names copied to the survivor.
    pub names_moved: usize,
    /// Entity-valued facts re-written on the survivor.
    pub facts_moved: usize,
    /// Literal facts re-written on the survivor.
    pub literals_moved: usize,
    /// Facts closed without a successor: facts between the two entities, and
    /// facts the survivor already carried.
    pub facts_closed: usize,
    /// Entities that were merged into the merged entity and now point at the
    /// survivor.
    pub collapsed: usize,
}

/// The result of [`unmerge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnmergeOutcome {
    /// The closed `same_as` edge.
    pub merge_id: String,
    pub entity_id: String,
    pub survivor_id: String,
    /// Names re-written on the entity.
    pub names_restored: usize,
    /// Entity-valued facts re-written on the entity.
    pub facts_restored: usize,
    /// Literal facts re-written on the entity.
    pub literals_restored: usize,
    /// Moved facts closed since the merge (invalidated or rejected), left as
    /// history.
    pub facts_kept_closed: usize,
    /// Entities pointed back at the entity.
    pub redirects_restored: usize,
}

fn same_partition(a: &EntityRow, b: &EntityRow) -> bool {
    a.node.visibility == b.node.visibility
        && a.node.team_id == b.node.team_id
        && a.node.owner_type == b.node.owner_type
        && a.node.owner_id == b.node.owner_id
}

fn scope_denied() -> UaError {
    UaError::denied(
        "merge_scope_denied",
        "the entity carries facts the caller cannot see, so it cannot be merged or unmerged by this caller; \
         nothing was changed",
    )
}

fn too_large() -> UaError {
    UaError::invalid_code(
        "merge_too_large",
        format!(
            "a merge moves at most {MAX_MERGE_FACTS} live facts and {MAX_MERGE_NAMES} live names; nothing was \
             changed"
        ),
    )
}

/// `raw` with `extra`'s keys added, or `raw` unchanged when it is not a JSON
/// object or the result would exceed the column's limit (the move is
/// recorded in `kg_merge_moves` either way).
fn with_meta(raw: &str, extra: Value) -> String {
    let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(raw) else {
        return raw.to_string();
    };
    if let Value::Object(more) = extra {
        for (k, v) in more {
            obj.insert(k, v);
        }
    }
    let out = Value::Object(obj).to_string();
    if out.len() > FACT_META_MAX_BYTES { raw.to_string() } else { out }
}

/// Copy the live sources of one fact row to another, as new source rows.
fn copy_live_sources(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    from: (Option<&str>, Option<&str>),
    to: (Option<&str>, Option<&str>),
    at: &str,
) -> UaResult<()> {
    let rows = match from {
        (Some(e), _) => kg::sources_for_edge(tx, org_id, e)?,
        (None, Some(l)) => kg::sources_for_literal(tx, org_id, l)?,
        (None, None) => Vec::new(),
    };
    for s in rows.into_iter().filter(|s| s.closed_at.is_none()) {
        kg::insert_source(
            tx,
            &KgSourceRow {
                id: Ulid::generate().to_string(),
                org_id: org_id.to_string(),
                edge_id: to.0.map(str::to_string),
                literal_id: to.1.map(str::to_string),
                episode_id: s.episode_id,
                span_json: s.span_json,
                extractor: s.extractor,
                extractor_version: s.extractor_version,
                confidence: s.confidence,
                closed_at: None,
                created_at: at.to_string(),
            },
        )?;
    }
    Ok(())
}

/// An entity-valued fact row like `row` with new endpoints, record time from
/// `at`, and `meta_json`.
fn edge_successor(row: &KgFactEdgeRow, src: &str, dst: &str, meta_json: String, at: &str) -> NewFactEdge {
    NewFactEdge {
        id: Ulid::generate().to_string(),
        org_id: row.org_id.clone(),
        src_id: src.to_string(),
        dst_id: dst.to_string(),
        state: row.state.clone(),
        predicate_id: row.predicate_id.clone(),
        world_from: row.world_from.clone(),
        world_to: row.world_to.clone(),
        valid_from: at.to_string(),
        valid_to: None,
        confidence: row.confidence,
        asserted_by: row.asserted_by.clone(),
        asserted_by_kind: row.asserted_by_kind.clone(),
        source_kind: row.source_kind.clone(),
        source_ref: row.source_ref.clone(),
        meta_json,
        asserted_at: row.asserted_at.clone(),
    }
}

/// A literal fact row like `row` on `node_id`, record time from `at`, and
/// `meta_json`.
fn literal_successor(row: &KgLiteralRow, node_id: &str, meta_json: String, at: &str) -> NewKgLiteral {
    NewKgLiteral {
        id: Ulid::generate().to_string(),
        org_id: row.org_id.clone(),
        node_id: node_id.to_string(),
        predicate_id: row.predicate_id.clone(),
        value_json: row.value_json.clone(),
        world_from: row.world_from.clone(),
        world_to: row.world_to.clone(),
        valid_from: at.to_string(),
        valid_to: None,
        confidence: row.confidence,
        state: row.state.clone(),
        asserted_by: row.asserted_by.clone(),
        asserted_by_kind: row.asserted_by_kind.clone(),
        source_kind: row.source_kind.clone(),
        source_ref: row.source_ref.clone(),
        meta_json,
        created_at: at.to_string(),
    }
}

/// A name row like `row` on `node_id` with `kind`, created at `at`, keeping the
/// original provenance.
fn name_copy(row: &KgAliasRow, node_id: &str, kind: &str, at: &str) -> KgAliasRow {
    KgAliasRow {
        id: Ulid::generate().to_string(),
        org_id: row.org_id.clone(),
        node_id: node_id.to_string(),
        alias: row.alias.clone(),
        alias_norm: row.alias_norm.clone(),
        kind: kind.to_string(),
        lang: row.lang.clone(),
        source_kind: row.source_kind.clone(),
        source_ref: row.source_ref.clone(),
        asserted_by: row.asserted_by.clone(),
        asserted_by_kind: row.asserted_by_kind.clone(),
        created_at: at.to_string(),
        retired_at: None,
    }
}

/// Whether `names` carries a live name of the same family (key, or label and
/// alias) and normalised form as `kind`/`norm`.
fn carries(names: &[KgAliasRow], kind: &str, norm: &str) -> bool {
    names.iter().any(|a| a.alias_norm == norm && (a.kind == "key") == (kind == "key"))
}

fn event_payload(
    org_id: &str,
    merge_id: &str,
    survivor: &EntityRow,
    merged: &EntityRow,
    counts: Value,
) -> Value {
    // ORG-EVENT-DEFAULT (docs/graph.md): events of another organization carry
    // ids and counts only, never names, classes or text.
    let mut p = if org_id == DEFAULT_ORG {
        json!({
            "org_id": org_id,
            "merge_id": merge_id,
            "survivor_id": survivor.node.id,
            "merged_id": merged.node.id,
            "survivor_external_id": survivor.node.external_id,
            "merged_external_id": merged.node.external_id,
            "class": survivor.class_id,
        })
    } else {
        json!({ "org_id": org_id, "merge_id": merge_id, "survivor_id": survivor.node.id, "merged_id": merged.node.id })
    };
    if let (Some(obj), Value::Object(more)) = (p.as_object_mut(), counts) {
        obj.extend(more);
    }
    p
}

fn get_visible(conn: &Connection, org_id: &str, id: &str, scope: &VisibilityScope) -> UaResult<EntityRow> {
    kg::get_entity(conn, org_id, id.trim(), scope)?.ok_or_else(|| UaError::not_found("entity not found"))
}

/// Resolve a stored `predicate_id` (core or organization-defined, including
/// retired predicates) to its `(domain_class, range_class)`.
fn predicate_endpoints(
    conn: &Connection,
    org_id: &str,
    org_preds: &mut Option<HashMap<String, (String, Option<String>)>>,
    predicate_id: &str,
) -> UaResult<(String, Option<String>)> {
    if let Some(name) = predicate_id.strip_prefix("core:") {
        let Some(p) = ontology::CORE_PREDICATES.iter().find(|p| p.name == name) else {
            return Err(UaError::invalid_code(
                "unknown_predicate",
                format!("unknown predicate {predicate_id:?}"),
            ));
        };
        return Ok((p.domain.to_string(), p.range.ok().map(str::to_string)));
    }
    let map = match org_preds {
        Some(m) => m,
        None => {
            let mut m = HashMap::new();
            for p in kg::list_predicates(conn, org_id)? {
                m.insert(p.id, (p.domain_class, p.range_class));
            }
            org_preds.insert(m)
        }
    };
    map.get(predicate_id).cloned().ok_or_else(|| {
        UaError::invalid_code("unknown_predicate", format!("unknown predicate {predicate_id:?}"))
    })
}

/// Refuse a merge into a strict superclass when any moved fact requires a more
/// specific subject or object class than `survivor_class`.
#[allow(clippy::too_many_arguments)]
fn check_moved_fact_classes(
    conn: &Connection,
    org_id: &str,
    survivor_class: &str,
    merged_class: &str,
    m_id: &str,
    s_id: &str,
    edges: &[KgFactEdgeRow],
    literals: &[KgLiteralRow],
) -> UaResult<()> {
    let survivor_ancestry = ontology::ancestry(conn, org_id, survivor_class)?;
    if survivor_ancestry.iter().any(|c| c == merged_class) {
        return Ok(());
    }
    let mut org_preds = None;
    for e in edges {
        let src = if e.src_id == m_id { s_id } else { e.src_id.as_str() };
        let dst = if e.dst_id == m_id { s_id } else { e.dst_id.as_str() };
        if src == dst {
            continue;
        }
        let (domain, range_class) = predicate_endpoints(conn, org_id, &mut org_preds, &e.predicate_id)?;
        if e.src_id == m_id && !survivor_ancestry.iter().any(|c| c == &domain) {
            return Err(UaError::invalid_code(
                "invalid_endpoint_class",
                format!(
                    "cannot merge {merged_class:?} into superclass {survivor_class:?}: a moved fact \
                     requires subject class {domain:?}"
                ),
            ));
        }
        if e.dst_id == m_id {
            let Some(range) = range_class else {
                return Err(UaError::invalid_code(
                    "invalid_endpoint_class",
                    format!(
                        "cannot merge {merged_class:?} into superclass {survivor_class:?}: a moved fact \
                         has a non-entity predicate"
                    ),
                ));
            };
            if !survivor_ancestry.iter().any(|c| c == &range) {
                return Err(UaError::invalid_code(
                    "invalid_endpoint_class",
                    format!(
                        "cannot merge {merged_class:?} into superclass {survivor_class:?}: a moved fact \
                         requires object class {range:?}"
                    ),
                ));
            }
        }
    }
    for l in literals {
        let (domain, _) = predicate_endpoints(conn, org_id, &mut org_preds, &l.predicate_id)?;
        if !survivor_ancestry.iter().any(|c| c == &domain) {
            return Err(UaError::invalid_code(
                "invalid_endpoint_class",
                format!(
                    "cannot merge {merged_class:?} into superclass {survivor_class:?}: a moved literal \
                     fact requires subject class {domain:?}"
                ),
            ));
        }
    }
    Ok(())
}

/// Resolve an endpoint of an edge restored by [`unmerge`] to its live
/// canonical `(node_id, class_id)` in `scope`, or `None` if the endpoint (or
/// its survivor) is no longer live/visible.
fn resolve_unmerge_endpoint(
    conn: &Connection,
    org_id: &str,
    id: &str,
    m_id: &str,
    m_class: &str,
    scope: &VisibilityScope,
) -> UaResult<Option<(String, String)>> {
    if id == m_id {
        return Ok(Some((m_id.to_string(), m_class.to_string())));
    }
    let Some(row) = kg::get_entity(conn, org_id, id, scope)? else {
        return Ok(None);
    };
    match row.merged_into.as_deref() {
        None => Ok(Some((row.node.id, row.class_id))),
        Some(survivor) => Ok(kg::get_entity(conn, org_id, survivor, scope)?.map(|s| (s.node.id, s.class_id))),
    }
}

/// Fold `req.merged` into `req.survivor` (see the module documentation).
pub fn merge(tx: &mut WriteTx<'_>, req: MergeRequest) -> UaResult<MergeOutcome> {
    let org_id = req.org_id.as_str();
    tx.require_org_exists(org_id)?;
    entity::check_writer(tx, org_id, &req.writer)?;
    let survivor = get_visible(tx, org_id, &req.survivor, &req.scope)?;
    let merged = get_visible(tx, org_id, &req.merged, &req.scope)?;
    if survivor.node.id == merged.node.id {
        return Err(UaError::invalid_code("merge_same_entity", "an entity cannot be merged into itself"));
    }
    if survivor.merged_into.is_some() || merged.merged_into.is_some() {
        return Err(UaError::conflict_code(
            "already_merged",
            "one of the entities is already merged; merge into its survivor, or unmerge it first",
        ));
    }
    if !entity::related_classes(tx, org_id, &survivor.class_id, &merged.class_id)? {
        return Err(UaError::invalid_code(
            "class_mismatch",
            format!(
                "entities of classes {:?} and {:?} are unrelated and cannot be merged",
                merged.class_id, survivor.class_id
            ),
        ));
    }
    if !same_partition(&survivor, &merged) {
        return Err(UaError::invalid_code(
            "merge_visibility_mismatch",
            "only entities with the same visibility (and the same team or owner) can be merged: a merge would \
             otherwise publish private names and facts, or hide shared ones",
        ));
    }
    let (s_id, m_id) = (survivor.node.id.clone(), merged.node.id.clone());

    let edges = kg::live_fact_edges_touching(tx, org_id, &m_id, MAX_MERGE_FACTS + 1)?;
    let literals = kg::live_literals_of(tx, org_id, &m_id, MAX_MERGE_FACTS + 1)?;
    let names = kg::live_aliases(tx, org_id, &m_id)?;
    if edges.len() + literals.len() > MAX_MERGE_FACTS || names.len() > MAX_MERGE_NAMES {
        return Err(too_large());
    }
    for e in &edges {
        if !facts::fact_visible(tx, org_id, Some(e), None, &req.scope)? {
            return Err(scope_denied());
        }
    }
    for l in &literals {
        if !facts::fact_visible(tx, org_id, None, Some(l), &req.scope)? {
            return Err(scope_denied());
        }
    }
    // Check survivor live facts symmetrically before writing: if the survivor
    // carries any hidden fact, refuse without naming ids so a merge can
    // neither silently drop a visible fact against a hidden duplicate nor act
    // as a probing oracle for hidden relationships or literal values.
    let survivor_edges = kg::live_fact_edges_touching(tx, org_id, &s_id, usize::MAX)?;
    for e in &survivor_edges {
        if !facts::fact_visible(tx, org_id, Some(e), None, &req.scope)? {
            return Err(scope_denied());
        }
    }
    let survivor_literals = kg::live_literals_of(tx, org_id, &s_id, usize::MAX)?;
    for l in &survivor_literals {
        if !facts::fact_visible(tx, org_id, None, Some(l), &req.scope)? {
            return Err(scope_denied());
        }
    }
    check_moved_fact_classes(
        tx,
        org_id,
        &survivor.class_id,
        &merged.class_id,
        &m_id,
        &s_id,
        &edges,
        &literals,
    )?;

    let at = ua_core::time::now();
    let merge_id = Ulid::generate().to_string();
    let w = &req.writer;
    kg::insert_same_as_edge(
        tx,
        &NewSameAsEdge {
            id: merge_id.clone(),
            org_id: org_id.to_string(),
            src_id: m_id.clone(),
            dst_id: s_id.clone(),
            asserted_by: w.principal.as_str().to_string(),
            asserted_by_kind: w.kind.as_str().to_string(),
            source_kind: w.source_kind.as_str().to_string(),
            source_ref: w.source_ref.trim().to_string(),
            meta_json: "{}".to_string(),
            at: at.clone(),
        },
    )?;
    if !ua_store::graph::set_entity_merged_into(tx, org_id, &m_id, Some(&s_id), &at)? {
        return Err(UaError::internal("the merged entity vanished"));
    }
    let mut collapsed = 0usize;
    for id in kg::entities_merged_into(tx, org_id, &m_id)? {
        ua_store::graph::set_entity_merged_into(tx, org_id, &id, Some(&s_id), &at)?;
        kg::insert_merge_move(tx, org_id, &merge_id, "redirect", &id, Some(&s_id), &at)?;
        collapsed += 1;
    }

    // Names: retire every live name first (a key is unique among the
    // organization's live keys), then copy what the survivor lacks.
    let survivor_names = kg::live_aliases(tx, org_id, &s_id)?;
    for n in &names {
        if !kg::retire_alias(tx, org_id, &n.id, &at)? {
            return Err(UaError::internal("a name of the merged entity could not be retired"));
        }
    }
    let mut names_moved = 0usize;
    for n in &names {
        let kind = if n.kind == "key" { "key" } else { "alias" };
        let new_id = if carries(&survivor_names, kind, &n.alias_norm) {
            None
        } else {
            let copy = name_copy(n, &s_id, kind, &at);
            kg::insert_alias(tx, &copy)?;
            names_moved += 1;
            Some(copy.id)
        };
        kg::insert_merge_move(tx, org_id, &merge_id, "name", &n.id, new_id.as_deref(), &at)?;
    }

    // Entity-valued facts.
    let (mut facts_moved, mut facts_closed) = (0usize, 0usize);
    let swap = |id: &str| if id == m_id { s_id.clone() } else { id.to_string() };
    for e in &edges {
        tx.close_edge(org_id, &e.id, &at)?.ok_or_else(|| UaError::internal("a merged fact vanished"))?;
        let (src, dst) = (swap(&e.src_id), swap(&e.dst_id));
        if src == dst || kg::find_live_fact_edge(tx, org_id, &src, &dst, &e.predicate_id)?.is_some() {
            kg::insert_merge_move(tx, org_id, &merge_id, "edge", &e.id, None, &at)?;
            facts_closed += 1;
            continue;
        }
        let meta = with_meta(&e.meta_json, json!({ "merged_from": e.id, "merge": merge_id }));
        let next = edge_successor(e, &src, &dst, meta, &at);
        kg::insert_fact_edge(tx, &next)?;
        copy_live_sources(tx, org_id, (Some(&e.id), None), (Some(&next.id), None), &at)?;
        kg::insert_merge_move(tx, org_id, &merge_id, "edge", &e.id, Some(&next.id), &at)?;
        facts_moved += 1;
    }

    // Literal facts.
    let mut literals_moved = 0usize;
    for l in &literals {
        if !kg::close_literal(tx, org_id, &l.id, &at)? {
            return Err(UaError::internal("a merged literal fact vanished"));
        }
        if kg::find_live_literal(tx, org_id, &s_id, &l.predicate_id, &l.value_json)?.is_some() {
            kg::insert_merge_move(tx, org_id, &merge_id, "literal", &l.id, None, &at)?;
            facts_closed += 1;
            continue;
        }
        let meta = with_meta(&l.meta_json, json!({ "merged_from": l.id, "merge": merge_id }));
        let next = literal_successor(l, &s_id, meta, &at);
        kg::insert_literal(tx, &next)?;
        copy_live_sources(tx, org_id, (None, Some(&l.id)), (None, Some(&next.id)), &at)?;
        kg::insert_merge_move(tx, org_id, &merge_id, "literal", &l.id, Some(&next.id), &at)?;
        literals_moved += 1;
    }

    let outcome = MergeOutcome {
        merge_id: merge_id.clone(),
        survivor_id: s_id,
        merged_id: m_id,
        names_moved,
        facts_moved,
        literals_moved,
        facts_closed,
        collapsed,
    };
    let counts = json!({
        "names_moved": names_moved,
        "facts_moved": facts_moved,
        "literals_moved": literals_moved,
        "facts_closed": facts_closed,
        "collapsed": collapsed,
    });
    let payload = event_payload(org_id, &merge_id, &survivor, &merged, counts);
    kg::record_kg_event(tx, org_id, EVENT_ENTITY_MERGED, payload, entity::originator(org_id, w))?;
    Ok(outcome)
}

/// Undo the merge of `req.entity` (see the module documentation).
pub fn unmerge(tx: &mut WriteTx<'_>, req: UnmergeRequest) -> UaResult<UnmergeOutcome> {
    let org_id = req.org_id.as_str();
    tx.require_org_exists(org_id)?;
    entity::check_writer(tx, org_id, &req.writer)?;
    let merged = get_visible(tx, org_id, &req.entity, &req.scope)?;
    let not_merged = || UaError::conflict_code("not_merged", "this entity is not merged into another");
    if merged.merged_into.is_none() {
        return Err(not_merged());
    }
    let m_id = merged.node.id.clone();
    let (merge_id, s_id) = kg::live_same_as_from(tx, org_id, &m_id)?.ok_or_else(not_merged)?;
    let survivor = get_visible(tx, org_id, &s_id, &req.scope)?;
    if survivor.merged_into.is_some() {
        return Err(UaError::conflict_code(
            "survivor_merged",
            "the entity this one was merged into has itself been merged since; unmerge that one first",
        ));
    }
    let moves = kg::merge_moves(tx, org_id, &merge_id)?;

    // Scope: every fact this unmerge moves back must be visible.
    for mv in &moves {
        let visible = match (mv.row_kind.as_str(), mv.new_id.as_deref()) {
            ("edge", Some(new)) => match kg::fetch_fact_edge(tx, org_id, new)? {
                Some(row) if row.valid_to.is_none() => {
                    facts::fact_visible(tx, org_id, Some(&row), None, &req.scope)?
                }
                _ => true,
            },
            ("edge", None) => match kg::fetch_fact_edge(tx, org_id, &mv.old_id)? {
                Some(row) => facts::fact_visible(tx, org_id, Some(&row), None, &req.scope)?,
                None => true,
            },
            ("literal", Some(new)) => match kg::fetch_literal(tx, org_id, new)? {
                Some(row) if row.valid_to.is_none() => {
                    facts::fact_visible(tx, org_id, None, Some(&row), &req.scope)?
                }
                _ => true,
            },
            ("literal", None) => match kg::fetch_literal(tx, org_id, &mv.old_id)? {
                Some(row) => facts::fact_visible(tx, org_id, None, Some(&row), &req.scope)?,
                None => true,
            },
            _ => true,
        };
        if !visible {
            return Err(scope_denied());
        }
    }

    let at = ua_core::time::now();
    tx.close_edge(org_id, &merge_id, &at)?.ok_or_else(|| UaError::internal("the merge edge vanished"))?;
    if !ua_store::graph::set_entity_merged_into(tx, org_id, &m_id, None, &at)? {
        return Err(UaError::internal("the merged entity vanished"));
    }

    let still_redirected = kg::entities_merged_into(tx, org_id, &s_id)?;
    let mut redirects_restored = 0usize;
    for mv in moves.iter().filter(|m| m.row_kind == "redirect") {
        if still_redirected.contains(&mv.old_id) {
            ua_store::graph::set_entity_merged_into(tx, org_id, &mv.old_id, Some(&m_id), &at)?;
            redirects_restored += 1;
        }
    }

    // Names: retire the copies first (keys are unique among live keys), then
    // write the merged entity's names back as new rows.
    let name_moves: Vec<_> = moves.iter().filter(|m| m.row_kind == "name").collect();
    for mv in &name_moves {
        if let Some(new) = mv.new_id.as_deref()
            && let Some(copy) = kg::fetch_alias(tx, org_id, new)?
            && copy.retired_at.is_none()
        {
            kg::retire_alias(tx, org_id, &copy.id, &at)?;
        }
    }
    let mut names_restored = 0usize;
    let current = kg::live_aliases(tx, org_id, &m_id)?;
    for mv in &name_moves {
        let Some(old) = kg::fetch_alias(tx, org_id, &mv.old_id)? else { continue };
        if carries(&current, &old.kind, &old.alias_norm) {
            continue;
        }
        kg::insert_alias(tx, &name_copy(&old, &m_id, &old.kind, &at))?;
        names_restored += 1;
    }

    // Facts.
    let (mut facts_restored, mut literals_restored, mut facts_kept_closed) = (0usize, 0usize, 0usize);
    let unmerge_meta =
        |raw: &str, from: &str| with_meta(raw, json!({ "restored_from": from, "unmerge": merge_id }));
    let mut org_preds = None;
    for mv in moves.iter().filter(|m| m.row_kind == "edge") {
        let Some(old) = kg::fetch_fact_edge(tx, org_id, &mv.old_id)? else { continue };
        let (template, source_from) = match mv.new_id.as_deref() {
            Some(new) => {
                let Some(succ) = kg::fetch_fact_edge(tx, org_id, new)? else { continue };
                if succ.valid_to.is_some() {
                    facts_kept_closed += 1;
                    continue;
                }
                tx.close_edge(org_id, &succ.id, &at)?
                    .ok_or_else(|| UaError::internal("a moved fact vanished"))?;
                (succ.clone(), succ.id)
            }
            None => (old.clone(), old.id.clone()),
        };
        let (Some((src_id, src_class)), Some((dst_id, dst_class))) = (
            resolve_unmerge_endpoint(tx, org_id, &old.src_id, &m_id, &merged.class_id, &req.scope)?,
            resolve_unmerge_endpoint(tx, org_id, &old.dst_id, &m_id, &merged.class_id, &req.scope)?,
        ) else {
            facts_kept_closed += 1;
            continue;
        };
        if src_id == dst_id
            || kg::find_live_fact_edge(tx, org_id, &src_id, &dst_id, &template.predicate_id)?.is_some()
        {
            facts_kept_closed += 1;
            continue;
        }
        if src_id != old.src_id || dst_id != old.dst_id {
            let (domain, range_class) =
                predicate_endpoints(tx, org_id, &mut org_preds, &template.predicate_id)?;
            let src_ok = ontology::is_subclass_of(tx, org_id, &src_class, &domain)?;
            let dst_ok = match range_class {
                Some(ref range) => ontology::is_subclass_of(tx, org_id, &dst_class, range)?,
                None => false,
            };
            if !src_ok || !dst_ok {
                facts_kept_closed += 1;
                continue;
            }
        }
        // The successor may have been accepted since the merge: take its
        // state and content, with the restored (canonicalized) endpoints.
        let next = edge_successor(&template, &src_id, &dst_id, unmerge_meta(&old.meta_json, &old.id), &at);
        kg::insert_fact_edge(tx, &next)?;
        copy_live_sources(tx, org_id, (Some(&source_from), None), (Some(&next.id), None), &at)?;
        facts_restored += 1;
    }
    for mv in moves.iter().filter(|m| m.row_kind == "literal") {
        let Some(old) = kg::fetch_literal(tx, org_id, &mv.old_id)? else { continue };
        let (template, source_from) = match mv.new_id.as_deref() {
            Some(new) => {
                let Some(succ) = kg::fetch_literal(tx, org_id, new)? else { continue };
                if succ.valid_to.is_some() {
                    facts_kept_closed += 1;
                    continue;
                }
                if !kg::close_literal(tx, org_id, &succ.id, &at)? {
                    return Err(UaError::internal("a moved literal fact vanished"));
                }
                (succ.clone(), succ.id)
            }
            None => (old.clone(), old.id.clone()),
        };
        let next = literal_successor(&template, &m_id, unmerge_meta(&old.meta_json, &old.id), &at);
        kg::insert_literal(tx, &next)?;
        copy_live_sources(tx, org_id, (None, Some(&source_from)), (None, Some(&next.id)), &at)?;
        literals_restored += 1;
    }

    let outcome = UnmergeOutcome {
        merge_id: merge_id.clone(),
        entity_id: m_id,
        survivor_id: s_id,
        names_restored,
        facts_restored,
        literals_restored,
        facts_kept_closed,
        redirects_restored,
    };
    let counts = json!({
        "names_restored": names_restored,
        "facts_restored": facts_restored,
        "literals_restored": literals_restored,
        "facts_kept_closed": facts_kept_closed,
        "redirects_restored": redirects_restored,
    });
    let payload = event_payload(org_id, &merge_id, &survivor, &merged, counts);
    kg::record_kg_event(tx, org_id, EVENT_ENTITY_UNMERGED, payload, entity::originator(org_id, &req.writer))?;
    Ok(outcome)
}
