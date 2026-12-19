//! Entity resolution tier 3 (fuzzy trigram + optional embedding candidates,
//! deterministic multi-signal scoring) and tier 4 (proposed `same_as` edge
//! emission) (`docs/knowledge-graph.md`, "Entities and resolution", slice K7,
//! task #3149).
//!
//! Tier 3 runs ONLY after tiers 1 (exact key) and 2 (exact unique normalized
//! alias within class & visibility partition) did not uniquely resolve the
//! mention:
//! - Candidate retrieval queries `graph_node_aliases_fts` (trigram FTS5)
//!   joined strictly on `retired_at IS NULL`, live unmerged entities of
//!   compatible classes, visible in `scope`, and in the exact same visibility
//!   partition (`visibility`, `team_id`, `owner_type`, `owner_id`).
//! - Candidates are scored deterministically from alias similarity (trigram
//!   Dice, Levenshtein similarity, and prefix containment), class
//!   compatibility, shared visible 1-hop neighbours, shared visible source
//!   episodes, and optional embedding cosine similarity (supplied by callers
//!   without pulling `ua-memory` into `ua-graph`).
//! - Tier 3 scores are bounded below `0.97` (`TIER3_MAX_SCORE = 0.96`),
//!   preserving `docs/knowledge-graph.md`'s rule that the default
//!   `merge_auto = 0.97` is reached only by tiers 1 and 2.
//! - Every candidate scoring `>= thresholds.merge_review` receives a
//!   `state = 'proposed'` `same_as` edge for human/curator review (up to
//!   [`MAX_PROPOSED_MERGES`]), deduplicated against live `same_as` edges.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use serde::Serialize;
use serde_json::json;
use ua_core::UaResult;
use ua_store::WriteTx;
use ua_store::graph::VisibilityScope;
use ua_store::kg::{self, EntityRow, NewProposedSameAsEdge, NodePartition};
use ulid::Ulid;

use crate::entity::{self, EntityInput, Resolution, ResolveRequest, Tier};
use crate::ontology::{self, ListFilter};
use crate::types::Visibility;

/// Maximum trigram FTS candidates pulled per mention name.
pub const MAX_TIER3_CANDIDATES: usize = 25;
/// Maximum proposed `same_as` edges written per entity resolution.
pub const MAX_PROPOSED_MERGES: usize = 5;
/// Maximum neighbours/episodes loaded per entity for context overlap scoring.
const MAX_CONTEXT_IDS: usize = 128;
/// Maximum score Tier 3 may emit so default `merge_auto = 0.97` stays
/// exclusive to tiers 1 and 2 (`docs/knowledge-graph.md`).
pub const TIER3_MAX_SCORE: f64 = 0.96;

/// Resolution tier 4 decision thresholds (from `[kg.resolution]`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolutionThresholds {
    pub merge_review: f64,
    pub merge_auto: f64,
}

impl Default for ResolutionThresholds {
    fn default() -> Self {
        Self { merge_review: 0.80, merge_auto: 0.97 }
    }
}

/// Optional contextual signals supplied by the caller for Tier 3 scoring.
#[derive(Debug, Clone, Default)]
pub struct Tier3Context {
    /// Visible entity node ids co-mentioned or linked to this mention.
    pub mention_neighbours: Vec<String>,
    /// Visible episode node ids supporting this mention.
    pub mention_episodes: Vec<String>,
    /// Optional precomputed embedding cosine similarity in `[-1.0, 1.0]`
    /// keyed by candidate `node_id`.
    pub embedding_cosines: BTreeMap<String, f64>,
}

/// Deterministic feature breakdown for one Tier 3 merge candidate.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScoredCandidate {
    pub node_id: String,
    pub external_id: String,
    pub class: String,
    pub score: f64,
    pub alias_similarity: f64,
    pub class_compatibility: f64,
    pub shared_neighbours: usize,
    pub shared_episodes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedding_cosine: Option<f64>,
}

/// A proposed `same_as` edge created or found during Tier 3/4 resolution.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProposedMergeEdge {
    pub edge_id: String,
    pub src_id: String,
    pub dst_id: String,
    pub score: f64,
    pub created: bool,
}

/// Outcome of [`resolve_or_create_with_tier3`].
#[derive(Debug, Clone, Serialize)]
pub struct Tier3Resolution {
    pub resolution: Resolution,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scored_candidates: Vec<ScoredCandidate>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub proposed_merges: Vec<ProposedMergeEdge>,
}

fn char_trigrams(s: &str) -> BTreeSet<String> {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 3 {
        return BTreeSet::new();
    }
    let mut out = BTreeSet::new();
    for w in chars.windows(3) {
        out.insert(w.iter().collect());
    }
    out
}

fn trigram_dice(a: &str, b: &str) -> f64 {
    if a == b && !a.is_empty() {
        return 1.0;
    }
    let ta = char_trigrams(a);
    let tb = char_trigrams(b);
    if ta.is_empty() || tb.is_empty() {
        return 0.0;
    }
    let inter = ta.intersection(&tb).count() as f64;
    (2.0 * inter) / ((ta.len() + tb.len()) as f64)
}

fn levenshtein_similarity(a: &str, b: &str) -> f64 {
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    let max_len = ca.len().max(cb.len());
    if max_len == 0 {
        return 1.0;
    }
    let mut prev: Vec<usize> = (0..=cb.len()).collect();
    let mut curr = vec![0usize; cb.len() + 1];
    for (i, &ac) in ca.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in cb.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    1.0 - (prev[cb.len()] as f64 / max_len as f64)
}

fn prefix_containment_similarity(a: &str, b: &str) -> f64 {
    let (shorter, longer) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let slen = shorter.chars().count();
    let llen = longer.chars().count();
    if slen < 5 || llen == 0 {
        return 0.0;
    }
    if longer.starts_with(shorter) {
        let ratio = slen as f64 / llen as f64;
        return (0.72 + 0.24 * ratio).min(0.96);
    }
    0.0
}

/// Deterministic lexical similarity between two normalized entity names in
/// `[0.0, 1.0]`.
pub fn alias_similarity(a_norm: &str, b_norm: &str) -> f64 {
    if a_norm.is_empty() || b_norm.is_empty() {
        return 0.0;
    }
    if a_norm == b_norm {
        return 1.0;
    }
    let dice = trigram_dice(a_norm, b_norm);
    let lev = levenshtein_similarity(a_norm, b_norm);
    let prefix = prefix_containment_similarity(a_norm, b_norm);
    let blended = 0.35 * dice + 0.65 * lev;
    blended.max(prefix).clamp(0.0, 1.0)
}

fn jaccard_overlap(a: &BTreeSet<String>, b: &BTreeSet<String>) -> (usize, f64) {
    if a.is_empty() || b.is_empty() {
        return (0, 0.0);
    }
    let shared = a.intersection(b).count();
    if shared == 0 {
        return (0, 0.0);
    }
    let union = a.len() + b.len() - shared;
    (shared, shared as f64 / union as f64)
}

/// Deterministic Tier 3 candidate scorer combining alias similarity, class
/// compatibility, shared visible neighbours, shared visible episodes, and
/// optional embedding cosine similarity. Clamped to `[0.0, TIER3_MAX_SCORE]`.
pub fn compute_tier3_score(
    alias_sim: f64,
    class_compat: f64,
    neighbour_jaccard: f64,
    episode_jaccard: f64,
    embedding_cosine: Option<f64>,
) -> f64 {
    if class_compat <= 0.0 {
        return 0.0;
    }
    let lexical_or_semantic = match embedding_cosine {
        Some(cos) if cos.is_finite() => {
            let clamped_cos = cos.clamp(0.0, 1.0);
            alias_sim.max(0.15 * alias_sim + 0.85 * clamped_cos)
        }
        _ => alias_sim,
    };
    let raw = 0.80 * lexical_or_semantic
        + 0.16 * class_compat
        + 0.06 * neighbour_jaccard.clamp(0.0, 1.0)
        + 0.04 * episode_jaccard.clamp(0.0, 1.0);
    raw.clamp(0.0, TIER3_MAX_SCORE)
}

/// Every published class in `org_id` that is equal to, a subclass of, or a
/// superclass of `class_name`.
pub fn compatible_classes(conn: &Connection, org_id: &str, class_name: &str) -> UaResult<Vec<String>> {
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
        if cls.name == class_name
            || ontology::is_subclass_of(conn, org_id, &cls.name, class_name)?
            || ontology::is_subclass_of(conn, org_id, class_name, &cls.name)?
        {
            out.push(cls.name);
        }
    }
    if out.is_empty() {
        out.push(class_name.to_string());
    }
    Ok(out)
}

fn partition_of(input: &EntityInput) -> NodePartition<'_> {
    let (team_id, owner_type, owner_id) = match input.visibility {
        Visibility::Org => (None, None, None),
        Visibility::Team => (input.team_id.as_deref(), None, None),
        Visibility::Private => (None, input.owner_type.map(|o| o.as_str()), input.owner_id.as_deref()),
    };
    NodePartition { visibility: input.visibility.as_str(), team_id, owner_type, owner_id }
}

/// Gather visible, same-partition Tier 3 candidate entities for `input` using
/// trigram FTS5 (`retired_at IS NULL`) plus any pre-seeded candidate node ids.
pub fn find_tier3_candidates(
    conn: &Connection,
    org_id: &str,
    input: &EntityInput,
    exclude_node_id: Option<&str>,
    seed_external_ids: &[String],
    scope: &VisibilityScope,
) -> UaResult<Vec<EntityRow>> {
    let class_name = ontology::published_class(conn, org_id, input.class.trim())?.name;
    let compat = compatible_classes(conn, org_id, &class_name)?;
    let partition = partition_of(input);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    for ext in seed_external_ids {
        if let Some(row) = kg::get_entity(conn, org_id, ext, scope)? {
            if row.merged_into.is_some() || exclude_node_id == Some(row.node.id.as_str()) {
                continue;
            }
            if row.node.visibility == partition.visibility
                && row.node.team_id.as_deref() == partition.team_id
                && row.node.owner_type.as_deref() == partition.owner_type
                && row.node.owner_id.as_deref() == partition.owner_id
                && seen.insert(row.node.id.clone())
            {
                out.push(row);
            }
        }
    }

    for raw_name in std::iter::once(&input.label).chain(input.aliases.iter()) {
        let trimmed = raw_name.trim();
        if trimmed.chars().count() < 3 {
            continue;
        }
        let rows = kg::find_trigram_alias_candidates(
            conn,
            org_id,
            &compat,
            trimmed,
            exclude_node_id,
            scope,
            partition,
            MAX_TIER3_CANDIDATES,
        )?;
        for row in rows {
            if seen.insert(row.node.id.clone()) {
                out.push(row);
            }
            if out.len() >= MAX_TIER3_CANDIDATES {
                return Ok(out);
            }
        }
    }
    Ok(out)
}

/// Run Tiers 1 & 2 via [`entity::resolve_or_create`], and when a new entity is
/// created (not matched by key or unique exact alias), run Tier 3 fuzzy
/// candidate scoring and Tier 4 proposed `same_as` edge emission.
pub fn resolve_or_create_with_tier3(
    tx: &mut WriteTx<'_>,
    req: ResolveRequest,
    thresholds: ResolutionThresholds,
    ctx: &Tier3Context,
) -> UaResult<Tier3Resolution> {
    let org_id = req.org_id.clone();
    let input = req.input.clone();
    let writer = req.writer.clone();
    let scope = req.scope.clone();

    let resolution = entity::resolve_or_create(tx, req)?;
    if resolution.tier != Tier::Created {
        return Ok(Tier3Resolution {
            resolution,
            scored_candidates: Vec::new(),
            proposed_merges: Vec::new(),
        });
    }

    let created_id = resolution.entity.id.clone();
    let created_class = resolution.entity.class.clone();
    let mention_norms: Vec<String> = std::iter::once(entity::normalize(&input.label))
        .chain(input.aliases.iter().map(|a| entity::normalize(a)))
        .filter(|s| !s.is_empty())
        .collect();
    let mention_has_keys = !input.keys.is_empty();

    let mut candidate_rows =
        find_tier3_candidates(tx, &org_id, &input, Some(&created_id), &resolution.candidates, &scope)?;

    // Also include any candidate explicitly supplied in `embedding_cosines`
    // (for semantic-only matches with low lexical overlap such as "K8s" vs
    // "Kubernetes"), strictly filtered to visible, unmerged, compatible-class
    // entities in the exact same visibility partition.
    let partition = partition_of(&input);
    let compat = compatible_classes(tx, &org_id, &created_class)?;
    let mut existing_ids: BTreeSet<String> = candidate_rows.iter().map(|r| r.node.id.clone()).collect();
    for cand_id in ctx.embedding_cosines.keys() {
        if cand_id == &created_id || existing_ids.contains(cand_id) {
            continue;
        }
        if let Some(row) = kg::get_entity(tx, &org_id, cand_id, &scope)?
            && row.merged_into.is_none()
            && compat.iter().any(|c| c == &row.class_id)
            && row.node.visibility == partition.visibility
            && row.node.team_id.as_deref() == partition.team_id
            && row.node.owner_type.as_deref() == partition.owner_type
            && row.node.owner_id.as_deref() == partition.owner_id
        {
            existing_ids.insert(row.node.id.clone());
            candidate_rows.push(row);
        }
    }

    let mention_neighbours: BTreeSet<String> = ctx.mention_neighbours.iter().cloned().collect();
    let mention_episodes: BTreeSet<String> = ctx.mention_episodes.iter().cloned().collect();

    let mut scored = Vec::new();
    for cand in candidate_rows {
        let live_names = kg::live_aliases(tx, &org_id, &cand.node.id)?;
        // Keys are exact identifiers: if the mention supplied keys and none
        // matched in Tier 1, never propose merging with an entity holding its
        // own keys.
        if mention_has_keys && live_names.iter().any(|a| a.kind == "key") {
            continue;
        }
        let mut best_alias_sim = 0.0f64;
        for m in &mention_norms {
            for a in live_names.iter().filter(|a| a.kind == "label" || a.kind == "alias") {
                let sim = alias_similarity(m, &a.alias_norm);
                if sim > best_alias_sim {
                    best_alias_sim = sim;
                }
            }
        }
        let class_compat = if cand.class_id == created_class {
            1.0
        } else if ontology::is_subclass_of(tx, &org_id, &cand.class_id, &created_class)?
            || ontology::is_subclass_of(tx, &org_id, &created_class, &cand.class_id)?
        {
            0.85
        } else {
            0.0
        };
        if class_compat <= 0.0 {
            continue;
        }

        let cand_neighbours: BTreeSet<String> = if mention_neighbours.is_empty() {
            BTreeSet::new()
        } else {
            kg::list_visible_entity_neighbours(tx, &org_id, &cand.node.id, &scope, MAX_CONTEXT_IDS)?
                .into_iter()
                .collect()
        };
        let (shared_neighbours, neighbour_jaccard) = jaccard_overlap(&mention_neighbours, &cand_neighbours);

        let cand_episodes: BTreeSet<String> = if mention_episodes.is_empty() {
            BTreeSet::new()
        } else {
            kg::list_visible_entity_episodes(tx, &org_id, &cand.node.id, &scope, MAX_CONTEXT_IDS)?
                .into_iter()
                .collect()
        };
        let (shared_episodes, episode_jaccard) = jaccard_overlap(&mention_episodes, &cand_episodes);

        let embedding_cosine = ctx.embedding_cosines.get(&cand.node.id).copied();
        let score = compute_tier3_score(
            best_alias_sim,
            class_compat,
            neighbour_jaccard,
            episode_jaccard,
            embedding_cosine,
        );
        scored.push(ScoredCandidate {
            node_id: cand.node.id,
            external_id: cand.node.external_id,
            class: cand.class_id,
            score,
            alias_similarity: best_alias_sim,
            class_compatibility: class_compat,
            shared_neighbours,
            shared_episodes,
            embedding_cosine,
        });
    }

    scored.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });

    let mut proposed_merges = Vec::new();
    let now = ua_core::time::now();
    for cand in scored.iter().filter(|c| c.score >= thresholds.merge_review).take(MAX_PROPOSED_MERGES) {
        if let Some(existing_id) = kg::live_same_as_between(tx, &org_id, &created_id, &cand.node_id)? {
            proposed_merges.push(ProposedMergeEdge {
                edge_id: existing_id,
                src_id: created_id.clone(),
                dst_id: cand.node_id.clone(),
                score: cand.score,
                created: false,
            });
            continue;
        }
        let edge_id = Ulid::generate().to_string();
        let meta = json!({
            "tier": 3,
            "score": cand.score,
            "alias_similarity": cand.alias_similarity,
            "class_compatibility": cand.class_compatibility,
            "shared_neighbours": cand.shared_neighbours,
            "shared_episodes": cand.shared_episodes,
            "embedding_cosine": cand.embedding_cosine,
            "merge_review_threshold": thresholds.merge_review,
            "merge_auto_threshold": thresholds.merge_auto,
        })
        .to_string();
        kg::insert_proposed_same_as_edge(
            tx,
            &NewProposedSameAsEdge {
                id: edge_id.clone(),
                org_id: org_id.clone(),
                src_id: created_id.clone(),
                dst_id: cand.node_id.clone(),
                asserted_by: writer.principal.as_str().to_string(),
                asserted_by_kind: writer.kind.as_str().to_string(),
                source_kind: writer.source_kind.as_str().to_string(),
                source_ref: writer.source_ref.trim().to_string(),
                meta_json: meta,
                at: now.clone(),
            },
        )?;
        proposed_merges.push(ProposedMergeEdge {
            edge_id,
            src_id: created_id.clone(),
            dst_id: cand.node_id.clone(),
            score: cand.score,
            created: true,
        });
    }

    Ok(Tier3Resolution { resolution, scored_candidates: scored, proposed_merges })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scorer_distinguishes_near_duplicates_from_unrelated_names() {
        let abbrev = alias_similarity("acme corp", "acme corporation");
        let typo = alias_similarity("alice smith", "alice smyth");
        let unrelated = alias_similarity("acme corp", "beta corp");
        assert!(abbrev >= 0.80, "abbrev={abbrev}");
        assert!(typo >= 0.78, "typo={typo}");
        assert!(unrelated < 0.65, "unrelated={unrelated}");

        let score_abbrev = compute_tier3_score(abbrev, 1.0, 0.0, 0.0, None);
        let score_unrelated = compute_tier3_score(unrelated, 1.0, 0.0, 0.0, None);
        assert!((0.80..0.97).contains(&score_abbrev), "score_abbrev={score_abbrev}");
        assert!(score_unrelated < 0.80, "score_unrelated={score_unrelated}");
    }

    #[test]
    fn scorer_is_capped_below_default_merge_auto_and_accepts_embedding_boost() {
        let exact_max = compute_tier3_score(1.0, 1.0, 1.0, 1.0, Some(1.0));
        assert!(exact_max <= TIER3_MAX_SCORE);
        const { assert!(TIER3_MAX_SCORE < 0.97) };

        let semantic_boost = compute_tier3_score(0.15, 1.0, 0.0, 0.0, Some(0.95));
        assert!(semantic_boost >= 0.80, "semantic_boost={semantic_boost}");
    }
}
