//! Knowledge-graph communities and summaries (`docs/knowledge-graph.md`,
//! "Communities", slice K8, task #3150).
//!
//! A scheduled job runs a deterministic seeded Leiden community detection over
//! **org-visible** active entity-to-entity facts, weighted by confidence, and
//! writes `community` nodes with `member_of` edges and a deterministic summary.
//!
//! # Invariants
//!
//! - **Visibility:** only facts readable by the whole organization shape a
//!   community. Team/private facts or sources are excluded by the store query,
//!   and the summary is built only from the included facts.
//! - **Versioned:** a rebuild closes every live `member_of` edge first and
//!   writes a new run's nodes/edges with `valid_from = now`, so historical
//!   `as_of` reads see the communities of that time.
//! - **Stable rerun:** identical input produces an identical partition and
//!   fingerprint; when the current live run has that fingerprint the rebuild
//!   is a no-op (no writes, no ledger event).
//! - **Bounded:** at most [`MAX_COMMUNITY_FACTS`] facts and
//!   [`MAX_COMMUNITY_ENTITIES`] entities enter a run; truncation is reported.
//! - **ORG-EVENT-DEFAULT:** outside the default organization the
//!   `agent.kg.communities_rebuilt` payload carries ids and counts only.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{DEFAULT_ORG, UaError, UaResult};
use ua_store::WriteTx;
use ua_store::graph::{GraphRead, GraphRepo, VisibilityScope};
use ua_store::kg;
use ua_store::kg_communities as kgc;
use ulid::Ulid;

use crate::types::{
    AssertedByKind, EdgeKind, EdgeState, NodeKind, PrincipalId, Provenance, SourceKind, Visibility,
};
use crate::write::{AssertEdgeRequest, CycleCheckPolicy, EnsureNodeRequest, assert_edge, graph_node_ensure};

/// Ledger channel emitted once per committed community rebuild.
pub const EVENT_COMMUNITIES_REBUILT: &str = "agent.kg.communities_rebuilt";

/// Deterministic algorithm identifier stamped into community metadata.
pub const COMMUNITY_ALGORITHM: &str = "leiden";

/// Format version of the partition/summary algorithm.
pub const COMMUNITY_ALGORITHM_VERSION: &str = "1";

/// Maximum org-visible facts scanned per rebuild (`truncated = true` beyond).
pub const MAX_COMMUNITY_FACTS: usize = 20_000;

/// Maximum distinct entities that may take part in one rebuild.
pub const MAX_COMMUNITY_ENTITIES: usize = 2_000;

/// Default modularity resolution parameter.
pub const DEFAULT_RESOLUTION: f64 = 1.0;

/// Fixed deterministic RNG seed for the seeded Leiden implementation.
pub const DEFAULT_SEED: u64 = 0x9E37_79B9_7F4A_7C15;

const MAX_LEIDEN_LEVELS: usize = 20;
const MAX_LOCAL_PASSES: usize = 50;
const MAX_FACT_IDS_IN_META: usize = 200;
const MAX_SUMMARY_TEXT_BYTES: usize = 1_500;
const MAX_META_JSON_BYTES: usize = 8_000;

/// Request to rebuild the communities of one organization.
#[derive(Debug, Clone)]
pub struct RebuildCommunitiesRequest {
    pub org_id: String,
    /// RFC 3339 timestamp used for `valid_from`/`valid_to` stamps and the event.
    pub now: String,
    /// Modularity resolution parameter (`gamma`).
    pub resolution: f64,
    /// Seeded RNG seed (fixed default keeps reruns stable).
    pub seed: u64,
    pub max_facts: usize,
    pub max_entities: usize,
    pub max_nodes_per_org: u64,
    pub max_edges_per_org: u64,
    pub max_live_edges_per_node: u64,
}

impl RebuildCommunitiesRequest {
    pub fn for_org(org_id: impl Into<String>, now: impl Into<String>) -> Self {
        Self {
            org_id: org_id.into(),
            now: now.into(),
            resolution: DEFAULT_RESOLUTION,
            seed: DEFAULT_SEED,
            max_facts: MAX_COMMUNITY_FACTS,
            max_entities: MAX_COMMUNITY_ENTITIES,
            max_nodes_per_org: 500_000,
            max_edges_per_org: 2_000_000,
            max_live_edges_per_node: 5_000,
        }
    }
}

/// Summary of one rebuild attempt.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RebuildCommunitiesReport {
    pub org_id: String,
    /// `true` when a new run was written; `false` when the graph was unchanged.
    pub rebuilt: bool,
    /// Machine-readable reason (`rebuilt`, `unchanged`, `empty_graph`).
    pub reason: String,
    pub run_id: Option<String>,
    pub communities: usize,
    pub members: usize,
    pub facts_considered: usize,
    pub facts_truncated: bool,
    pub entities_truncated: bool,
    pub edges_closed: usize,
    pub fingerprint: String,
}

/// One deterministic community summary stored in the community node's
/// `meta_json`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CommunitySummary {
    pub kind: &'static str,
    pub version: &'static str,
    pub algorithm: &'static str,
    pub generated: bool,
    pub summary: String,
    pub member_count: usize,
    pub fact_count: usize,
    pub top_entities: Vec<TopEntity>,
    pub top_predicates: Vec<TopPredicate>,
    pub date_range: Option<DateRange>,
    pub fact_ids: Vec<String>,
    pub facts_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TopEntity {
    pub entity_id: String,
    pub label: String,
    pub score: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TopPredicate {
    pub predicate: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DateRange {
    pub from: String,
    pub to: String,
}

// ---------------------------------------------------------------------------
// Deterministic seeded PRNG (SplitMix64)
// ---------------------------------------------------------------------------

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn shuffle(&mut self, items: &mut [usize]) {
        for i in (1..items.len()).rev() {
            let j = (self.next_u64() % (i as u64 + 1)) as usize;
            items.swap(i, j);
        }
    }
}

// ---------------------------------------------------------------------------
// Weighted undirected level graph for Leiden
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LevelGraph {
    /// Adjacency without self loops (`adj[i]` sorted by neighbor id).
    adj: Vec<BTreeMap<usize, f64>>,
    /// Weight of edges wholly inside each super-node.
    self_w: Vec<f64>,
}

impl LevelGraph {
    fn from_edges(node_count: usize, edges: &[(usize, usize, f64)]) -> Self {
        let mut adj = vec![BTreeMap::new(); node_count];
        for &(u, v, w) in edges {
            if u == v || w <= 0.0 {
                continue;
            }
            *adj[u].entry(v).or_insert(0.0) += w;
            *adj[v].entry(u).or_insert(0.0) += w;
        }
        Self { adj, self_w: vec![0.0; node_count] }
    }

    fn node_count(&self) -> usize {
        self.adj.len()
    }

    fn degree(&self, i: usize) -> f64 {
        self.adj[i].values().sum::<f64>() + 2.0 * self.self_w[i]
    }

    fn total_weight(&self) -> f64 {
        let mut sum = 0.0;
        for (i, nbrs) in self.adj.iter().enumerate() {
            sum += nbrs.values().sum::<f64>() / 2.0;
            sum += self.self_w[i];
        }
        sum
    }

    fn internal_weight(&self, i: usize, comm: &[usize], label: usize) -> f64 {
        let mut w = self.self_w[i];
        for (&j, &wij) in &self.adj[i] {
            if comm[j] == label {
                w += wij;
            }
        }
        w
    }

    fn normalize_partition(part: &[usize]) -> Vec<usize> {
        let mut order: Vec<usize> = (0..part.len()).collect();
        order.sort_by_key(|&i| (part[i], i));
        let mut map: BTreeMap<usize, usize> = BTreeMap::new();
        let mut out = vec![0usize; part.len()];
        for i in order {
            let next = map.len();
            let id = *map.entry(part[i]).or_insert(next);
            out[i] = id;
        }
        out
    }

    /// One local-moving sweep over communities; when `restrict_to_orig` is set
    /// (Leiden refinement), merging is restricted to nodes with the same
    /// original community label.
    fn local_moving(
        &self,
        init: &[usize],
        resolution: f64,
        rng: &mut SplitMix64,
        restrict_to_orig: Option<&[usize]>,
    ) -> Vec<usize> {
        let n = self.node_count();
        let m = self.total_weight();
        if n == 0 || m <= 0.0 {
            return init.to_vec();
        }
        let m2 = 2.0 * m;
        let m2_sq = m2 * m2;
        let degree: Vec<f64> = (0..n).map(|i| self.degree(i)).collect();
        let mut comm: Vec<usize> = init.to_vec();
        let mut tot: BTreeMap<usize, f64> = BTreeMap::new();
        for i in 0..n {
            *tot.entry(comm[i]).or_insert(0.0) += degree[i];
        }
        let mut order: Vec<usize> = (0..n).collect();

        for _pass in 0..MAX_LOCAL_PASSES {
            rng.shuffle(&mut order);
            let mut moved = false;
            for &i in &order {
                let cur = comm[i];
                let k_i = degree[i];
                let tot_cur = *tot.get(&cur).unwrap_or(&0.0);
                let tot_cur_after = tot_cur - k_i;
                let k_i_cur = self.internal_weight(i, &comm, cur);
                let remove_term = -2.0 * k_i_cur / m2
                    + resolution * (tot_cur * tot_cur - tot_cur_after * tot_cur_after) / m2_sq;

                // Candidate communities: current community plus neighbor communities.
                let mut candidates: BTreeSet<usize> = BTreeSet::new();
                candidates.insert(cur);
                for &j in self.adj[i].keys() {
                    if let Some(orig) = restrict_to_orig
                        && orig[j] != orig[i]
                    {
                        continue;
                    }
                    candidates.insert(comm[j]);
                }

                let mut best_label = cur;
                let mut best_delta = 0.0f64;
                for cand in candidates {
                    if cand == cur {
                        continue;
                    }
                    let tot_b = *tot.get(&cand).unwrap_or(&0.0);
                    let k_i_b = self.internal_weight(i, &comm, cand);
                    let add_term = 2.0 * k_i_b / m2
                        - resolution * ((tot_b + k_i) * (tot_b + k_i) - tot_b * tot_b) / m2_sq;
                    let delta = remove_term + add_term;
                    if delta > best_delta + 1e-12
                        || ((delta - best_delta).abs() <= 1e-12 && delta > 1e-12 && cand < best_label)
                    {
                        best_delta = delta;
                        best_label = cand;
                    }
                }

                if best_label != cur {
                    *tot.entry(cur).or_insert(0.0) -= k_i;
                    if tot.get(&cur).is_some_and(|v| v.abs() < 1e-12) {
                        tot.remove(&cur);
                    }
                    *tot.entry(best_label).or_insert(0.0) += k_i;
                    comm[i] = best_label;
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }
        comm
    }

    /// Leiden refinement: split each community into connected well-connected
    /// sub-communities by running local moving from singletons restricted to
    /// its original community.
    fn refine(&self, part: &[usize], resolution: f64, rng: &mut SplitMix64) -> Vec<usize> {
        let singletons: Vec<usize> = (0..self.node_count()).collect();
        let refined = self.local_moving(&singletons, resolution, rng, Some(part));
        Self::normalize_partition(&refined)
    }

    /// Aggregate nodes by `cluster_of` (dense ids in `0..k`).
    fn aggregate(&self, cluster_of: &[usize], k: usize) -> Self {
        let mut adj = vec![BTreeMap::new(); k];
        let mut self_w = vec![0.0; k];
        for i in 0..self.node_count() {
            self_w[cluster_of[i]] += self.self_w[i];
            for (&j, &w) in &self.adj[i] {
                if j < i {
                    continue;
                }
                let a = cluster_of[i];
                let b = cluster_of[j];
                if a == b {
                    self_w[a] += w;
                } else {
                    *adj[a].entry(b).or_insert(0.0) += w;
                    *adj[b].entry(a).or_insert(0.0) += w;
                }
            }
        }
        Self { adj, self_w }
    }
}

/// Deterministic seeded Leiden partition over an undirected weighted graph.
///
/// Returns dense community labels in `0..k` ordered by smallest member index.
/// Runs with fixed seed and deterministic iteration order, so equal input
/// always yields the same partition.
pub fn leiden_partition(
    node_count: usize,
    edges: &[(usize, usize, f64)],
    resolution: f64,
    seed: u64,
) -> Vec<usize> {
    if node_count == 0 {
        return Vec::new();
    }
    let mut level = LevelGraph::from_edges(node_count, edges);
    let mut orig_to_level: Vec<usize> = (0..node_count).collect();
    let mut part: Vec<usize> = (0..node_count).collect();

    for level_idx in 0..MAX_LEIDEN_LEVELS {
        let level_seed = seed ^ (level_idx as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut rng_move = SplitMix64::new(level_seed);
        let mut rng_refine = SplitMix64::new(level_seed ^ 0xA5A5_A5A5_A5A5_A5A5);

        let moved = level.local_moving(&part, resolution, &mut rng_move, None);
        let moved = LevelGraph::normalize_partition(&moved);
        let refined = level.refine(&moved, resolution, &mut rng_refine);

        let cluster_count = refined.iter().copied().max().map_or(0, |m| m + 1);
        if cluster_count >= level.node_count() {
            // No aggregation possible: the current partition is final.
            part = moved;
            break;
        }

        // Map refined clusters to a coarse initial partition inherited from
        // the moved partition (refinement never crosses a community).
        let mut cluster_part: Vec<Option<usize>> = vec![None; cluster_count];
        for i in 0..level.node_count() {
            let c = refined[i];
            match cluster_part[c] {
                Some(prev) => {
                    debug_assert_eq!(prev, moved[i]);
                }
                None => cluster_part[c] = Some(moved[i]),
            }
        }
        let coarse_init: Vec<usize> = cluster_part.into_iter().map(|p| p.unwrap_or(0)).collect();
        let coarse_init = LevelGraph::normalize_partition(&coarse_init);

        let agg = level.aggregate(&refined, cluster_count);
        for slot in &mut orig_to_level {
            *slot = refined[*slot];
        }
        part = coarse_init;
        level = agg;
    }

    let mapped: Vec<usize> = (0..node_count).map(|i| part[orig_to_level[i]]).collect();
    LevelGraph::normalize_partition(&mapped)
}

// ---------------------------------------------------------------------------
// Summaries
// ---------------------------------------------------------------------------

fn pagerank(n: usize, adj: &[BTreeMap<usize, f64>], self_w: &[f64]) -> Vec<f64> {
    if n == 0 {
        return Vec::new();
    }
    let damping = 0.85;
    let degree: Vec<f64> = (0..n).map(|i| adj[i].values().sum::<f64>() + 2.0 * self_w[i]).collect();
    let mut rank = vec![1.0 / n as f64; n];
    for _ in 0..30 {
        let mut next = vec![(1.0 - damping) / n as f64; n];
        for i in 0..n {
            if degree[i] <= 0.0 {
                // Dangling node distributes equally.
                let share = damping * rank[i] / n as f64;
                for v in &mut next {
                    *v += share;
                }
                continue;
            }
            let base = damping * rank[i] / degree[i];
            for (&j, &w) in &adj[i] {
                next[j] += base * w;
            }
            // Self loops contribute twice back to i.
            if self_w[i] > 0.0 {
                next[i] += base * (2.0 * self_w[i]);
            }
        }
        rank = next;
    }
    rank
}

fn effective_date(fact: &kgc::CommunityFactEdge) -> Option<&str> {
    fact.world_from.as_deref().or(Some(fact.valid_from.as_str()))
}

fn truncate_utf8_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Build the deterministic summary for one community given its member node
/// indexes and internal facts.
fn build_summary(
    members: &[usize],
    entity_ids: &[String],
    labels: &BTreeMap<String, String>,
    internal_facts: &[&kgc::CommunityFactEdge],
) -> CommunitySummary {
    let mut local: BTreeMap<usize, usize> = BTreeMap::new();
    for (li, &gi) in members.iter().enumerate() {
        local.insert(gi, li);
    }
    let mut adj = vec![BTreeMap::new(); members.len()];
    let mut self_w = vec![0.0; members.len()];
    // Use an explicit local edge pass from `internal_facts` with an index map.
    adj.iter_mut().for_each(|m| m.clear());
    self_w.iter_mut().for_each(|w| *w = 0.0);
    let mut fact_index: BTreeMap<&str, usize> = BTreeMap::new();
    for (li, &gi) in members.iter().enumerate() {
        fact_index.insert(entity_ids[gi].as_str(), li);
    }
    for f in internal_facts {
        let (Some(&a), Some(&b)) = (fact_index.get(f.src_id.as_str()), fact_index.get(f.dst_id.as_str()))
        else {
            continue;
        };
        if a == b {
            self_w[a] += f.confidence.max(0.0);
        } else {
            *adj[a].entry(b).or_insert(0.0) += f.confidence.max(0.0);
            *adj[b].entry(a).or_insert(0.0) += f.confidence.max(0.0);
        }
    }
    let ranks = pagerank(members.len(), &adj, &self_w);

    let mut top_entities: Vec<TopEntity> = members
        .iter()
        .enumerate()
        .map(|(li, &gi)| {
            let id = entity_ids[gi].clone();
            TopEntity {
                label: labels.get(&id).cloned().unwrap_or_else(|| id.clone()),
                entity_id: id,
                score: (ranks[li] * 1_000_000.0).round() / 1_000_000.0,
            }
        })
        .collect();
    top_entities.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.entity_id.cmp(&b.entity_id)));
    top_entities.truncate(5);

    let mut pred_counts: BTreeMap<String, usize> = BTreeMap::new();
    for f in internal_facts {
        *pred_counts.entry(f.predicate_name.clone()).or_insert(0) += 1;
    }
    let mut top_predicates: Vec<TopPredicate> =
        pred_counts.into_iter().map(|(predicate, count)| TopPredicate { predicate, count }).collect();
    top_predicates.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.predicate.cmp(&b.predicate)));
    top_predicates.truncate(5);

    let mut min_date: Option<String> = None;
    let mut max_date: Option<String> = None;
    for f in internal_facts {
        if let Some(d) = effective_date(f) {
            let d = d.to_string();
            if min_date.as_deref().is_none_or(|cur| d.as_str() < cur) {
                min_date = Some(d.clone());
            }
            if max_date.as_deref().is_none_or(|cur| d.as_str() > cur) {
                max_date = Some(d);
            }
        }
    }
    let date_range = match (min_date, max_date) {
        (Some(from), Some(to)) => Some(DateRange { from, to }),
        _ => None,
    };

    let mut fact_ids: Vec<String> = internal_facts.iter().map(|f| f.edge_id.clone()).collect();
    fact_ids.sort();
    fact_ids.dedup();
    let facts_truncated = fact_ids.len() > MAX_FACT_IDS_IN_META;
    fact_ids.truncate(MAX_FACT_IDS_IN_META);

    let entity_list = top_entities.iter().map(|e| e.label.clone()).collect::<Vec<_>>().join(", ");
    let pred_list = top_predicates
        .iter()
        .map(|p| format!("{} ({})", p.predicate, p.count))
        .collect::<Vec<_>>()
        .join(", ");
    let range_text =
        date_range.as_ref().map(|r| format!(" Time range: {} to {}.", r.from, r.to)).unwrap_or_default();
    let summary = truncate_utf8_bytes(
        &format!(
            "Community of {} entities connected by {} facts. Top entities: {}. Predicates: {}.{}",
            members.len(),
            internal_facts.len(),
            entity_list,
            pred_list,
            range_text
        ),
        MAX_SUMMARY_TEXT_BYTES,
    );

    CommunitySummary {
        kind: "community_summary",
        version: COMMUNITY_ALGORITHM_VERSION,
        algorithm: COMMUNITY_ALGORITHM,
        generated: false,
        summary,
        member_count: members.len(),
        fact_count: internal_facts.len(),
        top_entities,
        top_predicates,
        date_range,
        fact_ids,
        facts_truncated,
    }
}

fn meta_for_community(
    run_id: &str,
    fingerprint: &str,
    facts_truncated: bool,
    entities_truncated: bool,
    summary: &CommunitySummary,
) -> Value {
    json!({
        "kind": "community_summary",
        "version": COMMUNITY_ALGORITHM_VERSION,
        "run_id": run_id,
        "run_fingerprint": fingerprint,
        "algorithm": COMMUNITY_ALGORITHM,
        "generated": false,
        "summary": summary.summary,
        "member_count": summary.member_count,
        "fact_count": summary.fact_count,
        "top_entities": summary.top_entities,
        "top_predicates": summary.top_predicates,
        "date_range": summary.date_range,
        "fact_ids": summary.fact_ids,
        "facts_truncated": summary.facts_truncated || facts_truncated,
        "entities_truncated": entities_truncated,
    })
}

fn fit_meta(mut meta: Value, fact_ids_cap: &mut usize, summary_cap: &mut usize) -> UaResult<String> {
    loop {
        let raw = serde_json::to_string(&meta)?;
        if raw.len() <= MAX_META_JSON_BYTES {
            return Ok(raw);
        }
        let mut changed = false;
        // 1. Trim fact_ids.
        if let Some(Value::Array(ids)) = meta.get_mut("fact_ids")
            && ids.len() > 10
        {
            let new_len = ids.len() / 2;
            ids.truncate(new_len);
            if let Some(obj) = meta.as_object_mut() {
                obj.insert("facts_truncated".into(), Value::Bool(true));
            }
            *fact_ids_cap = new_len;
            changed = true;
        }
        if changed {
            continue;
        }
        // 2. Trim the summary text.
        if let Some(Value::String(text)) = meta.get_mut("summary")
            && text.len() > 128
        {
            let new_len = text.len() / 2;
            let trimmed = truncate_utf8_bytes(text, new_len);
            *text = trimmed;
            *summary_cap = new_len;
            changed = true;
        }
        if changed {
            continue;
        }
        // 3. Drop top entity/predicate lists.
        if let Some(obj) = meta.as_object_mut() {
            if let Some(Value::Array(list)) = obj.get_mut("top_entities")
                && list.len() > 1
            {
                list.truncate(1);
                changed = true;
            } else if let Some(Value::Array(list)) = obj.get_mut("top_predicates")
                && list.len() > 1
            {
                list.truncate(1);
                changed = true;
            }
        }
        if !changed {
            return Err(UaError::internal(
                "community summary metadata cannot fit graph node meta_json limit",
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Rebuild
// ---------------------------------------------------------------------------

/// Canonical fingerprint over the deterministic partition and summaries.
fn compute_fingerprint(
    communities: &[(Vec<String>, CommunitySummary)],
    resolution: f64,
    facts_truncated: bool,
    entities_truncated: bool,
) -> String {
    let mut h = Sha256::new();
    h.update(COMMUNITY_ALGORITHM.as_bytes());
    h.update([0u8]);
    h.update(COMMUNITY_ALGORITHM_VERSION.as_bytes());
    h.update([0u8]);
    h.update(format!("{resolution:.6}").as_bytes());
    h.update([0u8]);
    h.update([u8::from(facts_truncated), u8::from(entities_truncated)]);
    for (members, summary) in communities {
        h.update([1u8]);
        for m in members {
            h.update(m.as_bytes());
            h.update([0u8]);
        }
        h.update(summary.summary.as_bytes());
        h.update([0u8]);
        for e in &summary.top_entities {
            h.update(e.entity_id.as_bytes());
            h.update(format!("{:.6}", e.score).as_bytes());
            h.update([0u8]);
        }
        for p in &summary.top_predicates {
            h.update(p.predicate.as_bytes());
            h.update(p.count.to_string().as_bytes());
            h.update([0u8]);
        }
        for fid in &summary.fact_ids {
            h.update(fid.as_bytes());
            h.update([0u8]);
        }
    }
    hex::encode(h.finalize())
}

/// Rebuild the org-visible communities of one organization inside the caller's
/// write transaction.
pub fn rebuild_communities(
    tx: &mut WriteTx<'_>,
    req: &RebuildCommunitiesRequest,
) -> UaResult<RebuildCommunitiesReport> {
    let org_id = req.org_id.as_str();
    tx.require_org_exists(org_id)?;

    let (facts, facts_truncated) = kgc::org_visible_fact_graph(tx, org_id, req.max_facts)?;

    // Current live run fingerprint (if any) for the stable-rerun check.
    let live_memberships = kgc::live_community_memberships(tx, org_id)?;
    let live_edges = kgc::live_member_of_edges(tx, org_id)?;
    let current_fingerprint = live_memberships.iter().find_map(|m| {
        serde_json::from_str::<Value>(&m.meta_json)
            .ok()
            .and_then(|v| v.get("run_fingerprint").and_then(|f| f.as_str()).map(str::to_string))
    });

    if facts.is_empty() {
        if live_edges.is_empty() && live_memberships.is_empty() {
            return Ok(RebuildCommunitiesReport {
                org_id: org_id.to_string(),
                rebuilt: false,
                reason: "empty_graph".into(),
                run_id: None,
                communities: 0,
                members: 0,
                facts_considered: 0,
                facts_truncated,
                entities_truncated: false,
                edges_closed: 0,
                fingerprint: String::new(),
            });
        }
        let edges_closed = close_live_member_of(tx, org_id, &live_edges, &req.now)?;
        let fingerprint = compute_fingerprint(&[], req.resolution, facts_truncated, false);
        record_event(tx, org_id, None, 0, 0, facts_truncated, false, edges_closed, &fingerprint, &req.now)?;
        return Ok(RebuildCommunitiesReport {
            org_id: org_id.to_string(),
            rebuilt: true,
            reason: "rebuilt".into(),
            run_id: None,
            communities: 0,
            members: 0,
            facts_considered: 0,
            facts_truncated,
            entities_truncated: false,
            edges_closed,
            fingerprint,
        });
    }

    // Collect the distinct entities in deterministic order and bound them.
    let mut entity_set: BTreeSet<String> = BTreeSet::new();
    for f in &facts {
        entity_set.insert(f.src_id.clone());
        entity_set.insert(f.dst_id.clone());
    }
    let mut entity_ids: Vec<String> = entity_set.into_iter().collect();
    let entities_truncated = entity_ids.len() > req.max_entities;
    if entities_truncated {
        entity_ids.truncate(req.max_entities);
    }
    let index_of: BTreeMap<&str, usize> =
        entity_ids.iter().enumerate().map(|(i, id)| (id.as_str(), i)).collect();

    // Keep only facts whose endpoints both survived the entity cap.
    let usable: Vec<&kgc::CommunityFactEdge> = facts
        .iter()
        .filter(|f| index_of.contains_key(f.src_id.as_str()) && index_of.contains_key(f.dst_id.as_str()))
        .collect();

    // Aggregate undirected weights (sum of confidence over parallel facts).
    let mut agg_edges: BTreeMap<(usize, usize), f64> = BTreeMap::new();
    for f in &usable {
        let Some(&a) = index_of.get(f.src_id.as_str()) else { continue };
        let Some(&b) = index_of.get(f.dst_id.as_str()) else { continue };
        if a == b {
            continue;
        }
        let (u, v) = if a < b { (a, b) } else { (b, a) };
        *agg_edges.entry((u, v)).or_insert(0.0) += f.confidence.clamp(1e-6, 1.0);
    }
    let weighted_edges: Vec<(usize, usize, f64)> = agg_edges.iter().map(|(&(u, v), &w)| (u, v, w)).collect();

    let partition = leiden_partition(entity_ids.len(), &weighted_edges, req.resolution, req.seed);

    // Group members by community; drop singletons (an entity with no edges has
    // no community).
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (node, comm) in partition.iter().copied().enumerate() {
        groups.entry(comm).or_default().push(node);
    }
    let mut member_groups: Vec<Vec<usize>> =
        groups.into_values().filter(|members| members.len() >= 2).collect();
    // Deterministic order: by smallest member entity id.
    for members in &mut member_groups {
        members.sort_by(|&a, &b| entity_ids[a].cmp(&entity_ids[b]));
    }
    member_groups.sort_by(|a, b| entity_ids[a[0]].cmp(&entity_ids[b[0]]));

    // Labels for included entities.
    let labels_vec = kgc::entity_labels(tx, org_id, &entity_ids)?;
    let labels: BTreeMap<String, String> = labels_vec.into_iter().collect();

    // Build summaries from internal facts only.
    let mut node_to_comm: Vec<Option<usize>> = vec![None; entity_ids.len()];
    for (ci, members) in member_groups.iter().enumerate() {
        for &node in members {
            node_to_comm[node] = Some(ci);
        }
    }
    let mut internal_by_comm: Vec<Vec<&kgc::CommunityFactEdge>> = vec![Vec::new(); member_groups.len()];
    for f in &usable {
        let (Some(&a), Some(&b)) = (index_of.get(f.src_id.as_str()), index_of.get(f.dst_id.as_str())) else {
            continue;
        };
        if let (Some(ca), Some(cb)) = (node_to_comm[a], node_to_comm[b])
            && ca == cb
        {
            internal_by_comm[ca].push(f);
        }
    }

    let mut communities: Vec<(Vec<String>, CommunitySummary)> = Vec::new();
    for (ci, members) in member_groups.iter().enumerate() {
        let member_ids: Vec<String> = members.iter().map(|&n| entity_ids[n].clone()).collect();
        let summary = build_summary(members, &entity_ids, &labels, &internal_by_comm[ci]);
        communities.push((member_ids, summary));
    }

    let fingerprint = compute_fingerprint(&communities, req.resolution, facts_truncated, entities_truncated);

    if live_memberships.len() == live_edges.len()
        && current_fingerprint.as_deref() == Some(fingerprint.as_str())
    {
        return Ok(RebuildCommunitiesReport {
            org_id: org_id.to_string(),
            rebuilt: false,
            reason: "unchanged".into(),
            run_id: None,
            communities: communities.len(),
            members: communities.iter().map(|(m, _)| m.len()).sum(),
            facts_considered: usable.len(),
            facts_truncated,
            entities_truncated,
            edges_closed: 0,
            fingerprint,
        });
    }

    // Versioned rebuild: close prior live member_of edges, then write the new
    // run's community nodes, member_of edges and summaries.
    let edges_closed = close_live_member_of(tx, org_id, &live_edges, &req.now)?;

    let run_id = Ulid::generate().to_string();
    let prov = Provenance {
        asserted_by: PrincipalId::system(),
        asserted_by_kind: AssertedByKind::System,
        source_kind: SourceKind::Mirror,
        source_ref: "mirror:kg_communities".into(),
    };

    let mut written_members = 0usize;
    for (ci, (member_ids, summary)) in communities.iter().enumerate() {
        let mut fact_cap = summary.fact_ids.len();
        let mut summary_cap = summary.summary.len();
        let meta_json =
            meta_for_community(&run_id, &fingerprint, facts_truncated, entities_truncated, summary);
        let meta_raw = fit_meta(meta_json, &mut fact_cap, &mut summary_cap)?;
        let meta_value: Value = serde_json::from_str(&meta_raw)?;
        let (community_node, _) = graph_node_ensure(
            tx,
            EnsureNodeRequest {
                org_id: org_id.to_string(),
                kind: NodeKind::Community,
                external_id: format!("community:{run_id}:{ci}"),
                display_label: Some(format!("Community {} ({} entities)", ci + 1, member_ids.len())),
                visibility: Visibility::Org,
                team_id: None,
                owner_type: None,
                owner_id: None,
                provenance: prov.clone(),
                meta_json: Some(meta_value),
                max_nodes_per_org: req.max_nodes_per_org,
            },
        )?;
        for entity_id in member_ids {
            assert_edge(
                tx,
                AssertEdgeRequest {
                    org_id: org_id.to_string(),
                    src_id: entity_id.clone(),
                    dst_id: community_node.id.clone(),
                    kind: EdgeKind::MemberOf,
                    assertion_scope: String::new(),
                    state: EdgeState::Active,
                    weight: 1.0,
                    provenance: prov.clone(),
                    valid_from: None,
                    valid_to: None,
                    meta_json: Some(json!({"run_id": run_id})),
                    scope: VisibilityScope::org_only(),
                    generic: false,
                    max_edges_per_org: req.max_edges_per_org,
                    max_live_edges_per_node: req.max_live_edges_per_node,
                    cycle_bounds: CycleCheckPolicy::default(),
                },
            )?;
            written_members += 1;
        }
    }

    record_event(
        tx,
        org_id,
        Some(&run_id),
        communities.len(),
        written_members,
        facts_truncated,
        entities_truncated,
        edges_closed,
        &fingerprint,
        &req.now,
    )?;

    Ok(RebuildCommunitiesReport {
        org_id: org_id.to_string(),
        rebuilt: true,
        reason: "rebuilt".into(),
        run_id: Some(run_id),
        communities: communities.len(),
        members: written_members,
        facts_considered: usable.len(),
        facts_truncated,
        entities_truncated,
        edges_closed,
        fingerprint,
    })
}

fn close_live_member_of(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    live_edges: &[kgc::LiveMemberOfEdge],
    now: &str,
) -> UaResult<usize> {
    let mut closed = 0usize;
    for e in live_edges {
        if tx.close_edge(org_id, &e.edge_id, now)?.is_some() {
            closed += 1;
        }
    }
    Ok(closed)
}

#[allow(clippy::too_many_arguments)]
fn record_event(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    run_id: Option<&str>,
    communities: usize,
    members: usize,
    facts_truncated: bool,
    entities_truncated: bool,
    edges_closed: usize,
    fingerprint: &str,
    now: &str,
) -> UaResult<()> {
    let is_default = org_id == DEFAULT_ORG;
    let payload = if is_default {
        json!({
            "org_id": org_id,
            "run_id": run_id,
            "algorithm": COMMUNITY_ALGORITHM,
            "algorithm_version": COMMUNITY_ALGORITHM_VERSION,
            "communities": communities,
            "members": members,
            "facts_truncated": facts_truncated,
            "entities_truncated": entities_truncated,
            "edges_closed": edges_closed,
            "fingerprint": fingerprint,
            "at": now,
        })
    } else {
        json!({
            "org_id": org_id,
            "run_id": run_id,
            "communities": communities,
            "members": members,
            "facts_truncated": facts_truncated,
            "entities_truncated": entities_truncated,
            "edges_closed": edges_closed,
        })
    };
    let originator = "system";
    kg::record_kg_event(tx, org_id, EVENT_COMMUNITIES_REBUILT, payload, originator)
}
