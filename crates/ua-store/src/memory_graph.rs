//! Scoped one-hop graph expansion leg for `memory_search`
//! (`docs/memory.md` §5, task #3147 Slice 1).
//!
//! Walks live, accepted, unretired `memory_links` in either direction and
//! notes sharing a live `memory_entities` row from up to [`GRAPH_MAX_SEEDS`]
//! seed notes returned by the content legs.
//!
//! **Eligibility comes before every limit.** Every SQL query joins `memory m`
//! under [`crate::memory_lexical::build_eligibility_sql`] (the exact same
//! scoped eligibility predicate `memory_search` uses for BM25 and vectors)
//! *before* applying document-frequency counts, hub cutoffs, fanout limits,
//! or scan budgets. Hidden notes (another organization's, another owner's
//! `private` notes, deleted, superseded, expired, or filtered-out notes) can
//! therefore never push an entity over [`GRAPH_HUB_CUTOFF`], shift a visible
//! neighbor's score, or consume scan budget.

use std::collections::{HashMap, HashSet};

use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use ua_core::UaResult;

use crate::memory_lexical::{MemoryEligibility, build_eligibility_sql};

/// Maximum seed notes expanded from the content legs (`docs/memory.md` §5).
pub const GRAPH_MAX_SEEDS: usize = 5;
/// Maximum live entities walked per seed (`docs/memory.md` §5).
pub const MAX_SEED_ENTITIES: usize = 16;
/// Maximum neighbors kept per seed (`docs/memory.md` §5).
pub const GRAPH_FANOUT: usize = 10;
/// Maximum eligible rows scanned per seed and link direction (`fanout * 10`).
pub const GRAPH_SCAN_BUDGET: usize = GRAPH_FANOUT * 10;
/// Maximum total graph-leg results returned (`docs/memory.md` §5).
pub const GRAPH_MAX_RESULTS: usize = 20;
/// An entity carried by more than this many eligible notes is a hub and is
/// not walked (`docs/memory.md` §5).
pub const GRAPH_HUB_CUTOFF: usize = 25;

/// Maximum provenance (`via`) entries attached per graph hit.
const MAX_VIA_SHOWN: usize = 5;
/// Weight of one explicit/mirrored `memory_links` hop.
const LINK_WEIGHT: f64 = 1.0;
/// Default weight of a shared-entity hop (`project`, `wikilink`, etc.).
const DEFAULT_KIND_WEIGHT: f64 = 0.5;

fn kind_weight(kind: &str) -> f64 {
    match kind {
        "task" | "branch" => 1.0,
        _ => DEFAULT_KIND_WEIGHT,
    }
}

fn round9(x: f64) -> f64 {
    (x * 1e9).round() / 1e9
}

/// One provenance hop explaining why a graph hit was surfaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphVia {
    Link { seed: String, rel: String },
    Entity { seed: String, kind: String, value: String },
}

/// One candidate note discovered by the graph leg.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphHit {
    pub id: String,
    pub score: f64,
    pub via: Vec<GraphVia>,
}

/// Outcome of expanding seeds through the memory entity/link graph.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GraphExpansion {
    /// Number of eligible seeds walked (at most [`GRAPH_MAX_SEEDS`]).
    pub seed_count: usize,
    /// Discovered neighbor notes not already in `exclude`, in rank order
    /// (score descending, note id ascending), capped at [`GRAPH_MAX_RESULTS`].
    pub hits: Vec<GraphHit>,
}

fn matches_author(row_author: rusqlite::types::ValueRef<'_>, want: Option<&str>) -> bool {
    match want {
        None => true,
        Some(expected) => {
            matches!(row_author, rusqlite::types::ValueRef::Text(got) if got == expected.as_bytes())
        }
    }
}

/// Filter `seeds` to eligible notes under `elig` (deduplicated, preserving
/// seed priority order, capped at [`GRAPH_MAX_SEEDS`]).
fn eligible_seeds(
    conn: &Connection,
    elig: &MemoryEligibility,
    filter_sql: &str,
    filter_params: &[SqlValue],
    seeds: &[String],
) -> UaResult<Vec<String>> {
    let mut ordered: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for s in seeds {
        if seen.insert(s.as_str()) {
            ordered.push(s.clone());
            if ordered.len() >= GRAPH_MAX_SEEDS {
                break;
            }
        }
    }
    if ordered.is_empty() {
        return Ok(Vec::new());
    }
    let encoded = serde_json::to_string(&ordered)
        .map_err(|e| ua_core::UaError::internal(format!("encode graph seeds: {e}")))?;
    let sql = format!(
        "SELECT m.id, m.author FROM json_each(?) j \
         CROSS JOIN memory m ON m.id = j.value \
         WHERE {filter_sql}"
    );
    let mut binds = vec![SqlValue::Text(encoded)];
    binds.extend(filter_params.iter().cloned());
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(binds.iter()))?;
    let mut allowed: HashSet<String> = HashSet::new();
    while let Some(row) = rows.next()? {
        if matches_author(row.get_ref(1)?, elig.author.as_deref()) {
            allowed.insert(row.get::<_, String>(0)?);
        }
    }
    Ok(ordered.into_iter().filter(|s| allowed.contains(s)).collect())
}

/// Accepted, unretired `memory_links` neighbors of `seed` in both directions,
/// strictly filtered by `elig` and `skip` BEFORE applying scan budget and
/// fanout caps.
fn link_neighbors(
    conn: &Connection,
    elig: &MemoryEligibility,
    filter_sql: &str,
    filter_params: &[SqlValue],
    seed: &str,
    skip: &HashSet<String>,
) -> UaResult<Vec<(String, String)>> {
    let order = if elig.as_of.is_some() { "ASC" } else { "DESC" };
    let link_time_clause = match &elig.as_of {
        None => "l.retired_at IS NULL",
        Some(_) => "l.created_at <= ? AND (l.retired_at IS NULL OR l.retired_at > ?)",
    };
    let mut out = Vec::new();
    for (mine, other) in [("src_id", "dst_id"), ("dst_id", "src_id")] {
        // Eligibility sits directly inside the query before LIMIT, so hidden
        // or ineligible rows never consume scan budget or fanout slots.
        let sql = format!(
            "SELECT m.id, l.rel, m.author \
             FROM memory_links l \
             JOIN memory m ON m.id = l.{other} \
             WHERE l.org_id = ? AND l.{mine} = ? \
               AND l.proposed = 0 AND {link_time_clause} \
               AND {filter_sql} \
             ORDER BY l.created_at {order}, m.id ASC, l.rel ASC"
        );
        let mut binds = vec![SqlValue::Text(elig.org.clone()), SqlValue::Text(seed.to_string())];
        if let Some(at) = &elig.as_of {
            binds.push(SqlValue::Text(at.clone()));
            binds.push(SqlValue::Text(at.clone()));
        }
        binds.extend(filter_params.iter().cloned());
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(binds.iter()))?;
        let mut scanned_eligible = 0usize;
        let mut taken = 0usize;
        while let Some(row) = rows.next()? {
            if !matches_author(row.get_ref(2)?, elig.author.as_deref()) {
                continue;
            }
            scanned_eligible += 1;
            let nb: String = row.get(0)?;
            if !skip.contains(&nb) {
                let rel: String = row.get(1)?;
                out.push((nb, rel));
                taken += 1;
                if taken >= GRAPH_FANOUT {
                    break;
                }
            }
            if scanned_eligible >= GRAPH_SCAN_BUDGET {
                break;
            }
        }
    }
    Ok(out)
}

/// Notes sharing a live `memory_entities` row with `seed`, skipping hubs whose
/// **eligible** document frequency exceeds [`GRAPH_HUB_CUTOFF`].
fn entity_neighbors(
    conn: &Connection,
    elig: &MemoryEligibility,
    filter_sql: &str,
    filter_params: &[SqlValue],
    seed: &str,
    skip: &HashSet<String>,
) -> UaResult<Vec<(String, String, String, usize)>> {
    let retired_clause = match &elig.as_of {
        None => "e.retired_at IS NULL",
        Some(_) => "(e.retired_at IS NULL OR e.retired_at > ?)",
    };
    let seed_sql = format!(
        "SELECT e.kind, e.value FROM memory_entities e \
         WHERE e.org_id = ? AND e.note_id = ? AND {retired_clause}"
    );
    let mut seed_binds = vec![SqlValue::Text(elig.org.clone()), SqlValue::Text(seed.to_string())];
    if let Some(at) = &elig.as_of {
        seed_binds.push(SqlValue::Text(at.clone()));
    }
    let mut entities: Vec<(String, String)> = {
        let mut stmt = conn.prepare(&seed_sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(seed_binds.iter()), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    entities.sort_by(|a, b| {
        kind_weight(&b.0)
            .partial_cmp(&kind_weight(&a.0))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    entities.truncate(MAX_SEED_ENTITIES);

    if entities.is_empty() {
        return Ok(Vec::new());
    }

    // One query per seed entity: joins `memory m` under the exact scoped
    // eligibility predicate BEFORE counting eligible df or collecting
    // neighbors, stopping at `GRAPH_HUB_CUTOFF + 1` eligible rows.
    let member_sql = format!(
        "SELECT m.id, m.author \
         FROM memory_entities e \
         JOIN memory m ON m.id = e.note_id \
         WHERE e.org_id = ? AND e.kind = ? AND e.value = ? \
           AND {retired_clause} AND {filter_sql} \
         ORDER BY m.id ASC"
    );
    let mut member_stmt = conn.prepare(&member_sql)?;
    let mut out = Vec::new();
    for (kind, value) in entities {
        let mut binds = vec![
            SqlValue::Text(elig.org.clone()),
            SqlValue::Text(kind.clone()),
            SqlValue::Text(value.clone()),
        ];
        if let Some(at) = &elig.as_of {
            binds.push(SqlValue::Text(at.clone()));
        }
        binds.extend(filter_params.iter().cloned());
        let mut rows = member_stmt.query(rusqlite::params_from_iter(binds.iter()))?;
        let mut eligible_ids: Vec<String> = Vec::with_capacity(GRAPH_HUB_CUTOFF + 1);
        while let Some(row) = rows.next()? {
            if !matches_author(row.get_ref(1)?, elig.author.as_deref()) {
                continue;
            }
            eligible_ids.push(row.get::<_, String>(0)?);
            if eligible_ids.len() > GRAPH_HUB_CUTOFF {
                break;
            }
        }
        let df = eligible_ids.len();
        if !(2..=GRAPH_HUB_CUTOFF).contains(&df) {
            continue;
        }
        let mut taken = 0usize;
        for nb in eligible_ids {
            if skip.contains(&nb) {
                continue;
            }
            out.push((nb, kind.clone(), value.clone(), df));
            taken += 1;
            if taken >= GRAPH_FANOUT {
                break;
            }
        }
    }
    Ok(out)
}

/// Expand up to [`GRAPH_MAX_SEEDS`] content-leg seeds by one hop over live
/// `memory_links` and `memory_entities`, strictly under `elig`. Notes in
/// `exclude` (typically every note already matched by the lexical or semantic
/// legs) are never returned and never consume fanout slots.
pub fn expand(
    conn: &Connection,
    elig: &MemoryEligibility,
    seeds: &[String],
    exclude: &HashSet<String>,
) -> UaResult<GraphExpansion> {
    if seeds.is_empty() {
        return Ok(GraphExpansion::default());
    }
    let (filter_sql, filter_params) = build_eligibility_sql(elig);
    let seeds = eligible_seeds(conn, elig, &filter_sql, &filter_params, seeds)?;
    if seeds.is_empty() {
        return Ok(GraphExpansion::default());
    }
    let seed_count = seeds.len();
    let mut skip: HashSet<String> = exclude.clone();
    for s in &seeds {
        skip.insert(s.clone());
    }

    let mut scores: HashMap<String, f64> = HashMap::new();
    let mut via: HashMap<String, Vec<GraphVia>> = HashMap::new();

    for (idx, seed) in seeds.iter().enumerate() {
        let position = (idx + 1) as f64;
        let mut strength: HashMap<String, f64> = HashMap::new();
        let mut reasons: HashMap<String, Vec<GraphVia>> = HashMap::new();

        for (nb, rel) in link_neighbors(conn, elig, &filter_sql, &filter_params, seed, &skip)? {
            *strength.entry(nb.clone()).or_insert(0.0) += LINK_WEIGHT;
            reasons.entry(nb).or_default().push(GraphVia::Link { seed: seed.clone(), rel });
        }
        for (nb, kind, value, df) in entity_neighbors(conn, elig, &filter_sql, &filter_params, seed, &skip)? {
            let delta = kind_weight(&kind) / (1.0 + df as f64).log2();
            *strength.entry(nb.clone()).or_insert(0.0) += delta;
            reasons.entry(nb).or_default().push(GraphVia::Entity { seed: seed.clone(), kind, value });
        }

        let mut ranked: Vec<(String, f64)> = strength.into_iter().collect();
        ranked.sort_by(|a, b| {
            round9(b.1)
                .partial_cmp(&round9(a.1))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        ranked.truncate(GRAPH_FANOUT);

        for (nb, s) in ranked {
            *scores.entry(nb.clone()).or_insert(0.0) += s / position;
            if let Some(rs) = reasons.remove(&nb) {
                via.entry(nb).or_default().extend(rs);
            }
        }
    }

    let mut ordered: Vec<(String, f64)> = scores.into_iter().collect();
    ordered.sort_by(|a, b| {
        round9(b.1).partial_cmp(&round9(a.1)).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.0.cmp(&b.0))
    });
    ordered.truncate(GRAPH_MAX_RESULTS);

    let hits = ordered
        .into_iter()
        .map(|(id, score)| {
            let mut v = via.remove(&id).unwrap_or_default();
            v.truncate(MAX_VIA_SHOWN);
            GraphHit { id, score, via: v }
        })
        .collect();

    Ok(GraphExpansion { seed_count, hits })
}
