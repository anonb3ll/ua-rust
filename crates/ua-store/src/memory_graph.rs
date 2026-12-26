//! Scoped one-hop graph expansion leg for `memory_search`
//! (`docs/memory.md` §5, `docs/knowledge-graph.md` K5, task #3147).
//!
//! Walks live, accepted, unretired `memory_links` in either direction, notes
//! sharing a live `memory_entities` row, and — when a seed's mention key is
//! projected as a visible `memory_entity` node with an active `refers_to`
//! edge to a visible canonical `entity` — eligible notes carrying peer
//! mention keys that resolve to the same canonical entity, from up to
//! [`GRAPH_MAX_SEEDS`] seed notes returned by the content legs.
//!
//! **Eligibility comes before every limit.** Every SQL query joins `memory m`
//! under [`crate::memory_lexical::build_eligibility_sql`] (the exact same
//! scoped eligibility predicate `memory_search` uses for BM25 and vectors)
//! and enforces [`crate::graph::VisibilityScope`] on every `memory_entity`
//! and `entity` node (including `merged_into` survivors) *before* applying
//! document-frequency counts, hub cutoffs, fanout limits, or scan budgets.
//! Hidden notes and hidden entities can therefore never push an entity over
//! [`GRAPH_HUB_CUTOFF`], shift a visible neighbor's score, bridge notes for
//! another caller, or consume scan budget.

use std::collections::{HashMap, HashSet};

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OptionalExtension, params};
use ua_core::UaResult;

use crate::graph::VisibilityScope;
use crate::kg;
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

/// Maximum peer `memory_entity` nodes scanned per canonical resolved entity.
const MAX_RESOLVED_MENTION_KEYS: usize = 64;
/// Maximum active `refers_to` targets followed per seed mention key.
const MAX_REFERS_TO_PER_KEY: i64 = 4;

/// Constant visibility predicate on `graph_nodes` alias `m_src` (mirrors `kg::ENTITY_SCOPE_N`).
const NODE_SCOPE_MSRC: &str = "m_src.archived_at IS NULL AND (m_src.visibility = 'org' \
     OR (m_src.visibility = 'private' AND m_src.owner_type = ? AND m_src.owner_id = ?) \
     OR (m_src.visibility = 'team' AND m_src.team_id IN (SELECT value FROM json_each(?))))";

/// Constant visibility predicate on `graph_nodes` alias `d` (mirrors `kg::ENTITY_SCOPE_N`).
const NODE_SCOPE_D: &str = "d.archived_at IS NULL AND (d.visibility = 'org' \
     OR (d.visibility = 'private' AND d.owner_type = ? AND d.owner_id = ?) \
     OR (d.visibility = 'team' AND d.team_id IN (SELECT value FROM json_each(?))))";

/// Constant visibility predicate on `graph_nodes` alias `m_peer` (mirrors `kg::ENTITY_SCOPE_N`).
const NODE_SCOPE_MPEER: &str = "m_peer.archived_at IS NULL AND (m_peer.visibility = 'org' \
     OR (m_peer.visibility = 'private' AND m_peer.owner_type = ? AND m_peer.owner_id = ?) \
     OR (m_peer.visibility = 'team' AND m_peer.team_id IN (SELECT value FROM json_each(?))))";

/// One provenance hop explaining why a graph hit was surfaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphVia {
    Link { seed: String, rel: String },
    Entity { seed: String, kind: String, value: String },
    ResolvedEntity { seed: String, entity_id: String, seed_key: String, matched_key: String },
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
/// seed priority order), then cap at [`GRAPH_MAX_SEEDS`]. Eligibility runs
/// before the cap so ineligible early seeds never consume a slot.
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
    Ok(ordered.into_iter().filter(|s| allowed.contains(s)).take(GRAPH_MAX_SEEDS).collect())
}

/// Accepted, unretired `memory_links` neighbors of `seed` in both directions,
/// strictly filtered by `elig` and `skip` BEFORE applying scan budget and
/// fanout caps. Deduplicates `(neighbor, rel)` across directions and multiple
/// `asserted_by` rows so mutual links never double-count or duplicate `graph_via`.
fn link_neighbors(
    conn: &Connection,
    elig: &MemoryEligibility,
    filter_sql: &str,
    filter_params: &[SqlValue],
    seed: &str,
    skip: &HashSet<String>,
) -> UaResult<Vec<(String, i64, String)>> {
    let link_time_clause = match &elig.as_of {
        None => "l.retired_at IS NULL",
        Some(_) => "l.created_at <= ? AND (l.retired_at IS NULL OR l.retired_at > ?)",
    };
    let mut out = Vec::new();
    let mut seen_edges: HashSet<(String, String)> = HashSet::new();
    for (mine, other) in [("src_id", "dst_id"), ("dst_id", "src_id")] {
        // Eligibility sits directly inside the query before any cap, so hidden
        // or ineligible rows never consume scan budget or fanout slots.
        let sql = format!(
            "SELECT m.id, m.seq, l.rel, m.author \
             FROM memory_links l \
             JOIN memory m ON m.id = l.{other} \
             WHERE l.org_id = ? AND l.{mine} = ? \
               AND l.proposed = 0 AND {link_time_clause} \
               AND {filter_sql} \
             ORDER BY l.created_at DESC, m.seq ASC, l.rel ASC, l.asserted_by ASC"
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
            if !matches_author(row.get_ref(3)?, elig.author.as_deref()) {
                continue;
            }
            scanned_eligible += 1;
            let nb: String = row.get(0)?;
            let seq: i64 = row.get(1)?;
            let rel: String = row.get(2)?;
            if !skip.contains(&nb) && seen_edges.insert((nb.clone(), rel.clone())) {
                out.push((nb, seq, rel));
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

struct EntityNeighbor {
    id: String,
    seq: i64,
    kind: String,
    value: String,
    df: usize,
}

struct ResolvedEntityNeighbor {
    id: String,
    seq: i64,
    entity_id: String,
    seed_key: String,
    matched_key: String,
    df: usize,
}

/// Fast guard: whether `graph.v4` knowledge tables are installed AND `org_id`
/// has at least one active `refers_to` edge the walk could follow: a live one
/// (`valid_to IS NULL`), or, for an `as_of` read, one valid at that instant, so
/// an edge retracted since still counts for history. Keeps search overhead
/// negligible when an organization has no resolved mention edges yet (and
/// stays safe on bare `ua-memory`-only test databases).
fn has_active_refers_to(conn: &Connection, org_id: &str, as_of: Option<&str>) -> UaResult<bool> {
    let has_kg_col: bool = conn
        .query_row(
            "SELECT 1 FROM pragma_table_info('graph_nodes') WHERE name = 'merged_into' LIMIT 1",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !has_kg_col {
        return Ok(false);
    }
    Ok(conn
        .query_row(
            "SELECT 1 FROM graph_edges \
             WHERE org_id = ?1 AND kind = 'refers_to' AND state = 'active' \
               AND (valid_to IS NULL OR ?2 < valid_to) AND (?2 IS NULL OR valid_from <= ?2) LIMIT 1",
            params![org_id, as_of],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}

fn push_scope_binds(binds: &mut Vec<SqlValue>, scope: &VisibilityScope) {
    let (ot, oid, teams) = kg::scope_binds(scope);
    binds.push(match ot {
        Some(v) => SqlValue::Text(v),
        None => SqlValue::Null,
    });
    binds.push(match oid {
        Some(v) => SqlValue::Text(v),
        None => SqlValue::Null,
    });
    binds.push(SqlValue::Text(teams));
}

/// Live `memory_entities` `(kind, value)` keys of `seed`, code names left out
/// (a shared code name must not join two notes), sorted by priority
/// and capped at [`MAX_SEED_ENTITIES`].
fn seed_mention_keys(
    conn: &Connection,
    elig: &MemoryEligibility,
    seed: &str,
) -> UaResult<Vec<(String, String)>> {
    let retired_clause = match &elig.as_of {
        None => "e.retired_at IS NULL",
        Some(_) => "(e.retired_at IS NULL OR e.retired_at > ?)",
    };
    let seed_sql = format!(
        "SELECT e.kind, e.value FROM memory_entities e \
         WHERE e.org_id = ? AND e.note_id = ? AND e.kind != 'code' AND {retired_clause}"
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
    Ok(entities)
}

/// Notes sharing a live `memory_entities` row with `seed`, skipping hubs whose
/// **eligible** document frequency exceeds [`GRAPH_HUB_CUTOFF`]. Returns every
/// eligible non-hub neighbor so `expand()` sums multi-entity and link weights
/// before applying the per-seed [`GRAPH_FANOUT`] cap.
fn entity_neighbors(
    conn: &Connection,
    elig: &MemoryEligibility,
    filter_sql: &str,
    filter_params: &[SqlValue],
    entities: &[(String, String)],
    skip: &HashSet<String>,
) -> UaResult<Vec<EntityNeighbor>> {
    if entities.is_empty() {
        return Ok(Vec::new());
    }
    let retired_clause = match &elig.as_of {
        None => "e.retired_at IS NULL",
        Some(_) => "(e.retired_at IS NULL OR e.retired_at > ?)",
    };

    // One query per seed entity: joins `memory m` under the exact scoped
    // eligibility predicate BEFORE counting eligible df or collecting
    // neighbors, stopping at `GRAPH_HUB_CUTOFF + 1` eligible rows.
    let member_sql = format!(
        "SELECT m.id, m.seq, m.author \
         FROM memory_entities e \
         JOIN memory m ON m.id = e.note_id \
         WHERE e.org_id = ? AND e.kind = ? AND e.value = ? \
           AND {retired_clause} AND {filter_sql} \
         ORDER BY m.seq ASC, m.id ASC"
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
        let mut eligible_ids: Vec<(String, i64)> = Vec::with_capacity(GRAPH_HUB_CUTOFF + 1);
        while let Some(row) = rows.next()? {
            if !matches_author(row.get_ref(2)?, elig.author.as_deref()) {
                continue;
            }
            eligible_ids.push((row.get::<_, String>(0)?, row.get::<_, i64>(1)?));
            if eligible_ids.len() > GRAPH_HUB_CUTOFF {
                break;
            }
        }
        let df = eligible_ids.len();
        if !(2..=GRAPH_HUB_CUTOFF).contains(&df) {
            continue;
        }
        for (nb, seq) in eligible_ids {
            if skip.contains(&nb) {
                continue;
            }
            out.push(EntityNeighbor { id: nb, seq, kind: kind.clone(), value: value.clone(), df });
        }
    }
    Ok(out)
}

/// Follow active `refers_to` edges from `seed`'s mention keys into visible
/// canonical `entity` nodes (respecting `graph_scope`, `as_of`, and
/// `merged_into`), then surface eligible notes carrying *other* mention keys
/// that resolve to the same canonical entity.
///
/// Eligibility runs inside SQL before hub cutoff (`GRAPH_HUB_CUTOFF`) and
/// notes that already share a direct `(kind, value)` key with `seed` are not
/// double-counted.
#[allow(clippy::too_many_arguments)]
fn resolved_entity_neighbors(
    conn: &Connection,
    elig: &MemoryEligibility,
    graph_scope: &VisibilityScope,
    filter_sql: &str,
    filter_params: &[SqlValue],
    entities: &[(String, String)],
    skip: &HashSet<String>,
) -> UaResult<Vec<ResolvedEntityNeighbor>> {
    if entities.is_empty() {
        return Ok(Vec::new());
    }
    let edge_time_clause = match &elig.as_of {
        None => "e.valid_to IS NULL",
        Some(_) => "e.valid_from <= ? AND (e.valid_to IS NULL OR ? < e.valid_to)",
    };
    let retired_clause = match &elig.as_of {
        None => "e.retired_at IS NULL",
        Some(_) => "(e.retired_at IS NULL OR e.retired_at > ?)",
    };

    // 1. Resolve seed mention keys -> visible canonical entities.
    let target_sql = format!(
        "SELECT d.id, d.external_id, d.merged_into \
         FROM graph_nodes m_src \
         JOIN graph_edges e ON e.org_id = m_src.org_id AND e.src_id = m_src.id \
         JOIN graph_nodes d ON d.org_id = e.org_id AND d.id = e.dst_id \
         WHERE m_src.org_id = ? AND m_src.kind = 'memory_entity' AND m_src.external_id = ? \
           AND {NODE_SCOPE_MSRC} \
           AND e.kind = 'refers_to' AND e.state = 'active' AND {edge_time_clause} \
           AND d.kind = 'entity' AND {NODE_SCOPE_D} \
         ORDER BY e.asserted_at DESC, e.id ASC LIMIT ?"
    );
    let mut target_stmt = conn.prepare(&target_sql)?;
    let mut canonical_targets: Vec<(String, String, String)> = Vec::new();
    let mut seen_canon: HashSet<String> = HashSet::new();

    for (kind, value) in entities {
        let seed_ext = format!("{kind}:{value}");
        let mut binds = vec![SqlValue::Text(elig.org.clone()), SqlValue::Text(seed_ext.clone())];
        push_scope_binds(&mut binds, graph_scope);
        if let Some(at) = &elig.as_of {
            binds.push(SqlValue::Text(at.clone()));
            binds.push(SqlValue::Text(at.clone()));
        }
        push_scope_binds(&mut binds, graph_scope);
        binds.push(SqlValue::Integer(MAX_REFERS_TO_PER_KEY));

        let rows: Vec<(String, String, Option<String>)> = target_stmt
            .query_map(rusqlite::params_from_iter(binds.iter()), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        for (dst_id, dst_ext, merged_into) in rows {
            let (canon_id, canon_ext) = match merged_into {
                None => (dst_id, dst_ext),
                Some(survivor_id) => {
                    // Fail closed if the canonical survivor is not visible to the caller.
                    let Some(survivor) = kg::get_entity(conn, &elig.org, &survivor_id, graph_scope)? else {
                        continue;
                    };
                    (survivor.node.id, survivor.node.external_id)
                }
            };
            if seen_canon.insert(canon_id.clone()) {
                canonical_targets.push((canon_id, canon_ext, seed_ext.clone()));
            }
        }
    }

    if canonical_targets.is_empty() {
        return Ok(Vec::new());
    }

    // 2. For each canonical entity, find all visible peer `memory_entity` keys
    //    pointing to it (directly or via a visible merged entity).
    let peer_sql = format!(
        "SELECT DISTINCT m_peer.external_id \
         FROM graph_nodes d \
         JOIN graph_edges e ON e.org_id = d.org_id AND e.dst_id = d.id \
         JOIN graph_nodes m_peer ON m_peer.org_id = e.org_id AND m_peer.id = e.src_id \
         WHERE d.org_id = ? AND d.kind = 'entity' AND (d.id = ? OR d.merged_into = ?) \
           AND {NODE_SCOPE_D} \
           AND e.kind = 'refers_to' AND e.state = 'active' AND {edge_time_clause} \
           AND m_peer.kind = 'memory_entity' AND {NODE_SCOPE_MPEER} \
         ORDER BY m_peer.external_id ASC LIMIT ?"
    );
    let mut peer_stmt = conn.prepare(&peer_sql)?;

    let member_sql = format!(
        "SELECT m.id, m.seq, m.author, e.kind, e.value \
         FROM memory_entities e \
         JOIN memory m ON m.id = e.note_id \
         WHERE e.org_id = ? \
           AND (e.kind || ':' || e.value) IN (SELECT value FROM json_each(?)) \
           AND {retired_clause} AND {filter_sql} \
         ORDER BY m.seq ASC, m.id ASC, e.kind ASC, e.value ASC"
    );
    let mut member_stmt = conn.prepare(&member_sql)?;

    let direct_keys: HashSet<String> = entities.iter().map(|(k, v)| format!("{k}:{v}")).collect();
    let mut out = Vec::new();

    for (canon_id, canon_ext, seed_ext) in canonical_targets {
        let mut pbinds = vec![
            SqlValue::Text(elig.org.clone()),
            SqlValue::Text(canon_id.clone()),
            SqlValue::Text(canon_id.clone()),
        ];
        push_scope_binds(&mut pbinds, graph_scope);
        if let Some(at) = &elig.as_of {
            pbinds.push(SqlValue::Text(at.clone()));
            pbinds.push(SqlValue::Text(at.clone()));
        }
        push_scope_binds(&mut pbinds, graph_scope);
        pbinds.push(SqlValue::Integer(MAX_RESOLVED_MENTION_KEYS as i64));

        let peer_exts: Vec<String> = peer_stmt
            .query_map(rusqlite::params_from_iter(pbinds.iter()), |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;

        // Must have at least one peer key distinct from the seed's own direct keys
        // to discover cross-alias neighbors not already covered by direct matching.
        if !peer_exts.iter().any(|k| !direct_keys.contains(k)) {
            continue;
        }

        let peer_json = serde_json::to_string(&peer_exts)
            .map_err(|e| ua_core::UaError::internal(format!("encode resolved mention keys: {e}")))?;

        let mut mbinds = vec![SqlValue::Text(elig.org.clone()), SqlValue::Text(peer_json)];
        if let Some(at) = &elig.as_of {
            mbinds.push(SqlValue::Text(at.clone()));
        }
        mbinds.extend(filter_params.iter().cloned());

        let mut rows = member_stmt.query(rusqlite::params_from_iter(mbinds.iter()))?;
        // Per distinct eligible note: (seq, first_non_direct_key, has_direct_overlap)
        let mut by_note: HashMap<String, (i64, Option<String>, bool)> =
            HashMap::with_capacity(GRAPH_HUB_CUTOFF + 1);
        let mut order: Vec<String> = Vec::with_capacity(GRAPH_HUB_CUTOFF + 1);

        while let Some(row) = rows.next()? {
            if !matches_author(row.get_ref(2)?, elig.author.as_deref()) {
                continue;
            }
            let note_id: String = row.get(0)?;
            let seq: i64 = row.get(1)?;
            let k: String = row.get(3)?;
            let v: String = row.get(4)?;
            let ext = format!("{k}:{v}");
            let is_direct = direct_keys.contains(&ext);

            if let Some(entry) = by_note.get_mut(&note_id) {
                if is_direct {
                    entry.2 = true;
                } else if entry.1.is_none() {
                    entry.1 = Some(ext);
                }
            } else {
                if by_note.len() >= GRAPH_HUB_CUTOFF {
                    // Observing a (GRAPH_HUB_CUTOFF + 1)th distinct eligible note trips the hub cap.
                    by_note.insert(note_id, (seq, None, false));
                    break;
                }
                order.push(note_id.clone());
                let matched = (!is_direct).then_some(ext);
                by_note.insert(note_id, (seq, matched, is_direct));
            }
        }

        let df = by_note.len();
        if !(2..=GRAPH_HUB_CUTOFF).contains(&df) {
            continue;
        }
        for nb in order {
            if skip.contains(&nb) {
                continue;
            }
            let Some((seq, matched_opt, has_direct_overlap)) = by_note.remove(&nb) else {
                continue;
            };
            if has_direct_overlap {
                continue;
            }
            let Some(matched_key) = matched_opt else {
                continue;
            };
            out.push(ResolvedEntityNeighbor {
                id: nb,
                seq,
                entity_id: canon_ext.clone(),
                seed_key: seed_ext.clone(),
                matched_key,
                df,
            });
        }
    }

    Ok(out)
}

/// Expand up to [`GRAPH_MAX_SEEDS`] content-leg seeds by one hop over live
/// `memory_links`, `memory_entities`, and active `refers_to` entity links,
/// strictly under `elig` and `graph_scope`. Notes in `exclude` (typically
/// every note already matched by the lexical or semantic legs) are never
/// returned and never consume fanout slots.
pub fn expand(
    conn: &Connection,
    elig: &MemoryEligibility,
    graph_scope: &VisibilityScope,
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
    let follow_refers_to = has_active_refers_to(conn, &elig.org, elig.as_of.as_deref())?;

    let mut scores: HashMap<String, f64> = HashMap::new();
    let mut seq_by_id: HashMap<String, i64> = HashMap::new();
    let mut via: HashMap<String, Vec<GraphVia>> = HashMap::new();

    for (idx, seed) in seeds.iter().enumerate() {
        let position = (idx + 1) as f64;
        let mut strength: HashMap<String, f64> = HashMap::new();
        let mut reasons: HashMap<String, Vec<GraphVia>> = HashMap::new();

        for (nb, seq, rel) in link_neighbors(conn, elig, &filter_sql, &filter_params, seed, &skip)? {
            seq_by_id.entry(nb.clone()).or_insert(seq);
            *strength.entry(nb.clone()).or_insert(0.0) += LINK_WEIGHT;
            reasons.entry(nb).or_default().push(GraphVia::Link { seed: seed.clone(), rel });
        }
        let seed_keys = seed_mention_keys(conn, elig, seed)?;
        for EntityNeighbor { id: nb, seq, kind, value, df } in
            entity_neighbors(conn, elig, &filter_sql, &filter_params, &seed_keys, &skip)?
        {
            seq_by_id.entry(nb.clone()).or_insert(seq);
            let delta = kind_weight(&kind) / (1.0 + df as f64).log2();
            *strength.entry(nb.clone()).or_insert(0.0) += delta;
            reasons.entry(nb).or_default().push(GraphVia::Entity { seed: seed.clone(), kind, value });
        }
        if follow_refers_to {
            for ResolvedEntityNeighbor { id: nb, seq, entity_id, seed_key, matched_key, df } in
                resolved_entity_neighbors(
                    conn,
                    elig,
                    graph_scope,
                    &filter_sql,
                    &filter_params,
                    &seed_keys,
                    &skip,
                )?
            {
                seq_by_id.entry(nb.clone()).or_insert(seq);
                let delta = DEFAULT_KIND_WEIGHT / (1.0 + df as f64).log2();
                *strength.entry(nb.clone()).or_insert(0.0) += delta;
                reasons.entry(nb).or_default().push(GraphVia::ResolvedEntity {
                    seed: seed.clone(),
                    entity_id,
                    seed_key,
                    matched_key,
                });
            }
        }

        let mut ranked: Vec<(String, f64)> = strength.into_iter().collect();
        ranked.sort_by(|a, b| {
            let sa = seq_by_id.get(&a.0).copied().unwrap_or(i64::MAX);
            let sb = seq_by_id.get(&b.0).copied().unwrap_or(i64::MAX);
            round9(b.1)
                .partial_cmp(&round9(a.1))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| sa.cmp(&sb))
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
        let sa = seq_by_id.get(&a.0).copied().unwrap_or(i64::MAX);
        let sb = seq_by_id.get(&b.0).copied().unwrap_or(i64::MAX);
        round9(b.1)
            .partial_cmp(&round9(a.1))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| sa.cmp(&sb))
            .then_with(|| a.0.cmp(&b.0))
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

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::has_active_refers_to;

    /// A retracted edge must not keep the walk switched on for a current read,
    /// but an `as_of` read inside its validity window still needs it, and
    /// another organization's live edge never counts.
    #[test]
    fn has_active_refers_to_ignores_retracted_edges_except_as_of() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE graph_nodes (id TEXT, merged_into TEXT);
             CREATE TABLE graph_edges (org_id TEXT, kind TEXT, state TEXT, valid_from TEXT, valid_to TEXT);
             INSERT INTO graph_edges VALUES
                 ('org-a', 'refers_to', 'active', '2026-01-01T00:00:00+00:00', '2026-02-01T00:00:00+00:00'),
                 ('org-b', 'refers_to', 'active', '2026-01-01T00:00:00+00:00', NULL);",
        )
        .unwrap();
        assert!(!has_active_refers_to(&c, "org-a", None).unwrap());
        assert!(has_active_refers_to(&c, "org-b", None).unwrap());
        assert!(has_active_refers_to(&c, "org-a", Some("2026-01-15T00:00:00+00:00")).unwrap());
        for outside in ["2025-12-31T00:00:00+00:00", "2026-02-01T00:00:00+00:00"] {
            assert!(!has_active_refers_to(&c, "org-a", Some(outside)).unwrap(), "{outside}");
        }
    }
}
