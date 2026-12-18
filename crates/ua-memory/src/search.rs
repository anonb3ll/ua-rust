//! Reading notes: `memory_search`, `memory_list` and `memory_get`.
//!
//! The three tools are registered `read_only`. `memory_search` and `memory_get`
//! (unless `count_access=false`) also bump a note's access telemetry
//! (`access_count`, `last_accessed`, and for a search `recalled_count`,
//! `last_recalled_at`): a ranking signal and a pruning input, never note
//! content. That write is best effort and runs after the read, outside it:
//! it never fails or changes the answer, it does not move the note's
//! `revision`, and it writes no ledger event. Repeating a call (an MCP
//! client trusting `readOnlyHint`, a workflow retry) only counts the access
//! again.
//!
//! Retrieval legs: lexical (scoped BM25 over `memory_fts` matches and
//! eligible-only statistics), semantic (vectors, with the `embeddings`
//! feature), and the one-hop entity/link graph leg (`memory_entities` and
//! `memory_links`, `docs/memory.md` §5) are wired and fused. The graph leg
//! expands from up to 5 content-leg seeds with eligibility applied before
//! every cap and adds only notes no content leg matched.

use std::collections::{HashMap, HashSet};

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use ua_core::{Config, UaError, UaResult};
use ua_store::Db;
use ua_store::memory_graph::{self, GRAPH_MAX_SEEDS, GraphHit, GraphVia};
use ua_store::memory_lexical::{
    self, EligibleCorpus, MemoryEligibility, ReadSnapshot, SupersededMemoryRow,
    filter_or_tokens_for_kept_terms, score_pass, tokenize_query_tokens,
};

use super::embed::{self, BruteForceIndex, VectorIndex, embedder_for_org};
use super::note::{self, Eligibility, NOTE_COLS, Note, json_list, json_text, mark_untrusted};
use super::rank;
use super::scope::ReadScope;
use crate::blocking;

// ── memory_search ──────────────────────────────────────────────────────────

/// What to search for. The `memory_search` tool documents each field for agents.
#[derive(Debug, Clone, Default)]
pub struct SearchRequest {
    /// Search text. Quotes are ignored; every token is matched as a phrase.
    pub query: String,
    /// Keep notes carrying ALL of these tags (`untagged` selects notes without tags).
    pub tags: Option<Vec<String>>,
    /// 1-50, default 10.
    pub limit: Option<i64>,
    /// Keep notes saved from this host (case-insensitive).
    pub source_host: Option<String>,
    /// Include notes whose `expires_at` has passed.
    pub include_expired: bool,
    /// ISO datetime with a UTC offset: answer for that instant. A note
    /// qualifies when valid_from <= as_of < valid_to and it was created by
    /// then, so a note superseded later is returned.
    pub as_of: Option<String>,
    /// Keep notes by this exact author label.
    pub author: Option<String>,
    /// Keep notes in this knowledge tier (`learned` or `canonical`).
    pub knowledge_tier: Option<String>,
}

pub(crate) struct LexHit {
    pub(crate) seq: i64,
    pub(crate) score: f64,
    pub(crate) and_mode: bool,
}

struct Gathered {
    lexical: Vec<(String, LexHit)>,
    lexical_truncated: bool,
    and_q: String,
    or_q: String,
    semantic: Vec<(String, f32)>,
    graph_seed_count: usize,
    graph: Vec<GraphHit>,
    sims: HashMap<String, f32>,
    notes: Vec<Note>,
    contradictions: HashMap<String, i64>,
    /// The linked notes (`superseded_by`, `contradicts`) the caller can see.
    seen: HashSet<String>,
}

pub(crate) struct LexicalLeg {
    pub(crate) hits: Vec<(String, LexHit)>,
    pub(crate) truncated: bool,
    pub(crate) and_q: String,
    pub(crate) or_q: String,
    pub(crate) contradictions: Option<HashMap<String, i64>>,
}

/// `elig` as `ua-store`'s structured eligibility: the same predicate, built
/// inside `ua-store` for the repository reads that take it.
pub(crate) fn store_eligibility(elig: &Eligibility) -> MemoryEligibility {
    MemoryEligibility {
        org: elig.scope.org.clone(),
        owner_binds: elig.scope.vis.memory_owner_binds(),
        tags: elig.tags.clone(),
        author: elig.author.clone(),
        source_host: elig.source_host.clone(),
        knowledge_tier: elig.knowledge_tier.clone(),
        include_expired: elig.include_expired,
        as_of: elig.as_of.clone(),
        now: elig.now.clone(),
        exclude_index_notes: !note::wants_index_notes(&elig.tags),
    }
}

/// The scoped BM25 leg (`docs/memory.md` §3): candidates and statistics come
/// only from notes `elig` admits. A pure read: it bumps no counter, so
/// `context_pack` reuses it as is.
pub(crate) fn lexical_leg(
    conn: &Connection,
    tokens: &[String],
    elig: &Eligibility,
    collect_contradictions: bool,
) -> UaResult<LexicalLeg> {
    let (w_title, w_content, w_tags) = rank::BM25_WEIGHTS;
    let weights = [w_title, w_content, w_tags];
    let _snap = ReadSnapshot::open(conn)?;
    let lex_elig = store_eligibility(elig);
    let (corpus, contradictions) = if collect_contradictions {
        let (c, map) = EligibleCorpus::for_eligibility_with_contradictions(
            conn,
            &lex_elig,
            rank::MAX_COUNTED_CONTRADICTIONS,
        )?;
        (c, Some(map))
    } else {
        (EligibleCorpus::for_eligibility(conn, &lex_elig)?, None)
    };

    let mut out: Vec<(String, LexHit)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut truncated = false;
    let mut merge = |pass: memory_lexical::ScopedLexPass,
                     and_mode: bool,
                     out: &mut Vec<(String, LexHit)>,
                     truncated: &mut bool| {
        *truncated |= pass.truncated;
        for h in pass.hits {
            if out.len() < rank::FTS_LIMIT && seen.insert(h.id.clone()) {
                out.push((h.id, LexHit { seq: h.seq, score: h.score, and_mode }));
            }
        }
    };

    let and_q = rank::and_query(tokens);
    let and_terms = tokenize_query_tokens(tokens)?;
    let and_pass = score_pass(conn, &corpus, &and_q, &and_terms, weights, rank::FTS_LIMIT, false)?;
    merge(and_pass, true, &mut out, &mut truncated);

    let mut or_q = String::new();
    if out.len() < rank::FTS_OR_THRESHOLD {
        let or_toks = rank::or_tokens(tokens);
        let or_terms = tokenize_query_tokens(&or_toks)?;
        truncated |= or_terms.truncated;
        let kept_or_toks = filter_or_tokens_for_kept_terms(&or_toks, &or_terms)?;
        or_q = rank::or_query_from_tokens(&kept_or_toks);
        // A single token's OR is the AND already run.
        if !or_q.is_empty() && or_q != and_q {
            let or_pass = score_pass(conn, &corpus, &or_q, &or_terms, weights, rank::FTS_LIMIT, false)?;
            merge(or_pass, false, &mut out, &mut truncated);
        }
    }
    Ok(LexicalLeg { hits: out, truncated, and_q, or_q, contradictions })
}

/// The notes `scope` can see that one of `live_ids` superseded, oldest first.
pub fn superseded_lineage_rows(
    conn: &Connection,
    scope: &ReadScope,
    live_ids: &[String],
) -> UaResult<Vec<SupersededMemoryRow>> {
    memory_lexical::superseded_by_scoped(conn, &scope.org, scope.vis.memory_owner_binds(), live_ids)
}

/// Pick up to [`GRAPH_MAX_SEEDS`] content-leg seeds in deterministic content-RRF
/// order (lexical + semantic; lexical only when `exact_guard` is active).
fn select_graph_seeds(
    lexical: &[(String, LexHit)],
    semantic: &[(String, f32)],
    exact_guard: bool,
) -> Vec<String> {
    let lex: HashMap<&str, &LexHit> = lexical.iter().map(|(id, h)| (id.as_str(), h)).collect();
    let lex_ids: Vec<String> = lexical.iter().map(|(id, _)| id.clone()).collect();
    let lexical_rank = rank::competition_ranks(&lex_ids, |id| {
        lex.get(id).map(|h| (u8::from(!h.and_mode), round9(h.score))).unwrap_or((2, 0.0))
    });
    let sem: HashMap<&str, f32> = semantic.iter().map(|(id, s)| (id.as_str(), *s)).collect();
    let sem_ids: Vec<String> = semantic.iter().map(|(id, _)| id.clone()).collect();
    let semantic_rank =
        rank::competition_ranks(&sem_ids, |id| -round9(f64::from(sem.get(id).copied().unwrap_or(0.0))));

    let mut content_ids: Vec<String> = lex_ids;
    if !exact_guard {
        let seen: HashSet<&str> = content_ids.iter().map(String::as_str).collect();
        let extra: Vec<String> =
            semantic.iter().filter(|(id, _)| !seen.contains(id.as_str())).map(|(id, _)| id.clone()).collect();
        content_ids.extend(extra);
    }
    content_ids.sort_by(|a, b| {
        let ra = rank::fuse(&[
            ("lexical", lexical_rank.get(a.as_str()).copied()),
            ("semantic", if exact_guard { None } else { semantic_rank.get(a.as_str()).copied() }),
        ])
        .0;
        let rb = rank::fuse(&[
            ("lexical", lexical_rank.get(b.as_str()).copied()),
            ("semantic", if exact_guard { None } else { semantic_rank.get(b.as_str()).copied() }),
        ])
        .0;
        let la = lexical_rank.get(a.as_str()).copied().unwrap_or(usize::MAX);
        let lb = lexical_rank.get(b.as_str()).copied().unwrap_or(usize::MAX);
        let sa = semantic_rank.get(a.as_str()).copied().unwrap_or(usize::MAX);
        let sb = semantic_rank.get(b.as_str()).copied().unwrap_or(usize::MAX);
        round9(rb)
            .partial_cmp(&round9(ra))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| la.cmp(&lb))
            .then_with(|| sa.cmp(&sb))
            .then_with(|| a.cmp(b))
    });
    content_ids.truncate(GRAPH_MAX_SEEDS);
    content_ids
}

fn gather(
    conn: &Connection,
    tokens: &[String],
    elig: &Eligibility,
    qvec: Option<&[f32]>,
    model: &str,
) -> UaResult<Gathered> {
    // Hold one consistent WAL snapshot across lexical, semantic, graph, and
    // note fetch so concurrent writes cannot cause matched_count / rank drift.
    let _snap = ReadSnapshot::open(conn)?;
    let filter = elig.filter();
    let reuse_contradictions = elig.tags.is_empty()
        && elig.author.is_none()
        && elig.source_host.is_none()
        && elig.knowledge_tier.is_none()
        && !elig.include_expired;
    let LexicalLeg {
        hits: lexical,
        truncated: lexical_truncated,
        and_q,
        or_q,
        contradictions: precomputed_contradictions,
    } = lexical_leg(conn, tokens, elig, reuse_contradictions)?;
    let index = BruteForceIndex;
    let semantic = match qvec {
        Some(v) => {
            index.nearest(conn, model, v, &filter, rank::SEMANTIC_MIN_SIMILARITY, rank::SEMANTIC_TOP_K)?
        }
        None => Vec::new(),
    };
    let exact_guard =
        tokens.len() == 1 && is_identifier_token(&tokens[0]) && lexical.iter().any(|(_, hit)| hit.and_mode);
    let seeds = select_graph_seeds(&lexical, &semantic, exact_guard);
    let mut exclude: HashSet<String> = lexical.iter().map(|(id, _)| id.clone()).collect();
    exclude.extend(semantic.iter().map(|(id, _)| id.clone()));
    let graph_exp = memory_graph::expand(conn, &store_eligibility(elig), &elig.scope.vis, &seeds, &exclude)?;
    let graph_seed_count = graph_exp.seed_count;
    let graph = graph_exp.hits;

    let mut ids: Vec<String> = lexical.iter().map(|(id, _)| id.clone()).collect();
    let mut id_set: HashSet<String> = ids.iter().cloned().collect();
    for (id, _) in &semantic {
        if id_set.insert(id.clone()) {
            ids.push(id.clone());
        }
    }
    for h in &graph {
        if id_set.insert(h.id.clone()) {
            ids.push(h.id.clone());
        }
    }
    let notes = note::fetch_many(conn, &ids, &filter)?;
    // Candidates outside the semantic leg still report their exact similarity.
    let sims = match qvec {
        Some(v) => {
            let outside: Vec<String> =
                ids.iter().filter(|id| !semantic.iter().any(|(s, _)| s == *id)).cloned().collect();
            index.similarities(conn, &elig.scope.org, model, v, &outside)?
        }
        None => HashMap::new(),
    };
    let contradictions = match precomputed_contradictions {
        Some(map) => map,
        None => note::open_contradictions(conn, &elig.scope, elig.as_of.as_deref(), &elig.now)?,
    };
    let linked: Vec<String> = notes.iter().flat_map(Note::linked_ids).collect();
    let seen = note::visible_ids(conn, &elig.scope, &linked)?;
    Ok(Gathered {
        lexical,
        lexical_truncated,
        and_q,
        or_q,
        semantic,
        graph_seed_count,
        graph,
        sims,
        notes,
        contradictions,
        seen,
    })
}

fn snippet_of(content: &str) -> String {
    if content.chars().count() > 150 {
        format!("{}...", content.chars().take(150).collect::<String>())
    } else {
        content.to_string()
    }
}

fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

pub(crate) fn round9(x: f64) -> f64 {
    (x * 1e9).round() / 1e9
}

/// Separators that make a token an identifier when they sit inside it.
const IDENTIFIER_SEPARATORS: [char; 5] = ['-', '_', '.', '/', ':'];

/// Whether a query token looks like an identifier (`quartz-falcon-17`,
/// `v2`, `src/main.rs`, `ns:key`) rather than a plain word: it contains an
/// ASCII digit anywhere, or one of `-` `_` `.` `/` `:` at a position other
/// than its first or last character. Leading or trailing punctuation alone
/// (`-car`, `car.`) does not count, and non-ASCII digits do not count.
fn is_identifier_token(token: &str) -> bool {
    if token.bytes().any(|b| b.is_ascii_digit()) {
        return true;
    }
    let chars: Vec<char> = token.chars().collect();
    chars.len() > 2 && chars[1..chars.len() - 1].iter().any(|c| IDENTIFIER_SEPARATORS.contains(c))
}

struct Candidate {
    note: Note,
    item: Value,
    age_day: i64,
    prior: f64,
    lexical_hit: bool,
    semantic_hit: bool,
}

/// Hybrid search over organization `org`'s notes: returns `{results,
/// retrieval}` (and `as_of` when given). Hits get their access and recall
/// counters bumped, best effort.
///
/// Both legs filter on the caller's scope (its organization, and within it
/// `org` notes plus the `private` notes it owns) inside their query, and the
/// lexical leg computes BM25 in Rust from eligible-only statistics
/// (`docs/memory.md` §3), so a note the caller cannot see never takes a
/// candidate slot, never shifts a visible note's score or order, and never
/// counts as an open contradiction.
pub async fn search(db: &Db, cfg: &Config, scope: &ReadScope, a: SearchRequest) -> UaResult<Value> {
    let org = scope.org.as_str();
    let cleaned = a.query.replace('"', " ");
    let tokens: Vec<String> = cleaned.split_whitespace().map(str::to_string).collect();
    if tokens.is_empty() {
        return Err(UaError::invalid("query must contain at least one search term"));
    }
    let as_of = a.as_of.as_deref().map(|v| note::parse_instant(v, "as_of", false)).transpose()?;
    let knowledge_tier = a
        .knowledge_tier
        .as_deref()
        .map(|v| super::tier::KnowledgeTier::parse(v).map(|t| t.as_str().to_string()))
        .transpose()?;
    let limit = a.limit.unwrap_or(10).clamp(1, 50) as usize;
    let now = cfg.clock.now();
    let elig = Eligibility {
        scope: scope.clone(),
        tags: a
            .tags
            .unwrap_or_default()
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect(),
        author: a.author,
        source_host: a.source_host,
        knowledge_tier,
        include_expired: a.include_expired,
        as_of: as_of.clone(),
        now: now.clone(),
    };

    // Semantic leg: embed the query when an embedder is available for this org.
    let embedder = embedder_for_org(db, cfg, org).await;
    let model = embedder.identity();
    let (qvec, semantic_failure) = if embedder.available() {
        let (e, text) = (embedder.clone(), a.query.clone());
        match blocking(move || Ok(embed::embed_one(&*e, text))).await? {
            Ok(v) => (Some(v), None),
            Err(err) => {
                tracing::debug!(category = err.category, error = %err.message, "memory_search: lexical only");
                (None, Some(err.category))
            }
        }
    } else {
        (None, Some("disabled"))
    };
    let has_semantic = qvec.is_some();

    let g = {
        let (tokens, elig, model) = (tokens.clone(), elig.clone(), model.clone());
        db.read_async(move |c| gather(c, &tokens, &elig, qvec.as_deref(), &model)).await?
    };

    // Lever B: exact/phrase guard for single-token identifier queries.
    // A one-token query shaped like an identifier (`is_identifier_token`: an
    // ASCII digit, or an internal `-` `_` `.` `/` `:`) is an exact lookup, not
    // a paraphrase. When FTS5's phrase (AND) pass matched it, a candidate the
    // lexical leg rejected is a semantic-only near-miss — the fixture's
    // `exact-noise` (`quartz-falcon-71` for `quartz-falcon-17`) — and is
    // dropped so it cannot take a top-5 slot. A plain word (`car`) is not
    // gated: one note that uses it in passing must not cost the query its
    // semantic neighbours, so it keeps normal hybrid ranking. When the
    // lexical leg found nothing, the semantic leg stays the only source of
    // hits either way, so a single-word paraphrase (`sedan` -> `automobile`)
    // still works.
    let exact_guard =
        tokens.len() == 1 && is_identifier_token(&tokens[0]) && g.lexical.iter().any(|(_, hit)| hit.and_mode);

    let lex: HashMap<&str, &LexHit> = g.lexical.iter().map(|(id, h)| (id.as_str(), h)).collect();
    let sem: HashMap<&str, f32> = g.semantic.iter().map(|(id, s)| (id.as_str(), *s)).collect();
    let graph_hits: HashMap<&str, &GraphHit> = g.graph.iter().map(|h| (h.id.as_str(), h)).collect();
    let at = as_of.clone().unwrap_or_else(|| now.clone());
    let at_ms = note::ts_ms(&at).unwrap_or_else(|| cfg.clock.now_ms());

    let mut cands: Vec<Candidate> = Vec::new();
    for n in g.notes {
        let lexical_hit = lex.contains_key(n.id.as_str());
        let semantic_hit = sem.contains_key(n.id.as_str());
        let graph_hit = !lexical_hit && !semantic_hit && graph_hits.contains_key(n.id.as_str());
        if !lexical_hit && !semantic_hit && !graph_hit {
            continue;
        }
        if exact_guard && !lexical_hit && !graph_hit {
            continue;
        }
        let fts = lex.get(n.id.as_str());
        let graph_info = graph_hit.then(|| graph_hits[n.id.as_str()]);
        let similarity =
            sem.get(n.id.as_str()).copied().or_else(|| g.sims.get(&n.id).copied()).unwrap_or(0.0);
        let snippet = snippet_of(&n.content);
        let fts_norm = fts.map(|h| (-h.score).clamp(0.0, 10.0) / 10.0).unwrap_or(0.0);

        // Recency dates the claim: valid_from when set, else the last update.
        let anchor = n.valid_from.as_deref().and_then(note::ts_ms).or_else(|| note::ts_ms(&n.updated_at));
        let age_days = anchor.map(|t| ((at_ms - t) as f64 / 86_400_000.0).max(0.0)).unwrap_or(0.0);
        let recency = 2f64.powf(-age_days / rank::RECENCY_HALF_LIFE_DAYS);
        let access = ((n.access_count.max(0) as f64).ln_1p() / 3.0).min(1.0);
        let age_months = age_days / 30.44;
        let discount = if age_months > rank::DECAY_MONTHS {
            0.95f64.powf(age_months - rank::DECAY_MONTHS).max(0.5)
        } else {
            1.0
        };
        let open = g.contradictions.get(&n.id).copied().unwrap_or(0);
        let conf = n.confidence_block(open);
        let posterior = conf["posterior"].as_f64().unwrap_or(0.5);
        let effective = conf["effective"].as_f64().unwrap_or(0.5);
        let vote = rank::vote_term(0, n.upvoted_count);
        let (prior, prior_inputs) = rank::prior_multiplier(n.salience, effective, vote, discount);

        let mut explanation = json!({
            "lexical": round4(fts_norm),
            "lexical_mode": fts.map(|h| if h.and_mode { "and" } else { "or" }),
            "semantic": if has_semantic { Some(round4(f64::from(similarity))) } else { None },
            "recency": round4(recency),
            "salience": round4(n.salience),
            "access": round4(access),
            "feedback": round4(2.0 * posterior - 1.0),
            "vote": round4(vote),
            "prior": round4(prior),
            "prior_inputs": prior_inputs,
            "confidence_posterior": conf,
            "host": n.source_host,
            "superseded": n.superseded_seen(&g.seen),
            "expired": n.is_expired_at(&at),
            "matched_tags": matched_tags(&tokens, &n.tags),
            "graph": graph_info.map(|h| round4(h.score)),
        });
        if let Some(gh) = graph_info {
            let via_json: Vec<Value> = gh
                .via
                .iter()
                .map(|v| match v {
                    GraphVia::Link { seed, rel } => json!({ "seed": seed, "rel": rel }),
                    GraphVia::Entity { seed, kind, value } => {
                        json!({ "seed": seed, "entity": format!("{kind}:{value}") })
                    }
                    GraphVia::ResolvedEntity { seed, entity_id, seed_key, matched_key } => json!({
                        "seed": seed,
                        "refers_to": entity_id,
                        "via": seed_key,
                        "matched": matched_key,
                    }),
                })
                .collect();
            explanation["graph_via"] = json!(via_json);
        }
        let mut item = n.summary_seen(&g.seen);
        item["snippet"] = json!(snippet);
        item["score"] = json!(fts.map(|h| h.score));
        item["similarity"] = if has_semantic { json!(similarity) } else { Value::Null };
        item["combined_score"] = json!(0.0);
        item["recency"] = json!(round4(recency));
        item["explanation"] = explanation;
        // OKF lifecycle (task #3156): a retired or stale concept ranks lower;
        // nothing in the front matter can raise a note.
        if let Some(concept) = super::okf::parse(&n.content) {
            item["okf"] = concept.block(Some(at_ms));
            item["explanation"]["okf_multiplier"] = json!(round4(concept.rank_factor(at_ms)));
            if concept.is_retired() {
                item["explanation"]["okf_why"] = json!("okf_retired");
            } else if concept.is_stale_at(at_ms) {
                item["explanation"]["okf_why"] = json!("okf_stale");
            }
        }
        cands.push(Candidate { note: n, item, age_day: age_days as i64, prior, lexical_hit, semantic_hit });
    }

    // Fuse per-leg ranks. Recency compares whole days, so same-day notes tie.
    let lex_ids: Vec<String> = g.lexical.iter().map(|(id, _)| id.clone()).collect();
    let lexical_rank = rank::competition_ranks(&lex_ids, |id| {
        lex.get(id).map(|h| (u8::from(!h.and_mode), round9(h.score))).unwrap_or((2, 0.0))
    });
    let sem_ids: Vec<String> = g.semantic.iter().map(|(id, _)| id.clone()).collect();
    let semantic_rank =
        rank::competition_ranks(&sem_ids, |id| -round9(f64::from(sem.get(id).copied().unwrap_or(0.0))));
    let graph_ids: Vec<String> = g.graph.iter().map(|h| h.id.clone()).collect();
    let graph_rank =
        rank::competition_ranks(&graph_ids, |id| -round9(graph_hits.get(id).map_or(0.0, |h| h.score)));
    let cand_ids: Vec<String> = cands.iter().map(|c| c.note.id.clone()).collect();
    let ages: HashMap<String, i64> = cands.iter().map(|c| (c.note.id.clone(), c.age_day)).collect();
    let recency_rank = rank::competition_ranks(&cand_ids, |id| ages.get(id).copied().unwrap_or(i64::MAX));

    // Knowledge tier preference (task #3118): canonical notes (at `as_of` when
    // set) receive a monotone boost; learned notes in an open contradiction
    // with a visible canonical candidate in this result set are attenuated so
    // the authoritative note wins decisively. When no canonical candidates are
    // present, every multiplier is 1.0 and ranking is unchanged.
    let canonical_ids: HashSet<String> = cands
        .iter()
        .filter(|c| c.note.is_canonical_at(as_of.as_deref()))
        .map(|c| c.note.id.clone())
        .collect();
    let mut conflicts_with_canonical: HashSet<String> = HashSet::new();
    if !canonical_ids.is_empty() {
        for c in &cands {
            if canonical_ids.contains(&c.note.id) {
                for target in &c.note.contradicts {
                    if !canonical_ids.contains(target) {
                        conflicts_with_canonical.insert(target.clone());
                    }
                }
            } else if c.note.contradicts.iter().any(|target| canonical_ids.contains(target)) {
                conflicts_with_canonical.insert(c.note.id.clone());
            }
        }
    }

    for c in &mut cands {
        let id = c.note.id.as_str();
        let gr = if !c.lexical_hit && !c.semantic_hit { graph_rank.get(id).copied() } else { None };
        let is_canon = canonical_ids.contains(id);
        let tier_multiplier = if is_canon {
            rank::CANONICAL_BOOST
        } else if conflicts_with_canonical.contains(id) {
            rank::CONFLICTS_WITH_CANONICAL_FACTOR
        } else {
            1.0
        };
        let ranks = [
            ("lexical", lexical_rank.get(id).copied()),
            ("semantic", semantic_rank.get(id).copied()),
            ("graph", gr),
            ("recency", recency_rank.get(id).copied()),
        ];
        let (rrf, parts) = rank::fuse(&ranks);
        let okf_multiplier = c.item["explanation"]["okf_multiplier"].as_f64().unwrap_or(1.0);
        let okf_why = c.item["explanation"]["okf_why"].as_str().map(str::to_string);
        let combined = rrf * c.prior * tier_multiplier * okf_multiplier;
        c.item["combined_score"] = json!(combined);
        let prior_inputs = c.item["explanation"]["prior_inputs"].as_object().cloned().unwrap_or_default();
        let expl = &mut c.item["explanation"];
        expl["ranks"] = json!({
            "lexical": ranks[0].1,
            "semantic": ranks[1].1,
            "graph": ranks[2].1,
            "recency": ranks[3].1,
        });
        expl["rrf"] = json!((rrf * 1e6).round() / 1e6);
        expl["knowledge_tier"] = json!(if is_canon { "canonical" } else { "learned" });
        expl["tier_multiplier"] = json!(round4(tier_multiplier));
        let mut why = rank::why(&parts, c.lexical_hit, c.semantic_hit, &prior_inputs);
        if is_canon && !why.iter().any(|w| w == "canonical") {
            why.push("canonical".into());
        }
        if let Some(w) = okf_why {
            why.push(w);
        }
        expl["why"] = json!(why);
    }
    // Lever A: on an exact RRF tie, prefer the candidate the lexical leg ranked
    // higher. `exact-title` (`signing key`) ties `exact-key` (lex #1, sem #2)
    // with `exact-near` (lex #2, sem #1); the title tie-break used to invert
    // them alphabetically. Lexical rank is the retrieval evidence that the
    // query's terms actually occur in the note, so it decides the tie before
    // title or insertion order.
    cands.sort_by(|a, b| {
        let (sa, sb) = (
            a.item["combined_score"].as_f64().unwrap_or(0.0),
            b.item["combined_score"].as_f64().unwrap_or(0.0),
        );
        let (la, lb) = (
            lexical_rank.get(a.note.id.as_str()).copied().unwrap_or(usize::MAX),
            lexical_rank.get(b.note.id.as_str()).copied().unwrap_or(usize::MAX),
        );
        sb.partial_cmp(&sa)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| la.cmp(&lb))
            .then_with(|| a.note.title.as_deref().unwrap_or("").cmp(b.note.title.as_deref().unwrap_or("")))
            // Insertion order, not the random note id, so a tie (two notes
            // with the same score and title) orders the same on every run.
            .then_with(|| a.note.seq.cmp(&b.note.seq))
    });
    cands.truncate(limit);

    // Compute FTS5 highlighted snippets only for the final `limit` lexical winners.
    let snip_reqs: Vec<(i64, Option<&str>, &str, String, &str)> = cands
        .iter()
        .filter_map(|c| {
            let h = lex.get(c.note.id.as_str())?;
            let q = if h.and_mode { g.and_q.as_str() } else { g.or_q.as_str() };
            (!q.is_empty()).then(|| {
                (h.seq, c.note.title.as_deref(), c.note.content.as_str(), json_text(&c.note.tags), q)
            })
        })
        .collect();
    if !snip_reqs.is_empty() {
        let snips = memory_lexical::compute_snippets(&snip_reqs)?;
        for c in &mut cands {
            if let Some(s) = snips.get(&c.note.seq) {
                c.item["snippet"] = json!(s);
            }
        }
    }

    // Side write: access and recall counters. Best effort; never fails the search.
    let hit_ids: Vec<String> = cands.iter().map(|c| c.note.id.clone()).collect();
    let ts = cfg.clock.now();
    if !hit_ids.is_empty() {
        let (ids, ts2, org) = (json_text(&hit_ids), ts.clone(), org.to_string());
        let res = db
            .write_async(move |tx| {
                tx.execute(
                    "UPDATE memory SET access_count = access_count + 1, last_accessed = ?1, \
                     recalled_count = recalled_count + 1, last_recalled_at = ?1 \
                     WHERE +org_id = ?3 AND id IN (SELECT value FROM json_each(?2))",
                    params![ts2, ids, org],
                )?;
                Ok(())
            })
            .await;
        match res {
            Ok(()) => {
                for c in &mut cands {
                    c.item["access_count"] = json!(c.note.access_count + 1);
                    c.item["last_accessed"] = json!(ts);
                }
            }
            Err(e) => tracing::warn!(error = %e, "memory_search: could not record access"),
        }
    }

    let results: Vec<Value> = cands
        .into_iter()
        .map(|mut c| {
            mark_untrusted(&mut c.item);
            c.item
        })
        .collect();
    let mut out = json!({
        "results": results,
        "retrieval": {
            "version": 1,
            "mode": if has_semantic { "hybrid" } else { "lexical_fallback" },
            "exact_guard": exact_guard,
            "lexical_truncated": g.lexical_truncated,
            "lexical": { "status": "queried", "matched_count": g.lexical.len() },
            "semantic": {
                "status": if has_semantic { "available" } else { "unavailable" },
                "matched_count": g.semantic.len(),
                "failure_category": semantic_failure,
            },
            "graph": {
                "status": "queried",
                "seed_count": g.graph_seed_count,
                "matched_count": g.graph.len(),
            },
        },
    });
    if let Some(at) = as_of {
        out["as_of"] = json!(at);
    }
    Ok(out)
}

/// Tags of the note that the query names (whole tag, or its part after a colon).
fn matched_tags(tokens: &[String], tags: &[String]) -> Vec<String> {
    let toks: Vec<String> = tokens.iter().map(|t| t.to_lowercase()).collect();
    tags.iter()
        .filter(|tag| {
            let t = tag.to_lowercase();
            let tail = t.rsplit(':').next().unwrap_or(&t).to_string();
            toks.iter().any(|k| *k == t || *k == tail)
        })
        .cloned()
        .collect()
}

// ── memory_list ────────────────────────────────────────────────────────────

/// What to list. The `memory_list` tool documents each field for agents.
#[derive(Debug, Clone, Default)]
pub struct ListRequest {
    /// Keep notes carrying this tag.
    pub tag: Option<String>,
    /// 1-200, default 50.
    pub limit: Option<i64>,
    /// Include notes whose `expires_at` has passed.
    pub include_expired: bool,
    /// Keep notes by this exact author label.
    pub author: Option<String>,
    /// Keep notes carrying ALL of these tags (together with `tag`).
    pub tags: Option<Vec<String>>,
    /// Keep notes in this knowledge tier (`learned` or `canonical`).
    pub knowledge_tier: Option<String>,
}

/// The live notes `scope` can see, newest first: returns `{items}`.
/// `cfg.clock` decides expiry.
pub async fn list(db: &Db, cfg: &Config, scope: &ReadScope, a: ListRequest) -> UaResult<Value> {
    let limit = a.limit.unwrap_or(50).clamp(1, 200);
    let knowledge_tier = a
        .knowledge_tier
        .as_deref()
        .map(|v| super::tier::KnowledgeTier::parse(v).map(|t| t.as_str().to_string()))
        .transpose()?;
    let mut wanted: Vec<String> = a.tags.unwrap_or_default();
    if let Some(t) = a.tag {
        wanted.push(t);
    }
    wanted.sort();
    wanted.dedup();
    let elig = Eligibility {
        scope: scope.clone(),
        tags: wanted,
        author: a.author,
        knowledge_tier,
        include_expired: a.include_expired,
        now: cfg.clock.now(),
        ..Default::default()
    };
    db.read_async(move |c| {
        let f = elig.filter();
        let sql = format!(
            "SELECT {NOTE_COLS} FROM memory m WHERE {} ORDER BY m.updated_at DESC, m.seq DESC LIMIT ?",
            f.sql
        );
        let mut p = f.params;
        p.push(SqlValue::Integer(limit));
        let mut stmt = c.prepare(&sql)?;
        let notes: Vec<Note> =
            stmt.query_map(rusqlite::params_from_iter(p), Note::from_row)?.collect::<Result<_, _>>()?;
        let linked: Vec<String> = notes.iter().flat_map(Note::linked_ids).collect();
        let seen = note::visible_ids(c, &elig.scope, &linked)?;
        let items: Vec<Value> = notes
            .iter()
            .map(|n| {
                let mut item = n.summary_seen(&seen);
                n.add_okf(&mut item, &elig.now);
                item
            })
            .collect();
        Ok(json!({ "items": items }))
    })
    .await
}

// ── memory_get ─────────────────────────────────────────────────────────────

/// Which note to read. The `memory_get` tool documents each field for agents.
#[derive(Debug, Clone)]
pub struct GetRequest {
    /// Note id.
    pub id: String,
    /// ISO datetime with a UTC offset: return the note only if it was valid
    /// then; versions are limited to those recorded by then.
    pub as_of: Option<String>,
    /// Add `versions` (prior content and tags, newest first, at most 20) and `versions_total`.
    pub include_versions: bool,
    /// Count this read as an access (the tool's default). A person browsing is not a recall.
    pub count_access: bool,
}

const MAX_VERSIONS_SHOWN: usize = 20;

fn versions(conn: &Connection, org: &str, id: &str, as_of: Option<&str>) -> UaResult<(Vec<Value>, usize)> {
    let mut stmt = conn.prepare(
        "SELECT version, content, tags, updated_at, actor, recorded_at FROM memory_versions \
         WHERE note_id = ?1 AND org_id = ?2 ORDER BY version DESC",
    )?;
    let rows = stmt.query_map(params![id, org], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (version, content, tags, updated_at, actor, recorded_at) = row?;
        if let Some(at) = as_of
            && recorded_at.as_str() > at
        {
            continue;
        }
        out.push(json!({
            "version": version,
            "content": content,
            "tags": json_list(tags),
            "updated_at": updated_at,
            "actor": actor,
            "recorded_at": recorded_at,
        }));
    }
    let total = out.len();
    out.truncate(MAX_VERSIONS_SHOWN);
    Ok((out, total))
}

fn compose(
    conn: &Connection,
    scope: &ReadScope,
    id: &str,
    as_of: Option<&str>,
    include_versions: bool,
    now: &str,
) -> UaResult<Value> {
    let n = note::require(conn, scope, id)?;
    if let Some(at) = as_of
        && !n.valid_at(at)
    {
        let from = n.valid_from.clone().unwrap_or_else(|| n.created_at.clone());
        let to = n.valid_to.clone().unwrap_or_else(|| {
            if n.superseded_by.is_some() {
                "unknown (superseded before validity was recorded)".into()
            } else {
                "now".into()
            }
        });
        return Err(UaError::invalid(format!(
            "memory note {id:?} was not valid at {at}: it is valid from {from} to {to}. \
             Call memory_get without as_of to read it."
        )));
    }
    let mut res = n.summary_in(conn, scope)?;
    n.add_okf(&mut res, as_of.unwrap_or(now));
    res["content"] = json!(n.content);
    res["updated_by"] = json!(n.updated_by);
    res["created_at"] = json!(n.created_at);
    res["revision"] = json!(n.revision());
    if n.is_deleted() {
        res["deleted"] = json!(true);
    }
    let replaced = note::superseded_notes(conn, scope, id)?;
    if !replaced.is_empty() {
        res["supersedes"] = json!(replaced);
    }
    res["links"] = note::note_links(conn, scope, &n)?;
    let open = note::open_contradictions(conn, scope, as_of, now)?.get(id).copied().unwrap_or(0);
    res["confidence_posterior"] = n.confidence_block(open);
    if include_versions {
        // The note itself passed the scope above; its versions are its own.
        let (v, total) = versions(conn, &scope.org, id, as_of)?;
        res["versions"] = json!(v);
        res["versions_total"] = json!(total);
    }
    Ok(res)
}

/// One note `scope` can see, with its content, revision, links and
/// confidence posterior, including a superseded or deleted one. Another
/// organization's note, and a note the scope cannot see, answer `not_found`
/// exactly like a missing one.
pub async fn get(db: &Db, cfg: &Config, scope: &ReadScope, a: GetRequest) -> UaResult<Value> {
    let as_of = a.as_of.as_deref().map(|v| note::parse_instant(v, "as_of", false)).transpose()?;
    let (id, include_versions) = (a.id, a.include_versions);
    let org = scope.org.as_str();
    let (read_id, read_scope, now) = (id.clone(), scope.clone(), cfg.clock.now());
    let mut res = db
        .read_async(move |c| compose(c, &read_scope, &read_id, as_of.as_deref(), include_versions, &now))
        .await?;
    if a.count_access {
        // Access telemetry, best effort (see the module docs): it never
        // fails the read.
        let ts = cfg.clock.now();
        let (ts2, org) = (ts.clone(), org.to_string());
        let counted = db
            .write_async(move |tx| {
                Ok(tx.execute(
                    "UPDATE memory SET access_count = access_count + 1, last_accessed = ?1 \
                     WHERE id = ?2 AND org_id = ?3",
                    params![ts2, id, org],
                )?)
            })
            .await;
        match counted {
            Ok(n) if n > 0 => {
                res["access_count"] = json!(res["access_count"].as_i64().unwrap_or(0) + 1);
                res["last_accessed"] = json!(ts);
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "memory_get: could not record access"),
        }
    }
    mark_untrusted(&mut res);
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::is_identifier_token;

    #[test]
    fn identifier_shape_takes_a_digit_or_an_internal_separator() {
        for t in [
            "quartz-falcon-17",
            "quartz-17",
            "snake_case",
            "main.rs",
            "src/lib",
            "ns:key",
            "v2",
            "17",
            "2023",
        ] {
            assert!(is_identifier_token(t), "{t} is identifier-shaped");
        }
    }

    #[test]
    fn plain_words_are_not_identifiers() {
        for t in ["car", "quartz", "automobile", "Sedan", "x", ""] {
            assert!(!is_identifier_token(t), "{t} is a plain word");
        }
    }

    #[test]
    fn leading_or_trailing_separators_do_not_count() {
        for t in ["-car", "car-", "car.", ".car", "_car_", "/car", "car:", "--", "-", "::"] {
            assert!(!is_identifier_token(t), "{t} has no internal separator");
        }
        // A separator next to the edge is still internal when it is not the edge.
        assert!(is_identifier_token("a-b"));
        assert!(is_identifier_token("-a-b-"));
    }

    #[test]
    fn unicode_is_counted_by_character_not_byte() {
        // Plain words outside ASCII stay plain.
        for t in ["café", "naïve", "über", "日本語", "—car—"] {
            assert!(!is_identifier_token(t), "{t} is a plain word");
        }
        // Non-ASCII digits are not ASCII digits.
        assert!(!is_identifier_token("٣٤"));
        assert!(!is_identifier_token("１７"));
        // An internal separator between multi-byte characters still counts.
        assert!(is_identifier_token("é-ü"));
        assert!(is_identifier_token("日本:語"));
        assert!(is_identifier_token("café2"));
    }

    #[test]
    fn memory_fts_tokenizer_matches_scoped_lexical_constant() {
        let expected = format!("tokenize='{}'", ua_store::memory_lexical::MEMORY_FTS_TOKENIZER);
        assert!(
            crate::schema::SCHEMA.sql.contains(&expected),
            "memory_fts tokenizer drifted from ua_store::memory_lexical::MEMORY_FTS_TOKENIZER"
        );
    }
}
