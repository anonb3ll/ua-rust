//! `vault_query`: embedding-free graph retrieval. Lexical seeds are walked
//! through Personalized PageRank (Haveliwala 2002) over the `[[wikilink]]`
//! graph — using indexed `vault_note` / `links_to` rows in the shared graph
//! store via [`ua_graph::seed_expand`] when available (`docs/graph.md` C2,
//! `docs/knowledge-graph.md` K4), with the disk walk kept as a seamless
//! fallback for unindexed notes.

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use regex::Regex;
use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{DEFAULT_ORG, UaError, UaResult};
use ua_graph::query::{PPR_MAX_RESULTS, PPR_MAX_SEEDS};
use ua_graph::{EdgeKind, NodeKind, SeedExpandRequest, SeedInput, WalkDirection, seed_expand};
use ua_store::graph::{SqliteGraph, VisibilityScope};
use ua_store::kg;

use super::{SEARCH_FILE_MAX_BYTES, Vault, graph_index, links, read_text_lossy, stem, vault};
use crate::registry::{Registry, ToolCtx, blocking, tool};

const DAMPING: f64 = 0.85;
const MAX_ITERS: usize = 30;
const EPS: f64 = 1e-6;

static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[a-z0-9]+").expect("static regex"));
static H1: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^#\s+(.+?)\s*$").expect("static regex"));

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryArgs {
    /// Free-text query; tokens of two or more letters or digits seed the walk.
    pub query: String,
    /// Vault directory to search (default: the vault root).
    #[serde(default = "dot")]
    pub path: String,
    /// 1-50 (default 10).
    #[serde(default = "ten")]
    pub max_results: usize,
}

fn dot() -> String {
    ".".into()
}

fn ten() -> usize {
    10
}

struct Note {
    path: String,
    title: String,
    content: String,
    lower: String,
    stem_lower: String,
    targets: Vec<String>,
}

struct ScannedCorpus {
    notes: Vec<Note>,
    index: HashMap<String, usize>,
    terms: Vec<String>,
    lexical: Vec<f64>,
    seeds: usize,
    cap: usize,
    is_vault_root: bool,
}

fn snippet(content: &str, terms: &[String]) -> String {
    let pick = content
        .lines()
        .find(|l| {
            let low = l.to_lowercase();
            terms.iter().any(|t| low.contains(t.as_str()))
        })
        .or_else(|| content.lines().find(|l| !l.trim().is_empty()))
        .unwrap_or("");
    pick.trim().chars().take(200).collect()
}

fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

fn scan_corpus(v: &Vault, a: &QueryArgs) -> UaResult<ScannedCorpus> {
    if a.query.trim().is_empty() {
        return Err(UaError::invalid("query must not be empty"));
    }
    let root = v.resolve(&a.path)?;
    if !root.is_dir() {
        return Err(UaError::invalid(format!("not a directory: {}", a.path)));
    }
    let cap = a.max_results.clamp(1, 50);

    // Stage 1: corpus. The first note in path order wins a stem collision.
    let mut notes: Vec<Note> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for f in v.notes_under(&root) {
        let s = stem(&f);
        if index.contains_key(&s) {
            continue;
        }
        let Some(content) = read_text_lossy(&v.root, &f, SEARCH_FILE_MAX_BYTES) else { continue };
        let targets = links::extract(&content).into_iter().map(|l| links::target_name(&l.target)).collect();
        let title = H1.captures(&content).map(|c| c[1].trim().to_string()).unwrap_or_else(|| s.clone());
        index.insert(s.clone(), notes.len());
        notes.push(Note {
            path: v.rel(&f),
            title,
            lower: content.to_lowercase(),
            content,
            stem_lower: s.to_lowercase(),
            targets,
        });
    }

    // Stage 2: lexical seed scores.
    let lowered = a.query.to_lowercase();
    let terms: Vec<String> =
        TOKEN.find_iter(&lowered).map(|m| m.as_str().to_string()).filter(|t| t.len() >= 2).collect();
    let mut lexical = vec![0.0f64; notes.len()];
    for (i, note) in notes.iter().enumerate() {
        let hay = format!("{} {}", note.stem_lower, note.title.to_lowercase());
        for t in &terms {
            if hay.contains(t.as_str()) {
                lexical[i] += 3.0;
            }
            let count = note.lower.matches(t.as_str()).count();
            if count > 0 {
                lexical[i] += 1.0 + 0.1 * count.min(10) as f64;
            }
        }
    }
    let seeds = lexical.iter().filter(|x| **x > 0.0).count();
    let is_vault_root = root == v.root;
    Ok(ScannedCorpus { notes, index, terms, lexical, seeds, cap, is_vault_root })
}

/// Run Personalized PageRank through [`ua_graph::seed_expand`] when querying
/// the vault root and the live `vault_note` index matches the scanned disk
/// corpus 1-to-1 in both path set and per-note `content_sha256`.
///
/// Returns `Ok(None)` — falling back to [`disk_walk_ppr`] — when:
/// - `path` targets a subdirectory (so subtree `notes`, `edges`, and PPR mass
///   stay strictly scoped to the requested directory), or
/// - any note is missing from the index, extra live `vault_note` rows remain
///   after an external deletion, or any note's disk content hash differs from
///   its indexed `meta_json.content_sha256` (e.g. external disk edit).
fn try_indexed_ppr(conn: &mut Connection, corpus: &ScannedCorpus) -> UaResult<Option<Value>> {
    if !corpus.is_vault_root || corpus.notes.is_empty() || corpus.seeds == 0 {
        return Ok(None);
    }
    let indexed = kg::live_vault_note_nodes(conn, DEFAULT_ORG)?;
    if indexed.len() != corpus.notes.len() {
        return Ok(None);
    }
    let mut indexed_by_path: HashMap<String, (String, Option<String>)> =
        HashMap::with_capacity(indexed.len());
    for node in indexed {
        let digest = serde_json::from_str::<Value>(&node.meta_json).ok().and_then(|v| {
            v.get(graph_index::META_CONTENT_SHA256).and_then(Value::as_str).map(str::to_string)
        });
        indexed_by_path.insert(node.external_id, (node.id, digest));
    }
    let mut id_by_path: HashMap<&str, &str> = HashMap::with_capacity(corpus.notes.len());
    for note in &corpus.notes {
        let Some((id, stored_hash)) = indexed_by_path.get(&note.path) else {
            return Ok(None);
        };
        if stored_hash.as_deref() != Some(graph_index::content_sha256(&note.content).as_str()) {
            return Ok(None);
        }
        id_by_path.insert(note.path.as_str(), id.as_str());
    }

    // Top lexical seeds (up to PPR_MAX_SEEDS), deterministic order.
    let mut seed_indices: Vec<usize> = (0..corpus.notes.len()).filter(|&i| corpus.lexical[i] > 0.0).collect();
    seed_indices.sort_by(|&a, &b| {
        corpus.lexical[b]
            .partial_cmp(&corpus.lexical[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| corpus.notes[a].path.cmp(&corpus.notes[b].path))
    });
    seed_indices.truncate(PPR_MAX_SEEDS);
    let seed_inputs: Vec<SeedInput> = seed_indices
        .iter()
        .filter_map(|&i| {
            id_by_path
                .get(corpus.notes[i].path.as_str())
                .map(|id| SeedInput { node_id: (*id).to_string(), weight: corpus.lexical[i] })
        })
        .collect();
    if seed_inputs.is_empty() {
        return Ok(None);
    }

    let mut repo = SqliteGraph::new(conn);
    let expanded = seed_expand(
        &mut repo,
        SeedExpandRequest {
            org_id: DEFAULT_ORG.to_string(),
            seeds: seed_inputs,
            edge_kinds: vec![EdgeKind::LinksTo],
            node_kinds: vec![NodeKind::VaultNote],
            as_of: None,
            include_proposed: false,
            walk_direction: WalkDirection::Undirected,
            damping: Some(DAMPING),
            max_iters: Some(MAX_ITERS),
            eps: Some(EPS),
            max_results: Some(PPR_MAX_RESULTS),
            skip_hubs_over: None,
            deadline_ms: None,
            scope: VisibilityScope::org_only(),
        },
    )?;

    let ppr_by_path: HashMap<&str, (f64, usize, usize)> = expanded
        .results
        .iter()
        .map(|item| (item.external_id.as_str(), (item.pagerank_norm, item.links_out, item.links_in)))
        .collect();

    let max_lex = corpus.lexical.iter().cloned().fold(0.0, f64::max);
    let mut ranked: Vec<(f64, f64, f64, usize, usize, usize)> = (0..corpus.notes.len())
        .filter_map(|i| {
            let lex = corpus.lexical[i];
            let (pn, lout, lin) =
                ppr_by_path.get(corpus.notes[i].path.as_str()).copied().unwrap_or((0.0, 0, 0));
            if lex <= 0.0 && pn <= 0.0 {
                return None;
            }
            let ln = if max_lex > 0.0 { lex / max_lex } else { 0.0 };
            Some((0.5 * ln + 0.5 * pn, ln, pn, lout, lin, i))
        })
        .collect();
    ranked.sort_by(|x, y| {
        y.0.partial_cmp(&x.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| corpus.notes[x.5].path.cmp(&corpus.notes[y.5].path))
    });

    let results: Vec<Value> = ranked
        .into_iter()
        .take(corpus.cap)
        .map(|(score, ln, pn, lout, lin, i)| {
            let note = &corpus.notes[i];
            json!({
                "path": note.path,
                "title": note.title,
                "score": round4(score),
                "lexical": round4(ln),
                "pagerank": round4(pn),
                "snippet": snippet(&note.content, &corpus.terms),
                "links_out": lout,
                "links_in": lin,
            })
        })
        .collect();

    let graph = json!({
        "notes": corpus.notes.len(),
        "edges": expanded.graph.edges,
        "seeds": corpus.seeds,
        "source": "graph",
    });
    Ok(Some(json!({ "results": results, "graph": graph })))
}

fn disk_walk_ppr(corpus: ScannedCorpus) -> Value {
    let n = corpus.notes.len();
    if n == 0 {
        return json!({"results": [], "graph": {"notes": 0, "edges": 0, "seeds": 0}});
    }

    // Directed adjacency for reporting, undirected union for the walk.
    let mut out_adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut in_adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for (i, note) in corpus.notes.iter().enumerate() {
        for t in &note.targets {
            if let Some(&j) = corpus.index.get(t)
                && j != i
            {
                out_adj[i].insert(j);
                in_adj[j].insert(i);
            }
        }
    }
    let undirected: Vec<Vec<usize>> =
        (0..n).map(|i| out_adj[i].union(&in_adj[i]).copied().collect()).collect();
    let edges: usize = out_adj.iter().map(BTreeSet::len).sum();
    let graph = json!({"notes": n, "edges": edges, "seeds": corpus.seeds});
    if corpus.seeds == 0 {
        return json!({"results": [], "graph": graph});
    }

    // Personalized PageRank by power iteration. Dangling mass returns to the
    // teleport distribution instead of vanishing.
    let total: f64 = corpus.lexical.iter().sum();
    let teleport: Vec<f64> = corpus.lexical.iter().map(|x| x / total).collect();
    let mut p = teleport.clone();
    for _ in 0..MAX_ITERS {
        let mut next: Vec<f64> = teleport.iter().map(|t| (1.0 - DAMPING) * t).collect();
        let mut dangling = 0.0;
        for i in 0..n {
            let mass = DAMPING * p[i];
            if undirected[i].is_empty() {
                dangling += mass;
            } else {
                let share = mass / undirected[i].len() as f64;
                for &j in &undirected[i] {
                    next[j] += share;
                }
            }
        }
        if dangling > 0.0 {
            for i in 0..n {
                next[i] += dangling * teleport[i];
            }
        }
        let delta: f64 = (0..n).map(|i| (next[i] - p[i]).abs()).sum();
        p = next;
        if delta < EPS {
            break;
        }
    }

    let max_lex = corpus.lexical.iter().cloned().fold(0.0, f64::max);
    let max_ppr = p.iter().cloned().fold(0.0, f64::max);
    let mut ranked: Vec<(f64, f64, f64, usize)> = (0..n)
        .filter(|&i| corpus.lexical[i] > 0.0 || p[i] > 0.0)
        .map(|i| {
            let ln = if max_lex > 0.0 { corpus.lexical[i] / max_lex } else { 0.0 };
            let pn = if max_ppr > 0.0 { p[i] / max_ppr } else { 0.0 };
            (0.5 * ln + 0.5 * pn, ln, pn, i)
        })
        .collect();
    ranked.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap_or(std::cmp::Ordering::Equal));
    let results: Vec<Value> = ranked
        .into_iter()
        .take(corpus.cap)
        .map(|(score, ln, pn, i)| {
            let note = &corpus.notes[i];
            json!({
                "path": note.path,
                "title": note.title,
                "score": round4(score),
                "lexical": round4(ln),
                "pagerank": round4(pn),
                "snippet": snippet(&note.content, &corpus.terms),
                "links_out": out_adj[i].len(),
                "links_in": in_adj[i].len(),
            })
        })
        .collect();
    json!({"results": results, "graph": graph})
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "vault_query",
            "Embedding-free graph retrieval over [[wikilinks]]: lexical seeds walked through Personalized PageRank (via indexed vault_note / links_to rows in the graph store when indexed, with disk-walk fallback). Returns {results: [{path, title, score, lexical, pagerank, snippet, links_out, links_in}], graph: {notes, edges, seeds, source?}}. max_results is capped at 50.",
            |ctx: ToolCtx, a: QueryArgs| async move {
                let v = vault(&ctx)?;
                let corpus = blocking(move || scan_corpus(&v, &a)).await?;
                if corpus.notes.is_empty() || corpus.seeds == 0 {
                    return Ok(disk_walk_ppr(corpus));
                }
                let db = ctx.hub.db().clone();
                let (indexed, corpus) = db
                    .read_mut_async(move |conn| {
                        let out = try_indexed_ppr(conn, &corpus)?;
                        Ok((out, corpus))
                    })
                    .await?;
                match indexed {
                    Some(v) => Ok(v),
                    None => Ok(disk_walk_ppr(corpus)),
                }
            },
        )
        .family("vault")
        .read_only(),
    );
}
