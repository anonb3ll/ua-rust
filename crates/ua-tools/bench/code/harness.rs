//! `ua code bench`: how well `fs_call_graph` finds callers,
//! `fs_change_impact` finds what a change reaches and `fs_contracts` finds
//! what calls a route of another repository, `fs_search_symbols` finds a
//! declaration by words, and at what cost
//! (included by `ua-cli` and `tests/it/code_bench.rs`; it is not part of the
//! library). See `docs/evals/code-bench.md`.
//!
//! The fixture beside this file is one small shop written in Rust, Python,
//! TypeScript with JavaScript, and Go, with the same names declared more than
//! once on purpose. `labels.json` lists the true callers of each query. The
//! files are read, never compiled in. Every call goes through
//! [`Registry::call`] on a throwaway hub.

// The CLI and the test each use a subset of this module.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, UaResult};
use ua_tools::{Hub, Registry, builtin_registry};

/// Rows asked for per query: enough that the limit never decides a score.
const ROWS: usize = 500;

#[derive(Debug)]
pub struct Options {
    /// The source tree to index. It is only read.
    pub workspace: PathBuf,
    /// The true callers of each query.
    pub labels: PathBuf,
    /// Lowest score allowed per metric, checked in every language.
    pub floor: Option<PathBuf>,
    /// Repositories and the true links between them.
    pub contracts: Option<PathBuf>,
}

/// The throwaway hub's home, removed when the run ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> UaResult<Self> {
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("ua-code-bench-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&dir).map_err(|e| failed("scratch directory", e))?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn read_json<T: serde::de::DeserializeOwned>(what: &str, path: &Path) -> UaResult<T> {
    let text = std::fs::read_to_string(path).map_err(|e| failed(what, e))?;
    serde_json::from_str(&text).map_err(|e| failed(what, e))
}

#[derive(Debug, Deserialize)]
struct Labels {
    queries: Vec<Query>,
    #[serde(default)]
    changes: Vec<ChangeCase>,
    #[serde(default)]
    searches: Vec<SearchCase>,
}

/// Words a person would type, and the declaration they mean.
#[derive(Debug, Deserialize)]
struct SearchCase {
    language: String,
    query: String,
    /// Directory searched.
    path: String,
    expect: Label,
}

/// A search counts as found when the declaration is among this many rows.
const SEARCH_TOP: usize = 5;

/// A change, given as a diff against the workspace as it is.
#[derive(Debug, Deserialize)]
struct ChangeCase {
    language: String,
    diff: String,
    /// The declarations it changes, by name or qualified tail.
    changed: Vec<Label>,
    /// Everything that calls them within two calls.
    callers: Vec<Label>,
}

/// Routes served in one repository and called in another.
#[derive(Debug, Deserialize)]
struct Contracts {
    /// Directories beside the labels file, each a workspace of its own.
    repositories: Vec<String>,
    links: Vec<ContractCase>,
    /// Calls no route answers.
    unserved: Vec<ContractCase>,
}

/// Paths start with the name of the repository directory.
#[derive(Debug, Deserialize)]
struct ContractCase {
    /// Of the calling file.
    language: String,
    key: String,
    provider: Option<String>,
    file: String,
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Query {
    language: String,
    symbol: String,
    /// Where the symbol is declared.
    path: String,
    callers: Vec<Label>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Label {
    file: String,
    /// The caller's name or qualified tail; absent for code outside any
    /// declaration.
    name: Option<String>,
}

impl Label {
    fn is(&self, file: &str, name: Option<&str>) -> bool {
        self.file == file
            && match (&self.name, name) {
                (None, None) => true,
                (Some(want), Some(got)) => got == want || got.ends_with(&format!(".{want}")),
                _ => false,
            }
    }
}

#[derive(Debug, Default, Clone)]
struct Score {
    queries: usize,
    truth: usize,
    found: usize,
    found_scoped: usize,
    rows: usize,
    scoped: usize,
    scoped_right: usize,
    answer_tokens: usize,
    compact_tokens: usize,
    match_line_tokens: usize,
    matching_file_tokens: usize,
    /// The same for changes: declarations and callers together.
    impact_truth: usize,
    impact_found: usize,
    impact_rows: usize,
    impact_tokens: usize,
    searches: usize,
    searches_found: usize,
}

fn ratio(a: usize, b: usize) -> f64 {
    if b == 0 { 1.0 } else { (a as f64 / b as f64 * 10_000.0).round() / 10_000.0 }
}

impl Score {
    fn add(&mut self, o: &Score) {
        self.queries += o.queries;
        self.truth += o.truth;
        self.found += o.found;
        self.found_scoped += o.found_scoped;
        self.rows += o.rows;
        self.scoped += o.scoped;
        self.scoped_right += o.scoped_right;
        self.answer_tokens += o.answer_tokens;
        self.compact_tokens += o.compact_tokens;
        self.match_line_tokens += o.match_line_tokens;
        self.matching_file_tokens += o.matching_file_tokens;
        self.impact_truth += o.impact_truth;
        self.impact_found += o.impact_found;
        self.impact_rows += o.impact_rows;
        self.impact_tokens += o.impact_tokens;
        self.searches += o.searches;
        self.searches_found += o.searches_found;
    }

    fn json(&self) -> Value {
        json!({
            "queries": self.queries,
            "true_callers": self.truth,
            "recall": ratio(self.found, self.truth),
            "precision": ratio(self.found, self.rows),
            "scoped_recall": ratio(self.found_scoped, self.truth),
            "scoped_precision": ratio(self.scoped_right, self.scoped),
            "impact_recall": ratio(self.impact_found, self.impact_truth),
            "impact_precision": ratio(self.impact_found, self.impact_rows),
            "searches": self.searches,
            "search_recall": ratio(self.searches_found, self.searches),
            "tokens": {
                "answer": self.answer_tokens,
                "impact": self.impact_tokens,
                "compact": self.compact_tokens,
                "compact_ratio": ratio(self.compact_tokens, self.answer_tokens),
                "matching_lines": self.match_line_tokens,
                "matching_files": self.matching_file_tokens,
            },
        })
    }
}

fn tokens(s: &str) -> usize {
    s.chars().count().div_ceil(4)
}

/// What a word search for the short name returns: the matching lines, and the
/// size of the files an agent would open to learn which function each is in.
fn text_search(files: &[(String, String)], name: &str) -> (usize, usize) {
    let is_word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let (mut lines, mut whole) = (0, 0);
    for (path, body) in files {
        let mut hit = false;
        for (i, line) in body.lines().enumerate() {
            let found = line.match_indices(name).any(|(at, _)| {
                !is_word(line[..at].chars().next_back()) && !is_word(line[at + name.len()..].chars().next())
            });
            if found {
                hit = true;
                lines += tokens(&format!("{path}:{}:{line}\n", i + 1));
            }
        }
        if hit {
            whole += tokens(body);
        }
    }
    (lines, whole)
}

fn load_sources(root: &Path) -> Vec<(String, String)> {
    const EXTENSIONS: &[&str] =
        &["rs", "py", "pyi", "js", "jsx", "mjs", "cjs", "ts", "mts", "cts", "tsx", "go"];
    const SKIP: &[&str] = &["target", "node_modules", "dist", "build", "vendor"];
    let mut out = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let (path, name) = (e.path(), e.file_name().to_string_lossy().into_owned());
            let Ok(kind) = e.file_type() else { continue };
            if kind.is_dir() && !name.starts_with('.') && !SKIP.contains(&name.as_str()) {
                dirs.push(path);
            } else if kind.is_file()
                && path.extension().is_some_and(|x| EXTENSIONS.contains(&x.to_string_lossy().as_ref()))
                && let Ok(body) = std::fs::read_to_string(&path)
            {
                out.push((path.strip_prefix(root).unwrap_or(&path).to_string_lossy().into_owned(), body));
            }
        }
    }
    out
}

fn caller() -> Caller {
    Caller {
        label: "bench".into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn failed(what: &str, e: impl std::fmt::Display) -> UaError {
    UaError::internal(format!("code bench {what}: {e}"))
}

async fn score(
    hub: &Hub,
    reg: &Registry,
    q: &Query,
    sources: &[(String, String)],
) -> UaResult<(Score, Vec<Value>)> {
    let args = json!({ "symbol": q.symbol, "path": q.path, "limit": ROWS });
    let out = reg.call(hub, &caller(), "fs_call_graph", args).await?;
    let rows = out["results"].as_array().cloned().unwrap_or_default();
    // An agent asks with the default limit; that answer is what it pays for.
    let asked = json!({ "symbol": q.symbol, "path": q.path });
    let short = reg.call(hub, &caller(), "fs_call_graph", asked).await?;
    let asked_compact = json!({ "symbol": q.symbol, "path": q.path, "format": "compact" });
    let short_compact = reg.call(hub, &caller(), "fs_call_graph", asked_compact).await?;
    let name = q.symbol.rsplit('.').next().unwrap_or(&q.symbol);
    let (match_line_tokens, matching_file_tokens) = text_search(sources, name);

    let mut s = Score {
        queries: 1,
        truth: q.callers.len(),
        rows: rows.len(),
        answer_tokens: tokens(&short.to_string()),
        compact_tokens: tokens(&short_compact.to_string()),
        match_line_tokens,
        matching_file_tokens,
        ..Score::default()
    };
    let mut wrong = Vec::new();
    let mut hit: BTreeSet<&Label> = BTreeSet::new();
    let mut hit_scoped: BTreeSet<&Label> = BTreeSet::new();
    for r in &rows {
        let scoped = r["evidence"] == "scoped";
        let label =
            q.callers.iter().find(|l| l.is(r["file_path"].as_str().unwrap_or(""), r["name"].as_str()));
        s.scoped += usize::from(scoped);
        match label {
            Some(l) => {
                hit.insert(l);
                if scoped {
                    hit_scoped.insert(l);
                    s.scoped_right += 1;
                }
            }
            None => wrong.push(json!({
                "kind": if scoped { "scoped_but_wrong" } else { "name_only" },
                "symbol": q.symbol, "declared_in": q.path, "file": r["file_path"], "name": r["name"],
            })),
        }
    }
    for l in q.callers.iter().filter(|l| !hit.contains(l)) {
        wrong.push(json!({
            "kind": "missed", "symbol": q.symbol, "declared_in": q.path, "file": l.file, "name": l.name,
            "omitted": out["omitted"],
        }));
    }
    s.found = hit.len();
    s.found_scoped = hit_scoped.len();
    // A caller found by name and by scope is one caller.
    s.rows = s.rows.min(hit.len() + wrong.iter().filter(|w| w["kind"] != "missed").count());
    Ok((s, wrong))
}

/// How much of what a change reaches is found, and how much else.
async fn score_change(hub: &Hub, reg: &Registry, c: &ChangeCase) -> UaResult<(Score, Vec<Value>)> {
    let out = reg.call(hub, &caller(), "fs_change_impact", json!({ "diff": c.diff, "limit": ROWS })).await?;
    let mut s = Score { impact_tokens: tokens(&out.to_string()), ..Score::default() };
    let mut wrong = Vec::new();
    for (key, truth) in [("changed", &c.changed), ("results", &c.callers)] {
        let got: BTreeSet<(&str, Option<&str>)> = out[key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| (r["file_path"].as_str().unwrap_or(""), r["name"].as_str()))
            .collect();
        let hit = |l: &&Label| got.iter().any(|(file, name)| l.is(file, *name));
        s.impact_truth += truth.len();
        s.impact_found += truth.iter().filter(hit).count();
        s.impact_rows += got.len();
        for l in truth.iter().filter(|l| !hit(l)) {
            wrong.push(json!({ "kind": format!("impact_missed_{key}"), "language": c.language, "file": l.file, "name": l.name }));
        }
        for (file, name) in got.iter().filter(|(file, name)| !truth.iter().any(|l| l.is(file, *name))) {
            wrong.push(json!({ "kind": format!("impact_extra_{key}"), "language": c.language, "file": file, "name": name }));
        }
    }
    Ok((s, wrong))
}

/// Whether the declaration meant is among the first rows of a word search.
async fn score_search(hub: &Hub, reg: &Registry, c: &SearchCase) -> UaResult<(Score, Vec<Value>)> {
    let args = json!({ "query": c.query, "path": c.path });
    let out = reg.call(hub, &caller(), "fs_search_symbols", args).await?;
    let rows = out["results"].as_array().map_or(&[][..], Vec::as_slice);
    let at = rows
        .iter()
        .position(|r| c.expect.is(r["file_path"].as_str().unwrap_or(""), r["qualified_name"].as_str()));
    let found = at.is_some_and(|i| i < SEARCH_TOP);
    let s = Score { searches: 1, searches_found: usize::from(found), ..Score::default() };
    let missed = json!({ "kind": "search_missed", "language": c.language, "query": c.query, "file": c.expect.file,
        "name": c.expect.name, "rank": at.map(|i| i + 1) });
    Ok((s, if found { Vec::new() } else { vec![missed] }))
}

/// How many of the true links are found, and how much else, by the language
/// of the calling file. The first repository asks, and reads the others.
async fn score_contracts(labels: &Path) -> UaResult<Value> {
    let cases: Contracts = read_json("contracts", labels)?;
    let base = labels.canonicalize().map_err(|e| failed("contracts", e))?;
    let base = base.parent().unwrap_or(Path::new("/"));
    let mut roots = Vec::new();
    for r in &cases.repositories {
        roots.push(base.join(r).canonicalize().map_err(|e| failed("repository", e))?);
    }
    let Some((first, others)) = roots.split_first() else {
        return Err(failed("contracts", "no repositories"));
    };
    let scratch = Scratch::new()?;
    let mut cfg = Config::for_home(&scratch.0);
    cfg.workspace = Some(first.clone());
    cfg.read_roots = others.to_vec();
    let of = |i: usize| Caller { label: format!("bench-{i}"), ..caller() };
    for (i, r) in roots.iter().enumerate() {
        cfg.agent_workspaces.insert(of(i).label, r.to_string_lossy().into_owned());
    }
    let hub = Hub::open(cfg).map_err(|e| failed("hub", format!("{e:#}")))?;
    let reg = builtin_registry();
    for i in 0..roots.len() {
        reg.call(&hub, &of(i), "fs_index_symbols", json!({ "path": "." })).await?;
    }
    // `api/src/routes.rs` for a file of the repository in `api`.
    let place = |file: &str| -> String {
        let p = first.join(file);
        let root = roots.iter().find(|r| p.starts_with(r)).unwrap_or(first);
        let name = root.file_name().unwrap_or_default().to_string_lossy();
        format!("{name}/{}", p.strip_prefix(root).unwrap_or(&p).display())
    };
    let mut by_language: BTreeMap<String, [usize; 3]> = BTreeMap::new();
    let mut differences = Vec::new();
    let mut answer_tokens = 0;
    for (orphans, truth) in [(false, &cases.links), (true, &cases.unserved)] {
        let args = json!({ "orphans": orphans, "role": "uses", "path": others.first(), "limit": ROWS });
        let out = reg.call(&hub, &of(0), "fs_contracts", args).await?;
        answer_tokens += tokens(&out.to_string());
        let got: Vec<(String, Option<String>, String, Option<&str>)> = out["results"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                (
                    r["key"].as_str().unwrap_or("").to_string(),
                    r["provider_file"].as_str().map(place),
                    place(r["user_file"].as_str().unwrap_or("")),
                    r["user_symbol"].as_str(),
                )
            })
            .collect();
        let is =
            |c: &ContractCase,
             (key, provider, file, name): &(String, Option<String>, String, Option<&str>)| {
                let user = Label { file: c.file.clone(), name: c.name.clone() };
                c.key == *key && c.provider == *provider && user.is(file, *name)
            };
        let show = |kind: &str, key: &str, provider: &Option<String>, file: &str, name: Option<&str>| json!({ "kind": kind, "key": key, "provider": provider, "file": file, "name": name });
        for c in truth {
            let n = by_language.entry(c.language.clone()).or_default();
            n[0] += 1;
            if got.iter().any(|g| is(c, g)) {
                n[1] += 1;
            } else {
                differences.push(show("contract_missed", &c.key, &c.provider, &c.file, c.name.as_deref()));
            }
        }
        for g in &got {
            // A row counts for the language of its file, right or wrong.
            let same = |c: &&ContractCase| c.file.rsplit('.').next() == g.2.rsplit('.').next();
            let language = cases.links.iter().find(same).map_or("other", |c| c.language.as_str());
            by_language.entry(language.to_string()).or_default()[2] += 1;
            if !truth.iter().any(|c| is(c, g)) {
                differences.push(show("contract_extra", &g.0, &g.1, &g.2, g.3));
            }
        }
    }
    let score = |[truth, found, rows]: [usize; 3]| json!({ "links": truth, "contract_recall": ratio(found, truth), "contract_precision": ratio(found, rows) });
    let all = by_language.values().fold([0; 3], |a, n| [a[0] + n[0], a[1] + n[1], a[2] + n[2]]);
    Ok(json!({
        "all": score(all),
        "languages": by_language.iter().map(|(k, n)| (k.clone(), score(*n))).collect::<BTreeMap<_, _>>(),
        "differences": differences,
        "answer_tokens": answer_tokens,
    }))
}

/// Index the workspace, score every query, and compare with the floors.
pub async fn run(opts: Options) -> UaResult<Value> {
    let root = opts.workspace.canonicalize().map_err(|e| failed("workspace", e))?;
    let labels: Labels = read_json("labels", &opts.labels)?;
    let floors: Option<BTreeMap<String, f64>> =
        opts.floor.as_deref().map(|p| read_json("floor", p)).transpose()?;

    let scratch = Scratch::new()?;
    let mut cfg = Config::for_home(&scratch.0);
    cfg.workspace = Some(root.clone());
    let hub = Hub::open(cfg).map_err(|e| failed("hub", format!("{e:#}")))?;
    let reg = builtin_registry();
    // Pages, not file sizes: the write-ahead log would count a page twice.
    let db_bytes = || {
        hub.db().read(|c| {
            Ok(c.query_row(
                "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
                [],
                |r| r.get::<_, i64>(0),
            )?)
        })
    };
    let before = db_bytes()?;
    let started = Instant::now();
    let index = reg.call(&hub, &caller(), "fs_index_symbols", json!({ "path": "." })).await?;
    let seconds = started.elapsed().as_secs_f64();
    let after = db_bytes()?;

    let sources = load_sources(&root);
    let mut total = Score::default();
    let mut by_language: BTreeMap<String, Score> = BTreeMap::new();
    let mut misses = Vec::new();
    let mut slowest = 0f64;
    for q in &labels.queries {
        let t = Instant::now();
        let (s, wrong) = score(&hub, &reg, q, &sources).await?;
        slowest = slowest.max(t.elapsed().as_secs_f64() * 1000.0 / 3.0);
        total.add(&s);
        by_language.entry(q.language.clone()).or_default().add(&s);
        misses.extend(wrong);
    }

    for c in &labels.changes {
        let (s, wrong) = score_change(&hub, &reg, c).await?;
        total.add(&s);
        by_language.entry(c.language.clone()).or_default().add(&s);
        misses.extend(wrong);
    }

    for c in &labels.searches {
        let (s, wrong) = score_search(&hub, &reg, c).await?;
        total.add(&s);
        by_language.entry(c.language.clone()).or_default().add(&s);
        misses.extend(wrong);
    }

    let mut report = json!({
        "callers": total.json(),
        "languages": by_language.iter().map(|(k, v)| (k.clone(), v.json())).collect::<BTreeMap<_, _>>(),
        "differences": misses,
        "index": {
            "files": index["files_indexed"],
            "symbols": index["symbols_indexed"],
            "calls": index["calls_indexed"],
            "seconds": (seconds * 1000.0).round() / 1000.0,
            "database_bytes": after - before,
            "slowest_query_ms": (slowest * 10.0).round() / 10.0,
        },
    });
    if let Some(contracts) = &opts.contracts {
        report["contracts"] = score_contracts(contracts).await?;
    }
    if let Some(floors) = floors {
        report["floor"] = floor(&report, &floors);
    }
    Ok(report)
}

/// Every language has to hold the floor: a total would hide a weak one.
fn floor(report: &Value, floors: &BTreeMap<String, f64>) -> Value {
    let mut checks = Vec::new();
    let sections = [(&report["languages"], false), (&report["contracts"]["languages"], true)];
    let scores = sections.iter().flat_map(|(s, of)| s.as_object().into_iter().flatten().map(|l| (l, *of)));
    for ((language, s), contracts) in scores {
        for (metric, min) in floors.iter().filter(|(m, _)| m.starts_with("contract_") == contracts) {
            let value = s[metric].as_f64().unwrap_or(0.0);
            checks.push(json!({
                "metric": format!("{language}.{metric}"), "value": value, "min": min, "ok": value >= *min,
            }));
        }
    }
    json!({ "ok": checks.iter().all(|c| c["ok"] == json!(true)), "checks": checks })
}

/// A short summary for a terminal.
pub fn table(r: &Value) -> String {
    let mut out = String::from(
        "language     queries callers  recall  precision  scoped recall  scoped precision  impact recall  \
         impact precision\n",
    );
    let line = |name: &str, s: &Value| {
        format!(
            "{name:<12} {:>7} {:>7} {:>7} {:>10} {:>14} {:>17} {:>14} {:>17}\n",
            s["queries"],
            s["true_callers"],
            s["recall"],
            s["precision"],
            s["scoped_recall"],
            s["scoped_precision"],
            s["impact_recall"],
            s["impact_precision"]
        )
    };
    for (k, v) in r["languages"].as_object().into_iter().flatten() {
        out.push_str(&line(k, v));
    }
    out.push_str(&line("all", &r["callers"]));
    let (t, i) = (&r["callers"]["tokens"], &r["index"]);
    out.push_str(&format!(
        "tokens: answers {}, compact {} ({:.2}x), matching lines {}, matching files {}\n",
        t["answer"],
        t["compact"],
        t["compact_ratio"].as_f64().unwrap_or(0.0),
        t["matching_lines"],
        t["matching_files"]
    ));
    out.push_str(&format!(
        "index: {} files, {} calls, {} s, {} bytes; slowest query {} ms\n",
        i["files"], i["calls"], i["seconds"], i["database_bytes"], i["slowest_query_ms"]
    ));
    out.push_str(&format!(
        "word searches: {}, found in the first {SEARCH_TOP}: {}\n",
        r["callers"]["searches"], r["callers"]["search_recall"]
    ));
    for (k, s) in r["contracts"]["languages"].as_object().into_iter().flatten() {
        out.push_str(&format!(
            "contracts {k:<8} {:>3} links, recall {}, precision {}\n",
            s["links"], s["contract_recall"], s["contract_precision"]
        ));
    }
    if let Some(ok) = r["floor"]["ok"].as_bool() {
        out.push_str(if ok { "floor: ok\n" } else { "floor: FAILED\n" });
    }
    out
}
