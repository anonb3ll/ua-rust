//! `fs_contracts`: routes and environment names that tie repositories together
//! (`docs/code-intelligence.md`, "Contracts between repositories").
//!
//! The index keeps, for each file, the routes it serves and calls and the
//! environment names it sets and reads. This tool joins them over every view
//! the caller may read: their own workspace and the read roots. A view
//! elsewhere is counted, never named.

mod extract;
mod matching;
mod paths;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::safety::resolve_for_read;
use ua_core::{UaError, UaResult};
use ua_store::code_contracts::{RepoFiles, contracts_in, repositories_in};
use ua_store::code_views::{View, view_roots, views};

pub(super) use self::extract::{FileContracts, extract};
use self::matching::{Link, Links, Missing, Site};
use super::calls::EXTRACTOR_VERSION;
use super::compact::{OutputFormat, PageArgs, RowSchema, apply_paging, query_fingerprint, view_state};
use super::freshness::check;
use super::index::{dot, rel_slash};
use crate::families::workspace::{Sandbox, default_org_roots, sandbox_default_only};
use crate::registry::{Registry, ToolCtx, tool};

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 500;
/// Checkouts joined for one answer.
const MAX_PARTS: usize = 16;
/// Stored rows read for one answer.
const MAX_ROWS: usize = 200_000;
/// Repositories an answer lists under `max_tokens`.
const MAX_LISTED_BUDGETED: usize = 5;
/// Longest the files of all checkouts together may take to compare.
const CHECK_BUDGET: Duration = Duration::from_secs(3);
/// Times an answer is read again because a refresh ran beside it.
const ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContractKind {
    /// HTTP routes served and called (default).
    #[default]
    Route,
    /// Environment variable names set and read. Values are never stored.
    Env,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContractRole {
    /// The side that serves a route or sets a name.
    Provides,
    /// The side that calls a route or reads a name.
    Uses,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContractsArgs {
    /// `route` (default) or `env`.
    #[serde(default)]
    pub kind: ContractKind,
    /// Only this route (`/api/tasks/{id}`; end it with `/*` for all below) or
    /// this environment name.
    #[serde(default)]
    pub key: Option<String>,
    /// File or directory one side must be in (default ".", everything the
    /// caller may read). An absolute path may point into a read root. Where a
    /// repository has several checkouts, the one that holds `path` answers.
    #[serde(default = "dot")]
    pub path: String,
    /// The side that must be in `path`: `provides` or `uses` (default either).
    #[serde(default)]
    pub role: Option<ContractRole>,
    /// Return instead the routes nothing in the index calls, and the calls no
    /// indexed route answers.
    #[serde(default)]
    pub orphans: bool,
    /// Include rows in test code (default false); those left out are counted.
    #[serde(default)]
    pub include_tests: bool,
    /// Most rows returned (default 100, maximum 500).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Token budget for the whole serialized answer (~4 chars/token); trims
    /// whole rows and returns `next_cursor` when more remain.
    #[serde(default)]
    pub max_tokens: Option<i64>,
    /// Opaque continuation cursor returned by a previous budgeted call.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Output representation: `json` (default) or `compact` (tab-separated text).
    #[serde(default)]
    pub format: Option<OutputFormat>,
}

/// One checkout the caller may read, or the part of it under a read root.
#[derive(Debug, Clone)]
struct Part {
    workspace: PathBuf,
    view: View,
    /// Workspace-relative: the view's root, or the read root below it.
    prefix: String,
    /// Its repositories that no earlier part answers for.
    repos: Vec<RepoFiles>,
}

impl Part {
    fn dir(&self) -> PathBuf {
        // Joining an empty path would add a slash.
        if self.prefix.is_empty() { self.workspace.clone() } else { self.workspace.join(&self.prefix) }
    }
}

#[derive(Debug, Default)]
struct Parts {
    parts: Vec<Part>,
    /// Views wholly or partly outside the caller's roots.
    outside: usize,
    /// Checkouts of a repository another part answers for.
    duplicates: usize,
    over_limit: usize,
    /// The index holds a file at or below the path asked about.
    target_indexed: bool,
}

/// The views the caller may read, the one that holds `target` first.
fn parts(
    conn: &Connection,
    org: &str,
    sb: &Sandbox,
    configured: &HashSet<PathBuf>,
    target: &Path,
) -> UaResult<Parts> {
    let mut out = Parts::default();
    let roots = sb.all_read_roots();
    let mut workspaces: Vec<String> = view_roots(conn, org)?.into_iter().map(|(ws, _)| ws).collect();
    workspaces.dedup();
    let mut found = Vec::new();
    for ws in workspaces {
        let (root, all) = (PathBuf::from(&ws), views(conn, org, &ws)?);
        // A workspace no longer configured has rows only until they are swept.
        if root != sb.root && !configured.contains(&root) {
            out.outside += all.len();
            continue;
        }
        for view in all {
            let dir = root.join(&view.root);
            if roots.iter().any(|r| dir.starts_with(r)) {
                let prefix = view.root.clone();
                found.push(Part { workspace: root.clone(), view, prefix, repos: Vec::new() });
                continue;
            }
            out.outside += 1;
            let below: Vec<&PathBuf> = roots.iter().filter(|r| r.starts_with(&dir)).collect();
            for r in below.iter().filter(|r| !below.iter().any(|o| o != *r && r.starts_with(o))) {
                let prefix = rel_slash(&root, r);
                found.push(Part { workspace: root.clone(), view: view.clone(), prefix, repos: Vec::new() });
            }
        }
    }
    found.sort_by_cached_key(|p| {
        let dir = p.dir();
        let holds = if target.starts_with(&dir) { dir.components().count() } else { 0 };
        (
            std::cmp::Reverse(holds),
            p.workspace != sb.root,
            p.prefix != p.view.root,
            !p.view.root.is_empty(),
            p.workspace.clone(),
            p.prefix.clone(),
        )
    });
    let mut answered: HashMap<String, i64> = HashMap::new();
    for mut p in found {
        let repos = repositories_in(conn, org, p.view.id, &p.prefix, EXTRACTOR_VERSION)?;
        let n = repos.len();
        // Two read roots may each hold a part of one checkout.
        let free = |r: &RepoFiles| answered.get(&r.repo).is_none_or(|v| *v == p.view.id);
        p.repos = repos.into_iter().filter(free).collect();
        out.duplicates += n - p.repos.len();
        if p.repos.is_empty() {
            continue;
        }
        if out.parts.len() >= MAX_PARTS {
            out.over_limit += 1;
            continue;
        }
        out.target_indexed |= if target.starts_with(p.dir()) {
            let below = rel_slash(&p.workspace, target);
            !repositories_in(conn, org, p.view.id, &below, EXTRACTOR_VERSION)?.is_empty()
        } else {
            p.dir().starts_with(target)
        };
        answered.extend(p.repos.iter().map(|r| (r.repo.clone(), p.view.id)));
        out.parts.push(p);
    }
    Ok(out)
}

/// `p` as the caller names it: relative to their workspace, else absolute in
/// a read root, else its last name alone.
fn shown(sb: &Sandbox, p: &Path) -> String {
    if p.starts_with(&sb.root) {
        let rel = rel_slash(&sb.root, p);
        return if rel.is_empty() { ".".into() } else { rel };
    }
    if sb.read_roots.iter().any(|r| p.starts_with(r)) {
        return p.to_string_lossy().into_owned();
    }
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// What a repository key names, as the caller names it.
fn repository(sb: &Sandbox, key: &str) -> String {
    let path = key.split_once(':').map_or(key, |(_, p)| p);
    shown(sb, Path::new(path.strip_suffix("/.git").unwrap_or(path)))
}

/// What the rows of an answer must have.
struct Filter<'a> {
    a: &'a ContractsArgs,
    /// Normalized.
    key: Option<&'a str>,
    /// `None` when everything the caller may read counts.
    under: Option<&'a str>,
}

impl Filter<'_> {
    fn key_fits(&self, site: Option<&Site>) -> bool {
        match (self.key, site) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(key), Some(s)) if self.a.kind == ContractKind::Env => s.row.key == key,
            (Some(key), Some(s)) => paths::same_or_below(key, &s.row.key),
        }
    }

    fn in_path(&self, site: Option<&Site>) -> bool {
        let Some(site) = site else { return false };
        self.under.is_none_or(|u| ua_store::code_views::is_under(&site.file, u))
    }

    fn keeps(&self, provider: Option<&Site>, user: Option<&Site>) -> bool {
        let in_path = match self.a.role {
            Some(ContractRole::Provides) => self.in_path(provider),
            Some(ContractRole::Uses) => self.in_path(user),
            None => self.in_path(provider) || self.in_path(user),
        };
        in_path && (self.key_fits(provider) || self.key_fits(user))
    }
}

/// One row of an answer. Both sides are always there; `null` is "none found".
fn row_json(
    names: &[String],
    provider: Option<&Site>,
    user: Option<&Site>,
    extra: &[(&str, Value)],
) -> Value {
    let method = |s: Option<&Site>| s.and_then(|s| s.row.method.clone());
    let mut v = json!({
        "key": provider.or(user).map(|s| &s.row.key),
        "method": method(user).or_else(|| method(provider)),
        "match": null,
    });
    for (side, site) in [("provider", provider), ("user", user)] {
        v[format!("{side}_repo")] = json!(site.map(|s| &names[s.repo]));
        v[format!("{side}_file")] = json!(site.map(|s| &s.file));
        v[format!("{side}_line")] = json!(site.map(|s| s.row.line_no));
        v[format!("{side}_symbol")] = json!(site.and_then(|s| s.row.symbol_name.as_ref()));
    }
    let any = |f: fn(&Site) -> bool| provider.into_iter().chain(user).any(f);
    for (name, on) in [("in_test", any(|s| s.row.in_test)), ("other_host", any(|s| s.row.other_host))] {
        if on {
            v[name] = json!(true);
        }
    }
    if let (Some(p), Some(u)) = (provider, user)
        && p.row.key != u.row.key
    {
        v["called_as"] = json!(u.row.key);
    }
    for (name, value) in extra {
        v[*name] = value.clone();
    }
    v
}

/// What rows are ordered by: links between repositories first, then by key.
type Order = (bool, String, String, i64, String, i64);

fn order(cross: bool, provider: Option<&Site>, user: Option<&Site>) -> Order {
    let place = |s: Option<&Site>| s.map_or((String::new(), 0), |s| (s.file.clone(), s.row.line_no));
    let key = provider.or(user).map(|s| s.row.key.clone()).unwrap_or_default();
    let ((pf, pl), (uf, ul)) = (place(provider), place(user));
    (!cross, key, pf, pl, uf, ul)
}

/// The sites of the environment names, each a row of its own.
fn names_json(f: &Filter<'_>, names: &[String], set: &[Site], read: &[Site]) -> (Vec<(Order, Value)>, Value) {
    let mut held: HashMap<&str, HashSet<usize>> = HashMap::new();
    for s in set.iter().chain(read) {
        held.entry(&s.row.key).or_default().insert(s.repo);
    }
    let sides = set.iter().map(|s| (Some(s), None)).chain(read.iter().map(|s| (None, Some(s))));
    let mut rows = Vec::new();
    for (p, u) in sides.filter(|(p, u)| f.keeps(*p, *u)) {
        let cross = p.or(u).is_some_and(|s| held[s.row.key.as_str()].len() > 1);
        rows.push((order(cross, p, u), row_json(names, p, u, &[("cross_repository", json!(cross))])));
    }
    let summary = json!({
        "names": held.len(),
        "names_in_several_repositories": held.values().filter(|r| r.len() > 1).count(),
        "set": set.len(),
        "read": read.len(),
    });
    (rows, summary)
}

/// The links of the routes, or what has none.
fn links_json(
    f: &Filter<'_>,
    names: &[String],
    routes: &[Site],
    uses: &[Site],
    found: &Links,
) -> (Vec<(Order, Value)>, Value) {
    let sides = |l: &Link| (l.route.map(|r| &routes[r]), l.used.map(|u| &uses[u]));
    let crosses = |l: &Link| matches!(sides(l), (Some(p), Some(u)) if p.repo != u.repo);
    // A question about one route wants everything there is to say about it.
    let (links, orphans) = (!f.a.orphans, f.a.orphans || f.key.is_some());
    let wanted = found.links.iter().filter(|_| links).chain(found.orphans.iter().filter(|_| orphans));
    let mut rows = Vec::new();
    for l in wanted {
        let (p, u) = sides(l);
        if !f.keeps(p, u) {
            continue;
        }
        let mut extra = vec![("cross_repository", json!(crosses(l)))];
        if p.is_some() && u.is_some() {
            extra.push(("match", json!(if l.exact { "exact" } else { "pattern" })));
        }
        // Something this file does not show may stand in front of the path.
        if !l.whole && [p, u].into_iter().flatten().any(|s| s.row.partial) {
            extra.push(("partial", json!(true)));
        }
        if l.ambiguous {
            extra.push(("ambiguous", json!(true)));
        }
        match l.missing {
            Some(Missing::NoRoute) => extra.push(("reason", json!("no_route_found"))),
            Some(Missing::OtherMethod) => extra.push(("reason", json!("other_method"))),
            None if u.is_none() => extra.push(("reason", json!("no_use_found"))),
            None => {}
        }
        rows.push((order(crosses(l), p, u), row_json(names, p, u, &extra)));
    }
    let summary = json!({
        "routes": routes.len(),
        "paths_used": uses.len(),
        "links": found.links.len(),
        "links_between_repositories": found.links.iter().filter(|l| crosses(l)).count(),
        "routes_no_use_found": found.orphans.iter().filter(|l| l.route.is_some()).count(),
        "uses_no_route_found": found.orphans.iter().filter(|l| l.used.is_some()).count(),
    });
    (rows, summary)
}

struct Answer {
    body: Value,
    reasons: Vec<&'static str>,
}

fn answer(conn: &Connection, org: &str, sb: &Sandbox, found: &Parts, f: &Filter<'_>) -> UaResult<Answer> {
    let a = f.a;
    let kind = if a.kind == ContractKind::Env { "env" } else { "route" };
    let mut keys: Vec<&str> = Vec::new();
    let mut listed: Vec<Value> = Vec::new();
    let (mut provided, mut used): (Vec<Site>, Vec<Site>) = (Vec::new(), Vec::new());
    let (mut older, mut truncated, mut in_test) = (0, 0, 0usize);
    let (mut left, mut rows_cut) = (MAX_ROWS, false);
    for p in &found.parts {
        for r in &p.repos {
            older += r.older;
            truncated += r.truncated;
            if !keys.contains(&r.repo.as_str()) {
                keys.push(&r.repo);
            }
            listed.push(json!({
                "repository": repository(sb, &r.repo),
                "view": shown(sb, &p.dir()),
                "files_indexed": r.files,
            }));
        }
        let mut rows = contracts_in(conn, org, p.view.id, &p.prefix, kind, left + 1)?;
        rows_cut |= rows.len() > left;
        rows.truncate(left);
        left -= rows.len();
        for row in rows {
            // Another checkout answers for this repository.
            if !p.repos.iter().any(|r| r.repo == row.repo) {
                continue;
            }
            if row.in_test && !a.include_tests {
                in_test += 1;
                continue;
            }
            let Some(repo) = keys.iter().position(|k| *k == row.repo) else { continue };
            let file = shown(sb, &p.workspace.join(&row.file_path));
            let side = if row.provides { &mut provided } else { &mut used };
            side.push(Site { repo, file, row });
        }
    }
    let names: Vec<String> = keys.iter().map(|k| repository(sb, k)).collect();
    let mut omitted = BTreeMap::from([
        ("views_outside_roots", found.outside),
        ("other_checkouts", found.duplicates),
        ("views_over_limit", found.over_limit),
        ("in_test", in_test),
    ]);
    let mut reasons: Vec<&'static str> = [
        ("nothing_indexed", !found.target_indexed),
        ("older_extractor", older > 0),
        ("contracts_truncated", truncated > 0),
        ("views_outside_roots", found.outside > 0),
        ("views_over_limit", found.over_limit > 0),
        ("rows_cut", rows_cut),
    ]
    .into_iter()
    .filter_map(|(why, applies)| applies.then_some(why))
    .collect();

    let (mut rows, summary) = if a.kind == ContractKind::Env {
        names_json(f, &names, &provided, &used)
    } else {
        let links = matching::link(&provided, &used);
        omitted.insert("route_paths_not_read", links.unread_routes);
        omitted.insert("routes_without_a_named_part", links.unnamed_routes);
        omitted.insert("paths_no_route_starts_like", links.unowned);
        omitted.insert("paths_that_only_begin_a_route", links.beginnings);
        if links.unread_routes > 0 {
            reasons.push("route_paths_not_read");
        }
        if links.cut {
            reasons.push("matching_cut");
        }
        links_json(f, &names, &provided, &used, &links)
    };
    rows.sort_by(|x, y| x.0.cmp(&y.0));
    let total = rows.len();
    let limit = a.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    omitted.insert("over_limit", total.saturating_sub(limit));
    let absence = if !found.target_indexed {
        json!("nothing_indexed")
    } else if total == 0 {
        json!("none_found_in_the_indexed_repositories")
    } else {
        Value::Null
    };
    let repositories_total = listed.len();
    if a.max_tokens.is_some() {
        listed.truncate(MAX_LISTED_BUDGETED);
    }
    let body = json!({
        "kind": kind,
        "orphans": a.orphans,
        "results": rows.into_iter().take(limit).map(|(_, v)| v).collect::<Vec<_>>(),
        "total": total,
        "truncated": total > limit,
        "summary": summary,
        "repositories": listed,
        "repositories_total": repositories_total,
        "omitted": omitted,
        "absence": absence,
        "note": "read from source text, not from running services: a path or name put together elsewhere, a \
                 router mounted in another file and a repository outside the caller's roots are not seen, so a \
                 route without a use may still be called",
    });
    Ok(Answer { body, reasons })
}

/// The freshness of every part as one, with those that are not current named.
fn freshness(states: &[(String, Value)]) -> Value {
    let any = |s: &str| states.iter().any(|(_, v)| v["state"] == s);
    let sum = |k: &str| states.iter().filter_map(|(_, v)| v[k].as_u64()).sum::<u64>();
    let worst = ["stale", "unknown"].into_iter().find(|s| any(s));
    let behind: Vec<&String> =
        states.iter().filter(|(_, v)| v["state"] != "current").map(|(n, _)| n).collect();
    let mut out = json!({
        "state": worst.unwrap_or(if states.is_empty() { "unknown" } else { "current" }),
        "changed": sum("changed"),
        "added": sum("added"),
        "removed": sum("removed"),
        "views_not_current": behind,
    });
    if sum("unparsed") > 0 {
        out["unparsed"] = json!(sum("unparsed"));
    }
    if sum("partial") > 0 {
        out["partial"] = json!(sum("partial"));
    }
    if let Some(reason) = states.iter().find_map(|(_, v)| v["reason"].as_str()) {
        out["reason"] = json!(reason);
    }
    out
}

async fn contracts(ctx: ToolCtx, a: ContractsArgs) -> UaResult<Value> {
    let page = PageArgs::new(a.max_tokens, a.cursor.clone(), a.format);
    page.validate()?;
    if a.orphans && a.kind == ContractKind::Env {
        return Err(UaError::invalid("orphans is only for kind=route"));
    }
    let (sb, org) = (sandbox_default_only(&ctx)?, ctx.caller.org_id.clone());
    let target = resolve_for_read(&a.path, &sb.root, &sb.read_roots)?;
    let key = match (a.key.as_deref().map(str::trim), a.kind) {
        (None, _) => None,
        (Some(k), ContractKind::Env) => Some(k.to_string()),
        (Some(k), ContractKind::Route) => Some(
            paths::asked(k)
                .ok_or_else(|| UaError::invalid("key must be a route path such as /api/tasks/{id}"))?,
        ),
    };
    let under = (target != sb.root).then(|| shown(&sb, &target));
    let q_hash = query_fingerprint(&json!({
        "env": a.kind == ContractKind::Env,
        "key": key,
        "path": target.to_string_lossy(),
        "provides": a.role.map(|r| r == ContractRole::Provides),
        "orphans": a.orphans,
        "include_tests": a.include_tests,
        "limit": a.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT),
    }));
    let configured: HashSet<PathBuf> = default_org_roots(ctx.hub.cfg()).0.into_iter().collect();
    let ask = Arc::new((a, key, under, configured, target));

    let mut attempt = 1;
    let (found, Answer { mut body, mut reasons }, states) = loop {
        let (ask, sb2, org) = (ask.clone(), sb.clone(), org.clone());
        let reading = ctx.hub.db().read_async(move |c| {
            // One read snapshot over every view, so no two rows of an answer
            // are from different states of the index.
            let _snapshot = if c.is_autocommit() { Some(c.unchecked_transaction()?) } else { None };
            let (a, key, under, configured, target) = &*ask;
            let found = parts(c, &org, &sb2, configured, target)?;
            let filter = Filter { a, key: key.as_deref(), under: under.as_deref() };
            let answer = answer(c, &org, &sb2, &found, &filter)?;
            Ok((found, answer))
        });
        let (found, mut answer) = reading.await?;
        let started = Instant::now();
        let (mut states, mut moved) = (Vec::new(), false);
        for p in &found.parts {
            let place = Sandbox { root: p.workspace.clone(), read_roots: Vec::new() };
            let left = CHECK_BUDGET.saturating_sub(started.elapsed());
            let c = check(&ctx, &place, &p.prefix, false, left).await?;
            moved |= c.view.as_ref().map(|v| (v.id, v.revision)) != Some((p.view.id, p.view.revision));
            states.push((shown(&sb, &p.dir()), c.json(false)));
        }
        if !moved {
            break (found, answer, states);
        }
        if attempt == ATTEMPTS {
            answer.reasons.push("index_moved");
            break (found, answer, states);
        }
        attempt += 1;
    };
    let mut fresh = freshness(&states);
    if reasons.contains(&"index_moved") {
        fresh["state"] = json!("unknown");
        fresh["reason"] = json!("index_moved");
    }
    if fresh["state"] == "stale" {
        reasons.push("files_changed");
    }
    body["freshness"] = fresh;
    body["degraded"] = json!(!reasons.is_empty());
    body["degraded_reasons"] = json!(reasons);
    let read: Vec<Value> = found.parts.iter().map(|p| json!([view_state(Some(&p.view)), p.prefix])).collect();
    let i_hash = query_fingerprint(&json!(read));
    apply_paging(body, "results", RowSchema::Contracts, "fs_contracts", &q_hash, &i_hash, &page)
}

pub(super) fn register(r: &mut Registry) {
    r.add(
        tool(
            "fs_contracts",
            "Which code serves a route and which code calls it, within and between repositories, from the code \
             index (run fs_index_symbols in each first). kind=route (default) links HTTP routes to the calls \
             that fit them; kind=env lists where environment names are set and read, never values. key narrows \
             to one route or name, path to one repository or directory (role says which side must be there); \
             orphans=true returns routes no indexed code calls and calls no indexed route answers. Covers the \
             workspace and the read roots; views elsewhere are only counted. match is exact (every segment \
             equal) or pattern (a filled-in segment, or a prefix from another file); ambiguous means several \
             routes fit equally. Everything left out is counted, and no use found never means a route is \
             unused. Supports max_tokens, cursor and format=json|compact. Returns {kind, orphans, results: \
             [{key, method, match, cross_repository, provider_repo, provider_file, provider_line, \
             provider_symbol, user_repo, user_file, user_line, user_symbol, [called_as], [reason], \
             [ambiguous], [partial], [other_host], [in_test]}], total, truncated, summary, repositories, \
             repositories_total, omitted, absence, freshness, degraded, degraded_reasons, note}.",
            contracts,
        )
        .family("code")
        .read_only(),
    );
}
