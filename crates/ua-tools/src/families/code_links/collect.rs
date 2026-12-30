//! What one merge changed: the changed files from a local repository or the
//! forge, and the symbols in them from parsing each file at the merge commit
//! and at its first parent.
//!
//! Nothing here writes. Every failure is a reason code the recorder stores.

use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use serde_json::Value;
use ua_core::Config;
use ua_graph::code_links::{
    Change, Evidence, MAX_FILES_PER_MERGE, MAX_NAME_BYTES, MAX_SYMBOLS_PER_MERGE, SymbolChange,
};

use crate::Hub;
use crate::families::code::changes::{Side, compare};
use crate::families::github::client::{BoundRepo, GhError, GitHub, full_sha};
use crate::families::workspace::{git_env, org_workspace_root, run_program};

/// Largest file parsed, the code index's own limit.
const MAX_FILE_BYTES: usize = 1024 * 1024;
/// Most files read from the forge for one merge, two requests each. The rest
/// are linked as whole files.
const MAX_FORGE_FILES: usize = 60;
const FORGE_PAGE: usize = 100;
const GIT_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest one merge may take to read.
const COLLECT_TIMEOUT: Duration = Duration::from_secs(180);
/// Most commits the forge lists for one pull request.
const MAX_PULL_COMMITS: usize = 250;
/// Most files the forge lists for a comparison of two commits.
const FORGE_COMPARE_FILES: usize = 300;
/// Longest a forge takes to write the commits of one rebase.
const REBASE_SPAN_S: i64 = 600;

/// The merge changes more files than a task's links can usefully say.
pub(super) const TOO_LARGE: &str = "merge_too_large";
/// Neither a local repository nor the forge has the commit yet.
pub(super) const UNAVAILABLE: &str = "commit_unavailable";
/// The forge failed or refused.
pub(super) const FORGE_ERROR: &str = "forge_error";
/// The commit has no parent to compare with.
pub(super) const NO_PARENT: &str = "no_parent";

#[derive(Debug)]
struct FileChange {
    path: String,
    change: Change,
    before: Side,
    after: Side,
}

/// One merge, read and split into symbols.
#[derive(Debug)]
pub(super) struct Collected {
    pub committed_at: String,
    pub evidence: Evidence,
    pub files: usize,
    pub skipped_paths: usize,
    pub changes: Vec<SymbolChange>,
}

struct Raw {
    committed_at: String,
    evidence: Evidence,
    files: Vec<FileChange>,
}

/// Read merge `commit` of `repo` for organization `org`: from a repository in
/// the organization's workspace that holds it and its parent, else from the
/// forge with the organization's own token.
///
/// A pull request landed by rebase is several commits, of which `commit` is
/// the last: it is compared from before the first of them ([`landed_from`]).
/// When the forge fails to say so and `insist` is not set, the last commit
/// alone is read.
pub(super) async fn collect(
    hub: &Hub,
    org: &str,
    repo: &str,
    commit: &str,
    pr: Option<i64>,
    insist: bool,
) -> Result<Collected, &'static str> {
    let read = async {
        let landed = match pr {
            Some(pr) => landed_from(hub, org, repo, commit, pr).await,
            None => Ok(None),
        };
        let landed = match landed {
            Err(e) if insist => return Err(e),
            other => other.unwrap_or_default(),
        };
        let base = landed.as_ref();
        match from_git(hub.cfg(), org, repo, commit, base).await {
            Err(UNAVAILABLE) => from_forge(hub, org, repo, commit, base).await,
            other => other,
        }
    };
    let raw = tokio::time::timeout(COLLECT_TIMEOUT, read).await.map_err(|_| UNAVAILABLE)??;
    // Parsing is CPU work.
    ua_store::hold::spawn_blocking(move || split(raw)).await.map_err(|_| UNAVAILABLE)
}

fn split(raw: Raw) -> Collected {
    let files = raw.files.len();
    let (kept, long): (Vec<_>, Vec<_>) = raw.files.into_iter().partition(|f| f.path.len() <= MAX_NAME_BYTES);
    let mut changes: Vec<SymbolChange> = kept.iter().flat_map(symbol_changes).collect();
    if changes.iter().filter(|c| !c.qualified_name.is_empty()).count() > MAX_SYMBOLS_PER_MERGE {
        changes = kept.iter().map(|f| file_link(f, true)).collect();
    }
    Collected {
        committed_at: raw.committed_at,
        evidence: raw.evidence,
        files,
        skipped_paths: long.len(),
        changes,
    }
}

fn file_link(f: &FileChange, whole_file: bool) -> SymbolChange {
    SymbolChange {
        path: f.path.clone(),
        qualified_name: String::new(),
        name: String::new(),
        language: language(&f.path).map(str::to_string),
        symbol_kind: None,
        change: f.change,
        whole_file,
    }
}

#[cfg(feature = "code-intel")]
fn language(path: &str) -> Option<&'static str> {
    crate::families::code::lang::Lang::from_path(std::path::Path::new(path)).map(|l| l.name())
}

#[cfg(not(feature = "code-intel"))]
fn language(_path: &str) -> Option<&'static str> {
    None
}

/// The links one file gives. A change belongs to the innermost declaration
/// around it; one outside every declaration gives a file link.
fn symbol_changes(f: &FileChange) -> Vec<SymbolChange> {
    let Some(found) = compare(&f.path, &f.before, &f.path, &f.after) else {
        return vec![file_link(f, true)];
    };
    let mut out: Vec<SymbolChange> = found
        .symbols
        .into_iter()
        .map(|c| SymbolChange {
            path: f.path.clone(),
            qualified_name: c.qualified_name,
            name: c.declared.name,
            language: language(&f.path).map(str::to_string),
            symbol_kind: Some(c.declared.kind.to_string()),
            change: c.change,
            whole_file: false,
        })
        .collect();
    if out.is_empty() || found.outside {
        out.push(file_link(f, false));
    }
    out
}

// --- a local repository ------------------------------------------------------

struct Repo {
    dir: PathBuf,
    env: Vec<(String, String)>,
}

impl Repo {
    /// Run one plumbing command: its output, whether it was cut at `cap`.
    /// `None` when it failed.
    async fn git(&self, args: &[&str], cap: usize) -> Option<(Vec<u8>, bool)> {
        let mut full = vec!["--no-replace-objects".to_string()];
        full.extend(args.iter().map(|a| a.to_string()));
        let out = run_program("git", &full, &self.dir, &self.env, GIT_TIMEOUT, cap).await.ok()?;
        (out.exit_code == 0 && !out.timed_out).then_some((out.stdout, out.stdout_total > cap))
    }

    async fn blob(&self, mode: &str, oid: &str) -> Side {
        if oid.bytes().all(|b| b == b'0') {
            return Side::Absent;
        }
        // Only regular files: not a link (120000) or a submodule (160000).
        if !mode.starts_with("100") {
            return Side::Opaque;
        }
        match self.git(&["cat-file", "blob", oid], MAX_FILE_BYTES).await {
            Some((bytes, false)) => text_side(bytes),
            _ => Side::Opaque,
        }
    }
}

fn text_side(bytes: Vec<u8>) -> Side {
    match String::from_utf8(bytes) {
        Ok(t) if t.len() <= MAX_FILE_BYTES && !t.contains('\0') => Side::Text(t),
        _ => Side::Opaque,
    }
}

/// Repositories that may hold `repo`: the organization's workspace itself, or
/// a directory in it named after the repository. Each must keep its objects
/// inside that workspace, so a link in one organization's workspace cannot
/// name another's history.
async fn local_repos(cfg: &Config, org: &str, repo: &str) -> Vec<Repo> {
    let root = if org == ua_core::DEFAULT_ORG {
        cfg.workspace_root().canonicalize().ok()
    } else {
        org_workspace_root(cfg, org).ok()
    };
    let Some(root) = root else { return Vec::new() };
    let name = repo.rsplit('/').next().unwrap_or(repo);
    let mut out = Vec::new();
    for dir in [root.clone(), root.join(name), root.join(repo)] {
        let Ok(dir) = dir.canonicalize() else { continue };
        if !dir.starts_with(&root) || !dir.join(".git").exists() {
            continue;
        }
        let mut env = git_env();
        for (k, v) in
            [("GIT_NO_REPLACE_OBJECTS", "1"), ("GIT_NO_LAZY_FETCH", "1"), ("GIT_GRAFT_FILE", "/dev/null")]
        {
            env.push((k.into(), v.into()));
        }
        let candidate = Repo { dir, env };
        let Some((common, false)) =
            candidate.git(&["rev-parse", "--path-format=absolute", "--git-common-dir"], 8192).await
        else {
            continue;
        };
        let common = PathBuf::from(String::from_utf8_lossy(&common).trim());
        let objects = common.join("objects").canonicalize();
        if objects.is_ok_and(|o| o.starts_with(&root) && !o.join("info/alternates").exists()) {
            out.push(candidate);
        }
    }
    out
}

async fn from_git(
    cfg: &Config,
    org: &str,
    repo: &str,
    commit: &str,
    landed: Option<&Landed>,
) -> Result<Raw, &'static str> {
    for local in local_repos(cfg, org, repo).await {
        let Some((head, _)) = local.git(&["cat-file", "commit", commit], 64 * 1024).await else { continue };
        let head = String::from_utf8_lossy(&head).into_owned();
        let headers = head.split("\n\n").next().unwrap_or_default();
        let Some(committed_at) = headers.lines().find_map(committer_time) else { continue };
        let first = headers.lines().find_map(|l| l.strip_prefix("parent ")).and_then(full_sha);
        let Some(parent) = landed.map(|l| l.base.clone()).or(first) else {
            return Err(NO_PARENT);
        };
        let args = [
            "diff-tree",
            "-r",
            "-z",
            "--raw",
            "--no-abbrev",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            &parent,
            commit,
        ];
        // A parent this repository lacks (a shallow clone) fails here.
        let Some((raw, cut)) = local.git(&args, 4 * 1024 * 1024).await else { continue };
        if cut {
            return Err(TOO_LARGE);
        }
        let entries = parse_raw(&String::from_utf8_lossy(&raw));
        if entries.len() > MAX_FILES_PER_MERGE {
            return Err(TOO_LARGE);
        }
        let mut files = Vec::with_capacity(entries.len());
        for e in entries {
            let (before, after) = if language(&e.path).is_some() {
                (local.blob(&e.old_mode, &e.old_oid).await, local.blob(&e.new_mode, &e.new_oid).await)
            } else {
                (Side::Opaque, Side::Opaque)
            };
            files.push(FileChange { path: e.path, change: e.change, before, after });
        }
        return Ok(Raw { committed_at, evidence: Evidence::Git, files });
    }
    Err(UNAVAILABLE)
}

/// The time in a commit's `committer` header.
fn committer_time(line: &str) -> Option<String> {
    let secs: i64 = line.strip_prefix("committer ")?.rsplit(' ').nth(1)?.parse().ok()?;
    Some(ua_core::time::format_ts(jiff::Timestamp::from_second(secs).ok()?))
}

#[derive(Debug, PartialEq, Eq)]
struct RawEntry {
    path: String,
    change: Change,
    old_mode: String,
    new_mode: String,
    old_oid: String,
    new_oid: String,
}

/// `git diff-tree --raw -z`: `:<mode> <mode> <oid> <oid> <status>\0<path>\0`.
fn parse_raw(raw: &str) -> Vec<RawEntry> {
    let mut parts = raw.split('\0');
    let mut out = Vec::new();
    while let (Some(head), Some(path)) = (parts.next(), parts.next()) {
        let f: Vec<&str> = head.trim_start_matches(':').split(' ').collect();
        let [old_mode, new_mode, old_oid, new_oid, status] = f.as_slice() else { continue };
        out.push(RawEntry {
            path: path.to_string(),
            change: match status.as_bytes().first() {
                Some(b'A') => Change::Added,
                Some(b'D') => Change::Removed,
                _ => Change::Modified,
            },
            old_mode: old_mode.to_string(),
            new_mode: new_mode.to_string(),
            old_oid: old_oid.to_string(),
            new_oid: new_oid.to_string(),
        });
    }
    out
}

// --- the forge -----------------------------------------------------------------

/// The organization's own client and the bound repository, `None` without a
/// token or a binding.
async fn client(hub: &Hub, org: &str, repo: &str) -> Result<Option<(GitHub, BoundRepo)>, &'static str> {
    let (cfg, o, r) = (hub.cfg().clone(), org.to_string(), repo.to_string());
    let client = hub
        .db()
        .read_async(move |c| Ok((GitHub::for_org(c, &cfg, &o), BoundRepo::check(c, &o, &r))))
        .await
        .map_err(|_| FORGE_ERROR)?;
    Ok(match client {
        (Ok(Some(gh)), Ok(bound)) => Some((gh, bound)),
        _ => None,
    })
}

/// A pull request that landed as more than one commit.
#[derive(Debug)]
struct Landed {
    /// The commit before the first of them.
    base: String,
}

/// One commit, as far as recognising its rebased copy needs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Commit {
    sha: String,
    parents: Vec<String>,
    /// Author name, e-mail and time, and message: a rebase keeps all four.
    /// Only compared, never stored.
    identity: [String; 4],
    /// Commit time, Unix seconds.
    committed_s: Option<i64>,
}

fn commit_of(v: &Value) -> Option<Commit> {
    let c = &v["commit"];
    let own = |v: &Value| v.as_str().map(str::to_string);
    Some(Commit {
        sha: v["sha"].as_str().and_then(full_sha)?,
        parents: v["parents"]
            .as_array()?
            .iter()
            .filter_map(|p| p["sha"].as_str().and_then(full_sha))
            .collect(),
        identity: [
            own(&c["author"]["name"])?,
            own(&c["author"]["email"])?,
            own(&c["author"]["date"])?,
            own(&c["message"])?.trim_end().to_string(),
        ],
        committed_s: c["committer"]["date"]
            .as_str()
            .and_then(|t| t.parse::<jiff::Timestamp>().ok())
            .map(jiff::Timestamp::as_second),
    })
}

/// Where a pull request with commits `pull` (oldest first) began on the
/// target branch, whose newest commits are `branch` (newest first, starting at
/// the one it landed as). `None` when it landed as one commit: a merge commit,
/// a squash, or a single commit.
///
/// Each landed commit must be one of the pull request's own, or carry its
/// author, author time and message and have been written with the last one. So
/// the walk stops at an earlier pull request's commits even when this one was
/// stacked on them.
fn landed_base(pull: &[Commit], branch: &[Commit]) -> Option<String> {
    let last = branch.first()?;
    let mut own = pull.iter().rev().filter(|c| c.parents.len() == 1);
    let mut base: Option<&str> = None;
    let mut count = 0;
    for c in branch {
        let [parent] = c.parents.as_slice() else { break };
        let written_with_last = c
            .committed_s
            .zip(last.committed_s)
            .is_some_and(|(at, end)| (0..=REBASE_SPAN_S).contains(&end.saturating_sub(at)));
        // A rebase may drop a commit, so the pull request's are skipped to fit.
        let matched = own.any(|p| p.sha == c.sha || (written_with_last && p.identity == c.identity));
        if base.is_some_and(|b| b != c.sha) || !matched {
            break;
        }
        base = Some(parent);
        count += 1;
    }
    base.filter(|_| count > 1).map(str::to_string)
}

/// Whether pull request `pr` landed as several commits ending at `commit`.
/// Only the forge knows what the pull request held, so without a token the
/// answer is no.
async fn landed_from(
    hub: &Hub,
    org: &str,
    repo: &str,
    commit: &str,
    pr: i64,
) -> Result<Option<Landed>, &'static str> {
    let Some((gh, bound)) = client(hub, org, repo).await? else { return Ok(None) };
    let list = async |path: String, max: usize| -> Result<Vec<Commit>, &'static str> {
        let mut out: Vec<Commit> = Vec::new();
        for page in 1.. {
            let got = match gh.get_json(&bound, &format!("{path}per_page={FORGE_PAGE}&page={page}")).await {
                Ok(v) => v,
                Err(GhError::NotFound | GhError::Status(422)) => return Ok(Vec::new()),
                Err(_) => return Err(FORGE_ERROR),
            };
            let rows = got.as_array().ok_or(FORGE_ERROR)?;
            for v in rows {
                // One that cannot be read would leave a gap in the walk.
                let Some(c) = commit_of(v) else { return Ok(Vec::new()) };
                out.push(c);
            }
            if rows.len() < FORGE_PAGE || out.len() >= max {
                break;
            }
        }
        Ok(out)
    };
    let pull = list(format!("pulls/{pr}/commits?"), MAX_PULL_COMMITS).await?;
    if pull.len() < 2 {
        return Ok(None);
    }
    let branch = list(format!("commits?sha={commit}&"), pull.len()).await?;
    if branch.first().is_none_or(|c| c.sha != commit) {
        return Ok(None);
    }
    Ok(landed_base(&pull, &branch).map(|base| Landed { base }))
}

async fn from_forge(
    hub: &Hub,
    org: &str,
    repo: &str,
    commit: &str,
    landed: Option<&Landed>,
) -> Result<Raw, &'static str> {
    let Some((gh, bound)) = client(hub, org, repo).await? else { return Err(UNAVAILABLE) };

    let mut listed: Vec<(String, Change)> = Vec::new();
    let mut head = Value::Null;
    for page in 1.. {
        let got = gh
            .get_json(&bound, &format!("commits/{commit}?per_page={FORGE_PAGE}&page={page}"))
            .await
            .map_err(|e| match e {
            GhError::NotFound | GhError::Status(422) => UNAVAILABLE,
            GhError::TooLarge => TOO_LARGE,
            _ => FORGE_ERROR,
        })?;
        if page == 1 {
            head = got.clone();
        }
        let files = match landed {
            // All of a comparison's files come with its first page.
            Some(l) => {
                let all = gh
                    .get_json(&bound, &format!("compare/{}...{commit}?per_page=1", l.base))
                    .await
                    .map_err(|e| if e == GhError::TooLarge { TOO_LARGE } else { FORGE_ERROR })?;
                all["files"].as_array().cloned().ok_or(FORGE_ERROR)?
            }
            None => got["files"].as_array().cloned().unwrap_or_default(),
        };
        if landed.is_some() && files.len() >= FORGE_COMPARE_FILES {
            return Err(TOO_LARGE);
        }
        for f in &files {
            let Some(path) = f["filename"].as_str() else { continue };
            match f["status"].as_str() {
                Some("added" | "copied") => listed.push((path.to_string(), Change::Added)),
                Some("removed") => listed.push((path.to_string(), Change::Removed)),
                Some("renamed") => {
                    if let Some(old) = f["previous_filename"].as_str() {
                        listed.push((old.to_string(), Change::Removed));
                    }
                    listed.push((path.to_string(), Change::Added));
                }
                _ => listed.push((path.to_string(), Change::Modified)),
            }
        }
        if listed.len() > MAX_FILES_PER_MERGE {
            return Err(TOO_LARGE);
        }
        if landed.is_some() || files.len() < FORGE_PAGE {
            break;
        }
    }
    if head["sha"].as_str() != Some(commit) || !head["files"].is_array() {
        return Err(FORGE_ERROR);
    }
    let committed_at = head["commit"]["committer"]["date"]
        .as_str()
        .and_then(|t| ua_graph::normalize_timestamp(t, "committed_at").ok())
        .ok_or(FORGE_ERROR)?;
    let parent = match head["parents"].as_array().map(|p| p.first()) {
        Some(Some(p)) => p["sha"].as_str().and_then(full_sha).ok_or(FORGE_ERROR)?,
        Some(None) => return Err(NO_PARENT),
        None => return Err(FORGE_ERROR),
    };
    let parent = landed.map_or(parent, |l| l.base.clone());

    let mut read = 0;
    let mut files = Vec::with_capacity(listed.len());
    for (path, change) in listed {
        let (mut before, mut after) = (Side::Opaque, Side::Opaque);
        if language(&path).is_some() && path.len() <= MAX_NAME_BYTES && read < MAX_FORGE_FILES {
            read += 1;
            before = match change {
                Change::Added => Side::Absent,
                _ => forge_side(&gh, &bound, &path, &parent).await?,
            };
            after = match change {
                Change::Removed => Side::Absent,
                _ => forge_side(&gh, &bound, &path, commit).await?,
            };
        }
        files.push(FileChange { path, change, before, after });
    }
    Ok(Raw { committed_at, evidence: Evidence::Forge, files })
}

async fn forge_side(gh: &GitHub, repo: &BoundRepo, path: &str, at: &str) -> Result<Side, &'static str> {
    let got = match gh.get_json(repo, &format!("contents/{}?ref={at}", encode_path(path))).await {
        Ok(v) => v,
        // Missing or over the size cap: this file cannot be split.
        Err(GhError::NotFound | GhError::TooLarge) => return Ok(Side::Opaque),
        Err(_) => return Err(FORGE_ERROR),
    };
    if got["type"].as_str() != Some("file") || got["encoding"].as_str() != Some("base64") {
        return Ok(Side::Opaque);
    }
    let packed: String =
        got["content"].as_str().unwrap_or_default().chars().filter(|c| !c.is_whitespace()).collect();
    Ok(base64::engine::general_purpose::STANDARD.decode(packed).map_or(Side::Opaque, text_side))
}

/// `path` with every byte but the unreserved ones and `/` percent-encoded.
fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Commit `sha` on `parent`, saying `what`, written at `at`.
    fn commit(sha: char, parent: &str, what: &str, at: i64) -> Commit {
        Commit {
            sha: sha.to_string().repeat(40),
            parents: parent.chars().map(|p| p.to_string().repeat(40)).collect(),
            identity: ["n".into(), "e".into(), format!("t-{what}"), what.into()],
            committed_s: Some(at),
        }
    }

    #[test]
    fn a_landing_is_walked_only_over_its_own_commits() {
        let of = |c: char| Some(c.to_string().repeat(40));
        let pull = [commit('1', "0", "one", 5), commit('2', "1", "two", 6), commit('3', "2", "three", 7)];
        // Rebased onto `9`; the earlier commit there is someone else's.
        let rebased = [
            commit('c', "b", "three", 1000),
            commit('b', "a", "two", 1000),
            commit('a', "9", "one", 999),
            commit('9', "8", "else", 990),
        ];
        assert_eq!(landed_base(&pull, &rebased), of('9'));
        // A commit already on the branch was dropped by the rebase.
        let dropped = [commit('c', "a", "three", 1000), commit('a', "9", "one", 1000), rebased[3].clone()];
        assert_eq!(landed_base(&pull, &dropped), of('9'));
        // Stacked on a pull request that was rebased an hour before.
        let stacked =
            [rebased[0].clone(), rebased[1].clone(), commit('a', "9", "one", -2600), rebased[3].clone()];
        assert_eq!(landed_base(&pull, &stacked), of('a'));
        // Fast-forwarded: the same commits, whenever they were written.
        let same = [pull[2].clone(), pull[1].clone(), pull[0].clone(), commit('0', "8", "else", 1)];
        assert_eq!(landed_base(&pull, &same), of('0'));
        // One commit: a merge, a squash, or a rebase of one.
        assert_eq!(landed_base(&pull, &[commit('d', "93", "three", 1000)]), None);
        assert_eq!(landed_base(&pull, &[commit('d', "9", "squashed", 1000), rebased[3].clone()]), None);
        assert_eq!(landed_base(&pull, &[rebased[0].clone(), commit('b', "8", "else", 1000)]), None);
        assert_eq!(landed_base(&pull, &[]), None);
    }

    #[test]
    fn raw_diff_entries_and_commit_times_are_parsed() {
        let raw = ":100644 100644 aa bb M\0src/a b.rs\0:000000 100644 00 cc A\0new.rs\0:100644 000000 dd 00 D\0old.rs\0";
        let got: Vec<_> = parse_raw(raw).into_iter().map(|e| (e.path, e.change)).collect();
        assert_eq!(
            got,
            [
                ("src/a b.rs".to_string(), Change::Modified),
                ("new.rs".to_string(), Change::Added),
                ("old.rs".to_string(), Change::Removed),
            ]
        );
        assert!(parse_raw("").is_empty());
        let t = committer_time("committer A Name <a@example.com> 1767225600 +0200").unwrap();
        assert!(t.starts_with("2026-01-01T00:00:00"), "{t}");
        assert_eq!(encode_path("a b/ü?.rs"), "a%20b/%C3%BC%3F.rs");
    }

    #[cfg(feature = "code-intel")]
    mod symbols {
        use super::*;

        fn file(path: &str, before: Option<&str>, after: Option<&str>) -> FileChange {
            let side = |t: Option<&str>| t.map_or(Side::Absent, |t| Side::Text(t.to_string()));
            let change = match (before, after) {
                (None, _) => Change::Added,
                (_, None) => Change::Removed,
                _ => Change::Modified,
            };
            FileChange { path: path.into(), change, before: side(before), after: side(after) }
        }

        fn links(f: &FileChange) -> Vec<(String, &'static str, bool)> {
            symbol_changes(f)
                .into_iter()
                .map(|c| (c.qualified_name, c.change.as_str(), c.whole_file))
                .collect()
        }

        #[test]
        fn a_change_belongs_to_the_innermost_declaration() {
            let before = "class A:\n    x = 1\n\n    def one(self):\n        return 1\n\n    def two(self):\n        return 2\n";
            let after = "class A:\n    x = 1\n\n\n    def one(self):\n        return 10\n\n    def two(self):\n        return 2\n";
            let got = links(&file("pkg/a.py", Some(before), Some(after)));
            assert_eq!(got, [("pkg.a.A.one".to_string(), "modified", false)]);
            // The class itself changes only when its own lines do.
            let after = before.replace("x = 1", "x = 2");
            let got = links(&file("pkg/a.py", Some(before), Some(&after)));
            assert_eq!(got, [("pkg.a.A".to_string(), "modified", false)]);
        }

        #[test]
        fn added_removed_and_top_level_changes_are_told_apart() {
            let before = "use a::b;\n\nfn gone() {}\n\nfn kept() {}\n";
            let after = "use a::c;\n\nfn kept() {}\n\nfn new() {}\n";
            let got = links(&file("src/m.rs", Some(before), Some(after)));
            assert_eq!(
                got,
                [
                    ("m.new".to_string(), "added", false),
                    ("m.gone".to_string(), "removed", false),
                    (String::new(), "modified", false),
                ]
            );
        }

        #[test]
        fn a_file_that_cannot_be_split_is_linked_whole() {
            let broken = file("src/m.rs", Some("fn a() {}\n"), Some("fn a( {\n"));
            assert_eq!(links(&broken), [(String::new(), "modified", true)]);
            assert_eq!(links(&file("README.md", None, Some("hi"))), [(String::new(), "added", true)]);
        }

        #[test]
        fn a_merge_over_the_symbol_limit_is_linked_by_file() {
            let raw = |n: usize| {
                let body: String = (0..n).map(|i| format!("fn f{i}() {{}}\n")).collect();
                Raw {
                    committed_at: "2026-01-01T00:00:00+00:00".into(),
                    evidence: Evidence::Git,
                    files: vec![file("src/m.rs", None, Some(&body))],
                }
            };
            let at = split(raw(MAX_SYMBOLS_PER_MERGE));
            assert_eq!(at.changes.len(), MAX_SYMBOLS_PER_MERGE);
            let past = split(raw(MAX_SYMBOLS_PER_MERGE + 1));
            assert_eq!(past.changes.len(), 1);
            assert!(past.changes[0].whole_file && past.changes[0].qualified_name.is_empty());
        }
    }
}
