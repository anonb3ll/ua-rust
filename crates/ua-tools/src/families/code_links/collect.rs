//! What one merge changed: the changed files from a local repository or the
//! forge, and the symbols in them from parsing each file at the merge commit
//! and at its first parent.
//!
//! Nothing here writes. Every failure is a reason code the recorder stores.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use serde_json::Value;
use ua_core::Config;
use ua_graph::code_links::{
    Change, Evidence, MAX_FILES_PER_MERGE, MAX_NAME_BYTES, MAX_SYMBOLS_PER_MERGE, SymbolChange,
};

use crate::Hub;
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

/// The merge changes more files than a task's links can usefully say.
pub(super) const TOO_LARGE: &str = "merge_too_large";
/// Neither a local repository nor the forge has the commit yet.
pub(super) const UNAVAILABLE: &str = "commit_unavailable";
/// The forge failed or refused.
pub(super) const FORGE_ERROR: &str = "forge_error";
/// The commit has no parent to compare with.
pub(super) const NO_PARENT: &str = "no_parent";

/// One side of a changed file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Side {
    Absent,
    Text(String),
    /// Too large, not text, a link or submodule, or not readable.
    Opaque,
}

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
pub(super) async fn collect(
    hub: &Hub,
    org: &str,
    repo: &str,
    commit: &str,
) -> Result<Collected, &'static str> {
    let read = async {
        match from_git(hub.cfg(), org, repo, commit).await {
            Err(UNAVAILABLE) => from_forge(hub, org, repo, commit).await,
            other => other,
        }
    };
    let raw = tokio::time::timeout(COLLECT_TIMEOUT, read).await.map_err(|_| UNAVAILABLE)??;
    // Parsing is CPU work.
    tokio::task::spawn_blocking(move || split(raw)).await.map_err(|_| UNAVAILABLE)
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

/// A file's declarations by qualified name, and the text outside them.
#[derive(Debug, Default)]
struct Declared {
    symbols: BTreeMap<String, Declaration>,
    rest: String,
}

#[derive(Debug)]
struct Declaration {
    name: String,
    kind: &'static str,
    /// The text of each declaration of this name, without the declarations
    /// nested in it, sorted.
    texts: Vec<String>,
}

/// Lines without trailing space, blank lines dropped: moving code down a line
/// is not a change to it.
#[cfg(feature = "code-intel")]
fn significant(text: &str) -> String {
    text.lines().map(str::trim_end).filter(|l| !l.trim().is_empty()).collect::<Vec<_>>().join("\n")
}

/// The declarations of one side, or `None` when it cannot be split.
#[cfg(feature = "code-intel")]
fn declared(path: &str, side: &Side) -> Option<Declared> {
    use crate::families::code::lang::{Lang, spanned_symbols};
    let text = match side {
        Side::Absent => return Some(Declared::default()),
        Side::Opaque => return None,
        Side::Text(t) => t,
    };
    let mut found = spanned_symbols(Lang::from_path(std::path::Path::new(path))?, path, text).ok()?;
    if found.iter().any(|s| s.qualified_name.len() > MAX_NAME_BYTES) {
        return None;
    }
    // Outer declarations before the ones nested in them.
    found.sort_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
    let own = |start: usize, end: usize, inner: usize| {
        let (mut out, mut at) = (String::new(), start);
        for s in found[inner..].iter().take_while(|s| s.start < end) {
            if s.start >= at {
                out.push_str(text.get(at..s.start).unwrap_or_default());
                out.push('\n');
                at = s.end;
            }
        }
        out.push_str(text.get(at..end).unwrap_or_default());
        significant(&out)
    };
    let mut out = Declared { symbols: BTreeMap::new(), rest: own(0, text.len(), 0) };
    for (i, s) in found.iter().enumerate() {
        out.symbols
            .entry(s.qualified_name.clone())
            .or_insert_with(|| Declaration { name: s.name.clone(), kind: s.kind, texts: Vec::new() })
            .texts
            .push(own(s.start, s.end, i + 1));
    }
    for d in out.symbols.values_mut() {
        d.texts.sort();
    }
    Some(out)
}

#[cfg(not(feature = "code-intel"))]
fn declared(_path: &str, _side: &Side) -> Option<Declared> {
    None
}

/// The links one file gives. A change belongs to the innermost declaration
/// around it; one outside every declaration gives a file link.
fn symbol_changes(f: &FileChange) -> Vec<SymbolChange> {
    let (Some(before), Some(after)) = (declared(&f.path, &f.before), declared(&f.path, &f.after)) else {
        return vec![file_link(f, true)];
    };
    let mut out = Vec::new();
    let mut link = |qualified: &str, d: &Declaration, change: Change| {
        out.push(SymbolChange {
            path: f.path.clone(),
            qualified_name: qualified.to_string(),
            name: d.name.clone(),
            language: language(&f.path).map(str::to_string),
            symbol_kind: Some(d.kind.to_string()),
            change,
            whole_file: false,
        });
    };
    for (qualified, d) in &after.symbols {
        match before.symbols.get(qualified) {
            None => link(qualified, d, Change::Added),
            Some(old) if old.texts != d.texts => link(qualified, d, Change::Modified),
            Some(_) => {}
        }
    }
    for (qualified, d) in before.symbols.iter().filter(|(q, _)| !after.symbols.contains_key(*q)) {
        link(qualified, d, Change::Removed);
    }
    if out.is_empty() || before.rest != after.rest {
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

async fn from_git(cfg: &Config, org: &str, repo: &str, commit: &str) -> Result<Raw, &'static str> {
    for local in local_repos(cfg, org, repo).await {
        let Some((head, _)) = local.git(&["cat-file", "commit", commit], 64 * 1024).await else { continue };
        let head = String::from_utf8_lossy(&head).into_owned();
        let headers = head.split("\n\n").next().unwrap_or_default();
        let Some(committed_at) = headers.lines().find_map(committer_time) else { continue };
        let Some(parent) = headers.lines().find_map(|l| l.strip_prefix("parent ")).and_then(full_sha) else {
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

async fn from_forge(hub: &Hub, org: &str, repo: &str, commit: &str) -> Result<Raw, &'static str> {
    let (cfg, o, r) = (hub.cfg().clone(), org.to_string(), repo.to_string());
    let client = hub
        .db()
        .read_async(move |c| Ok((GitHub::for_org(c, &cfg, &o), BoundRepo::check(c, &o, &r))))
        .await
        .map_err(|_| FORGE_ERROR)?;
    let (Ok(Some(gh)), Ok(bound)) = client else { return Err(UNAVAILABLE) };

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
        let files = got["files"].as_array().cloned().unwrap_or_default();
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
        if page == 1 {
            head = got;
        }
        if listed.len() > MAX_FILES_PER_MERGE {
            return Err(TOO_LARGE);
        }
        if files.len() < FORGE_PAGE {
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
