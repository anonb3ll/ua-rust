//! Whether the code index still matches the files an answer covers
//! (`docs/code-intelligence.md`, "Checking before a read").
//!
//! [`read_checked`] compares the part of the view a question covers with the
//! disk while it reads the answer. It writes nothing: an answer over an index
//! that is behind says so, and `fs_index_symbols` or the background pass
//! brings it up to date.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::UaResult;
use ua_store::code_symbols::IndexedContent;
use ua_store::code_views::{FileStat, REFUSED, View, file_stats, is_under, unparsed_files, view_containing};

use super::calls::EXTRACTOR_VERSION;
use super::compact::view_state;
use super::index::{
    INDEX_FILE_MAX_BYTES, INDEX_MAX_FILES, changed_files, rel_slash, source, source_files, workspace_key,
};
use super::overlay::{self, Overlay};
use crate::families::workspace::beneath::{self, Kind};
use crate::families::workspace::{Sandbox, read_regular};
use crate::registry::{ToolCtx, blocking};

/// Longest one check may take: over six times what the most files it covers
/// need when their times match, and twice what reading them all does
/// (`docs/code-intelligence.md`).
const TIME_BUDGET: Duration = Duration::from_secs(2);
/// Paths an answer names.
const MAX_PATHS: usize = 20;
/// Times an answer is read again because a refresh ran beside it.
const ATTEMPTS: usize = 3;
/// A file whose status changed this recently when it was read may change again
/// without its times moving, on a file system with coarse times.
const SETTLE_NS: i64 = 2_000_000_000;

/// The change time to store with contents read now: 0, which no comparison
/// trusts, while the file is too fresh for its times to prove anything.
pub(super) fn settled_ctime(ctime_ns: i64) -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
    if ctime_ns < now.saturating_sub(SETTLE_NS) { ctime_ns } else { 0 }
}

/// The stat alone proves that a file still holds what was indexed.
pub(super) fn stat_matches((size, mtime_ns, ctime_ns): (i64, i64, i64), meta: &beneath::Entry) -> bool {
    ctime_ns != 0 && ctime_ns == meta.ctime_ns && mtime_ns == meta.mtime_ns && size_of(meta) == size
}

fn size_of(meta: &beneath::Entry) -> i64 {
    i64::try_from(meta.len).unwrap_or(i64::MAX)
}

/// How the files a question covers differ from the view that answers it.
#[derive(Debug, Default)]
pub(super) struct Check {
    /// The view the answer was read from.
    pub view: Option<View>,
    /// Indexed files with other contents now.
    changed: BTreeSet<String>,
    /// Indexed files with the same contents, read by an older extractor.
    outdated: usize,
    added: BTreeSet<String>,
    removed: BTreeSet<String>,
    /// Files that hold contents the index could not parse. Another refresh
    /// would not help, so alone they do not make an answer stale. One with
    /// older rows in the index is in `changed` too.
    unparsed: BTreeSet<String>,
    /// Files indexed without the parts that have a syntax error.
    partial: BTreeSet<String>,
    /// Files that differ from the index and were read for this answer, so it
    /// reflects them. They are in none of the sets above.
    read_now: BTreeSet<String>,
    /// [`Overlay::state`] of those files.
    read_state: Option<String>,
    /// All of the view was compared, not only the path asked about.
    whole_view: bool,
    /// Why the check says less than it could.
    reason: Option<&'static str>,
    /// Nothing the check found can be relied on.
    void: bool,
}

impl Check {
    fn void(view: Option<View>, reason: &'static str) -> Check {
        Check { view, reason: Some(reason), void: true, ..Check::default() }
    }

    fn state(&self) -> &'static str {
        let differs = self.outdated + self.changed.len() + self.added.len() + self.removed.len() > 0;
        match (self.void, differs, self.reason) {
            (false, true, _) => "stale",
            (false, false, None) => "current",
            _ => "unknown",
        }
    }

    /// The `freshness` of an answer. Paths are left out of a budgeted one, so
    /// a stale index does not raise the smallest budget that works.
    pub fn json(&self, with_paths: bool) -> Value {
        let mut out = json!({
            "state": self.state(),
            "revision": self.view.as_ref().map(|v| v.revision),
            "changed": self.changed.len() + self.outdated,
            "added": self.added.len(),
            "removed": self.removed.len(),
        });
        if with_paths {
            let paths = self.changed.iter().chain(&self.added).chain(&self.removed);
            out["paths"] = json!(paths.take(MAX_PATHS).collect::<Vec<_>>());
        }
        if !self.unparsed.is_empty() {
            out["unparsed"] = json!(self.unparsed.len());
            if with_paths {
                out["unparsed_paths"] = json!(self.unparsed.iter().take(MAX_PATHS).collect::<Vec<_>>());
            }
        }
        if !self.partial.is_empty() {
            out["partial"] = json!(self.partial.len());
            if with_paths {
                out["partial_paths"] = json!(self.partial.iter().take(MAX_PATHS).collect::<Vec<_>>());
            }
        }
        if !self.read_now.is_empty() {
            out["read_now"] = json!(self.read_now.len());
            if with_paths {
                out["read_now_paths"] = json!(self.read_now.iter().take(MAX_PATHS).collect::<Vec<_>>());
            }
        }
        if let Some(reason) = self.reason.or((self.outdated > 0).then_some("older_extractor")) {
            out["reason"] = json!(reason);
        }
        if self.view.as_ref().is_some_and(|v| v.refresh_result == REFUSED) {
            out["refresh"] = json!(REFUSED);
        }
        out
    }

    /// For an answer parsed from the file itself, which is current by nature.
    pub fn parsed_now(self) -> Check {
        Check { view: self.view, ..Check::default() }
    }

    /// What a cursor binds: the rows the answer was read from.
    pub fn answer_state(&self) -> String {
        let view = view_state(self.view.as_ref());
        self.read_state.as_ref().map_or_else(|| view.clone(), |s| format!("{view}:{s}"))
    }

    /// The files to read for the answer, edited and removed. `None` when there
    /// are none or too many, or when the view that answers is not the one that
    /// was compared: a worktree's files must not join another checkout's rows.
    fn to_read(&self) -> Option<(Vec<String>, Vec<String>)> {
        let edited: Vec<String> =
            self.changed.iter().chain(&self.added).filter(|p| !self.unparsed.contains(*p)).cloned().collect();
        let n = edited.len() + self.removed.len();
        (self.whole_view && !self.void && (1..=overlay::MAX_FILES).contains(&n))
            .then(|| (edited, self.removed.iter().cloned().collect()))
    }

    /// The check of an answer that read `over` in place of the stored rows.
    fn reading(mut self, over: &Overlay) -> Check {
        for set in [&mut self.changed, &mut self.added, &mut self.removed] {
            set.retain(|p| !over.covers(p));
        }
        self.read_now = over.paths().cloned().collect();
        self.read_state = Some(over.state());
        self
    }

    /// Files among `indexed` whose rows in the answer no longer match them.
    /// Read from the check when it saw every file, else from the files.
    pub async fn changed_among(
        &self,
        sb: Sandbox,
        mut indexed: Vec<(String, Option<IndexedContent>)>,
    ) -> UaResult<Vec<String>> {
        indexed.retain(|(p, _)| !self.read_now.contains(p));
        if self.reason.is_some() {
            return blocking(move || Ok(changed_files(&sb, &indexed))).await;
        }
        let gone = |p: &String| self.changed.contains(p) || self.removed.contains(p);
        Ok(indexed.into_iter().filter(|(p, rec)| rec.is_some() && gone(p)).map(|(p, _)| p).collect())
    }
}

/// Read an answer about `target` and say how fresh it is.
///
/// The files are compared while the answer is read, so an answer waits only for
/// the slower of the two. Both name the revision they saw. When a refresh made
/// those differ, both are done again. `whole_view` is for a question whose answer can come from any
/// file of the view, not only from those under `target`.
pub(super) async fn read_checked<T, F>(
    ctx: &ToolCtx,
    sb: &Sandbox,
    target: &Path,
    whole_view: bool,
    read: F,
) -> UaResult<(T, Check)>
where
    T: Send + 'static,
    F: Fn(&Connection, Option<&View>) -> UaResult<T> + Send + Sync + 'static,
{
    let (org, ws, prefix) = (ctx.caller.org_id.clone(), workspace_key(sb), rel_slash(&sb.root, target));
    let read = Arc::new(read);
    let mut attempt = 1;
    loop {
        let checking = check(ctx, sb, &prefix, whole_view, TIME_BUDGET);
        let (org, ws, prefix, read) = (org.clone(), ws.clone(), prefix.clone(), read.clone());
        let reading = ctx.hub.db().read_async(move |c| {
            // One read snapshot over the view, its revision and the rows, so a
            // concurrent refresh cannot mix old rows with a new cursor.
            let _snapshot = if c.is_autocommit() { Some(c.unchecked_transaction()?) } else { None };
            let view = view_containing(c, &org, &ws, &prefix)?;
            Ok((read(c, view.as_ref())?, view))
        });
        let (check, (answer, view)) = tokio::try_join!(checking, reading)?;
        let id = |v: &Option<View>| v.as_ref().map(|v| (v.id, v.revision));
        if id(&view) == id(&check.view) {
            return Ok((answer, Check { view, ..check }));
        }
        if attempt == ATTEMPTS {
            return Ok((answer, Check::void(view, "index_moved")));
        }
        attempt += 1;
    }
}

/// [`read_checked`] over the whole view, with a few files edited since the last
/// refresh read from disk: `read` runs again with their rows in an [`Overlay`].
/// A current index costs nothing more, and too many edits leave it stale.
pub(super) async fn read_edited<T, F>(
    ctx: &ToolCtx,
    sb: &Sandbox,
    target: &Path,
    read: F,
) -> UaResult<(T, Check)>
where
    T: Send + 'static,
    F: Fn(&Connection, Option<&View>, &Overlay) -> UaResult<T> + Send + Sync + 'static,
{
    let read = Arc::new(read);
    let stored = read.clone();
    let (answer, check) =
        read_checked(ctx, sb, target, true, move |c, view| stored(c, view, &Overlay::default())).await?;
    let Some((edited, removed)) = check.to_read() else { return Ok((answer, check)) };
    let files = sb.clone();
    let over = Arc::new(blocking(move || Ok(Overlay::read(&files, &edited, &removed))).await?);
    if over.is_empty() {
        return Ok((answer, check));
    }
    let (org, ws, prefix) = (ctx.caller.org_id.clone(), workspace_key(sb), rel_slash(&sb.root, target));
    let (seen, rows) = (check.view.as_ref().map(|v| (v.id, v.revision)), over.clone());
    let again = ctx
        .hub
        .db()
        .read_async(move |c| {
            let _snapshot = if c.is_autocommit() { Some(c.unchecked_transaction()?) } else { None };
            let view = view_containing(c, &org, &ws, &prefix)?;
            if view.as_ref().map(|v| (v.id, v.revision)) != seen {
                return Ok(None);
            }
            read(c, view.as_ref(), &rows).map(Some)
        })
        .await?;
    // A refresh ran since the check: the first answer and its state agree.
    Ok(match again {
        Some(again) => (again, check.reading(&over)),
        None => (answer, check),
    })
}

/// Compare the files under `prefix`, or in the whole view that answers for it,
/// with the index, for at most `time`.
pub(super) async fn check(
    ctx: &ToolCtx,
    sb: &Sandbox,
    prefix: &str,
    whole_view: bool,
    time: Duration,
) -> UaResult<Check> {
    let (org, ws, prefix) = (ctx.caller.org_id.clone(), workspace_key(sb), prefix.to_string());
    let (view, scope, indexed, unparsed) = ctx
        .hub
        .db()
        .read_async(move |c| {
            let _snapshot = if c.is_autocommit() { Some(c.unchecked_transaction()?) } else { None };
            let Some(view) = view_containing(c, &org, &ws, &prefix)? else {
                return Ok((None, prefix, HashMap::new(), HashMap::new()));
            };
            let scope = if whole_view { view.root.clone() } else { prefix.clone() };
            let files = file_stats(c, &org, view.id, &scope)?;
            // A worktree that was never indexed is not in the view that
            // answers for it: compare it, not the view.
            if whole_view && !files.keys().any(|p| is_under(p, &prefix)) {
                return Ok((Some(view), prefix, HashMap::new(), HashMap::new()));
            }
            let unparsed = unparsed_files(c, &org, view.id, &scope)?;
            Ok((Some(view), scope, files, unparsed))
        })
        .await?;
    let Some(view) = view else { return Ok(Check::void(None, "nothing_indexed")) };
    let sb = sb.clone();
    let whole_view = scope == view.root && !indexed.is_empty();
    let found =
        blocking(move || Ok(compare(&sb, &scope, &indexed, &unparsed, time, INDEX_MAX_FILES))).await?;
    Ok(Check { view: Some(view), whole_view, ..found })
}

/// Compare what is indexed under `scope` with the files there, chosen and read
/// as `fs_index_symbols` does.
fn compare(
    sb: &Sandbox,
    scope: &str,
    indexed: &HashMap<String, FileStat>,
    unparsed: &HashMap<String, FileStat>,
    time: Duration,
    files: usize,
) -> Check {
    let started = Instant::now();
    let target = sb.root.join(scope);
    let mut out = Check::default();
    let mut seen = 0usize;
    let mut unseen: BTreeSet<&String> = indexed.keys().collect();
    let is_file = beneath::stat(&sb.root, &target).is_ok_and(|e| e.kind == Kind::File);
    let entries: Box<dyn Iterator<Item = PathBuf>> = if is_file {
        Box::new(std::iter::once(target))
    } else {
        Box::new(source_files(&target).map(ignore::DirEntry::into_path))
    };
    for p in entries {
        if started.elapsed() >= time {
            out.reason = Some("time_budget");
            break;
        }
        let Some(src) = source(&sb.root, &p) else { continue };
        if src.meta.len > INDEX_FILE_MAX_BYTES {
            continue;
        }
        if seen >= files {
            out.reason = Some("file_budget");
            break;
        }
        seen += 1;
        let rel = rel_slash(&sb.root, &p);
        let old = indexed.get(&rel);
        let failed = unparsed.get(&rel).filter(|f| f.extractor_version == EXTRACTOR_VERSION);
        let same_stat = |f: &FileStat| stat_matches((f.size, f.mtime_ns, f.ctime_ns), &src.meta);
        let other_size = |f: &FileStat| f.size != size_of(&src.meta);
        let known = old.is_some_and(same_stat)
            || failed.is_some_and(same_stat)
            || (old.is_some_and(other_size) && failed.is_none_or(other_size));
        let sha256 = if known {
            None
        } else {
            // Read also when new: a file that cannot be read is not indexed.
            let Ok(bytes) = read_regular(&sb.root, &p, INDEX_FILE_MAX_BYTES) else { continue };
            Some(hex::encode(Sha256::digest(&bytes)))
        };
        let holds = |f: &FileStat| same_stat(f) || sha256.as_ref() == Some(&f.content_sha256);
        let (same, fails) = (old.is_some_and(holds), failed.is_some_and(holds));
        unseen.remove(&rel);
        if fails {
            out.unparsed.insert(rel.clone());
        }
        match old {
            None if fails => {}
            None => drop(out.added.insert(rel)),
            Some(_) if !same => drop(out.changed.insert(rel)),
            Some(o) => {
                out.outdated += usize::from(o.extractor_version != EXTRACTOR_VERSION);
                if o.partial {
                    out.partial.insert(rel);
                }
            }
        }
    }
    if out.reason.is_none() {
        out.removed = unseen.into_iter().cloned().collect();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stat_of(root: &Path, rel: &str) -> FileStat {
        let (p, bytes) = (root.join(rel), std::fs::read(root.join(rel)).unwrap());
        let meta = beneath::stat(root, &p).unwrap();
        FileStat {
            size: size_of(&meta),
            mtime_ns: meta.mtime_ns,
            ctime_ns: meta.ctime_ns,
            content_sha256: hex::encode(Sha256::digest(bytes)),
            extractor_version: EXTRACTOR_VERSION,
            partial: false,
        }
    }

    #[test]
    fn a_check_that_ran_out_never_says_current() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let sb = Sandbox { root: root.clone(), read_roots: Vec::new() };
        let names = ["a.py", "b.py", "c.py"];
        for n in names {
            std::fs::write(root.join(n), "def f():\n    pass\n").unwrap();
        }
        let mut indexed: HashMap<String, FileStat> =
            names.iter().map(|n| (n.to_string(), stat_of(&root, n))).collect();
        let long = Duration::from_secs(60);
        let run = |indexed: &HashMap<String, FileStat>, time, files| {
            let c = compare(&sb, "", indexed, &HashMap::new(), time, files);
            (c.state(), c.reason, c.removed.len())
        };
        assert_eq!(run(&indexed, long, 3), ("current", None, 0));
        assert_eq!(run(&indexed, long, 2), ("unknown", Some("file_budget"), 0));
        assert_eq!(run(&indexed, Duration::ZERO, 3), ("unknown", Some("time_budget"), 0));
        // What it did find still counts.
        indexed.get_mut("a.py").unwrap().size += 1;
        assert_eq!(run(&indexed, long, 2), ("stale", Some("file_budget"), 0));
        indexed.get_mut("a.py").unwrap().size -= 1;

        // Rows of an older extractor are behind, though no file changed.
        indexed.get_mut("a.py").unwrap().extractor_version -= 1;
        let old = compare(&sb, "", &indexed, &HashMap::new(), long, 3).json(true);
        assert_eq!((&old["state"], &old["changed"]), (&json!("stale"), &json!(1)), "{old}");
        assert_eq!((&old["reason"], &old["paths"]), (&json!("older_extractor"), &json!([])), "{old}");
    }

    /// What [`TIME_BUDGET`] is set from. Run it by name with `--ignored
    /// --nocapture`; the figure is in `docs/code-intelligence.md`.
    #[test]
    #[ignore = "a measurement"]
    fn time_a_check_of_the_largest_workspace() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut indexed = HashMap::new();
        for d in 0..400 {
            std::fs::create_dir_all(root.join(format!("src/pkg{d}/sub"))).unwrap();
            for f in 0..50 {
                let rel = format!("src/pkg{d}/sub/m{f}.py");
                std::fs::write(root.join(&rel), format!("def f{f}():\n    pass\n").repeat(100)).unwrap();
                indexed.insert(rel.clone(), stat_of(&root, &rel));
            }
        }
        let sb = Sandbox { root, read_roots: Vec::new() };
        let time = |what: &str, indexed: &HashMap<String, FileStat>| {
            for _ in 0..3 {
                let started = Instant::now();
                let c = compare(&sb, "", indexed, &HashMap::new(), Duration::from_secs(60), INDEX_MAX_FILES);
                println!("{what}: {} files, {}, {:?}", indexed.len(), c.state(), started.elapsed());
            }
        };
        time("times match", &indexed);
        for f in indexed.values_mut() {
            f.ctime_ns = 0;
        }
        time("every file read", &indexed);
    }

    #[test]
    fn times_are_trusted_only_once_they_are_old() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("a.py"), "x = 1\n").unwrap();
        let meta = beneath::stat(&root, &root.join("a.py")).unwrap();
        assert_eq!(settled_ctime(meta.ctime_ns), 0);
        assert_eq!(settled_ctime(meta.ctime_ns - 2 * SETTLE_NS), meta.ctime_ns - 2 * SETTLE_NS);
        let (size, mtime) = (size_of(&meta), meta.mtime_ns);
        assert!(stat_matches((size, mtime, meta.ctime_ns), &meta));
        for other in [(size, mtime, 0), (size, mtime, 1), (size, 1, meta.ctime_ns), (1, mtime, meta.ctime_ns)]
        {
            assert!(!stat_matches(other, &meta), "{other:?}");
        }
    }
}
