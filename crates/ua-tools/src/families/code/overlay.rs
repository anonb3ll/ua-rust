//! Files edited since the last refresh, parsed for one answer
//! (`docs/code-intelligence.md`, "Edits since the last refresh").
//!
//! An [`Overlay`] holds the rows a refresh would store for a few files. The
//! call graph reads them in place of the stored rows of the same paths.
//! Nothing is written, and the next answer starts over.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use ua_store::code_calls::{Declaration, ImportRow, StoredCall};
use ua_store::code_views::{BlobKey, ParsedBlob};

use super::checkout::Checkouts;
use super::index::{INDEX_FILE_MAX_BYTES, parse_blob, source};
use crate::families::workspace::{Sandbox, read_regular};

/// Most files one answer reads this way. With more, a refresh is the answer.
pub(super) const MAX_FILES: usize = 50;
/// What one answer reads and parses (`docs/code-intelligence.md` has the
/// measured time). Files past either stay as the index has them.
const MAX_BYTES: usize = 4 * 1024 * 1024;
const TIME_BUDGET: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
pub(super) struct Overlay {
    /// The files it stands for, with the hash of their contents now, `None`
    /// when the file is gone.
    files: BTreeMap<String, Option<String>>,
    declared: HashMap<String, Vec<Declaration>>,
    calls: Vec<StoredCall>,
    by_callee: HashMap<String, Vec<usize>>,
    by_caller: HashMap<(String, i64), Vec<usize>>,
    imports: HashMap<i64, Vec<ImportRow>>,
    references: HashMap<String, i64>,
    pub calls_truncated: bool,
}

impl Overlay {
    /// Read `edited` files and hide the rows of `removed` ones. A file that
    /// cannot be read or parsed, or is past a budget, is left out.
    pub fn read(sb: &Sandbox, edited: &[String], removed: &[String]) -> Overlay {
        Overlay::within(sb, edited, removed, MAX_BYTES, TIME_BUDGET)
    }

    fn within(sb: &Sandbox, edited: &[String], removed: &[String], bytes: usize, time: Duration) -> Overlay {
        let started = Instant::now();
        let mut out = Overlay::default();
        out.files.extend(removed.iter().map(|p| (p.clone(), None)));
        let mut checkouts = Checkouts::new(&sb.root);
        let mut left = bytes;
        for rel in edited {
            if started.elapsed() >= time {
                break;
            }
            let p = sb.root.join(rel);
            let Some(src) = source(&sb.root, &p) else { continue };
            let most = INDEX_FILE_MAX_BYTES.min(left as u64);
            let Ok(text) = read_regular(&sb.root, &p, most) else { continue };
            left -= text.len().min(left);
            let (repo, repo_path) = checkouts.locate(&p);
            let key = BlobKey {
                repo,
                repo_path,
                language: src.lang.name().to_string(),
                content_sha256: hex::encode(Sha256::digest(&text)),
            };
            // One read around a syntax error stays stale until a refresh says so.
            if let Ok(blob) = parse_blob(src.lang, &key, &String::from_utf8_lossy(&text))
                && !blob.partial
            {
                out.add(rel, blob);
            }
        }
        out
    }

    fn add(&mut self, path: &str, blob: ParsedBlob) {
        // Apart from stored ids, which are positive, and from the ids
        // `Graph::suppose` counts down from -1.
        let blob_id = i64::MIN + self.files.len() as i64;
        let BlobKey { repo_path, language, content_sha256, .. } = blob.key;
        self.files.insert(path.to_string(), Some(content_sha256));
        let is_abstract = |parent: &str| {
            blob.symbols
                .iter()
                .any(|p| p.symbol_name == parent && matches!(p.symbol_kind.as_str(), "trait" | "interface"))
        };
        for (i, s) in blob.symbols.iter().enumerate() {
            self.declared.entry(s.symbol_name.clone()).or_default().push(Declaration {
                id: i64::MIN + i as i64,
                file_path: path.to_string(),
                repo_path: repo_path.clone(),
                language: language.clone(),
                name: s.symbol_name.clone(),
                qualified_name: s.qualified_name.clone(),
                kind: s.symbol_kind.clone(),
                parent: s.parent_name.clone(),
                line_no: s.line_no,
                abstract_parent: s.parent_name.as_deref().is_some_and(is_abstract),
            });
        }
        for site in blob.sites {
            let at = self.calls.len();
            self.by_callee.entry(site.callee_name.clone()).or_default().push(at);
            if let Some(line) = site.caller_line {
                self.by_caller.entry((path.to_string(), line)).or_default().push(at);
            }
            self.calls.push(StoredCall {
                id: i64::MIN + at as i64,
                blob_id,
                file_path: path.to_string(),
                language: language.clone(),
                site,
            });
        }
        self.imports.insert(blob_id, blob.imports);
        for r in blob.references.into_iter().filter(|r| r.occurrence == "reference") {
            *self.references.entry(r.symbol_name).or_default() += 1;
        }
        self.calls_truncated |= blob.calls_truncated;
    }

    /// The overlay speaks for `path`: its stored rows do not count.
    pub fn covers(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn paths(&self) -> impl Iterator<Item = &String> {
        self.files.keys()
    }

    /// Changes when another file is covered or a covered one is edited.
    pub fn state(&self) -> String {
        let mut h = Sha256::new();
        for (path, sha256) in &self.files {
            h.update(format!("{path}\0{}\n", sha256.as_deref().unwrap_or("-")));
        }
        hex::encode(&h.finalize()[..16])
    }

    pub fn declared(&self, name: &str) -> &[Declaration] {
        self.declared.get(name).map_or(&[], Vec::as_slice)
    }

    /// Every declaration of the file at `path`, in line order.
    pub fn declared_in(&self, path: &str) -> Vec<Declaration> {
        let mut out: Vec<_> =
            self.declared.values().flatten().filter(|d| d.file_path == path).cloned().collect();
        out.sort_by_key(|d| (d.line_no, d.id));
        out
    }

    /// The declaration a call site names as its caller.
    pub fn declared_at(&self, path: &str, line: i64, qualified_name: &str) -> Option<&Declaration> {
        let mut all = self.declared.values().flatten();
        all.find(|d| d.line_no == line && d.file_path == path && d.qualified_name == qualified_name)
    }

    fn at<'a>(&'a self, at: Option<&'a Vec<usize>>) -> impl Iterator<Item = &'a StoredCall> {
        at.into_iter().flatten().map(|i| &self.calls[*i])
    }

    /// Calls that name `name`, including through an import that renames it.
    pub fn calls_naming<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a StoredCall> {
        let renamed = self.imports.iter().flat_map(move |(blob, imports)| {
            let mut locals: Vec<&String> = imports
                .iter()
                .filter(|i| i.name == name && i.local_name != i.name)
                .map(|i| &i.local_name)
                .collect();
            locals.sort();
            locals.dedup();
            locals.into_iter().flat_map(move |local| {
                self.at(self.by_callee.get(local)).filter(|c| c.blob_id == *blob && c.site.style == "bare")
            })
        });
        self.at(self.by_callee.get(name)).chain(renamed)
    }

    /// Calls inside the declaration at `line` of the file at `path`.
    pub fn calls_inside(&self, path: &str, line: i64) -> Vec<StoredCall> {
        self.at(self.by_caller.get(&(path.to_string(), line))).cloned().collect()
    }

    /// The imports of a blob this overlay made.
    pub fn imports(&self, blob_id: i64) -> Option<&Vec<ImportRow>> {
        self.imports.get(&blob_id)
    }

    /// Files that refer to `name`: the index keeps one reference per file.
    pub fn references(&self, name: &str) -> i64 {
        self.references.get(name).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(files: usize, text: &str) -> (tempfile::TempDir, Sandbox, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let names: Vec<String> = (0..files).map(|i| format!("m{i:02}.rs")).collect();
        for n in &names {
            std::fs::write(root.join(n), text).unwrap();
        }
        (dir, Sandbox { root, read_roots: Vec::new() }, names)
    }

    #[test]
    fn what_is_past_a_budget_or_unreadable_is_left_to_the_index() {
        let text = "fn a() { b(); }\n";
        let (_dir, sb, names) = workspace(3, text);
        let long = Duration::from_secs(60);
        let read = |bytes, time| {
            let o = Overlay::within(&sb, &names, &["gone.rs".into()], bytes, time);
            (o.paths().cloned().collect::<Vec<_>>(), o.calls_naming("b").count())
        };
        assert_eq!(read(1000, long).1, 3);
        assert_eq!(read(text.len() * 2, long), (vec!["gone.rs".into(), "m00.rs".into(), "m01.rs".into()], 2));
        assert_eq!(read(1000, Duration::ZERO), (vec!["gone.rs".into()], 0));

        std::fs::write(sb.root.join("m01.rs"), "fn a( {").unwrap();
        std::fs::remove_file(sb.root.join("m02.rs")).unwrap();
        assert_eq!(read(1000, long), (vec!["gone.rs".into(), "m00.rs".into()], 1));
    }

    #[test]
    fn the_state_follows_the_files_and_their_contents() {
        let (_dir, sb, names) = workspace(2, "fn a() {}\n");
        let state = |edited: &[String], removed: &[String]| Overlay::read(&sb, edited, removed).state();
        let one = state(&names[..1], &[]);
        assert_eq!(one, state(&names[..1], &[]));
        assert_ne!(one, state(&names, &[]));
        assert_ne!(one, state(&[], &names[..1]));
        std::fs::write(sb.root.join(&names[0]), "fn b() {}\n").unwrap();
        assert_ne!(one, state(&names[..1], &[]));
    }

    /// What the budgets are set from. Run it by name with `--ignored
    /// --nocapture`; the figure is in `docs/code-intelligence.md`.
    #[test]
    #[ignore = "a measurement"]
    fn time_the_largest_overlay() {
        let source = include_str!("call_graph.rs");
        let (_dir, sb, names) = workspace(MAX_FILES, source);
        for _ in 0..3 {
            let started = Instant::now();
            let o = Overlay::within(&sb, &names, &[], usize::MAX, Duration::from_secs(60));
            let kib = MAX_FILES * source.len() / 1024;
            println!("{} files, {kib} KiB, {} calls, {:?}", o.files.len(), o.calls.len(), started.elapsed());
        }
    }
}
