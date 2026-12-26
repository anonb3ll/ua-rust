//! Which declarations differ between two versions of a file.
//!
//! A change belongs to the innermost declaration around it. Shared by the
//! links a merge records (`code_links`) and by `fs_change_impact`.

use std::collections::BTreeMap;

use ua_graph::code_links::Change;
#[cfg(feature = "code-intel")]
use ua_graph::code_links::MAX_NAME_BYTES;

/// One version of a changed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Side {
    Absent,
    Text(String),
    /// Too large, not text, a link or submodule, or not readable.
    Opaque,
}

/// The declarations of one name in one version of a file.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "code-intel"), allow(dead_code))]
pub(crate) struct Declared {
    pub name: String,
    pub kind: &'static str,
    pub parent: Option<String>,
    /// The parent is a trait or an interface of this file.
    pub abstract_parent: bool,
    /// 1-based line of the first of them.
    pub line: usize,
    /// The text of each, without the declarations nested in it, sorted.
    texts: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ChangedSymbol {
    pub qualified_name: String,
    pub change: Change,
    /// As in the new version, or in the old one when it was removed.
    pub declared: Declared,
}

#[derive(Debug, Clone)]
pub(crate) struct FileChanges {
    pub symbols: Vec<ChangedSymbol>,
    /// Text outside every declaration changed.
    pub outside: bool,
}

/// A file's declarations by qualified name, and the text outside them.
#[derive(Debug, Default)]
struct Split {
    symbols: BTreeMap<String, Declared>,
    rest: String,
}

/// Lines without trailing space, blank lines dropped: moving code down a line
/// is not a change to it.
#[cfg(feature = "code-intel")]
fn significant(text: &str) -> String {
    text.lines().map(str::trim_end).filter(|l| !l.trim().is_empty()).collect::<Vec<_>>().join("\n")
}

/// The declarations of one side, or `None` when it cannot be split.
#[cfg(feature = "code-intel")]
fn split(path: &str, side: &Side) -> Option<Split> {
    use super::lang::{Lang, spanned_symbols};
    let text = match side {
        Side::Absent => return Some(Split::default()),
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
    let mut out = Split { symbols: BTreeMap::new(), rest: own(0, text.len(), 0) };
    for (i, s) in found.iter().enumerate() {
        let is_abstract = |parent: &String| {
            found.iter().any(|p| p.name == *parent && matches!(p.kind, "trait" | "interface"))
        };
        out.symbols
            .entry(s.qualified_name.clone())
            .or_insert_with(|| Declared {
                name: s.name.clone(),
                kind: s.kind,
                parent: s.parent.clone(),
                abstract_parent: s.parent.as_ref().is_some_and(is_abstract),
                line: s.line,
                texts: Vec::new(),
            })
            .texts
            .push(own(s.start, s.end, i + 1));
    }
    for d in out.symbols.values_mut() {
        d.texts.sort();
    }
    Some(out)
}

#[cfg(not(feature = "code-intel"))]
fn split(_path: &str, _side: &Side) -> Option<Split> {
    None
}

/// What changed from `before` at `old_path` to `after` at `new_path`, or
/// `None` when either cannot be split into declarations. The paths are
/// relative to the repository and differ when the file was renamed: names
/// that follow the path are then removed at the one and added at the other.
pub(crate) fn compare(old_path: &str, before: &Side, new_path: &str, after: &Side) -> Option<FileChanges> {
    let (before, after) = (split(old_path, before)?, split(new_path, after)?);
    let mut symbols = Vec::new();
    let mut add = |qualified: &String, d: &Declared, change: Change| {
        symbols.push(ChangedSymbol { qualified_name: qualified.clone(), change, declared: d.clone() });
    };
    for (qualified, d) in &after.symbols {
        match before.symbols.get(qualified) {
            None => add(qualified, d, Change::Added),
            Some(old) if old.texts != d.texts => add(qualified, d, Change::Modified),
            Some(_) => {}
        }
    }
    for (qualified, d) in before.symbols.iter().filter(|(q, _)| !after.symbols.contains_key(*q)) {
        add(qualified, d, Change::Removed);
    }
    Some(FileChanges { symbols, outside: before.rest != after.rest })
}
