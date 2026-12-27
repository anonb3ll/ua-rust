//! Unified diffs, read strictly.
//!
//! Hunks are applied without fuzz: a diff either fits a text exactly, line
//! numbers included, or not at all. Anything this cannot read is refused
//! rather than guessed at.

use ua_core::{UaError, UaResult};

pub(super) const MAX_DIFF_BYTES: usize = 1024 * 1024;

/// Path prefixes git writes: `a/ b/`, and with `diff.mnemonicPrefix` or
/// `--no-index` the others.
const PREFIXES: &[&str] = &["a/", "b/", "c/", "i/", "o/", "w/", "1/", "2/"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Both,
    Old,
    New,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Hunk {
    old_start: usize,
    new_start: usize,
    /// Each line with its line end, if it has one.
    lines: Vec<(Mark, String)>,
}

/// Which version of a file a text is, or a hunk line belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Version {
    Old,
    New,
}

/// One file of a diff. At least one path is set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct FilePatch {
    /// `None` for a new file.
    pub old: Option<String>,
    /// `None` for a deleted file.
    pub new: Option<String>,
    pub hunks: Vec<Hunk>,
    /// Why there is no text to compare: `not_text` for binary contents, a link
    /// or a submodule, `copy` for a copy, whose text the diff leaves out.
    pub opaque: Option<&'static str>,
}

impl Hunk {
    fn side(&self, v: Version) -> impl Iterator<Item = &str> {
        let other = if v == Version::Old { Mark::New } else { Mark::Old };
        self.lines.iter().filter(move |(m, _)| *m != other).map(|(_, l)| l.as_str())
    }

    /// Index of the first line of `v` this hunk covers.
    fn at(&self, v: Version) -> usize {
        let start = if v == Version::Old { self.old_start } else { self.new_start };
        // With no lines on this side, `start` is the line before it.
        if self.side(v).next().is_none() { start } else { start.saturating_sub(1) }
    }
}

impl FilePatch {
    /// The whole text of the only version a new or deleted file has.
    pub fn whole(&self, v: Version) -> String {
        self.hunks.iter().flat_map(|h| h.side(v)).collect()
    }

    /// `text`, which is version `from`, turned into the other version; `None`
    /// when the hunks do not fit it exactly.
    pub fn turn(&self, text: &str, from: Version) -> Option<String> {
        let to = if from == Version::Old { Version::New } else { Version::Old };
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let (mut out, mut at) = (String::with_capacity(text.len()), 0);
        for h in &self.hunks {
            let start = h.at(from);
            out.extend(lines.get(at..start)?.iter().copied());
            at = start;
            for want in h.side(from) {
                if *lines.get(at)? != want {
                    return None;
                }
                at += 1;
            }
            out.extend(h.side(to));
        }
        out.extend(lines[at..].iter().copied());
        Some(out)
    }
}

fn bad(line: usize, what: &str) -> UaError {
    UaError::invalid(format!("diff line {line}: {what}"))
}

/// A path as git writes it: plain, or in double quotes with C escapes.
/// Returns it with whatever follows a quoted one.
fn unquote(s: &str) -> Option<(String, &str)> {
    let Some(rest) = s.strip_prefix('"') else { return Some((s.to_string(), "")) };
    let bytes = rest.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    loop {
        match *bytes.get(i)? {
            b'"' => return Some((String::from_utf8(out).ok()?, rest.get(i + 1..)?)),
            b'\\' => {
                i += 1;
                let c = *bytes.get(i)?;
                out.push(match c {
                    b'a' => 7,
                    b'b' => 8,
                    b't' => b'\t',
                    b'n' => b'\n',
                    b'v' => 11,
                    b'f' => 12,
                    b'r' => b'\r',
                    b'"' | b'\\' => c,
                    b'0'..=b'3' => {
                        let digits = std::str::from_utf8(bytes.get(i..i + 3)?).ok()?;
                        i += 2;
                        u8::from_str_radix(digits, 8).ok()?
                    }
                    _ => return None,
                });
            }
            c => out.push(c),
        }
        i += 1;
    }
}

fn prefix_of(p: &str) -> Option<&'static str> {
    PREFIXES.iter().copied().find(|x| p.starts_with(x))
}

/// Both paths of a file without the prefixes a diff tool put on them. Two
/// different prefixes are the tool's; one that both share is a directory.
fn strip(old: &str, new: &str) -> (String, String) {
    if let (Some(a), Some(b)) = (prefix_of(old), prefix_of(new))
        && a != b
    {
        return (old[2..].to_string(), new[2..].to_string());
    }
    if old == new {
        return (old.to_string(), new.to_string());
    }
    // `diff -r old/ new/`, or `--src-prefix`: the first directory differs.
    if let (Some((_, a)), Some((_, b))) = (old.split_once('/'), new.split_once('/'))
        && a == b
    {
        return (a.to_string(), b.to_string());
    }
    // `diff f.py.orig f.py`: the new name is the file's.
    (new.to_string(), new.to_string())
}

/// The paths of `diff --git`, which are the same but for their prefixes
/// unless rename or copy lines give them.
fn git_header(rest: &str) -> Option<(String, String)> {
    if rest.starts_with('"') {
        let (old, rest) = unquote(rest)?;
        let (new, _) = unquote(rest.strip_prefix(' ')?)?;
        return Some(strip(&old, &new));
    }
    let mid = rest.len() / 2;
    let (old, new) = (rest.get(..mid)?, rest.get(mid..)?.strip_prefix(' ')?);
    let (old, new) = strip(old, new);
    (old == new).then_some((old, new))
}

/// The path of a `---` or `+++` line, `None` for `/dev/null`.
fn file_line(rest: &str) -> Option<Option<String>> {
    // Other tools put a time after a tab, git a bare tab after a space.
    let path = if rest.starts_with('"') { rest } else { rest.split('\t').next().unwrap_or(rest) };
    let path = unquote(path)?.0;
    if path.is_empty() {
        return None;
    }
    Some((path != "/dev/null").then_some(path))
}

/// `@@ -l,s +l,s @@`: starts and counts.
fn hunk_header(line: &str) -> Option<[usize; 4]> {
    let (old, rest) = line.strip_prefix("@@ -")?.split_once(" +")?;
    let (new, _) = rest.split_once(" @@")?;
    let range = |r: &str| -> Option<(usize, usize)> {
        let (start, count) = r.split_once(',').unwrap_or((r, "1"));
        let (start, count) = (start.parse().ok()?, count.parse().ok()?);
        // Only an empty side starts at line 0.
        (start > 0 || count == 0).then_some((start, count))
    };
    let ((a, b), (c, d)) = (range(old)?, range(new)?);
    Some([a, b, c, d])
}

/// Paths come from outside: relative, and never up.
fn checked(path: &str) -> UaResult<String> {
    super::impact::relative(path).ok_or_else(|| {
        UaError::invalid(format!(
            "diff path {path:?} must be relative, without `..`, to the directory in path"
        ))
    })
}

#[derive(Default)]
struct Section {
    /// 1-based line it starts at.
    line: usize,
    header: Option<(String, String)>,
    from: Option<String>,
    to: Option<String>,
    files: Option<(Option<String>, Option<String>)>,
    is_new: bool,
    is_deleted: bool,
    opaque: Option<&'static str>,
    hunks: Vec<Hunk>,
}

impl Section {
    fn finish(self) -> UaResult<FilePatch> {
        let absent = |f: fn(&(Option<String>, Option<String>)) -> bool| self.files.as_ref().is_some_and(f);
        let is_new = self.is_new || absent(|(old, _)| old.is_none());
        let is_deleted = self.is_deleted || absent(|(_, new)| new.is_none());
        let (old, new) = match (self.from, self.to, self.header, self.files) {
            (Some(old), Some(new), ..) => (old, new),
            (_, _, Some(both), _) => both,
            (_, _, None, Some((Some(old), Some(new)))) => strip(&old, &new),
            (_, _, None, Some((None, Some(p)) | (Some(p), None))) => {
                let p = prefix_of(&p).map_or(p.as_str(), |x| &p[x.len()..]).to_string();
                (p.clone(), p)
            }
            _ => return Err(bad(self.line, "no file name found")),
        };
        if is_new && is_deleted {
            return Err(bad(self.line, "the file is both new and deleted"));
        }
        let ordered = self.hunks.windows(2).all(|w| {
            [Version::Old, Version::New].iter().all(|v| w[0].at(*v) + w[0].side(*v).count() <= w[1].at(*v))
        });
        if !ordered {
            return Err(bad(self.line, "hunks overlap or are out of order"));
        }
        let one_sided = |v: Version| self.hunks.iter().any(|h| h.side(v).next().is_some());
        if (is_new && one_sided(Version::Old)) || (is_deleted && one_sided(Version::New)) {
            return Err(bad(self.line, "a new or deleted file has lines on both sides"));
        }
        Ok(FilePatch {
            old: if is_new { None } else { Some(checked(&old)?) },
            new: if is_deleted { None } else { Some(checked(&new)?) },
            hunks: self.hunks,
            opaque: self.opaque,
        })
    }
}

/// The files of `text`, in its order. Text before and between files, such as
/// a commit message, is passed over.
pub(super) fn parse(text: &str) -> UaResult<Vec<FilePatch>> {
    if text.len() > MAX_DIFF_BYTES {
        return Err(UaError::invalid(format!("diff is larger than {MAX_DIFF_BYTES} bytes")));
    }
    let raw: Vec<&str> = text.split_inclusive('\n').collect();
    let bare = |l: &'_ str| l.trim_end_matches(['\n', '\r']).to_string();
    let mut out = Vec::new();
    let mut section: Option<Section> = None;
    let mut i = 0;
    while i < raw.len() {
        let (line, at) = (bare(raw[i]), i + 1);
        i += 1;
        if line.starts_with("diff --cc ") || line.starts_with("diff --combined ") || line.starts_with("@@@ ")
        {
            return Err(bad(at, "a combined diff of a merge; send a diff against one parent"));
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(s) = section.take() {
                out.push(s.finish()?);
            }
            section = Some(Section { line: at, header: git_header(rest), ..Section::default() });
            continue;
        }
        let next = raw.get(i).map(|l| bare(l)).unwrap_or_default();
        if let (Some(old), Some(new)) = (line.strip_prefix("--- "), next.strip_prefix("+++ ")) {
            let (Some(old), Some(new)) = (file_line(old), file_line(new)) else {
                return Err(bad(at, "a file name that cannot be read"));
            };
            if old.is_none() && new.is_none() {
                return Err(bad(at, "both sides are /dev/null"));
            }
            i += 1;
            // A plain diff has no line of its own before each file.
            if section.as_ref().is_none_or(|s| s.files.is_some()) {
                if let Some(s) = section.take() {
                    out.push(s.finish()?);
                }
                section = Some(Section { line: at, ..Section::default() });
            }
            if let Some(s) = &mut section {
                s.files = Some((old, new));
            }
            continue;
        }
        if line.starts_with("@@ ") {
            let Some(s) = section.as_mut().filter(|s| s.files.is_some()) else {
                return Err(bad(at, "a hunk without `---` and `+++` lines before it"));
            };
            let [old_start, mut old, new_start, mut new] =
                hunk_header(&line).ok_or_else(|| bad(at, "a hunk header that cannot be read"))?;
            let mut lines: Vec<(Mark, String)> = Vec::new();
            while old + new > 0 || raw.get(i).is_some_and(|l| l.starts_with('\\')) {
                let l = *raw.get(i).ok_or_else(|| bad(at, "the hunk ends early"))?;
                i += 1;
                let (mark, body) = match l.as_bytes()[0] {
                    b'-' => (Mark::Old, &l[1..]),
                    b'+' => (Mark::New, &l[1..]),
                    b' ' => (Mark::Both, &l[1..]),
                    // An empty context line whose space was trimmed away.
                    b'\n' | b'\r' => (Mark::Both, l),
                    b'\\' => {
                        // "\ No newline at end of file", about the line before.
                        let last = lines.last_mut().ok_or_else(|| bad(i, "nothing before `\\`"))?;
                        if last.1.ends_with('\n') {
                            last.1.pop();
                        }
                        continue;
                    }
                    _ => return Err(bad(i, "not a line of a hunk, and the hunk is not complete")),
                };
                let counts = match mark {
                    Mark::Old => (old.checked_sub(1), Some(new)),
                    Mark::New => (Some(old), new.checked_sub(1)),
                    Mark::Both => (old.checked_sub(1), new.checked_sub(1)),
                };
                let (Some(o), Some(n)) = counts else {
                    return Err(bad(i, "more lines than the hunk header says"));
                };
                (old, new) = (o, n);
                // The last line of a diff may have lost its line end.
                let body = if body.ends_with('\n') { body.to_string() } else { format!("{body}\n") };
                lines.push((mark, body));
            }
            // A mail signature may follow; another file is seen above.
            if let Some(l) = raw.get(i)
                && l.starts_with(['+', '-', ' '])
                && !l.starts_with("-- ")
                && !(l.starts_with("--- ") && raw.get(i + 1).is_some_and(|n| n.starts_with("+++ ")))
            {
                return Err(bad(i + 1, "more lines than the hunk header says"));
            }
            s.hunks.push(Hunk { old_start, new_start, lines });
            continue;
        }
        let Some(s) = &mut section else { continue };
        if s.files.is_some() {
            continue;
        }
        let name = |rest: &str| {
            unquote(rest).map(|(p, _)| Some(p)).ok_or_else(|| bad(at, "a file name that cannot be read"))
        };
        if let Some(rest) = line.strip_prefix("rename from ") {
            s.from = name(rest)?;
        } else if let Some(rest) = line.strip_prefix("rename to ") {
            s.to = name(rest)?;
        } else if let Some(rest) = line.strip_prefix("copy to ") {
            // The original stays as it was: only the copy is new.
            (s.from, s.to) = (name(rest)?, name(rest)?);
            s.opaque = Some("copy");
        } else if let Some(mode) = line.strip_prefix("new file mode ") {
            s.is_new = true;
            s.opaque = (!mode.starts_with("100")).then_some("not_text").or(s.opaque);
        } else if let Some(mode) = line.strip_prefix("deleted file mode ") {
            s.is_deleted = true;
            s.opaque = (!mode.starts_with("100")).then_some("not_text").or(s.opaque);
        } else if line.starts_with("index ") && (line.ends_with(" 120000") || line.ends_with(" 160000"))
            || line.starts_with("Binary files ")
            || line == "GIT binary patch"
        {
            s.opaque = Some("not_text");
        }
    }
    if let Some(s) = section {
        out.push(s.finish()?);
    }
    if out.is_empty() {
        return Err(UaError::invalid("diff has no file in it: send the output of `git diff`"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(diff: &str) -> Vec<(Option<String>, Option<String>)> {
        parse(diff).unwrap().into_iter().map(|f| (f.old, f.new)).collect()
    }

    fn both(p: &str) -> (Option<String>, Option<String>) {
        (Some(p.into()), Some(p.into()))
    }

    #[test]
    fn a_diff_turns_each_version_into_the_other() {
        let old = "a\nb\nc\nd\ne\nf\ng\nh\ni";
        let new = "a\nB\nc\nd\ne\nf\ng\nh\nh2\ni\n";
        let diff = "--- a/x.py\n+++ b/x.py\n@@ -1,4 +1,4 @@ def f\n a\n-b\n+B\n c\n d\n@@ -7,3 +7,4 @@\n g\n h\n\
                    -i\n\\ No newline at end of file\n+h2\n+i\n";
        let f = &parse(diff).unwrap()[0];
        assert_eq!(f.turn(old, Version::Old).as_deref(), Some(new));
        assert_eq!(f.turn(new, Version::New).as_deref(), Some(old));
        assert_eq!(f.turn(old, Version::New), None);
        // One line further down is another place: no fuzz.
        assert_eq!(f.turn(&format!("0\n{old}"), Version::Old), None);
        // Lines added to or removed from an empty side.
        let f = &parse("--- a/x\n+++ b/x\n@@ -1,0 +2,2 @@\n+m\n+n\n").unwrap()[0];
        assert_eq!(f.turn("a\nb\n", Version::Old).as_deref(), Some("a\nm\nn\nb\n"));
        assert_eq!(f.turn("a\nm\nn\nb\n", Version::New).as_deref(), Some("a\nb\n"));
    }

    #[test]
    fn paths_are_read_as_git_and_diff_write_them() {
        let hunk = "@@ -1 +1 @@\n-a\n+b\n";
        for (old, new, want) in [
            ("a/s/x.py", "b/s/x.py", "s/x.py"),
            ("i/s/x.py", "w/s/x.py", "s/x.py"),
            // `diff.noprefix`: `a/` is a directory.
            ("a/x.py", "a/x.py", "a/x.py"),
            ("old/s/x.py", "new/s/x.py", "s/x.py"),
            ("x.py.orig", "x.py", "x.py"),
            ("a/x y.py\t", "b/x y.py\t", "x y.py"),
            ("a/x.py\t2026-01-01 00:00:00", "b/x.py\t2026-01-01 00:00:00", "x.py"),
            ("\"a/\\303\\274.py\"", "\"b/\\303\\274.py\"", "ü.py"),
        ] {
            assert_eq!(paths(&format!("--- {old}\n+++ {new}\n{hunk}")), [both(want)], "{old}");
        }
        assert_eq!(paths("--- /dev/null\n+++ b/x.py\n@@ -0,0 +1 @@\n+a\n"), [(None, Some("x.py".into()))]);
        let git = "commit 1234\n\n    say so\n\ndiff --git a/m x.sh b/m x.sh\nold mode 100644\nnew mode 100755\n\
                   diff --git a/old.py b/new.py\nsimilarity index 100%\nrename from old.py\nrename to new.py\n\
                   diff --git a/b/z.py b/b/z.py\nnew file mode 100644\nindex 0000000..e69de29\n\
                   diff --git a/p.png b/p.png\nindex 1..2 100644\nBinary files a/p.png and b/p.png differ\n\
                   diff --git a/gone.py b/gone.py\ndeleted file mode 100644\n--- a/gone.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n-- \n2.50\n";
        assert_eq!(
            paths(git),
            [
                both("m x.sh"),
                (Some("old.py".into()), Some("new.py".into())),
                (None, Some("b/z.py".into())),
                both("p.png"),
                (Some("gone.py".into()), None),
            ]
        );
        assert_eq!(parse(git).unwrap()[3].opaque, Some("not_text"));
        let copy = "diff --git a/x.py b/y.py\nsimilarity index 90%\ncopy from x.py\ncopy to y.py\n";
        assert_eq!(parse(copy).unwrap()[0].opaque, Some("copy"));
        let binary = format!("{copy}index 1..2 100644\nBinary files a/x.py and b/y.py differ\n");
        assert_eq!(parse(&binary).unwrap()[0].opaque, Some("not_text"));
    }

    #[test]
    fn what_cannot_be_read_is_refused() {
        let head = "--- a/x.py\n+++ b/x.py\n";
        for (diff, why) in [
            (String::new(), "no file"),
            ("just words\n".into(), "no file"),
            ("diff --cc x.py\nindex 1,2..3\n".into(), "combined"),
            (format!("{head}@@@ -1,2 -1,2 +1,2 @@@\n"), "combined"),
            ("@@ -1 +1 @@\n-a\n+b\n".into(), "hunk without"),
            (format!("{head}@@ -1,2 +1,2 @@\n-a\n+b\n"), "ends early"),
            (format!("{head}@@ -1 +1 @@\n-a\n+b\n+c\n"), "more lines"),
            (format!("{head}@@ -1,x +1 @@\n-a\n+b\n"), "header"),
            (format!("{head}@@ -1,2 +1 @@\n-a\nrubbish\n"), "not complete"),
            (format!("{head}@@ -5 +5 @@\n-a\n+b\n@@ -1 +1 @@\n-a\n+b\n"), "out of order"),
            ("--- a/../x.py\n+++ b/../x.py\n@@ -1 +1 @@\n-a\n+b\n".into(), "relative"),
            ("--- /etc/x.py\n+++ /etc/x.py\n@@ -1 +1 @@\n-a\n+b\n".into(), "relative"),
            ("x".repeat(MAX_DIFF_BYTES + 1), "larger"),
        ] {
            let e = parse(&diff).unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
        }
    }
}
