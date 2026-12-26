//! Which repository a workspace file belongs to, read from `.git` as data.
//!
//! Blobs of the code index are keyed by repository, so the main checkout and
//! its linked worktrees must get one key: the common git directory. Git is not
//! run, and a `.git` file is only text someone put there. It is believed when
//! the directory it names is a worktree of a repository inside the workspace
//! and points back; otherwise the checkout is a repository of its own and
//! shares nothing.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::index::{rel_slash, skip_dir};
use crate::families::workspace::beneath::{self, Kind};
use crate::families::workspace::read_regular;

/// `.git`, `gitdir` and `commondir` files hold one path.
const POINTER_MAX_BYTES: u64 = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Checkout {
    pub root: PathBuf,
    /// Repository key: `git:<common git directory>`, or `dir:<root>` for a
    /// checkout that shares with no other.
    pub repo: String,
}

/// Finds the checkout of a directory of one workspace, once per directory.
pub(super) struct Checkouts<'a> {
    workspace: &'a Path,
    seen: HashMap<PathBuf, Rc<Checkout>>,
}

impl<'a> Checkouts<'a> {
    /// `workspace` is the canonical workspace root.
    pub fn new(workspace: &'a Path) -> Self {
        Checkouts { workspace, seen: HashMap::new() }
    }

    /// The checkout that holds `dir`, a directory at or below the workspace.
    pub fn of(&mut self, dir: &Path) -> Rc<Checkout> {
        if let Some(c) = self.seen.get(dir) {
            return c.clone();
        }
        let own = repository(self.workspace, dir);
        let found = match (own, dir.parent()) {
            (Some(repo), _) => Rc::new(Checkout { root: dir.to_path_buf(), repo }),
            (None, Some(parent)) if dir != self.workspace && dir.starts_with(self.workspace) => {
                self.of(parent)
            }
            _ => Rc::new(Checkout { root: dir.to_path_buf(), repo: format!("dir:{}", dir.display()) }),
        };
        self.seen.insert(dir.to_path_buf(), found.clone());
        found
    }

    /// The repository key and repository-relative path of `file`.
    pub fn locate(&mut self, file: &Path) -> (String, String) {
        let c = self.of(file.parent().unwrap_or(self.workspace));
        (c.repo.clone(), rel_slash(&c.root, file))
    }
}

/// The repository key of the checkout rooted at `dir`, `None` when `dir` is
/// not the root of one.
fn repository(workspace: &Path, dir: &Path) -> Option<String> {
    let dot_git = dir.join(".git");
    match beneath::stat(workspace, &dot_git).ok()?.kind {
        Kind::Dir => Some(format!("git:{}", dot_git.display())),
        Kind::File => Some(match common_dir(workspace, dir, &dot_git) {
            Some(common) => format!("git:{}", common.display()),
            None => format!("dir:{}", dir.display()),
        }),
        _ => Some(format!("dir:{}", dir.display())),
    }
}

/// The common git directory of the linked worktree at `dir`, if its `.git`
/// file can be believed.
fn common_dir(workspace: &Path, dir: &Path, dot_git: &Path) -> Option<PathBuf> {
    let read = |p: &Path| -> Option<String> {
        String::from_utf8(read_regular(workspace, p, POINTER_MAX_BYTES).ok()?).ok()
    };
    // A relative pointer is relative to the directory that holds it.
    let follow = |base: &Path, to: &str| base.join(to.trim()).canonicalize().ok();
    let git_dir = follow(dir, read(dot_git)?.strip_prefix("gitdir:")?)?;
    let back = PathBuf::from(read(&git_dir.join("gitdir"))?.trim());
    let back = git_dir.join(back);
    if back.file_name()? != ".git" || back.parent()?.canonicalize().ok()? != dir {
        return None;
    }
    let common = follow(&git_dir, &read(&git_dir.join("commondir"))?)?;
    let is_dir = beneath::stat(workspace, &common).is_ok_and(|e| e.kind == Kind::Dir);
    (is_dir && git_dir.parent()? == common.join("worktrees")).then_some(common)
}

/// Root of the view that indexing `target` belongs to, workspace-relative.
///
/// The workspace's own view (empty) holds whatever its walk reaches. A
/// checkout under a directory that walk skips, such as `.worktrees/fix`, is a
/// view of its own.
pub(super) fn view_root(workspace: &Path, target: &Path) -> String {
    let mut dir = workspace.to_path_buf();
    let mut skipped = false;
    let mut root = String::new();
    let below = target.strip_prefix(workspace).unwrap_or(Path::new(""));
    for part in below.components() {
        dir.push(part);
        skipped |= skip_dir(&part.as_os_str().to_string_lossy());
        if skipped && repository(workspace, &dir).is_some() {
            root = rel_slash(workspace, &dir);
        }
    }
    root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    /// `main` with a linked worktree at `.worktrees/fix`, as git lays it out.
    fn repo(ws: &Path) -> (PathBuf, PathBuf) {
        let (main, fix) = (ws.join("main"), ws.join(".worktrees/fix"));
        let admin = main.join(".git/worktrees/fix");
        write(&admin.join("commondir"), "../..\n");
        write(&admin.join("gitdir"), &format!("{}/.git\n", fix.display()));
        write(&fix.join(".git"), &format!("gitdir: {}\n", admin.display()));
        std::fs::create_dir_all(fix.join("src")).unwrap();
        (main, fix)
    }

    #[test]
    fn a_linked_worktree_shares_the_key_of_its_repository() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().canonicalize().unwrap();
        let (main, fix) = repo(&ws);
        let mut c = Checkouts::new(&ws);
        let key = format!("git:{}/.git", main.display());
        assert_eq!(c.locate(&main.join("src/a.rs")), (key.clone(), "src/a.rs".into()));
        assert_eq!(c.locate(&fix.join("src/a.rs")), (key, "src/a.rs".into()));
        // Outside any repository, the workspace is the root.
        assert_eq!(c.locate(&ws.join("notes/x.py")), (format!("dir:{}", ws.display()), "notes/x.py".into()));

        assert_eq!(view_root(&ws, &ws), "");
        assert_eq!(view_root(&ws, &main.join("src")), "", "the workspace walk reaches it");
        assert_eq!(view_root(&ws, &fix), ".worktrees/fix");
        assert_eq!(view_root(&ws, &fix.join("src")), ".worktrees/fix");
        assert_eq!(view_root(&ws, &ws.join(".worktrees")), "");
    }

    #[test]
    fn a_pointer_that_cannot_be_believed_shares_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let far = outside.path().canonicalize().unwrap();
        let (main, fix) = repo(&ws);
        let own = |ws: &Path, dir: &Path| {
            assert_eq!(Checkouts::new(ws).of(dir).repo, format!("dir:{}", dir.display()));
        };
        // Another directory claiming the same administrative directory: it
        // does not point back.
        let thief = ws.join("thief");
        write(&thief.join(".git"), &format!("gitdir: {}/.git/worktrees/fix\n", main.display()));
        own(&ws, &thief);
        // A repository outside the workspace, though it points back.
        let (_, _) = repo(&far);
        let lent = ws.join("lent");
        write(&far.join("main/.git/worktrees/fix/gitdir"), &format!("{}/.git\n", lent.display()));
        write(&lent.join(".git"), &format!("gitdir: {}/main/.git/worktrees/fix\n", far.display()));
        own(&ws, &lent);
        // A submodule has no common directory, and garbage names nothing.
        let sub = ws.join("sub");
        write(&main.join(".git/modules/sub/HEAD"), "ref: refs/heads/main\n");
        write(&sub.join(".git"), "gitdir: ../main/.git/modules/sub\n");
        own(&ws, &sub);
        write(&fix.join(".git"), "not a pointer\n");
        own(&ws, &fix);
    }
}
