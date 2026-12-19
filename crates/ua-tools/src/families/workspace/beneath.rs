//! Open files beneath a sandbox root without following symlinks, so the
//! kernel enforces containment at open time.
//!
//! `ua_core::safety::resolve_in_root` is the policy gate: it canonicalizes the
//! caller's path (following symlinks that stay inside a root), refuses one
//! that lands outside, and applies the hook, dependency and secret-name rules.
//! Between that check and the open, a process running as the same user (an
//! approved `run_cmd`, a dispatched harness) could replace a directory on the
//! checked path with a symlink, and a path-based open would follow it out of
//! the root. Every open here is therefore relative to a descriptor of the
//! canonical root and refuses a symlink in any component:
//!
//! - Linux: `openat2(root_fd, rel, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
//!   When the kernel or a seccomp filter refuses `openat2` (`ENOSYS`,
//!   `EPERM`), the component walk below is used instead.
//! - Elsewhere (and as the Linux fallback): a walk that opens each directory
//!   with `openat(dir_fd, name, O_DIRECTORY | O_NOFOLLOW)` and the leaf with
//!   `O_NOFOLLOW`, creating missing directories with `mkdirat` when asked.
//!
//! The target is the canonical path the gate returned, so a path the caller
//! wrote through an in-root symlink still works: the gate resolved it, and the
//! canonical path has no symlink in it. A symlink found at open time was put
//! there after the check (or is a dangling link the gate could not resolve)
//! and is refused with `ELOOP`.
//!
//! Writes go through [`Parent`]: the parent directory is opened beneath the
//! root and the leaf is a single name relative to that descriptor, opened
//! with `O_NOFOLLOW`. A write refuses a destination that is not a regular file
//! or that has more than one hard link (a hard link can name a file outside
//! the root, and writing in place would change it).
//!
//! Containment is checked when each descriptor is opened, not afterwards: a
//! parent directory renamed out of the root between [`Parent::open`] and the
//! write takes the write with it. Doing that needs write access outside the
//! root, which the write would not add to, so it is out of scope.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Component, Path};

/// The file type, size and modification time of an entry, read without
/// following a symlink. `mtime_ns` is nanoseconds since the Unix epoch, or 0
/// when the platform cannot report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    pub kind: Kind,
    pub len: u64,
    pub mtime_ns: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

/// `target` relative to `root`, as plain names. Both are canonical paths from
/// the policy gate, so anything else (`..`, a prefix) is refused.
fn relative<'a>(root: &Path, target: &'a Path) -> io::Result<Vec<&'a std::ffi::OsStr>> {
    let rel = target
        .strip_prefix(root)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the path is not below the sandbox root"))?;
    rel.components()
        .map(|c| match c {
            Component::Normal(name) => Ok(name),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "the path is not a plain relative path")),
        })
        .collect()
}

/// The error a symlink found at open time produces, mapped for messages.
pub(crate) fn is_symlink_refusal(e: &io::Error) -> bool {
    #[cfg(unix)]
    {
        e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::EXDEV)
    }
    #[cfg(not(unix))]
    {
        let _ = e;
        false
    }
}

/// The refusal of a symbolic link found on `shown` at open time.
pub(crate) fn symlink_refused(shown: &str) -> ua_core::UaError {
    ua_core::UaError::denied(
        "symlink_refused",
        format!(
            "{shown:?}: a symbolic link on the path was refused at open time; file tools do not \
             follow links that appear after the path is checked"
        ),
    )
}

/// Map an error from this module to a tool error naming `shown`.
pub(crate) fn to_ua(e: io::Error, shown: &str) -> ua_core::UaError {
    use ua_core::UaError;
    if is_symlink_refusal(&e) {
        return symlink_refused(shown);
    }
    match e.kind() {
        io::ErrorKind::NotFound => UaError::not_found(format!("no such file: {shown}")),
        _ => UaError::invalid(format!("cannot access {shown}: {e}")),
    }
}

#[cfg(unix)]
pub(crate) use imp::{open_file, read_dir, stat};
#[cfg(not(unix))]
pub(crate) use portable::{open_file, read_dir, stat};

#[cfg(unix)]
pub(crate) use imp::Parent;
#[cfg(not(unix))]
pub(crate) use portable::Parent;

#[cfg(unix)]
mod imp {
    use std::os::fd::OwnedFd;

    use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    use super::*;

    /// A directory on the walk: never a symlink, never left open across `exec`.
    const DIR: OFlags =
        OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
    /// A file opened for reading. `NONBLOCK` keeps a FIFO from hanging the open.
    const READ: OFlags =
        OFlags::RDONLY.union(OFlags::NOFOLLOW).union(OFlags::NONBLOCK).union(OFlags::CLOEXEC);

    fn new_dir_mode() -> Mode {
        Mode::from_raw_mode(0o777)
    }

    fn new_file_mode() -> Mode {
        Mode::from_raw_mode(0o666)
    }

    /// The canonical root, opened by path. The root is operator-configured and
    /// canonical, so no agent-controlled component is resolved here.
    fn open_root(root: &Path) -> io::Result<OwnedFd> {
        Ok(fs::open(root, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?)
    }

    /// Open `names` below `dir` one component at a time: every directory with
    /// `O_DIRECTORY | O_NOFOLLOW`, the leaf with `flags | O_NOFOLLOW`. With
    /// `create_dirs`, a missing directory is created with `mkdirat` and then
    /// reopened with `O_NOFOLLOW`; that includes the leaf when `flags` asks
    /// for a directory. This is the portable path and the Linux fallback when
    /// `openat2` is unavailable.
    pub(crate) fn walk_open(
        dir: &OwnedFd,
        names: &[&std::ffi::OsStr],
        flags: OFlags,
        mode: Mode,
        create_dirs: bool,
    ) -> io::Result<OwnedFd> {
        let Some((leaf, dirs)) = names.split_last() else {
            return Ok(fs::openat(dir, ".", flags | OFlags::CLOEXEC, mode)?);
        };
        let mut cur: Option<OwnedFd> = None;
        for name in dirs {
            let at = cur.as_ref().unwrap_or(dir);
            cur = Some(open_or_make(at, name, DIR, Mode::empty(), create_dirs)?);
        }
        let at = cur.as_ref().unwrap_or(dir);
        let make = create_dirs && flags.contains(OFlags::DIRECTORY);
        open_or_make(at, leaf, flags | OFlags::NOFOLLOW | OFlags::CLOEXEC, mode, make)
    }

    /// `openat(at, name)`; when it is missing and `make` is set, `mkdirat` it
    /// and open again. The second open keeps `O_NOFOLLOW`, so a link raced
    /// into its place is refused.
    fn open_or_make(
        at: &OwnedFd,
        name: &std::ffi::OsStr,
        flags: OFlags,
        mode: Mode,
        make: bool,
    ) -> io::Result<OwnedFd> {
        match fs::openat(at, name, flags, mode) {
            Err(Errno::NOENT) if make => {
                match fs::mkdirat(at, name, new_dir_mode()) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
                Ok(fs::openat(at, name, flags, mode)?)
            }
            // `O_DIRECTORY | O_NOFOLLOW` on a symlink is ENOTDIR on Linux;
            // report it as the link refusal it is.
            Err(Errno::NOTDIR) if flags.contains(OFlags::DIRECTORY) => {
                match fs::statat(at, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) if kind_of(st.st_mode) == Kind::Symlink => Err(Errno::LOOP.into()),
                    _ => Err(Errno::NOTDIR.into()),
                }
            }
            other => Ok(other?),
        }
    }

    /// `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`; `None` when the
    /// kernel cannot do it (no `openat2`, or a filter refusing it) and the
    /// caller should walk instead.
    #[cfg(target_os = "linux")]
    fn openat2_beneath(
        root: &OwnedFd,
        names: &[&std::ffi::OsStr],
        flags: OFlags,
        mode: Mode,
    ) -> Option<io::Result<OwnedFd>> {
        use rustix::fs::ResolveFlags;
        let rel: std::path::PathBuf = if names.is_empty() { ".".into() } else { names.iter().collect() };
        let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        // EAGAIN: a concurrent rename or mount; the kernel asks for a retry.
        for _ in 0..8 {
            match fs::openat2(root, &rel, flags | OFlags::CLOEXEC, mode, resolve) {
                Err(Errno::AGAIN) => continue,
                Err(Errno::NOSYS) | Err(Errno::PERM) => return None,
                // On Linux `openat2` with `O_DIRECTORY | O_NOFOLLOW` reports
                // `ENOTDIR` when the final component is a symlink; fall back
                // to the walk so a symlink is classified as `ELOOP`.
                Err(Errno::NOTDIR) if flags.contains(OFlags::DIRECTORY) => return None,
                other => return Some(other.map_err(io::Error::from)),
            }
        }
        None
    }

    /// Open `names` below the root descriptor, by `openat2` where the kernel
    /// has it, else by the walk.
    fn open_names(
        root: &OwnedFd,
        names: &[&std::ffi::OsStr],
        flags: OFlags,
        mode: Mode,
    ) -> io::Result<OwnedFd> {
        #[cfg(target_os = "linux")]
        if let Some(res) = openat2_beneath(root, names, flags, mode) {
            return res;
        }
        walk_open(root, names, flags, mode, false)
    }

    /// Open the directory `dir` beneath `root`, creating missing components
    /// when `create` is set.
    fn open_dir(root: &Path, dir: &Path, create: bool) -> io::Result<OwnedFd> {
        let names = relative(root, dir)?;
        let root_fd = open_root(root)?;
        match open_names(&root_fd, &names, DIR, Mode::empty()) {
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                walk_open(&root_fd, &names, DIR, Mode::empty(), true)
            }
            other => other,
        }
    }

    /// Open the existing file `target` beneath `root` for reading. A FIFO does
    /// not block the open; check the type on the returned file.
    pub(crate) fn open_file(root: &Path, target: &Path) -> io::Result<File> {
        let names = relative(root, target)?;
        let root_fd = open_root(root)?;
        Ok(File::from(open_names(&root_fd, &names, READ, Mode::empty())?))
    }

    fn kind_of(st_mode: fs::RawMode) -> Kind {
        match FileType::from_raw_mode(st_mode) {
            FileType::RegularFile => Kind::File,
            FileType::Directory => Kind::Dir,
            FileType::Symlink => Kind::Symlink,
            _ => Kind::Other,
        }
    }

    /// The type and size of `target` beneath `root`, without following a
    /// symlink at the leaf (one is reported as [`Kind::Symlink`]).
    pub(crate) fn stat(root: &Path, target: &Path) -> io::Result<Entry> {
        let names = relative(root, target)?;
        let st = match names.split_last() {
            None => fs::fstat(open_root(root)?)?,
            Some((leaf, _)) => {
                let parent = target.parent().unwrap_or(root);
                fs::statat(open_dir(root, parent, false)?, *leaf, AtFlags::SYMLINK_NOFOLLOW)?
            }
        };
        Ok(Entry {
            kind: kind_of(st.st_mode),
            len: st.st_size as u64,
            mtime_ns: st.st_mtime.saturating_mul(1_000_000_000).saturating_add(st.st_mtime_nsec as i64),
        })
    }

    /// The names in the directory `dir` beneath `root` (not `.` or `..`).
    pub(crate) fn read_dir(root: &Path, dir: &Path) -> io::Result<Vec<OsString>> {
        use std::os::unix::ffi::OsStrExt;
        let fd = open_dir(root, dir, false)?;
        let mut names = Vec::new();
        for entry in fs::Dir::new(fd)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                names.push(std::ffi::OsStr::from_bytes(name).to_os_string());
            }
        }
        Ok(names)
    }

    /// The parent directory of a write target, opened beneath the root, and
    /// the leaf name every operation uses relative to it.
    #[derive(Debug)]
    pub(crate) struct Parent {
        fd: OwnedFd,
        leaf: OsString,
    }

    impl Parent {
        /// Open the parent of `target` beneath `root`; `create` makes missing
        /// directories (`mkdirat`, one component at a time).
        pub(crate) fn open(root: &Path, target: &Path, create: bool) -> io::Result<Self> {
            let (Some(parent), Some(leaf)) = (target.parent(), target.file_name()) else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "the path names no file"));
            };
            Ok(Parent { fd: open_dir(root, parent, create)?, leaf: leaf.to_os_string() })
        }

        /// The existing leaf opened for reading, or `None` when there is none.
        /// A symlink at the leaf is an `ELOOP` error.
        pub(crate) fn open_existing(&self) -> io::Result<Option<File>> {
            match fs::openat(&self.fd, &self.leaf, READ, Mode::empty()) {
                Ok(fd) => Ok(Some(File::from(fd))),
                Err(Errno::NOENT) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }

        /// Stat the leaf relative to this parent descriptor without following a
        /// symlink, returning `None` when absent.
        pub(crate) fn stat_leaf(&self) -> io::Result<Option<Entry>> {
            match fs::statat(&self.fd, &self.leaf, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => Ok(Some(Entry {
                    kind: kind_of(st.st_mode),
                    len: st.st_size as u64,
                    mtime_ns: st
                        .st_mtime
                        .saturating_mul(1_000_000_000)
                        .saturating_add(st.st_mtime_nsec as i64),
                })),
                Err(Errno::NOENT) => Ok(None),
                Err(e) => Err(e.into()),
            }
        }

        /// Atomically rename this leaf into `dst` relative to both verified
        /// parent directory descriptors (never resolving symlinks along either
        /// parent path).
        pub(crate) fn rename_to(&self, dst: &Self) -> io::Result<()> {
            fs::renameat(&self.fd, &self.leaf, &dst.fd, &dst.leaf).map_err(io::Error::from)
        }

        /// Write `data` to the leaf, appending or replacing its contents in
        /// place (the file keeps its inode and permissions, as
        /// `std::fs::write` does). The leaf is created when missing. Refused:
        /// a symlink (`ELOOP`), anything but a regular file, and a file with
        /// another hard link.
        pub(crate) fn write(&self, data: &[u8], append: bool) -> io::Result<()> {
            use std::io::Write;
            let mut flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            if append {
                flags |= OFlags::APPEND;
            }
            let fd = fs::openat(&self.fd, &self.leaf, flags, new_file_mode())?;
            let st = fs::fstat(&fd)?;
            if kind_of(st.st_mode) != Kind::File {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the destination is not a regular file",
                ));
            }
            if st.st_nlink > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the destination has another hard link, which may name a file outside the workspace",
                ));
            }
            // Truncate only after the checks, so a refused file is untouched.
            if !append {
                fs::ftruncate(&fd, 0)?;
            }
            File::from(fd).write_all(data)
        }
    }
}

/// Non-Unix builds: plain path operations, without the open-time guarantee.
#[cfg(not(unix))]
mod portable {
    use std::path::PathBuf;

    use super::*;

    pub(crate) fn open_file(root: &Path, target: &Path) -> io::Result<File> {
        relative(root, target)?;
        File::open(target)
    }

    pub(crate) fn stat(root: &Path, target: &Path) -> io::Result<Entry> {
        relative(root, target)?;
        let m = std::fs::symlink_metadata(target)?;
        let kind = if m.file_type().is_symlink() {
            Kind::Symlink
        } else if m.is_dir() {
            Kind::Dir
        } else if m.is_file() {
            Kind::File
        } else {
            Kind::Other
        };
        Ok(Entry { kind, len: m.len(), mtime_ns: portable_mtime_ns(&m) })
    }

    fn portable_mtime_ns(m: &std::fs::Metadata) -> i64 {
        m.modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0)
    }

    pub(crate) fn read_dir(root: &Path, dir: &Path) -> io::Result<Vec<OsString>> {
        relative(root, dir)?;
        std::fs::read_dir(dir)?.map(|e| e.map(|e| e.file_name())).collect()
    }

    #[derive(Debug)]
    pub(crate) struct Parent {
        target: PathBuf,
    }

    impl Parent {
        pub(crate) fn open(root: &Path, target: &Path, create: bool) -> io::Result<Self> {
            relative(root, target)?;
            let parent = target.parent().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            if create {
                std::fs::create_dir_all(parent)?;
            } else if !parent.is_dir() {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            Ok(Parent { target: target.to_path_buf() })
        }

        pub(crate) fn open_existing(&self) -> io::Result<Option<File>> {
            match File::open(&self.target) {
                Ok(f) => Ok(Some(f)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }

        pub(crate) fn stat_leaf(&self) -> io::Result<Option<Entry>> {
            match std::fs::symlink_metadata(&self.target) {
                Ok(m) => {
                    let kind = if m.file_type().is_symlink() {
                        Kind::Symlink
                    } else if m.is_dir() {
                        Kind::Dir
                    } else if m.is_file() {
                        Kind::File
                    } else {
                        Kind::Other
                    };
                    Ok(Some(Entry { kind, len: m.len(), mtime_ns: portable_mtime_ns(&m) }))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }

        pub(crate) fn rename_to(&self, dst: &Self) -> io::Result<()> {
            std::fs::rename(&self.target, &dst.target)
        }

        pub(crate) fn write(&self, data: &[u8], append: bool) -> io::Result<()> {
            use std::io::Write;
            if append {
                std::fs::OpenOptions::new().create(true).append(true).open(&self.target)?.write_all(data)
            } else {
                std::fs::write(&self.target, data)
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use rustix::fs::{Mode, OFlags};

    use super::*;

    struct Tree {
        _root: tempfile::TempDir,
        _outside: tempfile::TempDir,
        root: PathBuf,
        outside: PathBuf,
    }

    /// A canonical root holding `a/b/f.txt`, and an outside directory with the
    /// same shape, `b/f.txt`, whose contents must never be read or changed.
    fn tree() -> Tree {
        let (r, o) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (root, outside) = (r.path().canonicalize().unwrap(), o.path().canonicalize().unwrap());
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::write(root.join("a/b/f.txt"), "inside").unwrap();
        std::fs::create_dir_all(outside.join("b")).unwrap();
        std::fs::write(outside.join("b/f.txt"), "outside").unwrap();
        Tree { _root: r, _outside: o, root, outside }
    }

    impl Tree {
        /// The race: `a` is checked as a directory, then replaced by a link out.
        fn swap_middle(&self) {
            std::fs::remove_dir_all(self.root.join("a")).unwrap();
            symlink(&self.outside, self.root.join("a")).unwrap();
        }
        fn outside_unchanged(&self) {
            assert_eq!(std::fs::read_to_string(self.outside.join("b/f.txt")).unwrap(), "outside");
            assert!(!self.outside.join("b/new.txt").exists());
        }
    }

    fn names(p: &str) -> Vec<&std::ffi::OsStr> {
        p.split('/').map(std::ffi::OsStr::new).collect()
    }

    fn refused<T: std::fmt::Debug>(r: io::Result<T>) {
        let e = r.expect_err("the open must be refused");
        assert!(is_symlink_refusal(&e), "expected a symlink refusal, got {e}");
    }

    fn read_all(mut f: File) -> String {
        use std::io::Read;
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        s
    }

    #[test]
    fn nested_create_write_append_and_read() {
        let t = tree();
        let target = t.root.join("x/y/z/new.txt");
        Parent::open(&t.root, &target, true).unwrap().write(b"one", false).unwrap();
        Parent::open(&t.root, &target, false).unwrap().write(b"+two", true).unwrap();
        assert_eq!(read_all(open_file(&t.root, &target).unwrap()), "one+two");
        Parent::open(&t.root, &target, false).unwrap().write(b"three", false).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "three");
        let entry = stat(&t.root, &target).unwrap();
        assert_eq!((entry.kind, entry.len), (Kind::File, 5));
        assert!(entry.mtime_ns > 0);
        assert_eq!(stat(&t.root, &t.root).unwrap().kind, Kind::Dir);
        let mut names = read_dir(&t.root, &t.root.join("x/y")).unwrap();
        names.sort();
        assert_eq!(names, vec![OsString::from("z")]);
        // Without `create`, a missing parent is NotFound, and nothing is made.
        let missing = Parent::open(&t.root, &t.root.join("q/r.txt"), false).err().unwrap();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        assert!(!t.root.join("q").exists());
    }

    #[test]
    fn a_middle_directory_swapped_for_a_link_is_refused() {
        let t = tree();
        let target = t.root.join("a/b/f.txt");
        t.swap_middle();
        refused(open_file(&t.root, &target));
        refused(stat(&t.root, &target));
        refused(read_dir(&t.root, &t.root.join("a/b")));
        refused(Parent::open(&t.root, &target, false));
        refused(Parent::open(&t.root, &t.root.join("a/b/new.txt"), true));
        t.outside_unchanged();
    }

    #[test]
    fn a_leaf_swapped_for_a_link_is_refused() {
        let t = tree();
        let target = t.root.join("a/b/f.txt");
        std::fs::remove_file(&target).unwrap();
        symlink(t.outside.join("b/f.txt"), &target).unwrap();
        refused(open_file(&t.root, &target));
        let parent = Parent::open(&t.root, &target, false).unwrap();
        refused(parent.open_existing());
        refused(parent.write(b"pwned", false));
        refused(parent.write(b"pwned", true));
        assert_eq!(stat(&t.root, &target).unwrap().kind, Kind::Symlink);
        // A dangling link out (the gate cannot resolve it) is refused too.
        let dangling = t.root.join("a/b/new.txt");
        symlink(t.outside.join("b/new.txt"), &dangling).unwrap();
        refused(Parent::open(&t.root, &dangling, false).unwrap().write(b"pwned", false));
        refused(open_file(&t.root, &dangling));
        t.outside_unchanged();
    }

    #[test]
    fn writes_refuse_hard_links_and_special_files() {
        let t = tree();
        let linked = t.root.join("a/linked.txt");
        std::fs::hard_link(t.outside.join("b/f.txt"), &linked).unwrap();
        let parent = Parent::open(&t.root, &linked, false).unwrap();
        assert!(parent.write(b"pwned", false).is_err());
        assert!(parent.write(b"pwned", true).is_err());
        t.outside_unchanged();

        let fifo = t.root.join("a/fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if made.is_ok_and(|s| s.success()) {
            // Neither the read nor the write open blocks on a FIFO.
            let f = open_file(&t.root, &fifo).unwrap();
            assert!(!f.metadata().unwrap().is_file());
            assert!(Parent::open(&t.root, &fifo, false).unwrap().write(b"x", false).is_err());
        }
    }

    #[test]
    fn relative_refuses_a_path_outside_the_root() {
        let t = tree();
        assert!(open_file(&t.root, &t.outside.join("b/f.txt")).is_err());
        assert!(open_file(&t.root, &t.root.join("a/../a/b/f.txt")).is_err());
    }

    /// The walk is what runs when `openat2` reports ENOSYS (and on macOS):
    /// exercise it directly so Linux CI covers it.
    #[test]
    fn the_walk_fallback_refuses_links_and_creates_directories() {
        let t = tree();
        let root_fd: OwnedFd =
            rustix::fs::open(&t.root, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
                .unwrap();
        let read = OFlags::RDONLY | OFlags::NONBLOCK;
        let fd = imp::walk_open(&root_fd, &names("a/b/f.txt"), read, Mode::empty(), false).unwrap();
        assert_eq!(read_all(File::from(fd)), "inside");

        let dir = OFlags::RDONLY | OFlags::DIRECTORY;
        imp::walk_open(&root_fd, &names("m/n/o"), dir, Mode::empty(), false).unwrap_err();
        assert!(!t.root.join("m").exists(), "without create_dirs nothing is made");
        imp::walk_open(&root_fd, &names("m/n/o"), dir, Mode::empty(), true).unwrap();
        assert!(t.root.join("m/n/o").is_dir());

        t.swap_middle();
        let e = imp::walk_open(&root_fd, &names("a/b/f.txt"), read, Mode::empty(), false).unwrap_err();
        assert!(is_symlink_refusal(&e), "{e}");
        let e = imp::walk_open(&root_fd, &names("a/b/c"), dir, Mode::empty(), true).unwrap_err();
        assert!(is_symlink_refusal(&e), "{e}");
        assert!(!t.outside.join("b/c").exists());
        t.outside_unchanged();
    }

    #[test]
    fn parent_stat_leaf_and_rename_to_stay_beneath_root() {
        let t = tree();
        let src = Parent::open(&t.root, &t.root.join("a/b/f.txt"), false).unwrap();
        assert_eq!(src.stat_leaf().unwrap().map(|e| e.kind), Some(Kind::File));

        let dst = Parent::open(&t.root, &t.root.join("moved/sub/g.txt"), true).unwrap();
        assert!(dst.stat_leaf().unwrap().is_none());
        src.rename_to(&dst).unwrap();
        assert!(src.stat_leaf().unwrap().is_none());
        assert_eq!(dst.stat_leaf().unwrap().map(|e| e.kind), Some(Kind::File));
        assert_eq!(std::fs::read_to_string(t.root.join("moved/sub/g.txt")).unwrap(), "inside");

        // Swapping `a` for a symlink out of the root makes Parent::open refuse.
        t.swap_middle();
        let e = Parent::open(&t.root, &t.root.join("a/b/f.txt"), false).unwrap_err();
        assert!(is_symlink_refusal(&e), "{e}");
        let e = Parent::open(&t.root, &t.root.join("a/b/new.txt"), true).unwrap_err();
        assert!(is_symlink_refusal(&e), "{e}");
        t.outside_unchanged();
    }
}
