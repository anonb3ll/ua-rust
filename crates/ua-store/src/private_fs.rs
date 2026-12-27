//! Owner-only creation and tightening of the hub's data directory and
//! database files.
//!
//! The hub home holds the database, the config and the managed-secret
//! material, so nothing in it is meant for another local account. Directories
//! the hub creates are `0700` and the database file is `0600` from the moment
//! it exists, with explicit modes rather than whatever the umask allows.
//! SQLite creates the `-wal`, `-shm` and `-journal` files with the database
//! file's own mode, so a `0600` database gives `0600` side files.
//!
//! On other platforms these functions create the paths with the platform's
//! defaults and change no permissions.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

/// Owner-only mode for a directory the hub creates.
pub const PRIVATE_DIR_MODE: u32 = 0o700;
/// Owner-only mode for a file the hub creates.
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// The suffixes SQLite appends to a database path for its side files.
pub const SQLITE_SIDE_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Create `path` and any missing parents as owner-only (`0700`) directories.
/// Directories that already exist keep their mode. The last component is set
/// to `0700` explicitly when this call created it, so a restrictive umask
/// cannot leave it narrower than the owner needs, nor a lax one wider.
pub fn create_private_dir_all(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() || path.is_dir() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(PRIVATE_DIR_MODE);
    }
    builder.create(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_DIR_MODE))?;
    }
    Ok(())
}

/// Create and open a new owner-only (`0600`) file at `path` for writing.
/// Fails with `AlreadyExists` when anything already exists at `path`
/// (including a symbolic link; `O_NOFOLLOW` is also set on Unix). The file is
/// created with mode `0600` atomically and `fchmod`ed to `0600` on the open
/// handle so neither a permissive nor a restrictive umask can leave it wider
/// or narrower, and it is never briefly readable by other local accounts.
pub fn open_private_file_new(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(PRIVATE_FILE_MODE);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE)) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(e);
        }
    }
    Ok(file)
}

/// Create a new owner-only (`0600`) file at `path` and write `bytes` to it.
/// Fails if `path` already exists or is a symbolic link. On a write error,
/// removes the partial file before returning the error.
pub fn write_private_file_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = open_private_file_new(path)?;
    if let Err(e) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

/// Create an empty owner-only (`0600`) file at `path` when nothing is there.
/// An existing file is left alone. A symbolic link in its place is not
/// followed (the call fails). Used before SQLite opens a new database so the
/// file, and the side files SQLite derives from its mode, are never wider
/// than `0600`.
pub fn precreate_private_file(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    match open_private_file_new(path) {
        Ok(_file) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

/// One permission change made by [`tighten_private`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tightened {
    pub path: PathBuf,
    pub from: u32,
    pub to: u32,
}

impl std::fmt::Display for Tightened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {:03o} -> {:03o}", self.path.display(), self.from, self.to)
    }
}

/// Remove the group and other permission bits from `path` when it has any.
/// Returns the change made, or `None` when the path does not exist, is a
/// symbolic link (never followed), or is already owner-only. Owner bits are
/// kept as they are. A path another account owns fails with the OS error.
pub fn tighten_private(path: &Path) -> io::Result<Option<Tightened>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if meta.file_type().is_symlink() {
            return Ok(None);
        }
        let from = meta.permissions().mode() & 0o7777;
        if from & 0o077 == 0 {
            return Ok(None);
        }
        let to = from & !0o077;
        fs::set_permissions(path, fs::Permissions::from_mode(to))?;
        Ok(Some(Tightened { path: path.to_path_buf(), from: from & 0o777, to: to & 0o777 }))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}

/// `db` and the SQLite side files next to it (`-wal`, `-shm`, `-journal`).
pub fn database_files(db: &Path) -> Vec<PathBuf> {
    let mut out = vec![db.to_path_buf()];
    for suffix in SQLITE_SIDE_SUFFIXES {
        let mut name = db.as_os_str().to_os_string();
        name.push(suffix);
        out.push(PathBuf::from(name));
    }
    out
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn creates_dirs_0700_and_files_0600_and_tightens_wider_ones() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("a/b/home");
        create_private_dir_all(&home).unwrap();
        assert_eq!(mode(&home), 0o700);
        assert_eq!(mode(&dir.path().join("a")), 0o700);

        let db = home.join("ua.db");
        precreate_private_file(&db).unwrap();
        assert_eq!(mode(&db), 0o600);
        // An existing file is left alone.
        fs::set_permissions(&db, fs::Permissions::from_mode(0o644)).unwrap();
        precreate_private_file(&db).unwrap();
        assert_eq!(mode(&db), 0o644);

        let changed = tighten_private(&db).unwrap().unwrap();
        assert_eq!((changed.from, changed.to), (0o644, 0o600));
        assert_eq!(mode(&db), 0o600);
        assert_eq!(tighten_private(&db).unwrap(), None);

        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(tighten_private(&home).unwrap().unwrap().to, 0o700);
        assert_eq!(tighten_private(&home.join("missing")).unwrap(), None);

        // A link is never followed.
        let target = dir.path().join("target");
        fs::write(&target, b"x").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let link = home.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(tighten_private(&link).unwrap(), None);
        assert!(precreate_private_file(&link).is_ok(), "existing link counts as existing");
        assert!(write_private_file_new(&link, b"nope").is_err(), "new write refuses existing link");
        assert_eq!(mode(&target), 0o644);
        assert_eq!(fs::read(&target).unwrap(), b"x");

        // write_private_file_new creates 0600 and refuses overwrite.
        let fresh = home.join("fresh.json");
        write_private_file_new(&fresh, b"{\"ok\":true}").unwrap();
        assert_eq!(mode(&fresh), 0o600);
        assert_eq!(fs::read(&fresh).unwrap(), b"{\"ok\":true}");
        assert_eq!(
            write_private_file_new(&fresh, b"other").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&fresh).unwrap(), b"{\"ok\":true}");
    }

    #[cfg(unix)]
    #[test]
    fn a_new_database_and_its_wal_and_shm_are_owner_only() {
        use crate::ledger::{EventInput, META_SCHEMA, SCHEMA as LEDGER_SCHEMA};
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("fresh-home");
        let db_path = home.join("ua.db");
        let db = crate::Db::open(&db_path, &[LEDGER_SCHEMA, META_SCHEMA]).unwrap();
        db.write(|tx| {
            crate::ledger::append(
                tx,
                EventInput::new(ua_core::DEFAULT_ORG, "test.event", serde_json::json!({})),
            )?;
            Ok(())
        })
        .unwrap();
        assert_eq!(mode(&home), 0o700, "home created by the open");
        assert_eq!(mode(&db_path), 0o600, "database file");
        let side = database_files(&db_path);
        assert!(side[1].exists() && side[2].exists(), "WAL mode keeps -wal and -shm while open");
        assert_eq!(mode(&side[1]), 0o600, "-wal");
        assert_eq!(mode(&side[2]), 0o600, "-shm");
        drop(db);
    }
}
