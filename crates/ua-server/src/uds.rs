//! Unix-domain socket peers: who is on the other end, which directories a hub
//! socket may live in, and what a listener accepts (docs/executor.md, slice
//! S1, section 7.1).
//!
//! Nothing here is wired into a listener yet. [`peer_cred`] reads the kernel's
//! record of the connected peer (never anything the peer says about itself),
//! [`check_dir`] refuses a socket directory other users can reach, and
//! [`check_peer`] applies one listener's accept policy to a record. The
//! per-listener accept loops and the `AuthIdentity` fields that carry these
//! are the next cut of S1; this module is their foundation and is inert until
//! used.

use std::io;
use std::path::Path;

/// The kernel's record of the process on the other end of a Unix socket.
///
/// `uid`/`gid` come from `SO_PEERCRED` on Linux and `getpeereid(3)` on macOS;
/// they are taken at `connect`/`listen` time and cannot be changed by the peer
/// afterwards. `pid` is the Linux `SO_PEERCRED` pid or the macOS
/// `LOCAL_PEERPID`; it is informational and is **not** an authority (a pid can
/// be reused), so nothing may decide access from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

/// What one listener accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accept {
    /// Only a peer running as the hub's own uid (the default for the node,
    /// runs, mcp and client sockets in slice S1).
    OwnerOnly,
    /// Any uid that can open the socket: only for the deliberately shared
    /// operator socket.
    AnyUid,
}

/// The kernel's record of the peer on `stream`.
#[cfg(target_os = "linux")]
pub fn peer_cred(stream: &tokio::net::UnixStream) -> io::Result<PeerCred> {
    use std::os::fd::AsRawFd;

    // SAFETY: `ucred` is plain-old data; `getsockopt` writes one struct whose
    // size is passed in `len`. The descriptor belongs to `stream`.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCred { uid: cred.uid, gid: cred.gid, pid: Some(cred.pid) })
}

/// The kernel's record of the peer on `stream`.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn peer_cred(stream: &tokio::net::UnixStream) -> io::Result<PeerCred> {
    use std::os::fd::AsRawFd;

    // LOCAL_PEERPID is the Darwin socket option that reports the peer's pid;
    // it is not exported by the libc crate on every target, so it is spelled
    // out here (sys/un.h, <sys/socket.h>).
    const LOCAL_PEERPID: libc::c_int = 0x002;

    let fd = stream.as_raw_fd();
    let (mut uid, mut gid) = (0 as libc::uid_t, 0 as libc::gid_t);
    // SAFETY: `getpeereid` writes the two out-parameters it is given.
    let rc = unsafe { libc::getpeereid(fd, &raw mut uid, &raw mut gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: one pid_t is written into `pid`, whose size is passed in `len`;
    // a failure only means the pid is unavailable, not that the peer is
    // unknown.
    let pid_rc =
        unsafe { libc::getsockopt(fd, libc::SOL_LOCAL, LOCAL_PEERPID, (&raw mut pid).cast(), &raw mut len) };
    Ok(PeerCred { uid, gid, pid: (pid_rc == 0 && pid > 0).then_some(pid) })
}

/// Refuse a directory a hub socket may not live in: it must be a directory,
/// owned by `owner_uid`, with no group or other permission bits (`0700`).
///
/// A socket that any other user can reach is one that user can connect to;
/// the accept policy still checks the peer uid, but the directory check is
/// what makes the path itself unreachable, and it is cheap enough to re-run at
/// start and on every re-check (docs/executor.md, R6).
pub fn check_dir(dir: &Path, owner_uid: u32) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: not a directory", dir.display()),
        ));
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: mode {mode:04o} is reachable by group or others; a hub socket directory must be 0700",
                dir.display()
            ),
        ));
    }
    if meta.uid() != owner_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: owned by uid {}, not the hub's uid {owner_uid}", dir.display(), meta.uid()),
        ));
    }
    Ok(())
}

/// Apply one listener's accept policy to a peer's kernel record.
///
/// Returns the refusal a listener logs and closes on; the caller never turns it
/// into a request.
pub fn check_peer(policy: Accept, owner_uid: u32, peer: PeerCred) -> Result<(), String> {
    match policy {
        Accept::AnyUid => Ok(()),
        Accept::OwnerOnly if peer.uid == owner_uid => Ok(()),
        Accept::OwnerOnly => Err(format!(
            "peer uid {} is not the hub's uid {owner_uid}; this listener accepts its owner only",
            peer.uid
        )),
    }
}

/// This process's uid, the value [`check_dir`] and [`check_peer`] are usually
/// called with.
pub fn own_uid() -> u32 {
    // SAFETY: `getuid` reads a process-wide value and cannot fail.
    unsafe { libc::getuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mode_with_any_other_bit_is_refused() {
        let dir = std::env::temp_dir().join(format!("ua-uds-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check_dir(&dir, own_uid()).is_ok());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o701)).unwrap();
        let err = check_dir(&dir, own_uid()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(check_dir(&dir, own_uid()).is_err());
        // The owner check is separate from the mode check.
        assert!(check_dir(&dir, own_uid().wrapping_add(1)).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_file_is_not_a_socket_directory() {
        let path = std::env::temp_dir().join(format!("ua-uds-file-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        assert_eq!(check_dir(&path, own_uid()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn owner_only_refuses_another_uid_and_any_uid_does_not() {
        let me = PeerCred { uid: own_uid(), gid: 0, pid: Some(1) };
        let other = PeerCred { uid: own_uid().wrapping_add(1), gid: 0, pid: Some(2) };
        assert!(check_peer(Accept::OwnerOnly, own_uid(), me).is_ok());
        let refusal = check_peer(Accept::OwnerOnly, own_uid(), other).unwrap_err();
        assert!(refusal.contains("owner only"), "{refusal}");
        assert!(check_peer(Accept::AnyUid, own_uid(), other).is_ok());
    }
}
