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

/// One hub Unix-socket listener (docs/executor.md, section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ListenerName {
    /// The node's control channel: `uan_` credentials from the node uid.
    Node,
    /// A node's per-run traffic: node-kind `uas_` credentials from the node uid.
    Runs,
    /// MCP instance shims; the accept policy needs the peer's cgroup (or pool
    /// uid and nonce on macOS), which this hub cannot read yet.
    Mcp,
    /// People in the operator group; human authority only during bootstrap.
    Operator,
    /// Interactive agent clients with a bearer.
    Client,
}

impl ListenerName {
    /// Every listener a hub can bind, in the order [`bind_all`] uses.
    pub const ALL: [Self; 5] = [Self::Node, Self::Runs, Self::Mcp, Self::Operator, Self::Client];

    /// The name in logs, the socket file name (`node.sock`) and `bound_peer`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Runs => "runs",
            Self::Mcp => "mcp",
            Self::Operator => "operator",
            Self::Client => "client",
        }
    }

    /// The socket file name inside the socket directory.
    pub fn socket_file(self) -> &'static str {
        match self {
            Self::Node => "node.sock",
            Self::Runs => "runs.sock",
            Self::Mcp => "mcp.sock",
            Self::Operator => "op.sock",
            Self::Client => "hub.sock",
        }
    }
}

/// The kernel's record of the peer plus the listener that accepted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdsPeer {
    pub listener: ListenerName,
    pub peer: PeerCred,
}

/// How a request reached the hub. `Tcp` is the only transport today; a Unix
/// socket adds the listener that took the connection and the peer record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Transport {
    #[default]
    Tcp,
    Uds(UdsPeer),
}

/// One listener's accept policy, fixed in code (docs/executor.md, section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Only a peer running as this uid.
    Uid(u32),
    /// A peer whose supplementary groups include this gid.
    Group(u32),
    /// Any uid that can open the socket; the request still needs a credential.
    Any,
    /// The listener is not safe to open yet; every connection is refused with
    /// this reason (fail closed, R6).
    Refuse(&'static str),
}

/// The supplementary group ids of `uid`, including the primary group.
///
/// A peer's `gid` from the socket record is only its primary group, so group
/// membership is resolved through the system's user and group database. A uid
/// with no passwd entry has no groups, and the caller refuses it.
pub fn groups_of(uid: u32) -> io::Result<Vec<u32>> {
    use std::ffi::CStr;

    let mut buf = vec![0u8; 4096];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pwd` and `buf` are valid for the sizes passed; `found` points
    // into `pwd`.
    let rc =
        unsafe { libc::getpwuid_r(uid, &raw mut pwd, buf.as_mut_ptr().cast(), buf.len(), &raw mut found) };
    if rc != 0 || found.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no local user for uid {uid}")));
    }
    // SAFETY: `pw_name` is a NUL-terminated string inside `buf`.
    let name = unsafe { CStr::from_ptr(pwd.pw_name) };
    let mut ngroups: libc::c_int = 16;
    loop {
        let mut gids = vec![0 as libc::gid_t; ngroups.max(1) as usize];
        let mut want = ngroups;
        // SAFETY: `gids` has `want` entries; `getgrouplist` writes at most
        // that many and sets `want` to the needed count on -1.
        let rc = unsafe { libc::getgrouplist(name.as_ptr(), pwd.pw_gid, gids.as_mut_ptr(), &raw mut want) };
        if rc >= 0 {
            gids.truncate(want.max(0) as usize);
            return Ok(gids);
        }
        if want <= ngroups {
            return Err(io::Error::other(format!(
                "getgrouplist refused uid {uid} without naming a larger size"
            )));
        }
        ngroups = want;
    }
}

/// The primary gid of `uid` (its passwd entry's `pw_gid`).
///
/// A listener directory shared with a peer that is another uid must be
/// group-reachable by that uid's *primary* group, which is the one the peer
/// presents at `connect` time when it sets no supplementary groups.
pub fn primary_gid_of(uid: u32) -> io::Result<u32> {
    let mut buf = vec![0u8; 4096];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: as in `groups_of`: `pwd` and `buf` are valid for the sizes
    // passed, and `found` points into `pwd`.
    let rc =
        unsafe { libc::getpwuid_r(uid, &raw mut pwd, buf.as_mut_ptr().cast(), buf.len(), &raw mut found) };
    if rc != 0 || found.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no local user for uid {uid}")));
    }
    Ok(pwd.pw_gid as u32)
}

/// Apply a listener's accept policy to a peer's kernel record.
pub fn check_policy(policy: Policy, peer: PeerCred) -> Result<(), String> {
    match policy {
        Policy::Any => Ok(()),
        Policy::Uid(uid) if peer.uid == uid => Ok(()),
        Policy::Uid(uid) => {
            Err(format!("peer uid {} is not the uid this listener accepts ({uid})", peer.uid))
        }
        Policy::Group(gid) => match groups_of(peer.uid) {
            Ok(groups) if groups.contains(&gid) => Ok(()),
            Ok(_) => Err(format!(
                "peer uid {} is not in group {gid}; this listener accepts that group only",
                peer.uid
            )),
            Err(e) => Err(format!("cannot resolve peer uid {} to groups ({e}); refusing", peer.uid)),
        },
        Policy::Refuse(why) => Err(format!("{why}; refusing every connection (fail closed)")),
    }
}

/// Refuse a socket directory a listener may not live in: a directory owned by
/// `owner_uid` with no permission bits for other users. When the policy is a
/// group, the directory must be group-reachable, carry the setgid bit, and
/// belong to that group (mode `2750`), so the group can connect without the
/// socket path being world-reachable.
pub fn check_listener_dir(dir: &Path, owner_uid: u32, group: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: not a directory", dir.display()),
        ));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o007 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: mode {mode:04o} is reachable by other users; a hub socket directory must not be",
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
    if let Some(gid) = group {
        if meta.gid() != gid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{}: group is {}, not {gid}", dir.display(), meta.gid()),
            ));
        }
        if mode & 0o2000 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: mode {mode:04o} lacks the setgid bit; a shared socket directory must be 2750",
                    dir.display()
                ),
            ));
        }
        if mode & 0o050 != 0o050 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: mode {mode:04o} gives the group no access; a group listener needs a group-traversable directory (2750)",
                    dir.display()
                ),
            ));
        }
    } else if mode & 0o070 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: mode {mode:04o} is group-reachable, but this listener has no group policy",
                dir.display()
            ),
        ));
    }
    Ok(())
}

/// Bind one listener's socket at `path` with mode `0660`.
///
/// A socket left by a previous run and owned by this uid is removed first; any
/// other existing path is refused rather than overwritten.
pub fn bind_socket(path: &Path) -> io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    if let Ok(meta) = std::fs::metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{}: exists and is not a socket", path.display()),
            ));
        }
        if meta.uid() != own_uid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{}: stale socket owned by uid {}, not this process", path.display(), meta.uid()),
            ));
        }
        std::fs::remove_file(path)?;
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

/// A bound listener plus the policy and directory it re-checks on every
/// connection. Serves the same axum router as the TCP listener; the peer
/// record travels as `ConnectInfo<UdsPeer>`.
pub struct Guarded {
    inner: tokio::net::UnixListener,
    listener: ListenerName,
    policy: Policy,
    dir: std::path::PathBuf,
    owner_uid: u32,
    group: Option<u32>,
}

impl Guarded {
    pub fn new(
        inner: tokio::net::UnixListener,
        listener: ListenerName,
        policy: Policy,
        dir: std::path::PathBuf,
        owner_uid: u32,
        group: Option<u32>,
    ) -> Self {
        Self { inner, listener, policy, dir, owner_uid, group }
    }
}

impl axum::serve::Listener for Guarded {
    type Io = tokio::net::UnixStream;
    type Addr = UdsPeer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let stream = match self.inner.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    tracing::warn!(listener = self.listener.as_str(), error = %e, "unix accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            // Runtime re-check (R6): the directory can change after start.
            if let Err(e) = check_listener_dir(&self.dir, self.owner_uid, self.group) {
                tracing::error!(listener = self.listener.as_str(), error = %e, "socket directory refused on re-check; closing the connection and every later one");
                drop(stream);
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
            let peer = match peer_cred(&stream) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(listener = self.listener.as_str(), error = %e, "peer credentials unavailable; closing");
                    drop(stream);
                    continue;
                }
            };
            if let Err(refusal) = check_policy(self.policy, peer) {
                tracing::warn!(
                    listener = self.listener.as_str(),
                    peer_uid = peer.uid,
                    refusal = %refusal,
                    "connection refused by the listener's accept policy"
                );
                drop(stream);
                continue;
            }
            return (stream, UdsPeer { listener: self.listener, peer });
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()?;
        Ok(UdsPeer {
            listener: self.listener,
            // The listener's own credentials are not readable this way; the
            // value is only used for logging by `axum::serve`.
            peer: PeerCred { uid: self.owner_uid, gid: 0, pid: None },
        })
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, Guarded>> for UdsPeer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, Guarded>) -> Self {
        *stream.remote_addr()
    }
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
