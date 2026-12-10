//! Unix-domain socket peers: who is on the other end, which directories a hub
//! socket may live in, and what a listener accepts (docs/executor.md, slice
//! S1, section 7.1).
//!
//! [`peer_cred`] reads the kernel's record of the connected peer (never
//! anything the peer says about itself), [`check_socket_root`] and
//! [`check_listener_dir`] refuse a socket directory other users can write or
//! reach, and [`check_policy`] applies one
//! listener's accept policy to a record. [`Guarded`] is the listener: it
//! re-checks its directory and the peer on every accept, and closes a refused
//! connection before any HTTP reaches the router. The one accept-policy
//! implementation is [`Policy`]; there is no second, older one.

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

/// This process's uid, the value [`check_listener_dir`], [`check_socket_root`] and the
/// listeners' policies are usually called with.
pub fn own_uid() -> u32 {
    // SAFETY: `getuid` reads a process-wide value and cannot fail.
    unsafe { libc::getuid() }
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
    ///
    /// Not `hub.sock`: the egress-channel guard scans `hub.*` literals as event
    /// channels, and a socket file is not one.
    pub fn socket_file(self) -> &'static str {
        match self {
            Self::Node => "node.sock",
            Self::Runs => "runs.sock",
            Self::Mcp => "mcp.sock",
            Self::Operator => "op.sock",
            Self::Client => "client.sock",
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

/// The passwd entry's name and primary gid for `uid`.
///
/// The buffer grows on `ERANGE` instead of turning a long entry into
/// "no such user", which would refuse a valid uid.
fn passwd_of(uid: u32) -> io::Result<(std::ffi::CString, u32)> {
    use std::ffi::CStr;

    let mut buf = vec![0u8; 1024];
    loop {
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `pwd` and `buf` are valid for the sizes passed; `found`
        // points into `pwd`.
        let rc = unsafe {
            libc::getpwuid_r(uid, &raw mut pwd, buf.as_mut_ptr().cast(), buf.len(), &raw mut found)
        };
        if rc == libc::ERANGE {
            if buf.len() >= 1 << 20 {
                return Err(io::Error::other(format!("passwd entry for uid {uid} is larger than 1 MiB")));
            }
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || found.is_null() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("no local user for uid {uid}")));
        }
        // SAFETY: `pw_name` is a NUL-terminated string inside `buf`.
        let name = unsafe { CStr::from_ptr(pwd.pw_name) }.to_owned();
        return Ok((name, pwd.pw_gid as u32));
    }
}

/// One `getgrouplist` call. Apple's signature takes `c_int` and `*mut c_int`
/// for the base gid and the group array; Linux takes `gid_t` and `*mut gid_t`.
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn getgrouplist_once(name: &std::ffi::CStr, primary: u32, want: &mut libc::c_int) -> (libc::c_int, Vec<u32>) {
    let mut gids = vec![0 as libc::gid_t; (*want).max(1) as usize];
    let mut n = *want;
    // SAFETY: `gids` has `n` entries; `getgrouplist` writes at most that many
    // and sets `n` to the needed count on -1.
    let rc = unsafe { libc::getgrouplist(name.as_ptr(), primary, gids.as_mut_ptr(), &raw mut n) };
    *want = n;
    if rc >= 0 {
        gids.truncate(n.max(0) as usize);
    }
    (rc, gids)
}

/// One `getgrouplist` call. Apple's signature takes `c_int` and `*mut c_int`
/// for the base gid and the group array; Linux takes `gid_t` and `*mut gid_t`.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn getgrouplist_once(name: &std::ffi::CStr, primary: u32, want: &mut libc::c_int) -> (libc::c_int, Vec<u32>) {
    let mut gids = vec![0 as libc::c_int; (*want).max(1) as usize];
    let mut n = *want;
    // A local gid fits in `c_int` (gids above 2^31 are not allocated in
    // practice); the base gid is the passwd entry's primary group.
    let base = primary as libc::c_int;
    // SAFETY: `gids` has `n` entries; `getgrouplist` writes at most that many
    // and sets `n` to the needed count on -1.
    let rc = unsafe { libc::getgrouplist(name.as_ptr(), base, gids.as_mut_ptr(), &raw mut n) };
    // Apple sets `*ngroups` to the number of groups stored (not, as Linux
    // does on -1, to the number needed), so cut the buffer to it on success:
    // the rest is zero-filled and gid 0 must never read as a member of the
    // peer (Policy::Group(0) would then admit everyone).
    *want = n;
    if rc >= 0 {
        gids.truncate(n.max(0) as usize);
    }
    (rc, gids.into_iter().map(|g| g as u32).collect())
}

/// The supplementary group ids of `uid`, including the primary group.
///
/// A peer's `gid` from the socket record is only its primary group, so group
/// membership is resolved through the system's user and group database. A uid
/// with no passwd entry has no groups, and the caller refuses it.
pub fn groups_of(uid: u32) -> io::Result<Vec<u32>> {
    let (name, primary) = passwd_of(uid)?;
    let mut ngroups: libc::c_int = 16;
    loop {
        let mut want = ngroups;
        let (rc, gids) = getgrouplist_once(&name, primary, &mut want);
        if rc >= 0 {
            return Ok(gids);
        }
        // Linux names the size needed on -1; Apple leaves the stored count,
        // which equals the buffer size on overflow. Double when the call did
        // not name a larger size, with a cap so a broken NSS cannot loop us.
        let next = if want > ngroups { want } else { ngroups.saturating_mul(2) };
        if next > 65_536 {
            return Err(io::Error::other(format!(
                "getgrouplist cannot list uid {uid}'s groups in 65536 entries"
            )));
        }
        ngroups = next;
    }
}

/// The primary gid of `uid` (its passwd entry's `pw_gid`).
///
/// A listener directory shared with a peer that is another uid must be
/// group-reachable by that uid's *primary* group, which is the one the peer
/// presents at `connect` time when it sets no supplementary groups.
pub fn primary_gid_of(uid: u32) -> io::Result<u32> {
    passwd_of(uid).map(|(_, gid)| gid)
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

    // `symlink_metadata`: a symlinked listener directory is refused, not
    // followed to a directory that passes the checks.
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: not a directory (a symlink is refused, not followed)", dir.display()),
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
    // Group-write lets a group member unlink the socket and bind their own,
    // collecting the credentials peers send to it; setuid on a directory has
    // no meaning the hub should accept at all.
    if mode & 0o020 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: mode {mode:04o} is group-writable; a member could replace the socket",
                dir.display()
            ),
        ));
    }
    if mode & 0o4000 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: mode {mode:04o} has the setuid bit; refusing", dir.display()),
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

/// Check the directory the per-listener directories live in.
///
/// It is shared with every listener's groups, so it is traversable (mode
/// `0755`-like) but must not be writable by group or others: a writable root
/// lets a member replace a whole listener directory. Owned by the hub (or
/// root, as `tmpfiles.d` creates it).
pub fn check_socket_root(dir: &Path, owner_uid: u32) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: not a directory (a symlink is refused, not followed)", dir.display()),
        ));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: mode {mode:04o} is writable by group or others; a member could replace a listener directory",
                dir.display()
            ),
        ));
    }
    if meta.uid() != owner_uid && meta.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: owned by uid {}, not the hub's {owner_uid} or root", dir.display(), meta.uid()),
        ));
    }
    if mode & 0o001 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: mode {mode:04o} is not traversable by the listeners' groups (needs 0755)",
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

    // `symlink_metadata`: a symlink is refused rather than followed (a link at
    // the socket path could point at a socket elsewhere that `remove_file`
    // would then unlink).
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{}: is a symlink; refusing to replace it", path.display()),
            ));
        }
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
            let peer = match peer_cred(&stream) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(listener = self.listener.as_str(), error = %e, "peer credentials unavailable; closing");
                    drop(stream);
                    continue;
                }
            };
            // Runtime re-check (R6) and the policy's group lookup block on the
            // filesystem and NSS, so they run off the async task: a slow
            // directory or user database stalls this listener's next accept,
            // never the runtime or the other listeners (the blocking pool is
            // per-call, not one thread).
            let (dir, owner, group, policy) = (self.dir.clone(), self.owner_uid, self.group, self.policy);
            let verdict = tokio::task::spawn_blocking(move || {
                check_listener_dir(&dir, owner, group).map_err(|e| format!("directory: {e}"))?;
                check_policy(policy, peer).map_err(|e| format!("policy: {e}"))
            })
            .await;
            match verdict {
                Ok(Ok(())) => {}
                Ok(Err(refusal)) => {
                    tracing::warn!(
                        listener = self.listener.as_str(),
                        peer_uid = peer.uid,
                        refusal = %refusal,
                        "connection refused before any HTTP"
                    );
                    drop(stream);
                    if refusal.starts_with("directory:") {
                        // A directory that stopped being safe stays unsafe for
                        // every later connection; slow the loop so the log is
                        // not a hot spin.
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                    continue;
                }
                Err(e) => {
                    tracing::error!(
                        listener = self.listener.as_str(),
                        error = %e,
                        "accept check did not complete; closing the connection"
                    );
                    drop(stream);
                    continue;
                }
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
