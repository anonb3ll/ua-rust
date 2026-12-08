//! Where `ua serve` listens: the configured `bind` plus the other loopback
//! family on the same port, or exactly the sockets a service manager handed
//! over (systemd socket activation, launchd `Sockets`).
//!
//! Why the other family: `allowed_hosts` admits `localhost`, and `localhost`
//! resolves to `::1` first on many hosts. A hub that holds only
//! `127.0.0.1:8765` leaves `[::1]:8765` free for any local user to bind. A
//! browser opening `http://localhost:8765` then talks to that process and
//! hands it the session cookie (cookies are scoped by host name, not by port
//! or address) and the CSRF token, and an MCP client or node configured with
//! `localhost` hands it its bearer. So a loopback `bind` makes `ua serve` hold
//! both `127.0.0.1` and `[::1]` on its port, and refuse to start when the
//! other one is already taken. A host without the other family (no IPv6
//! stack) is served on the configured address alone: nobody can bind an
//! address the host does not have.
//!
//! Binding at start-up still leaves the port free while the hub is stopped or
//! restarting. Socket activation closes that window: the service manager
//! binds the port once and keeps it across restarts
//! (`deploy/systemd/ua-hub.socket`, the `Sockets` entry of the launchd
//! template; docs/operations.md).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::bail;

/// The other loopback addresses `ua serve` holds beside `bind` on the same
/// port: for a loopback `bind` (`127.0.0.0/8`, `::1`, or `::ffff:127.x.y.z`),
/// whichever of `127.0.0.1` and `::1` it is not. Empty for any other `bind`.
pub fn loopback_companions(bind: SocketAddr) -> Vec<SocketAddr> {
    let ip = bind.ip().to_canonical();
    if !ua_ingress::addr::is_loopback(ip) {
        return Vec::new();
    }
    [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)]
        .into_iter()
        .filter(|c| *c != ip)
        .map(|c| SocketAddr::new(c, bind.port()))
        .collect()
}

/// Whether something listens on the loopback address `addr`: a connect that
/// sends nothing ([`ua_ingress::probe::loopback_listener`]; any other address
/// is refused with `InvalidInput`).
pub fn probe_loopback(addr: SocketAddr, timeout: std::time::Duration) -> io::Result<()> {
    ua_ingress::probe::loopback_listener(addr, timeout)
}

/// Why binding (or reaching) an address failed, as far as holding the port
/// is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindFailure {
    /// The host does not have this address or family (no IPv6 stack, or
    /// `::1` disabled): nobody else can bind it either.
    Unavailable,
    /// Another socket already holds it.
    InUse,
    /// Anything else (permissions, resource limits).
    Other,
}

/// Classify a bind error ([`BindFailure`]).
pub fn classify_bind_error(e: &io::Error) -> BindFailure {
    match e.kind() {
        io::ErrorKind::AddrInUse => return BindFailure::InUse,
        io::ErrorKind::AddrNotAvailable => return BindFailure::Unavailable,
        _ => {}
    }
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EADDRNOTAVAIL)) {
        return BindFailure::Unavailable;
    }
    BindFailure::Other
}

/// One listening TCP socket, set up as `tokio::net::TcpListener::bind` does
/// it (close-on-exec, `SO_REUSEADDR` on Unix so a restart can rebind over
/// connections in `TIME_WAIT`, which never lets a second socket listen on
/// the same address, backlog 1024), non-blocking. `v6_only` sets
/// `IPV6_V6ONLY`.
fn bind_one(addr: SocketAddr, v6_only: bool) -> io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    if v6_only {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// How often a `bind` with port 0 (tests) picks a new port when the
/// companion address happens to be taken on the one the system chose.
const EPHEMERAL_ATTEMPTS: usize = 8;

/// Bind `bind` and, when it is loopback and `all_loopback` is on, the other
/// loopback family on the same port ([`loopback_companions`]; with port 0,
/// the port the system chose). The configured address comes first.
///
/// A companion the host does not have is skipped with a warning. One that is
/// in use refuses the start: whatever holds it would receive the browser
/// traffic for `localhost` and the credentials that come with it.
pub fn bind_hub(bind: SocketAddr, all_loopback: bool) -> anyhow::Result<Vec<std::net::TcpListener>> {
    let companions = if all_loopback { loopback_companions(bind) } else { Vec::new() };
    if !all_loopback && let Some(other) = loopback_companions(bind).first() {
        tracing::warn!(
            %bind,
            "bind_all_loopback = false: serving {bind} only; any local user can bind {other} and receive the \
             browser traffic for localhost"
        );
    }
    let mut attempt = 0;
    'attempt: loop {
        attempt += 1;
        let primary = bind_one(bind, false).map_err(|e| anyhow::anyhow!("could not bind {bind}: {e}"))?;
        let port = primary.local_addr()?.port();
        let mut listeners = vec![primary];
        for companion in &companions {
            let addr = SocketAddr::new(companion.ip(), port);
            let err = match bind_one(addr, addr.is_ipv6()) {
                Ok(l) => {
                    listeners.push(l);
                    continue;
                }
                Err(e) => e,
            };
            match classify_bind_error(&err) {
                BindFailure::Unavailable => tracing::warn!(
                    %addr,
                    error = %err,
                    "this host has no {addr} to hold beside {bind}; serving without it"
                ),
                BindFailure::InUse if bind.port() == 0 && attempt < EPHEMERAL_ATTEMPTS => continue 'attempt,
                BindFailure::InUse => bail!("{}", squat_message(bind, addr)),
                BindFailure::Other => bail!(
                    "could not bind {addr}, the other loopback address of {bind}: {err}. ua serve holds both \
                     loopback families of its port (bind_all_loopback, docs/operations.md)"
                ),
            }
        }
        return Ok(listeners);
    }
}

/// The refusal when `taken`, a companion of `bind`, is already held.
pub fn squat_message(bind: SocketAddr, taken: SocketAddr) -> String {
    let port = taken.port();
    format!(
        "refusing to start: {taken} is already in use by another process. ua serve binds {bind} and must hold \
         {taken} too: a browser opening http://localhost:{port} may connect to {taken} and hand that process the \
         session cookie and CSRF token, and an MCP client or node configured with localhost its bearer token. \
         Find the process (`ss -ltnp 'sport = :{port}'`, or `lsof -nP -iTCP:{port} -sTCP:LISTEN`), stop it, and \
         start the hub again. Setting bind_all_loopback = false serves {bind} alone and leaves {taken} to \
         whoever binds it (not recommended; ua doctor warns)"
    )
}

/// Listening sockets a service manager handed to this process.
#[derive(Debug, Default)]
pub enum Inherited {
    /// None were passed: `ua serve` binds `bind` itself ([`bind_hub`]).
    #[default]
    None,
    /// Serve exactly these and bind nothing. Each carries the name the
    /// manager gave it (`LISTEN_FDNAMES`, the launchd `Sockets` key).
    Sockets { manager: &'static str, listeners: Vec<(std::net::TcpListener, Option<String>)> },
    /// Sockets were passed but cannot be served: `ua serve` refuses to start.
    Invalid { manager: &'static str, reason: String },
}

/// The systemd socket-activation variables (`sd_listen_fds(3)`).
pub const LISTEN_PID: &str = "LISTEN_PID";
pub const LISTEN_FDS: &str = "LISTEN_FDS";
pub const LISTEN_FDNAMES: &str = "LISTEN_FDNAMES";
/// The first descriptor systemd passes (`SD_LISTEN_FDS_START`).
pub const LISTEN_FDS_START: i32 = 3;
/// More passed descriptors than this is refused as malformed.
const LISTEN_FDS_MAX: usize = 64;

impl Inherited {
    /// Take the sockets a service manager passed: systemd's
    /// `LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES` (descriptors from 3, only
    /// when `LISTEN_PID` is this process), else, on macOS, launchd's
    /// `Listeners` socket entry (`launch_activate_socket`). The systemd
    /// variables are removed from the environment either way, so no child
    /// process inherits them, and every taken descriptor is made
    /// close-on-exec.
    ///
    /// Call it once, first thing in `main`, before any other thread is
    /// started: it changes the process environment.
    pub fn take() -> Self {
        #[cfg(unix)]
        {
            let found = take_systemd(&mut ProcessEnv, std::process::id(), LISTEN_FDS_START);
            #[cfg(target_os = "macos")]
            if matches!(found, Inherited::None) {
                return launchd::take("Listeners");
            }
            found
        }
        #[cfg(not(unix))]
        Inherited::None
    }

    /// Whether a service manager passed any sockets.
    pub fn is_none(&self) -> bool {
        matches!(self, Inherited::None)
    }
}

/// The variables [`take_systemd`] reads and removes: the process
/// environment, or a map in tests.
pub trait ListenEnv {
    fn get(&self, key: &str) -> Option<String>;
    fn remove(&mut self, key: &str);
}

#[cfg(unix)]
struct ProcessEnv;

#[cfg(unix)]
impl ListenEnv for ProcessEnv {
    fn get(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn remove(&mut self, key: &str) {
        // SAFETY: `Inherited::take`, the only user, runs before any other
        // thread exists (`ua` calls it first in `main`, before building the
        // runtime), so nothing reads the environment concurrently.
        unsafe { std::env::remove_var(key) }
    }
}

/// What the systemd variables say: `Ok(None)` when they are absent or meant
/// for another process (`LISTEN_PID` is not `my_pid`), else one entry per
/// passed descriptor with its `LISTEN_FDNAMES` name, if any. Malformed
/// values are an error, as in `sd_listen_fds_with_names`.
pub fn parse_listen_env(
    pid: Option<&str>,
    fds: Option<&str>,
    names: Option<&str>,
    my_pid: u32,
) -> Result<Option<Vec<Option<String>>>, String> {
    let (Some(pid), Some(fds)) = (pid, fds) else {
        return Ok(None);
    };
    let pid: u32 = pid.trim().parse().map_err(|_| format!("{LISTEN_PID}={pid:?} is not a process id"))?;
    if pid != my_pid {
        return Ok(None);
    }
    let n: usize = fds.trim().parse().map_err(|_| format!("{LISTEN_FDS}={fds:?} is not a count"))?;
    if n == 0 {
        return Ok(None);
    }
    if n > LISTEN_FDS_MAX {
        return Err(format!("{LISTEN_FDS}={n}: more than {LISTEN_FDS_MAX} sockets"));
    }
    let names: Vec<Option<String>> = match names {
        None => vec![None; n],
        Some(list) => {
            let split: Vec<Option<String>> =
                list.split(':').map(|s| (!s.is_empty()).then(|| s.to_string())).collect();
            if split.len() != n {
                return Err(format!("{LISTEN_FDNAMES} names {} sockets but {LISTEN_FDS}={n}", split.len()));
            }
            split
        }
    };
    Ok(Some(names))
}

/// Take systemd's sockets: parse the variables ([`parse_listen_env`]),
/// remove them from `env` whatever they said, then adopt descriptors
/// `start_fd..` (3 in production; tests dup their own sockets elsewhere).
#[cfg(unix)]
pub fn take_systemd(env: &mut dyn ListenEnv, my_pid: u32, start_fd: i32) -> Inherited {
    let parsed = parse_listen_env(
        env.get(LISTEN_PID).as_deref(),
        env.get(LISTEN_FDS).as_deref(),
        env.get(LISTEN_FDNAMES).as_deref(),
        my_pid,
    );
    for key in [LISTEN_PID, LISTEN_FDS, LISTEN_FDNAMES] {
        env.remove(key);
    }
    match parsed {
        Ok(None) => Inherited::None,
        Err(reason) => Inherited::Invalid { manager: "systemd", reason },
        Ok(Some(names)) => {
            let fds = (start_fd..).zip(names);
            adopt_all("systemd", fds)
        }
    }
}

/// Adopt every passed descriptor, or none: any one that is not an open TCP
/// listening socket makes the whole set [`Inherited::Invalid`] (the ones
/// already adopted are closed).
#[cfg(unix)]
fn adopt_all(manager: &'static str, fds: impl IntoIterator<Item = (i32, Option<String>)>) -> Inherited {
    let fds: Vec<(i32, Option<String>)> = fds.into_iter().collect();
    // Never wrap a descriptor that is not open: closing it later would close
    // whatever reuses the number.
    for (fd, name) in &fds {
        // SAFETY: F_GETFD only reads the descriptor flags.
        if unsafe { libc::fcntl(*fd, libc::F_GETFD) } == -1 {
            return Inherited::Invalid {
                manager,
                reason: format!("descriptor {fd}{} is not open", name_suffix(name.as_deref())),
            };
        }
    }
    let mut listeners = Vec::with_capacity(fds.len());
    for (fd, name) in fds {
        match adopt(fd) {
            Ok(l) => listeners.push((l, name)),
            Err(why) => {
                return Inherited::Invalid {
                    manager,
                    reason: format!("descriptor {fd}{}: {why}", name_suffix(name.as_deref())),
                };
            }
        }
    }
    Inherited::Sockets { manager, listeners }
}

#[cfg(unix)]
fn name_suffix(name: Option<&str>) -> String {
    name.map(|n| format!(" ({n})")).unwrap_or_default()
}

/// Take ownership of `fd` and check it is a listening TCP socket over IPv4
/// or IPv6, made close-on-exec and non-blocking.
#[cfg(unix)]
fn adopt(fd: i32) -> Result<std::net::TcpListener, String> {
    use std::os::fd::FromRawFd;
    // SAFETY: the caller checked `fd` is open, and the service manager passed
    // it to this process (LISTEN_PID matched, or launchd returned it), so it
    // is ours to own and close; nothing else in the process wraps it.
    let socket = unsafe { socket2::Socket::from_raw_fd(fd) };
    socket.set_cloexec(true).map_err(|e| format!("cannot set close-on-exec: {e}"))?;
    let kind = socket.r#type().map_err(|e| format!("not a socket: {e}"))?;
    let local = socket.local_addr().map_err(|e| format!("cannot read its address: {e}"))?;
    let Some(addr) = local.as_socket() else {
        return Err(if local.is_unix() {
            "a Unix socket; ua serve serves TCP listening sockets only".into()
        } else {
            "not an IPv4 or IPv6 socket; ua serve serves TCP listening sockets only".into()
        });
    };
    if kind != socket2::Type::STREAM {
        return Err(format!(
            "{addr} is not a stream (TCP) socket; ua serve serves TCP listening sockets only"
        ));
    }
    let mut listening: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: SO_ACCEPTCONN writes one c_int into `listening`, whose size is
    // passed in `len`.
    let rc = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ACCEPTCONN, (&raw mut listening).cast(), &raw mut len)
    };
    if rc != 0 {
        return Err(format!("{addr}: cannot tell whether it listens: {}", io::Error::last_os_error()));
    }
    if listening == 0 {
        return Err(format!(
            "{addr} is not listening (a connection socket: use Accept=no, the default, in the .socket unit)"
        ));
    }
    socket.set_nonblocking(true).map_err(|e| format!("{addr}: cannot make it non-blocking: {e}"))?;
    Ok(socket.into())
}

#[cfg(target_os = "macos")]
mod launchd {
    use std::ffi::{CString, c_char, c_int};

    use super::{Inherited, adopt_all};

    // launch.h (libSystem, macOS 10.10 and later).
    unsafe extern "C" {
        fn launch_activate_socket(name: *const c_char, fds: *mut *mut c_int, cnt: *mut libc::size_t)
        -> c_int;
    }

    /// The descriptors of the job's `Sockets` entry `name`, when launchd
    /// runs this process with one.
    pub(super) fn take(name: &str) -> Inherited {
        let Ok(c_name) = CString::new(name) else {
            return Inherited::None;
        };
        let mut fds: *mut c_int = std::ptr::null_mut();
        let mut cnt: libc::size_t = 0;
        // SAFETY: `c_name` is a NUL-terminated string that outlives the call;
        // `fds` and `cnt` are valid out-pointers.
        let rc = unsafe { launch_activate_socket(c_name.as_ptr(), &raw mut fds, &raw mut cnt) };
        match rc {
            0 => {}
            // Not a launchd job, or no such entry in its Sockets: bind as usual.
            libc::ESRCH | libc::ENOENT => return Inherited::None,
            e => {
                return Inherited::Invalid {
                    manager: "launchd",
                    reason: format!(
                        "launch_activate_socket({name:?}): {}",
                        std::io::Error::from_raw_os_error(e)
                    ),
                };
            }
        }
        let raw: Vec<c_int> = if fds.is_null() || cnt == 0 {
            Vec::new()
        } else {
            // SAFETY: on success launchd returns `cnt` descriptors in a
            // malloc'd array the caller owns.
            unsafe { std::slice::from_raw_parts(fds, cnt) }.to_vec()
        };
        if !fds.is_null() {
            // SAFETY: the array was allocated by launchd with malloc and is
            // freed exactly once.
            unsafe { libc::free(fds.cast()) };
        }
        if raw.is_empty() {
            return Inherited::None;
        }
        adopt_all("launchd", raw.into_iter().map(|fd| (fd, Some(name.to_string()))))
    }
}

/// Whether this host has `ip` at all, decided as [`bind_hub`] decides it:
/// a bind of `ip` on an ephemeral port that fails with `EADDRNOTAVAIL` or
/// `EAFNOSUPPORT` ([`BindFailure::Unavailable`]) means it does not. Any
/// other failure counts as available (fail closed: the caller refuses).
pub fn family_available(ip: IpAddr) -> bool {
    match bind_one(SocketAddr::new(ip, 0), ip.is_ipv6()) {
        Ok(_) => true,
        Err(e) => classify_bind_error(&e) != BindFailure::Unavailable,
    }
}

/// What a socket-activated set leaves open ([`activation_gaps`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ActivationGaps {
    /// Each refuses the start: a loopback listener passed without its other
    /// family, which this host has, so any local user could bind it.
    pub refusals: Vec<String>,
    /// Logged: the other family missing on a host that does not have it, or
    /// the configured `bind` not among the passed sockets.
    pub warnings: Vec<String>,
}

/// Check a socket-activated set as [`bind_hub`] checks its own binds: with
/// `all_loopback`, a loopback listener whose other family on the same port
/// is not passed refuses the start, unless `available` says the host lacks
/// that family (then a warning). The configured `bind` missing from the set
/// is a warning (`public_url` defaults to `http://<bind>`).
pub fn activation_gaps(
    bind: SocketAddr,
    all_loopback: bool,
    addrs: &[SocketAddr],
    available: &dyn Fn(IpAddr) -> bool,
) -> ActivationGaps {
    let mut gaps = ActivationGaps::default();
    if !addrs.contains(&bind) {
        gaps.warnings.push(format!(
            "the configured bind {bind} is not among the passed sockets; public_url defaults to http://{bind}, so \
             set bind (or public_url) to an address the socket unit listens on"
        ));
    }
    if all_loopback {
        for addr in addrs {
            for c in loopback_companions(*addr) {
                if passed(addrs, c) {
                    continue;
                }
                if available(c.ip()) {
                    gaps.refusals.push(format!(
                        "refusing to start: the service manager passed {addr} without {c}, so any local user can \
                         bind {c} and receive the browser traffic for localhost:{port} (the session cookie, the \
                         CSRF token, a client's bearer). Add ListenStream={} to ua-hub.socket (or the other \
                         address to the launchd Sockets entry), or set bind_all_loopback = false to accept it \
                         (not recommended)",
                        listen_stream(c),
                        port = c.port()
                    ));
                } else {
                    gaps.warnings.push(format!("this host has no {c}; serving {addr} without it"));
                }
            }
        }
    }
    for list in [&mut gaps.refusals, &mut gaps.warnings] {
        list.sort();
        list.dedup();
    }
    gaps
}

fn passed(addrs: &[SocketAddr], want: SocketAddr) -> bool {
    addrs.iter().any(|a| a.ip().to_canonical() == want.ip() && a.port() == want.port())
}

/// Whether a socket-activated set holds `bind`'s port on every loopback
/// family the host has: `127.0.0.1` and `[::1]` on that port are both
/// passed, or one is missing only because `available` says the host lacks
/// it. A wildcard listener does not count. Reported as `port_held` in the
/// node registration's `hub_features`.
pub fn port_held(bind: SocketAddr, addrs: &[SocketAddr], available: &dyn Fn(IpAddr) -> bool) -> bool {
    let port = bind.port();
    let families = [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];
    let held: Vec<bool> = families.iter().map(|ip| passed(addrs, SocketAddr::new(*ip, port))).collect();
    held.iter().any(|h| *h) && families.iter().zip(&held).all(|(ip, h)| *h || !available(*ip))
}

fn listen_stream(a: SocketAddr) -> String {
    match a {
        SocketAddr::V4(v4) => v4.to_string(),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

/// The listeners `ua serve` serves ([`acquire`]).
#[derive(Debug)]
pub struct Acquired {
    pub listeners: Vec<std::net::TcpListener>,
    /// A service manager holds the port on every loopback family the host
    /// has ([`port_held`]), so it stays held while the hub restarts. Always
    /// `false` when `ua serve` bound the port itself.
    pub port_held: bool,
}

/// The listeners `ua serve` serves: the passed ones when a service manager
/// handed some over (never binding `bind` then; a set that leaves a loopback
/// family open is refused, [`activation_gaps`]), else [`bind_hub`].
pub fn acquire(bind: SocketAddr, all_loopback: bool, inherited: Inherited) -> anyhow::Result<Acquired> {
    match inherited {
        Inherited::None => Ok(Acquired { listeners: bind_hub(bind, all_loopback)?, port_held: false }),
        Inherited::Invalid { manager, reason } => bail!(
            "{manager} passed listening sockets this hub cannot serve: {reason}. ua serve serves TCP listening \
             sockets only (ListenStream=<address>:<port> with Accept=no; docs/operations.md)"
        ),
        Inherited::Sockets { manager, listeners } => {
            let mut addrs = Vec::with_capacity(listeners.len());
            let mut out = Vec::with_capacity(listeners.len());
            for (l, name) in listeners {
                let addr = l.local_addr()?;
                tracing::info!(%addr, name = name.as_deref().unwrap_or(""), manager, "serving a passed socket");
                addrs.push(addr);
                out.push(l);
            }
            let gaps = activation_gaps(bind, all_loopback, &addrs, &family_available);
            if !gaps.refusals.is_empty() {
                bail!("{}", gaps.refusals.join("; "));
            }
            for gap in gaps.warnings {
                tracing::warn!(manager, "{gap}");
            }
            Ok(Acquired { listeners: out, port_held: port_held(bind, &addrs, &family_available) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Whether this host can bind `[::1]` at all (CI runners without IPv6).
    fn has_ipv6_loopback() -> bool {
        bind_one(sa("[::1]:0"), true).is_ok()
    }

    #[test]
    fn companions_cover_the_other_loopback_family_only() {
        assert_eq!(loopback_companions(sa("127.0.0.1:8765")), vec![sa("[::1]:8765")]);
        assert_eq!(loopback_companions(sa("[::1]:8765")), vec![sa("127.0.0.1:8765")]);
        // Elsewhere in 127/8: both well-known loopback addresses.
        assert_eq!(loopback_companions(sa("127.0.0.2:9")), vec![sa("127.0.0.1:9"), sa("[::1]:9")]);
        // A v4-mapped loopback bind already claims 127.0.0.1.
        assert_eq!(loopback_companions(sa("[::ffff:127.0.0.1]:8765")), vec![sa("[::1]:8765")]);
        // Non-loopback binds are unchanged: nothing is added.
        for other in ["0.0.0.0:8765", "[::]:8765", "192.0.2.10:8765", "[2001:db8::1]:8765"] {
            assert!(loopback_companions(sa(other)).is_empty(), "{other}");
        }
    }

    #[test]
    fn bind_errors_classify() {
        let e = |k| io::Error::from(k);
        assert_eq!(classify_bind_error(&e(io::ErrorKind::AddrInUse)), BindFailure::InUse);
        assert_eq!(classify_bind_error(&e(io::ErrorKind::AddrNotAvailable)), BindFailure::Unavailable);
        assert_eq!(classify_bind_error(&e(io::ErrorKind::PermissionDenied)), BindFailure::Other);
        #[cfg(unix)]
        {
            let os = io::Error::from_raw_os_error;
            assert_eq!(classify_bind_error(&os(libc::EAFNOSUPPORT)), BindFailure::Unavailable);
            assert_eq!(classify_bind_error(&os(libc::EADDRNOTAVAIL)), BindFailure::Unavailable);
            assert_eq!(classify_bind_error(&os(libc::EADDRINUSE)), BindFailure::InUse);
        }
    }

    #[test]
    fn a_loopback_bind_holds_both_families_on_one_port() {
        let listeners = bind_hub(sa("127.0.0.1:0"), true).unwrap();
        let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        assert_eq!(addrs[0].ip(), IpAddr::V4(Ipv4Addr::LOCALHOST), "the configured address comes first");
        if has_ipv6_loopback() {
            assert_eq!(addrs.len(), 2, "{addrs:?}");
            assert_eq!(addrs[1], SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addrs[0].port()));
            // The companion is v6-only and really listening.
            let s = socket2::SockRef::from(&listeners[1]);
            assert!(s.only_v6().unwrap());
            std::net::TcpStream::connect(addrs[1]).expect("the [::1] listener accepts");
        } else {
            assert_eq!(addrs.len(), 1, "no IPv6 here: the configured address alone, {addrs:?}");
        }
        std::net::TcpStream::connect(addrs[0]).expect("the 127.0.0.1 listener accepts");
    }

    #[test]
    fn opting_out_binds_the_configured_address_alone() {
        let listeners = bind_hub(sa("127.0.0.1:0"), false).unwrap();
        assert_eq!(listeners.len(), 1);
    }

    #[test]
    fn a_squatted_companion_refuses_the_start_and_names_it() {
        if !has_ipv6_loopback() {
            eprintln!("skipped: no IPv6 loopback on this host");
            return;
        }
        // Find a port whose [::1] side we hold and whose 127.0.0.1 side is free.
        for _ in 0..20 {
            let squatter = bind_one(sa("[::1]:0"), true).unwrap();
            let taken = squatter.local_addr().unwrap();
            let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), taken.port());
            match bind_hub(bind, true) {
                Err(e) => {
                    let msg = e.to_string();
                    if msg.starts_with("could not bind 127.0.0.1") {
                        continue; // that port's IPv4 side is busy here; try another
                    }
                    assert!(msg.contains("refusing to start"), "{msg}");
                    assert!(msg.contains(&taken.to_string()), "names the squatted address: {msg}");
                    // The configured address was released again: nothing half-started.
                    drop(bind_one(bind, false).expect("127.0.0.1 side free after the refusal"));
                    // With the opt-out the same bind starts.
                    assert_eq!(bind_hub(bind, false).unwrap().len(), 1);
                    return;
                }
                Ok(l) => panic!("bound {:?} although {taken} is held", l),
            }
        }
        panic!("no free port pair found");
    }

    #[test]
    fn listen_env_parses_like_sd_listen_fds() {
        let me = 4242;
        // Absent, or for another process: nothing.
        assert_eq!(parse_listen_env(None, Some("2"), None, me), Ok(None));
        assert_eq!(parse_listen_env(Some("4242"), None, None, me), Ok(None));
        assert_eq!(parse_listen_env(Some("1"), Some("2"), None, me), Ok(None), "pid mismatch is ignored");
        assert_eq!(parse_listen_env(Some("4242"), Some("0"), None, me), Ok(None));
        // Counts and names.
        assert_eq!(parse_listen_env(Some("4242"), Some("2"), None, me), Ok(Some(vec![None, None])));
        assert_eq!(
            parse_listen_env(Some("4242"), Some("2"), Some("ua-hub.socket:"), me),
            Ok(Some(vec![Some("ua-hub.socket".into()), None]))
        );
        // Malformed: refused.
        assert!(parse_listen_env(Some("x"), Some("1"), None, me).is_err());
        assert!(parse_listen_env(Some("4242"), Some("-1"), None, me).is_err());
        assert!(parse_listen_env(Some("4242"), Some("65"), None, me).is_err());
        assert!(parse_listen_env(Some("4242"), Some("2"), Some("one"), me).is_err());
    }

    #[test]
    fn a_passed_set_missing_a_loopback_family_refuses_unless_the_host_lacks_it() {
        let has_both = |_: IpAddr| true;
        let no_v6 = |ip: IpAddr| ip.is_ipv4();
        let both = [sa("127.0.0.1:8765"), sa("[::1]:8765")];
        assert_eq!(activation_gaps(sa("127.0.0.1:8765"), true, &both, &has_both), ActivationGaps::default());
        // Only 127.0.0.1 passed on a host with IPv6: refused, naming the open address.
        let v4 = [sa("127.0.0.1:8765")];
        let gaps = activation_gaps(sa("127.0.0.1:8765"), true, &v4, &has_both);
        assert_eq!(gaps.refusals.len(), 1, "{gaps:?}");
        assert!(gaps.refusals[0].contains("refusing to start"), "{gaps:?}");
        assert!(gaps.refusals[0].contains("without [::1]:8765"), "{gaps:?}");
        assert!(gaps.refusals[0].contains("ListenStream=[::1]:8765"), "{gaps:?}");
        // The same set on a host without IPv6: a warning, as for a self-bind.
        let gaps = activation_gaps(sa("127.0.0.1:8765"), true, &v4, &no_v6);
        assert!(gaps.refusals.is_empty(), "{gaps:?}");
        assert!(gaps.warnings.iter().any(|w| w.contains("no [::1]:8765")), "{gaps:?}");
        // The opt-out accepts it.
        assert_eq!(activation_gaps(sa("127.0.0.1:8765"), false, &v4, &has_both), ActivationGaps::default());
        // A bind outside the set only warns.
        let gaps = activation_gaps(sa("127.0.0.1:9000"), true, &both, &has_both);
        assert!(gaps.refusals.is_empty());
        assert!(gaps.warnings.iter().any(|g| g.contains("127.0.0.1:9000")), "{gaps:?}");
    }

    #[test]
    fn the_port_is_held_only_when_every_family_the_host_has_is_passed() {
        let has_both = |_: IpAddr| true;
        let no_v6 = |ip: IpAddr| ip.is_ipv4();
        let bind = sa("127.0.0.1:8765");
        assert!(port_held(bind, &[sa("127.0.0.1:8765"), sa("[::1]:8765")], &has_both));
        assert!(!port_held(bind, &[sa("127.0.0.1:8765")], &has_both));
        assert!(port_held(bind, &[sa("127.0.0.1:8765")], &no_v6));
        assert!(!port_held(bind, &[sa("127.0.0.1:9000"), sa("[::1]:9000")], &has_both), "another port");
        assert!(
            !port_held(bind, &[sa("0.0.0.0:8765"), sa("[::]:8765")], &has_both),
            "wildcards do not count"
        );
        assert!(!port_held(bind, &[], &no_v6));
    }

    #[test]
    fn this_host_reports_its_ipv4_loopback_available() {
        assert!(family_available(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(family_available(IpAddr::V6(Ipv6Addr::LOCALHOST)), has_ipv6_loopback());
    }

    #[cfg(unix)]
    mod activation {
        use std::collections::HashMap;
        use std::os::fd::AsRawFd;

        use super::super::*;

        #[derive(Default)]
        struct MapEnv(HashMap<String, String>);

        impl ListenEnv for MapEnv {
            fn get(&self, key: &str) -> Option<String> {
                self.0.get(key).cloned()
            }
            fn remove(&mut self, key: &str) {
                self.0.remove(key);
            }
        }

        fn env(pid: u32, n: usize, names: Option<&str>) -> MapEnv {
            let mut m = MapEnv::default();
            m.0.insert(LISTEN_PID.into(), pid.to_string());
            m.0.insert(LISTEN_FDS.into(), n.to_string());
            if let Some(names) = names {
                m.0.insert(LISTEN_FDNAMES.into(), names.into());
            }
            m
        }

        /// Duplicate `fd` onto `at` (a high number no other test uses), as
        /// systemd lays its descriptors out from 3.
        fn dup_at(fd: i32, at: i32) {
            // SAFETY: plain dup2 of an open descriptor onto an unused number.
            assert_eq!(unsafe { libc::dup2(fd, at) }, at, "{}", io::Error::last_os_error());
        }

        fn is_cloexec(fd: i32) -> bool {
            // SAFETY: F_GETFD only reads flags.
            unsafe { libc::fcntl(fd, libc::F_GETFD) & libc::FD_CLOEXEC != 0 }
        }

        #[test]
        fn passed_tcp_listeners_are_adopted_named_and_the_env_cleared() {
            let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let (base, me) = (700, std::process::id());
            dup_at(a.as_raw_fd(), base);
            dup_at(b.as_raw_fd(), base + 1);
            let mut e = env(me, 2, Some("ua-hub.socket:second"));
            let got = take_systemd(&mut e, me, base);
            assert!(e.0.is_empty(), "every LISTEN_* variable is removed: {:?}", e.0.keys());
            let Inherited::Sockets { manager, listeners } = got else { panic!("{got:?}") };
            assert_eq!(manager, "systemd");
            let addrs: Vec<_> = listeners.iter().map(|(l, _)| l.local_addr().unwrap()).collect();
            assert_eq!(addrs, vec![a.local_addr().unwrap(), b.local_addr().unwrap()]);
            let names: Vec<_> = listeners.iter().map(|(_, n)| n.clone()).collect();
            assert_eq!(names, vec![Some("ua-hub.socket".into()), Some("second".into())]);
            assert!(listeners.iter().all(|(l, _)| is_cloexec(l.as_raw_fd())), "close-on-exec is set");
            // The adopted listeners serve.
            let served =
                acquire(a.local_addr().unwrap(), false, Inherited::Sockets { manager, listeners }).unwrap();
            assert_eq!(served.listeners.len(), 2);
            assert!(!served.port_held, "two IPv4 sockets on different ports do not hold one port");
        }

        #[test]
        fn a_passed_ipv4_socket_alone_refuses_the_start_where_ipv6_exists() {
            let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let bind = a.local_addr().unwrap();
            dup_at(a.as_raw_fd(), 780);
            let me = std::process::id();
            let got = take_systemd(&mut env(me, 1, Some("ua-hub.socket")), me, 780);
            let res = acquire(bind, true, got);
            if super::has_ipv6_loopback() {
                let e = res.unwrap_err().to_string();
                assert!(
                    e.contains("refusing to start") && e.contains(&format!("[::1]:{}", bind.port())),
                    "{e}"
                );
            } else {
                let acq = res.expect("no IPv6 here: a warning, not a refusal");
                assert!(acq.port_held, "every family this host has is passed");
            }
        }

        #[test]
        fn another_process_s_sockets_are_left_alone_and_the_env_still_cleared() {
            let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let base = 720;
            dup_at(a.as_raw_fd(), base);
            let mut e = env(std::process::id().wrapping_add(1), 1, None);
            assert!(take_systemd(&mut e, std::process::id(), base).is_none());
            assert!(e.0.is_empty());
            // The descriptor was not taken: still open, ours to close.
            // SAFETY: F_GETFD only reads flags; close of our own dup.
            unsafe {
                assert_ne!(libc::fcntl(base, libc::F_GETFD), -1, "not closed");
                libc::close(base);
            }
        }

        #[test]
        fn unix_udp_connected_and_closed_descriptors_are_refused() {
            let me = std::process::id();
            // A Unix listening socket.
            let dir = tempfile_dir();
            let unix = std::os::unix::net::UnixListener::bind(dir.join("s")).unwrap();
            dup_at(unix.as_raw_fd(), 740);
            let got = take_systemd(&mut env(me, 1, None), me, 740);
            assert!(
                matches!(&got, Inherited::Invalid { reason, .. } if reason.contains("Unix socket")),
                "{got:?}"
            );
            // A UDP socket.
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            dup_at(udp.as_raw_fd(), 741);
            let got = take_systemd(&mut env(me, 1, None), me, 741);
            assert!(
                matches!(&got, Inherited::Invalid { reason, .. } if reason.contains("stream")),
                "{got:?}"
            );
            // A connected TCP socket (Accept=yes would pass these).
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            dup_at(c.as_raw_fd(), 742);
            let got = take_systemd(&mut env(me, 1, None), me, 742);
            assert!(
                matches!(&got, Inherited::Invalid { reason, .. } if reason.contains("not listening")),
                "{got:?}"
            );
            // A descriptor that is not open.
            let got = take_systemd(&mut env(me, 1, None), me, 760);
            assert!(
                matches!(&got, Inherited::Invalid { reason, .. } if reason.contains("not open")),
                "{got:?}"
            );
            // Refused sets refuse the start.
            let e = acquire("127.0.0.1:0".parse().unwrap(), true, got).unwrap_err().to_string();
            assert!(e.contains("cannot serve"), "{e}");
            let _ = std::fs::remove_dir_all(dir);
        }

        fn tempfile_dir() -> std::path::PathBuf {
            let d = std::env::temp_dir().join(format!("ua-listen-test-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            d
        }
    }
}
