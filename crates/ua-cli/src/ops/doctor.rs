//! `ua doctor`: read-only health, ownership, permission, security, schema, and ledger checks.
//!
//! Never creates a missing database, never runs migrations, and never holds a
//! write lock on the hub database.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use ua_core::Config;

use super::expand_tilde;

const WAL_WARN_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Treat warnings (`warn`) as failures for CI/ops scripts. The standing
    /// `exec_posture` warning (no OS sandbox yet) and the `sandbox_*` rows
    /// (other programs' settings) are not counted.
    #[arg(long)]
    pub strict: bool,
    /// Allow a non-loopback `bind` (for example `0.0.0.0:8765` in Docker) as long
    /// as `enforce_auth` is enabled.
    #[arg(long)]
    pub allow_non_loopback: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub name: String,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub strict: bool,
    pub summary: DoctorSummary,
    pub checks: Vec<CheckResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorSummary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
}

pub(crate) fn check(name: &str, status: Status, detail: impl Into<String>) -> CheckResult {
    CheckResult { name: name.to_string(), status, detail: detail.into() }
}

pub(crate) fn resolved_config_path(cfg: &Config, explicit_config: Option<&Path>) -> PathBuf {
    explicit_config
        .map(expand_tilde)
        .or_else(|| std::env::var_os("UA_CONFIG").map(PathBuf::from).map(|p| expand_tilde(&p)))
        .unwrap_or_else(|| cfg.home.join("config.toml"))
}

fn check_owner(cfg: &Config) -> CheckResult {
    match ua_store::backup::check_dir_owner(&cfg.home) {
        Ok(()) => check("owner", Status::Pass, "effective uid owns UA_HOME (or UA_HOME not created yet)"),
        Err(e) => check("owner", Status::Fail, e.to_string()),
    }
}

fn check_permissions(cfg: &Config, explicit_config: Option<&Path>) -> CheckResult {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !cfg.home.exists() {
            return check(
                "permissions",
                Status::Warn,
                format!("home directory {} does not exist yet (run `ua init`)", cfg.home.display()),
            );
        }
        let mut exposed = Vec::new();
        let db_path = cfg.db_path();
        let config_path = resolved_config_path(cfg, explicit_config);
        let to_check: [(&str, &Path); 3] = [("home", &cfg.home), ("config", &config_path), ("db", &db_path)];
        for (label, path) in to_check {
            if let Ok(meta) = fs::symlink_metadata(path) {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    exposed.push(format!("{label} {} has mode {:03o}", path.display(), mode));
                }
            }
        }
        if exposed.is_empty() {
            check(
                "permissions",
                Status::Pass,
                "home directory, config, and database permissions are owner-only (0700/0600)",
            )
        } else {
            check(
                "permissions",
                Status::Warn,
                format!(
                    "{}; recommend chmod 700 on home and 600 on database/config files",
                    exposed.join("; ")
                ),
            )
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (cfg, explicit_config);
        check("permissions", Status::Pass, "unix mode check not applicable on this platform")
    }
}

fn open_ro(db_path: &Path) -> anyhow::Result<Connection> {
    let abs = ua_store::backup::absolutize(db_path)?;
    let conn = Connection::open_with_flags(
        &abs,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.execute_batch("PRAGMA query_only = ON;")?;
    Ok(conn)
}

fn count_active_tokens_ro(db_path: &Path) -> anyhow::Result<Option<i64>> {
    if !db_path.is_file() {
        return Ok(None);
    }
    let conn = open_ro(db_path)?;
    let exists: bool = conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_tokens'", [], |_| Ok(true))
        .unwrap_or(false);
    if !exists {
        return Ok(None);
    }
    let now = ua_core::time::now();
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM agent_tokens WHERE status = 'active' AND (expires_at IS NULL OR expires_at > ?1)",
        [&now],
        |r| r.get(0),
    )?;
    Ok(Some(count))
}

fn count_orgs_ro(db_path: &Path) -> anyhow::Result<Option<ua_store::org::OrgCounts>> {
    if !db_path.is_file() {
        return Ok(None);
    }
    let conn = open_ro(db_path)?;
    Ok(ua_store::org::org_counts(&conn)?)
}

fn check_auth_lockout(cfg: &Config) -> CheckResult {
    if !cfg.enforce_auth {
        return match count_orgs_ro(&cfg.db_path()) {
            Ok(Some(counts)) if counts.has_non_default() => check(
                "auth_lockout",
                Status::Fail,
                format!(
                    "enforce_auth is false while the store holds {} organizations ({} non-default, \
                     active or suspended): unauthenticated mode is single-organization only and \
                     `ua serve` refuses to start; set enforce_auth = true",
                    counts.total, counts.non_default
                ),
            ),
            Err(e) => check(
                "auth_lockout",
                Status::Fail,
                format!("enforce_auth is false and could not inspect orgs: {e}"),
            ),
            Ok(None) | Ok(Some(_)) => check(
                "auth_lockout",
                Status::Warn,
                "enforce_auth is false; HTTP routes accept unauthenticated requests (single-organization mode only)",
            ),
        };
    }
    let static_count = cfg.static_tokens().len();
    if static_count > 0 {
        return check(
            "auth_lockout",
            Status::Pass,
            format!("enforce_auth is enabled with {static_count} static token(s)"),
        );
    }
    let db_path = cfg.db_path();
    match count_active_tokens_ro(&db_path) {
        Ok(Some(n)) if n > 0 => check(
            "auth_lockout",
            Status::Pass,
            format!("enforce_auth is enabled with {n} active issued token(s)"),
        ),
        Ok(Some(0)) => check(
            "auth_lockout",
            Status::Warn,
            "enforce_auth is enabled, static tokens = 0, active DB tokens = 0; run `ua token issue <label>`",
        ),
        Ok(Some(_)) | Ok(None) => check(
            "auth_lockout",
            Status::Warn,
            "enforce_auth is enabled, static tokens = 0, and no agent_tokens table exists yet; run `ua token issue <label>`",
        ),
        Err(e) => check("auth_lockout", Status::Fail, format!("could not inspect agent_tokens: {e}")),
    }
}

fn check_origin_security(cfg: &Config, allow_non_loopback: bool) -> CheckResult {
    let non_loopback = !cfg.bind.ip().is_loopback();
    if !cfg.enforce_auth {
        match count_orgs_ro(&cfg.db_path()) {
            Ok(Some(counts)) if counts.has_non_default() => {
                return check(
                    "origin_security",
                    Status::Fail,
                    format!(
                        "bind {} has enforce_auth = false while the store holds {} organizations \
                         ({} non-default, active or suspended): unauthenticated mode is \
                         single-organization only, even on loopback",
                        cfg.bind, counts.total, counts.non_default
                    ),
                );
            }
            Err(e) => {
                return check(
                    "origin_security",
                    Status::Fail,
                    format!("enforce_auth is false and could not inspect orgs: {e}"),
                );
            }
            Ok(None) | Ok(Some(_)) => {}
        }
    }
    if non_loopback && !cfg.enforce_auth {
        return check(
            "origin_security",
            Status::Fail,
            format!(
                "bind {} is non-loopback while enforce_auth is false: anyone who can reach it can call every \
                 tool and read every mailbox and conversation",
                cfg.bind
            ),
        );
    }
    if let Some(warning) = ua_server::login::insecure_origin_warning(cfg) {
        return check("origin_security", Status::Warn, warning);
    }
    if non_loopback && !allow_non_loopback {
        return check(
            "origin_security",
            Status::Warn,
            format!("bind {} is non-loopback; prefer 127.0.0.1 behind a TLS reverse proxy", cfg.bind),
        );
    }
    check(
        "origin_security",
        Status::Pass,
        format!("bind {} and origin settings ({}) valid", cfg.bind, cfg.public_base_url()),
    )
}

/// `trusted_proxies`: warn when it admits a loopback peer, since every local
/// process connects from loopback and could then choose the forwarded client
/// address, host and scheme it is judged by.
fn check_trusted_proxies(cfg: &Config) -> CheckResult {
    let loopback = ua_server::proxy::loopback_entries(cfg);
    if !loopback.is_empty() {
        return check(
            "trusted_proxies",
            Status::Warn,
            format!(
                "trusted_proxies admits loopback ({}): any local process can then set X-Forwarded-For, \
                 -Host and -Proto and choose its forwarded identity; acceptable only when nothing untrusted \
                 runs as a local user",
                loopback.join(", ")
            ),
        );
    }
    if cfg.trusted_proxies.is_empty() {
        return check("trusted_proxies", Status::Pass, "none: forwarded headers are ignored");
    }
    check(
        "trusted_proxies",
        Status::Pass,
        format!("forwarded headers trusted from {}", cfg.trusted_proxies.join(", ")),
    )
}

/// What one connect to an address found ([`check_hub_port_hold`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    /// Something accepted the connection.
    Answers,
    /// Nothing listens there.
    Refused,
    /// This host has no such address or family (no IPv6 stack).
    Unavailable,
    /// Anything else (a timeout, a filter).
    Unknown,
}

/// How long one probe waits: loopback answers or refuses at once.
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(300);

fn probe(addr: SocketAddr) -> Probe {
    use std::io::ErrorKind;
    match ua_server::listen::probe_loopback(addr, PROBE_TIMEOUT) {
        Ok(()) => Probe::Answers,
        Err(e) => match e.kind() {
            ErrorKind::ConnectionRefused => Probe::Refused,
            ErrorKind::AddrNotAvailable | ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => {
                Probe::Unavailable
            }
            _ if ua_server::listen::classify_bind_error(&e)
                == ua_server::listen::BindFailure::Unavailable =>
            {
                Probe::Unavailable
            }
            _ => Probe::Unknown,
        },
    }
}

/// Which systemd units for the hub are installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HubUnits {
    /// No `ua-hub.service` found (not run by systemd, or under another name).
    NoService,
    /// `ua-hub.service` without `ua-hub.socket`: the port is free across restarts.
    ServiceWithoutSocket,
    /// Both: the socket unit holds the port across restarts.
    ServiceWithSocket,
}

fn hub_units_in(dirs: &[PathBuf]) -> HubUnits {
    let has = |name: &str| dirs.iter().any(|d| d.join(name).exists());
    match (has("ua-hub.service"), has("ua-hub.socket")) {
        (false, _) => HubUnits::NoService,
        (true, false) => HubUnits::ServiceWithoutSocket,
        (true, true) => HubUnits::ServiceWithSocket,
    }
}

/// The directories systemd loads system and user units from (Linux only).
fn systemd_unit_dirs() -> Vec<PathBuf> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    let mut dirs: Vec<PathBuf> = [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
        "/etc/systemd/user",
        "/usr/lib/systemd/user",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
    if let Some(c) = config {
        dirs.push(c.join("systemd/user"));
    }
    dirs
}

/// What [`port_hold_verdict`] judges: the configured address, its loopback
/// companions, what a connect to each found, and the installed units.
struct PortHold {
    bind: SocketAddr,
    all_loopback: bool,
    configured: Probe,
    companions: Vec<(SocketAddr, Probe)>,
    units: HubUnits,
    /// `ua-hub.socket` as `systemctl` reports it, per scope where it is installed.
    socket_units: Vec<SocketUnitState>,
}

/// `ua-hub.socket` in one systemd scope, from `systemctl is-enabled` and
/// `is-active`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SocketUnitState {
    /// `system` or `user`.
    scope: &'static str,
    /// What `is-enabled` printed (`enabled`, `disabled`, `static`, ...).
    enabled: String,
    /// What `is-active` printed (`active`, `inactive`, `failed`, ...).
    active: String,
}

/// `name` on `PATH`, as an executable file.
fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        }
        #[cfg(not(unix))]
        {
            p.is_file()
        }
    })
}

/// How long one `systemctl` query may take before it is killed.
const SYSTEMCTL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The first line `bin args` prints on stdout, killed after
/// [`SYSTEMCTL_TIMEOUT`]; empty when it cannot run or prints nothing.
fn first_line(bin: &Path, args: &[&str]) -> String {
    use std::process::{Command, Stdio};
    let Ok(mut child) = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return String::new();
    };
    let deadline = std::time::Instant::now() + SYSTEMCTL_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return String::new();
            }
        }
    }
    let mut out = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        use std::io::Read;
        let _ = stdout.by_ref().take(4096).read_to_string(&mut out);
    }
    out.lines().next().unwrap_or("").trim().to_string()
}

/// `ua-hub.socket` in the system and user scopes, as `systemctl` reports it.
/// A scope where the unit is not installed, or that `systemctl` cannot reach
/// (no user bus), is left out; no `systemctl` on `PATH` gives nothing.
fn socket_unit_states(systemctl: Option<&Path>) -> Vec<SocketUnitState> {
    let Some(bin) = systemctl else {
        return Vec::new();
    };
    let mut states = Vec::new();
    for (scope, prefix) in [("system", &[][..]), ("user", &["--user"][..])] {
        let query = |verb: &str| {
            let mut args: Vec<&str> = prefix.to_vec();
            args.extend([verb, "ua-hub.socket"]);
            first_line(bin, &args)
        };
        let enabled = query("is-enabled");
        if enabled.is_empty() || enabled == "not-found" {
            continue;
        }
        let active = query("is-active");
        states.push(SocketUnitState {
            scope,
            enabled,
            active: if active.is_empty() { "unknown".into() } else { active },
        });
    }
    states
}

fn addr_list(addrs: &[SocketAddr]) -> String {
    addrs.iter().map(SocketAddr::to_string).collect::<Vec<_>>().join(", ")
}

fn port_hold_verdict(p: &PortHold) -> (Status, String) {
    let (bind, port) = (p.bind, p.bind.port());
    // An installed socket unit that is not listening: the port it should
    // hold is free for anyone (after a failure, or once someone stopped it).
    let mut fails: Vec<String> = p
        .socket_units
        .iter()
        .filter(|u| u.active != "active")
        .map(|u| {
            let flag = if u.scope == "user" { " --user" } else { "" };
            format!(
                "ua-hub.socket ({} unit) is {} but {}: systemd does not hold port {port}, so any local user can \
                 bind it until the socket is started again; see `systemctl{flag} status ua-hub.socket`, then \
                 `systemctl{flag} start ua-hub.socket`",
                u.scope, u.enabled, u.active
            )
        })
        .collect();
    if p.companions.is_empty() {
        if !fails.is_empty() {
            return (Status::Fail, fails.join("; "));
        }
        return (Status::Pass, format!("bind {bind} is not loopback: no other loopback address to hold"));
    }
    let with = |want: Probe| -> Vec<SocketAddr> {
        p.companions.iter().filter(|(_, pr)| *pr == want).map(|(a, _)| *a).collect()
    };
    let (answering, free, unknown) = (with(Probe::Answers), with(Probe::Refused), with(Probe::Unknown));
    if p.configured != Probe::Answers && !answering.is_empty() {
        fails.push(format!(
            "nothing answers on {bind} (the hub is not running), but {} answers: another process holds an \
             address `localhost` resolves to. A browser opening http://localhost:{port} reaches it and hands \
             it the session cookie and CSRF token, and a client configured with localhost its bearer. \
             ua serve refuses to start until it is stopped; find it with `ss -ltnp 'sport = :{port}'` or \
             `lsof -nP -iTCP:{port} -sTCP:LISTEN`",
            addr_list(&answering)
        ));
    }
    if !fails.is_empty() {
        return (Status::Fail, fails.join("; "));
    }
    let mut warns = Vec::new();
    let all: Vec<SocketAddr> = p.companions.iter().map(|(a, _)| *a).collect();
    if !p.all_loopback {
        warns.push(format!(
            "bind_all_loopback = false: ua serve holds {bind} only, and any local user can bind {} and receive \
             the browser traffic for localhost:{port}",
            addr_list(&all)
        ));
    } else if p.configured == Probe::Answers && !free.is_empty() {
        warns.push(format!(
            "{bind} answers but {} does not: the running hub (an older build, or bind_all_loopback = false) \
             leaves it for any local user to bind; restart it with this build",
            addr_list(&free)
        ));
    }
    if !unknown.is_empty() {
        warns.push(format!("could not tell whether anything listens on {}", addr_list(&unknown)));
    }
    if p.units == HubUnits::ServiceWithoutSocket && p.socket_units.is_empty() {
        warns.push(format!(
            "ua-hub.service is installed without ua-hub.socket: port {port} is free while the hub stops or \
             restarts, and any local user can bind it then; install deploy/systemd/ua-hub.socket (socket \
             activation keeps the port held)"
        ));
    }
    if !warns.is_empty() {
        return (Status::Warn, warns.join("; "));
    }
    let state = if p.configured == Probe::Answers {
        format!("{bind} and {} answer (the hub holds every loopback family it can)", addr_list(&answering))
    } else {
        format!("the hub is not running and nothing answers on {}", addr_list(&free))
    };
    let unavailable = with(Probe::Unavailable);
    let state = if unavailable.is_empty() {
        state
    } else {
        format!("{state}; {} is not available on this host", addr_list(&unavailable))
    };
    let active: Vec<&str> = p.socket_units.iter().map(|u| u.scope).collect();
    let restarts = match p.units {
        _ if !active.is_empty() => {
            "ua-hub.socket is active: systemd holds the port across hub restarts (stop it with the service, \
             socket first, to stop the hub)"
        }
        HubUnits::ServiceWithSocket => {
            "ua-hub.socket is installed: socket activation keeps the port held across restarts"
        }
        _ => {
            "socket activation not detected: the port is free while the hub is stopped or restarting (deploy/systemd/ua-hub.socket)"
        }
    };
    (Status::Pass, format!("{state}; {restarts}"))
}

/// `socket_dirs`: a configured Unix-socket listener directory must exist, be
/// owned by the hub's uid, and be reachable only as its policy allows
/// (docs/executor.md, section 6.1). Read-only.
fn check_socket_dirs(cfg: &Config) -> CheckResult {
    use ua_server::uds;
    let Some(root) = cfg.sockets.dir.as_deref() else {
        return check("socket_dirs", Status::Pass, "no unix listeners configured");
    };
    let uid = uds::own_uid();
    let mut enabled: Vec<(&str, Option<u32>)> = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    if let Err(e) = uds::check_socket_root(root, uid) {
        problems.push(format!("root: {e}"));
    }
    if let Some(node_uid) = cfg.sockets.node_uid {
        match uds::primary_gid_of(node_uid) {
            Ok(group) => {
                enabled.push(("node", Some(group)));
                enabled.push(("runs", Some(group)));
            }
            Err(e) => problems.push(format!("node_uid {node_uid}: {e}")),
        }
    }
    if let Some(gid) = cfg.sockets.operator_gid {
        enabled.push(("operator", Some(gid)));
    }
    if let Some(gid) = cfg.sockets.client_gid {
        enabled.push(("client", Some(gid)));
    }
    if enabled.is_empty() {
        if problems.is_empty() {
            // Startup warns per listener and opens none; doctor should not
            // fail a config that only leaves the sockets off.
            return check(
                "socket_dirs",
                Status::Warn,
                format!(
                    "sockets.dir={} is set but no listener has a policy (node_uid, operator_gid or client_gid); startup opens none",
                    root.display()
                ),
            );
        }
        return check("socket_dirs", Status::Fail, problems.join("; "));
    }
    let mut failures = problems;
    failures.extend(enabled.iter().filter_map(|(name, group)| {
        uds::check_listener_dir(&root.join(name), uid, *group).err().map(|e| format!("{name}: {e}"))
    }));
    if failures.is_empty() {
        check(
            "socket_dirs",
            Status::Pass,
            format!("{} listener dir(s) under {}", enabled.len(), root.display()),
        )
    } else {
        check("socket_dirs", Status::Fail, failures.join("; "))
    }
}

/// `hub_port_hold`: with a loopback `bind`, is the address `localhost`
/// resolves to held by the hub, or could another local process take it?
/// Read-only: a connect (no data) to each loopback address of the port, and
/// a look for installed systemd units.
fn check_hub_port_hold(cfg: &Config) -> CheckResult {
    if cfg.bind.port() == 0 {
        return check("hub_port_hold", Status::Pass, "bind port 0: the system picks a port at start");
    }
    let companions = ua_server::listen::loopback_companions(cfg.bind);
    let hold = PortHold {
        bind: cfg.bind,
        all_loopback: cfg.bind_all_loopback,
        configured: if companions.is_empty() { Probe::Unknown } else { probe(cfg.bind) },
        companions: companions.iter().map(|a| (*a, probe(*a))).collect(),
        units: hub_units_in(&systemd_unit_dirs()),
        socket_units: socket_unit_states(find_on_path("systemctl").as_deref()),
    };
    let (status, detail) = port_hold_verdict(&hold);
    check("hub_port_hold", status, detail)
}

fn check_telemetry(cfg: &Config) -> CheckResult {
    const COMPILED: bool = cfg!(feature = "otel");
    if !cfg.telemetry.enabled {
        return check(
            "telemetry",
            Status::Pass,
            format!("trace export disabled (otel compiled: {COMPILED})"),
        );
    }
    if !COMPILED {
        return check("telemetry", Status::Fail, "trace export requires the otel build feature");
    }
    match ua_tools::telemetry::collector(&cfg.telemetry) {
        Ok(ua_tools::telemetry::CollectorSettings { endpoint, headers }) => {
            let origin = ua_core::redact_url_origin(endpoint.as_str());
            check(
                "telemetry",
                Status::Pass,
                format!("collector: {origin}, headers configured: {}", !headers.is_empty()),
            )
        }
        Err(error) => check("telemetry", Status::Fail, error.to_string()),
    }
}

fn check_mcp_servers(cfg: &Config, db_path: &Path) -> CheckResult {
    let conn = if db_path.is_file() {
        match open_ro(db_path) {
            Ok(c) => Some(c),
            Err(e) => {
                return check(
                    "mcp_servers",
                    Status::Fail,
                    format!("could not open database to inspect MCP server read_profiles: {e}"),
                );
            }
        }
    } else {
        None
    };
    let audited = ua_tools::families::mcp::audit_read_profiles(cfg, conn.as_ref());
    match audited {
        Ok(audit) if audit.server_count == 0 => {
            check("mcp_servers", Status::Pass, "no downstream MCP servers configured")
        }
        Ok(audit) if audit.unknown.is_empty() => check(
            "mcp_servers",
            Status::Pass,
            format!("{} MCP server(s) checked; all read_profiles exist", audit.server_count),
        ),
        Ok(audit) => check(
            "mcp_servers",
            Status::Warn,
            format!(
                "MCP server read_profiles names unknown profile(s): {} \
                 (define under [profile_definitions.<name>] or use a valid profile)",
                ua_tools::families::mcp::format_unknown_read_profiles(&audit.unknown)
            ),
        ),
        Err(e) => {
            check("mcp_servers", Status::Fail, format!("could not inspect MCP server read_profiles: {e}"))
        }
    }
}

fn check_policy(cfg: &Config, db_path: Option<&Path>) -> CheckResult {
    let Some(path) = &cfg.policy_file else {
        if cfg.require_captured_policy {
            return check(
                "policy_file",
                Status::Fail,
                "require_captured_policy is enabled, but no policy_file is configured",
            );
        }
        return check("policy_file", Status::Pass, "no policy_file configured (default allow policy)");
    };
    match ua_tools::policy::load(path) {
        Ok(policy) if policy.is_empty() => check(
            "policy_file",
            Status::Fail,
            format!(
                "MISCONFIGURED: configured policy_file {} has no rules (deny-all); \
                 add at least one rule, set enabled: false, or unset policy_file",
                path.display()
            ),
        ),
        Ok(policy) => {
            let base = format!(
                "{} loaded ({} rule(s), preset={}, enabled={}, default_action={})",
                path.display(),
                policy.rules.len(),
                policy.preset.map(|p| p.as_str()).unwrap_or("none"),
                policy.enabled,
                if policy.default_deny { "deny" } else { "allow" }
            );
            let conn = db_path.filter(|p| p.is_file()).and_then(|p| open_ro(p).ok());
            match ua_tools::policy_binding::inspect_policy_drift(conn.as_ref(), cfg) {
                Ok(ua_tools::policy_binding::PolicyDriftStatus::Captured { revision, digest }) => check(
                    "policy_file",
                    Status::Pass,
                    format!("{base}; captured revision {revision} (sha256={}...)", &digest[..12]),
                ),
                Ok(ua_tools::policy_binding::PolicyDriftStatus::UncapturedDrift {
                    digest,
                    latest_captured_revision,
                }) => {
                    if cfg.require_captured_policy {
                        let latest = latest_captured_revision
                            .map(|r| format!("revision {r}"))
                            .unwrap_or_else(|| "none".into());
                        check(
                            "policy_file",
                            Status::Fail,
                            format!(
                                "{base}; uncaptured policy drift (live sha256={}..., latest captured: {latest}; \
                                 run config_revision_manage capture kind=policy)",
                                &digest[..12]
                            ),
                        )
                    } else if let Some(rev) = latest_captured_revision {
                        check(
                            "policy_file",
                            Status::Warn,
                            format!(
                                "{base}; uncaptured policy drift (live sha256={}..., latest captured: revision {rev}; \
                                 run config_revision_manage capture kind=policy)",
                                &digest[..12]
                            ),
                        )
                    } else {
                        check(
                            "policy_file",
                            Status::Pass,
                            format!(
                                "{base}; policy has not been captured yet (live sha256={}...; \
                                 run config_revision_manage capture kind=policy)",
                                &digest[..12]
                            ),
                        )
                    }
                }
                Ok(_) => {
                    if cfg.require_captured_policy {
                        check(
                            "policy_file",
                            Status::Fail,
                            format!(
                                "{base}; require_captured_policy is enabled but no database exists to verify capture"
                            ),
                        )
                    } else {
                        check("policy_file", Status::Pass, base)
                    }
                }
                Err(e) => check("policy_file", Status::Fail, format!("{base}; drift check failed: {e}")),
            }
        }
        Err(e) => check("policy_file", Status::Fail, format!("{} failed validation: {e}", path.display())),
    }
}

/// Whether the database is an identity-migration rehearsal copy
/// (`ua org rehearsal-create`), which `ua serve` and every hub command refuse.
fn check_rehearsal(db_path: &Path) -> CheckResult {
    match ua_store::identity::rehearsal_marker_at(db_path) {
        Ok(false) => check("rehearsal_marker", Status::Pass, "not a rehearsal copy"),
        Ok(true) => check(
            "rehearsal_marker",
            Status::Warn,
            "this database is an identity-migration rehearsal copy: ua serve and every hub command refuse it, \
             and its agent tokens are live against the serving hub. Delete it after the rehearsal",
        ),
        Err(e) => {
            check("rehearsal_marker", Status::Fail, format!("could not read the rehearsal marker: {e}"))
        }
    }
}

/// Agents holding a name the hub sends its own messages under. New ones are
/// refused; these were stored before that rule and keep working, so the owner
/// is told which mail could be mistaken for the hub's.
fn check_reserved_labels(db_path: &Path, cfg: &Config) -> CheckResult {
    let found = open_ro(db_path).and_then(|c| {
        // A hub owner's own token is a person's, as the server judges it.
        let person = |l: &str| ua_tools::people::hub_owner_label(&c, cfg, l).unwrap_or(false);
        Ok(ua_store::identity::stored_reserved_labels(&c, &ua_core::time::now(), person)?)
    });
    match found {
        Ok(l) if l.is_empty() => {
            check("reserved_labels", Status::Pass, "no agent holds a name kept for the hub's own messages")
        }
        Ok(l) => check(
            "reserved_labels",
            Status::Warn,
            format!(
                "agent label(s) {} look like the hub's own senders; they keep working, but rename or retire \
                 them (coordination_manage agent_rename / agent_retire) so their messages are not mistaken \
                 for the hub's",
                l.into_iter().collect::<Vec<_>>().join(", ")
            ),
        ),
        Err(e) => check("reserved_labels", Status::Warn, format!("could not read agent labels: {e}")),
    }
}

fn check_schema(db_path: &Path) -> CheckResult {
    if !db_path.is_file() {
        return check("schema", Status::Warn, "database does not exist yet");
    }
    let expected = ua_tools::schema_parts();
    let conn = match open_ro(db_path) {
        Ok(c) => c,
        Err(e) => {
            return check("schema", Status::Fail, format!("could not open database for schema check: {e}"));
        }
    };
    match ua_store::backup::check_schema_compatibility(&conn, &expected, &ua_tools::optional_schema_parts()) {
        // The unknown-part fence first: serving and writing commands refuse this
        // database (docs/operations.md, "Older builds and a newer database"). A
        // newer part may well add objects on known tables, so the object
        // findings follow this explanation instead of replacing it.
        Ok(c) if !c.extra.is_empty() => {
            let mut detail = format!(
                "written by a newer build: extra=[{}] are schema parts this build does not know, so ua serve, \
                 ua mcp, ua call and the other writing commands refuse this database (override for recovery, \
                 never for ua serve: --allow-newer-schema or UA_ALLOW_NEWER_SCHEMA=1); run the newer build, or \
                 restore a backup taken before the upgrade; missing=[{}]",
                c.extra.join(", "),
                c.missing.join(", ")
            );
            if c.has_tampering_or_unowned_objects() {
                detail.push_str("; objects this build does not expect (the newer parts may explain them): ");
                detail.push_str(&object_findings(&c));
            }
            check("schema", Status::Fail, detail)
        }
        Ok(c) if c.has_tampering_or_unowned_objects() => check("schema", Status::Fail, object_findings(&c)),
        Ok(c) if !c.missing.is_empty() => check(
            "schema",
            Status::Warn,
            format!("missing=[{}], extra=[{}]", c.missing.join(", "), c.extra.join(", ")),
        ),
        Ok(c) => check(
            "schema",
            Status::Pass,
            format!("all {} expected schema parts match", expected.len() - c.retired.len()),
        ),
        Err(e) => check("schema", Status::Fail, format!("schema check failed: {e}")),
    }
}

/// The object-level findings of a schema check, one `name=[...]` per kind.
fn object_findings(c: &ua_store::backup::SchemaCompatibility) -> String {
    let mut parts = vec![format!(
        "drifted=[{}], missing_objects=[{}], modified_objects=[{}], \
         unexpected_tables=[{}], unexpected_indexes=[{}], unexpected_triggers=[{}]",
        c.drifted.join(", "),
        c.missing_objects.join(", "),
        c.modified_objects.join(", "),
        c.unexpected_tables.join(", "),
        c.unexpected_indexes.join(", "),
        c.unexpected_triggers.join(", "),
    )];
    if let Some(ref err) = c.reference_error {
        parts.push(format!("reference_error=[{err}]"));
    }
    if !c.conflicting_objects.is_empty() {
        parts.push(format!("conflicting_objects=[{}]", c.conflicting_objects.join(", ")));
    }
    if !c.unexpected_indexes_on_known_tables.is_empty() {
        parts.push(format!(
            "unexpected_indexes_on_known_tables=[{}]",
            c.unexpected_indexes_on_known_tables.join(", ")
        ));
    }
    if !c.reserved_name_objects.is_empty() {
        parts.push(format!("reserved_name_objects=[{}]", c.reserved_name_objects.join(", ")));
    }
    if !c.unexpected_foreign_keys_to_known_tables.is_empty() {
        parts.push(format!(
            "unexpected_foreign_keys_to_known_tables=[{}]",
            c.unexpected_foreign_keys_to_known_tables.join(", ")
        ));
    }
    parts.join(", ")
}

fn check_restore_staging(db_path: &Path) -> CheckResult {
    let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return check("restore_staging", Status::Pass, "no leftover restore staging directories");
    };
    if !parent.is_dir() {
        return check("restore_staging", Status::Pass, "home directory not initialized yet");
    }
    let prefix = format!(".{}.restore", db_path.file_name().and_then(|s| s.to_str()).unwrap_or("ua.db"));
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with(&prefix) && entry.path().is_dir() {
                found.push(entry.path().display().to_string());
            }
        }
    }
    found.sort();
    if found.is_empty() {
        check("restore_staging", Status::Pass, "no leftover restore staging directories")
    } else {
        check(
            "restore_staging",
            Status::Warn,
            format!(
                "{} leftover restore staging dir(s) present ({}); inspect rollback/ before removing",
                found.len(),
                found.join(", ")
            ),
        )
    }
}

fn check_pre_restore_backups(db_path: &Path) -> CheckResult {
    let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return check("pre_restore_backups", Status::Pass, "no pre-restore recovery files");
    };
    if !parent.is_dir() {
        return check("pre_restore_backups", Status::Pass, "home directory not initialized yet");
    }
    let prefix = format!("{}.pre-restore-", db_path.file_name().and_then(|s| s.to_str()).unwrap_or("ua.db"));
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(&prefix) {
                found.push(entry.path().display().to_string());
            }
        }
    }
    found.sort();
    if found.is_empty() {
        check("pre_restore_backups", Status::Pass, "no leftover pre-restore recovery backups")
    } else {
        check(
            "pre_restore_backups",
            Status::Warn,
            format!(
                "{} pre-restore recovery file(s) present ({}); prune once the restored DB is verified",
                found.len(),
                found.join(", ")
            ),
        )
    }
}

pub fn run(args: DoctorArgs, explicit_config: Option<&Path>) -> anyhow::Result<ExitCode> {
    let mut checks = Vec::new();

    match crate::load_config(explicit_config) {
        Ok(cfg) => {
            let db_path = cfg.db_path();
            checks.push(check_owner(&cfg));
            checks.push(check(
                "config",
                Status::Pass,
                format!(
                    "home={}, db={}, bind={}, enforce_auth={}",
                    cfg.home.display(),
                    db_path.display(),
                    cfg.bind,
                    cfg.enforce_auth
                ),
            ));
            checks.push(check_permissions(&cfg, explicit_config));
            checks.push(check_auth_lockout(&cfg));
            checks.push(check_origin_security(&cfg, args.allow_non_loopback));
            checks.push(check_trusted_proxies(&cfg));
            checks.push(check_hub_port_hold(&cfg));
            checks.push(check_socket_dirs(&cfg));
            checks.push(match ua_tools::families::workspace::cargo_config_warning(&cfg) {
                Some(w) => check("cargo_config", Status::Warn, w),
                None => check("cargo_config", Status::Pass, "no untrusted ancestor cargo config found"),
            });
            checks.push(check_policy(&cfg, Some(&db_path)));
            checks.push(check_mcp_servers(&cfg, &db_path));
            checks.push(check_telemetry(&cfg));
            checks.extend(super::posture::checks(&cfg));

            match ua_store::backup::check_database(&db_path) {
                Ok(h) if !h.exists => {
                    checks.push(check(
                        "database",
                        Status::Warn,
                        format!(
                            "database {} does not exist yet (created on first `ua serve` or `ua init --agent`)",
                            db_path.display()
                        ),
                    ));
                    checks.push(check("schema", Status::Warn, "database does not exist yet"));
                    checks.push(check("ledger", Status::Warn, "database does not exist yet"));
                }
                Ok(h) => {
                    let wal = h.wal_bytes.unwrap_or(0);
                    let qc = h.quick_check.as_deref().unwrap_or("unknown");
                    let fk = h.foreign_key_violations.unwrap_or(0);
                    let jm = h.journal_mode.as_deref().unwrap_or("unknown");
                    let db_status = if qc != "ok" || fk > 0 {
                        Status::Fail
                    } else if !jm.eq_ignore_ascii_case("wal") || wal > WAL_WARN_BYTES {
                        Status::Warn
                    } else {
                        Status::Pass
                    };
                    checks.push(check(
                        "database",
                        db_status,
                        format!(
                            "bytes={}, wal_bytes={} (peak is only known to the running hub), journal_mode={jm}, quick_check={qc}, fk_violations={fk}, schema_parts={}",
                            h.bytes.unwrap_or(0),
                            wal,
                            h.schema_parts.unwrap_or(0)
                        ),
                    ));
                    checks.push(check_schema(&db_path));
                    checks.push(check_rehearsal(&db_path));
                    checks.push(check_reserved_labels(&db_path, &cfg));
                    checks.push(match h.ledger {
                        None => check("ledger", Status::Fail, "database is missing the event_log table"),
                        Some(l) if l.ok => check(
                            "ledger",
                            Status::Pass,
                            format!(
                                "verified {} hashed entry/entries (unhashed_legacy_prefix={})",
                                l.checked, l.unhashed_legacy_prefix
                            ),
                        ),
                        Some(l) => check(
                            "ledger",
                            Status::Fail,
                            format!(
                                "verification failed at seq {:?}: {}",
                                l.first_bad_seq,
                                l.reason.as_deref().unwrap_or("unknown error")
                            ),
                        ),
                    });
                }
                Err(e) => {
                    checks.push(check("database", Status::Fail, format!("database probe failed: {e}")));
                    checks.push(check("schema", Status::Fail, "skipped because database probe failed"));
                    checks.push(check("ledger", Status::Fail, "skipped because database probe failed"));
                }
            }
            checks.push(check_pre_restore_backups(&db_path));
            checks.push(check_restore_staging(&db_path));
        }
        Err(e) => {
            checks.push(check("config", Status::Fail, format!("configuration failed to load: {e}")));
        }
    }

    let tool_count = ua_tools::builtin_registry_shared().all().count();
    checks.push(check("registry", Status::Pass, format!("{tool_count} built-in tool(s) registered")));

    let pass = checks.iter().filter(|c| c.status == Status::Pass).count();
    let warn = checks.iter().filter(|c| c.status == Status::Warn).count();
    let fail = checks.iter().filter(|c| c.status == Status::Fail).count();
    let ok = fail == 0 && (!args.strict || super::posture::strict_warnings(&checks) == 0);
    let report =
        DoctorReport { ok, strict: args.strict, summary: DoctorSummary { pass, warn, fail }, checks };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for c in &report.checks {
            println!("[{}] {:<20} {}", c.status.label(), c.name, c.detail);
        }
        println!(
            "\nsummary: {} pass, {} warn, {} fail (ok={})",
            report.summary.pass, report.summary.warn, report.summary.fail, report.ok
        );
    }

    Ok(if report.ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_doctor_is_static_and_redacts_endpoint() {
        let mut config = Config::default();
        assert_eq!(check_telemetry(&config).status, Status::Pass);
        config.telemetry.enabled = true;
        assert_eq!(check_telemetry(&config).status, Status::Fail);
        config.telemetry.otlp_endpoint = Some("https://collector.example.com:4318/custom?key=fixture".into());
        let report = check_telemetry(&config);
        if cfg!(feature = "otel") {
            assert_eq!(report.status, Status::Pass);
            assert!(report.detail.contains("https://collector.example.com:4318"));
        } else {
            assert_eq!(report.status, Status::Fail);
        }
        assert!(!report.detail.contains("fixture"));
        assert!(!report.detail.contains("custom"));
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn hold(configured: Probe, companion: Probe) -> PortHold {
        PortHold {
            bind: sa("127.0.0.1:8765"),
            all_loopback: true,
            configured,
            companions: vec![(sa("[::1]:8765"), companion)],
            units: HubUnits::NoService,
            socket_units: Vec::new(),
        }
    }

    #[test]
    fn a_foreign_listener_on_the_companion_fails_while_the_hub_is_down() {
        for configured in [Probe::Refused, Probe::Unknown] {
            let (status, detail) = port_hold_verdict(&hold(configured, Probe::Answers));
            assert_eq!(status, Status::Fail, "{detail}");
            assert!(detail.contains("[::1]:8765") && detail.contains("localhost:8765"), "{detail}");
        }
        // Even with the opt-out: the squatter still gets localhost's browser traffic.
        let mut h = hold(Probe::Refused, Probe::Answers);
        h.all_loopback = false;
        assert_eq!(port_hold_verdict(&h).0, Status::Fail);
    }

    #[test]
    fn a_running_hub_holding_both_families_passes() {
        let (status, detail) = port_hold_verdict(&hold(Probe::Answers, Probe::Answers));
        assert_eq!(status, Status::Pass, "{detail}");
        assert!(detail.contains("socket activation not detected"), "{detail}");
        let mut h = hold(Probe::Answers, Probe::Answers);
        h.units = HubUnits::ServiceWithSocket;
        let (status, detail) = port_hold_verdict(&h);
        assert_eq!(status, Status::Pass);
        assert!(detail.contains("ua-hub.socket is installed"), "{detail}");
    }

    #[test]
    fn a_stopped_hub_with_nothing_on_the_companion_passes() {
        assert_eq!(port_hold_verdict(&hold(Probe::Refused, Probe::Refused)).0, Status::Pass);
        // No IPv6 on this host: nothing to hold, nobody can take it.
        let (status, detail) = port_hold_verdict(&hold(Probe::Answers, Probe::Unavailable));
        assert_eq!(status, Status::Pass, "{detail}");
        assert!(detail.contains("not available"), "{detail}");
    }

    #[test]
    fn a_hub_holding_one_family_the_opt_out_and_a_service_without_socket_warn() {
        let (status, detail) = port_hold_verdict(&hold(Probe::Answers, Probe::Refused));
        assert_eq!(status, Status::Warn);
        assert!(detail.contains("[::1]:8765 does not"), "{detail}");
        let mut h = hold(Probe::Refused, Probe::Refused);
        h.all_loopback = false;
        let (status, detail) = port_hold_verdict(&h);
        assert_eq!(status, Status::Warn);
        assert!(detail.contains("bind_all_loopback = false"), "{detail}");
        let mut h = hold(Probe::Refused, Probe::Refused);
        h.units = HubUnits::ServiceWithoutSocket;
        let (status, detail) = port_hold_verdict(&h);
        assert_eq!(status, Status::Warn);
        assert!(detail.contains("ua-hub.socket"), "{detail}");
        assert_eq!(port_hold_verdict(&hold(Probe::Refused, Probe::Unknown)).0, Status::Warn);
    }

    #[test]
    fn non_loopback_binds_have_nothing_to_hold() {
        let h = PortHold {
            bind: sa("0.0.0.0:8765"),
            all_loopback: true,
            configured: Probe::Unknown,
            companions: Vec::new(),
            units: HubUnits::ServiceWithoutSocket,
            socket_units: Vec::new(),
        };
        assert_eq!(port_hold_verdict(&h).0, Status::Pass);
    }

    fn unit(scope: &'static str, enabled: &str, active: &str) -> SocketUnitState {
        SocketUnitState { scope, enabled: enabled.into(), active: active.into() }
    }

    #[test]
    fn an_installed_socket_unit_that_is_not_listening_fails() {
        for (enabled, active) in [("enabled", "failed"), ("enabled", "inactive"), ("disabled", "inactive")] {
            let mut h = hold(Probe::Refused, Probe::Refused);
            h.socket_units = vec![unit("system", enabled, active)];
            let (status, detail) = port_hold_verdict(&h);
            assert_eq!(status, Status::Fail, "{enabled}/{active}: {detail}");
            assert!(detail.contains(&format!("is {enabled} but {active}")), "{detail}");
            assert!(detail.contains("systemctl start ua-hub.socket"), "{detail}");
        }
        // The user scope names --user; a non-loopback bind fails the same way.
        let mut h = hold(Probe::Refused, Probe::Refused);
        h.bind = sa("0.0.0.0:8765");
        h.companions = Vec::new();
        h.socket_units = vec![unit("user", "enabled", "failed")];
        let (status, detail) = port_hold_verdict(&h);
        assert_eq!(status, Status::Fail);
        assert!(detail.contains("systemctl --user status"), "{detail}");
        // Active: passes and says so, even without the unit files in the scanned directories.
        let mut h = hold(Probe::Answers, Probe::Answers);
        h.socket_units = vec![unit("system", "enabled", "active")];
        let (status, detail) = port_hold_verdict(&h);
        assert_eq!(status, Status::Pass, "{detail}");
        assert!(detail.contains("ua-hub.socket is active"), "{detail}");
    }

    #[test]
    fn installed_units_are_found_in_any_unit_directory() {
        let root = tempfile::tempdir().unwrap();
        let (sys, user) = (root.path().join("system"), root.path().join("user"));
        fs::create_dir_all(&sys).unwrap();
        fs::create_dir_all(&user).unwrap();
        let dirs = [sys.clone(), user.clone()];
        assert_eq!(hub_units_in(&dirs), HubUnits::NoService);
        fs::write(sys.join("ua-hub.service"), "").unwrap();
        assert_eq!(hub_units_in(&dirs), HubUnits::ServiceWithoutSocket);
        fs::write(user.join("ua-hub.socket"), "").unwrap();
        assert_eq!(hub_units_in(&dirs), HubUnits::ServiceWithSocket);
    }

    #[test]
    fn probes_tell_a_listener_from_a_free_port() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        assert_eq!(probe(addr), Probe::Answers);
        drop(l);
        assert_eq!(probe(addr), Probe::Refused);
    }

    #[test]
    fn auth_lockout_ignores_expired_active_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("ua.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE agent_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_label TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'active',
                issued_at TEXT NOT NULL,
                expires_at TEXT
            );",
        )
        .unwrap();
        let cfg = Config { home: dir.path().to_path_buf(), enforce_auth: true, ..Config::default() };

        // Only an expired active token: no usable managed token, so doctor must warn (not pass).
        conn.execute(
            "INSERT INTO agent_tokens (agent_label, token_hash, status, issued_at, expires_at) \
             VALUES ('builder-1', 'hash-expired', 'active', '2020-01-01T00:00:00+00:00', '2020-01-02T00:00:00+00:00')",
            [],
        )
        .unwrap();
        assert_eq!(count_active_tokens_ro(&db_path).unwrap(), Some(0));
        let res = check_auth_lockout(&cfg);
        assert_eq!(res.status, Status::Warn, "expired-only active token must warn: {}", res.detail);

        // A future-dated active token makes managed auth usable again -> Pass.
        conn.execute(
            "INSERT INTO agent_tokens (agent_label, token_hash, status, issued_at, expires_at) \
             VALUES ('builder-2', 'hash-future', 'active', '2026-01-01T00:00:00+00:00', '2099-01-01T00:00:00+00:00')",
            [],
        )
        .unwrap();
        assert_eq!(count_active_tokens_ro(&db_path).unwrap(), Some(1));
        assert_eq!(check_auth_lockout(&cfg).status, Status::Pass);

        // Non-expiring (NULL expires_at) active tokens still count as usable -> Pass.
        conn.execute("DELETE FROM agent_tokens WHERE token_hash = 'hash-future'", []).unwrap();
        conn.execute(
            "INSERT INTO agent_tokens (agent_label, token_hash, status, issued_at, expires_at) \
             VALUES ('builder-3', 'hash-no-exp', 'active', '2026-01-01T00:00:00+00:00', NULL)",
            [],
        )
        .unwrap();
        assert_eq!(count_active_tokens_ro(&db_path).unwrap(), Some(1));
        assert_eq!(check_auth_lockout(&cfg).status, Status::Pass);
    }

    #[test]
    fn reserved_labels_names_the_agents_that_look_like_the_hub() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("ua.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (label TEXT, org_id TEXT NOT NULL);
             INSERT INTO agents VALUES ('builder-1', 'default');",
        )
        .unwrap();
        let cfg = Config::default();
        let clean = check_reserved_labels(&db_path, &cfg);
        assert_eq!(clean.status, Status::Pass, "{}", clean.detail);
        conn.execute("INSERT INTO agents VALUES ('hub-old', 'default')", []).unwrap();
        let found = check_reserved_labels(&db_path, &cfg);
        assert_eq!(found.status, Status::Warn, "{}", found.detail);
        assert!(found.detail.contains("hub-old") && !found.detail.contains("builder-1"), "{}", found.detail);
    }

    #[test]
    fn check_policy_enforces_three_state_ruling() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Unset policy_file -> Pass (default allow policy).
        let mut cfg = Config::for_home(dir.path());
        cfg.policy_file = None;
        let unset = check_policy(&cfg, None);
        assert_eq!(unset.status, Status::Pass, "{}", unset.detail);

        // 2. Missing configured policy_file -> Fail (never Warn).
        let missing = dir.path().join("missing-policy.yaml");
        cfg.policy_file = Some(missing);
        let res = check_policy(&cfg, None);
        assert_eq!(res.status, Status::Fail, "{}", res.detail);
        assert!(res.detail.contains("does not exist"), "{}", res.detail);

        // 3. Empty configured policy_file -> Fail (MISCONFIGURED).
        for (i, content) in
            ["", "   \n", "# comment\n", "{}\n", "version: 1\n", "rules: []\n"].iter().enumerate()
        {
            let p = dir.path().join(format!("empty-{i}.yaml"));
            fs::write(&p, content).unwrap();
            cfg.policy_file = Some(p);
            let res = check_policy(&cfg, None);
            assert_eq!(res.status, Status::Fail, "{content:?}: {}", res.detail);
            assert!(res.detail.contains("MISCONFIGURED"), "{content:?}: {}", res.detail);
        }

        // 4. Explicit enabled: false with no rules -> Pass.
        let disabled = dir.path().join("disabled.yaml");
        fs::write(&disabled, "enabled: false\nrules: []\n").unwrap();
        cfg.policy_file = Some(disabled);
        let res = check_policy(&cfg, None);
        assert_eq!(res.status, Status::Pass, "{}", res.detail);

        // 5. Valid non-empty policy -> Pass.
        let valid = dir.path().join("valid.yaml");
        fs::write(&valid, "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n").unwrap();
        cfg.policy_file = Some(valid);
        let res = check_policy(&cfg, None);
        assert_eq!(res.status, Status::Pass, "{}", res.detail);

        // 6. A key that is not a setting -> Fail, naming the key, not its value.
        let typo = dir.path().join("typo.yaml");
        fs::write(&typo, "rules:\n  - {name: a, type: tool, tool: x, aciton: secret-value}\n").unwrap();
        cfg.policy_file = Some(typo);
        let res = check_policy(&cfg, None);
        assert_eq!(res.status, Status::Fail, "{}", res.detail);
        assert!(res.detail.contains("rules[0].aciton"), "{}", res.detail);
        assert!(!res.detail.contains("secret-value"), "{}", res.detail);
    }

    #[test]
    fn check_policy_reports_uncaptured_drift_and_respects_require_captured_policy() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("ua.db");
        let db = ua_store::Db::open(&db_path, &ua_tools::schema_parts()).unwrap();
        let policy_path = dir.path().join("policy.yaml");
        let text_v1 = "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n";
        fs::write(&policy_path, text_v1).unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.policy_file = Some(policy_path.clone());

        // No captured policy revision yet -> Pass with capture note when flag is off,
        // Fail when require_captured_policy = true.
        let uncaptured_pass = check_policy(&cfg, Some(&db_path));
        assert_eq!(uncaptured_pass.status, Status::Pass, "{}", uncaptured_pass.detail);
        assert!(uncaptured_pass.detail.contains("has not been captured yet"), "{}", uncaptured_pass.detail);
        assert!(
            uncaptured_pass.detail.contains("config_revision_manage capture kind=policy"),
            "{}",
            uncaptured_pass.detail
        );
        cfg.require_captured_policy = true;
        let fail = check_policy(&cfg, Some(&db_path));
        assert_eq!(fail.status, Status::Fail, "{}", fail.detail);

        // Capture rev 1 matching live file -> Pass even with require_captured_policy = true.
        let sha_v1 = ua_tools::policy_binding::policy_text_sha256(text_v1).unwrap();
        db.write(|tx| {
            tx.execute(
                "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, \
                 raw, raw_sha256, diff, created_at) \
                 VALUES ('policy', 1, 'capture', 'operator', '{}', ?1, '', ?1, '', '2026-12-28T00:00:00+00:00')",
                [&sha_v1],
            )?;
            Ok(())
        })
        .unwrap();
        let pass = check_policy(&cfg, Some(&db_path));
        assert_eq!(pass.status, Status::Pass, "{}", pass.detail);
        assert!(pass.detail.contains("captured revision 1"), "{}", pass.detail);

        // Edit file out-of-band -> Fail with require_captured_policy = true, Warn when false.
        let text_v2 =
            "rules:\n  - {name: deny_x, type: tool, tool: \"task_delete\", action: require_approval}\n";
        fs::write(&policy_path, text_v2).unwrap();
        ua_tools::policy::invalidate(&policy_path);
        let drifted_fail = check_policy(&cfg, Some(&db_path));
        assert_eq!(drifted_fail.status, Status::Fail, "{}", drifted_fail.detail);
        cfg.require_captured_policy = false;
        let drifted_warn = check_policy(&cfg, Some(&db_path));
        assert_eq!(drifted_warn.status, Status::Warn, "{}", drifted_warn.detail);
        assert!(drifted_warn.detail.contains("latest captured: revision 1"), "{}", drifted_warn.detail);
    }

    #[test]
    fn check_mcp_servers_warns_on_unknown_read_profile_and_passes_valid_profiles_and_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("ua.db");

        // 1. No MCP servers -> Pass.
        let mut cfg = Config::for_home(dir.path());
        let empty = check_mcp_servers(&cfg, &db_path);
        assert_eq!(empty.status, Status::Pass, "{}", empty.detail);

        // 2. Valid built-ins, legacy aliases, and custom config profile -> Pass.
        cfg.profile_definitions.insert(
            "docs-reader".into(),
            ua_core::profiles::ProfileDef { extends: Some("reviewer".into()), ..Default::default() },
        );
        let mut valid_profiles: Vec<serde_json::Value> =
            vec![serde_json::json!("developer"), serde_json::json!("docs-reader")];
        valid_profiles
            .extend(ua_core::Profile::LEGACY_ALIASES.iter().map(|(alias, _)| serde_json::json!(alias)));
        cfg.mcp_servers.insert(
            "docs".into(),
            serde_json::json!({
                "transport": "streamable_http",
                "url": "https://docs.example.com/mcp",
                "tools": { "search": "read" },
                "read_profiles": valid_profiles,
            }),
        );
        let valid = check_mcp_servers(&cfg, &db_path);
        assert_eq!(valid.status, Status::Pass, "{}", valid.detail);

        // 3. Unknown profile in config `read_profiles` -> Warn naming server and profile.
        cfg.mcp_servers.insert(
            "broken-docs".into(),
            serde_json::json!({
                "transport": "streamable_http",
                "url": "https://broken.example.com/mcp",
                "tools": { "search": "read" },
                "read_profiles": ["developer", "no-such-profile"],
            }),
        );
        let warned = check_mcp_servers(&cfg, &db_path);
        assert_eq!(warned.status, Status::Warn, "{}", warned.detail);
        assert!(warned.detail.contains("broken-docs: no-such-profile"), "{}", warned.detail);

        // 4. Unknown profile in a registered SQLite `mcp_servers` row -> Warn even when config is clean.
        cfg.mcp_servers.remove("broken-docs");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(ua_tools::families::mcp::SCHEMA.sql).unwrap();
        conn.execute(
            "INSERT INTO mcp_servers (name, source, spec_json, spec_sha256, registered_by, registered_at, revoked_at) \
             VALUES (?1, 'registry', ?2, 'sha-test', 'operator', '2026-01-01T00:00:00+00:00', NULL)",
            rusqlite::params!["reg-srv", serde_json::json!({ "read_profiles": ["ghost-role"] }).to_string()],
        )
        .unwrap();
        drop(conn);
        let db_warned = check_mcp_servers(&cfg, &db_path);
        assert_eq!(db_warned.status, Status::Warn, "{}", db_warned.detail);
        assert!(db_warned.detail.contains("reg-srv: ghost-role"), "{}", db_warned.detail);
    }
}
