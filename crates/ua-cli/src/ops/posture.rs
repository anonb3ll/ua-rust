//! `ua doctor` checks of the hub's process and exposure posture:
//! `workspace_location`, `tailscale_exposure`, `exec_posture`, and the
//! `sandbox_*` row of each installed agent harness.
//!
//! Each check is a pure verdict over parsed inputs, so it is unit-tested
//! without the filesystem or a Tailscale daemon; the functions that gather
//! the inputs are thin.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use ua_core::Config;
use ua_tools::harness_sandbox::{self, HarnessSandbox, State};

use super::doctor::{CheckResult, Status, check};
use super::expand_tilde;

// ---------------------------------------------------------------------------
// workspace_location
// ---------------------------------------------------------------------------

const MAX_SYMLINK_DEPTH: usize = 40;

/// `p` made absolute, resolving symlinks (including dangling symlinks, up to
/// `MAX_SYMLINK_DEPTH`) before collapsing `..` so a path like `/tmp/link/..`,
/// `/tmp/link/../newdir`, or a dangling link `/tmp/dangling -> <UA_HOME>/new`
/// follows the symlink instead of lexically cancelling or leaving it outside.
fn resolve(p: &Path) -> PathBuf {
    let mut pending = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    for _ in 0..MAX_SYMLINK_DEPTH {
        if let Ok(canon) = std::fs::canonicalize(&pending) {
            return canon;
        }
        let mut cur = PathBuf::new();
        let mut comps = pending.components();
        let mut expanded = None;
        while let Some(c) = comps.next() {
            match c {
                Component::CurDir => {}
                Component::ParentDir => {
                    cur.pop();
                    if let Ok(canon) = std::fs::canonicalize(&cur) {
                        cur = canon;
                    }
                }
                other => {
                    cur.push(other.as_os_str());
                    if let Ok(canon) = std::fs::canonicalize(&cur) {
                        cur = canon;
                    } else if let Ok(target) = std::fs::read_link(&cur) {
                        // Dangling symlink (or link through a non-existent
                        // intermediate): expand it against its parent and
                        // continue resolving with the remaining components.
                        let mut next = if target.is_absolute() {
                            target
                        } else {
                            cur.parent().map_or(target.clone(), |parent| parent.join(&target))
                        };
                        for rem in comps {
                            next.push(rem.as_os_str());
                        }
                        expanded = Some(next);
                        break;
                    }
                }
            }
        }
        match expanded {
            Some(next) => pending = next,
            None => return cur,
        }
    }
    pending
}

/// Resolve a configured workspace path the way the hub service does
/// (`WorkingDirectory` = `UA_HOME`): relative values resolve under `home`,
/// never against `ua doctor`'s current working directory.
fn resolve_from(home: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() { resolve(p) } else { resolve(&home.join(p)) }
}

/// The verdict over resolved paths. `roots` are the workspace roots with
/// the setting each came from; `legacy` is a non-empty `<home>/workspace`
/// that is not an effective root.
pub(crate) fn workspace_verdict(
    home: &Path,
    roots: &[(String, PathBuf)],
    legacy: Option<&Path>,
) -> CheckResult {
    let mut bad = Vec::new();
    for (what, root) in roots {
        if root.starts_with(home) {
            bad.push(format!("{what} {} is inside UA_HOME {}", root.display(), home.display()));
        } else if home.starts_with(root) {
            bad.push(format!("UA_HOME {} is inside {what} {}", home.display(), root.display()));
        }
    }
    if !bad.is_empty() {
        return check(
            "workspace_location",
            Status::Fail,
            format!(
                "{}: agents write files and run commands in the workspace, one `..` from the database, \
                 config and keys; move it out and set `workspace` (the default is a sibling, `<home>-workspace`)",
                bad.join("; ")
            ),
        );
    }
    let ws = roots.first().map(|(_, p)| p.display().to_string()).unwrap_or_default();
    if let Some(legacy) = legacy {
        return check(
            "workspace_location",
            Status::Warn,
            format!(
                "the workspace is {ws}, but the old default {} still holds files inside UA_HOME; \
                 move them to the workspace, or set `workspace` to a directory outside UA_HOME",
                legacy.display()
            ),
        );
    }
    check("workspace_location", Status::Pass, format!("workspace {ws} is outside UA_HOME {}", home.display()))
}

fn non_empty_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
        && std::fs::read_dir(p).is_ok_and(|mut it| it.next().is_some())
}

/// The hub workspace and every per-agent workspace root against UA_HOME.
pub(crate) fn check_workspace_location(cfg: &Config) -> CheckResult {
    let home = resolve(&cfg.home);
    let ws = match &cfg.workspace {
        Some(p) => resolve_from(&home, p),
        None => resolve(&cfg.workspace_root()),
    };
    let mut roots = vec![("workspace".to_string(), ws)];
    for (label, root) in &cfg.agent_workspaces {
        let root = root.trim();
        if root.is_empty() || root.eq_ignore_ascii_case("deny") {
            continue;
        }
        roots
            .push((format!("agent_workspaces.{label}"), resolve_from(&home, &expand_tilde(Path::new(root)))));
    }
    let legacy = resolve(&cfg.home.join("workspace"));
    let legacy_in_use = roots.iter().any(|(_, r)| *r == legacy);
    let legacy = (!legacy_in_use && non_empty_dir(&legacy)).then_some(legacy);
    workspace_verdict(&home, &roots, legacy.as_deref())
}

// ---------------------------------------------------------------------------
// tailscale_exposure
// ---------------------------------------------------------------------------

/// Serve entries whose target is the hub's port.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ServeExposure {
    /// Published to the internet through Funnel.
    pub funnel: Vec<String>,
    /// Served to the tailnet only.
    pub tailnet: Vec<String>,
}

/// The port a serve target (`http://127.0.0.1:8765`, `127.0.0.1:8765`,
/// `8765`, `[::1]:8765/path`) points at.
pub(crate) fn target_port(target: &str) -> Option<u16> {
    let t = target.trim();
    let (scheme, rest) = match t.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, t),
    };
    let authority = rest.split('/').next().unwrap_or("");
    if let Ok(port) = authority.parse::<u16>() {
        return Some(port);
    }
    let port = match authority.rfind(']') {
        Some(end) => authority[end + 1..].strip_prefix(':'),
        None => authority.rsplit_once(':').map(|(_, p)| p),
    };
    match port {
        Some(p) => p.parse().ok(),
        None => match scheme.as_deref() {
            Some("http") => Some(80),
            Some("https") | Some("https+insecure") => Some(443),
            _ => None,
        },
    }
}

fn collect_serve(cfg: &Value, hub_port: u16, out: &mut ServeExposure) {
    let funnel: BTreeSet<&str> = cfg
        .get("AllowFunnel")
        .and_then(Value::as_object)
        .map(|m| m.iter().filter(|(_, on)| on.as_bool() == Some(true)).map(|(hp, _)| hp.as_str()).collect())
        .unwrap_or_default();
    if let Some(web) = cfg.get("Web").and_then(Value::as_object) {
        for (host_port, site) in web {
            let Some(handlers) = site.get("Handlers").and_then(Value::as_object) else { continue };
            for (path, handler) in handlers {
                let Some(proxy) = handler.get("Proxy").and_then(Value::as_str) else { continue };
                if target_port(proxy) != Some(hub_port) {
                    continue;
                }
                let entry = format!("https://{host_port}{path} -> {proxy}");
                if funnel.contains(host_port.as_str()) {
                    out.funnel.push(entry);
                } else {
                    out.tailnet.push(entry);
                }
            }
        }
    }
    if let Some(tcp) = cfg.get("TCP").and_then(Value::as_object) {
        for (port, handler) in tcp {
            let Some(forward) = handler.get("TCPForward").and_then(Value::as_str) else { continue };
            if target_port(forward) != Some(hub_port) {
                continue;
            }
            let entry = format!("tcp :{port} -> {forward}");
            let suffix = format!(":{port}");
            if funnel.iter().any(|hp| hp.ends_with(&suffix)) {
                out.funnel.push(entry);
            } else {
                out.tailnet.push(entry);
            }
        }
    }
    // `tailscale serve`/`funnel` run in the foreground keep their config
    // per session.
    if let Some(sessions) = cfg.get("Foreground").and_then(Value::as_object) {
        for session in sessions.values() {
            collect_serve(session, hub_port, out);
        }
    }
}

/// Parse `tailscale serve status --json` for entries that reach `hub_port`.
pub(crate) fn parse_serve_status(json: &str, hub_port: u16) -> Result<ServeExposure, String> {
    let trimmed = json.trim();
    let mut out = ServeExposure::default();
    // No serve config at all prints nothing (or `{}`).
    if trimmed.is_empty() {
        return Ok(out);
    }
    let v: Value = serde_json::from_str(trimmed).map_err(|e| format!("serve status is not JSON: {e}"))?;
    if !v.is_object() {
        return Err("serve status is not a JSON object".into());
    }
    collect_serve(&v, hub_port, &mut out);
    Ok(out)
}

/// The `OperatorUser` of `tailscale debug prefs`; `None` when unset.
pub(crate) fn parse_operator(json: &str) -> Result<Option<String>, String> {
    let v: Value = serde_json::from_str(json.trim()).map_err(|e| format!("prefs are not JSON: {e}"))?;
    match v.get("OperatorUser") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.trim().to_string())),
        Some(_) => Err("prefs OperatorUser is not a string".into()),
    }
}

/// Whether `tailscale status --json` grants the `funnel` node attribute in
/// `Self.CapMap`. Missing or non-object `Self` / `CapMap` returns `Err` so the
/// caller fails closed.
pub(crate) fn parse_funnel_allowed(json: &str) -> Result<bool, String> {
    let v: Value = serde_json::from_str(json.trim()).map_err(|e| format!("status is not JSON: {e}"))?;
    let self_obj = v
        .get("Self")
        .and_then(Value::as_object)
        .ok_or_else(|| "status Self is missing or not an object".to_string())?;
    let cap_map = self_obj
        .get("CapMap")
        .and_then(Value::as_object)
        .ok_or_else(|| "status Self.CapMap is missing or not an object".to_string())?;
    Ok(cap_map.contains_key("funnel"))
}

fn operator_matches_me(op: &str, me: &Me) -> bool {
    me.name.as_deref() == Some(op) || op == me.uid.to_string()
}

/// Whether a failed tailscale command says the daemon is not running.
pub(crate) fn says_not_running(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    [
        "failed to connect to local tailscale",
        "is tailscale running",
        "tailscaled not running",
        "doesn't appear to be running",
    ]
    .iter()
    .any(|m| s.contains(m))
}

/// What one tailscale query gave.
#[derive(Debug)]
pub(crate) enum Probe<T> {
    Read(T),
    NotRunning,
    Unreadable(String),
}

/// The user the check runs as: doctor runs as the hub user.
pub(crate) struct Me {
    pub uid: u32,
    pub name: Option<String>,
}

pub(crate) fn tailscale_verdict(
    serve: Probe<ServeExposure>,
    operator: Probe<Option<String>>,
    funnel_allowed: Probe<bool>,
    me: &Me,
    hub_port: u16,
) -> CheckResult {
    if matches!(serve, Probe::NotRunning) {
        return check(
            "tailscale_exposure",
            Status::Pass,
            "tailscale is installed but tailscaled is not running; nothing is served through it",
        );
    }
    let mut status = Status::Pass;
    let mut parts = Vec::new();
    match &serve {
        Probe::Read(e) if !e.funnel.is_empty() => {
            status = Status::Fail;
            parts.push(format!(
                "Tailscale Funnel publishes the hub's port {hub_port} to the internet: {}; \
                 turn it off (`tailscale funnel reset`, or `tailscale serve` for tailnet-only access)",
                e.funnel.join(", ")
            ));
        }
        Probe::Read(e) if !e.tailnet.is_empty() => {
            parts.push(format!("served to the tailnet only: {}", e.tailnet.join(", ")))
        }
        Probe::Read(_) => parts.push(format!("no serve or funnel entry targets port {hub_port}")),
        Probe::NotRunning => {}
        Probe::Unreadable(why) => {
            status = Status::Warn;
            parts.push(format!("could not read `tailscale serve status`: {why}"));
        }
    }
    match &operator {
        Probe::Read(Some(op)) if operator_matches_me(op, me) => match &funnel_allowed {
            Probe::Read(false) => {
                parts.push(format!(
                    "the tailscale operator is `{op}`, the user this hub runs as, but this tailnet \
                     does not allow Funnel on this machine (no `funnel` attribute in Self.CapMap)"
                ));
            }
            Probe::Read(true) => {
                if status == Status::Pass {
                    status = Status::Warn;
                }
                parts.push(format!(
                    "the tailscale operator is `{op}`, the user this hub runs as, and this tailnet \
                     allows Funnel on this machine: any process of that user, including every agent \
                     command and harness the hub starts, can run `tailscale funnel` and publish a \
                     local port to the internet; remove the `funnel` attribute in the tailnet \
                     policy, clear the operator (`tailscale set --operator=`), or run the hub as \
                     another user"
                ));
            }
            Probe::Unreadable(why) => {
                if status == Status::Pass {
                    status = Status::Warn;
                }
                parts.push(format!(
                    "the tailscale operator is `{op}`, the user this hub runs as, and could not \
                     read `tailscale status --json` to verify Funnel policy ({why}): any process of \
                     that user, including every agent command and harness the hub starts, may be \
                     able to run `tailscale funnel` and publish a local port to the internet; \
                     remove the `funnel` attribute in the tailnet policy, clear the operator \
                     (`tailscale set --operator=`), or run the hub as another user"
                ));
            }
            Probe::NotRunning => {
                if status == Status::Pass {
                    status = Status::Warn;
                }
                parts.push(format!(
                    "the tailscale operator is `{op}`, the user this hub runs as, and tailscaled \
                     stopped responding while checking Funnel policy: verify `tailscale status \
                     --json` (Self.CapMap), remove any `funnel` attribute in the tailnet policy, \
                     clear the operator (`tailscale set --operator=`), or run the hub as another \
                     user"
                ));
            }
        },
        Probe::Read(_) => {}
        Probe::NotRunning => {}
        Probe::Unreadable(why) => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!("could not read `tailscale debug prefs`: {why}"));
        }
    }
    check("tailscale_exposure", status, parts.join("; "))
}

/// `name` on `PATH`, as an executable file.
fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        }
        #[cfg(not(unix))]
        {
            p.is_file()
        }
    })
}

const TAILSCALE_TIMEOUT: Duration = Duration::from_secs(3);

/// Run `bin args` with no stdin and only `PATH` and `HOME` in its
/// environment, killed after `timeout`. `(success, stdout, stderr)`.
fn run_bounded(bin: &Path, args: &[&str], timeout: Duration) -> std::io::Result<(bool, String, String)> {
    let mut cmd = Command::new(bin);
    cmd.args(args).env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for key in ["PATH", "HOME"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    // Each pipe is read on its own thread and handed back over a channel,
    // so a grandchild that keeps a pipe open cannot hold doctor past the
    // deadline. If a pipe does not reach EOF by the deadline, fail closed
    // with TimedOut (reported as Unreadable -> Warn) rather than treating
    // missing output as an empty serve config.
    let drain = |pipe: Option<Box<dyn Read + Send>>, cap: u64| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(p) = pipe {
                let _ = p.take(cap).read_to_end(&mut buf);
            }
            let _ = tx.send(buf);
        });
        rx
    };
    let out = drain(child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>), 1 << 20);
    let err = drain(child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>), 64 << 10);
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let collect = |rx: std::sync::mpsc::Receiver<Vec<u8>>, name: &str| -> std::io::Result<String> {
        let wait = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(200));
        match rx.recv_timeout(wait) {
            Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("reading {name} timed out after {}s", timeout.as_secs()),
            )),
        }
    };
    match status {
        Some(s) => {
            let stdout = collect(out, "stdout")?;
            let stderr = collect(err, "stderr")?;
            Ok((s.success(), stdout, stderr))
        }
        None => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("timed out after {}s", timeout.as_secs()),
        )),
    }
}

/// One read-only tailscale query, parsed.
fn probe<T>(bin: &Path, args: &[&str], parse: impl Fn(&str) -> Result<T, String>) -> Probe<T> {
    probe_with_timeout(bin, args, TAILSCALE_TIMEOUT, parse)
}

fn probe_with_timeout<T>(
    bin: &Path,
    args: &[&str],
    timeout: Duration,
    parse: impl Fn(&str) -> Result<T, String>,
) -> Probe<T> {
    match run_bounded(bin, args, timeout) {
        Ok((true, stdout, _)) => match parse(&stdout) {
            Ok(v) => Probe::Read(v),
            Err(e) => Probe::Unreadable(e),
        },
        Ok((false, _, stderr)) if says_not_running(&stderr) => Probe::NotRunning,
        Ok((false, _, stderr)) => {
            let first = stderr.lines().find(|l| !l.trim().is_empty()).unwrap_or("no output").trim();
            Probe::Unreadable(format!(
                "exited with an error: {}",
                first.chars().take(200).collect::<String>()
            ))
        }
        Err(e) => Probe::Unreadable(e.to_string()),
    }
}

#[cfg(unix)]
fn me() -> Me {
    use std::ffi::CStr;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pwd` and `buf` are valid for writes of their sizes, and
    // `result` is either null or points into `pwd` afterwards.
    let rc = unsafe { libc::getpwuid_r(uid, pwd.as_mut_ptr(), buf.as_mut_ptr(), buf.len(), &mut result) };
    let name = if rc == 0 && !result.is_null() {
        // SAFETY: on success `result` points to `pwd`, whose `pw_name` is a
        // NUL-terminated string inside `buf`, alive here.
        unsafe { CStr::from_ptr((*result).pw_name) }.to_str().ok().map(str::to_string)
    } else {
        None
    };
    Me { uid, name }
}

#[cfg(not(unix))]
fn me() -> Me {
    Me { uid: 0, name: None }
}

/// Funnel to the hub's port, and an operator user equal to the hub user.
pub(crate) fn check_tailscale_exposure(cfg: &Config) -> CheckResult {
    let Some(bin) = find_on_path("tailscale") else {
        return check("tailscale_exposure", Status::Pass, "no `tailscale` on PATH; skipped");
    };
    let port = cfg.bind.port();
    let current = me();
    let serve = probe(&bin, &["serve", "status", "--json"], |s| parse_serve_status(s, port));
    let operator = match serve {
        Probe::NotRunning => Probe::NotRunning,
        _ => probe(&bin, &["debug", "prefs"], parse_operator),
    };
    let funnel_allowed = match &operator {
        Probe::Read(Some(op)) if operator_matches_me(op, &current) => {
            probe(&bin, &["status", "--json"], parse_funnel_allowed)
        }
        Probe::NotRunning => Probe::NotRunning,
        _ => Probe::Read(false),
    };
    tailscale_verdict(serve, operator, funnel_allowed, &current, port)
}

// ---------------------------------------------------------------------------
// exec_posture
// ---------------------------------------------------------------------------

/// Checks whose warning is not about this hub's setup: `exec_posture` warns
/// on every hub of this build, and the `sandbox_*` rows describe other
/// programs' settings. Reported, but not counted by `ua doctor --strict`.
pub(crate) const STANDING_WARNINGS: &[&str] =
    &["exec_posture", harness_sandbox::CODEX_ROW, harness_sandbox::CLAUDE_CODE_ROW];

/// This module's doctor checks, in report order.
pub(crate) fn checks(cfg: &Config) -> Vec<CheckResult> {
    let mut checks = vec![check_workspace_location(cfg), check_tailscale_exposure(cfg), check_exec_posture()];
    checks.extend(harness_sandbox_rows(harness_sandbox::check(&harness_sandbox::Sources::for_this_user())));
    checks
}

/// One row per harness installed for the user doctor runs as; a harness that
/// was not found gets none.
fn harness_sandbox_rows(found: impl IntoIterator<Item = HarnessSandbox>) -> Vec<CheckResult> {
    let row = |h: HarnessSandbox| {
        let status = if h.state? == State::On { Status::Pass } else { Status::Warn };
        Some(check(h.row, status, h.detail))
    };
    found.into_iter().filter_map(row).collect()
}

/// The warnings `ua doctor --strict` counts: every warning except the
/// [`STANDING_WARNINGS`], which this hub's setup cannot fix.
pub(crate) fn strict_warnings(checks: &[CheckResult]) -> usize {
    checks
        .iter()
        .filter(|c| c.status == Status::Warn && !STANDING_WARNINGS.contains(&c.name.as_str()))
        .count()
}

/// Active unisolated subprocess paths started by the hub itself, reported
/// explicitly by `ua doctor` (`exec_posture`) until isolated execution lands
/// (`docs/execution-isolation.md` §3.4 and `#3418`).
pub(crate) const UNISOLATED_EXEC_PATHS: &[&str] = &[
    "dispatch_task harnesses (dispatch/executor.rs)",
    "workspace run_cmd/git/build/lint (workspace/mod.rs)",
    "downstream stdio MCP servers (mcp/gateway.rs)",
    "skill_sources git fetch (skill_sources/fetch.rs)",
];

/// Separate posture note for a node client running on the hub host (which runs
/// under its own OS account rather than the hub's).
pub(crate) const LOCAL_NODE_POSTURE_NOTE: &str = "A node client on this host runs its work under its own \
    account, also without an OS sandbox; give it an account other than the hub's.";

/// What the hub's child processes run with. There is no OS sandbox yet, so
/// this always warns; it enumerates every active unisolated path started by
/// the hub explicitly, notes same-host node clients separately, and says
/// whether the serving process hides its memory.
pub(crate) fn exec_posture_verdict(uid: Option<u32>, undumpable_supported: bool) -> CheckResult {
    let who = uid.map_or_else(|| "the hub's OS user".to_string(), |u| format!("uid {u}"));
    let paths = UNISOLATED_EXEC_PATHS.join("; ");
    let memory = if undumpable_supported {
        "`ua serve` and `ua mcp` mark themselves non-dumpable at startup (PR_SET_DUMPABLE 0), so those \
         children cannot read the hub's /proc environ or memory"
    } else {
        "this platform has no non-dumpable switch here, so those children can inspect the hub process \
         (its environment and memory) with the usual same-user debugging interfaces"
    };
    check(
        "exec_posture",
        Status::Warn,
        format!(
            "plain launcher: unisolated paths running as {who} with the host's network and filesystem: \
             {paths}. There is no OS sandbox, so any of them can read UA_HOME. {memory}. \
             {LOCAL_NODE_POSTURE_NOTE} Run agents under a separate OS user (SECURITY.md)"
        ),
    )
}

pub(crate) fn check_exec_posture() -> CheckResult {
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = Some(unsafe { libc::geteuid() });
    #[cfg(not(unix))]
    let uid = None;
    exec_posture_verdict(uid, crate::harden::UNDUMPABLE_SUPPORTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn a_workspace_inside_home_or_around_it_fails() {
        let home = p("/srv/hub");
        let inside = workspace_verdict(&home, &[("workspace".into(), p("/srv/hub/workspace"))], None);
        assert_eq!(inside.status, Status::Fail);
        assert!(inside.detail.contains("inside UA_HOME"), "{}", inside.detail);
        let around = workspace_verdict(&home, &[("workspace".into(), p("/srv"))], None);
        assert_eq!(around.status, Status::Fail);
        assert!(around.detail.contains("UA_HOME /srv/hub is inside workspace /srv"), "{}", around.detail);
        let same = workspace_verdict(&home, &[("workspace".into(), p("/srv/hub"))], None);
        assert_eq!(same.status, Status::Fail);
        let agent = workspace_verdict(
            &home,
            &[
                ("workspace".into(), p("/srv/hub-workspace")),
                ("agent_workspaces.builder-1".into(), p("/srv/hub/b1")),
            ],
            None,
        );
        assert_eq!(agent.status, Status::Fail);
        assert!(agent.detail.contains("agent_workspaces.builder-1"), "{}", agent.detail);
    }

    #[test]
    fn a_sibling_passes_and_a_leftover_old_default_warns() {
        let home = p("/srv/hub");
        let roots = [("workspace".to_string(), p("/srv/hub-workspace"))];
        // A name that merely starts with the home's name is not inside it.
        assert_eq!(workspace_verdict(&home, &roots, None).status, Status::Pass);
        let legacy = p("/srv/hub/workspace");
        let warn = workspace_verdict(&home, &roots, Some(&legacy));
        assert_eq!(warn.status, Status::Warn);
        assert!(warn.detail.contains("/srv/hub/workspace"), "{}", warn.detail);
    }

    #[test]
    fn the_filesystem_check_resolves_paths_and_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("hub");
        std::fs::create_dir_all(&home).unwrap();
        let mut cfg = Config::for_home(&home);
        assert_eq!(check_workspace_location(&cfg).status, Status::Pass);
        // A denied agent has no workspace, whatever the case of `deny`.
        cfg.agent_workspaces.insert("builder-1".into(), " DENY ".into());
        assert_eq!(check_workspace_location(&cfg).status, Status::Pass);
        // An empty old default is ignored; a non-empty one warns.
        std::fs::create_dir_all(home.join("workspace")).unwrap();
        assert_eq!(check_workspace_location(&cfg).status, Status::Pass);
        std::fs::write(home.join("workspace/notes.txt"), b"x").unwrap();
        assert_eq!(check_workspace_location(&cfg).status, Status::Warn);
        // Explicitly configured there: inside UA_HOME, through `..` too.
        cfg.workspace = Some(dir.path().join("other/../hub/workspace"));
        assert_eq!(check_workspace_location(&cfg).status, Status::Fail);
        // A symlink outside that points inside is caught once resolved,
        // including when `..` follows the symlink (both existing and
        // not-yet-existing targets).
        #[cfg(unix)]
        {
            let outside = dir.path().join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let link = outside.join("link");
            std::os::unix::fs::symlink(home.join("workspace"), &link).unwrap();
            cfg.workspace = Some(link.clone());
            assert_eq!(check_workspace_location(&cfg).status, Status::Fail);
            // `outside/link/..` resolves through `link` to `UA_HOME` itself,
            // not lexically to `outside`.
            cfg.workspace = Some(link.join(".."));
            assert_eq!(check_workspace_location(&cfg).status, Status::Fail);
            // Same when a non-existent leaf follows `..`.
            cfg.workspace = Some(link.join("../new-workspace"));
            assert_eq!(check_workspace_location(&cfg).status, Status::Fail);
            // A dangling symlink into UA_HOME (target does not exist yet),
            // both absolute and relative, is still caught.
            let dangling_abs = outside.join("dangling-abs");
            std::os::unix::fs::symlink(home.join("future-ws"), &dangling_abs).unwrap();
            cfg.workspace = Some(dangling_abs);
            assert_eq!(check_workspace_location(&cfg).status, Status::Fail);
            let dangling_rel = outside.join("dangling-rel");
            std::os::unix::fs::symlink(Path::new("../hub/future-rel/sub"), &dangling_rel).unwrap();
            cfg.workspace = Some(dangling_rel);
            assert_eq!(check_workspace_location(&cfg).status, Status::Fail);
            // A symlink loop terminates cleanly without hanging.
            let loop_a = outside.join("loop-a");
            let loop_b = outside.join("loop-b");
            std::os::unix::fs::symlink(&loop_b, &loop_a).unwrap();
            std::os::unix::fs::symlink(&loop_a, &loop_b).unwrap();
            let _ = resolve(&loop_a);
        }
    }

    #[test]
    fn relative_workspace_paths_resolve_against_ua_home() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("hub");
        std::fs::create_dir_all(&home).unwrap();
        // Relative `workspace` resolves inside `UA_HOME` regardless of doctor's cwd.
        let mut cfg = Config::for_home(&home);
        cfg.workspace = Some(PathBuf::from("ws"));
        let res = check_workspace_location(&cfg);
        assert_eq!(res.status, Status::Fail, "{}", res.detail);
        assert!(res.detail.contains("inside UA_HOME"), "{}", res.detail);

        // Relative `agent_workspaces.<label>` resolves inside `UA_HOME` too.
        let mut cfg = Config::for_home(&home);
        cfg.agent_workspaces.insert("builder-1".into(), "ws".into());
        let res = check_workspace_location(&cfg);
        assert_eq!(res.status, Status::Fail, "{}", res.detail);
        assert!(res.detail.contains("agent_workspaces.builder-1"), "{}", res.detail);

        // Relative sibling (`../hub-ws`) resolves outside `UA_HOME` -> Pass.
        let mut cfg = Config::for_home(&home);
        cfg.workspace = Some(PathBuf::from("../hub-ws"));
        cfg.agent_workspaces.insert("builder-1".into(), "../agent-ws".into());
        assert_eq!(check_workspace_location(&cfg).status, Status::Pass);
    }

    #[cfg(unix)]
    #[test]
    fn timed_out_tailscale_stdout_read_warns_instead_of_passing() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("tailscale");
        // Stand-in tailscale that exits 0 immediately while a background
        // grandchild keeps stdout open past the deadline.
        std::fs::write(&bin, "#!/bin/sh\nsleep 2 &\nexit 0\n").unwrap();
        let mut perms = std::fs::metadata(&bin).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&bin, perms).unwrap();

        let timeout = Duration::from_millis(250);
        let serve = probe_with_timeout(&bin, &["serve", "status", "--json"], timeout, |s| {
            parse_serve_status(s, 8765)
        });
        assert!(
            matches!(serve, Probe::Unreadable(_)),
            "timed-out stdout pipe must be Unreadable, not empty Pass: {serve:?}"
        );
        let verdict = tailscale_verdict(
            serve,
            Probe::Read(None),
            Probe::Read(false),
            &Me { uid: 1000, name: None },
            8765,
        );
        assert_eq!(verdict.status, Status::Warn, "{}", verdict.detail);
        assert!(verdict.detail.contains("timed out"), "{}", verdict.detail);
    }

    #[test]
    fn serve_targets_resolve_to_ports() {
        assert_eq!(target_port("http://127.0.0.1:8765"), Some(8765));
        assert_eq!(target_port("http://localhost:8765/api"), Some(8765));
        assert_eq!(target_port("127.0.0.1:8765"), Some(8765));
        assert_eq!(target_port("8765"), Some(8765));
        assert_eq!(target_port("http://[::1]:8765/"), Some(8765));
        assert_eq!(target_port("https+insecure://localhost"), Some(443));
        assert_eq!(target_port("http://localhost"), Some(80));
        assert_eq!(target_port("/var/www"), None);
    }

    // Hand-built in the shape `tailscale serve status --json` prints.
    const FUNNELED: &str = r#"{
        "TCP": {"443": {"HTTPS": true}, "10000": {"TCPForward": "127.0.0.1:8765"}},
        "Web": {
            "hub.example.com:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8765"}}},
            "hub.example.com:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:3000"}}}
        },
        "AllowFunnel": {"hub.example.com:443": true}
    }"#;

    #[test]
    fn funnel_to_the_hub_port_is_found() {
        let e = parse_serve_status(FUNNELED, 8765).unwrap();
        assert_eq!(e.funnel, vec!["https://hub.example.com:443/ -> http://127.0.0.1:8765".to_string()]);
        assert_eq!(e.tailnet, vec!["tcp :10000 -> 127.0.0.1:8765".to_string()]);
        // Another port: nothing reaches it.
        assert_eq!(parse_serve_status(FUNNELED, 9999).unwrap(), ServeExposure::default());
        // Funnel off, same handlers: tailnet only.
        let tailnet = FUNNELED.replace("\"hub.example.com:443\": true", "\"hub.example.com:443\": false");
        let e = parse_serve_status(&tailnet, 8765).unwrap();
        assert!(e.funnel.is_empty());
        assert_eq!(e.tailnet.len(), 2);
        // A TCP forward on a funneled port is published too.
        let tcp = r#"{"TCP": {"443": {"TCPForward": "localhost:8765"}}, "AllowFunnel": {"hub.example.com:443": true}}"#;
        assert_eq!(
            parse_serve_status(tcp, 8765).unwrap().funnel,
            vec!["tcp :443 -> localhost:8765".to_string()]
        );
        // Foreground sessions carry their own config.
        let fg = format!(r#"{{"Foreground": {{"session-1": {FUNNELED}}}}}"#);
        assert_eq!(parse_serve_status(&fg, 8765).unwrap().funnel.len(), 1);
        // No config at all, and junk.
        assert_eq!(parse_serve_status("", 8765).unwrap(), ServeExposure::default());
        assert_eq!(parse_serve_status("{}", 8765).unwrap(), ServeExposure::default());
        assert!(parse_serve_status("not json", 8765).is_err());
        assert!(parse_serve_status("[]", 8765).is_err());
    }

    #[test]
    fn operator_user_is_read_from_prefs() {
        assert_eq!(
            parse_operator(r#"{"OperatorUser": "hubuser", "WantRunning": true}"#).unwrap(),
            Some("hubuser".into())
        );
        assert_eq!(parse_operator(r#"{"OperatorUser": ""}"#).unwrap(), None);
        assert_eq!(parse_operator(r#"{"WantRunning": true}"#).unwrap(), None);
        assert!(parse_operator(r#"{"OperatorUser": 5}"#).is_err());
        assert!(parse_operator("nope").is_err());
    }

    #[test]
    fn funnel_attribute_is_read_from_status_cap_map() {
        // Present with null value (Tailscale's NodeCapMap shape for boolean node attrs)
        // or an array value -> allowed.
        assert!(parse_funnel_allowed(r#"{"Self": {"CapMap": {"https": null, "funnel": null}}}"#).unwrap());
        assert!(parse_funnel_allowed(r#"{"Self": {"CapMap": {"funnel": []}}}"#).unwrap());
        // Absent -> not allowed.
        assert!(
            !parse_funnel_allowed(
                r#"{"Self": {"CapMap": {"https": null, "https://tailscale.com/cap/file-sharing": null}}}"#
            )
            .unwrap()
        );
        assert!(!parse_funnel_allowed(r#"{"Self": {"CapMap": {}}}"#).unwrap());
        // Missing Self / CapMap or invalid JSON -> Err (caller fails closed).
        assert!(parse_funnel_allowed(r#"{"Self": {}}"#).is_err());
        assert!(parse_funnel_allowed(r#"{"Self": {"CapMap": null}}"#).is_err());
        assert!(parse_funnel_allowed(r#"{}"#).is_err());
        assert!(parse_funnel_allowed("not json").is_err());
    }

    #[test]
    fn not_running_is_recognised() {
        assert!(says_not_running(
            "failed to connect to local tailscaled; it doesn't appear to be running (sudo systemctl start tailscaled ?)"
        ));
        assert!(says_not_running(
            "Failed to connect to local Tailscale daemon for /localapi/v0/status; not running?"
        ));
        assert!(!says_not_running("Access denied: serve config denied"));
    }

    #[test]
    fn the_tailscale_verdict() {
        let me = Me { uid: 1000, name: Some("hubuser".into()) };
        let funnel = || ServeExposure {
            funnel: vec!["https://h:443/ -> http://127.0.0.1:8765".into()],
            tailnet: vec![],
        };

        let v = tailscale_verdict(Probe::Read(funnel()), Probe::Read(None), Probe::Read(false), &me, 8765);
        assert_eq!(v.status, Status::Fail);
        assert!(v.detail.contains("Funnel"), "{}", v.detail);

        // Operator equal to the hub user with `funnel` granted in CapMap: warn,
        // by name or by uid, naming tailnet policy removal as the first fix.
        let v = tailscale_verdict(
            Probe::Read(ServeExposure::default()),
            Probe::Read(Some("hubuser".into())),
            Probe::Read(true),
            &me,
            8765,
        );
        assert_eq!(v.status, Status::Warn);
        assert!(v.detail.contains("operator") && v.detail.contains("tailnet policy"), "{}", v.detail);
        let v = tailscale_verdict(
            Probe::Read(ServeExposure::default()),
            Probe::Read(Some("1000".into())),
            Probe::Read(true),
            &me,
            8765,
        );
        assert_eq!(v.status, Status::Warn);

        // Operator equal to the hub user when tailnet does NOT allow Funnel:
        // pass, note the policy, and still report tailnet-only serve entries.
        let v = tailscale_verdict(
            Probe::Read(ServeExposure::default()),
            Probe::Read(Some("hubuser".into())),
            Probe::Read(false),
            &me,
            8765,
        );
        assert_eq!(v.status, Status::Pass, "{}", v.detail);
        assert!(v.detail.contains("does not allow Funnel"), "{}", v.detail);

        let tailnet_with_op =
            ServeExposure { funnel: vec![], tailnet: vec!["tcp :1 -> 127.0.0.1:8765".into()] };
        let v = tailscale_verdict(
            Probe::Read(tailnet_with_op),
            Probe::Read(Some("hubuser".into())),
            Probe::Read(false),
            &me,
            8765,
        );
        assert_eq!(v.status, Status::Pass, "{}", v.detail);
        assert!(
            v.detail.contains("tailnet only") && v.detail.contains("does not allow Funnel"),
            "{}",
            v.detail
        );

        // Operator equal to the hub user when `tailscale status --json` cannot
        // be read: fail closed (warn).
        let v = tailscale_verdict(
            Probe::Read(ServeExposure::default()),
            Probe::Read(Some("hubuser".into())),
            Probe::Unreadable("status denied".into()),
            &me,
            8765,
        );
        assert_eq!(v.status, Status::Warn, "{}", v.detail);
        assert!(v.detail.contains("status denied"), "{}", v.detail);

        // Both active funnel and operator with funnel capability: Fail stands
        // and both are named.
        let v = tailscale_verdict(
            Probe::Read(funnel()),
            Probe::Read(Some("hubuser".into())),
            Probe::Read(true),
            &me,
            8765,
        );
        assert_eq!(v.status, Status::Fail);
        assert!(v.detail.contains("Funnel") && v.detail.contains("operator"), "{}", v.detail);

        // Another operator, nothing served: pass.
        let v = tailscale_verdict(
            Probe::Read(ServeExposure::default()),
            Probe::Read(Some("admin".into())),
            Probe::Read(true),
            &me,
            8765,
        );
        assert_eq!(v.status, Status::Pass);
        // Tailnet-only serve of the hub: pass, and said.
        let tailnet = ServeExposure { funnel: vec![], tailnet: vec!["tcp :1 -> 127.0.0.1:8765".into()] };
        let v = tailscale_verdict(Probe::Read(tailnet), Probe::Read(None), Probe::Read(false), &me, 8765);
        assert_eq!(v.status, Status::Pass);
        assert!(v.detail.contains("tailnet only"), "{}", v.detail);

        // Not running: pass. Unreadable: warn, never fail.
        let v = tailscale_verdict(Probe::NotRunning, Probe::NotRunning, Probe::NotRunning, &me, 8765);
        assert_eq!(v.status, Status::Pass);
        let v = tailscale_verdict(
            Probe::Unreadable("denied".into()),
            Probe::Unreadable("denied".into()),
            Probe::Unreadable("denied".into()),
            &me,
            8765,
        );
        assert_eq!(v.status, Status::Warn);
        let v = tailscale_verdict(
            Probe::Read(ServeExposure::default()),
            Probe::Unreadable("denied".into()),
            Probe::Read(false),
            &me,
            8765,
        );
        assert_eq!(v.status, Status::Warn);
    }

    #[test]
    fn strict_counts_every_warning_but_the_standing_one() {
        let checks = [
            exec_posture_verdict(Some(1000), true),
            check("permissions", Status::Pass, ""),
            check("other", Status::Fail, ""),
        ];
        assert_eq!(strict_warnings(&checks), 0);
        let checks = [exec_posture_verdict(None, false), check("permissions", Status::Warn, "")];
        assert_eq!(strict_warnings(&checks), 1);
    }

    #[test]
    fn harness_sandbox_rows_warn_unless_on_and_never_fail_strict() {
        let found = |row, state| HarnessSandbox { row, state, detail: "d".into() };
        let status = |state| {
            let rows = harness_sandbox_rows([found(harness_sandbox::CODEX_ROW, Some(state))]);
            assert_eq!(strict_warnings(&rows), 0);
            rows[0].status
        };
        assert_eq!(status(State::On), Status::Pass);
        for state in [State::Partial, State::Off, State::Unknown] {
            assert_eq!(status(state), Status::Warn, "{state:?}");
        }
        assert!(harness_sandbox_rows([found(harness_sandbox::CLAUDE_CODE_ROW, None)]).is_empty());
        for (row, _) in harness_sandbox::ROWS {
            assert!(STANDING_WARNINGS.contains(&row), "{row}");
        }
    }

    #[test]
    fn the_exec_posture_always_warns_and_says_what_protects_the_hub() {
        let linux = exec_posture_verdict(Some(1000), true);
        assert_eq!(linux.status, Status::Warn);
        assert!(
            linux.detail.contains("uid 1000") && linux.detail.contains("no OS sandbox"),
            "{}",
            linux.detail
        );
        assert!(linux.detail.contains("non-dumpable"), "{}", linux.detail);
        for path in UNISOLATED_EXEC_PATHS {
            assert!(linux.detail.contains(path), "missing unisolated path `{path}` in {}", linux.detail);
            assert!(
                !path.contains("node"),
                "same-host node client must not be grouped under hub-uid UNISOLATED_EXEC_PATHS: {path}"
            );
            assert!(!path.contains("RR5"), "doctor output must not expose internal risk codes: {path}");
        }
        assert!(
            linux.detail.contains(LOCAL_NODE_POSTURE_NOTE),
            "missing separate local-node posture sentence in {}",
            linux.detail
        );
        let other = exec_posture_verdict(None, false);
        assert_eq!(other.status, Status::Warn);
        assert!(other.detail.contains("no non-dumpable switch"), "{}", other.detail);
    }
}
