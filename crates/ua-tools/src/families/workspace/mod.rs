//! Workspace family: sandboxed files (`fs_*`), allowlisted commands
//! (`run_cmd*`) and git (`git_*`).
//!
//! Every path goes through `ua_core::safety`. Reads resolve inside the
//! workspace root or, for absolute paths, one of `cfg.read_roots`; writes,
//! commands and git stay inside the workspace root. The `fs_*` tools (and
//! `read_image`) then open through `beneath`, relative to a descriptor of the
//! canonical root and without following symlinks, so a directory swapped for
//! a link between the check and the open cannot carry the access outside. `cfg.agent_workspaces`
//! can give an agent its own root, or `deny` to refuse it every tool here.
//!
//! Programs run with `tokio::process`, never a shell, in their own process
//! group (`Command::process_group(0)`). On timeout the whole group is killed
//! with one `killpg(SIGKILL)`, so grandchildren cannot outlive the call or
//! keep the output pipes open. This needs only `libc` (already in the
//! dependency graph through tokio) and keeps output capping in our code.

pub(crate) mod beneath;
mod fs;
mod git;
pub mod outputs;
mod shell;

pub(crate) use fs::{ReadRefusal, guard_configured_hooks, guard_configured_hooks_dir, read_regular};
pub(crate) use shell::ScratchHome;
pub use shell::{
    RUN_CACHE_MAX_AGE, ancestor_cargo_configs, cargo_config_warning, prune_run_caches, sweep_run_homes,
    warm_host_rust,
};

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};
use ua_core::{UaError, UaResult};
use ua_store::{EventInput, ledger};

use crate::registry::{Registry, ToolCtx};

pub fn register(r: &mut Registry) {
    fs::register(r);
    git::register(r);
    shell::register(r);
    outputs::register(r);
}

/// The roots one caller works in.
#[derive(Debug, Clone)]
pub(crate) struct Sandbox {
    /// Canonical workspace root: reads, writes, commands and git.
    pub root: PathBuf,
    /// Canonical extra read-only roots that exist on this host.
    pub read_roots: Vec<PathBuf>,
}

impl Sandbox {
    /// Workspace root first, then the read roots.
    pub fn all_read_roots(&self) -> Vec<PathBuf> {
        let mut v = vec![self.root.clone()];
        v.extend(self.read_roots.iter().filter(|r| **r != self.root).cloned());
        v
    }

    /// `p` relative to the root that contains it, for events and results.
    pub fn rel(&self, p: &Path) -> String {
        for root in std::iter::once(&self.root).chain(self.read_roots.iter()) {
            if let Ok(rest) = p.strip_prefix(root) {
                let s = rest.to_string_lossy();
                return if s.is_empty() { ".".into() } else { s.into_owned() };
            }
        }
        p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

/// The refusal of a hub workspace path to another organization's caller.
pub(crate) fn workspace_org_unsupported() -> UaError {
    UaError::denied(
        "org_unsupported",
        "the hub workspace belongs to the default organization, and this organization has no workspace \
         configured; no file was read or written and no command ran",
    )
}

/// Whether canonical organization root `canonical_root` for `org_id` overlaps
/// any canonical hub-side path or any other existing organization's canonical
/// root (`docs/org-workspaces.md`, task #3101). Another organization's root
/// that does not exist on disk counts as non-overlapping (the load check
/// already compared it lexically).
pub(crate) fn org_root_overlaps_canonical(
    cfg: &ua_core::Config,
    org_id: &str,
    canonical_root: &Path,
) -> bool {
    for (_, hub_path) in cfg.hub_side_paths() {
        match ua_core::safety::canonicalize_lenient(&hub_path) {
            Ok(hp) if canonical_root.starts_with(&hp) || hp.starts_with(canonical_root) => {
                return true;
            }
            Ok(_) => {}
            Err(_) => return true,
        }
    }
    for (other_org, other_path) in &cfg.org_workspaces {
        if other_org == org_id {
            continue;
        }
        let expanded = expand_tilde(&other_path.to_string_lossy());
        if let Ok(other_canon) = expanded.canonicalize()
            && (canonical_root.starts_with(&other_canon) || other_canon.starts_with(canonical_root))
        {
            return true;
        }
    }
    false
}

/// Resolve the default organization's sandbox only, refusing every other
/// organization with `org_unsupported`. Used by program-running and hub-host
/// tools (`run_cmd`, code indexing/lint/media/devservers,
/// `cleanup_stale_worktrees`, skill sources/drift; `docs/org-workspaces.md`,
/// task #3101).
pub(crate) fn sandbox_default_only(ctx: &ToolCtx) -> UaResult<Sandbox> {
    if ctx.caller.org_id != ua_core::DEFAULT_ORG {
        return Err(workspace_org_unsupported());
    }
    default_sandbox(ctx)
}

fn default_sandbox(ctx: &ToolCtx) -> UaResult<Sandbox> {
    let cfg = ctx.hub.cfg();
    let configured = match cfg.agent_workspaces.get(&ctx.caller.label) {
        Some(v) if v.trim().eq_ignore_ascii_case("deny") => {
            return Err(UaError::denied(
                "workspace_denied",
                format!(
                    "hub-mediated filesystem, command and git access is denied for agent {:?}",
                    ctx.caller.label
                ),
            ));
        }
        Some(v) => expand_tilde(v.trim()),
        None => cfg.workspace_root(),
    };
    let root = configured
        .canonicalize()
        .map_err(|_| UaError::not_found("the workspace root does not exist on this host"))?;
    let read_roots = cfg.read_roots.iter().filter_map(|r| r.canonicalize().ok()).collect();
    Ok(Sandbox { root, read_roots })
}

/// Every canonical workspace root configured for the default organization: the
/// default root and each per-agent root that is not `deny`. Then those that
/// cannot be resolved now, as configured: a disk may not be mounted.
pub(crate) fn default_org_roots(cfg: &ua_core::Config) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let agents = cfg.agent_workspaces.values().map(|v| v.trim());
    let (mut roots, mut unresolved) = (Vec::new(), Vec::new());
    for r in std::iter::once(cfg.workspace_root())
        .chain(agents.filter(|v| !v.eq_ignore_ascii_case("deny")).map(expand_tilde))
    {
        match r.canonicalize() {
            Ok(r) => roots.push(r),
            Err(_) => unresolved.push(r),
        }
    }
    (roots, unresolved)
}

/// Resolve the caller's sandbox for file and git tools (`docs/org-workspaces.md`,
/// task #3101).
///
/// The default organization uses `workspace_root`, `read_roots`, and
/// `agent_workspaces`. Any other organization uses its operator-configured
/// `[org_workspaces]` entry alone (empty `read_roots`, no `agent_workspaces`),
/// canonicalized and re-checked against canonical hub-side paths and every
/// other organization's canonical root on every call. An organization with no
/// entry keeps `workspace_org_unsupported()`.
pub(crate) fn sandbox(ctx: &ToolCtx) -> UaResult<Sandbox> {
    let cfg = ctx.hub.cfg();
    if ctx.caller.org_id == ua_core::DEFAULT_ORG {
        return default_sandbox(ctx);
    }
    Ok(Sandbox { root: org_workspace_root(cfg, &ctx.caller.org_id)?, read_roots: Vec::new() })
}

/// The canonical `[org_workspaces]` root of an organization other than the
/// default, checked against every other configured path.
pub(crate) fn org_workspace_root(cfg: &ua_core::Config, org_id: &str) -> UaResult<PathBuf> {
    let Some(raw) = cfg.org_workspaces.get(org_id) else {
        return Err(workspace_org_unsupported());
    };
    let configured = expand_tilde(&raw.to_string_lossy());
    if !configured.is_absolute() {
        return Err(UaError::denied(
            "org_workspace_overlap",
            "this organization's workspace root is invalid on this host; no file was read or written and no command ran",
        ));
    }
    let root = configured
        .canonicalize()
        .map_err(|_| UaError::not_found("this organization's workspace root does not exist on this host"))?;
    if org_root_overlaps_canonical(cfg, org_id, &root) {
        return Err(UaError::denied(
            "org_workspace_overlap",
            "this organization's workspace root overlaps another configured path on this host; no file was read or written and no command ran",
        ));
    }
    Ok(root)
}

/// Append one ledger event attributed to the caller on the caller's own
/// organization ledger.
pub(crate) async fn record(ctx: &ToolCtx, channel: &'static str, payload: Value) -> UaResult<()> {
    record_with(ctx, channel, payload, |_, _| Ok(())).await
}

/// [`record`], then `then` in the same write transaction with the event's
/// organization. Returns what `then` returns.
pub(crate) async fn record_with<T: Send + 'static>(
    ctx: &ToolCtx,
    channel: &'static str,
    payload: Value,
    then: impl FnOnce(&mut ua_store::WriteTx<'_>, &str) -> UaResult<T> + Send + 'static,
) -> UaResult<T> {
    let by = ctx.caller.label.clone();
    let org = ctx.caller.org_id.clone();
    let row_org = org.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            ledger::append(tx, EventInput::new(org, channel, payload).by(by))?;
            then(tx, &row_org)
        })
        .await
}

/// Hex SHA-256 of some bytes.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}

/// Captured result of one program run.
#[derive(Debug, Default)]
pub(crate) struct RunOutput {
    /// Exit code; `-N` when killed by signal N, `-1` on timeout.
    pub exit_code: i32,
    /// At most `cap` bytes of stdout.
    pub stdout: Vec<u8>,
    /// At most `cap` bytes of stderr.
    pub stderr: Vec<u8>,
    /// Bytes the program wrote to stdout, including those past the cap.
    pub stdout_total: usize,
    pub stderr_total: usize,
    pub timed_out: bool,
}

type Sink = Arc<Mutex<(Vec<u8>, usize)>>;

async fn drain<R: AsyncRead + Unpin>(mut r: R, cap: usize, sink: Sink) {
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let Ok(mut s) = sink.lock() else { break };
                s.1 += n;
                if s.0.len() < cap {
                    let take = (cap - s.0.len()).min(n);
                    s.0.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
}

#[cfg(unix)]
fn kill_group(pid: Option<u32>) {
    if let Some(pid) = pid.and_then(|p| libc::pid_t::try_from(p).ok())
        && pid > 0
    {
        // SAFETY: killpg only sends a signal. The group id is the pid of a
        // child we spawned as group leader and have not reaped yet (or whose
        // group still has members), so it cannot name an unrelated group.
        unsafe {
            libc::killpg(pid, libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
fn kill_group(_pid: Option<u32>) {}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(c) = status.code() {
        return c;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return -sig;
        }
    }
    -1
}

/// Run `program` with `args` in `cwd` with exactly `env` (the parent
/// environment is not inherited), no stdin, a timeout and a per-stream
/// output cap. Output past the cap is read and discarded so the program never
/// blocks on a full pipe. `Err` only when the program could not be started.
///
/// The process group is killed on timeout, and when something left in it
/// still holds the output pipes after the program exits. A detached child
/// that closed its pipes survives a normal exit; [`run_program_contained`]
/// kills the group after every exit.
pub(crate) async fn run_program(
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
    timeout: Duration,
    cap: usize,
) -> std::io::Result<RunOutput> {
    run(program, args, cwd, env, timeout, cap, false).await
}

/// [`run_program`], and the program's process group is also killed when the
/// program exits on its own, so nothing it started (even a detached child
/// with its pipes closed) outlives the call. The leader is not reaped until
/// after the kill, so its pid still names the group and cannot have been
/// reused. For programs whose children have no business outliving them.
pub(crate) async fn run_program_contained(
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
    timeout: Duration,
    cap: usize,
) -> std::io::Result<RunOutput> {
    run(program, args, cwd, env, timeout, cap, true).await
}

/// Block until the child `pid` has exited, without reaping it
/// (`waitid(WEXITED | WNOWAIT)`), so its pid keeps naming its group.
#[cfg(unix)]
async fn exited_unreaped(pid: u32) {
    use rustix::process::{Pid, WaitId, WaitIdOptions};
    let Some(pid) = libc::pid_t::try_from(pid).ok().and_then(Pid::from_raw) else { return };
    let _ = ua_store::hold::spawn_blocking(move || {
        loop {
            match rustix::process::waitid(WaitId::Pid(pid), WaitIdOptions::EXITED | WaitIdOptions::NOWAIT) {
                Err(rustix::io::Errno::INTR) => continue,
                // Exited (left unreaped), or no longer our child: done either way.
                _ => return,
            }
        }
    })
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run(
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
    timeout: Duration,
    cap: usize,
    contained: bool,
) -> std::io::Result<RunOutput> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = cmd.spawn()?;
    let pid = child.id();

    let out_sink: Sink = Arc::default();
    let err_sink: Sink = Arc::default();
    let mut readers = Vec::new();
    if let Some(o) = child.stdout.take() {
        readers.push(tokio::spawn(drain(o, cap, out_sink.clone())));
    }
    if let Some(e) = child.stderr.take() {
        readers.push(tokio::spawn(drain(e, cap, err_sink.clone())));
    }

    // Contained: wait for the exit without reaping, kill the group while the
    // leader's pid still names it, then reap below.
    #[cfg(unix)]
    let timeout = match (contained, pid) {
        (true, Some(p)) => {
            let started = tokio::time::Instant::now();
            if tokio::time::timeout(timeout, exited_unreaped(p)).await.is_ok() {
                kill_group(pid);
            }
            timeout.saturating_sub(started.elapsed())
        }
        _ => timeout,
    };
    #[cfg(not(unix))]
    let _ = contained;
    let (code, timed_out) = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => (exit_code(status), false),
        Ok(Err(e)) => {
            kill_group(pid);
            return Err(e);
        }
        Err(_) => {
            // Not reaped yet, so the group id is still ours.
            kill_group(pid);
            let _ = child.kill().await;
            (-1, true)
        }
    };

    // A grandchild may still hold the pipes open. Give the readers one shared
    // moment (not one per stream), then kill what is left of the group and
    // give them one more before they stop reading.
    let grace = || tokio::time::Instant::now() + Duration::from_secs(2);
    let deadline = grace();
    let mut pending = Vec::new();
    for mut h in readers {
        if tokio::time::timeout_at(deadline, &mut h).await.is_err() {
            pending.push(h);
        }
    }
    if !pending.is_empty() {
        kill_group(pid);
        let deadline = grace();
        for mut h in pending {
            if tokio::time::timeout_at(deadline, &mut h).await.is_err() {
                h.abort();
            }
        }
    }

    let take = |s: &Sink| s.lock().map(|g| (g.0.clone(), g.1)).unwrap_or_default();
    let (stdout, stdout_total) = take(&out_sink);
    let (stderr, stderr_total) = take(&err_sink);
    Ok(RunOutput { exit_code: code, stdout, stderr, stdout_total, stderr_total, timed_out })
}

/// The minimal environment child programs get: PATH, HOME and LANG.
pub(crate) fn base_env() -> Vec<(String, String)> {
    let get = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
    vec![
        ("PATH".into(), get("PATH", "/usr/bin:/bin:/usr/local/bin")),
        ("HOME".into(), get("HOME", "")),
        ("LANG".into(), get("LANG", "C.UTF-8")),
    ]
}

/// `base_env` plus settings that keep git from discovering a bare repository
/// an agent laid out, starting a filesystem monitor, or prompting.
pub(crate) fn git_env() -> Vec<(String, String)> {
    let mut env = base_env();
    for (k, v) in [
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_CONFIG_COUNT", "2"),
        ("GIT_CONFIG_KEY_0", "safe.bareRepository"),
        ("GIT_CONFIG_VALUE_0", "explicit"),
        ("GIT_CONFIG_KEY_1", "core.fsmonitor"),
        ("GIT_CONFIG_VALUE_1", "false"),
    ] {
        env.push((k.into(), v.into()));
    }
    env
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A shell that starts a detached child (pipes closed) and exits: the
    /// child's process group, which is the shell's, is still alive.
    async fn detached(contained: bool) -> rustix::process::Pid {
        let args: Vec<String> =
            ["-c", "sleep 30 >/dev/null 2>&1 </dev/null & echo $!"].iter().map(|s| s.to_string()).collect();
        let dir = std::env::temp_dir();
        let timeout = Duration::from_secs(20);
        let out = if contained {
            run_program_contained("sh", &args, &dir, &base_env(), timeout, 4096).await
        } else {
            run_program("sh", &args, &dir, &base_env(), timeout, 4096).await
        }
        .unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(!out.timed_out);
        let child: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        rustix::process::Pid::from_raw(child).unwrap()
    }

    /// Whether `pid` is gone within a few seconds (an orphan is reaped by
    /// init after the kill, so allow it a moment).
    async fn gone(pid: rustix::process::Pid) -> bool {
        for _ in 0..50 {
            if rustix::process::test_kill_process(pid).is_err() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    #[tokio::test]
    async fn contained_runs_kill_a_detached_child_after_a_normal_exit() {
        let pid = detached(true).await;
        assert!(gone(pid).await, "the detached child outlived a contained run");
    }

    #[tokio::test]
    async fn plain_runs_leave_a_detached_child_that_closed_its_pipes() {
        let pid = detached(false).await;
        let alive = rustix::process::test_kill_process(pid).is_ok();
        // Clean up whatever the plain run left behind.
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        assert!(alive, "run_program's documented behaviour changed; update its doc comment");
    }
}
