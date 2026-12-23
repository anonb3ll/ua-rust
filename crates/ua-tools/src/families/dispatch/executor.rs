//! The executor: starts a harness as a child process for a run, supervises
//! it, and reports its exit.
//!
//! - No shell: `argv[0]` is executed directly, placeholders are substituted
//!   literally into single arguments.
//! - The child environment is built from an allowlist ([`child_env`]); the
//!   hub's own secrets are never passed. A harness with `pass_agent_token`
//!   gets the run's own session credential as `UA_AGENT_BEARER_TOKEN`
//!   ([`super::credential`]), never the agent's static bearer.
//! - The child leads its own process group. Timeout and cancel kill the whole
//!   group.
//! - Combined stdout/stderr go to `$UA_HOME/runs/<run_id>.log`, capped at the
//!   harness's `output_cap_bytes`; the rest is read and discarded so the
//!   child never blocks on a full pipe. The tail of standard error (and, for
//!   a harness with `quota_json_errors`, of standard output) is also kept
//!   apart in memory, so a quota signal is read from the stream the harness
//!   declared, never from the model's text ([`quota_line`]).
//! - The program is the absolute path the approval bound
//!   ([`resolve_program`]), not a name looked up again at launch.
//! - The run log directory is created 0700 and each log 0600.
//! - Every supervisor runs in one [`TaskTracker`]. On a hub shutdown
//!   ([`drain_supervisors`]) runs get until shortly before the deadline to
//!   finish; then each live child's group gets SIGTERM, SIGKILL after
//!   [`TERM_GRACE`], a final SIGKILL sweep for any grandchild left in the
//!   group, and the run is recorded `retryable` with failure reason and
//!   receipt source `hub_shutdown`, so it can be resumed.
//! - Children this process started are kept in an in-process registry keyed
//!   by run id and are signalled directly. A process group recorded by an
//!   earlier hub process is signalled only when it is proven to be that
//!   run's orphan ([`orphan_proof`]): on Linux and macOS the recorded child
//!   must still be the same process (start time) in the same group, or have
//!   exited while a member of its group lives on, and the hub process that
//!   started it must be gone. A run is reported stopped only when its whole
//!   group is empty. Anything short of that proof is reported as `not_ours`
//!   (cessation unknown) and nothing is signalled.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use ua_core::config::HarnessConfig;
use ua_core::{Config, UaError, UaResult};

use super::credential::MintOutcome;
pub use super::procinfo::{ProcIdentity, proc_identity};
use super::procinfo::{group_alive, kill_group, pid_alive, term_group};
use super::{
    Edge, ExitInfo, Outcome, Run, after_seconds, load_run, now, record_transition, refusal, transition,
};
use crate::hub::Hub;
use tokio_util::task::TaskTracker;

/// Parent environment names any child may inherit.
pub const SAFE_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "TERM",
    "COLORTERM",
    "TZ",
    "XDG_RUNTIME_DIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
];

/// Names never passed to a child, even when a harness lists them: the hub's
/// own credentials and the parent's agent socket.
pub const DENY_ENV: &[&str] = &[
    "UA_AGENT_TOKENS",
    "UA_MANAGED_SECRET_KEY",
    "UA_MANAGED_SECRET_KEYS",
    "UA_EXECUTOR_TOKEN",
    "UA_HTTP_BEARER",
    "DATABASE_URL",
    "SSH_AUTH_SOCK",
    "BRAVE_API_KEY",
    "TAVILY_API_KEY",
];

/// Names the dispatch binding sets; a parent value is never inherited.
pub const BINDING_ENV: &[&str] = &[
    "UA_DISPATCH_RUN_ID",
    "UA_DISPATCH_TASK_ID",
    "UA_DISPATCH_AGENT",
    "UA_DISPATCH_FENCE",
    "UA_AGENT_LABEL",
    "UA_AGENT_BEARER_TOKEN",
];

/// Whether a name reads like a credential.
pub fn looks_secret(name: &str) -> bool {
    ua_core::config::env_name_looks_secret(name)
}

/// Whether a harness may list `name` in its `env_allowlist`. Everything in
/// the hub's `UA_` namespace is refused (it is hub configuration, and holds
/// the hub's secrets), as are [`DENY_ENV`] and the binding names. A
/// credential-looking name is allowed here because the allowlist is already
/// scoped to one harness, as the original's `backend:NAME` passthrough is.
pub fn harness_may_pass(name: &str) -> bool {
    !name.is_empty()
        && !DENY_ENV.contains(&name)
        && !BINDING_ENV.contains(&name)
        && !name.to_ascii_uppercase().starts_with("UA_")
}

/// What identifies the child to the hub.
#[derive(Clone)]
pub struct Binding {
    pub run_id: String,
    pub task_id: i64,
    pub agent: String,
    pub fence: i64,
    /// The run's own session credential (`uas_…`), when the harness opts in
    /// (`pass_agent_token`) and the hub minted one. Never the agent's static
    /// bearer.
    pub session_credential: Option<SecretString>,
}

impl std::fmt::Debug for Binding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Binding")
            .field("run_id", &self.run_id)
            .field("task_id", &self.task_id)
            .field("agent", &self.agent)
            .field("fence", &self.fence)
            .field("session_credential", &self.session_credential.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

/// The child environment: [`SAFE_ENV`] names from `parent` (unless they look
/// secret), the harness's allowlisted names, its fixed `env` values (rendered
/// with `vars`), its `path_prepend` in front of `PATH`, minus its
/// `env_denylist`, then the binding.
pub fn child_env(
    parent: impl IntoIterator<Item = (String, String)>,
    harness: &HarnessConfig,
    binding: &Binding,
    vars: &[(&str, String)],
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (k, v) in parent {
        let safe = SAFE_ENV.contains(&k.as_str()) && !looks_secret(&k);
        let listed = harness.env_allowlist.iter().any(|n| n == &k) && harness_may_pass(&k);
        if safe || listed {
            env.insert(k, v);
        }
    }
    for (k, v) in &harness.env {
        if harness_may_pass(k) {
            env.insert(k.clone(), render_one(v, vars));
        }
    }
    if !harness.path_prepend.is_empty() {
        let mut parts: Vec<String> = harness.path_prepend.iter().map(|p| p.display().to_string()).collect();
        if let Some(path) = env.get("PATH").filter(|p| !p.is_empty()) {
            let inherited: Vec<String> =
                path.split(':').filter(|p| !parts.iter().any(|q| q == p)).map(str::to_string).collect();
            parts.extend(inherited);
        }
        env.insert("PATH".into(), parts.join(":"));
    }
    for name in &harness.env_denylist {
        env.remove(name);
    }
    env.insert("UA_DISPATCH_RUN_ID".into(), binding.run_id.clone());
    env.insert("UA_DISPATCH_TASK_ID".into(), binding.task_id.to_string());
    env.insert("UA_DISPATCH_AGENT".into(), binding.agent.clone());
    env.insert("UA_DISPATCH_FENCE".into(), binding.fence.to_string());
    env.insert("UA_AGENT_LABEL".into(), binding.agent.clone());
    if let Some(t) = &binding.session_credential {
        env.insert("UA_AGENT_BEARER_TOKEN".into(), t.expose_secret().to_string());
    }
    env
}

/// Substitute placeholders in each argument. One template argument stays one
/// argument whatever the values contain.
pub fn render_argv(template: &[String], vars: &[(&str, String)]) -> Vec<String> {
    template.iter().map(|arg| render_one(arg, vars)).collect()
}

/// Substitute `{name}` placeholders in one pass: a value is never scanned
/// again, so a prompt that contains `{run_id}` stays as written.
pub fn render_one(template: &str, vars: &[(&str, String)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let hit = vars.iter().find(|(k, _)| {
            tail.len() > k.len() + 1 && tail[1..].starts_with(k) && tail.as_bytes()[k.len() + 1] == b'}'
        });
        match hit {
            Some((k, v)) => {
                out.push_str(v);
                rest = &tail[k.len() + 2..];
            }
            None => {
                out.push('{');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The placeholder values of a launch.
pub(crate) fn launch_vars(spec: &LaunchSpec) -> Vec<(&'static str, String)> {
    vec![
        ("run_id", spec.run_id.clone()),
        ("task_id", spec.task_id.to_string()),
        ("agent", spec.agent.clone()),
        ("fence", spec.fence.to_string()),
        ("worktree", spec.workdir.display().to_string()),
        ("prompt_json", serde_json::to_string(&spec.prompt).unwrap_or_default()),
        ("prompt", spec.prompt.clone()),
    ]
}

/// Where a run's log lives.
pub fn log_path(cfg: &Config, run_id: &str) -> PathBuf {
    cfg.home.join("runs").join(format!("{run_id}.log"))
}

/// Prune finished run logs under `$home/runs` older than
/// `cfg.dispatch_log_retention_days` (0 disables pruning).
///
/// Only regular `*.log` files are eligible; symlinks, subdirectories, other
/// files, and logs belonging to runs in `active_run_ids` or the in-process
/// live registry are never removed.
pub fn prune_run_logs(cfg: &Config, active_run_ids: &HashSet<String>) -> usize {
    if cfg.dispatch_log_retention_days == 0 {
        return 0;
    }
    let dir = cfg.home.join("runs");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return 0;
    };
    let max_age = Duration::from_secs(cfg.dispatch_log_retention_days.saturating_mul(86_400));
    let cutoff = SystemTime::now().checked_sub(max_age).unwrap_or(SystemTime::UNIX_EPOCH);
    let live_in_proc: HashSet<String> = LIVE.lock().map(|m| m.keys().cloned().collect()).unwrap_or_default();
    let mut pruned = 0usize;
    for entry in entries.flatten() {
        // `file_type()` does not follow symlinks.
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(run_id) = name.strip_suffix(".log") else {
            continue;
        };
        if active_run_ids.contains(run_id) || live_in_proc.contains(run_id) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if modified <= cutoff && std::fs::remove_file(entry.path()).is_ok() {
            pruned += 1;
        }
    }
    pruned
}

// ---------------------------------------------------------------------------
// The in-process registry of children
// ---------------------------------------------------------------------------

struct LiveChild {
    fence: i64,
    pgid: Option<u32>,
    kill: Arc<Notify>,
}

static LIVE: LazyLock<Mutex<HashMap<String, LiveChild>>> = LazyLock::new(Mutex::default);

/// Every supervisor task this process started.
static SUPERVISORS: LazyLock<TaskTracker> = LazyLock::new(TaskTracker::new);

/// Set once the hub stops its runs for a shutdown: a supervisor woken then
/// stops its child gracefully and records `hub_shutdown`.
static HUB_SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// How long a child's group has after SIGTERM before SIGKILL.
pub const TERM_GRACE: Duration = Duration::from_secs(2);

/// Time kept back before the shutdown deadline to stop runs and record them.
const STOP_BUDGET: Duration = Duration::from_secs(3);

/// What [`drain_supervisors`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DrainReport {
    /// Runs still going when stopping began, stopped and recorded.
    pub stopped: usize,
    /// Supervisors still running at the deadline.
    pub unfinished: usize,
}

/// Drain the dispatch supervisors for a hub shutdown ending at `deadline`.
/// Runs may finish on their own until [`STOP_BUDGET`] before it; then every
/// live child is stopped (SIGTERM to its group, SIGKILL after
/// [`TERM_GRACE`], a SIGKILL sweep of the group) and its run recorded
/// `retryable` with a `hub_shutdown` receipt.
pub async fn drain_supervisors(deadline: tokio::time::Instant) -> DrainReport {
    SUPERVISORS.close();
    let stop_at = deadline.checked_sub(STOP_BUDGET).unwrap_or(deadline).max(tokio::time::Instant::now());
    if tokio::time::timeout_at(stop_at, SUPERVISORS.wait()).await.is_ok() {
        return DrainReport::default();
    }
    HUB_SHUTDOWN.store(true, Ordering::SeqCst);
    let kills: Vec<Arc<Notify>> =
        LIVE.lock().map(|m| m.values().map(|c| c.kill.clone()).collect()).unwrap_or_default();
    for k in &kills {
        // A permit is stored when the supervisor is not waiting yet.
        k.notify_one();
    }
    let finished = tokio::time::timeout_at(deadline, SUPERVISORS.wait()).await.is_ok();
    DrainReport { stopped: kills.len(), unfinished: if finished { 0 } else { SUPERVISORS.len() } }
}

/// SIGKILL every live child's group at once, recording nothing: the last
/// resort of a forced exit (a second shutdown signal). The next hub
/// process's startup sweep reconciles the runs.
pub fn kill_live_groups() -> usize {
    let groups: Vec<Option<u32>> =
        LIVE.lock().map(|m| m.values().map(|c| c.pgid).collect()).unwrap_or_default();
    for g in &groups {
        kill_group(*g);
    }
    groups.len()
}

/// Stop a child for a hub shutdown: SIGTERM its group, SIGKILL after
/// [`TERM_GRACE`], then sweep the group so no grandchild outlives the run.
async fn stop_for_shutdown(
    pid: Option<u32>,
    child: &mut tokio::process::Child,
) -> Option<std::process::ExitStatus> {
    term_group(pid);
    let status = match tokio::time::timeout(TERM_GRACE, child.wait()).await {
        Ok(st) => st.ok(),
        Err(_) => {
            kill_group(pid);
            let _ = child.start_kill();
            child.wait().await.ok()
        }
    };
    kill_group(pid);
    status
}

fn live_insert(run_id: &str, fence: i64, pgid: Option<u32>, kill: Arc<Notify>) {
    if let Ok(mut m) = LIVE.lock() {
        m.insert(run_id.to_string(), LiveChild { fence, pgid, kill });
    }
}

/// Drop this process's registration of `run_id` at `fence`. Returns false
/// when it was already gone (replaced by a newer fence, or forgotten).
fn live_remove(run_id: &str, fence: i64) -> bool {
    if let Ok(mut m) = LIVE.lock()
        && m.get(run_id).is_some_and(|c| c.fence == fence)
    {
        m.remove(run_id);
        return true;
    }
    false
}

/// Whether this process supervises `run_id` at `fence`.
pub fn supervises(run_id: &str, fence: i64) -> bool {
    LIVE.lock().map(|m| m.get(run_id).is_some_and(|c| c.fence == fence)).unwrap_or(false)
}

/// Whether the run's recorded process is known to be still running: this
/// process supervises it, or its pid names a live process with the recorded
/// start time. A reused pid, an exited child and a process this platform
/// cannot identify all answer `false`.
pub(crate) fn recorded_process_alive(run: &Run) -> bool {
    if supervises(&run.run_id, run.fence) {
        return true;
    }
    let (Some(pid), Some(start)) = (run.pid, run.pid_start_time) else { return false };
    matches!(look(pid), Seen::Is(p) if p.start_time == start && !p.exited())
}

/// Whether a recorded pid names a live process (any owner).
pub fn pid_is_alive(pid: Option<i64>) -> bool {
    pid.is_some_and(pid_alive)
}

/// This hub process's pid and start time, when the platform reports it.
pub fn own_identity() -> Option<(i64, i64)> {
    static OWN: LazyLock<Option<(i64, i64)>> = LazyLock::new(|| {
        let pid = i64::from(std::process::id());
        proc_identity(pid).map(|p| (pid, p.start_time))
    });
    *OWN
}

/// What a recorded pid turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// The recorded child and every member of its process group are gone.
    Gone,
    /// The recorded child or a member of its group is still running and the
    /// hub process that started it is gone (or is this process, which no
    /// longer supervises it): the group may be signalled.
    Orphan { pgid: i64 },
    /// Not enough evidence to touch it, or to claim it stopped.
    Unproven,
}

/// What a pid lookup found.
enum Seen {
    /// No such process.
    Gone,
    /// A live process this platform cannot inspect.
    Unknown,
    Is(ProcIdentity),
}

fn look(pid: i64) -> Seen {
    match proc_identity(pid) {
        Some(p) => Seen::Is(p),
        None if pid_alive(pid) => Seen::Unknown,
        None => Seen::Gone,
    }
}

/// Whether the hub process recorded as a run's supervisor (`pid`, started at
/// `start_time`) is proven gone: no such process, another process under that
/// pid, or one that has exited. `false` when this platform cannot tell. A
/// run whose supervisor is gone was left behind by a crashed hub: its child,
/// if it still runs, is an orphan nothing supervises.
pub(crate) fn supervisor_gone(pid: i64, start_time: i64) -> bool {
    match look(pid) {
        Seen::Gone => true,
        Seen::Is(p) => p.start_time != start_time || p.exited(),
        Seen::Unknown => false,
    }
}

/// Decide whether a run's recorded child (and its process group) is this
/// hub's orphan. The child led its own group, so the recorded group id is
/// its pid; the OS does not hand that number to a new process while the
/// group still has a member.
pub(crate) fn orphan_proof(run: &Run) -> Proof {
    let (Some(pid), Some(pgid)) = (run.pid, run.pgid) else {
        return Proof::Unproven;
    };
    if pgid != pid || pgid <= 1 {
        return Proof::Unproven;
    }
    match look(pid) {
        Seen::Unknown => return Proof::Unproven,
        Seen::Is(now) => match run.pid_start_time {
            None => return Proof::Unproven,
            // The pid names another process: it could only be reused after
            // the recorded group emptied.
            Some(start) if now.start_time != start => return Proof::Gone,
            // Still running, but it left its group.
            Some(_) if !now.exited() && now.pgrp != pgid => return Proof::Unproven,
            Some(_) => {}
        },
        // The leader exited; members it forked may still hold the group.
        Seen::Gone => {}
    }
    if !group_alive(pgid) {
        return Proof::Gone;
    }
    // Something in the group lives. Signal it only when the hub process
    // that started it is proven gone, and never the hub's own group.
    let Some(own) = own_identity() else { return Proof::Unproven };
    if proc_identity(own.0).map(|p| p.pgrp) == Some(pgid) {
        return Proof::Unproven;
    }
    let (Some(spid), Some(sstart)) = (run.supervisor_pid, run.supervisor_start_time) else {
        return Proof::Unproven;
    };
    if (spid, sstart) == own {
        // We started it and no longer supervise it (the caller checked).
        return Proof::Orphan { pgid };
    }
    match look(spid) {
        Seen::Gone => Proof::Orphan { pgid },
        Seen::Is(sup) if sup.start_time != sstart || sup.exited() => Proof::Orphan { pgid },
        Seen::Is(_) | Seen::Unknown => Proof::Unproven,
    }
}

/// Wait up to two seconds for a signalled group to empty.
fn wait_group_gone(pgid: i64) -> bool {
    for _ in 0..40 {
        if !group_alive(pgid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    !group_alive(pgid)
}

/// Attempt to stop a run's process. Blocking (it may wait briefly for an
/// orphan group to exit). Returns `killed` (a child this process
/// supervises at the same fence, signalled), `stale_fence` (this process
/// supervises a different fence of the same run; nothing is signalled),
/// `killed_orphan` (a proven orphan group, signalled and empty),
/// `kill_unconfirmed` (a proven orphan group, signalled, a member still
/// present), `already_gone` (no process recorded, or the recorded child and
/// its whole group no longer exist) or `not_ours` (something may still run
/// that this process cannot vouch for — including any node-routed run, whose
/// stop goes through `node_queue::cancel_for_run` — nothing is signalled).
pub(crate) fn terminate(run: &Run) -> &'static str {
    enum LiveMatch {
        SameFence(Option<u32>, Arc<tokio::sync::Notify>),
        OtherFence,
        None,
    }
    let matched = LIVE
        .lock()
        .ok()
        .and_then(|m| {
            m.get(&run.run_id).map(|c| {
                if c.fence == run.fence {
                    LiveMatch::SameFence(c.pgid, c.kill.clone())
                } else {
                    LiveMatch::OtherFence
                }
            })
        })
        .unwrap_or(LiveMatch::None);
    match matched {
        LiveMatch::SameFence(pgid, kill) => {
            kill_group(pgid);
            kill.notify_one();
            return "killed";
        }
        LiveMatch::OtherFence => return "stale_fence",
        LiveMatch::None => {}
    }
    if super::routed_item(run).is_some()
        || run.evidence_ref.as_deref().is_some_and(|e| e.starts_with("node:"))
    {
        return "not_ours";
    }
    let Some(pid) = run.pid else { return "already_gone" };
    if run.pgid.is_none() {
        // No group recorded: the pid is all there is to check.
        return if pid_alive(pid) { "not_ours" } else { "already_gone" };
    }
    match orphan_proof(run) {
        Proof::Gone => "already_gone",
        Proof::Unproven => "not_ours",
        Proof::Orphan { pgid } => {
            kill_group(u32::try_from(pgid).ok());
            if wait_group_gone(pgid) { "killed_orphan" } else { "kill_unconfirmed" }
        }
    }
}

// ---------------------------------------------------------------------------
// Launch
// ---------------------------------------------------------------------------

/// Everything a launch needs.
#[derive(Debug, Clone)]
pub(crate) struct LaunchSpec {
    /// The run's organization.
    pub org: String,
    pub run_id: String,
    pub task_id: i64,
    pub agent: String,
    pub fence: i64,
    pub harness_name: String,
    pub harness: HarnessConfig,
    pub workdir: PathBuf,
    pub prompt: String,
    pub actor: String,
    /// The absolute program the approval bound; `None` when `argv[0]` was
    /// found nowhere, which fails the launch as a missing program.
    pub program: Option<PathBuf>,
}

/// The absolute program a launch of `h` in `workdir` executes: `argv[0]`
/// itself when it holds a `/` (joined to `workdir` when relative), else the
/// first executable file of that name on the child's `PATH` (its
/// `path_prepend` in front of the hub's own). `None` when nothing is found.
pub fn resolve_program(h: &HarnessConfig, workdir: Option<&Path>) -> Option<PathBuf> {
    let argv0 = h.argv.first()?.trim();
    if argv0.is_empty() {
        return None;
    }
    if argv0.contains('/') {
        let p = Path::new(argv0);
        return if p.is_absolute() { Some(p.to_path_buf()) } else { workdir.map(|w| w.join(p)) };
    }
    let probe = Binding {
        run_id: String::new(),
        task_id: 0,
        agent: String::new(),
        fence: 0,
        session_credential: None,
    };
    let path = child_env(std::env::vars(), h, &probe, &[]).remove("PATH")?;
    path.split(':')
        .filter(|d| !d.is_empty() && Path::new(d).is_absolute())
        .map(|d| Path::new(d).join(argv0))
        .find(|c| {
            std::fs::metadata(c).is_ok_and(|m| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    m.is_file() && m.permissions().mode() & 0o111 != 0
                }
                #[cfg(not(unix))]
                {
                    m.is_file()
                }
            })
        })
}

/// Move a claimed run to `launched` without a process (no harness).
pub(crate) async fn launch_stub(hub: &Hub, org: String, run_id: String, actor: String) -> UaResult<Value> {
    hub.db()
        .write_async(move |tx| {
            let Some(run) = load_run(tx, &org, &run_id)? else {
                return Ok(refusal("unknown_run", &run_id, json!({})));
            };
            if let Some(h) = ua_store::dispatch_halt::active_run_halt(tx, &org, &run_id)? {
                super::finalize_cancellation_with_class(
                    tx,
                    &org,
                    &run_id,
                    run.fence,
                    &actor,
                    "kill_switch",
                    super::halt::REASON_HALTED,
                    Some(super::halt::CLASS_HALT),
                    "already_gone",
                    "confirmed",
                )?;
                return Ok(refusal(
                    super::halt::REASON_HALTED,
                    &run_id,
                    json!({ "state": "cancelled", "scope": h.scope_kind(), "halt_reason": h.reason() }),
                ));
            }
            if let Err(why) = transition(tx, &run, Edge::to("launched"))? {
                return Ok(refusal(why, &run_id, json!({ "state": run.state })));
            }
            record_transition(tx, &org, &run_id, "launched", &actor, json!({ "stub": true }))?;
            Ok(json!({
                "ok": true, "run_id": run_id, "state": "launched", "fence": run.fence,
                "spawned": false, "stub": true,
            }))
        })
        .await
}

/// Start the harness for a claimed run and hand it to a supervisor task.
pub(crate) async fn launch(hub: &Hub, spec: LaunchSpec) -> UaResult<Value> {
    if spec.harness.argv.is_empty() {
        return Err(UaError::invalid(format!("harness {:?} has an empty argv", spec.harness_name)));
    }
    // claimed -> launched, under the fence, and the run credential minted
    // in the same transaction when the harness opts in.
    let (rid, fence, actor, name) =
        (spec.run_id.clone(), spec.fence, spec.actor.clone(), spec.harness_name.clone());
    let org = spec.org.clone();
    let (wants_credential, timeout_s, hub2) =
        (spec.harness.pass_agent_token, spec.harness.timeout_s, hub.clone());
    let started = hub
        .db()
        .write_async(move |tx| {
            let Some(run) = load_run(tx, &org, &rid)? else {
                return Ok(Err(refusal("unknown_run", &rid, json!({}))));
            };
            if run.fence != fence {
                return Ok(Err(refusal("stale_fence", &rid, json!({ "current_fence": run.fence }))));
            }
            if let Some(h) = ua_store::dispatch_halt::active_run_halt(tx, &org, &rid)? {
                super::finalize_cancellation_with_class(
                    tx,
                    &org,
                    &rid,
                    fence,
                    &actor,
                    "kill_switch",
                    super::halt::REASON_HALTED,
                    Some(super::halt::CLASS_HALT),
                    "already_gone",
                    "confirmed",
                )?;
                return Ok(Err(refusal(
                    super::halt::REASON_HALTED,
                    &rid,
                    json!({ "state": "cancelled", "scope": h.scope_kind(), "halt_reason": h.reason() }),
                )));
            }
            if let Err(why) = transition(tx, &run, Edge::to("launched"))? {
                return Ok(Err(refusal(why, &rid, json!({ "state": run.state }))));
            }
            let minted = if wants_credential {
                Some(super::credential::mint_for_run(tx, &hub2, &org, &rid, fence, timeout_s, &actor)?)
            } else {
                None
            };
            let mut extra = json!({ "harness": name });
            match &minted {
                Some(MintOutcome::Minted(m)) => {
                    extra["session_credential"] =
                        json!({ "credential_id": m.credential_id, "expires_at": m.expires_at });
                }
                Some(MintOutcome::Refused(code)) => {
                    extra["session_credential"] = json!({ "refused": code });
                }
                None => {}
            }
            record_transition(tx, &org, &rid, "launched", &actor, extra)?;
            Ok(Ok(minted))
        })
        .await?;
    let minted = match started {
        Ok(m) => m,
        Err(r) => return Ok(r),
    };
    // What the run log says about the credential: its public id, or why the
    // run has none. Never the value.
    let (session_credential, credential_note) = match minted {
        Some(MintOutcome::Minted(m)) => (
            Some(m.value),
            Some(format!("session credential {} issued, expires {}", m.credential_id, m.expires_at)),
        ),
        Some(MintOutcome::Refused(code)) => {
            (None, Some(format!("session credential not issued ({code}); the harness runs without one")))
        }
        None => (None, None),
    };

    let cfg = hub.cfg();
    let log = log_path(cfg, &spec.run_id);
    let binding = Binding {
        run_id: spec.run_id.clone(),
        task_id: spec.task_id,
        agent: spec.agent.clone(),
        fence: spec.fence,
        session_credential,
    };
    let vars = launch_vars(&spec);
    let env = child_env(std::env::vars(), &spec.harness, &binding, &vars);
    let billing_env = BillingEnvHints::from_env(&env);
    let redactor = Arc::new(LogRedactor::from_launch(&binding, &spec.harness, &env));
    drop(binding);
    let argv = render_argv(&spec.harness.argv, &vars);
    let stdin_text = spec.harness.stdin.as_deref().map(|t| render_one(t, &vars));

    let spawned = open_log(&log, &spec, credential_note.as_deref()).await.and_then(|file| {
        // Run the bound program; a name found nowhere fails as missing.
        let program =
            spec.program.clone().ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        let mut cmd = tokio::process::Command::new(&program);
        #[cfg(unix)]
        cmd.arg0(&argv[0]);
        cmd.args(&argv[1..])
            .current_dir(&spec.workdir)
            .env_clear()
            .envs(&env)
            .stdin(if stdin_text.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);
        cmd.spawn().map(|c| (c, file))
    });
    let (mut child, file) = match spawned {
        Ok(v) => v,
        Err(e) => {
            let reason = format!("spawn_failed: {}", e.kind());
            // A missing or unexecutable program, or an argument list the OS
            // refuses, will fail the same way on every retry.
            let (state, class) =
                if spawn_error_is_config(&e) { ("failed", "config") } else { ("retryable", "launch") };
            let (rid, actor, org) = (spec.run_id.clone(), spec.actor.clone(), spec.org.clone());
            let res = hub
                .db()
                .write_async(move |tx| {
                    super::record_outcome(
                        tx,
                        Outcome {
                            org: &org,
                            run_id: &rid,
                            fence: Some(fence),
                            state,
                            actor: &actor,
                            source: "launcher",
                            evidence: None,
                            failure_reason: Some(reason),
                            failure_class: Some(class.into()),
                            usage: None,
                            quota_signal: None,
                        },
                    )
                })
                .await?;
            return Ok(refusal(
                "launch_failed",
                &spec.run_id,
                json!({ "error": res["failure_reason"].clone(), "state": res["state"].clone() }),
            ));
        }
    };
    let pid = child.id();
    let kill = Arc::new(Notify::new());
    live_insert(&spec.run_id, spec.fence, pid, kill.clone());
    // The child leads its own group (unix), so its pgid is its pid. The start
    // time (read while the child is certainly ours) proves later that a pid
    // was not reused.
    let pid_i = pid.map(i64::from);
    let pgid = if cfg!(unix) { pid_i } else { None };
    let start_time = pid_i.and_then(proc_identity).map(|p| p.start_time);
    let (sup_pid, sup_start) = own_identity().unzip();

    // launched -> running, recording the pid. A cancel that landed first
    // refuses this write; the launcher then stops its own child.
    let lease = hub.cfg().dispatch_lease_seconds.max(1);
    let (rid, actor, log_s) = (spec.run_id.clone(), spec.actor.clone(), log.display().to_string());
    let org = spec.org.clone();
    let persisted = hub
        .db()
        .write_async(move |tx| {
            let Some(run) = load_run(tx, &org, &rid)? else { return Ok(Ok(false)) };
            if run.fence != fence {
                return Ok(Ok(false));
            }
            if let Some(h) = ua_store::dispatch_halt::active_run_halt(tx, &org, &rid)? {
                return Ok(Err(h));
            }
            let edge = Edge::to("running")
                .set("pid", pid_i)
                .set("pgid", pgid)
                .set("pid_start_time", start_time)
                .set("supervisor_pid", sup_pid)
                .set("supervisor_start_time", sup_start)
                .set("started_at", now())
                .set("log_path", log_s)
                .set("lease_expires_at", after_seconds(lease));
            if transition(tx, &run, edge)?.is_err() {
                return Ok(Ok(false));
            }
            record_transition(tx, &org, &rid, "running", &actor, json!({ "pid": pid }))?;
            Ok(Ok(true))
        })
        .await?;
    if !matches!(persisted, Ok(true)) {
        let active_halt = persisted.err();
        kill_group(pid);
        let _ = child.kill().await;
        live_remove(&spec.run_id, spec.fence);
        let (rid, actor, org) = (spec.run_id.clone(), spec.actor.clone(), spec.org.clone());
        let halt_active = active_halt.is_some();
        let res = hub
            .db()
            .write_async(move |tx| {
                let run = load_run(tx, &org, &rid)?;
                match run {
                    Some(r)
                        if r.fence == fence
                            && (halt_active || r.termination_outcome.as_deref() == Some("requested")) =>
                    {
                        let is_halt = halt_active || super::halt::is_halted_run(&r);
                        super::finalize_cancellation_with_class(
                            tx,
                            &org,
                            &rid,
                            fence,
                            &actor,
                            if is_halt { "kill_switch" } else { "launcher" },
                            if is_halt { super::halt::REASON_HALTED } else { "cancelled_during_launch" },
                            is_halt.then_some(super::halt::CLASS_HALT),
                            "killed",
                            "confirmed",
                        )
                    }
                    Some(r) => Ok(json!({ "state": r.state })),
                    None => Ok(json!({})),
                }
            })
            .await?;
        let (code, extra) = match active_halt {
            Some(h) => (
                super::halt::REASON_HALTED,
                json!({
                    "state": res.get("state").cloned().unwrap_or(Value::Null),
                    "cessation": res.get("cessation").cloned().unwrap_or(Value::Null),
                    "scope": h.scope_kind(),
                    "halt_reason": h.reason(),
                }),
            ),
            None => (
                "cancelled_during_launch",
                json!({
                    "state": res.get("state").cloned().unwrap_or(Value::Null),
                    "cessation": res.get("cessation").cloned().unwrap_or(Value::Null),
                }),
            ),
        };
        return Ok(refusal(code, &spec.run_id, extra));
    }

    if let (Some(text), Some(mut input)) = (stdin_text, child.stdin.take()) {
        // Written from its own task so a child that never reads cannot
        // stall the launch; dropping the handle closes the pipe.
        tokio::spawn(async move {
            let _ = input.write_all(text.as_bytes()).await;
            let _ = input.shutdown().await;
        });
    }
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let reply = json!({
        "ok": true,
        "run_id": spec.run_id,
        "state": "running",
        "fence": spec.fence,
        "pid": pid,
        "log_path": log.display().to_string(),
        "spawned": true,
        "stub": false,
    });
    let hub2 = hub.clone();
    SUPERVISORS.spawn(async move {
        supervise(hub2, spec, child, stdout, stderr, file, pid, kill, redactor, billing_env).await;
    });
    Ok(reply)
}

fn spawn_error_is_config(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::E2BIG) {
        return true;
    }
    matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied)
}

/// Open (append) a run log: the directory 0700, the file 0600, both
/// tightened if they already existed.
async fn open_log(path: &Path, spec: &LaunchSpec, note: Option<&str>) -> std::io::Result<tokio::fs::File> {
    if let Some(dir) = path.parent() {
        let mut b = tokio::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        b.mode(0o700);
        b.create(dir).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).await?;
        }
    }
    let mut o = tokio::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    o.mode(0o600);
    let mut f = o.open(path).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600)).await?;
    }
    let header = format!(
        "== run {} fence {} harness {} started {} ==\n",
        spec.run_id,
        spec.fence,
        spec.harness_name,
        now()
    );
    f.write_all(header.as_bytes()).await?;
    if let Some(note) = note {
        f.write_all(format!("== {note} ==\n").as_bytes()).await?;
    }
    Ok(f)
}

/// Bounded log writer shared by the stdout and stderr readers.
struct LogSink {
    file: tokio::fs::File,
    written: u64,
    total: u64,
    cap: u64,
    truncated: bool,
}

type Sink = Arc<tokio::sync::Mutex<LogSink>>;

/// Secrets scrubbed from run logs and quota tails before hitting disk or DB.
struct LogRedactor {
    exact: Vec<SecretString>,
}

static BEARER_RX: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)\bBearer\s+(?P<val>[A-Za-z0-9._\-+/=]{16,})").expect("bearer regex compiles")
});

impl LogRedactor {
    fn from_launch(binding: &Binding, harness: &HarnessConfig, env: &BTreeMap<String, String>) -> Self {
        let mut exact: Vec<SecretString> = Vec::new();
        if let Some(tok) = &binding.session_credential
            && !tok.expose_secret().is_empty()
        {
            exact.push(tok.clone());
        }
        for (k, v) in env {
            if harness.env_allowlist.iter().any(|n| n == k) && looks_secret(k) && v.len() >= 8 {
                exact.push(SecretString::from(v.clone()));
            }
        }
        exact.sort_by_key(|a| std::cmp::Reverse(a.expose_secret().len()));
        Self { exact }
    }

    fn redact(&self, text: &str, in_pem: &mut bool) -> String {
        redact_log_text(text, &self.exact, in_pem)
    }
}

/// Scrub exact run secrets, PEM private key blocks, `Bearer` tokens, and
/// `audit::rules::redact_secrets` credential shapes from one chunk of run log
/// text. `in_pem` persists across line-buffered calls on the same stream: an
/// unterminated `-----BEGIN ... PRIVATE KEY-----` header fails safe by leaving
/// `in_pem = true` (over-redacting subsequent lines until a matching
/// `-----END ... PRIVATE KEY-----` line arrives) rather than risking key-body
/// leakage.
pub fn redact_log_text(text: &str, exact_secrets: &[SecretString], in_pem: &mut bool) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let trimmed = body.trim();
        if *in_pem {
            if trimmed.contains("-----END ") && trimmed.contains("PRIVATE KEY-----") {
                *in_pem = false;
            }
            continue;
        }
        if trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----") {
            *in_pem = !trimmed.contains("-----END ");
            out.push_str("[REDACTED_PRIVATE_KEY]");
            out.push_str(nl);
            continue;
        }
        let mut scrubbed = body.to_string();
        for secret in exact_secrets {
            let needle = secret.expose_secret();
            if !needle.is_empty() && scrubbed.contains(needle) {
                scrubbed = scrubbed.replace(needle, "[REDACTED_SECRET]");
            }
        }
        scrubbed = crate::families::audit::rules::redact_secrets(&scrubbed).0;
        let current = scrubbed.clone();
        scrubbed = BEARER_RX
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let whole = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let val = caps.name("val").map(|m| m.as_str()).unwrap_or("");
                if crate::families::audit::rules::is_placeholder(val, whole) {
                    whole.to_string()
                } else {
                    "Bearer [REDACTED_SECRET]".to_string()
                }
            })
            .into_owned();
        out.push_str(&scrubbed);
        out.push_str(nl);
    }
    out
}

/// The last bytes of one stream, kept apart from the combined log.
struct Tail {
    buf: Vec<u8>,
    cap: usize,
}

impl Tail {
    fn shared(cap: usize) -> Arc<Mutex<Tail>> {
        Arc::new(Mutex::new(Tail { buf: Vec::new(), cap }))
    }

    fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        if self.buf.len() > self.cap {
            let cut = self.buf.len() - self.cap;
            self.buf.drain(..cut);
        }
    }

    fn text(t: &Arc<Mutex<Tail>>) -> String {
        let t = t.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8_lossy(&t.buf).into_owned()
    }
}

/// Bytes of standard error, and of standard output for JSON error events,
/// kept for the quota check.
const STDERR_TAIL_BYTES: usize = 8 * 1024;
const STDOUT_TAIL_BYTES: usize = 64 * 1024;
/// Maximum bytes buffered on a newline-free stream before flushing a prefix.
pub const DRAIN_MAX_LINE_BYTES: usize = 32 * 1024;
/// Minimum tail kept across newline-free flushes so secrets straddling buffer
/// boundaries are still matched whole. Must comfortably exceed the longest
/// minted session credential (`uas_` + base64url) and vendor token shapes.
pub const DRAIN_OVERLAP_BYTES: usize = 512;

const _: () = assert!(DRAIN_OVERLAP_BYTES >= 256);
const _: () = assert!(DRAIN_MAX_LINE_BYTES >= DRAIN_OVERLAP_BYTES * 8);

fn utf8_floor_boundary(buf: &[u8], idx: usize) -> usize {
    let mut i = idx.min(buf.len());
    while i > 0 && (buf[i] & 0xC0) == 0x80 {
        i -= 1;
    }
    i
}

/// True for bytes that can appear inside a credential token, key=value
/// assignment, or URL credential so a forced newline-free flush does not slice
/// a secret in half.
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=' | b':' | b'@' | b'"' | b'\'')
}

/// Choose a split point `<= buf.len() - DRAIN_OVERLAP_BYTES` on a forced
/// newline-free flush that lands on a non-token boundary (and before any
/// immediately preceding `Bearer`/`Basic` prefix) so neither a token nor a
/// `Bearer <token>` / `Basic <token>` pair is cut in half. Falls back to the
/// UTF-8 floor boundary if no delimiter exists within the buffer.
fn forced_flush_split(buf: &[u8]) -> usize {
    let target = utf8_floor_boundary(buf, buf.len().saturating_sub(DRAIN_OVERLAP_BYTES));
    if target == 0 {
        return 0;
    }
    let mut split = target;
    while split > 0 && is_token_byte(buf[split - 1]) {
        split -= 1;
    }
    if split == 0 {
        // The entire prefix is one uninterrupted run of token bytes; fall back
        // to the bounded UTF-8 split so memory cannot grow unboundedly.
        return target;
    }
    // If the word immediately before the delimiter is `Bearer` or `Basic`
    // (case-insensitive), keep it with the following token in the held-back tail.
    let mut before_ws = split;
    while before_ws > 0 && matches!(buf[before_ws - 1], b' ' | b'\t') {
        before_ws -= 1;
    }
    let mut word_start = before_ws;
    while word_start > 0 && is_token_byte(buf[word_start - 1]) {
        word_start -= 1;
    }
    let prev_word = &buf[word_start..before_ws];
    if (prev_word.eq_ignore_ascii_case(b"bearer") || prev_word.eq_ignore_ascii_case(b"basic"))
        && word_start > 0
    {
        split = word_start;
    }
    utf8_floor_boundary(buf, split)
}

/// Non-secret billing hints captured from the child environment at launch,
/// without retaining any secret values in supervisor memory.
#[derive(Debug, Clone, Copy, Default)]
struct BillingEnvHints {
    has_claude_api_key: bool,
    has_codex_provider_key: bool,
}

impl BillingEnvHints {
    fn from_env(env: &BTreeMap<String, String>) -> Self {
        Self {
            has_claude_api_key: crate::families::cost::usage::CLAUDE_API_KEYS
                .iter()
                .any(|k| env.get(*k).is_some_and(|v| !v.is_empty())),
            has_codex_provider_key: crate::families::cost::usage::CODEX_PROVIDER_KEYS
                .iter()
                .any(|k| env.get(*k).is_some_and(|v| !v.is_empty())),
        }
    }

    fn resolve(
        self,
        kind: crate::families::cost::HarnessKind,
        account_billing: Option<&str>,
        parsed: Option<&crate::families::cost::ParsedUsage>,
    ) -> ua_cost::Billing {
        let mut synthetic_env = BTreeMap::new();
        if self.has_claude_api_key {
            synthetic_env.insert("ANTHROPIC_API_KEY".into(), "present".into());
        }
        if self.has_codex_provider_key {
            synthetic_env.insert("OPENAI_API_KEY".into(), "present".into());
        }
        crate::families::cost::usage::resolve_executor_billing(kind, account_billing, parsed, &synthetic_env)
    }
}

async fn write_redacted(
    bytes: &[u8],
    sink: &Sink,
    output_bytes: &AtomicU64,
    tail: &Option<Arc<Mutex<Tail>>>,
    usage: &Option<Arc<Mutex<crate::families::cost::StreamUsageParser>>>,
    redactor: &LogRedactor,
    in_pem: &mut bool,
) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let text = String::from_utf8_lossy(bytes);
    let scrubbed = redactor.redact(&text, in_pem);
    if let Some(u) = usage {
        u.lock().unwrap_or_else(|e| e.into_inner()).push_chunk(&scrubbed);
    }
    let out = scrubbed.as_bytes();
    if let Some(t) = tail {
        t.lock().unwrap_or_else(|e| e.into_inner()).push(out);
    }
    let mut s = sink.lock().await;
    s.total += out.len() as u64;
    output_bytes.fetch_add(out.len() as u64, Ordering::Relaxed);
    if s.written < s.cap {
        let take = (s.cap - s.written).min(out.len() as u64) as usize;
        if take < out.len() {
            s.truncated = true;
        }
        if s.file.write_all(&out[..take]).await.is_err() {
            return false;
        }
        s.written += take as u64;
    } else if !out.is_empty() {
        s.truncated = true;
    }
    true
}

async fn drain<R: AsyncRead + Unpin>(
    mut r: R,
    sink: Sink,
    output_bytes: Arc<AtomicU64>,
    tail: Option<Arc<Mutex<Tail>>>,
    usage: Option<Arc<Mutex<crate::families::cost::StreamUsageParser>>>,
    redactor: Arc<LogRedactor>,
) {
    let mut chunk = [0u8; 8192];
    let mut pending: Vec<u8> = Vec::new();
    let mut in_pem = false;
    loop {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                if !pending.is_empty() {
                    let _ =
                        write_redacted(&pending, &sink, &output_bytes, &tail, &usage, &redactor, &mut in_pem)
                            .await;
                }
                break;
            }
            Ok(n) => {
                pending.extend_from_slice(&chunk[..n]);
                if let Some(last_nl) = pending.iter().rposition(|&b| b == b'\n') {
                    let ready: Vec<u8> = pending.drain(..=last_nl).collect();
                    if !write_redacted(&ready, &sink, &output_bytes, &tail, &usage, &redactor, &mut in_pem)
                        .await
                    {
                        break;
                    }
                } else if pending.len() >= DRAIN_MAX_LINE_BYTES {
                    let keep_from = forced_flush_split(&pending);
                    if keep_from > 0 {
                        let ready: Vec<u8> = pending.drain(..keep_from).collect();
                        if !write_redacted(
                            &ready,
                            &sink,
                            &output_bytes,
                            &tail,
                            &usage,
                            &redactor,
                            &mut in_pem,
                        )
                        .await
                        {
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// What a supervisor's lease renewal found.
enum Renewal {
    Renewed,
    /// Nothing renewed, and nothing to do yet: a cancellation is under way
    /// and stops the child itself.
    Cancelling,
    Halted,
    /// The run ended by its own report while the child still runs.
    Reported,
    /// The run was cancelled or handed back elsewhere, moved to a newer
    /// fence, or no longer exists.
    Lost,
}

/// Renew the lease of `run_id` at `fence`, stamping `last_output_at` in the
/// same UPDATE whenever child stdout/stderr bytes advanced since the prior
/// renewal (`docs/steering-halts.md` §3, task #3226).
fn renew_lease(
    tx: &mut ua_store::WriteTx<'_>,
    org: &str,
    run_id: &str,
    fence: i64,
    lease: u64,
    output_advanced: bool,
) -> UaResult<Renewal> {
    if ua_store::dispatch_halt::active_run_halt(tx, org, run_id)?.is_some() {
        return Ok(Renewal::Halted);
    }
    let now_ts = now();
    let last_output_update = output_advanced.then_some(now_ts.as_str());
    let n = tx.execute(
        "UPDATE dispatch_runs SET lease_expires_at = ?3, updated_at = ?4, \
         last_output_at = COALESCE(?6, last_output_at) WHERE run_id = ?1 \
         AND org_id = ?5 AND fence = ?2 AND state IN ('claimed','launched','running') \
         AND termination_outcome IS NULL",
        rusqlite::params![run_id, fence, after_seconds(lease), &now_ts, org, last_output_update],
    )?;
    if n == 1 {
        return Ok(Renewal::Renewed);
    }
    Ok(match load_run(tx, org, run_id)? {
        Some(r) if r.fence != fence => Renewal::Lost,
        Some(r) if super::states::is_live(&r.state) => Renewal::Cancelling,
        Some(r) if matches!(r.state.as_str(), "finished" | "failed" | "blocked") => Renewal::Reported,
        _ => Renewal::Lost,
    })
}

#[allow(clippy::too_many_arguments)]
async fn supervise(
    hub: Hub,
    spec: LaunchSpec,
    mut child: tokio::process::Child,
    stdout: Option<tokio::process::ChildStdout>,
    stderr: Option<tokio::process::ChildStderr>,
    file: tokio::fs::File,
    pid: Option<u32>,
    kill: Arc<Notify>,
    redactor: Arc<LogRedactor>,
    billing_env: BillingEnvHints,
) {
    let sink: Sink = Arc::new(tokio::sync::Mutex::new(LogSink {
        file,
        written: 0,
        total: 0,
        cap: spec.harness.output_cap_bytes,
        truncated: false,
    }));
    let err_tail = Tail::shared(STDERR_TAIL_BYTES);
    let out_tail = spec.harness.quota_json_errors.then(|| Tail::shared(STDOUT_TAIL_BYTES));
    let harness_kind =
        crate::families::cost::HarnessKind::detect_from_harness(&spec.harness_name, &spec.harness.argv);
    let usage_parser =
        harness_kind.map(|k| Arc::new(Mutex::new(crate::families::cost::StreamUsageParser::new(k))));
    let output_bytes = Arc::new(AtomicU64::new(0));
    let mut last_seen_output_bytes = 0u64;
    let mut readers = Vec::new();
    if let Some(o) = stdout {
        readers.push(tokio::spawn(drain(
            o,
            sink.clone(),
            output_bytes.clone(),
            out_tail.clone(),
            usage_parser.clone(),
            redactor.clone(),
        )));
    }
    if let Some(e) = stderr {
        readers.push(tokio::spawn(drain(
            e,
            sink.clone(),
            output_bytes.clone(),
            Some(err_tail.clone()),
            None,
            redactor,
        )));
    }

    let lease = hub.cfg().dispatch_lease_seconds.max(1);
    let renew_every = Duration::from_secs((lease / 3).max(1));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(spec.harness.timeout_s.max(1));
    let mut timed_out = false;
    let mut hub_shutdown = false;
    let mut kill_switch_halted = false;
    // The run ended without this supervisor, which then only stops the child.
    let mut run_over = false;
    let mut reported = false;
    let status = loop {
        tokio::select! {
            st = child.wait() => break st.ok(),
            _ = tokio::time::sleep_until(deadline) => {
                timed_out = true;
                kill_group(pid);
                let _ = child.start_kill();
                break child.wait().await.ok();
            }
            _ = kill.notified() => {
                if HUB_SHUTDOWN.load(Ordering::SeqCst) {
                    hub_shutdown = true;
                    break stop_for_shutdown(pid, &mut child).await;
                }
                kill_group(pid);
                let _ = child.start_kill();
                break child.wait().await.ok();
            }
            _ = tokio::time::sleep(renew_every) => {
                let (rid, fence, org) = (spec.run_id.clone(), spec.fence, spec.org.clone());
                let cur_bytes = output_bytes.load(Ordering::Relaxed);
                let output_advanced = cur_bytes > last_seen_output_bytes;
                let res = hub
                    .db()
                    .write_async(move |tx| renew_lease(tx, &org, &rid, fence, lease, output_advanced))
                    .await;
                if matches!(res, Ok(Renewal::Renewed)) && output_advanced {
                    last_seen_output_bytes = cur_bytes;
                }
                match res {
                    Ok(Renewal::Halted) => {
                        kill_switch_halted = true;
                        kill_group(pid);
                        let _ = child.start_kill();
                        break child.wait().await.ok();
                    }
                    Ok(Renewal::Renewed | Renewal::Cancelling) => {}
                    // A child that reported its own outcome gets until the
                    // next renewal to write its last output and exit.
                    Ok(Renewal::Reported) if !reported => reported = true,
                    Ok(Renewal::Reported | Renewal::Lost) => {
                        tracing::info!(run_id = %spec.run_id, fence, "stopping the child of a run that is over");
                        run_over = true;
                        kill_group(pid);
                        let _ = child.start_kill();
                        break child.wait().await.ok();
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "could not renew a dispatch lease");
                    }
                }
            }
        }
    };

    // A grandchild may still hold the pipes: give the readers a moment, then
    // kill what is left of the group and stop reading.
    let mut pending = Vec::new();
    for mut h in readers {
        if tokio::time::timeout(Duration::from_secs(2), &mut h).await.is_err() {
            pending.push(h);
        }
    }
    if !pending.is_empty() {
        kill_group(pid);
        for mut h in pending {
            if tokio::time::timeout(Duration::from_secs(2), &mut h).await.is_err() {
                h.abort();
            }
        }
    }
    // A supervisor whose registration is gone (superseded, or forgotten as
    // after a restart) records the exit but leaves the outcome to whoever
    // owns the run now.
    let still_ours = live_remove(&spec.run_id, spec.fence);

    let (total, truncated) = {
        let mut s = sink.lock().await;
        let _ = s.file.flush().await;
        (s.total, s.truncated)
    };
    let (code, signal) = match status {
        Some(st) => split_status(st),
        None => (None, None),
    };
    let exit = ExitInfo {
        exit_code: code,
        exit_signal: signal,
        timed_out,
        output_bytes: i64::try_from(total).unwrap_or(i64::MAX),
        output_truncated: truncated,
    };
    let mut quota_signal = None;
    let source = if hub_shutdown { "hub_shutdown" } else { "supervisor" };
    let (state, reason, class, evidence) = if hub_shutdown {
        // Not the run's failure: hand it back for a resume.
        ("retryable", Some("hub_shutdown".to_string()), Some("hub_shutdown".to_string()), None)
    } else if timed_out {
        (
            "failed",
            Some(format!("timeout_after_{}s", spec.harness.timeout_s)),
            Some("timeout".to_string()),
            None,
        )
    } else if code == Some(0) {
        ("finished", None, None, Some(format!("run-log:{}", log_path(hub.cfg(), &spec.run_id).display())))
    } else {
        let why = match (code, signal) {
            (Some(c), _) => format!("exit_code:{c}"),
            (None, Some(s)) => format!("signal:{s}"),
            _ => "exit_code:not observed".into(),
        };
        // Only the harness's declared signal is quota evidence: one of its
        // quota_patterns on stderr, or in a structured JSON error event.
        let stderr_text = Tail::text(&err_tail);
        let stdout_text = out_tail.as_ref().map(Tail::text);
        match quota_line(&spec.harness.quota_patterns, &stderr_text, stdout_text.as_deref()) {
            Some((source, line)) => {
                quota_signal = Some(json!({ "source": source, "line": line }));
                (
                    "failed",
                    Some(format!("{why} (provider quota exhausted)")),
                    Some(QUOTA_CLASS.to_string()),
                    None,
                )
            }
            None => ("failed", Some(why), Some("exit".to_string()), None),
        }
    };
    let clean_exit = !hub_shutdown && !timed_out && !kill_switch_halted && code == Some(0);
    let parsed_usage = usage_parser.map(|arc| {
        let kind = arc.lock().unwrap_or_else(|e| e.into_inner()).kind();
        let parser = match Arc::try_unwrap(arc) {
            Ok(mutex) => mutex.into_inner().unwrap_or_else(|e| e.into_inner()),
            Err(_) => crate::families::cost::StreamUsageParser::new(kind),
        };
        (kind, parser.finish(clean_exit))
    });
    let (rid, fence, org, agent, task_id, provider_account) = (
        spec.run_id.clone(),
        spec.fence,
        spec.org.clone(),
        spec.agent.clone(),
        spec.task_id,
        spec.harness.provider_account.clone(),
    );
    let res = hub
        .db()
        .write_async(move |tx| {
            super::record_exit(tx, &org, &rid, fence, &exit)?;
            let mut outcome_usage = None;
            if let Some((kind, parsed)) = parsed_usage {
                let acct_billing = provider_account
                    .as_deref()
                    .and_then(|label| crate::families::provider_accounts::load(tx, label).ok().flatten())
                    .map(|a| a.billing);
                let mut u = parsed.unwrap_or_default();
                u.billing = billing_env.resolve(kind, acct_billing.as_deref(), Some(&u));
                if !clean_exit {
                    u.cost_complete = false;
                }
                outcome_usage = Some(u.to_json_value());
                let idem_key = format!("dispatch:{rid}:{fence}");
                if let Err(e) = crate::families::cost::record_executor_usage(
                    tx,
                    &org,
                    &agent,
                    Some(&rid),
                    Some(task_id),
                    None,
                    fence.max(1),
                    &idem_key,
                    &u,
                    "dispatch-supervisor",
                ) {
                    tracing::warn!(error = %e, run_id = %rid, "could not record executor usage");
                }
            }
            if !still_ours {
                return Ok(json!({ "ok": false, "reason": "not_supervised" }));
            }
            // Being stopped because the run is over is not an outcome.
            if run_over {
                return Ok(json!({ "ok": false, "reason": "run_over" }));
            }
            if kill_switch_halted {
                return super::finalize_cancellation_with_class(
                    tx,
                    &org,
                    &rid,
                    fence,
                    "dispatch-supervisor",
                    "kill_switch",
                    super::halt::REASON_HALTED,
                    Some(super::halt::CLASS_HALT),
                    "killed",
                    "confirmed",
                );
            }
            super::record_outcome(
                tx,
                Outcome {
                    org: &org,
                    run_id: &rid,
                    fence: Some(fence),
                    state,
                    actor: "dispatch-supervisor",
                    source,
                    evidence,
                    failure_reason: reason,
                    failure_class: class,
                    usage: outcome_usage,
                    quota_signal,
                },
            )
        })
        .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, run_id = %spec.run_id, "could not record a dispatch exit");
    }
}

const QUOTA_CLASS: &str = crate::families::provider_accounts::QUOTA_CLASS;
use crate::families::provider_accounts::quota_line;

fn split_status(st: std::process::ExitStatus) -> (Option<i64>, Option<i64>) {
    if let Some(c) = st.code() {
        return (Some(i64::from(c)), None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = st.signal() {
            return (None, Some(i64::from(sig)));
        }
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> Binding {
        Binding {
            run_id: "run-1-ab".into(),
            task_id: 1,
            agent: "agent-1".into(),
            fence: 2,
            session_credential: None,
        }
    }

    /// Review finding: the approval did not bind which program argv[0]
    /// resolves to. It now binds an absolute path, found on the child's PATH
    /// (its path_prepend first) or joined to the workdir.
    #[cfg(unix)]
    #[test]
    fn the_program_resolves_to_an_absolute_path() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let tool = bin.join("agent-cli");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        let h = |argv0: &str, prepend: Vec<PathBuf>| HarnessConfig {
            argv: vec![argv0.into()],
            path_prepend: prepend,
            ..HarnessConfig::default()
        };
        // Not executable: not a match.
        assert_eq!(resolve_program(&h("agent-cli", vec![bin.clone()]), None), None);
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(resolve_program(&h("agent-cli", vec![bin.clone()]), None), Some(tool.clone()));
        assert_eq!(resolve_program(&h("agent-cli-missing", vec![bin.clone()]), None), None);
        assert_eq!(resolve_program(&h("/opt/x/agent", vec![]), None), Some(PathBuf::from("/opt/x/agent")));
        assert_eq!(
            resolve_program(&h("./bin/agent-cli", vec![]), Some(dir.path())),
            Some(dir.path().join("./bin/agent-cli"))
        );
    }

    #[test]
    fn env_is_an_allowlist() {
        let parent = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("UA_AGENT_TOKENS".to_string(), "a:b".to_string()),
            ("UA_HOME".to_string(), "/data".to_string()),
            ("OPENAI_API_KEY".to_string(), "k".to_string()),
            ("RANDOM_VAR".to_string(), "x".to_string()),
            ("UA_DISPATCH_RUN_ID".to_string(), "forged".to_string()),
        ];
        let mut h = HarnessConfig::default();
        let env = child_env(parent.clone(), &h, &binding(), &[]);
        assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin"));
        for denied in ["UA_AGENT_TOKENS", "UA_HOME", "OPENAI_API_KEY", "RANDOM_VAR"] {
            assert!(!env.contains_key(denied), "{denied} leaked");
        }
        assert_eq!(env["UA_DISPATCH_RUN_ID"], "run-1-ab", "the binding wins over a parent value");
        assert_eq!(env["UA_DISPATCH_FENCE"], "2");

        // A harness may scope a provider key to itself, never a hub secret.
        h.env_allowlist = vec!["OPENAI_API_KEY".into(), "UA_AGENT_TOKENS".into(), "UA_HOME".into()];
        let env = child_env(parent.clone(), &h, &binding(), &[]);
        assert_eq!(env.get("OPENAI_API_KEY").map(String::as_str), Some("k"));
        assert!(!env.contains_key("UA_AGENT_TOKENS"));
        assert!(!env.contains_key("UA_HOME"));

        // Fixed values, a denylist that beats every other source, and PATH
        // entries in front.
        h.env = [
            ("FIXED".to_string(), "run={run_id}".to_string()),
            ("UA_HOME".to_string(), "/elsewhere".to_string()),
            ("UA_DISPATCH_FENCE".to_string(), "9".to_string()),
        ]
        .into_iter()
        .collect();
        h.env_denylist = vec!["OPENAI_API_KEY".into(), "FIXED_GONE".into()];
        h.path_prepend = vec!["/opt/pi/bin".into(), "/usr/bin".into()];
        let env = child_env(parent, &h, &binding(), &[("run_id", "run-1-ab".into())]);
        assert_eq!(env["FIXED"], "run=run-1-ab");
        assert!(!env.contains_key("OPENAI_API_KEY"), "denied even when allowlisted");
        assert!(!env.contains_key("UA_HOME"), "no fixed value in the hub's namespace");
        assert_eq!(env["UA_DISPATCH_FENCE"], "2", "the binding wins");
        assert_eq!(env["PATH"], "/opt/pi/bin:/usr/bin");
    }

    /// The child's bearer is the run credential the launch minted, or
    /// nothing: never the agent's static bearer, never a parent value, and
    /// never in a `Debug` rendering.
    #[test]
    fn the_bearer_is_only_ever_the_run_credential() {
        let fake = format!("uas_{}", "A".repeat(43));
        let parent = vec![
            ("UA_AGENT_TOKENS".to_string(), "agent-1:static-bearer-value".to_string()),
            ("UA_AGENT_BEARER_TOKEN".to_string(), "parent-value".to_string()),
        ];
        let mut h = HarnessConfig { pass_agent_token: true, ..HarnessConfig::default() };
        h.env_allowlist = vec!["UA_AGENT_BEARER_TOKEN".into(), "UA_AGENT_TOKENS".into()];
        h.env = [("UA_AGENT_BEARER_TOKEN".to_string(), "fixed".to_string())].into_iter().collect();
        let env = child_env(parent.clone(), &h, &binding(), &[]);
        assert!(!env.contains_key("UA_AGENT_BEARER_TOKEN"), "no credential minted: no bearer at all");
        assert!(env.values().all(|v| !v.contains("static-bearer-value")));

        let b = Binding { session_credential: Some(SecretString::from(fake.clone())), ..binding() };
        let env = child_env(parent, &h, &b, &[]);
        assert_eq!(env["UA_AGENT_BEARER_TOKEN"], fake);
        assert!(env.values().all(|v| !v.contains("static-bearer-value")));
        let shown = format!("{b:?}");
        assert!(!shown.contains(&fake) && shown.contains("[redacted]"), "{shown}");
    }

    #[test]
    fn argv_placeholders_stay_single_arguments() {
        let argv = render_argv(
            &["agent".into(), "--print".into(), "{prompt}".into(), "--run={run_id}".into()],
            &[("prompt", "a; rm -rf / && b".into()), ("run_id", "run-9".into())],
        );
        assert_eq!(argv, vec!["agent", "--print", "a; rm -rf / && b", "--run=run-9"]);
        // One pass: a value that looks like a placeholder is not expanded.
        let vars = [("run_id", "run-9".to_string()), ("prompt", "say {run_id} {nope".to_string())];
        assert_eq!(render_one("{prompt}|{run_id}|{other}", &vars), "say {run_id} {nope|run-9|{other}");
    }

    #[test]
    fn secret_names() {
        for n in ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "SSH_KEY", "MY_API_KEY", "DB_PASSWORD"] {
            assert!(looks_secret(n), "{n}");
        }
        for n in ["PATH", "HOME", "KEYBOARD", "MONKEY_PATCH"] {
            assert!(!looks_secret(n), "{n}");
        }
    }

    #[tokio::test]
    async fn terminate_refuses_stale_fence_without_signalling_newer_live_child() {
        let run_id = format!("run-fence-guard-{}", std::process::id());
        let kill = Arc::new(Notify::new());
        let notified = kill.notified();
        tokio::pin!(notified);
        // Register fence 2 as the live supervised child for this run_id.
        LIVE.lock().unwrap().insert(run_id.clone(), LiveChild { fence: 2, pgid: None, kill: kill.clone() });

        let make_run = |fence: i64| Run {
            run_id: run_id.clone(),
            org_id: ua_core::DEFAULT_ORG.into(),
            task_id: 1,
            agent_label: "worker-1".into(),
            agent_id: None,
            harness: None,
            state: "running".into(),
            fence,
            attempt: fence,
            termination_outcome: None,
            pid: Some(999_999),
            evidence_ref: None,
            failure_reason: None,
            failure_class: None,
            lease_expires_at: None,
            workdir: None,
            prompt: None,
            pgid: None,
            pid_start_time: None,
            supervisor_pid: None,
            supervisor_start_time: None,
        };

        // A stale fence 1 terminate call must return stale_fence and never
        // notify fence 2's kill handle or fall through to orphan_proof.
        assert_eq!(terminate(&make_run(1)), "stale_fence");
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut notified).await.is_err(),
            "stale fence must not wake the live newer fence's kill handle"
        );

        // Matching fence 2 signals and wakes the live handle.
        assert_eq!(terminate(&make_run(2)), "killed");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), notified).await.is_ok(),
            "matching fence must notify the live child's kill handle"
        );

        live_remove(&run_id, 2);
    }
}
