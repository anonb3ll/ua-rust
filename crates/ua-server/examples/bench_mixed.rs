//! Mixed-workload baseline and shared-cell capacity harness
//! (`docs/evals/mixed-workload-baseline.md`).
//!
//! Supports three execution profiles:
//!
//! 1. **Legacy unpaced two-org baseline (default):** seeds a disposable
//!    file-backed hub database (`default` + `org-b`, `--tasks` tasks and
//!    `--notes` memory notes) and runs closed-loop clients for each count in
//!    `--clients` across `Registry::call`, in-process HTTP router, dispatch
//!    poll, and `/api/events/stream`.
//! 2. **Paced multi-organization scaling & S3 noisy-neighbor mode:** seeds
//!    `--orgs N` (or `--orgs 1,5,10,15,20,30`) organizations with
//!    `--tasks-per-org` / `--notes-per-org` and drives a deterministic
//!    scheduled offered load (`--rate-per-org <calls/min>`) with
//!    coordinated-omission-free scheduled-time latency, 30 s plateau buckets,
//!    optional unpaced write-heavy burster orgs (`--burst-orgs`,
//!    `--burst-clients`), and per-role (`burster` vs `victim`) + per-org
//!    breakdowns.
//! 3. **External HTTP+SSE driver (`--target-url` + `--credentials-file`):**
//!    runs on a separate load-generator machine against a remote `ua serve`
//!    over real TCP/HTTP+SSE sockets so the measured VM's sustained CPU share
//!    and memory belong strictly to the hub. Pair with `seed-db` to prepare a
//!    disposable database, policy file, and credentials manifest ahead of time.
//!
//! Wall-clock results compare runs on the same host only; they are never a CI
//! gate. Run in release:
//!
//! ```sh
//! cargo run --release -p ua-server --example bench_mixed -- \
//!     --tasks 10000 --notes 10000 --clients 1,8,32 --duration 60 --out result.json
//! cargo run --release -p ua-server --example bench_mixed -- summary result.json
//! cargo run --release -p ua-server --example bench_mixed -- compare base.json cand.json
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use rand::RngCore;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, UaResult};
use ua_server::AppState;
use ua_store::Db;
use ua_tools::families::events::EventReader;
use ua_tools::{Hub, Registry, builtin_registry};

/// Result file format; bump when a field changes meaning.
pub(crate) const SCHEMA: &str = "ua-bench-mixed/1";
pub(crate) const DEFAULT_SEED: u64 = 0x5541_4d49_5845_4431;
pub(crate) const ORG_B: &str = "org-b";
const PUBLIC_URL: &str = "https://hub.example.com";
/// Share of seeded rows that go to the default organization in the legacy
/// two-organization workload (the rest go to `org-b`).
const DEFAULT_ORG_SHARE: u64 = 60;
/// Bounded per-org queue depth for paced scheduled ticks before reporting a
/// dropped tick under extreme overload.
const PACED_QUEUE_CAP: usize = 1024;
const PROJECTS: [&str; 8] = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta"];
const TAGS: [&str; 6] = ["design", "ops", "review", "incident", "research", "release"];
const PRIORITIES: [&str; 3] = ["high", "med", "low"];
const WORDS: [&str; 64] = [
    "ledger",
    "anchor",
    "queue",
    "policy",
    "review",
    "deploy",
    "branch",
    "schema",
    "index",
    "cursor",
    "stream",
    "replay",
    "backfill",
    "verify",
    "export",
    "bundle",
    "digest",
    "signer",
    "token",
    "session",
    "profile",
    "scope",
    "tenant",
    "org",
    "member",
    "seat",
    "office",
    "approval",
    "gate",
    "claim",
    "lease",
    "fence",
    "harness",
    "runner",
    "worker",
    "node",
    "receipt",
    "evidence",
    "budget",
    "window",
    "limit",
    "sample",
    "metric",
    "latency",
    "writer",
    "reader",
    "pool",
    "admission",
    "doctor",
    "vault",
    "note",
    "graph",
    "edge",
    "rank",
    "search",
    "memory",
    "embedding",
    "chunk",
    "message",
    "mailbox",
    "handoff",
    "cycle",
    "routine",
    "workflow",
];

// --- identities -------------------------------------------------------------

/// A synthetic bench caller. Tokens are deterministic fake fixture values
/// (disposable benchmark databases only; never real credentials).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) label: String,
    pub(crate) org: String,
    pub(crate) restricted: bool,
    pub(crate) token: String,
    pub(crate) peer_label: String,
}

impl Identity {
    pub(crate) fn profile(&self) -> Profile {
        if self.restricted { Profile::Research } else { Profile::Developer }
    }

    pub(crate) fn session_key(&self) -> String {
        format!("{}-bench", self.label)
    }

    pub(crate) fn caller(&self) -> Caller {
        Caller {
            label: self.label.clone(),
            kind: ActorKind::Agent,
            profile: self.profile(),
            enforce_profile: true,
            session_key: Some(self.session_key()),
            transport: Transport::Mcp,
            org_id: self.org.clone(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        }
    }
}

/// Serializable credentials manifest written by `seed-db` and consumed by
/// `--target-url --credentials-file` on a separate load-generator host.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct CredentialsManifest {
    pub(crate) schema: String,
    pub(crate) seed: String,
    pub(crate) tasks: u64,
    pub(crate) notes: u64,
    pub(crate) tasks_per_org: u64,
    pub(crate) notes_per_org: u64,
    pub(crate) orgs: Vec<String>,
    pub(crate) identities: Vec<Identity>,
}

/// Generate a fresh random bearer token for a networked benchmark hub
/// (`seed-db`), never reusing public fixed fixture tokens on remote targets.
fn random_bench_token() -> String {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    format!("ua_bench_{}", hex::encode(raw))
}

/// Build an identity roster for `org_count` orgs with fresh random tokens
/// per run (used by `seed-db` for remote/networked hubs).
pub(crate) fn build_identities_random(org_count: usize) -> Vec<Identity> {
    let mut ids = build_identities(org_count);
    for id in &mut ids {
        id.token = random_bench_token();
    }
    ids
}

/// Atomically write `bytes` to `path` with mode `0600` on Unix by creating a
/// brand-new `0600` sibling file (`create_new`), fsyncing it, and renaming it
/// over `path`, so overwriting an existing readable file never exposes fresh
/// tokens to other local users.
pub(crate) fn write_file_0600(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("credentials");
        let mut raw = [0u8; 8];
        rand::rng().fill_bytes(&mut raw);
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", hex::encode(raw)));
        let mut f = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&tmp_path)?;
        let write_res = (|| -> anyhow::Result<()> {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            f.write_all(bytes)?;
            f.sync_all()?;
            Ok(())
        })();
        drop(f);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

/// Canonical organization id for index `idx` (`0` = `default`, `1` = `org-b`
/// for legacy compatibility, `2+` = `org-3`, `org-4`, ...).
pub(crate) fn org_name(idx: usize) -> String {
    match idx {
        0 => DEFAULT_ORG.to_string(),
        1 => ORG_B.to_string(),
        n => format!("org-{}", n + 1),
    }
}

/// Build the deterministic synthetic identity roster for `org_count` orgs
/// (2 identities per org: one ordinary `developer` and one restricted
/// `research`). For `org_count == 2`, labels and tokens match the original
/// two-org baseline byte for byte.
pub(crate) fn build_identities(org_count: usize) -> Vec<Identity> {
    let mut out = Vec::with_capacity(org_count * 2);
    for idx in 0..org_count {
        let org = org_name(idx);
        let (ord_label, ord_token, res_label, res_token) = match idx {
            0 => (
                "bench-agent-a".to_string(),
                "bench-static-token-agent-a-not-a-secret-0001".to_string(),
                "bench-reader-a".to_string(),
                "bench-static-token-reader-a-not-a-secret-03".to_string(),
            ),
            1 => (
                "bench-agent-b".to_string(),
                "bench-managed-token-agent-b-not-a-secret-02".to_string(),
                "bench-reader-b".to_string(),
                "bench-managed-token-reader-b-not-a-secret-4".to_string(),
            ),
            n => {
                let k = n + 1;
                (
                    format!("bench-agent-{k}"),
                    format!("bench-managed-token-agent-{k:04}-not-a-secret"),
                    format!("bench-reader-{k}"),
                    format!("bench-managed-token-reader-{k:04}-not-a-secret"),
                )
            }
        };
        out.push(Identity {
            label: ord_label.clone(),
            org: org.clone(),
            restricted: false,
            token: ord_token,
            peer_label: res_label.clone(),
        });
        out.push(Identity {
            label: res_label,
            org,
            restricted: true,
            token: res_token,
            peer_label: ord_label,
        });
    }
    out
}

fn ordinary_for<'a>(ids: &'a [Identity], org: &str) -> &'a Identity {
    ids.iter().find(|i| i.org == org && !i.restricted).expect("ordinary identity")
}

fn restricted_for<'a>(ids: &'a [Identity], org: &str) -> &'a Identity {
    ids.iter().find(|i| i.org == org && i.restricted).expect("restricted identity")
}

/// Legacy client assignment: organizations round-robin by client index; every
/// fourth cycle is restricted (exact match to the original two-org rule when
/// `orgs.len() == 2`).
fn client_identity<'a>(ids: &'a [Identity], orgs: &[String], i: usize) -> &'a Identity {
    let n = orgs.len().max(1);
    let org = &orgs[i % n];
    let restricted = (i / n) % 4 == 3;
    ids.iter().find(|id| id.org == *org && id.restricted == restricted).expect("client identity")
}

/// Legacy subscriber assignment: round robin over all identities (ordinary
/// first per org, then restricted, matching the original 4-identity order for
/// 2 orgs).
fn subscriber_identity<'a>(ids: &'a [Identity], orgs: &[String], j: usize) -> &'a Identity {
    let n = orgs.len().max(1);
    let org = &orgs[j % n];
    let restricted = (j / n) % 2 == 1;
    ids.iter().find(|id| id.org == *org && id.restricted == restricted).expect("subscriber identity")
}

fn restricted_default_org(ids: &[Identity]) -> Vec<&Identity> {
    ids.iter().filter(|i| i.restricted && i.org == DEFAULT_ORG).collect()
}

/// The active policy: restricted callers may not write tasks or notes (a
/// `tool` deny), deletes need an approval and a rate limit applies to a tool
/// the workload does not call. With a policy file set, every governed call
/// evaluates it and reserves its `tool_calls` row in one write transaction.
///
/// The deny rules name the profile (`profile:research`), never an agent
/// label: a label in `roles` or `profile_defaults` is hub configuration,
/// which reserves it to the default organization, so naming a non-default
/// org's restricted identity there would make its managed token resolve to no
/// one.
pub(crate) fn policy_yaml(ids: &[Identity]) -> String {
    let defaults: String =
        restricted_default_org(ids).iter().map(|i| format!("  {}: research\n", i.label)).collect();
    format!(
        "version: 1\nenabled: true\ndefault_action: allow\nprofile_defaults:\n{defaults}rules:\n  \
         - name: bench-restricted-no-task-writes\n    type: tool\n    tool: \"task_add\"\n    action: deny\n    \
         roles: [\"profile:research\"]\n    description: Restricted bench callers read only.\n  \
         - name: bench-restricted-no-note-writes\n    type: tool\n    tool: \"memory_save\"\n    action: deny\n    \
         roles: [\"profile:research\"]\n  \
         - name: bench-deletes-need-approval\n    type: tool\n    tool: \"task_delete\"\n    \
         action: require_approval\n  \
         - name: bench-search-rate\n    type: rate_limit\n    tool: \"web_search\"\n    max_calls: 30\n    \
         window_seconds: 60\n"
    )
}

// --- workload ---------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Op {
    RegTaskList,
    DispatchPoll,
    RegMemorySearch,
    RegTaskAdd,
    RegMemorySave,
    RegTaskAddRestricted,
    RegMemorySaveRestricted,
    HttpToolTaskList,
    HttpApiTasks,
    HttpApiBoard,
    HttpTaskCreate,
    HttpMessageSend,
}

impl Op {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Op::RegTaskList => "registry.task_list",
            Op::DispatchPoll => "dispatch.poll",
            Op::RegMemorySearch => "registry.memory_search",
            Op::RegTaskAdd => "registry.task_add",
            Op::RegMemorySave => "registry.memory_save",
            Op::RegTaskAddRestricted => "registry.task_add.restricted",
            Op::RegMemorySaveRestricted => "registry.memory_save.restricted",
            Op::HttpToolTaskList => "http.tools.task_list",
            Op::HttpApiTasks => "http.api.tasks",
            Op::HttpApiBoard => "http.api.board",
            Op::HttpTaskCreate => "http.api.task_create",
            Op::HttpMessageSend => "http.tools.message_send",
        }
    }

    pub(crate) fn class(self) -> &'static str {
        match self {
            Op::RegTaskList | Op::DispatchPoll | Op::RegMemorySearch => "read",
            Op::HttpToolTaskList | Op::HttpApiTasks | Op::HttpApiBoard => "read",
            Op::RegTaskAddRestricted | Op::RegMemorySaveRestricted => "denied-write",
            _ => "write",
        }
    }

    pub(crate) fn is_restricted(self) -> bool {
        matches!(self, Op::RegTaskAddRestricted | Op::RegMemorySaveRestricted)
    }
}

/// Ordinary callers (legacy unpaced mode): about 70% reads, 30% writes.
const ORDINARY_MIX: [(Op, u32); 10] = [
    (Op::RegTaskList, 16),
    (Op::DispatchPoll, 16),
    (Op::RegMemorySearch, 10),
    (Op::HttpToolTaskList, 10),
    (Op::HttpApiTasks, 3),
    (Op::HttpApiBoard, 2),
    (Op::RegTaskAdd, 10),
    (Op::RegMemorySave, 5),
    (Op::HttpTaskCreate, 3),
    (Op::HttpMessageSend, 8),
];

/// Restricted callers (legacy unpaced mode): reads, messages, and denied writes.
const RESTRICTED_MIX: [(Op, u32); 7] = [
    (Op::RegTaskList, 30),
    (Op::HttpToolTaskList, 20),
    (Op::RegMemorySearch, 20),
    (Op::HttpApiTasks, 2),
    (Op::HttpMessageSend, 8),
    (Op::RegTaskAddRestricted, 10),
    (Op::RegMemorySaveRestricted, 10),
];

/// Paced per-organization steady mix: 70% reads, 25% writes, 5% policy-denied
/// writes (matching the hosted capacity benchmark plan).
pub(crate) const PACED_ORG_MIX: [(Op, u32); 12] = [
    (Op::RegTaskList, 20),
    (Op::DispatchPoll, 15),
    (Op::RegMemorySearch, 15),
    (Op::HttpToolTaskList, 10),
    (Op::HttpApiTasks, 5),
    (Op::HttpApiBoard, 5),
    (Op::RegTaskAdd, 8),
    (Op::RegMemorySave, 5),
    (Op::HttpTaskCreate, 4),
    (Op::HttpMessageSend, 8),
    (Op::RegTaskAddRestricted, 3),
    (Op::RegMemorySaveRestricted, 2),
];

/// S3 noisy-neighbor burster mix: 80% writes, 20% reads, run unpaced.
pub(crate) const BURSTER_MIX: [(Op, u32); 6] = [
    (Op::RegTaskAdd, 25),
    (Op::RegMemorySave, 15),
    (Op::HttpTaskCreate, 15),
    (Op::HttpMessageSend, 25),
    (Op::RegTaskList, 10),
    (Op::RegMemorySearch, 10),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum OrgRole {
    Steady,
    Victim,
    Burster,
}

impl OrgRole {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            OrgRole::Steady => "steady",
            OrgRole::Victim => "victim",
            OrgRole::Burster => "burster",
        }
    }
}

/// Assign roles for an `orgs` slice given `burst_orgs`: when `burst_orgs == 0`
/// every org is `Steady`; otherwise the last `burst_orgs` are `Burster` and
/// the leading orgs are `Victim` (keeping `default` as a steady victim
/// whenever `burst_orgs < orgs.len()`).
pub(crate) fn assign_org_roles(orgs: &[String], burst_orgs: usize) -> BTreeMap<String, OrgRole> {
    let mut out = BTreeMap::new();
    let burst_orgs = burst_orgs.min(orgs.len());
    let victim_count = orgs.len().saturating_sub(burst_orgs);
    for (idx, org) in orgs.iter().enumerate() {
        let role = if burst_orgs == 0 {
            OrgRole::Steady
        } else if idx < victim_count {
            OrgRole::Victim
        } else {
            OrgRole::Burster
        };
        out.insert(org.clone(), role);
    }
    out
}

/// Deterministic SplitMix64, as in `crates/ua-graph/examples/bench_graph.rs`.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub(crate) fn below(&mut self, upper: u64) -> u64 {
        self.next_u64() % upper.max(1)
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
    fn words(&mut self, n: usize) -> String {
        (0..n).map(|_| *self.pick(&WORDS)).collect::<Vec<_>>().join(" ")
    }
}

pub(crate) fn pick_op(mix: &[(Op, u32)], rng: &mut Rng) -> Op {
    let total: u32 = mix.iter().map(|(_, w)| w).sum();
    let mut at = rng.below(u64::from(total)) as u32;
    for (op, w) in mix {
        if at < *w {
            return *op;
        }
        at -= w;
    }
    mix[0].0
}

// --- paced schedule math ----------------------------------------------------

/// Compute deterministic fixed inter-arrival tick schedule for one org
/// starting at `origin`, staggered by `(org_idx / steady_orgs) * interval`.
pub(crate) fn paced_org_interval(rate_per_org_rpm: f64) -> Duration {
    Duration::from_secs_f64(60.0 / rate_per_org_rpm.max(0.01))
}

pub(crate) fn paced_phase_offset(org_idx: usize, steady_orgs: usize, interval: Duration) -> Duration {
    let denom = steady_orgs.max(1) as f64;
    Duration::from_secs_f64(interval.as_secs_f64() * (org_idx as f64 / denom))
}

/// Coordinated-omission-free scheduled-time latency: wall time from the tick's
/// scheduled dispatch instant to completion (includes both queue wait and
/// service duration).
pub(crate) fn compute_scheduled_latency(scheduled_at: Instant, completed_at: Instant) -> Duration {
    completed_at.saturating_duration_since(scheduled_at)
}

/// Whether `ts` falls in the half-open measurement window `[measure_from, measure_until)`.
pub(crate) fn in_measure_window(ts: Instant, measure_from: Instant, measure_until: Instant) -> bool {
    ts >= measure_from && ts < measure_until
}

/// Bucket index by completion time within `[measure_from, measure_until)`.
/// Returns `None` for completions outside the measured window so late drains
/// do not open extra buckets and growing backlogs lower late-bucket rates.
pub(crate) fn completion_bucket(
    completed: Instant,
    measure_from: Instant,
    measure_until: Instant,
    bucket_s: u64,
) -> Option<u64> {
    if !in_measure_window(completed, measure_from, measure_until) {
        return None;
    }
    Some(completed.saturating_duration_since(measure_from).as_secs() / bucket_s.max(1))
}

/// Count the planned ticks without walking the schedule before dispatch.
/// Subtracting the half-open warmup count preserves the staggered start.
pub(crate) fn planned_offers(first: Instant, interval: Duration, from: Instant, until: Instant) -> u64 {
    let before = |end: Instant| end.saturating_duration_since(first).as_nanos().div_ceil(interval.as_nanos());
    (before(until) - before(from)) as u64
}

/// Deterministic iterator of scheduled tick instants strictly inside
/// `[first_tick, measure_until)` (half-open, so a tick landing at exactly
/// `measure_until` is never emitted or counted).
pub(crate) fn scheduled_ticks_until(
    first_tick: Instant,
    interval: Duration,
    measure_until: Instant,
) -> impl Iterator<Item = Instant> {
    let mut next_tick = first_tick;
    std::iter::from_fn(move || {
        if next_tick < measure_until {
            let cur = next_tick;
            next_tick += interval;
            Some(cur)
        } else {
            None
        }
    })
}

// --- outcomes and recording -------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ok,
    Denied(String),
    Capacity(String),
    Error(String),
}

pub(crate) fn registry_outcome(r: &UaResult<Value>) -> Outcome {
    match r {
        Ok(_) => Outcome::Ok,
        Err(e) if e.code() == "organization_limited" || e.reason_code() == Some("organization_limited") => {
            Outcome::Capacity("organization_limited".into())
        }
        Err(e @ UaError::Denied { .. }) => Outcome::Denied(code_of(e)),
        Err(e) => Outcome::Error(code_of(e)),
    }
}

fn code_of(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

#[derive(Default, Clone)]
pub(crate) struct OpRec {
    pub(crate) lat_us: Vec<u32>,
    pub(crate) service_lat_us: Vec<u32>,
    pub(crate) completed_in_window: u64,
    pub(crate) ok: u64,
    capacity: u64,
    expected_denials: u64,
    useful_in_window: u64,
    // Completed as intended, including expected negative probes but never throttles.
    fulfilled_in_window: u64,
    pub(crate) denied: u64,
    pub(crate) errors: u64,
    pub(crate) codes: BTreeMap<String, u64>,
}

impl OpRec {
    fn push(&mut self, op: Op, scheduled: Duration, service: Duration, in_window: bool, outcome: &Outcome) {
        self.lat_us.push(dur_us(scheduled));
        self.service_lat_us.push(dur_us(service));
        if in_window {
            self.completed_in_window += 1;
            if matches!(outcome, Outcome::Ok) && !op.is_restricted() {
                self.useful_in_window += 1;
                self.fulfilled_in_window += 1;
            }
        }
        match outcome {
            Outcome::Ok => self.ok += 1,
            Outcome::Denied(c) => {
                self.denied += 1;
                if op.is_restricted() && matches!(c.as_str(), "profile_denied" | "policy_deny") {
                    self.expected_denials += 1;
                    self.fulfilled_in_window += u64::from(in_window);
                }
                *self.codes.entry(format!("denied:{c}")).or_default() += 1;
            }
            Outcome::Capacity(c) => {
                self.capacity += 1;
                *self.codes.entry(format!("capacity:{c}")).or_default() += 1;
            }
            Outcome::Error(c) => {
                self.errors += 1;
                *self.codes.entry(c.clone()).or_default() += 1;
            }
        }
    }

    fn merge(&mut self, other: OpRec) {
        self.lat_us.extend(other.lat_us);
        self.service_lat_us.extend(other.service_lat_us);
        self.completed_in_window += other.completed_in_window;
        self.ok += other.ok;
        self.capacity += other.capacity;
        self.expected_denials += other.expected_denials;
        self.useful_in_window += other.useful_in_window;
        self.fulfilled_in_window += other.fulfilled_in_window;
        self.denied += other.denied;
        self.errors += other.errors;
        for (c, n) in other.codes {
            *self.codes.entry(c).or_default() += n;
        }
    }
}

#[derive(Default, Clone)]
pub(crate) struct BucketRec {
    pub(crate) lat_us: Vec<u32>,
    pub(crate) errors: u64,
}

impl BucketRec {
    fn merge(&mut self, other: BucketRec) {
        self.lat_us.extend(other.lat_us);
        self.errors += other.errors;
    }
}

#[derive(Default, Clone)]
pub(crate) struct OrgSummaryRec {
    pub(crate) offered_calls: u64,
    pub(crate) dropped_ticks: u64,
    write_buckets: BTreeMap<u64, u64>,
    pub(crate) ops: BTreeMap<&'static str, (Op, OpRec)>,
}

impl OrgSummaryRec {
    fn merge(&mut self, other: OrgSummaryRec) {
        self.offered_calls += other.offered_calls;
        self.dropped_ticks += other.dropped_ticks;
        for (idx, n) in other.write_buckets {
            *self.write_buckets.entry(idx).or_default() += n;
        }
        for (name, (op, rec)) in other.ops {
            self.ops.entry(name).or_insert_with(|| (op, OpRec::default())).1.merge(rec);
        }
    }
}

#[derive(Default)]
pub(crate) struct Recorder {
    pub(crate) ops: BTreeMap<&'static str, (Op, OpRec)>,
    pub(crate) by_org: BTreeMap<String, OrgSummaryRec>,
    pub(crate) buckets: BTreeMap<u64, BucketRec>,
}

fn dur_us(d: Duration) -> u32 {
    d.as_micros().min(u128::from(u32::MAX)) as u32
}

impl Recorder {
    pub(crate) fn record_full(
        &mut self,
        org: &str,
        op: Op,
        scheduled_lat: Duration,
        service_lat: Duration,
        bucket_idx: Option<u64>,
        outcome: Outcome,
    ) {
        let is_err = matches!(outcome, Outcome::Error(_));
        let in_window = bucket_idx.is_some();
        self.ops.entry(op.name()).or_insert_with(|| (op, OpRec::default())).1.push(
            op,
            scheduled_lat,
            service_lat,
            in_window,
            &outcome,
        );
        let org_rec = self.by_org.entry(org.to_string()).or_default();
        if let Some(idx) = bucket_idx
            && op.class() == "write"
            && outcome == Outcome::Ok
        {
            *org_rec.write_buckets.entry(idx).or_default() += 1;
        }
        org_rec.ops.entry(op.name()).or_insert_with(|| (op, OpRec::default())).1.push(
            op,
            scheduled_lat,
            service_lat,
            in_window,
            &outcome,
        );
        if let Some(b) = bucket_idx {
            let entry = self.buckets.entry(b).or_default();
            entry.lat_us.push(dur_us(scheduled_lat));
            if is_err {
                entry.errors += 1;
            }
        }
    }

    pub(crate) fn add_offered(&mut self, org: &str, offered: u64, dropped: u64) {
        let entry = self.by_org.entry(org.to_string()).or_default();
        entry.offered_calls += offered;
        entry.dropped_ticks += dropped;
    }

    pub(crate) fn merge(&mut self, other: Recorder) {
        for (name, (op, rec)) in other.ops {
            self.ops.entry(name).or_insert_with(|| (op, OpRec::default())).1.merge(rec);
        }
        for (org, rec) in other.by_org {
            self.by_org.entry(org).or_default().merge(rec);
        }
        for (b, rec) in other.buckets {
            self.buckets.entry(b).or_default().merge(rec);
        }
    }
}

/// Nearest-rank percentile over sorted samples.
pub(crate) fn pct<T: Copy + Into<f64>>(sorted: &[T], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1].into()
}

fn ms(us: f64) -> f64 {
    (us / 1000.0 * 1000.0).round() / 1000.0
}

fn latency_json(sorted_us: &[u32]) -> Value {
    json!({
        "p50_ms": ms(pct(sorted_us, 50.0)),
        "p95_ms": ms(pct(sorted_us, 95.0)),
        "p99_ms": ms(pct(sorted_us, 99.0)),
        "max_ms": ms(sorted_us.last().copied().map(f64::from).unwrap_or(0.0)),
    })
}

/// Compute bucket time-series JSON and E2 burst-plateau degradation percent.
/// Emits every bucket `0..total_buckets` (including zero-completion buckets)
/// so stalls or growing backlogs appear as reduced/zero throughput rather than
/// disappearing from the plateau check.
pub(crate) fn build_buckets_json(
    buckets: &BTreeMap<u64, BucketRec>,
    bucket_s: u64,
    measure_duration_s: f64,
) -> (Vec<Value>, Option<f64>) {
    let bucket_s = bucket_s.max(1);
    let total_buckets = ((measure_duration_s.ceil() as u64).max(1)).div_ceil(bucket_s);
    let mut rows = Vec::with_capacity(total_buckets as usize);
    let mut counts_and_spans: Vec<(usize, f64)> = Vec::with_capacity(total_buckets as usize);
    for idx in 0..total_buckets {
        let start_s = (idx * bucket_s) as f64;
        let span_s = (measure_duration_s - start_s).clamp(0.001, bucket_s as f64);
        let (mut lat, errors) = match buckets.get(&idx) {
            Some(rec) => (rec.lat_us.clone(), rec.errors),
            None => (Vec::new(), 0),
        };
        lat.sort_unstable();
        let rate = lat.len() as f64 / span_s;
        counts_and_spans.push((lat.len(), span_s));
        rows.push(json!({
            "bucket_index": idx,
            "offset_s": idx * bucket_s,
            "calls": lat.len(),
            "calls_per_s": round3(rate),
            "p50_ms": ms(pct(&lat, 50.0)),
            "p95_ms": ms(pct(&lat, 95.0)),
            "errors": errors,
        }));
    }
    let degradation = if counts_and_spans.len() < 2 {
        None
    } else {
        let early_n = ((60 / bucket_s) as usize).clamp(1, counts_and_spans.len() / 2);
        let late_n = ((180 / bucket_s) as usize).clamp(1, counts_and_spans.len() - early_n);
        let early_calls: f64 = counts_and_spans[..early_n].iter().map(|(c, _)| *c as f64).sum();
        let early_s: f64 = counts_and_spans[..early_n].iter().map(|(_, s)| *s).sum();
        let late_calls: f64 =
            counts_and_spans[counts_and_spans.len() - late_n..].iter().map(|(c, _)| *c as f64).sum();
        let late_s: f64 = counts_and_spans[counts_and_spans.len() - late_n..].iter().map(|(_, s)| *s).sum();
        let early_avg = early_calls / early_s.max(0.001);
        let late_avg = late_calls / late_s.max(0.001);
        if early_avg > 0.0 { Some(round3(((early_avg - late_avg) / early_avg) * 100.0)) } else { None }
    };
    (rows, degradation)
}

/// Summarize one group of `OrgSummaryRec`s (either a single org or a role
/// aggregate such as `victim` vs `burster`).
pub(crate) fn summarize_org_group(
    orgs: &[String],
    rec_map: &BTreeMap<String, OrgSummaryRec>,
    streams: &[&StreamRec],
    duration_s: f64,
    role: Option<OrgRole>,
) -> Value {
    let mut all_sched = Vec::new();
    let mut all_svc = Vec::new();
    let mut by_class: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    let mut codes: BTreeMap<String, u64> = BTreeMap::new();
    let (mut offered, mut dropped, mut completed_in_window, mut ok, mut denied, mut errors) =
        (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut outcomes = Map::new();
    let mut fulfilled = 0;
    let (mut capacity, mut useful, mut expected_denials, mut unexpected_ok) = (0, 0, 0, 0);
    for org in orgs {
        if let Some(o) = rec_map.get(org) {
            offered += o.offered_calls;
            dropped += o.dropped_ticks;
            for (op, r) in o.ops.values() {
                all_sched.extend_from_slice(&r.lat_us);
                all_svc.extend_from_slice(&r.service_lat_us);
                by_class.entry(op.class()).or_default().extend_from_slice(&r.lat_us);
                completed_in_window += r.completed_in_window;
                capacity += r.capacity;
                useful += r.useful_in_window;
                fulfilled += r.fulfilled_in_window;
                expected_denials += r.expected_denials;
                if op.is_restricted() {
                    unexpected_ok += r.ok;
                }
                if orgs.len() == 1 {
                    outcomes.insert(
                        op.name().into(),
                        json!({
                            "calls": r.lat_us.len(), "completed_in_window": r.completed_in_window,
                            "ok": r.ok, "denied": r.denied, "expected_denials": r.expected_denials,
                            "capacity_refused": r.capacity, "errors": r.errors,
                            "useful_in_window": r.useful_in_window,
                            "fulfilled_in_window": r.fulfilled_in_window,
                        }),
                    );
                }
                ok += r.ok;
                denied += r.denied;
                errors += r.errors;
                for (c, n) in &r.codes {
                    *codes.entry(c.clone()).or_default() += *n;
                }
            }
        }
    }
    all_sched.sort_unstable();
    all_svc.sort_unstable();
    let mut classes = Map::new();
    for (class, mut v) in by_class {
        v.sort_unstable();
        let mut c = latency_json(&v);
        c["calls"] = json!(v.len());
        classes.insert(class.into(), c);
    }
    let mut out = latency_json(&all_sched);
    if let Some(r) = role {
        out["role"] = json!(r.as_str());
    }
    out["org_count"] = json!(orgs.len());
    out["orgs"] = json!(orgs);
    out["offered_calls"] = json!(offered);
    out["offered_calls_per_s"] = json!(round3(offered as f64 / duration_s.max(0.001)));
    out["dropped_schedule_ticks"] = json!(dropped);
    out["calls"] = json!(all_sched.len());
    out["completed_in_window"] = json!(completed_in_window);
    out["calls_per_s"] = json!(round3(completed_in_window as f64 / duration_s.max(0.001)));
    out["service_p50_ms"] = json!(ms(pct(&all_svc, 50.0)));
    out["service_p95_ms"] = json!(ms(pct(&all_svc, 95.0)));
    out["service_p99_ms"] = json!(ms(pct(&all_svc, 99.0)));
    out["ok"] = json!(ok);
    out["denied"] = json!(denied);
    out["errors"] = json!(errors);
    out["capacity_refused"] = json!(capacity);
    out["expected_denials"] = json!(expected_denials);
    out["unexpected_successes"] = json!(unexpected_ok);
    out["useful_in_window"] = json!(useful);
    out["fulfilled_in_window"] = json!(fulfilled);
    out["useful_per_s"] = json!(round3(useful as f64 / duration_s.max(0.001)));
    if let [org] = orgs {
        out["outcomes_by_op"] = Value::Object(outcomes);
        // Sparse by completion bucket. An absent bucket has zero successful writes.
        out["writes_in_window_by_bucket"] = json!(rec_map.get(org).map(|o| &o.write_buckets));
    }
    out["codes"] = json!(codes);
    out["classes"] = Value::Object(classes);
    out["sse"] = summarize_streams(streams);
    out
}

fn summarize_streams(streams: &[&StreamRec]) -> Value {
    let external = streams.iter().any(|s| s.external);
    let mut delays: Vec<u32> = streams.iter().flat_map(|s| s.delays_ms.iter().copied()).collect();
    delays.sort_unstable();
    let mut opens: Vec<f64> = streams.iter().filter(|s| s.open_error.is_none()).map(|s| s.open_ms).collect();
    opens.sort_by(f64::total_cmp);
    let open_errors: Vec<&str> = streams.iter().filter_map(|s| s.open_error.as_deref()).collect();
    let (d50, d95, d99, dmax) = if external {
        (Value::Null, Value::Null, Value::Null, Value::Null)
    } else {
        (
            json!(pct(&delays, 50.0)),
            json!(pct(&delays, 95.0)),
            json!(pct(&delays, 99.0)),
            json!(delays.last().copied().unwrap_or(0)),
        )
    };
    json!({
        "subscribers": streams.len(),
        "open_errors": open_errors,
        "opened": opens.len(),
        "capacity_refused": open_errors.iter().filter(|s| **s == "429").count(),
        "denied": open_errors.iter().filter(|s| **s == "403").count(),
        "failed": open_errors.iter().filter(|s| !matches!(**s, "429" | "403")).count(),
        "open_p50_ms": round3(pct(&opens, 50.0)),
        "open_max_ms": round3(opens.last().copied().unwrap_or(0.0)),
        "events_delivered": streams.iter().map(|s| s.events).sum::<u64>(),
        "visibility_checked_delivered": streams.iter().map(|s| s.visibility_checked).sum::<u64>(),
        "gaps": streams.iter().map(|s| s.gaps).sum::<u64>(),
        "revoked": streams.iter().map(|s| s.revoked).sum::<u64>(),
        "disconnects": streams.iter().map(|s| s.disconnects).sum::<u64>(),
        "delay_p50_ms": d50,
        "delay_p95_ms": d95,
        "delay_p99_ms": d99,
        "delay_max_ms": dmax,
    })
}

// --- command line -----------------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) struct RunArgs {
    pub(crate) tasks: u64,
    pub(crate) notes: u64,
    pub(crate) tasks_per_org: Option<u64>,
    pub(crate) notes_per_org: Option<u64>,
    pub(crate) orgs: Vec<usize>,
    pub(crate) orgs_explicit: bool,
    pub(crate) clients: Vec<usize>,
    pub(crate) clients_per_org: usize,
    pub(crate) rate_per_org_rpm: Option<f64>,
    pub(crate) burst_orgs: usize,
    pub(crate) burst_clients: usize,
    pub(crate) burst_sse: usize,
    pub(crate) sse: Option<usize>,
    pub(crate) sse_per_org: usize,
    pub(crate) sse_per_org_explicit: bool,
    pub(crate) duration_s: u64,
    pub(crate) warmup_s: u64,
    pub(crate) bucket_s: u64,
    pub(crate) seed: u64,
    pub(crate) target_url: Option<String>,
    pub(crate) credentials_file: Option<PathBuf>,
    pub(crate) out: Option<PathBuf>,
    pub(crate) summary_md: Option<PathBuf>,
    pub(crate) checkout: Option<PathBuf>,
    pub(crate) org_limits: Option<PathBuf>,
    pub(crate) revision: Option<String>,
    pub(crate) label: Option<String>,
}

impl Default for RunArgs {
    fn default() -> Self {
        Self {
            tasks: 10_000,
            notes: 10_000,
            tasks_per_org: None,
            notes_per_org: None,
            orgs: vec![2],
            orgs_explicit: false,
            clients: vec![1, 8, 32],
            clients_per_org: 4,
            rate_per_org_rpm: None,
            burst_orgs: 0,
            burst_clients: 8,
            burst_sse: 8,
            sse: None,
            sse_per_org: 2,
            sse_per_org_explicit: false,
            duration_s: 60,
            warmup_s: 10,
            bucket_s: 30,
            seed: DEFAULT_SEED,
            target_url: None,
            credentials_file: None,
            out: None,
            summary_md: None,
            checkout: None,
            org_limits: None,
            revision: None,
            label: None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SeedDbArgs {
    pub(crate) db: PathBuf,
    pub(crate) policy_out: PathBuf,
    pub(crate) credentials_out: PathBuf,
    pub(crate) orgs: usize,
    pub(crate) tasks_per_org: u64,
    pub(crate) notes_per_org: u64,
    pub(crate) seed: u64,
}

const USAGE: &str = "usage:
  bench_mixed [run] [--tasks N] [--notes N] [--tasks-per-org N] [--notes-per-org N]
                    [--orgs 1,5,10,15,20,30] [--clients 1,8,32] [--clients-per-org N]
                    [--rate-per-org RPM] [--burst-orgs K] [--burst-clients C] [--burst-sse S]
                    [--sse N] [--sse-per-org N] [--duration S] [--warmup S] [--bucket-s S]
                    [--target-url URL --credentials-file FILE.json]
                    [--seed X] [--out FILE.json] [--summary-md FILE.md]
                    [--org-limits off|FILE] [--checkout DIR] [--revision SHA] [--label TEXT]
  bench_mixed seed-db --db FILE.db --policy-out policy.yaml --credentials-out creds.json
                      [--orgs N] [--tasks-per-org N] [--notes-per-org N] [--seed X]
  bench_mixed summary RESULT.json...
  bench_mixed compare BASELINE.json CANDIDATE.json";

fn parse_seed(v: &str) -> Result<u64, String> {
    match v.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).map_err(|e| format!("--seed: {e}")),
        None => v.parse().map_err(|e| format!("--seed: {e}")),
    }
}

pub(crate) fn parse_run(mut it: impl Iterator<Item = String>) -> Result<RunArgs, String> {
    let mut a = RunArgs::default();
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        let num = |v: String| v.parse::<u64>().map_err(|e| format!("{flag}: {e}"));
        match flag.as_str() {
            "--tasks" => a.tasks = num(val()?)?,
            "--notes" => a.notes = num(val()?)?,
            "--tasks-per-org" => a.tasks_per_org = Some(num(val()?)?),
            "--notes-per-org" => a.notes_per_org = Some(num(val()?)?),
            "--orgs" => {
                a.orgs = val()?
                    .split(',')
                    .map(|c| c.trim().parse::<usize>().map_err(|e| format!("--orgs: {e}")))
                    .collect::<Result<_, _>>()?;
                if a.orgs.is_empty() || a.orgs.contains(&0) {
                    return Err("--orgs takes positive counts".into());
                }
                a.orgs_explicit = true;
            }
            "--clients" => {
                a.clients = val()?
                    .split(',')
                    .map(|c| c.trim().parse::<usize>().map_err(|e| format!("--clients: {e}")))
                    .collect::<Result<_, _>>()?;
                if a.clients.is_empty() || a.clients.contains(&0) {
                    return Err("--clients takes positive counts".into());
                }
            }
            "--clients-per-org" => {
                a.clients_per_org = (num(val()?)? as usize).max(1);
            }
            "--rate-per-org" => {
                let r: f64 = val()?.parse().map_err(|e| format!("--rate-per-org: {e}"))?;
                if !r.is_finite() || r <= 0.0 || paced_org_interval(r).is_zero() {
                    return Err(
                        "--rate-per-org must be positive and finite with a nonzero tick interval".into()
                    );
                }
                a.rate_per_org_rpm = Some(r);
            }
            "--burst-orgs" => a.burst_orgs = num(val()?)? as usize,
            "--burst-clients" => a.burst_clients = (num(val()?)? as usize).max(1),
            "--burst-sse" => a.burst_sse = num(val()?)? as usize,
            "--sse" => a.sse = Some(num(val()?)? as usize),
            "--sse-per-org" => {
                a.sse_per_org = num(val()?)? as usize;
                a.sse_per_org_explicit = true;
            }
            "--duration" => a.duration_s = num(val()?)?.max(1),
            "--warmup" => a.warmup_s = num(val()?)?,
            "--bucket-s" => a.bucket_s = num(val()?)?.max(1),
            "--target-url" => a.target_url = Some(val()?.trim_end_matches('/').to_string()),
            "--credentials-file" => a.credentials_file = Some(PathBuf::from(val()?)),
            "--seed" => a.seed = parse_seed(&val()?)?,
            "--out" => a.out = Some(PathBuf::from(val()?)),
            "--summary-md" => a.summary_md = Some(PathBuf::from(val()?)),
            "--checkout" => a.checkout = Some(PathBuf::from(val()?)),
            "--org-limits" => {
                let value = val()?;
                a.org_limits = (value != "off").then(|| PathBuf::from(value));
            }
            "--revision" => a.revision = Some(val()?),
            "--label" => a.label = Some(val()?),
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown flag {other}\n{USAGE}")),
        }
    }
    if a.target_url.is_some() && a.org_limits.is_some() {
        return Err("--org-limits FILE requires an in-process hub".into());
    }
    if a.target_url.is_some() && a.credentials_file.is_none() {
        return Err("--target-url requires --credentials-file".into());
    }
    if a.credentials_file.is_some() && a.target_url.is_none() {
        return Err("--credentials-file requires --target-url".into());
    }
    if a.target_url.is_some() && a.orgs.len() > 1 {
        return Err(
            "--target-url accepts at most one organization count in --orgs (run one tier per external target)"
                .into(),
        );
    }
    if a.burst_orgs > 0 {
        // In external mode without an explicit --orgs override, the active org
        // count comes from the credentials manifest and is checked in run_external.
        if a.target_url.is_none() || a.orgs_explicit {
            for &org_count in &a.orgs {
                if a.burst_orgs >= org_count {
                    return Err(format!(
                        "--burst-orgs ({}) must be less than every requested --orgs tier (got {org_count}) so at least one victim organization remains",
                        a.burst_orgs
                    ));
                }
            }
        }
        if a.rate_per_org_rpm.is_none() {
            // Default victim pacing matches the hosted capacity plan (120 calls/min).
            a.rate_per_org_rpm = Some(120.0);
        }
    }
    Ok(a)
}

pub(crate) fn parse_seed_db(mut it: impl Iterator<Item = String>) -> Result<SeedDbArgs, String> {
    let mut db = None;
    let mut policy_out = None;
    let mut credentials_out = None;
    let mut orgs = 10usize;
    let mut tasks_per_org = 1_000u64;
    let mut notes_per_org = 1_000u64;
    let mut seed = DEFAULT_SEED;
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        let num = |v: String| v.parse::<u64>().map_err(|e| format!("{flag}: {e}"));
        match flag.as_str() {
            "--db" => db = Some(PathBuf::from(val()?)),
            "--policy-out" => policy_out = Some(PathBuf::from(val()?)),
            "--credentials-out" => credentials_out = Some(PathBuf::from(val()?)),
            "--orgs" => {
                orgs = num(val()?)? as usize;
                if orgs == 0 {
                    return Err("--orgs must be >= 1".into());
                }
            }
            "--tasks-per-org" => tasks_per_org = num(val()?)?,
            "--notes-per-org" => notes_per_org = num(val()?)?,
            "--seed" => seed = parse_seed(&val()?)?,
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown flag {other}\n{USAGE}")),
        }
    }
    Ok(SeedDbArgs {
        db: db.ok_or_else(|| "seed-db requires --db".to_string())?,
        policy_out: policy_out.ok_or_else(|| "seed-db requires --policy-out".to_string())?,
        credentials_out: credentials_out.ok_or_else(|| "seed-db requires --credentials-out".to_string())?,
        orgs,
        tasks_per_org,
        notes_per_org,
        seed,
    })
}

fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut args = std::env::args().skip(1).peekable();
    match args.peek().map(String::as_str) {
        Some("summary") => {
            args.next();
            let mut md = String::new();
            for path in args {
                md.push_str(&summary_markdown(&read_json(Path::new(&path))?));
            }
            print!("{md}");
            Ok(())
        }
        Some("compare") => {
            args.next();
            let (Some(b), Some(c)) = (args.next(), args.next()) else {
                anyhow::bail!("{USAGE}");
            };
            print!("{}", compare_markdown(&read_json(Path::new(&b))?, &read_json(Path::new(&c))?));
            Ok(())
        }
        Some("seed-db") => {
            args.next();
            let a = parse_seed_db(args).map_err(|e| anyhow::anyhow!(e))?;
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            let report = rt.block_on(seed_db_command(&a))?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Some("run") => {
            args.next();
            run_main(args)
        }
        _ => run_main(args),
    }
}

fn read_json(path: &Path) -> anyhow::Result<Value> {
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

fn run_main(args: impl Iterator<Item = String>) -> anyhow::Result<()> {
    let a = parse_run(args).map_err(|e| anyhow::anyhow!(e))?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = rt.block_on(run(&a))?;
    let text = serde_json::to_string_pretty(&result)?;
    match &a.out {
        Some(p) => std::fs::write(p, format!("{text}\n"))?,
        None => println!("{text}"),
    }
    let md = summary_markdown(&result);
    match &a.summary_md {
        Some(p) => std::fs::write(p, md)?,
        None => eprint!("{md}"),
    }
    Ok(())
}

// --- seed-db command (for second-machine VM runs) ---------------------------

pub(crate) async fn seed_db_command(a: &SeedDbArgs) -> anyhow::Result<Value> {
    // Generate fresh random tokens per run so public fixture tokens never
    // become valid credentials on a networked benchmark hub.
    let ids = build_identities_random(a.orgs);
    let orgs: Vec<String> = (0..a.orgs).map(org_name).collect();
    if let Some(parent) = a.policy_out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    if let Some(parent) = a.credentials_out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    if let Some(parent) = a.db.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&a.policy_out, policy_yaml(&ids))?;
    let home = a.db.parent().unwrap_or_else(|| Path::new("."));
    // Open strictly from DB + policy (no static agent_tokens or [profiles] in
    // config) so a real remote `ua serve` started with only the seeded DB and
    // policy file authenticates every organization, including `default`.
    let mut cfg = Config::for_home(home);
    cfg.db_path = Some(a.db.clone());
    cfg.public_url = Some(PUBLIC_URL.into());
    cfg.enforce_auth = true;
    cfg.oauth_enabled = false;
    cfg.policy_file = Some(a.policy_out.clone());

    let registry = Arc::new(builtin_registry());
    let hub = Hub::open(cfg)?;
    ua_tools::people::bootstrap(&hub)?;
    seed_all_orgs_tokens_and_profiles(&hub, &orgs, &ids)?;
    let total_tasks = a.tasks_per_org * a.orgs as u64;
    let total_notes = a.notes_per_org * a.orgs as u64;
    let run_args = RunArgs {
        tasks: total_tasks,
        notes: total_notes,
        tasks_per_org: Some(a.tasks_per_org),
        notes_per_org: Some(a.notes_per_org),
        orgs: vec![a.orgs],
        orgs_explicit: true,
        seed: a.seed,
        ..RunArgs::default()
    };
    let seed_report = seed(&hub, &registry, &run_args, &orgs, &ids).await?;
    hub.db().checkpoint_truncate()?;

    let manifest = CredentialsManifest {
        schema: "ua-bench-credentials/1".to_string(),
        seed: format!("{:#x}", a.seed),
        tasks: total_tasks,
        notes: total_notes,
        tasks_per_org: a.tasks_per_org,
        notes_per_org: a.notes_per_org,
        orgs,
        identities: ids,
    };
    let body = format!("{}\n", serde_json::to_string_pretty(&manifest)?);
    write_file_0600(&a.credentials_out, body.as_bytes())?;
    Ok(json!({
        "db": a.db.display().to_string(),
        "policy": a.policy_out.display().to_string(),
        "credentials": a.credentials_out.display().to_string(),
        "orgs": a.orgs,
        "seed": seed_report,
    }))
}

/// Seed non-default `orgs`, managed `agent_tokens` for EVERY organization
/// (including `default`), and `session_profiles` bindings for EVERY restricted
/// identity (including `default`) so a remote `ua serve` needs no static
/// `agent_tokens` or `[profiles]` overrides in its config file.
fn seed_all_orgs_tokens_and_profiles(hub: &Hub, orgs: &[String], ids: &[Identity]) -> anyhow::Result<()> {
    let extra_orgs: Vec<String> = orgs.iter().filter(|o| o.as_str() != DEFAULT_ORG).cloned().collect();
    let token_rows: Vec<(String, String, String)> = ids
        .iter()
        .map(|i| (i.org.clone(), i.label.clone(), ua_tools::families::tokens::digest(&i.token)))
        .collect();
    let restricted: Vec<Identity> = ids.iter().filter(|i| i.restricted).cloned().collect();
    let profile_rows: Vec<(String, String, String)> =
        restricted.iter().map(|i| (i.org.clone(), i.label.clone(), i.session_key())).collect();
    hub.db().write(move |tx| {
        for org in &extra_orgs {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, ?2, 'active', '[\"developer\",\"research\"]', '2026-01-01T00:00:00+00:00')",
                rusqlite::params![org, format!("Bench {org}")],
            )?;
        }
        for (org, label, hash) in &token_rows {
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES (?1, ?2, ?3, 't0')",
                rusqlite::params![org, label, hash],
            )?;
        }
        for (org, label, key) in &profile_rows {
            tx.execute(
                "INSERT INTO session_profiles (org_id, identity, session_key, profile, updated_at) \
                 VALUES (?1, ?2, ?3, 'research', '2026-01-01T00:00:00+00:00')",
                rusqlite::params![org, label, key],
            )?;
        }
        Ok(())
    })?;
    for id in &restricted {
        let got = ua_tools::sessions::resolve_profile(hub, &id.org, &id.label, Some(&id.session_key()));
        anyhow::ensure!(
            got == Profile::Research,
            "{}/{}: session profile resolves to {got}",
            id.org,
            id.label
        );
    }
    Ok(())
}

// --- the run ----------------------------------------------------------------

pub(crate) fn bench_config(home: &Path, db: &Path, policy: &Path, ids: &[Identity]) -> Config {
    let mut cfg = Config::for_home(home);
    cfg.db_path = Some(db.to_path_buf());
    cfg.public_url = Some(PUBLIC_URL.into());
    cfg.enforce_auth = true;
    cfg.oauth_enabled = false;
    let statics: Vec<String> =
        ids.iter().filter(|i| i.org == DEFAULT_ORG).map(|i| format!("{}:{}", i.label, i.token)).collect();
    cfg.agent_tokens = Some(SecretString::from(statics.join(",")));
    for id in restricted_default_org(ids) {
        cfg.profiles.insert(id.label.clone(), "research".into());
    }
    cfg.policy_file = Some(policy.to_path_buf());
    cfg
}

/// Snapshot the exact bytes once. The hub reloads its file on changes, so
/// serve a private copy rather than following edits during the measurement.
pub(crate) struct BenchLimits {
    path: PathBuf,
    document: String,
    intended: &'static str,
}

impl BenchLimits {
    pub(crate) fn snapshot(home: &Path, source: Option<&Path>) -> anyhow::Result<Self> {
        let (intended, document) = match source {
            None => ("off", "enabled: false\n".to_owned()),
            Some(file) => ("on", std::fs::read_to_string(file)?),
        };
        let path = home.join("measured-limits.yaml");
        std::fs::write(&path, &document)?;
        Ok(Self { path, document, intended })
    }

    /// Keep the lock alive through the phase, including stream teardown.
    pub(crate) fn open(
        &self,
        mut cfg: Config,
        caller: &Caller,
    ) -> anyhow::Result<(Hub, ua_store::ServeLock, Value)> {
        cfg.organization_limits_file = Some(self.path.clone());
        let lock = ua_store::ServeLock::acquire(&cfg.db_path())?;
        let hub = Hub::open_serving(cfg, &lock)?;
        if let Some(fault) = hub.org_limits_fault() {
            anyhow::bail!("cannot apply benchmark limits: {fault}");
        }
        let effective = if hub.org_limits_usage(caller).is_some() { "on" } else { "off" };
        anyhow::ensure!(effective == self.intended, "expected limits {}, got {effective}", self.intended);
        let evidence = json!({
            "intended": self.intended,
            "effective": effective,
            "document": self.document,
            "sha256": hex::encode(Sha256::digest(self.document.as_bytes())),
        });
        Ok((hub, lock, evidence))
    }
}

/// Effective SSE subscriber count for an unpaced phase: `--sse` wins, then an
/// explicit `--sse-per-org` multiplied by `org_count`, otherwise the legacy
/// default of one stream per client.
pub(crate) fn unpaced_sse_count(a: &RunArgs, org_count: usize, clients: usize) -> usize {
    if let Some(n) = a.sse {
        n
    } else if a.sse_per_org_explicit {
        org_count * a.sse_per_org
    } else {
        clients
    }
}

pub(crate) async fn run(a: &RunArgs) -> anyhow::Result<Value> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if let (Some(target_url), Some(creds_path)) = (&a.target_url, &a.credentials_file) {
        return run_external(a, target_url, creds_path).await;
    }

    let started_at = ua_core::time::now();
    let meta = meta(a, false)?;
    let dir = tempfile::tempdir()?;
    let limits = BenchLimits::snapshot(dir.path(), a.org_limits.as_deref())?;
    let registry = Arc::new(builtin_registry());
    let paced_mode = a.rate_per_org_rpm.is_some();

    if !paced_mode && !a.orgs_explicit {
        // Legacy two-org unpaced baseline path (exact original behavior).
        let ids = build_identities(2);
        let orgs: Vec<String> = (0..2).map(org_name).collect();
        let policy_path = dir.path().join("policy.yaml");
        std::fs::write(&policy_path, policy_yaml(&ids))?;
        let base_db = dir.path().join("seed.db");
        let cfg = bench_config(dir.path(), &base_db, &policy_path, &ids);
        let (seed_report, vm_probe) = {
            let hub = Hub::open(cfg.clone())?;
            ua_tools::people::bootstrap(&hub)?;
            add_extra_orgs(&hub, &orgs, &ids)?;
            bind_extra_org_profiles(&hub, &ids)?;
            let report = seed(&hub, &registry, a, &orgs, &ids).await?;
            let probe = vm_probe(&hub, &registry, &ids).await?;
            hub.db().checkpoint_truncate()?;
            (report, probe)
        };
        let mut phases = Vec::new();
        for &clients in &a.clients {
            let run_db = dir.path().join(format!("run-{clients}.db"));
            copy_db(&base_db, &run_db)?;
            let cfg = bench_config(dir.path(), &run_db, &policy_path, &ids);
            let (hub, _lock, evidence) = limits.open(cfg, &ids[0].caller())?;
            let sse = unpaced_sse_count(a, 2, clients);
            eprintln!(
                "bench_mixed: {clients} client(s), {sse} stream(s), {}s + {}s warmup",
                a.duration_s, a.warmup_s
            );
            let mut phase =
                phase_unpaced(hub, registry.clone(), a, &orgs, &ids, clients, sse, &run_db).await?;
            phase["org_limits"] = evidence;
            phases.push(phase);
            remove_db_files(&run_db);
        }
        return Ok(json!({
            "schema": SCHEMA,
            "label": a.label,
            "started_at": started_at,
            "meta": meta,
            "workload": workload_json(
                a,
                a.seed,
                &orgs,
                &ids,
                "in-process tower oneshot through ua_server::router (no socket)",
                false,
            ),
            "seed": seed_report,
            "vm_probe": vm_probe,
            "phases": phases,
            "not_captured": not_captured(false),
        }));
    }

    // Multi-org / paced / S3 noisy-neighbor mode (in-process).
    let mut phases = Vec::new();
    let mut last_seed = Value::Null;
    let mut last_probe = Value::Null;
    let mut last_orgs = Vec::new();
    let mut last_ids = Vec::new();

    for &org_count in &a.orgs {
        let ids = build_identities(org_count);
        let orgs: Vec<String> = (0..org_count).map(org_name).collect();
        let policy_path = dir.path().join(format!("policy-orgs-{org_count}.yaml"));
        std::fs::write(&policy_path, policy_yaml(&ids))?;
        let base_db = dir.path().join(format!("seed-orgs-{org_count}.db"));
        let cfg = bench_config(dir.path(), &base_db, &policy_path, &ids);
        let (seed_report, probe) = {
            let hub = Hub::open(cfg)?;
            ua_tools::people::bootstrap(&hub)?;
            add_extra_orgs(&hub, &orgs, &ids)?;
            bind_extra_org_profiles(&hub, &ids)?;
            let report = seed(&hub, &registry, a, &orgs, &ids).await?;
            let probe = vm_probe(&hub, &registry, &ids).await?;
            hub.db().checkpoint_truncate()?;
            (report, probe)
        };
        if let Some(rpm) = a.rate_per_org_rpm {
            let run_db = dir.path().join(format!("run-orgs-{org_count}.db"));
            copy_db(&base_db, &run_db)?;
            let cfg = bench_config(dir.path(), &run_db, &policy_path, &ids);
            let (hub, _lock, evidence) = limits.open(cfg, &ids[0].caller())?;
            eprintln!(
                "bench_mixed: {org_count} org(s), paced {rpm} calls/min/org, burst_orgs={}, {}s + {}s warmup",
                a.burst_orgs, a.duration_s, a.warmup_s
            );
            // Budgets start empty. Let both arms idle before the first
            // stream opens (eight tokens at four per second), outside warmup.
            const IDLE_S: u64 = 2;
            tokio::time::sleep(Duration::from_secs(IDLE_S)).await;
            let mut phase = phase_paced_local(hub, registry.clone(), a, &orgs, &ids, rpm, &run_db).await?;
            phase["pre_warmup_idle_s"] = json!(IDLE_S);
            phase["org_limits"] = evidence;
            phases.push(phase);
            remove_db_files(&run_db);
        } else {
            for &clients in &a.clients {
                let run_db = dir.path().join(format!("run-orgs-{org_count}-c{clients}.db"));
                copy_db(&base_db, &run_db)?;
                let cfg = bench_config(dir.path(), &run_db, &policy_path, &ids);
                let (hub, _lock, evidence) = limits.open(cfg, &ids[0].caller())?;
                let sse = unpaced_sse_count(a, org_count, clients);
                eprintln!(
                    "bench_mixed: {org_count} org(s), {clients} client(s), {sse} stream(s), {}s + {}s warmup",
                    a.duration_s, a.warmup_s
                );
                let mut phase =
                    phase_unpaced(hub, registry.clone(), a, &orgs, &ids, clients, sse, &run_db).await?;
                phase["org_limits"] = evidence;
                phases.push(phase);
                remove_db_files(&run_db);
            }
        }
        remove_db_files(&base_db);
        last_seed = seed_report;
        last_probe = probe;
        last_orgs = orgs;
        last_ids = ids;
    }

    Ok(json!({
        "schema": SCHEMA,
        "label": a.label,
        "started_at": started_at,
        "meta": meta,
        "workload": workload_json(
            a,
            a.seed,
            &last_orgs,
            &last_ids,
            "in-process tower oneshot through ua_server::router (no socket)",
            false,
        ),
        "seed": last_seed,
        "vm_probe": last_probe,
        "phases": phases,
        "not_captured": not_captured(false),
    }))
}

fn remove_db_files(db: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
}

fn copy_db(from: &Path, to: &Path) -> anyhow::Result<()> {
    std::fs::copy(from, to)?;
    let wal = PathBuf::from(format!("{}-wal", from.display()));
    if wal.exists() {
        std::fs::copy(&wal, format!("{}-wal", to.display()))?;
    }
    Ok(())
}

/// Create every non-default organization and managed tokens for its two
/// identities.
pub(crate) fn add_extra_orgs(hub: &Hub, orgs: &[String], ids: &[Identity]) -> anyhow::Result<()> {
    let extra_orgs: Vec<String> = orgs.iter().filter(|o| o.as_str() != DEFAULT_ORG).cloned().collect();
    let rows: Vec<(String, String, String)> = ids
        .iter()
        .filter(|i| i.org != DEFAULT_ORG)
        .map(|i| (i.org.clone(), i.label.clone(), ua_tools::families::tokens::digest(&i.token)))
        .collect();
    if extra_orgs.is_empty() {
        return Ok(());
    }
    hub.db().write(move |tx| {
        for org in &extra_orgs {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, ?2, 'active', '[\"developer\",\"research\"]', '2026-01-01T00:00:00+00:00')",
                rusqlite::params![org, format!("Bench {org}")],
            )?;
        }
        for (org, label, hash) in &rows {
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES (?1, ?2, ?3, 't0')",
                rusqlite::params![org, label, hash],
            )?;
        }
        Ok(())
    })?;
    Ok(())
}

/// Bind every non-default org's restricted identity to `research` for its bench
/// session.
pub(crate) fn bind_extra_org_profiles(hub: &Hub, ids: &[Identity]) -> anyhow::Result<()> {
    let restricted: Vec<Identity> =
        ids.iter().filter(|i| i.restricted && i.org != DEFAULT_ORG).cloned().collect();
    if restricted.is_empty() {
        return Ok(());
    }
    let rows: Vec<(String, String, String)> =
        restricted.iter().map(|i| (i.org.clone(), i.label.clone(), i.session_key())).collect();
    hub.db().write(move |tx| {
        for (org, label, key) in &rows {
            tx.execute(
                "INSERT INTO session_profiles (org_id, identity, session_key, profile, updated_at) \
                 VALUES (?1, ?2, ?3, 'research', '2026-01-01T00:00:00+00:00')",
                rusqlite::params![org, label, key],
            )?;
        }
        Ok(())
    })?;
    for id in &restricted {
        let got = ua_tools::sessions::resolve_profile(hub, &id.org, &id.label, Some(&id.session_key()));
        anyhow::ensure!(
            got == Profile::Research,
            "{}/{}: session profile resolves to {got}",
            id.org,
            id.label
        );
    }
    Ok(())
}

fn seeded_org<'a>(orgs: &'a [String], i: u64, uniform: bool, rng: &mut Rng) -> &'a str {
    if uniform || orgs.len() != 2 {
        &orgs[(i as usize) % orgs.len()]
    } else if rng.below(100) < DEFAULT_ORG_SHARE {
        &orgs[0]
    } else {
        &orgs[1]
    }
}

/// Seed tasks (70% then closed as done, 5% blocked, the rest open; 20% on
/// the `dispatch-ready` lane) and notes through the registry, sequentially.
async fn seed(
    hub: &Hub,
    registry: &Registry,
    a: &RunArgs,
    orgs: &[String],
    ids: &[Identity],
) -> anyhow::Result<Value> {
    let mut rng = Rng::new(a.seed);
    let mut errors: BTreeMap<String, u64> = BTreeMap::new();
    let mut calls = 0u64;
    let total_tasks = a.tasks_per_org.map(|n| n * orgs.len() as u64).unwrap_or(a.tasks);
    let total_notes = a.notes_per_org.map(|n| n * orgs.len() as u64).unwrap_or(a.notes);
    let uniform = a.tasks_per_org.is_some() || a.notes_per_org.is_some() || orgs.len() != 2;

    let clock = Instant::now();
    let step = (total_tasks / 10).max(1);
    for i in 0..total_tasks {
        if i % step == 0 && total_tasks >= 100 {
            eprintln!("bench_mixed: seeding tasks {i}/{total_tasks}");
        }
        let org = seeded_org(orgs, i, uniform, &mut rng);
        let who = ordinary_for(ids, org).caller();
        let lane = if rng.below(100) < 20 { "dispatch-ready" } else { "default" };
        let args = json!({
            "title": format!("{} task {i}", rng.words(3)),
            "notes": rng.words(24),
            "priority": rng.pick(&PRIORITIES),
            "project": rng.pick(&PROJECTS),
            "lane": lane,
        });
        calls += 1;
        let id = match registry.call(hub, &who, "task_add", args).await {
            Ok(v) => v["id"].as_i64(),
            Err(e) => {
                *errors.entry(format!("task_add:{}", code_of(&e))).or_default() += 1;
                None
            }
        };
        let roll = rng.below(100);
        let Some(id) = id else { continue };
        let update = if roll < 70 {
            Some(json!({ "id": id, "status": "done", "evidence_ref": format!("https://example.com/ci/{i}") }))
        } else if roll < 75 {
            Some(json!({ "id": id, "status": "blocked", "append_note": "blocked: waiting on a fixture" }))
        } else {
            None
        };
        if let Some(args) = update {
            calls += 1;
            let status = args["status"].as_str().unwrap_or_default().to_string();
            if let Err(e) = registry.call(hub, &who, "task_update", args).await {
                *errors.entry(format!("task_update:{status}:{}", code_of(&e))).or_default() += 1;
            }
        }
    }
    let tasks_s = clock.elapsed().as_secs_f64();
    let clock = Instant::now();
    let step = (total_notes / 10).max(1);
    for i in 0..total_notes {
        if i % step == 0 && total_notes >= 100 {
            eprintln!("bench_mixed: seeding notes {i}/{total_notes}");
        }
        let org = seeded_org(orgs, i, uniform, &mut rng);
        let who = ordinary_for(ids, org).caller();
        let args = json!({
            "title": format!("{} note {i}", rng.words(2)),
            "content": format!("{} (fixture {i})", rng.words(40)),
            "tags": [rng.pick(&TAGS)],
            "visibility": "org",
        });
        calls += 1;
        if let Err(e) = registry.call(hub, &who, "memory_save", args).await {
            *errors.entry(format!("memory_save:{}", code_of(&e))).or_default() += 1;
        }
    }
    let notes_s = clock.elapsed().as_secs_f64();
    let dataset = hub.db().read(|c| {
        let mut stmt = c.prepare("SELECT org_id, status, COUNT(*) FROM tasks GROUP BY org_id, status ORDER BY 1, 2")?;
        let tasks: Vec<Value> = stmt
            .query_map([], |r| {
                Ok(json!({ "org": r.get::<_, String>(0)?, "status": r.get::<_, String>(1)?, "count": r.get::<_, i64>(2)? }))
            })?
            .collect::<Result<_, _>>()?;
        let events: i64 = c.query_row("SELECT COUNT(*) FROM event_log", [], |r| r.get(0))?;
        Ok(json!({ "tasks_by_org_status": tasks, "event_log_rows": events }))
    })?;
    Ok(json!({
        "registry_calls": calls,
        "errors": errors,
        "tasks_seconds": round3(tasks_s),
        "notes_seconds": round3(notes_s),
        "dataset": dataset,
        "db_bytes": file_len(hub.db().path().unwrap_or(Path::new(""))),
    }))
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn file_len(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

fn wal_path(db: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", db.display()))
}

// --- SQLite VM work on the focused queries ----------------------------------

async fn vm_probe(hub: &Hub, registry: &Arc<Registry>, ids: &[Identity]) -> anyhow::Result<Value> {
    let ops = Arc::new(AtomicU64::new(0));
    {
        let (db, ops) = (hub.db().clone(), ops.clone());
        tokio::task::spawn_blocking(move || count_reader_vm_ops(&db, ua_store::db::READERS, &ops)).await??;
    }
    let a = ordinary_for(ids, DEFAULT_ORG);
    let reader = restricted_for(ids, DEFAULT_ORG);
    registry
        .call(
            hub,
            &a.caller(),
            "message_send",
            json!({ "act": "inform", "to_agent": reader.label, "body": "probe" }),
        )
        .await?;
    let seq: i64 = hub.db().read(|c| {
        Ok(c.query_row("SELECT MAX(seq) FROM event_log WHERE channel GLOB 'agent.message.*'", [], |r| {
            r.get(0)
        })?)
    })?;

    let state = AppState::new(hub.clone(), registry.clone());
    let app = ua_server::router(state, CancellationToken::new());
    let mut out = Map::new();
    let probes: [(&str, Op); 5] = [
        ("registry.task_list", Op::RegTaskList),
        ("dispatch.poll", Op::DispatchPoll),
        ("registry.memory_search", Op::RegMemorySearch),
        ("http.tools.task_list", Op::HttpToolTaskList),
        ("http.api.tasks", Op::HttpApiTasks),
    ];
    let ctx = OpCtx::Local { hub: hub.clone(), registry: registry.clone(), app };
    for (name, op) in probes {
        let mut best = u64::MAX;
        for n in 0..3u64 {
            let mut rng = Rng::new(7);
            let before = ops.load(Ordering::Relaxed);
            match run_op(&ctx, a, op, 0, n, &mut rng).await {
                Outcome::Ok => {}
                Outcome::Capacity(code) => anyhow::bail!("vm probe {name}: capacity ({code})"),
                Outcome::Denied(code) => anyhow::bail!("vm probe {name}: denied ({code})"),
                Outcome::Error(code) => anyhow::bail!("vm probe {name}: error ({code})"),
            }
            best = best.min(ops.load(Ordering::Relaxed) - before);
        }
        out.insert(name.into(), json!(best));
    }
    let mut vis_targets: Vec<(&str, &Identity)> = vec![("sse.visibility_check", reader)];
    if let Some(other) = ids.iter().find(|i| i.org != DEFAULT_ORG && i.restricted) {
        vis_targets.push(("sse.visibility_check.other_org", other));
    }
    for (name, who) in vis_targets {
        let cfg = hub.cfg().clone();
        let caller = who.caller();
        let ops2 = ops.clone();
        let (n, visible) = hub.db().read(move |c| {
            let before = ops2.load(Ordering::Relaxed);
            let visible = EventReader::new(&cfg, &caller).includes(c, seq)?;
            Ok((ops2.load(Ordering::Relaxed) - before, visible))
        })?;
        out.insert(name.into(), json!({ "vm_ops": n, "visible": visible }));
    }
    out.insert("unit".into(), json!("SQLite VM instructions on pooled readers (writes not counted)"));
    Ok(Value::Object(out))
}

fn count_reader_vm_ops(db: &Db, left: usize, ops: &Arc<AtomicU64>) -> UaResult<()> {
    if left == 0 {
        return Ok(());
    }
    db.read_mut(|c| {
        let counter = Arc::clone(ops);
        c.progress_handler(
            1,
            Some(move || {
                counter.fetch_add(1, Ordering::Relaxed);
                false
            }),
        )?;
        count_reader_vm_ops(db, left - 1, ops)
    })
}

// --- operation dispatch (local in-process OR remote external HTTP+SSE) ------

#[derive(Clone)]
pub(crate) enum OpCtx {
    Local { hub: Hub, registry: Arc<Registry>, app: Router },
    External { client: reqwest::Client, base_url: String },
}

fn op_payload(
    who: &Identity,
    op: Op,
    client: usize,
    n: u64,
    rng: &mut Rng,
) -> (Method, &'static str, Option<Value>) {
    match op {
        Op::RegTaskList => {
            let mut args = json!({ "status": "open", "limit": 20, "fields": "compact" });
            if rng.below(3) == 0 {
                args["project"] = json!(rng.pick(&PROJECTS));
            }
            (Method::POST, "/api/tools/task_list", Some(args))
        }
        Op::DispatchPoll => (
            Method::POST,
            "/api/tools/task_list",
            Some(json!({ "lane": "dispatch-ready", "status": "open", "limit": 5, "fields": "compact" })),
        ),
        Op::RegMemorySearch => {
            (Method::POST, "/api/tools/memory_search", Some(json!({ "query": rng.words(2), "limit": 10 })))
        }
        Op::RegTaskAdd | Op::RegTaskAddRestricted => (
            Method::POST,
            "/api/tools/task_add",
            Some(json!({
                "title": format!("{} run task c{client} n{n}", rng.words(3)),
                "notes": rng.words(16),
                "priority": rng.pick(&PRIORITIES),
                "project": rng.pick(&PROJECTS),
                "lane": if rng.below(5) == 0 { "dispatch-ready" } else { "default" },
            })),
        ),
        Op::RegMemorySave | Op::RegMemorySaveRestricted => (
            Method::POST,
            "/api/tools/memory_save",
            Some(json!({
                "title": format!("{} run note c{client} n{n}", rng.words(2)),
                "content": format!("{} (run c{client} n{n})", rng.words(30)),
                "tags": [rng.pick(&TAGS)],
                "visibility": "org",
            })),
        ),
        Op::HttpToolTaskList => (
            Method::POST,
            "/api/tools/task_list",
            Some(json!({ "status": "open", "limit": 20, "fields": "compact" })),
        ),
        Op::HttpApiTasks => (Method::GET, "/api/tasks", None),
        Op::HttpApiBoard => (Method::GET, "/api/board", None),
        Op::HttpTaskCreate => (
            Method::POST,
            "/api/tasks",
            Some(json!({
                "title": format!("{} http task c{client} n{n}", rng.words(3)),
                "priority": rng.pick(&PRIORITIES),
                "project": rng.pick(&PROJECTS),
            })),
        ),
        Op::HttpMessageSend => (
            Method::POST,
            "/api/tools/message_send",
            Some(json!({
                "act": "inform",
                "to_agent": who.peer_label,
                "body": format!("{} (c{client} n{n})", rng.words(12)),
            })),
        ),
    }
}

pub(crate) async fn run_op(
    ctx: &OpCtx,
    who: &Identity,
    op: Op,
    client: usize,
    n: u64,
    rng: &mut Rng,
) -> Outcome {
    let (method, path, body) = op_payload(who, op, client, n, rng);
    match ctx {
        OpCtx::Local { hub, registry, app } => {
            if let Some(tool_name) = match op {
                Op::RegTaskList | Op::DispatchPoll => Some("task_list"),
                Op::RegMemorySearch => Some("memory_search"),
                Op::RegTaskAdd | Op::RegTaskAddRestricted => Some("task_add"),
                Op::RegMemorySave | Op::RegMemorySaveRestricted => Some("memory_save"),
                _ => None,
            } {
                let caller = who.caller();
                return registry_outcome(
                    &registry.call(hub, &caller, tool_name, body.unwrap_or_default()).await,
                );
            }
            http_local(app, method, path, who, body).await
        }
        OpCtx::External { client: http_client, base_url } => {
            http_external(http_client, base_url, method, path, who, body).await
        }
    }
}

fn request(method: Method, path: &str, who: &Identity, body: Option<Value>) -> Request<Body> {
    let b = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {}", who.token))
        .header("x-ua-session", who.session_key());
    match body {
        Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())),
        None => b.body(Body::empty()),
    }
    .expect("request")
}

pub(crate) fn classify_http_response(status: StatusCode, bytes: &[u8]) -> Outcome {
    if status.is_success() && status != StatusCode::ACCEPTED {
        return Outcome::Ok;
    }
    let v: Value = serde_json::from_slice(bytes).unwrap_or(Value::Null);
    let code = v["reason_code"]
        .as_str()
        .or_else(|| v["error"].as_str())
        .map(str::to_string)
        .unwrap_or_else(|| status.as_u16().to_string());
    if status == StatusCode::TOO_MANY_REQUESTS {
        Outcome::Capacity(code)
    } else if status == StatusCode::FORBIDDEN {
        Outcome::Denied(code)
    } else {
        Outcome::Error(format!("{status}:{code}"))
    }
}

async fn http_local(
    app: &Router,
    method: Method,
    path: &str,
    who: &Identity,
    body: Option<Value>,
) -> Outcome {
    let resp = match app.clone().oneshot(request(method, path, who, body)).await {
        Ok(r) => r,
        Err(e) => match e {},
    };
    let status = resp.status();
    let bytes = match resp.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => return Outcome::Error("body_read_failed".into()),
    };
    classify_http_response(status, &bytes)
}

async fn http_external(
    client: &reqwest::Client,
    base_url: &str,
    method: Method,
    path: &str,
    who: &Identity,
    body: Option<Value>,
) -> Outcome {
    let url = format!("{base_url}{path}");
    let req_method = match method {
        Method::GET => reqwest::Method::GET,
        Method::POST => reqwest::Method::POST,
        other => return Outcome::Error(format!("unsupported_method:{other}")),
    };
    let mut req = client
        .request(req_method, &url)
        .header("authorization", format!("Bearer {}", who.token))
        .header("x-ua-session", who.session_key())
        .timeout(Duration::from_secs(60));
    if let Some(v) = body {
        req = req.header("content-type", "application/json").body(v.to_string());
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => return Outcome::Error(format!("transport:{e}")),
    };
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(_) => return Outcome::Error("body_read_failed".into()),
    };
    classify_http_response(status, &bytes)
}

// --- SSE subscribers (local + external) -------------------------------------

#[derive(Default)]
pub(crate) struct StreamRec {
    pub(crate) org: String,
    pub(crate) external: bool,
    pub(crate) events: u64,
    pub(crate) visibility_checked: u64,
    pub(crate) delays_ms: Vec<u32>,
    pub(crate) gaps: u64,
    pub(crate) revoked: u64,
    pub(crate) disconnects: u64,
    pub(crate) open_ms: f64,
    pub(crate) open_error: Option<String>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Process buffered SSE blocks.
///
/// - Local in-process streams (`external_window == None`): filter events by
///   hub ULID timestamp in `[measure_from_ms, measure_until_ms)` and record
///   one-way `received_ms - minted_ms` delay (same host clock).
/// - External second-machine streams (`external_window == Some((from, until))`):
///   filter strictly by the generator's own monotonic receive clock
///   `[from, until)` and never subtract the remote hub's ULID timestamp from
///   the generator's clock (one-way delay is reported as `null`).
fn process_sse_buffer(
    buf: &mut String,
    measure_from_ms: u64,
    measure_until_ms: u64,
    external_window: Option<(Instant, Instant)>,
    rec: &mut StreamRec,
) {
    while let Some(end) = buf.find("\n\n") {
        let block: String = buf.drain(..end + 2).collect();
        let mut event = "";
        let mut data_line = "";
        for line in block.lines() {
            if let Some(v) = line.strip_prefix("event: ").or_else(|| line.strip_prefix("event:")) {
                event = v;
            } else if let Some(v) = line.strip_prefix("data: ").or_else(|| line.strip_prefix("data:")) {
                data_line = v;
            }
        }
        match event {
            "" => {}
            "gap" => rec.gaps += 1,
            "auth_revoked" => rec.revoked += 1,
            channel => {
                if let Some((from, until)) = external_window {
                    let received_at = Instant::now();
                    if in_measure_window(received_at, from, until) {
                        rec.events += 1;
                        if channel.starts_with("agent.message.") {
                            rec.visibility_checked += 1;
                        }
                    }
                } else {
                    let received = now_ms();
                    let v: Value = serde_json::from_str(data_line).unwrap_or(Value::Null);
                    let minted = v["ulid"]
                        .as_str()
                        .and_then(|u| ulid::Ulid::from_string(u).ok())
                        .map(|u| u.timestamp_ms());
                    if let Some(minted) = minted
                        && minted >= measure_from_ms
                        && minted < measure_until_ms
                    {
                        rec.events += 1;
                        if channel.starts_with("agent.message.") {
                            rec.visibility_checked += 1;
                        }
                        rec.delays_ms.push(received.saturating_sub(minted).min(u64::from(u32::MAX)) as u32);
                    }
                }
            }
        }
    }
}

pub(crate) async fn subscriber_local(
    app: Router,
    who: Identity,
    measure_from_ms: u64,
    measure_until_ms: u64,
    stop: CancellationToken,
) -> StreamRec {
    let mut rec = StreamRec { org: who.org.clone(), external: false, ..Default::default() };
    let opened = Instant::now();
    let resp = match app.oneshot(request(Method::GET, "/api/events/stream", &who, None)).await {
        Ok(r) => r,
        Err(e) => match e {},
    };
    rec.open_ms = opened.elapsed().as_secs_f64() * 1000.0;
    if !resp.status().is_success() {
        rec.open_error = Some(resp.status().as_u16().to_string());
        return rec;
    }
    let mut body = resp.into_body();
    let mut buf = String::new();
    loop {
        let frame = tokio::select! {
            _ = stop.cancelled() => break,
            f = body.frame() => f,
        };
        let Some(Ok(frame)) = frame else {
            if !stop.is_cancelled() && rec.revoked == 0 {
                rec.disconnects += 1;
            }
            break;
        };
        let Ok(data) = frame.into_data() else { continue };
        buf.push_str(&String::from_utf8_lossy(&data));
        process_sse_buffer(&mut buf, measure_from_ms, measure_until_ms, None, &mut rec);
    }
    rec
}

pub(crate) async fn subscriber_external(
    client: reqwest::Client,
    base_url: String,
    who: Identity,
    measure_from: Instant,
    measure_until: Instant,
    stop: CancellationToken,
) -> StreamRec {
    let mut rec = StreamRec { org: who.org.clone(), external: true, ..Default::default() };
    let opened = Instant::now();
    let url = format!("{base_url}/api/events/stream");
    let resp = match client
        .get(&url)
        .header("authorization", format!("Bearer {}", who.token))
        .header("x-ua-session", who.session_key())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            rec.open_ms = opened.elapsed().as_secs_f64() * 1000.0;
            rec.open_error = Some(format!("transport:{e}"));
            return rec;
        }
    };
    rec.open_ms = opened.elapsed().as_secs_f64() * 1000.0;
    if !resp.status().is_success() {
        rec.open_error = Some(resp.status().as_u16().to_string());
        return rec;
    }
    let mut resp = resp;
    let mut buf = String::new();
    loop {
        let chunk = tokio::select! {
            _ = stop.cancelled() => break,
            c = resp.chunk() => c,
        };
        let Ok(Some(data)) = chunk else {
            if !stop.is_cancelled() && rec.revoked == 0 {
                rec.disconnects += 1;
            }
            break;
        };
        buf.push_str(&String::from_utf8_lossy(&data));
        process_sse_buffer(&mut buf, 0, 0, Some((measure_from, measure_until)), &mut rec);
    }
    rec
}

fn spawn_subscriber(
    ctx: &OpCtx,
    who: Identity,
    measure_from: Instant,
    measure_until: Instant,
    measure_from_ms: u64,
    measure_until_ms: u64,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<StreamRec> {
    match ctx {
        OpCtx::Local { app, .. } => {
            tokio::spawn(subscriber_local(app.clone(), who, measure_from_ms, measure_until_ms, stop))
        }
        OpCtx::External { client, base_url } => tokio::spawn(subscriber_external(
            client.clone(),
            base_url.clone(),
            who,
            measure_from,
            measure_until,
            stop,
        )),
    }
}

// --- host resource sampling (Linux /proc/stat + getrusage + VmHWM) ----------

#[cfg(unix)]
fn rusage() -> Option<(f64, f64, i64)> {
    // SAFETY: getrusage only writes the struct it is given.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } != 0 {
        return None;
    }
    let secs = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    #[cfg(target_os = "macos")]
    let max_rss_kb = ru.ru_maxrss as i64 / 1024;
    #[cfg(not(target_os = "macos"))]
    let max_rss_kb = ru.ru_maxrss as i64;
    Some((secs(ru.ru_utime), secs(ru.ru_stime), max_rss_kb))
}

#[cfg(not(unix))]
fn rusage() -> Option<(f64, f64, i64)> {
    None
}

#[derive(Clone, Copy, Debug)]
struct CpuJiffies {
    total: u64,
    steal: u64,
}

/// Read aggregate CPU jiffies and steal time from `/proc/stat` (Linux).
fn read_proc_stat_cpu() -> Option<CpuJiffies> {
    let s = std::fs::read_to_string("/proc/stat").ok()?;
    let line = s.lines().find(|l| l.starts_with("cpu "))?;
    let fields: Vec<u64> = line.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    if fields.len() < 8 {
        return None;
    }
    let total: u64 = fields.iter().sum();
    let steal = fields[7];
    Some(CpuJiffies { total, steal })
}

fn cpu_steal_pct(before: Option<CpuJiffies>, after: Option<CpuJiffies>) -> Option<f64> {
    let (b, a) = (before?, after?);
    let dt = a.total.saturating_sub(b.total);
    if dt == 0 {
        return None;
    }
    Some(round3((a.steal.saturating_sub(b.steal) as f64 / dt as f64) * 100.0))
}

fn reset_peak_rss() -> bool {
    std::fs::write("/proc/self/clear_refs", "5").is_ok()
}

fn proc_status_kb(field: &str) -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines().find_map(|l| l.strip_prefix(field)?.trim().strip_suffix("kB")?.trim().parse().ok())
}

// --- shared phase assembly --------------------------------------------------

pub(crate) struct PhaseMetricsInput<'a> {
    pub(crate) orgs: &'a [String],
    pub(crate) roles: &'a BTreeMap<String, OrgRole>,
    pub(crate) clients: usize,
    pub(crate) restricted_clients: usize,
    pub(crate) sse: usize,
    pub(crate) warmup_s: u64,
    pub(crate) duration_s: f64,
    pub(crate) drain_s: f64,
    pub(crate) bucket_s: u64,
    pub(crate) rate_per_org_rpm: Option<f64>,
    pub(crate) burst_orgs: usize,
    pub(crate) burst_clients: usize,
    pub(crate) burst_sse: usize,
    pub(crate) external: bool,
    pub(crate) rec: Recorder,
    pub(crate) streams: Vec<StreamRec>,
    pub(crate) handler: BTreeMap<String, Vec<u32>>,
    pub(crate) ru_before: Option<(f64, f64, i64)>,
    pub(crate) ru_after: Option<(f64, f64, i64)>,
    pub(crate) steal_pct: Option<f64>,
    pub(crate) peak_kb: Option<u64>,
    pub(crate) wal: Option<(u64, u64, u64)>,
    pub(crate) wal_restart: Option<ua_store::db::WalRestartStats>,
    pub(crate) db: Option<(u64, u64)>,
    pub(crate) events_appended: Option<i64>,
}

pub(crate) fn assemble_phase_json(inp: PhaseMetricsInput<'_>) -> Value {
    let window_s = inp.duration_s.max(0.001);
    let mut ops = Map::new();
    let mut all: Vec<u32> = Vec::new();
    let mut all_svc: Vec<u32> = Vec::new();
    let (mut total_completed_in_window, mut total_ok, mut total_denied, mut total_err) =
        (0u64, 0u64, 0u64, 0u64);
    let mut by_class: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    for (name, (op, mut r)) in inp.rec.ops {
        r.lat_us.sort_unstable();
        r.service_lat_us.sort_unstable();
        all.extend_from_slice(&r.lat_us);
        all_svc.extend_from_slice(&r.service_lat_us);
        by_class.entry(op.class()).or_default().extend_from_slice(&r.lat_us);
        total_completed_in_window += r.completed_in_window;
        total_ok += r.ok;
        total_denied += r.denied;
        total_err += r.errors;
        let mut o = latency_json(&r.lat_us);
        o["class"] = json!(op.class());
        o["calls"] = json!(r.lat_us.len());
        o["completed_in_window"] = json!(r.completed_in_window);
        o["calls_per_s"] = json!(round3(r.completed_in_window as f64 / window_s));
        o["service_p95_ms"] = json!(ms(pct(&r.service_lat_us, 95.0)));
        o["ok"] = json!(r.ok);
        o["denied"] = json!(r.denied);
        o["capacity_refused"] = json!(r.capacity);
        o["expected_denials"] = json!(r.expected_denials);
        o["useful_in_window"] = json!(r.useful_in_window);
        o["fulfilled_in_window"] = json!(r.fulfilled_in_window);
        o["errors"] = json!(r.errors);
        o["codes"] = json!(r.codes);
        ops.insert(name.into(), o);
    }
    all.sort_unstable();
    all_svc.sort_unstable();
    let mut classes = Map::new();
    for (class, mut v) in by_class {
        v.sort_unstable();
        let mut o = latency_json(&v);
        o["calls"] = json!(v.len());
        classes.insert(class.into(), o);
    }
    let total_offered: u64 = inp.rec.by_org.values().map(|o| o.offered_calls).sum();
    let total_dropped: u64 = inp.rec.by_org.values().map(|o| o.dropped_ticks).sum();
    let mut totals = latency_json(&all);
    totals["offered_calls"] = json!(total_offered);
    totals["offered_calls_per_s"] = json!(round3(total_offered as f64 / window_s));
    totals["dropped_schedule_ticks"] = json!(total_dropped);
    totals["calls"] = json!(all.len());
    totals["completed_in_window"] = json!(total_completed_in_window);
    totals["calls_per_s"] = json!(round3(total_completed_in_window as f64 / window_s));
    totals["service_p50_ms"] = json!(ms(pct(&all_svc, 50.0)));
    totals["service_p95_ms"] = json!(ms(pct(&all_svc, 95.0)));
    totals["service_p99_ms"] = json!(ms(pct(&all_svc, 99.0)));
    totals["ok"] = json!(total_ok);
    totals["denied"] = json!(total_denied);
    totals["errors"] = json!(total_err);
    let org_ops = || inp.rec.by_org.values().flat_map(|o| o.ops.values().map(|(_, r)| r));
    totals["capacity_refused"] = json!(org_ops().map(|r| r.capacity).sum::<u64>());
    totals["expected_denials"] = json!(org_ops().map(|r| r.expected_denials).sum::<u64>());
    totals["useful_in_window"] = json!(org_ops().map(|r| r.useful_in_window).sum::<u64>());
    totals["fulfilled_in_window"] = json!(org_ops().map(|r| r.fulfilled_in_window).sum::<u64>());

    let mut handler_ms = Map::new();
    for (tool, mut v) in inp.handler {
        v.sort_unstable();
        handler_ms.insert(
            tool,
            json!({
                "count": v.len(),
                "p50_ms": pct(&v, 50.0),
                "p95_ms": pct(&v, 95.0),
                "p99_ms": pct(&v, 99.0),
                "max_ms": v.last().copied().unwrap_or(0),
            }),
        );
    }

    let all_stream_refs: Vec<&StreamRec> = inp.streams.iter().collect();
    let sse_json = summarize_streams(&all_stream_refs);

    let mut by_org = Map::new();
    for org in inp.orgs {
        let org_streams: Vec<&StreamRec> = inp.streams.iter().filter(|s| s.org == *org).collect();
        let role = inp.roles.get(org).copied();
        by_org.insert(
            org.clone(),
            summarize_org_group(std::slice::from_ref(org), &inp.rec.by_org, &org_streams, window_s, role),
        );
    }

    let mut by_role = Map::new();
    for role in [OrgRole::Steady, OrgRole::Victim, OrgRole::Burster] {
        let role_orgs: Vec<String> =
            inp.orgs.iter().filter(|o| inp.roles.get(*o).copied() == Some(role)).cloned().collect();
        if role_orgs.is_empty() {
            continue;
        }
        let role_streams: Vec<&StreamRec> =
            inp.streams.iter().filter(|s| role_orgs.contains(&s.org)).collect();
        by_role.insert(
            role.as_str().to_string(),
            summarize_org_group(&role_orgs, &inp.rec.by_org, &role_streams, window_s, Some(role)),
        );
    }

    let (buckets, plateau_degradation_pct) = build_buckets_json(&inp.rec.buckets, inp.bucket_s, window_s);

    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
    let total_elapsed_s = (window_s + inp.drain_s).max(0.001);
    let proc_cpu = match (inp.ru_before, inp.ru_after) {
        (Some(b), Some(e)) => {
            let (user, sys) = (e.0 - b.0, e.1 - b.1);
            json!({
                "scope": if inp.external { "generator" } else { "hub plus generator (in-process)" },
                "user_s": round3(user),
                "sys_s": round3(sys),
                "cores_busy": round3((user + sys) / total_elapsed_s),
                "utilization": round3((user + sys) / total_elapsed_s / cpus),
                "steal_pct": inp.steal_pct,
            })
        }
        _ => Value::Null,
    };
    let proc_rss = match inp.peak_kb {
        Some(kb) => json!({ "peak_kb": kb, "method": "VmHWM after reset at measure start (Linux)" }),
        None => json!({
            "peak_kb": inp.ru_after.map(|r| r.2),
            "method": "getrusage ru_maxrss: process lifetime peak, in KiB",
        }),
    };
    let (cpu, rss, generator) = if inp.external {
        (Value::Null, Value::Null, json!({ "cpu": proc_cpu, "rss": proc_rss }))
    } else {
        (proc_cpu, proc_rss, Value::Null)
    };
    let wal_json = match inp.wal {
        Some((before, after, peak)) => {
            let mut m = json!({
                "before_bytes": before,
                "after_bytes": after,
                "peak_bytes": peak.max(before).max(after),
                "growth_bytes": after as i64 - before as i64,
            });
            if let Some(r) = inp.wal_restart
                && let Some(obj) = m.as_object_mut()
            {
                obj.insert("restart_soft_attempts".into(), json!(r.soft_attempts));
                obj.insert("restart_soft_ok".into(), json!(r.soft_ok));
                obj.insert("restart_hard_attempts".into(), json!(r.hard_attempts));
                obj.insert("restart_hard_ok".into(), json!(r.hard_ok));
                obj.insert("restart_ok".into(), json!(r.ok));
                obj.insert("restart_busy".into(), json!(r.busy));
                obj.insert("restart_max_pause_ms".into(), json!(round3(r.max_pause.as_secs_f64() * 1000.0)));
                obj.insert(
                    "restart_total_pause_ms".into(),
                    json!(round3(r.total_pause.as_secs_f64() * 1000.0)),
                );
                obj.insert("passive_runs".into(), json!(r.passive_runs));
                obj.insert("passive_total_ms".into(), json!(round3(r.total_passive.as_secs_f64() * 1000.0)));
                obj.insert("passive_max_ms".into(), json!(round3(r.max_passive.as_secs_f64() * 1000.0)));
            }
            m
        }
        None => Value::Null,
    };
    let db_json = match inp.db {
        Some((before, after)) => json!({ "before_bytes": before, "after_bytes": after }),
        None => Value::Null,
    };

    json!({
        "orgs": inp.orgs.len(),
        "clients": inp.clients,
        "restricted_clients": inp.restricted_clients,
        "sse_subscribers": inp.sse,
        "mode": if inp.rate_per_org_rpm.is_some() { "paced" } else { "unpaced" },
        "rate_per_org_rpm": inp.rate_per_org_rpm,
        "burst_orgs": inp.burst_orgs,
        "burst_clients": if inp.burst_orgs > 0 { inp.burst_clients } else { 0 },
        "burst_sse": if inp.burst_orgs > 0 { inp.burst_sse } else { 0 },
        "warmup_s": inp.warmup_s,
        "duration_s": round3(inp.duration_s),
        "drain_s": round3(inp.drain_s),
        "bucket_s": inp.bucket_s,
        "plateau_degradation_pct": plateau_degradation_pct,
        "buckets": buckets,
        "totals": totals,
        "classes": classes,
        "ops": ops,
        "roles": by_role,
        "by_org": by_org,
        "handler_ms": handler_ms,
        "sse": sse_json,
        "cpu": cpu,
        "rss": rss,
        "generator": generator,
        "wal": wal_json,
        "db": db_json,
        "ledger_events_appended": inp.events_appended,
    })
}

// --- unpaced load phase (legacy baseline & S1-peak) -------------------------

#[allow(clippy::too_many_arguments)]
async fn phase_unpaced(
    hub: Hub,
    registry: Arc<Registry>,
    a: &RunArgs,
    orgs: &[String],
    ids: &[Identity],
    clients: usize,
    sse: usize,
    db_path: &Path,
) -> anyhow::Result<Value> {
    let ct = CancellationToken::new();
    let state = AppState::new(hub.clone(), registry.clone());
    let app = ua_server::router(state, ct.clone());
    let ctx = OpCtx::Local { hub: hub.clone(), registry, app };

    let wal = wal_path(db_path);
    let (db_before, wal_before) = (file_len(db_path), file_len(&wal));
    let seq_before: i64 = hub
        .db()
        .read(|c| Ok(c.query_row("SELECT COALESCE(MAX(seq), 0) FROM event_log", [], |r| r.get(0))?))?;

    let stop = CancellationToken::new();
    let streams_stop = CancellationToken::new();
    let wal_restart_before = hub.db().wal_restart_stats();
    let wal_peak = Arc::new(AtomicU64::new(wal_before));
    let sampler = spawn_wal_sampler(wal.clone(), wal_peak.clone(), stop.clone());

    let warmup = Duration::from_secs(a.warmup_s);
    let measure = Duration::from_secs(a.duration_s);
    let configured_duration_s = a.duration_s as f64;
    let t0 = Instant::now();
    let measure_from = t0 + warmup;
    let measure_until = measure_from + measure;
    let measure_from_ms = now_ms() + warmup.as_millis() as u64;
    let measure_until_ms = measure_from_ms + measure.as_millis() as u64;
    let bucket_s = a.bucket_s.max(1);

    let subs: Vec<_> = (0..sse)
        .map(|j| {
            spawn_subscriber(
                &ctx,
                subscriber_identity(ids, orgs, j).clone(),
                measure_from,
                measure_until,
                measure_from_ms,
                measure_until_ms,
                streams_stop.clone(),
            )
        })
        .collect();

    let workers: Vec<_> = (0..clients)
        .map(|i| {
            let (ctx, stop, seed) = (ctx.clone(), stop.clone(), a.seed);
            let who = client_identity(ids, orgs, i).clone();
            tokio::spawn(async move {
                let mix: &[(Op, u32)] = if who.restricted { &RESTRICTED_MIX } else { &ORDINARY_MIX };
                let mut rng = Rng::new(seed ^ ((i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
                let mut rec = Recorder::default();
                let mut n = 0u64;
                while !stop.is_cancelled() {
                    let start = Instant::now();
                    if start >= measure_until {
                        break;
                    }
                    let op = pick_op(mix, &mut rng);
                    let outcome = run_op(&ctx, &who, op, i, n, &mut rng).await;
                    let completed = Instant::now();
                    let took = completed.saturating_duration_since(start);
                    if in_measure_window(start, measure_from, measure_until) {
                        let b = completion_bucket(completed, measure_from, measure_until, bucket_s);
                        rec.add_offered(&who.org, 1, 0);
                        rec.record_full(&who.org, op, took, took, b, outcome);
                    }
                    n += 1;
                }
                rec
            })
        })
        .collect();

    tokio::time::sleep_until(tokio::time::Instant::from_std(measure_from)).await;
    let measure_started_at = ua_core::time::now();
    let peak_reset = reset_peak_rss();
    let ru_before = rusage();
    let cpu_stat_before = read_proc_stat_cpu();
    tokio::time::sleep_until(tokio::time::Instant::from_std(measure_until)).await;
    stop.cancel();
    let drain_start = Instant::now();
    let mut rec = Recorder::default();
    for w in workers {
        rec.merge(w.await?);
    }
    let drain_s = drain_start.elapsed().as_secs_f64();
    let ru_after = rusage();
    let steal_pct = cpu_steal_pct(cpu_stat_before, read_proc_stat_cpu());
    let peak_kb = if peak_reset { proc_status_kb("VmHWM:") } else { None };
    tokio::time::sleep(Duration::from_millis(500)).await;
    streams_stop.cancel();
    ct.cancel();
    let mut streams = Vec::new();
    for s in subs {
        streams.push(s.await?);
    }
    let _ = sampler.await;

    let (db_after, wal_after) = (file_len(db_path), file_len(&wal));
    let (events_appended, handler) = read_handler_stats(&hub, seq_before, &measure_started_at)?;
    let roles = assign_org_roles(orgs, 0);
    let restricted_clients = (0..clients).filter(|&i| client_identity(ids, orgs, i).restricted).count();
    Ok(assemble_phase_json(PhaseMetricsInput {
        orgs,
        roles: &roles,
        clients,
        restricted_clients,
        sse,
        warmup_s: a.warmup_s,
        duration_s: configured_duration_s,
        drain_s,
        bucket_s,
        rate_per_org_rpm: None,
        burst_orgs: 0,
        burst_clients: 0,
        burst_sse: 0,
        external: false,
        rec,
        streams,
        handler,
        ru_before,
        ru_after,
        steal_pct,
        peak_kb,
        wal: Some((wal_before, wal_after, wal_peak.load(Ordering::Relaxed))),
        wal_restart: Some({
            let after = hub.db().wal_restart_stats();
            ua_store::db::WalRestartStats {
                soft_attempts: after.soft_attempts.saturating_sub(wal_restart_before.soft_attempts),
                soft_ok: after.soft_ok.saturating_sub(wal_restart_before.soft_ok),
                hard_attempts: after.hard_attempts.saturating_sub(wal_restart_before.hard_attempts),
                hard_ok: after.hard_ok.saturating_sub(wal_restart_before.hard_ok),
                ok: after.ok.saturating_sub(wal_restart_before.ok),
                busy: after.busy.saturating_sub(wal_restart_before.busy),
                max_pause: after.max_pause,
                total_pause: after.total_pause.saturating_sub(wal_restart_before.total_pause),
                passive_runs: after.passive_runs.saturating_sub(wal_restart_before.passive_runs),
                total_passive: after.total_passive.saturating_sub(wal_restart_before.total_passive),
                max_passive: after.max_passive,
            }
        }),
        db: Some((db_before, db_after)),
        events_appended: Some(events_appended),
    }))
}

// --- paced multi-org & S3 noisy-neighbor phase (local OR external) ----------

struct PacedRunOutput {
    rec: Recorder,
    streams: Vec<StreamRec>,
    duration_s: f64,
    drain_s: f64,
    ru_before: Option<(f64, f64, i64)>,
    ru_after: Option<(f64, f64, i64)>,
    steal_pct: Option<f64>,
    peak_kb: Option<u64>,
    measure_started_at: String,
    total_clients: usize,
    total_sse: usize,
}

#[allow(clippy::too_many_arguments)]
async fn drive_paced_phase(
    ctx: OpCtx,
    orgs: &[String],
    ids: &[Identity],
    rate_per_org_rpm: f64,
    a: &RunArgs,
) -> anyhow::Result<PacedRunOutput> {
    let roles = assign_org_roles(orgs, a.burst_orgs);
    let steady_orgs: Vec<&String> =
        orgs.iter().filter(|o| roles.get(*o).copied() != Some(OrgRole::Burster)).collect();
    let interval = paced_org_interval(rate_per_org_rpm);

    let stop = CancellationToken::new();
    let streams_stop = CancellationToken::new();
    let warmup = Duration::from_secs(a.warmup_s);
    let measure = Duration::from_secs(a.duration_s);
    let configured_duration_s = a.duration_s as f64;
    let t0 = Instant::now();
    let measure_from = t0 + warmup;
    let measure_until = measure_from + measure;
    let measure_from_ms = now_ms() + warmup.as_millis() as u64;
    let measure_until_ms = measure_from_ms + measure.as_millis() as u64;
    let bucket_s = a.bucket_s.max(1);

    // Spawn SSE subscribers per org.
    let mut subs = Vec::new();
    for org in orgs {
        let role = roles.get(org).copied().unwrap_or(OrgRole::Steady);
        let count = if role == OrgRole::Burster { a.burst_sse } else { a.sse_per_org };
        let ord = ordinary_for(ids, org);
        let res = restricted_for(ids, org);
        for j in 0..count {
            let who = if j % 2 == 0 { ord.clone() } else { res.clone() };
            subs.push(spawn_subscriber(
                &ctx,
                who,
                measure_from,
                measure_until,
                measure_from_ms,
                measure_until_ms,
                streams_stop.clone(),
            ));
        }
    }
    let total_sse = subs.len();

    let mut worker_handles: Vec<tokio::task::JoinHandle<Recorder>> = Vec::new();
    let mut scheduler_handles: Vec<tokio::task::JoinHandle<(String, u64, u64)>> = Vec::new();
    let mut total_clients = 0usize;

    let mut steady_idx = 0usize;
    for (org_i, org) in orgs.iter().enumerate() {
        let role = roles.get(org).copied().unwrap_or(OrgRole::Steady);
        let ord = ordinary_for(ids, org).clone();
        let res = restricted_for(ids, org).clone();

        if role == OrgRole::Burster {
            for c_i in 0..a.burst_clients {
                total_clients += 1;
                let (ctx, stop, seed, who) = (ctx.clone(), stop.clone(), a.seed, ord.clone());
                let worker_id = org_i * 1000 + c_i;
                worker_handles.push(tokio::spawn(async move {
                    let mut rng =
                        Rng::new(seed ^ ((worker_id as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
                    let mut rec = Recorder::default();
                    let mut n = 0u64;
                    while !stop.is_cancelled() {
                        let start = Instant::now();
                        if start >= measure_until {
                            break;
                        }
                        let op = pick_op(&BURSTER_MIX, &mut rng);
                        let outcome = run_op(&ctx, &who, op, worker_id, n, &mut rng).await;
                        let completed = Instant::now();
                        let took = completed.saturating_duration_since(start);
                        if in_measure_window(start, measure_from, measure_until) {
                            let b = completion_bucket(completed, measure_from, measure_until, bucket_s);
                            rec.add_offered(&who.org, 1, 0);
                            rec.record_full(&who.org, op, took, took, b, outcome);
                        }
                        n += 1;
                    }
                    rec
                }));
            }
        } else {
            // Paced steady / victim org: one tick producer + bounded worker pool.
            let phase_off = paced_phase_offset(steady_idx, steady_orgs.len(), interval);
            steady_idx += 1;
            let (tx, rx) = mpsc::channel::<(Instant, u64)>(PACED_QUEUE_CAP);
            let rx = Arc::new(tokio::sync::Mutex::new(rx));

            // Producer emits strictly half-open ticks in `[t0 + phase_off, measure_until)`.
            let sched_stop = stop.clone();
            let sched_org = org.clone();
            scheduler_handles.push(tokio::spawn(async move {
                // Include ticks never reached by a delayed producer at shutdown.
                let offered = planned_offers(t0 + phase_off, interval, measure_from, measure_until);
                let mut queued = 0u64;
                for (seq, next_tick) in
                    scheduled_ticks_until(t0 + phase_off, interval, measure_until).enumerate()
                {
                    tokio::select! {
                        _ = sched_stop.cancelled() => break,
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_tick)) => {}
                    }
                    if sched_stop.is_cancelled() {
                        break;
                    }
                    if tx.try_send((next_tick, seq as u64)).is_ok()
                        && in_measure_window(next_tick, measure_from, measure_until)
                    {
                        queued += 1;
                    }
                }
                (sched_org, offered, offered - queued)
            }));

            for c_i in 0..a.clients_per_org {
                total_clients += 1;
                let (ctx, rx, ord, res, seed) = (ctx.clone(), rx.clone(), ord.clone(), res.clone(), a.seed);
                let worker_id = org_i * 1000 + c_i;
                worker_handles.push(tokio::spawn(async move {
                    let mut rec = Recorder::default();
                    loop {
                        let item = {
                            let mut guard = rx.lock().await;
                            guard.recv().await
                        };
                        let Some((scheduled_at, seq)) = item else { break };
                        let mut rng = Rng::new(
                            seed ^ ((org_i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15))
                                ^ (seq.wrapping_mul(0xbf58_476d_1ce4_e5b9)),
                        );
                        let op = pick_op(&PACED_ORG_MIX, &mut rng);
                        let who = if op.is_restricted() { &res } else { &ord };
                        let started = Instant::now();
                        let outcome = run_op(&ctx, who, op, worker_id, seq, &mut rng).await;
                        let completed = Instant::now();
                        if in_measure_window(scheduled_at, measure_from, measure_until) {
                            let sched_lat = compute_scheduled_latency(scheduled_at, completed);
                            let svc_lat = completed.saturating_duration_since(started);
                            // Bucket throughput by completion time so growing backlogs
                            // appear as falling completion rates in later buckets.
                            let b = completion_bucket(completed, measure_from, measure_until, bucket_s);
                            rec.record_full(&who.org, op, sched_lat, svc_lat, b, outcome);
                        }
                    }
                    rec
                }));
            }
        }
    }

    tokio::time::sleep_until(tokio::time::Instant::from_std(measure_from)).await;
    let measure_started_at = ua_core::time::now();
    let peak_reset = reset_peak_rss();
    let ru_before = rusage();
    let cpu_stat_before = read_proc_stat_cpu();
    tokio::time::sleep_until(tokio::time::Instant::from_std(measure_until)).await;
    stop.cancel();
    let drain_start = Instant::now();

    let mut rec = Recorder::default();
    for s in scheduler_handles {
        let (org, offered, dropped) = s.await?;
        rec.add_offered(&org, offered, dropped);
    }
    for w in worker_handles {
        rec.merge(w.await?);
    }
    let drain_s = drain_start.elapsed().as_secs_f64();
    let ru_after = rusage();
    let steal_pct = cpu_steal_pct(cpu_stat_before, read_proc_stat_cpu());
    let peak_kb = if peak_reset { proc_status_kb("VmHWM:") } else { None };
    tokio::time::sleep(Duration::from_millis(250)).await;
    streams_stop.cancel();
    let mut streams = Vec::with_capacity(subs.len());
    for s in subs {
        streams.push(s.await?);
    }
    Ok(PacedRunOutput {
        rec,
        streams,
        duration_s: configured_duration_s,
        drain_s,
        ru_before,
        ru_after,
        steal_pct,
        peak_kb,
        measure_started_at,
        total_clients,
        total_sse,
    })
}

async fn phase_paced_local(
    hub: Hub,
    registry: Arc<Registry>,
    a: &RunArgs,
    orgs: &[String],
    ids: &[Identity],
    rate_per_org_rpm: f64,
    db_path: &Path,
) -> anyhow::Result<Value> {
    let ct = CancellationToken::new();
    let state = AppState::new(hub.clone(), registry.clone());
    let app = ua_server::router(state, ct.clone());
    let ctx = OpCtx::Local { hub: hub.clone(), registry, app };

    let wal = wal_path(db_path);
    let (db_before, wal_before) = (file_len(db_path), file_len(&wal));
    let seq_before: i64 = hub
        .db()
        .read(|c| Ok(c.query_row("SELECT COALESCE(MAX(seq), 0) FROM event_log", [], |r| r.get(0))?))?;
    let wal_restart_before = hub.db().wal_restart_stats();
    let wal_stop = CancellationToken::new();
    let wal_peak = Arc::new(AtomicU64::new(wal_before));
    let sampler = spawn_wal_sampler(wal.clone(), wal_peak.clone(), wal_stop.clone());

    let out = drive_paced_phase(ctx, orgs, ids, rate_per_org_rpm, a).await?;
    wal_stop.cancel();
    ct.cancel();
    let _ = sampler.await;

    let (db_after, wal_after) = (file_len(db_path), file_len(&wal));
    let (events_appended, handler) = read_handler_stats(&hub, seq_before, &out.measure_started_at)?;
    let roles = assign_org_roles(orgs, a.burst_orgs);
    Ok(assemble_phase_json(PhaseMetricsInput {
        orgs,
        roles: &roles,
        clients: out.total_clients,
        restricted_clients: 0,
        sse: out.total_sse,
        warmup_s: a.warmup_s,
        duration_s: out.duration_s,
        drain_s: out.drain_s,
        bucket_s: a.bucket_s,
        rate_per_org_rpm: Some(rate_per_org_rpm),
        burst_orgs: a.burst_orgs,
        burst_clients: a.burst_clients,
        burst_sse: a.burst_sse,
        external: false,
        rec: out.rec,
        streams: out.streams,
        handler,
        ru_before: out.ru_before,
        ru_after: out.ru_after,
        steal_pct: out.steal_pct,
        peak_kb: out.peak_kb,
        wal: Some((wal_before, wal_after, wal_peak.load(Ordering::Relaxed))),
        wal_restart: Some({
            let after = hub.db().wal_restart_stats();
            ua_store::db::WalRestartStats {
                soft_attempts: after.soft_attempts.saturating_sub(wal_restart_before.soft_attempts),
                soft_ok: after.soft_ok.saturating_sub(wal_restart_before.soft_ok),
                hard_attempts: after.hard_attempts.saturating_sub(wal_restart_before.hard_attempts),
                hard_ok: after.hard_ok.saturating_sub(wal_restart_before.hard_ok),
                ok: after.ok.saturating_sub(wal_restart_before.ok),
                busy: after.busy.saturating_sub(wal_restart_before.busy),
                max_pause: after.max_pause,
                total_pause: after.total_pause.saturating_sub(wal_restart_before.total_pause),
                passive_runs: after.passive_runs.saturating_sub(wal_restart_before.passive_runs),
                total_passive: after.total_passive.saturating_sub(wal_restart_before.total_passive),
                max_passive: after.max_passive,
            }
        }),
        db: Some((db_before, db_after)),
        events_appended: Some(events_appended),
    }))
}

/// Drive a remote `ua serve` over real TCP/HTTP+SSE sockets (designed for
/// running on a second machine so the measured VM's sustained CPU share is not
/// consumed by the load generator).
pub(crate) async fn run_external(a: &RunArgs, target_url: &str, creds_path: &Path) -> anyhow::Result<Value> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let started_at = ua_core::time::now();
    let manifest: CredentialsManifest = serde_json::from_slice(&std::fs::read(creds_path)?)?;
    anyhow::ensure!(!manifest.orgs.is_empty(), "credentials manifest lists no organizations");
    anyhow::ensure!(a.orgs.len() <= 1, "--target-url accepts at most one organization count in --orgs");

    let org_slice = if a.orgs_explicit {
        let want = a.orgs[0];
        anyhow::ensure!(
            want <= manifest.orgs.len(),
            "--orgs {want} exceeds credentials manifest org count ({})",
            manifest.orgs.len()
        );
        &manifest.orgs[..want]
    } else {
        &manifest.orgs[..]
    };
    anyhow::ensure!(
        a.burst_orgs == 0 || a.burst_orgs < org_slice.len(),
        "--burst-orgs ({}) must be less than the active organization count ({}) so at least one victim remains",
        a.burst_orgs,
        org_slice.len()
    );

    // Intentionally uses a raw reqwest::Client rather than ua_ingress::Outbound:
    // the operator supplies --target-url explicitly (typically a tailnet or
    // loopback benchmark host) and direct socket behavior is part of the measurement.
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(128)
        .no_proxy()
        .build()?;

    // Verify target reachability before starting load.
    let health_url = format!("{target_url}/healthz");
    let resp = client.get(&health_url).timeout(Duration::from_secs(10)).send().await?;
    anyhow::ensure!(resp.status().is_success(), "external target {health_url} answered {}", resp.status());

    let ctx = OpCtx::External { client, base_url: target_url.to_string() };
    let rpm = a.rate_per_org_rpm.unwrap_or(120.0);

    let out = drive_paced_phase(ctx, org_slice, &manifest.identities, rpm, a).await?;
    let roles = assign_org_roles(org_slice, a.burst_orgs);
    let phase_out = assemble_phase_json(PhaseMetricsInput {
        orgs: org_slice,
        roles: &roles,
        clients: out.total_clients,
        restricted_clients: 0,
        sse: out.total_sse,
        warmup_s: a.warmup_s,
        duration_s: out.duration_s,
        drain_s: out.drain_s,
        bucket_s: a.bucket_s,
        rate_per_org_rpm: Some(rpm),
        burst_orgs: a.burst_orgs,
        burst_clients: a.burst_clients,
        burst_sse: a.burst_sse,
        external: true,
        rec: out.rec,
        streams: out.streams,
        handler: BTreeMap::new(),
        ru_before: out.ru_before,
        ru_after: out.ru_after,
        steal_pct: out.steal_pct,
        peak_kb: out.peak_kb,
        wal: None,
        wal_restart: None,
        db: None,
        events_appended: None,
    });

    // Reflect what was actually seeded in the manifest and the effective rate,
    // while keeping `generator_seed` set to the worker traffic seed (`a.seed`).
    let mut effective_args = a.clone();
    effective_args.tasks = manifest.tasks;
    effective_args.notes = manifest.notes;
    effective_args.tasks_per_org = Some(manifest.tasks_per_org);
    effective_args.notes_per_org = Some(manifest.notes_per_org);
    effective_args.orgs = vec![org_slice.len()];
    effective_args.rate_per_org_rpm = Some(rpm);
    effective_args.seed =
        parse_seed(&manifest.seed).map_err(|e| anyhow::anyhow!("invalid credentials manifest seed: {e}"))?;

    Ok(json!({
        "schema": SCHEMA,
        "label": a.label,
        "started_at": started_at,
        "meta": meta(a, true)?,
        "workload": workload_json(
            &effective_args,
            a.seed,
            org_slice,
            &manifest.identities,
            "external HTTP+SSE over network sockets (generator on separate host)",
            true,
        ),
        "seed": Value::Null,
        "vm_probe": Value::Null,
        "phases": [phase_out],
        "not_captured": not_captured(true),
    }))
}

fn spawn_wal_sampler(
    wal: PathBuf,
    peak: Arc<AtomicU64>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        while !stop.is_cancelled() {
            tick.tick().await;
            peak.fetch_max(file_len(&wal), Ordering::Relaxed);
        }
    })
}

fn read_handler_stats(
    hub: &Hub,
    seq_before: i64,
    measure_started_at: &str,
) -> anyhow::Result<(i64, BTreeMap<String, Vec<u32>>)> {
    let started = measure_started_at.to_string();
    Ok(hub.db().read(move |c| {
        let n: i64 =
            c.query_row("SELECT COUNT(*) FROM event_log WHERE seq > ?1", [seq_before], |r| r.get(0))?;
        let mut stmt = c.prepare("SELECT tool, duration_ms FROM tool_calls WHERE started_at >= ?1")?;
        let mut by_tool: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for row in stmt.query_map([&started], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (tool, d) = row?;
            by_tool.entry(tool).or_default().push(d.clamp(0, i64::from(u32::MAX)) as u32);
        }
        Ok((n, by_tool))
    })?)
}

// --- metadata ---------------------------------------------------------------

fn features() -> Value {
    json!({
        "code-intel": cfg!(feature = "code-intel"),
        "readability": cfg!(feature = "readability"),
        "mcp-gateway": cfg!(feature = "mcp-gateway"),
        "mcp-server": cfg!(feature = "mcp-server"),
        "slack-socket": cfg!(feature = "slack-socket"),
        "embeddings": cfg!(feature = "embeddings"),
        "embeddings-dynamic": cfg!(feature = "embeddings-dynamic"),
    })
}

fn git(checkout: &Path, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git").current_dir(checkout).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn first_line_value(path: &str, key: &str) -> Option<String> {
    let s = std::fs::read_to_string(path).ok()?;
    s.lines().find(|l| l.starts_with(key)).and_then(|l| l.split(':').nth(1)).map(|v| v.trim().to_string())
}

pub(crate) fn meta(a: &RunArgs, external: bool) -> anyhow::Result<Value> {
    let checkout = a.checkout.as_deref().unwrap_or(Path::new("."));
    let head = git(checkout, &["rev-parse", "HEAD"]);
    let dirty = git(checkout, &["status", "--porcelain", "--untracked-files=no"]).map(|s| !s.is_empty());
    let (revision, revision_source) = if a.checkout.is_some() {
        anyhow::ensure!(head.is_some() && dirty.is_some(), "cannot identify benchmark checkout");
        if let Some(expected) = &a.revision {
            anyhow::ensure!(Some(expected) == head.as_ref(), "benchmark checkout revision mismatch");
        }
        (head, "checkout")
    } else if a.revision.is_some() {
        (a.revision.clone(), "cli")
    } else {
        (head, if external { "generator" } else { "local" })
    };
    Ok(json!({
        "revision": revision,
        "revision_source": revision_source,
        "worktree_dirty": dirty,
        "package_version": env!("CARGO_PKG_VERSION"),
        "build_profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "features": features(),
        "sqlite_version": rusqlite::version(),
        "runner": {
            "class": std::env::var("BENCH_RUNNER_CLASS").ok(),
            "instance": std::env::var("BENCH_RUNNER_INSTANCE").ok(),
            "image": std::env::var("ImageOS").ok(),
            "image_version": std::env::var("ImageVersion").ok(),
        },
        "host": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "cpu_count": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
            "cpu_model": first_line_value("/proc/cpuinfo", "model name"),
            "mem_total_kb": first_line_value("/proc/meminfo", "MemTotal")
                .and_then(|v| v.trim_end_matches("kB").trim().parse::<u64>().ok()),
            "kernel": std::fs::read_to_string("/proc/sys/kernel/osrelease").ok().map(|s| s.trim().to_string()),
        },
    }))
}

fn workload_json(
    a: &RunArgs,
    generator_seed: u64,
    orgs: &[String],
    ids: &[Identity],
    transport: &str,
    external: bool,
) -> Value {
    let mix = |m: &[(Op, u32)]| -> Value {
        m.iter().map(|(op, w)| (op.name().to_string(), json!(w))).collect::<Map<_, _>>().into()
    };
    let paced = a.rate_per_org_rpm.is_some();
    json!({
        "tasks": a.tasks,
        "notes": a.notes,
        "tasks_per_org": a.tasks_per_org,
        "notes_per_org": a.notes_per_org,
        "seed": format!("{:#x}", a.seed),
        "generator_seed": format!("{:#x}", generator_seed),
        "orgs": a.orgs,
        "clients": a.clients,
        "clients_per_org": a.clients_per_org,
        "rate_per_org_rpm": a.rate_per_org_rpm,
        "burst_orgs": a.burst_orgs,
        "burst_clients": if a.burst_orgs > 0 { a.burst_clients } else { 0 },
        "burst_sse": if a.burst_orgs > 0 { a.burst_sse } else { 0 },
        "sse_subscribers": match a.sse {
            Some(n) => json!(n),
            None if paced => json!(format!("{} per steady org", a.sse_per_org)),
            None if a.sse_per_org_explicit => json!(format!("{} per org", a.sse_per_org)),
            None => json!("same as clients"),
        },
        "sse_per_org": a.sse_per_org,
        "duration_s": a.duration_s,
        "warmup_s": a.warmup_s,
        "bucket_s": a.bucket_s,
        "organizations": orgs,
        "default_org_share_pct": if orgs.len() == 2 && a.tasks_per_org.is_none() { json!(DEFAULT_ORG_SHARE) } else { json!("uniform") },
        "seeded_task_status_pct": { "done": 70, "blocked": 5, "open": 25 },
        "seeded_dispatch_ready_lane_pct": 20,
        "identities": ids.iter().map(|i| json!({
            "label": i.label,
            "org": i.org,
            "profile": i.profile().as_str(),
            "restricted": i.restricted,
            "token": if external || i.org != DEFAULT_ORG { "managed" } else { "static" },
        })).collect::<Vec<_>>(),
        "ordinary_mix": mix(&ORDINARY_MIX),
        "restricted_mix": mix(&RESTRICTED_MIX),
        "paced_org_mix": mix(&PACED_ORG_MIX),
        "burster_mix": mix(&BURSTER_MIX),
        "policy_yaml": policy_yaml(ids),
        "transport": transport,
    })
}

fn not_captured(external: bool) -> Value {
    let mut base = json!({
        "admission_wait": "Not captured: ua-store gives no hook to time the wait for a reader or the writer \
            separately from the work (crates/ua-store/src/db.rs). handler_ms (tool_calls.duration_ms, whole \
            milliseconds) is the handler's time, including its own database waits; client latency minus it is the \
            registry's pre-handler gates and the call record.",
        "transaction_time": "Not captured, for the same reason.",
        "writer_vm_work": "Not captured: the writer's progress handler is the store's deadline guard and is \
            reinstalled after every exclusive use; vm_probe counts reader work only.",
        "embeddings": "Not exercised: the default build has no embedder, so memory search is lexical.",
    });
    if external {
        base["server_host_metrics"] = json!(
            "External mode runs the load generator on a separate machine; hub CPU, peak RSS, cgroup throttling, \
             and WAL/DB size are sampled on the measured hub VM separately (reported as null here; generator \
             process resources live under phases[].generator)."
        );
        base["external_stream_delay"] = json!(
            "One-way SSE delivery delay is reported as null in external mode because the load generator and \
             remote hub run on separate machines without synchronized clocks. Stream events are counted by \
             generator receive time inside the measured window."
        );
    } else {
        base["socket_transport"] = json!(
            "Excluded in local in-process mode: HTTP and streams run through tower::ServiceExt::oneshot; \
             CPU and RSS cover hub plus generator (in-process). Near CPU saturation or high steal makes \
             attribution inconclusive. Use --target-url from a second machine for VM sizing."
        );
    }
    base
}

// --- markdown ---------------------------------------------------------------

fn num(v: &Value) -> String {
    match v {
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(0.0);
            if f.fract() == 0.0 && f.abs() < 1e15 { format!("{}", f as i64) } else { format!("{f:.2}") }
        }
        Value::Null => "-".into(),
        other => other.to_string(),
    }
}

fn mib(v: &Value) -> String {
    v.as_f64().map(|b| format!("{:.1}", b / 1_048_576.0)).unwrap_or_else(|| "-".into())
}

pub(crate) fn summary_markdown(r: &Value) -> String {
    let w = &r["workload"];
    let m = &r["meta"];
    let mut s = format!(
        "### Mixed workload: {} tasks, {} notes (seed {})\n\n\
         revision `{}`, {} build, SQLite {}, {} on {} ({} CPUs: {})\n\n",
        num(&w["tasks"]),
        num(&w["notes"]),
        w["seed"].as_str().unwrap_or("-"),
        m["revision"].as_str().unwrap_or("unknown"),
        m["build_profile"].as_str().unwrap_or("-"),
        m["sqlite_version"].as_str().unwrap_or("-"),
        m["host"]["os"].as_str().unwrap_or("-"),
        m["host"]["arch"].as_str().unwrap_or("-"),
        num(&m["host"]["cpu_count"]),
        m["host"]["cpu_model"].as_str().unwrap_or("-"),
    );
    // All measured copies in a report use the same limits snapshot.
    let limits = &r["phases"][0]["org_limits"];
    if let Some(mode) = limits["effective"].as_str() {
        s.push_str(&format!(
            "Organization limits `{mode}` (SHA-256 `{}`). CPU covers hub plus generator (in-process).\n\n",
            limits["sha256"].as_str().unwrap_or("unknown")
        ));
    }
    if !r["seed"].is_null() {
        s.push_str(&format!(
            "Seed: {} registry calls in {} s + {} s, errors {}\n\n",
            num(&r["seed"]["registry_calls"]),
            num(&r["seed"]["tasks_seconds"]),
            num(&r["seed"]["notes_seconds"]),
            r["seed"]["errors"],
        ));
    }
    s.push_str(
        "| orgs | mode | clients | streams | calls/s | p50 ms | p95 ms | p99 ms | denied | capacity refused | useful in window | errors | cores busy | peak RSS MiB | WAL growth MiB | stream delay p95 ms |\n\
         |---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n",
    );
    for p in r["phases"].as_array().into_iter().flatten() {
        let t = &p["totals"];
        let peak = p["rss"]["peak_kb"].as_f64().map(|kb| json!(kb * 1024.0)).unwrap_or(Value::Null);
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            num(&p["orgs"]),
            p["mode"].as_str().unwrap_or("unpaced"),
            num(&p["clients"]),
            num(&p["sse_subscribers"]),
            num(&t["calls_per_s"]),
            num(&t["p50_ms"]),
            num(&t["p95_ms"]),
            num(&t["p99_ms"]),
            num(&t["denied"]),
            num(&t["capacity_refused"]),
            num(&t["useful_in_window"]),
            num(&t["errors"]),
            num(&p["cpu"]["cores_busy"]),
            mib(&peak),
            mib(&p["wal"]["growth_bytes"]),
            num(&p["sse"]["delay_p95_ms"]),
        ));
    }
    for p in r["phases"].as_array().into_iter().flatten() {
        if let Some(roles) = p["roles"].as_object()
            && roles.len() > 1
        {
            s.push_str(&format!(
                "\n#### {} org(s): role breakdown (noisy-neighbor)\n\n\
                 | role | orgs | offered/s | achieved/s | p50 ms | p95 ms | p99 ms | errors | stream delay p95 ms | gaps |\n\
                 |---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n",
                num(&p["orgs"])
            ));
            for (role_name, rv) in roles {
                s.push_str(&format!(
                    "| {role_name} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                    num(&rv["org_count"]),
                    num(&rv["offered_calls_per_s"]),
                    num(&rv["calls_per_s"]),
                    num(&rv["p50_ms"]),
                    num(&rv["p95_ms"]),
                    num(&rv["p99_ms"]),
                    num(&rv["errors"]),
                    num(&rv["sse"]["delay_p95_ms"]),
                    num(&rv["sse"]["gaps"]),
                ));
            }
        }
        s.push_str(&format!(
            "\n<details><summary>{} org(s), {} client(s): per operation</summary>\n\n\
             | operation | class | calls | calls/s | p50 ms | p95 ms | p99 ms | denied | errors |\n\
             |---|---|---:|---:|---:|---:|---:|---:|---:|\n",
            num(&p["orgs"]),
            num(&p["clients"])
        ));
        for (name, o) in p["ops"].as_object().into_iter().flatten() {
            s.push_str(&format!(
                "| {name} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                o["class"].as_str().unwrap_or("-"),
                num(&o["calls"]),
                num(&o["calls_per_s"]),
                num(&o["p50_ms"]),
                num(&o["p95_ms"]),
                num(&o["p99_ms"]),
                num(&o["denied"]),
                num(&o["errors"]),
            ));
        }
        s.push_str("\n</details>\n");
    }
    if !r["vm_probe"].is_null() {
        s.push_str(&format!("\nVM probe (reader VM instructions): `{}`\n\n", r["vm_probe"]));
    }
    s
}

fn delta(b: &Value, c: &Value) -> String {
    match (b.as_f64(), c.as_f64()) {
        (Some(b), Some(c)) if b != 0.0 => format!("{:+.1}%", (c - b) / b * 100.0),
        _ => "-".into(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PhaseKey {
    orgs: i64,
    mode: String,
    clients: i64,
    rate_milli_rpm: Option<i64>,
    burst_orgs: i64,
    burst_clients: i64,
    burst_sse: i64,
    sse_subscribers: i64,
}

impl PhaseKey {
    fn from_phase(p: &Value) -> Self {
        let orgs = p["orgs"].as_i64().unwrap_or(2);
        let mode = p["mode"].as_str().unwrap_or("unpaced").to_string();
        let clients = p["clients"].as_i64().unwrap_or(0);
        let rate_milli_rpm = p["rate_per_org_rpm"].as_f64().map(|r| (r * 1000.0).round() as i64);
        let burst_orgs = p["burst_orgs"].as_i64().unwrap_or(0);
        let burst_clients = if burst_orgs > 0 { p["burst_clients"].as_i64().unwrap_or(0) } else { 0 };
        let burst_sse = if burst_orgs > 0 { p["burst_sse"].as_i64().unwrap_or(0) } else { 0 };
        let sse_subscribers = p["sse_subscribers"].as_i64().unwrap_or(clients);
        Self { orgs, mode, clients, rate_milli_rpm, burst_orgs, burst_clients, burst_sse, sse_subscribers }
    }

    fn label(&self) -> String {
        if self.orgs == 2 && self.mode == "unpaced" && self.burst_orgs == 0 {
            format!("{}", self.clients)
        } else {
            let mut s = format!("orgs={} {} c={}", self.orgs, self.mode, self.clients);
            if let Some(m) = self.rate_milli_rpm {
                s.push_str(&format!(" rpm={:.1}", m as f64 / 1000.0));
            }
            if self.burst_orgs > 0 {
                s.push_str(&format!(" burst={}", self.burst_orgs));
            }
            s
        }
    }
}

fn normalized_workload_cmp(r: &Value) -> Value {
    let w = &r["workload"];
    let burst_orgs = w["burst_orgs"].as_i64().unwrap_or(0);
    let orgs = if w["orgs"].is_array() { w["orgs"].clone() } else { json!([2]) };
    let rate = w["rate_per_org_rpm"].as_f64().map(|v| (v * 1000.0).round() as i64);
    let transport =
        w["transport"].as_str().unwrap_or("in-process tower oneshot through ua_server::router (no socket)");
    let generator_seed = if w["generator_seed"].is_null() { &w["seed"] } else { &w["generator_seed"] };
    json!({
        "seed": w["seed"],
        "generator_seed": generator_seed,
        "tasks": w["tasks"],
        "notes": w["notes"],
        "tasks_per_org": w["tasks_per_org"],
        "notes_per_org": w["notes_per_org"],
        "orgs": orgs,
        "rate_milli_rpm": rate,
        "burst_orgs": burst_orgs,
        "burst_clients": if burst_orgs > 0 { w["burst_clients"].as_i64().unwrap_or(0) } else { 0 },
        "burst_sse": if burst_orgs > 0 { w["burst_sse"].as_i64().unwrap_or(0) } else { 0 },
        "sse_subscribers": w["sse_subscribers"],
        "duration_s": w["duration_s"],
        "warmup_s": w["warmup_s"],
        "transport": transport,
    })
}

pub(crate) fn compare_markdown(base: &Value, cand: &Value) -> String {
    let mut s = format!(
        "### Baseline `{}` vs candidate `{}` ({} tasks, {} notes)\n\n",
        base["meta"]["revision"].as_str().unwrap_or("?"),
        cand["meta"]["revision"].as_str().unwrap_or("?"),
        num(&cand["workload"]["tasks"]),
        num(&cand["workload"]["notes"]),
    );
    if normalized_workload_cmp(base) != normalized_workload_cmp(cand)
        || base["meta"]["build_profile"] != cand["meta"]["build_profile"]
        || base["meta"]["host"] != cand["meta"]["host"]
    {
        s.push_str(
            "**Not comparable:** the seed, size, organizations, pacing, burst settings, streams, duration, warmup, transport, build profile or host differs.\n\n",
        );
    }
    s.push_str(
        "| phase | operation | base p95 ms | cand p95 ms | delta | base calls/s | cand calls/s | delta |\n\
         |---|---|---:|---:|---:|---:|---:|---:|\n",
    );
    let bp: BTreeMap<PhaseKey, Value> = base["phases"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| (PhaseKey::from_phase(p), p.clone()))
        .collect();
    let mut mixed_throughput_definitions = false;
    for c in cand["phases"].as_array().into_iter().flatten() {
        let key = PhaseKey::from_phase(c);
        let Some(b) = bp.get(&key) else { continue };
        let phase_label = key.label();
        let rows = std::iter::once(("(all)".to_string(), &b["totals"], &c["totals"])).chain(
            c["ops"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(name, co)| b["ops"].get(name).map(|bo| (name.clone(), bo, co))),
        );
        for (name, bo, co) in rows {
            let b_in_win = bo.get("completed_in_window").is_some_and(|v| !v.is_null());
            let c_in_win = co.get("completed_in_window").is_some_and(|v| !v.is_null());
            let rate_delta = if b_in_win != c_in_win {
                mixed_throughput_definitions = true;
                "n/a".to_string()
            } else {
                delta(&bo["calls_per_s"], &co["calls_per_s"])
            };
            s.push_str(&format!(
                "| {phase_label} | {name} | {} | {} | {} | {} | {} | {} |\n",
                num(&bo["p95_ms"]),
                num(&co["p95_ms"]),
                delta(&bo["p95_ms"], &co["p95_ms"]),
                num(&bo["calls_per_s"]),
                num(&co["calls_per_s"]),
                rate_delta,
            ));
        }
        s.push_str(&format!(
            "| {phase_label} | stream delay p95 ms | {} | {} | {} | | | |\n",
            num(&b["sse"]["delay_p95_ms"]),
            num(&c["sse"]["delay_p95_ms"]),
            delta(&b["sse"]["delay_p95_ms"], &c["sse"]["delay_p95_ms"]),
        ));
        s.push_str(&format!(
            "| {phase_label} | peak RSS KiB | {} | {} | {} | | | |\n",
            num(&b["rss"]["peak_kb"]),
            num(&c["rss"]["peak_kb"]),
            delta(&b["rss"]["peak_kb"], &c["rss"]["peak_kb"]),
        ));
    }
    if mixed_throughput_definitions {
        s.push_str(
            "\n*Note:* `calls/s` deltas marked `n/a` compare reports that count throughput differently (all completions over wall time including drain vs. completions inside the measurement window); latency rows remain directly comparable.\n",
        );
    }
    s.push('\n');
    s
}
