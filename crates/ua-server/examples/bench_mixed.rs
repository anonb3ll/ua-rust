//! Mixed-workload baseline for the shared runtime paths
//! (`docs/evals/mixed-workload-baseline.md`).
//!
//! One run seeds a disposable file-backed hub database (two organizations,
//! `--tasks` tasks and `--notes` memory notes, written through the registry
//! like any agent would), then, for each client count in `--clients`, copies
//! the seeded file and drives a fixed mix of reads, writes and live event
//! streams against the copy for `--warmup` + `--duration` seconds:
//!
//! - registry dispatch: `Registry::call` with a hand-built caller (the MCP
//!   adapter's path);
//! - the Control Center HTTP API, in process: `/api/tools/{name}`,
//!   `/api/tasks`, `/api/board`, `POST /api/tasks`, through the full router
//!   (auth, guard, handlers; no socket);
//! - the dispatch poll: `task_list` on the `dispatch-ready` lane, as a
//!   headless executor polls;
//! - the live stream: long-lived `/api/events/stream` subscribers.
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
use secrecy::SecretString;
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::identity::Transport;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, UaResult};
use ua_server::AppState;
use ua_store::Db;
use ua_tools::families::events::EventReader;
use ua_tools::{Hub, Registry, builtin_registry};

/// Result file format; bump when a field changes meaning.
const SCHEMA: &str = "ua-bench-mixed/1";
const DEFAULT_SEED: u64 = 0x5541_4d49_5845_4431;
const ORG_B: &str = "org-b";
const PUBLIC_URL: &str = "https://hub.example.com";
/// Share of seeded rows that go to the default organization (the rest to `org-b`).
const DEFAULT_ORG_SHARE: u64 = 60;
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

/// A bench caller. Tokens are fixed fake values (this is a public repo and the
/// database is thrown away after the run).
#[derive(Clone, Copy, Debug)]
struct Identity {
    label: &'static str,
    org: &'static str,
    restricted: bool,
    token: &'static str,
}

impl Identity {
    fn profile(&self) -> Profile {
        if self.restricted { Profile::Research } else { Profile::Developer }
    }

    fn session_key(&self) -> String {
        format!("{}-bench", self.label)
    }

    fn caller(&self) -> Caller {
        Caller {
            label: self.label.into(),
            kind: ActorKind::Agent,
            profile: self.profile(),
            enforce_profile: true,
            session_key: Some(self.session_key()),
            transport: Transport::Mcp,
            org_id: self.org.into(),
            principal_kind: None,
            principal_id: None,
        }
    }

    /// The other identity of the same organization: messages go there.
    fn peer(&self) -> Identity {
        *IDS.iter().find(|i| i.org == self.org && i.restricted != self.restricted).unwrap_or(self)
    }
}

/// Default-organization identities use static (config) tokens; `org-b`
/// identities use managed tokens seeded into `agent_tokens`.
const IDS: [Identity; 4] = [
    Identity {
        label: "bench-agent-a",
        org: DEFAULT_ORG,
        restricted: false,
        token: "bench-static-token-agent-a-not-a-secret-0001",
    },
    Identity {
        label: "bench-agent-b",
        org: ORG_B,
        restricted: false,
        token: "bench-managed-token-agent-b-not-a-secret-02",
    },
    Identity {
        label: "bench-reader-a",
        org: DEFAULT_ORG,
        restricted: true,
        token: "bench-static-token-reader-a-not-a-secret-03",
    },
    Identity {
        label: "bench-reader-b",
        org: ORG_B,
        restricted: true,
        token: "bench-managed-token-reader-b-not-a-secret-4",
    },
];

fn ordinary(org: &str) -> Identity {
    *IDS.iter().find(|i| i.org == org && !i.restricted).expect("ordinary identity")
}

/// Client `i`: organizations alternate; every fourth pair is restricted, so a
/// run with 8 or more clients has a quarter restricted callers and a single
/// client is an ordinary default-organization caller.
fn client_identity(i: usize) -> Identity {
    let org = if i.is_multiple_of(2) { DEFAULT_ORG } else { ORG_B };
    let restricted = (i / 2) % 4 == 3;
    *IDS.iter().find(|id| id.org == org && id.restricted == restricted).expect("identity")
}

/// Subscriber `j`: round robin over all four identities.
fn subscriber_identity(j: usize) -> Identity {
    IDS[j % IDS.len()]
}

/// Restricted identities hub configuration may name: only the default
/// organization's (configuration reserves every label it names there).
fn restricted_default_org() -> impl Iterator<Item = &'static Identity> {
    IDS.iter().filter(|i| i.restricted && i.org == DEFAULT_ORG)
}

/// The active policy: restricted callers may not write tasks or notes (a
/// `tool` deny), deletes need an approval and a rate limit applies to a tool
/// the workload does not call. With a policy file set, every governed call
/// evaluates it and reserves its `tool_calls` row in one write transaction.
///
/// The deny rules name the profile (`profile:research`), never an agent
/// label: a label in `roles` or `profile_defaults` is hub configuration,
/// which reserves it to the default organization, so naming `org-b`'s
/// restricted identity there would make its managed token resolve to no one.
fn policy_yaml() -> String {
    let defaults: String = restricted_default_org().map(|i| format!("  {}: research\n", i.label)).collect();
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
enum Op {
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
    fn name(self) -> &'static str {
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

    fn class(self) -> &'static str {
        match self {
            Op::RegTaskList | Op::DispatchPoll | Op::RegMemorySearch => "read",
            Op::HttpToolTaskList | Op::HttpApiTasks | Op::HttpApiBoard => "read",
            Op::RegTaskAddRestricted | Op::RegMemorySaveRestricted => "denied-write",
            _ => "write",
        }
    }
}

/// Ordinary callers: about 70% reads, 30% writes by weight.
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

/// Restricted callers: reads, messages, and writes the policy refuses.
const RESTRICTED_MIX: [(Op, u32); 7] = [
    (Op::RegTaskList, 30),
    (Op::HttpToolTaskList, 20),
    (Op::RegMemorySearch, 20),
    (Op::HttpApiTasks, 2),
    (Op::HttpMessageSend, 8),
    (Op::RegTaskAddRestricted, 10),
    (Op::RegMemorySaveRestricted, 10),
];

/// Deterministic SplitMix64, as in `crates/ua-graph/examples/bench_graph.rs`.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, upper: u64) -> u64 {
        self.next_u64() % upper.max(1)
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
    fn words(&mut self, n: usize) -> String {
        (0..n).map(|_| *self.pick(&WORDS)).collect::<Vec<_>>().join(" ")
    }
}

fn pick_op(mix: &[(Op, u32)], rng: &mut Rng) -> Op {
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

// --- outcomes and recording -------------------------------------------------

enum Outcome {
    Ok,
    Denied(String),
    Error(String),
}

fn registry_outcome(r: &UaResult<Value>) -> Outcome {
    match r {
        Ok(_) => Outcome::Ok,
        Err(e @ UaError::Denied { .. }) => Outcome::Denied(code_of(e)),
        Err(e) => Outcome::Error(code_of(e)),
    }
}

fn code_of(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

#[derive(Default)]
struct OpRec {
    lat_us: Vec<u32>,
    ok: u64,
    denied: u64,
    errors: u64,
    codes: BTreeMap<String, u64>,
}

#[derive(Default)]
struct Recorder {
    ops: BTreeMap<&'static str, (Op, OpRec)>,
}

impl Recorder {
    fn record(&mut self, op: Op, took: Duration, outcome: Outcome) {
        let rec = &mut self.ops.entry(op.name()).or_insert_with(|| (op, OpRec::default())).1;
        rec.lat_us.push(took.as_micros().min(u128::from(u32::MAX)) as u32);
        match outcome {
            Outcome::Ok => rec.ok += 1,
            Outcome::Denied(c) => {
                rec.denied += 1;
                *rec.codes.entry(format!("denied:{c}")).or_default() += 1;
            }
            Outcome::Error(c) => {
                rec.errors += 1;
                *rec.codes.entry(c).or_default() += 1;
            }
        }
    }

    fn merge(&mut self, other: Recorder) {
        for (name, (op, rec)) in other.ops {
            let mine = &mut self.ops.entry(name).or_insert_with(|| (op, OpRec::default())).1;
            mine.lat_us.extend(rec.lat_us);
            mine.ok += rec.ok;
            mine.denied += rec.denied;
            mine.errors += rec.errors;
            for (c, n) in rec.codes {
                *mine.codes.entry(c).or_default() += n;
            }
        }
    }
}

/// Nearest-rank percentile over sorted samples.
fn pct<T: Copy + Into<f64>>(sorted: &[T], p: f64) -> f64 {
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

// --- command line -----------------------------------------------------------

struct RunArgs {
    tasks: u64,
    notes: u64,
    clients: Vec<usize>,
    sse: Option<usize>,
    duration_s: u64,
    warmup_s: u64,
    seed: u64,
    out: Option<PathBuf>,
    summary_md: Option<PathBuf>,
    revision: Option<String>,
    label: Option<String>,
}

const USAGE: &str = "usage:
  bench_mixed [run] [--tasks N] [--notes N] [--clients 1,8,32] [--sse N] [--duration S]
                    [--warmup S] [--seed X] [--out FILE.json] [--summary-md FILE.md]
                    [--revision SHA] [--label TEXT]
  bench_mixed summary RESULT.json...
  bench_mixed compare BASELINE.json CANDIDATE.json";

fn parse_run(mut it: impl Iterator<Item = String>) -> Result<RunArgs, String> {
    let mut a = RunArgs {
        tasks: 10_000,
        notes: 10_000,
        clients: vec![1, 8, 32],
        sse: None,
        duration_s: 60,
        warmup_s: 10,
        seed: DEFAULT_SEED,
        out: None,
        summary_md: None,
        revision: None,
        label: None,
    };
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        let num = |v: String| v.parse::<u64>().map_err(|e| format!("{flag}: {e}"));
        match flag.as_str() {
            "--tasks" => a.tasks = num(val()?)?,
            "--notes" => a.notes = num(val()?)?,
            "--clients" => {
                a.clients = val()?
                    .split(',')
                    .map(|c| c.trim().parse::<usize>().map_err(|e| format!("--clients: {e}")))
                    .collect::<Result<_, _>>()?;
                if a.clients.is_empty() || a.clients.contains(&0) {
                    return Err("--clients takes positive counts".into());
                }
            }
            "--sse" => a.sse = Some(num(val()?)? as usize),
            "--duration" => a.duration_s = num(val()?)?.max(1),
            "--warmup" => a.warmup_s = num(val()?)?,
            "--seed" => {
                let v = val()?;
                a.seed = match v.strip_prefix("0x") {
                    Some(h) => u64::from_str_radix(h, 16).map_err(|e| format!("--seed: {e}"))?,
                    None => v.parse().map_err(|e| format!("--seed: {e}"))?,
                };
            }
            "--out" => a.out = Some(PathBuf::from(val()?)),
            "--summary-md" => a.summary_md = Some(PathBuf::from(val()?)),
            "--revision" => a.revision = Some(val()?),
            "--label" => a.label = Some(val()?),
            "-h" | "--help" => return Err(USAGE.into()),
            other => return Err(format!("unknown flag {other}\n{USAGE}")),
        }
    }
    Ok(a)
}

fn main() -> anyhow::Result<()> {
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

// --- the run ----------------------------------------------------------------

fn bench_config(home: &Path, db: &Path, policy: &Path) -> Config {
    let mut cfg = Config::for_home(home);
    cfg.db_path = Some(db.to_path_buf());
    cfg.public_url = Some(PUBLIC_URL.into());
    cfg.enforce_auth = true;
    cfg.oauth_enabled = false;
    let statics: Vec<String> =
        IDS.iter().filter(|i| i.org == DEFAULT_ORG).map(|i| format!("{}:{}", i.label, i.token)).collect();
    cfg.agent_tokens = Some(SecretString::from(statics.join(",")));
    // Only default-organization labels: `org-b`'s restricted identity gets
    // its profile from a session binding instead (`bind_org_b_profiles`).
    for id in restricted_default_org() {
        cfg.profiles.insert(id.label.into(), "research".into());
    }
    cfg.policy_file = Some(policy.to_path_buf());
    cfg
}

async fn run(a: &RunArgs) -> anyhow::Result<Value> {
    let started_at = ua_core::time::now();
    let dir = tempfile::tempdir()?;
    let policy_path = dir.path().join("policy.yaml");
    std::fs::write(&policy_path, policy_yaml())?;
    let base_db = dir.path().join("seed.db");
    let registry = Arc::new(builtin_registry());

    // Seed once; every client tier starts from a copy of the same file.
    let cfg = bench_config(dir.path(), &base_db, &policy_path);
    let (seed_report, vm_probe) = {
        let hub = Hub::open(cfg.clone())?;
        ua_tools::people::bootstrap(&hub)?;
        add_org_b(&hub)?;
        bind_org_b_profiles(&hub)?;
        let report = seed(&hub, &registry, a).await?;
        let probe = vm_probe(&hub, &registry).await?;
        hub.db().checkpoint_truncate()?;
        (report, probe)
    };

    let mut phases = Vec::new();
    for &clients in &a.clients {
        let run_db = dir.path().join(format!("run-{clients}.db"));
        copy_db(&base_db, &run_db)?;
        let cfg = bench_config(dir.path(), &run_db, &policy_path);
        let hub = Hub::open(cfg)?;
        let sse = a.sse.unwrap_or(clients);
        eprintln!(
            "bench_mixed: {clients} client(s), {sse} stream(s), {}s + {}s warmup",
            a.duration_s, a.warmup_s
        );
        phases.push(phase(hub, registry.clone(), a, clients, sse, &run_db).await?);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", run_db.display()));
        }
    }

    Ok(json!({
        "schema": SCHEMA,
        "label": a.label,
        "started_at": started_at,
        "meta": meta(a),
        "workload": workload_json(a),
        "seed": seed_report,
        "vm_probe": vm_probe,
        "phases": phases,
        "not_captured": not_captured(),
    }))
}

fn copy_db(from: &Path, to: &Path) -> anyhow::Result<()> {
    std::fs::copy(from, to)?;
    let wal = PathBuf::from(format!("{}-wal", from.display()));
    if wal.exists() {
        std::fs::copy(&wal, format!("{}-wal", to.display()))?;
    }
    Ok(())
}

/// A second organization, and managed tokens for its two identities. No tool
/// creates an organization yet, so this is SQL, as in the server's tests.
fn add_org_b(hub: &Hub) -> anyhow::Result<()> {
    let rows: Vec<(String, String)> = IDS
        .iter()
        .filter(|i| i.org == ORG_B)
        .map(|i| (i.label.to_string(), ua_tools::families::tokens::digest(i.token)))
        .collect();
    hub.db().write(move |tx| {
        tx.execute(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
             VALUES (?1, ?1, 'Bench org B', 'active', '[\"developer\",\"research\"]', '2026-01-01T00:00:00+00:00')",
            [ORG_B],
        )?;
        for (label, hash) in &rows {
            tx.execute(
                "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES (?1, ?2, ?3, 't0')",
                rusqlite::params![ORG_B, label, hash],
            )?;
        }
        Ok(())
    })?;
    Ok(())
}

/// Bind `org-b`'s restricted identity to `research` for its bench session.
/// Hub configuration (`[profiles]`, `profile_defaults`) speaks only for the
/// default organization, so another organization's agent defaults to
/// `developer`; the session binding is how its HTTP requests and streams
/// resolve to `research`. Registry calls carry the profile on the caller.
/// `profile_activate` is not offered to `developer`, so this is SQL, the same
/// row the tool writes (by label: the managed tokens carry no agent id).
fn bind_org_b_profiles(hub: &Hub) -> anyhow::Result<()> {
    let restricted: Vec<Identity> =
        IDS.iter().filter(|i| i.restricted && i.org != DEFAULT_ORG).copied().collect();
    let rows: Vec<(String, String)> = restricted.iter().map(|i| (i.label.into(), i.session_key())).collect();
    hub.db().write(move |tx| {
        for (label, key) in &rows {
            tx.execute(
                "INSERT INTO session_profiles (org_id, identity, session_key, profile, updated_at) \
                 VALUES (?1, ?2, ?3, 'research', '2026-01-01T00:00:00+00:00')",
                rusqlite::params![ORG_B, label, key],
            )?;
        }
        Ok(())
    })?;
    for id in restricted {
        let got = ua_tools::sessions::resolve_profile(hub, id.org, id.label, Some(&id.session_key()));
        anyhow::ensure!(got == Profile::Research, "{}: session profile resolves to {got}", id.label);
    }
    Ok(())
}

fn seeded_org(rng: &mut Rng) -> &'static str {
    if rng.below(100) < DEFAULT_ORG_SHARE { DEFAULT_ORG } else { ORG_B }
}

/// Seed tasks (70% then closed as done, 5% blocked, the rest open; 20% on
/// the `dispatch-ready` lane) and notes through the registry, sequentially.
async fn seed(hub: &Hub, registry: &Registry, a: &RunArgs) -> anyhow::Result<Value> {
    let mut rng = Rng::new(a.seed);
    let mut errors: BTreeMap<String, u64> = BTreeMap::new();
    let mut calls = 0u64;
    let clock = Instant::now();
    let step = (a.tasks / 10).max(1);
    for i in 0..a.tasks {
        if i % step == 0 {
            eprintln!("bench_mixed: seeding tasks {i}/{}", a.tasks);
        }
        let who = ordinary(seeded_org(&mut rng)).caller();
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
    let step = (a.notes / 10).max(1);
    for i in 0..a.notes {
        if i % step == 0 {
            eprintln!("bench_mixed: seeding notes {i}/{}", a.notes);
        }
        let who = ordinary(seeded_org(&mut rng)).caller();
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

/// VM instructions each focused read takes on the seeded database, one call
/// at a time (the minimum of three). Deterministic for a given SQLite build
/// and dataset; it is what `crates/ua-server/tests/hot_query_work.rs` bounds
/// in CI on a small database.
async fn vm_probe(hub: &Hub, registry: &Arc<Registry>) -> anyhow::Result<Value> {
    let ops = Arc::new(AtomicU64::new(0));
    {
        let (db, ops) = (hub.db().clone(), ops.clone());
        tokio::task::spawn_blocking(move || count_reader_vm_ops(&db, ua_store::db::READERS, &ops)).await??;
    }
    let a = ordinary(DEFAULT_ORG);
    let reader = IDS[2];
    // One message from the ordinary caller to the restricted one, for the
    // stream's per-event visibility check.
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
    let ctx = OpCtx { hub: hub.clone(), registry: registry.clone(), app };
    for (name, op) in probes {
        let mut best = u64::MAX;
        for n in 0..3u64 {
            let mut rng = Rng::new(7);
            let before = ops.load(Ordering::Relaxed);
            // A refused or failed probe measures the error path, not the read.
            match run_op(&ctx, a, op, 0, n, &mut rng).await {
                Outcome::Ok => {}
                Outcome::Denied(code) => anyhow::bail!("vm probe {name}: denied ({code})"),
                Outcome::Error(code) => anyhow::bail!("vm probe {name}: error ({code})"),
            }
            best = best.min(ops.load(Ordering::Relaxed) - before);
        }
        out.insert(name.into(), json!(best));
    }
    for (name, who) in [("sse.visibility_check", reader), ("sse.visibility_check.other_org", IDS[3])] {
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

/// Put a VM-instruction counter on every pooled reader by holding all of them
/// at once (each nested `read_mut` takes another idle one). Reads after this,
/// one at a time, land on a counted reader. Writes run on the writer and are
/// not counted; overflow readers (more than `READERS` concurrent reads) are
/// not either, so only sequential probes use it.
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

// --- one load phase ---------------------------------------------------------

#[derive(Clone)]
struct OpCtx {
    hub: Hub,
    registry: Arc<Registry>,
    app: Router,
}

async fn run_op(ctx: &OpCtx, who: Identity, op: Op, client: usize, n: u64, rng: &mut Rng) -> Outcome {
    let caller = who.caller();
    let call = |name: &'static str, args: Value| {
        let (hub, registry, caller) = (ctx.hub.clone(), ctx.registry.clone(), caller.clone());
        async move { registry_outcome(&registry.call(&hub, &caller, name, args).await) }
    };
    match op {
        Op::RegTaskList => {
            let mut args = json!({ "status": "open", "limit": 20, "fields": "compact" });
            if rng.below(3) == 0 {
                args["project"] = json!(rng.pick(&PROJECTS));
            }
            call("task_list", args).await
        }
        Op::DispatchPoll => {
            call(
                "task_list",
                json!({ "lane": "dispatch-ready", "status": "open", "limit": 5, "fields": "compact" }),
            )
            .await
        }
        Op::RegMemorySearch => call("memory_search", json!({ "query": rng.words(2), "limit": 10 })).await,
        Op::RegTaskAdd | Op::RegTaskAddRestricted => {
            let args = json!({
                "title": format!("{} run task c{client} n{n}", rng.words(3)),
                "notes": rng.words(16),
                "priority": rng.pick(&PRIORITIES),
                "project": rng.pick(&PROJECTS),
                "lane": if rng.below(5) == 0 { "dispatch-ready" } else { "default" },
            });
            call("task_add", args).await
        }
        Op::RegMemorySave | Op::RegMemorySaveRestricted => {
            let args = json!({
                "title": format!("{} run note c{client} n{n}", rng.words(2)),
                "content": format!("{} (run c{client} n{n})", rng.words(30)),
                "tags": [rng.pick(&TAGS)],
                "visibility": "org",
            });
            call("memory_save", args).await
        }
        Op::HttpToolTaskList => {
            let body = json!({ "status": "open", "limit": 20, "fields": "compact" });
            http(&ctx.app, Method::POST, "/api/tools/task_list", who, Some(body)).await
        }
        Op::HttpApiTasks => http(&ctx.app, Method::GET, "/api/tasks", who, None).await,
        Op::HttpApiBoard => http(&ctx.app, Method::GET, "/api/board", who, None).await,
        Op::HttpTaskCreate => {
            let body = json!({
                "title": format!("{} http task c{client} n{n}", rng.words(3)),
                "priority": rng.pick(&PRIORITIES),
                "project": rng.pick(&PROJECTS),
            });
            http(&ctx.app, Method::POST, "/api/tasks", who, Some(body)).await
        }
        Op::HttpMessageSend => {
            let body = json!({
                "act": "inform",
                "to_agent": who.peer().label,
                "body": format!("{} (c{client} n{n})", rng.words(12)),
            });
            http(&ctx.app, Method::POST, "/api/tools/message_send", who, Some(body)).await
        }
    }
}

/// One HTTP request as `who`: its bearer token and its client session key
/// (`X-UA-Session`, the key [`Identity::caller`] uses), so a profile bound to
/// that session governs the request as it does an MCP client's.
fn request(method: Method, path: &str, who: Identity, body: Option<Value>) -> Request<Body> {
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

async fn http(app: &Router, method: Method, path: &str, who: Identity, body: Option<Value>) -> Outcome {
    let resp = match app.clone().oneshot(request(method, path, who, body)).await {
        Ok(r) => r,
        Err(e) => match e {},
    };
    let status = resp.status();
    let bytes = match resp.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => return Outcome::Error("body_read_failed".into()),
    };
    if status.is_success() && status != StatusCode::ACCEPTED {
        return Outcome::Ok;
    }
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let code = v["reason_code"]
        .as_str()
        .or_else(|| v["error"].as_str())
        .map(str::to_string)
        .unwrap_or_else(|| status.as_u16().to_string());
    if status == StatusCode::FORBIDDEN {
        Outcome::Denied(code)
    } else {
        Outcome::Error(format!("{status}:{code}"))
    }
}

#[derive(Default)]
struct StreamRec {
    events: u64,
    visibility_checked: u64,
    delays_ms: Vec<u32>,
    gaps: u64,
    revoked: u64,
    open_ms: f64,
    open_error: Option<String>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// One long-lived subscriber: delivery delay is the receive time minus the
/// event's ULID timestamp (minted inside the write transaction), so it covers
/// commit, broadcast, the per-event visibility check and the response body.
async fn subscriber(app: Router, who: Identity, measure_from_ms: u64, stop: CancellationToken) -> StreamRec {
    let mut rec = StreamRec::default();
    let opened = Instant::now();
    let resp = match app.oneshot(request(Method::GET, "/api/events/stream", who, None)).await {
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
        let Some(Ok(frame)) = frame else { break };
        let Ok(data) = frame.into_data() else { continue };
        buf.push_str(&String::from_utf8_lossy(&data));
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
                    let received = now_ms();
                    let v: Value = serde_json::from_str(data_line).unwrap_or(Value::Null);
                    let minted = v["ulid"]
                        .as_str()
                        .and_then(|u| ulid::Ulid::from_string(u).ok())
                        .map(|u| u.timestamp_ms());
                    if let Some(minted) = minted
                        && minted >= measure_from_ms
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
    rec
}

#[cfg(unix)]
fn rusage() -> Option<(f64, f64, i64)> {
    // SAFETY: getrusage only writes the struct it is given.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } != 0 {
        return None;
    }
    let secs = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    // `ru_maxrss` is KiB on Linux and bytes on macOS; report KiB on both.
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

/// Reset the process's peak RSS so the phase's own peak can be read back
/// (Linux only: `/proc/self/clear_refs` value 5 resets `VmHWM`).
fn reset_peak_rss() -> bool {
    std::fs::write("/proc/self/clear_refs", "5").is_ok()
}

fn proc_status_kb(field: &str) -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines().find_map(|l| l.strip_prefix(field)?.trim().strip_suffix("kB")?.trim().parse().ok())
}

async fn phase(
    hub: Hub,
    registry: Arc<Registry>,
    a: &RunArgs,
    clients: usize,
    sse: usize,
    db_path: &Path,
) -> anyhow::Result<Value> {
    let ct = CancellationToken::new();
    let state = AppState::new(hub.clone(), registry.clone());
    let app = ua_server::router(state, ct.clone());
    let ctx = OpCtx { hub: hub.clone(), registry, app: app.clone() };

    let wal = wal_path(db_path);
    let (db_before, wal_before) = (file_len(db_path), file_len(&wal));
    let seq_before: i64 = hub
        .db()
        .read(|c| Ok(c.query_row("SELECT COALESCE(MAX(seq), 0) FROM event_log", [], |r| r.get(0))?))?;

    let stop = CancellationToken::new();
    // Streams stop after the clients, once in-flight deliveries have landed.
    let streams_stop = CancellationToken::new();
    let wal_peak = Arc::new(AtomicU64::new(wal_before));
    let sampler = {
        let (wal, peak, stop) = (wal.clone(), wal_peak.clone(), stop.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(50));
            while !stop.is_cancelled() {
                tick.tick().await;
                peak.fetch_max(file_len(&wal), Ordering::Relaxed);
            }
        })
    };

    let warmup = Duration::from_secs(a.warmup_s);
    let measure = Duration::from_secs(a.duration_s);
    let t0 = Instant::now();
    let measure_from = t0 + warmup;
    let measure_from_ms = now_ms() + warmup.as_millis() as u64;

    let subs: Vec<_> = (0..sse)
        .map(|j| {
            tokio::spawn(subscriber(
                app.clone(),
                subscriber_identity(j),
                measure_from_ms,
                streams_stop.clone(),
            ))
        })
        .collect();

    let workers: Vec<_> = (0..clients)
        .map(|i| {
            let (ctx, stop, seed) = (ctx.clone(), stop.clone(), a.seed);
            tokio::spawn(async move {
                let who = client_identity(i);
                let mix: &[(Op, u32)] = if who.restricted { &RESTRICTED_MIX } else { &ORDINARY_MIX };
                let mut rng = Rng::new(seed ^ ((i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)));
                let mut rec = Recorder::default();
                let mut n = 0u64;
                while !stop.is_cancelled() {
                    let op = pick_op(mix, &mut rng);
                    let start = Instant::now();
                    let outcome = run_op(&ctx, who, op, i, n, &mut rng).await;
                    if start >= measure_from {
                        rec.record(op, start.elapsed(), outcome);
                    }
                    n += 1;
                }
                rec
            })
        })
        .collect();

    tokio::time::sleep(warmup).await;
    let measure_started_at = ua_core::time::now();
    let peak_reset = reset_peak_rss();
    let ru_before = rusage();
    let wall = Instant::now();
    tokio::time::sleep(measure).await;
    stop.cancel();
    let mut rec = Recorder::default();
    for w in workers {
        rec.merge(w.await?);
    }
    let wall_s = wall.elapsed().as_secs_f64();
    let ru_after = rusage();
    let peak_kb = if peak_reset { proc_status_kb("VmHWM:") } else { None };
    // Let in-flight stream deliveries land, then close the streams.
    tokio::time::sleep(Duration::from_millis(500)).await;
    streams_stop.cancel();
    ct.cancel();
    let mut streams = Vec::new();
    for s in subs {
        streams.push(s.await?);
    }
    let _ = sampler.await;

    let (db_after, wal_after) = (file_len(db_path), file_len(&wal));
    let (events_appended, handler) = hub.db().read(|c| {
        let n: i64 =
            c.query_row("SELECT COUNT(*) FROM event_log WHERE seq > ?1", [seq_before], |r| r.get(0))?;
        let mut stmt = c.prepare("SELECT tool, duration_ms FROM tool_calls WHERE started_at >= ?1")?;
        let mut by_tool: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for row in
            stmt.query_map([&measure_started_at], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        {
            let (tool, d) = row?;
            by_tool.entry(tool).or_default().push(d.clamp(0, i64::from(u32::MAX)) as u32);
        }
        Ok((n, by_tool))
    })?;

    // Per op class.
    let mut ops = Map::new();
    let mut all: Vec<u32> = Vec::new();
    let (mut total_ok, mut total_denied, mut total_err) = (0u64, 0u64, 0u64);
    let mut by_class: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    for (name, (op, mut r)) in rec.ops {
        r.lat_us.sort_unstable();
        all.extend_from_slice(&r.lat_us);
        by_class.entry(op.class()).or_default().extend_from_slice(&r.lat_us);
        total_ok += r.ok;
        total_denied += r.denied;
        total_err += r.errors;
        let mut o = latency_json(&r.lat_us);
        o["class"] = json!(op.class());
        o["calls"] = json!(r.lat_us.len());
        o["calls_per_s"] = json!(round3(r.lat_us.len() as f64 / wall_s));
        o["ok"] = json!(r.ok);
        o["denied"] = json!(r.denied);
        o["errors"] = json!(r.errors);
        o["codes"] = json!(r.codes);
        ops.insert(name.into(), o);
    }
    all.sort_unstable();
    let mut classes = Map::new();
    for (class, mut v) in by_class {
        v.sort_unstable();
        let mut o = latency_json(&v);
        o["calls"] = json!(v.len());
        classes.insert(class.into(), o);
    }
    let mut totals = latency_json(&all);
    totals["calls"] = json!(all.len());
    totals["calls_per_s"] = json!(round3(all.len() as f64 / wall_s));
    totals["ok"] = json!(total_ok);
    totals["denied"] = json!(total_denied);
    totals["errors"] = json!(total_err);

    let mut handler_ms = Map::new();
    for (tool, mut v) in handler {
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

    let mut delays: Vec<u32> = streams.iter().flat_map(|s| s.delays_ms.iter().copied()).collect();
    delays.sort_unstable();
    let mut opens: Vec<f64> = streams.iter().filter(|s| s.open_error.is_none()).map(|s| s.open_ms).collect();
    opens.sort_by(f64::total_cmp);
    let open_errors: Vec<&str> = streams.iter().filter_map(|s| s.open_error.as_deref()).collect();
    let sse_json = json!({
        "subscribers": sse,
        "open_errors": open_errors,
        "open_p50_ms": round3(pct(&opens, 50.0)),
        "open_max_ms": round3(opens.last().copied().unwrap_or(0.0)),
        "events_delivered": streams.iter().map(|s| s.events).sum::<u64>(),
        "visibility_checked_delivered": streams.iter().map(|s| s.visibility_checked).sum::<u64>(),
        "gaps": streams.iter().map(|s| s.gaps).sum::<u64>(),
        "revoked": streams.iter().map(|s| s.revoked).sum::<u64>(),
        "delay_p50_ms": pct(&delays, 50.0),
        "delay_p95_ms": pct(&delays, 95.0),
        "delay_p99_ms": pct(&delays, 99.0),
        "delay_max_ms": delays.last().copied().unwrap_or(0),
    });

    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
    let cpu = match (ru_before, ru_after) {
        (Some(b), Some(e)) => {
            let (user, sys) = (e.0 - b.0, e.1 - b.1);
            json!({
                "user_s": round3(user),
                "sys_s": round3(sys),
                "cores_busy": round3((user + sys) / wall_s),
                "utilization": round3((user + sys) / wall_s / cpus),
            })
        }
        _ => Value::Null,
    };
    let rss = match peak_kb {
        Some(kb) => json!({ "peak_kb": kb, "method": "VmHWM after reset at measure start (Linux)" }),
        None => json!({
            "peak_kb": ru_after.map(|r| r.2),
            "method": "getrusage ru_maxrss: process lifetime peak, in KiB",
        }),
    };

    Ok(json!({
        "clients": clients,
        "restricted_clients": (0..clients).filter(|&i| client_identity(i).restricted).count(),
        "sse_subscribers": sse,
        "warmup_s": a.warmup_s,
        "duration_s": round3(wall_s),
        "totals": totals,
        "classes": classes,
        "ops": ops,
        "handler_ms": handler_ms,
        "sse": sse_json,
        "cpu": cpu,
        "rss": rss,
        "wal": {
            "before_bytes": wal_before,
            "after_bytes": wal_after,
            "peak_bytes": wal_peak.load(Ordering::Relaxed),
            "growth_bytes": wal_after as i64 - wal_before as i64,
        },
        "db": { "before_bytes": db_before, "after_bytes": db_after },
        "ledger_events_appended": events_appended,
    }))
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

fn git(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git").args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn first_line_value(path: &str, key: &str) -> Option<String> {
    let s = std::fs::read_to_string(path).ok()?;
    s.lines().find(|l| l.starts_with(key)).and_then(|l| l.split(':').nth(1)).map(|v| v.trim().to_string())
}

/// Build and host facts. Nothing that names the machine or a person: no
/// host name, user, or path.
fn meta(a: &RunArgs) -> Value {
    let revision = a.revision.clone().or_else(|| git(&["rev-parse", "HEAD"]));
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).map(|s| !s.is_empty());
    json!({
        "revision": revision,
        "worktree_dirty": dirty,
        "package_version": env!("CARGO_PKG_VERSION"),
        "build_profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "features": features(),
        "sqlite_version": rusqlite::version(),
        "host": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "cpu_count": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
            "cpu_model": first_line_value("/proc/cpuinfo", "model name"),
            "mem_total_kb": first_line_value("/proc/meminfo", "MemTotal")
                .and_then(|v| v.trim_end_matches("kB").trim().parse::<u64>().ok()),
            "kernel": std::fs::read_to_string("/proc/sys/kernel/osrelease").ok().map(|s| s.trim().to_string()),
        },
    })
}

fn workload_json(a: &RunArgs) -> Value {
    let mix = |m: &[(Op, u32)]| -> Value {
        m.iter().map(|(op, w)| (op.name().to_string(), json!(w))).collect::<Map<_, _>>().into()
    };
    json!({
        "tasks": a.tasks,
        "notes": a.notes,
        "seed": format!("{:#x}", a.seed),
        "clients": a.clients,
        "sse_subscribers": match a.sse {
            Some(n) => json!(n),
            None => json!("same as clients"),
        },
        "duration_s": a.duration_s,
        "warmup_s": a.warmup_s,
        "organizations": [DEFAULT_ORG, ORG_B],
        "default_org_share_pct": DEFAULT_ORG_SHARE,
        "seeded_task_status_pct": { "done": 70, "blocked": 5, "open": 25 },
        "seeded_dispatch_ready_lane_pct": 20,
        "identities": IDS.iter().map(|i| json!({
            "label": i.label,
            "org": i.org,
            "profile": i.profile().as_str(),
            "restricted": i.restricted,
            "token": if i.org == DEFAULT_ORG { "static" } else { "managed" },
        })).collect::<Vec<_>>(),
        "client_identity_rule": "organizations alternate by client index; every fourth pair is restricted",
        "subscriber_identity_rule": "round robin over the four identities",
        "ordinary_mix": mix(&ORDINARY_MIX),
        "restricted_mix": mix(&RESTRICTED_MIX),
        "policy_yaml": policy_yaml(),
        "transport": "in-process tower oneshot through ua_server::router (no socket)",
    })
}

fn not_captured() -> Value {
    json!({
        "admission_wait": "Not captured: ua-store gives no hook to time the wait for a reader or the writer \
            separately from the work (crates/ua-store/src/db.rs). handler_ms (tool_calls.duration_ms, whole \
            milliseconds) is the handler's time, including its own database waits; client latency minus it is the \
            registry's pre-handler gates and the call record. Separating them needs instrumentation in ua-store, \
            which is the first candidate change of the proposal.",
        "transaction_time": "Not captured, for the same reason.",
        "writer_vm_work": "Not captured: the writer's progress handler is the store's deadline guard and is \
            reinstalled after every exclusive use; vm_probe counts reader work only.",
        "socket_transport": "Excluded: HTTP and streams run in process through the router; hyper's socket \
            layer is not measured.",
        "embeddings": "Not exercised: the default build has no embedder, so memory search is lexical.",
    })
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

fn summary_markdown(r: &Value) -> String {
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
    s.push_str(&format!(
        "Seed: {} registry calls in {} s + {} s, errors {}\n\n",
        num(&r["seed"]["registry_calls"]),
        num(&r["seed"]["tasks_seconds"]),
        num(&r["seed"]["notes_seconds"]),
        r["seed"]["errors"],
    ));
    s.push_str(
        "| clients | streams | calls/s | p50 ms | p95 ms | p99 ms | denied | errors | cores busy | peak RSS MiB | WAL growth MiB | stream delay p95 ms |\n\
         |---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n",
    );
    for p in r["phases"].as_array().into_iter().flatten() {
        let t = &p["totals"];
        let peak = p["rss"]["peak_kb"].as_f64().map(|kb| json!(kb * 1024.0)).unwrap_or(Value::Null);
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            num(&p["clients"]),
            num(&p["sse_subscribers"]),
            num(&t["calls_per_s"]),
            num(&t["p50_ms"]),
            num(&t["p95_ms"]),
            num(&t["p99_ms"]),
            num(&t["denied"]),
            num(&t["errors"]),
            num(&p["cpu"]["cores_busy"]),
            mib(&peak),
            mib(&p["wal"]["growth_bytes"]),
            num(&p["sse"]["delay_p95_ms"]),
        ));
    }
    for p in r["phases"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "\n<details><summary>{} client(s): per operation</summary>\n\n\
             | operation | class | calls | calls/s | p50 ms | p95 ms | p99 ms | denied | errors |\n\
             |---|---|---:|---:|---:|---:|---:|---:|---:|\n",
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
    s.push_str(&format!("\nVM probe (reader VM instructions): `{}`\n\n", r["vm_probe"]));
    s
}

fn delta(b: &Value, c: &Value) -> String {
    match (b.as_f64(), c.as_f64()) {
        (Some(b), Some(c)) if b != 0.0 => format!("{:+.1}%", (c - b) / b * 100.0),
        _ => "-".into(),
    }
}

fn compare_markdown(base: &Value, cand: &Value) -> String {
    let mut s = format!(
        "### Baseline `{}` vs candidate `{}` ({} tasks, {} notes)\n\n",
        base["meta"]["revision"].as_str().unwrap_or("?"),
        cand["meta"]["revision"].as_str().unwrap_or("?"),
        num(&cand["workload"]["tasks"]),
        num(&cand["workload"]["notes"]),
    );
    let differs = |section: &str, key: &str| base[section][key] != cand[section][key];
    if differs("workload", "seed")
        || differs("workload", "tasks")
        || differs("workload", "notes")
        || differs("workload", "duration_s")
        || differs("workload", "warmup_s")
        || differs("meta", "build_profile")
        || differs("meta", "host")
    {
        s.push_str(
            "**Not comparable:** the seed, size, duration, warmup, build profile or host differs.\n\n",
        );
    }
    s.push_str(
        "| clients | operation | base p95 ms | cand p95 ms | delta | base calls/s | cand calls/s | delta |\n\
         |---:|---|---:|---:|---:|---:|---:|---:|\n",
    );
    let phases = |r: &Value| -> BTreeMap<i64, Value> {
        r["phases"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| (p["clients"].as_i64().unwrap_or(0), p.clone()))
            .collect()
    };
    let (bp, cp) = (phases(base), phases(cand));
    for (clients, c) in &cp {
        let Some(b) = bp.get(clients) else { continue };
        let rows = std::iter::once(("(all)".to_string(), &b["totals"], &c["totals"])).chain(
            c["ops"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(name, co)| b["ops"].get(name).map(|bo| (name.clone(), bo, co))),
        );
        for (name, bo, co) in rows {
            s.push_str(&format!(
                "| {clients} | {name} | {} | {} | {} | {} | {} | {} |\n",
                num(&bo["p95_ms"]),
                num(&co["p95_ms"]),
                delta(&bo["p95_ms"], &co["p95_ms"]),
                num(&bo["calls_per_s"]),
                num(&co["calls_per_s"]),
                delta(&bo["calls_per_s"], &co["calls_per_s"]),
            ));
        }
        s.push_str(&format!(
            "| {clients} | stream delay p95 ms | {} | {} | {} | | | |\n",
            num(&b["sse"]["delay_p95_ms"]),
            num(&c["sse"]["delay_p95_ms"]),
            delta(&b["sse"]["delay_p95_ms"], &c["sse"]["delay_p95_ms"]),
        ));
        s.push_str(&format!(
            "| {clients} | peak RSS KiB | {} | {} | {} | | | |\n",
            num(&b["rss"]["peak_kb"]),
            num(&c["rss"]["peak_kb"]),
            delta(&b["rss"]["peak_kb"], &c["rss"]["peak_kb"]),
        ));
    }
    s.push('\n');
    s
}
