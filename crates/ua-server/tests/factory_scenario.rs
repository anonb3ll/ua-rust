//! The software factory acceptance scenario (`docs/software-factory.md`) as
//! runnable evidence, scored against a checked-in scorecard.
//!
//! One disposable in-process hub, one disposable git repository, and the
//! entry points agents and operators use: registered tools through the
//! governed `Registry::call` with `Caller` identities (the human built by
//! the hub's bearer-token identity check, the agents built directly), and
//! the HTTP event stream, opened with the outsider's bearer token, for the
//! stream check. The forge is a scripted CI verifier behind the hub's
//! verifier interface. Each sentence of the scenario's five
//! steps becomes one or more named checks, and every check ends in exactly
//! one status:
//!
//! - `pass`: the test drove the behaviour through an entry point and
//!   verified the effect in the hub's own records (ledger events, rows,
//!   responses) or in the disposable repository;
//! - `fail`: the product has the capability and got it wrong (the reason
//!   says how);
//! - `not-built`: the capability does not exist yet (the reason names what
//!   is missing).
//!
//! The expected scorecard is `tests/fixtures/factory_scenario.txt`. The test
//! fails when the actual scorecard differs from it in any line, a regression
//! or an improvement, and says which line to change. See
//! `docs/software-factory-status.md`.
//!
//! Run it with the scorecard printed:
//! `cargo test -p ua-server --test factory_scenario -- --nocapture`.

mod common;
#[path = "factory_scenario/interrupt.rs"]
mod interrupt;
#[path = "factory_scenario/principals.rs"]
mod principals;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Response, StatusCode};
use common::{TestHub, get};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use rusqlite::OptionalExtension;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use ua_core::{ActorKind, Caller, Config, Profile, UaError, identity::Transport};
use ua_server::AppState;
use ua_server::auth::{caller_for, resolve_bearer_blocking};
use ua_store::evidence::{Checkpoint, CheckpointClass, TrustAnchor, checkpoint_attach, checkpoint_write};
use ua_store::evidence_bundle::{
    ATTESTATION_DSSE_FILE, BundleCheckpointFile, BundleExportFormat, BundleLedgerEvent, BundleManifest,
    BundleVerifyTrust, CLASS_UNLISTED_PAYLOAD, ClaimStatus, DSSE_PAYLOAD_TYPE_IN_TOTO, EvidenceRow,
    ExportBundleOptions, MAX_BUNDLE_FILE_BYTES, MAX_BUNDLE_TOTAL_BYTES, TraceResult,
    build_v4_attestation_statement, default_predicate_type_for_format, export_bundle, is_jcs_bundle_format,
    serialize_bundle_json, sha256_hex as bundle_sha256_hex, sign_dsse_ed25519, snapshot_checkpoint,
    to_canonical_bytes, to_jcs_bytes, verify_bundle_dir, verify_bundle_dir_with_options,
};
use ua_tools::ci::{CiOutcome, CiRun, CiVerifier, Verdict, VerifyFuture};
use ua_tools::families::dispatch::reap_expired_leases;
use ua_tools::{Hub, builtin_registry};

// --- the scorecard ---------------------------------------------------------------------

const FIXTURE: &str = "tests/fixtures/factory_scenario.txt";

const STEPS: [&str; 5] = [
    "Plan and delegate",
    "Resume and review",
    "Approve and release",
    "Check isolation",
    "Verify independently",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Pass,
    Fail,
    NotBuilt,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::NotBuilt => "not-built",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "pass" => Some(Status::Pass),
            "fail" => Some(Status::Fail),
            "not-built" => Some(Status::NotBuilt),
            _ => None,
        }
    }
}

/// How one check ended: what was verified, or what went wrong or is missing.
enum Outcome {
    Pass(String),
    Fail(String),
    NotBuilt(String),
}

/// `Ok(how it was verified)` is a pass; `Err(what went wrong)` is a fail.
type Verified = Result<String, String>;

fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), String> {
    if cond { Ok(()) } else { Err(msg.into()) }
}

struct Row {
    step: u8,
    id: &'static str,
    status: Status,
    note: String,
}

#[derive(Default)]
struct Card {
    rows: Vec<Row>,
}

impl Card {
    fn record(&mut self, step: u8, id: &'static str, outcome: Outcome) {
        assert!(!self.rows.iter().any(|r| r.id == id), "check {id} recorded twice");
        let (status, note) = match outcome {
            Outcome::Pass(n) => (Status::Pass, n),
            Outcome::Fail(n) => (Status::Fail, n),
            Outcome::NotBuilt(n) => (Status::NotBuilt, n),
        };
        self.rows.push(Row { step, id, status, note });
    }

    /// A check the test exercises: pass when verified, fail otherwise.
    fn check(&mut self, step: u8, id: &'static str, verified: Verified) {
        let outcome = match verified {
            Ok(how) => Outcome::Pass(how),
            Err(why) => Outcome::Fail(why),
        };
        self.record(step, id, outcome);
    }

    /// A check the product has nothing to exercise for yet.
    fn not_built(&mut self, step: u8, id: &'static str, why: &str) {
        self.record(step, id, Outcome::NotBuilt(why.to_string()));
    }

    fn render(&self) -> String {
        let mut out = String::from("\nSoftware factory scenario scorecard\n");
        for (i, name) in STEPS.iter().enumerate() {
            let step = (i + 1) as u8;
            out.push_str(&format!("\n{step}. {name}\n"));
            for r in self.rows.iter().filter(|r| r.step == step) {
                out.push_str(&format!("  {:<10} {}\n", r.status.as_str(), r.id));
                out.push_str(&format!("             {}\n", r.note));
            }
        }
        let count = |s: Status| self.rows.iter().filter(|r| r.status == s).count();
        out.push_str(&format!(
            "\n{} checks: {} pass, {} fail, {} not-built\n",
            self.rows.len(),
            count(Status::Pass),
            count(Status::Fail),
            count(Status::NotBuilt)
        ));
        out
    }

    /// Every difference from the fixture, with the line to change.
    fn ratchet(&self, fixture: &str) -> Vec<String> {
        let mut expected: BTreeMap<String, (u8, Status)> = BTreeMap::new();
        let mut problems = Vec::new();
        for (n, line) in fixture.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            let parsed = match parts.as_slice() {
                [step, id, status] => {
                    step.parse::<u8>().ok().zip(Status::parse(status)).map(|(s, st)| (id, s, st))
                }
                _ => None,
            };
            let Some((id, step, status)) = parsed else {
                problems.push(format!("{FIXTURE}:{}: cannot read `{line}`", n + 1));
                continue;
            };
            if expected.insert(id.to_string(), (step, status)).is_some() {
                problems.push(format!("{FIXTURE}:{}: check {id} is listed twice", n + 1));
            }
        }
        for r in &self.rows {
            let line = format!("{} {} {}", r.step, r.id, r.status.as_str());
            match expected.remove(r.id) {
                None => problems.push(format!("new check {}: add the line `{line}` to {FIXTURE}", r.id)),
                Some((step, status)) if step == r.step && status == r.status => {}
                Some((step, status)) => {
                    let old = format!("{step} {} {}", r.id, status.as_str());
                    problems.push(if status == Status::Pass {
                        format!(
                            "REGRESSION: {} is `{old}` in {FIXTURE} but is now {} ({}); fix the product. A line \
                             moves away from pass only to correct an overstated check, in a change whose message \
                             says it corrects the scorecard, never to accommodate a product regression",
                            r.id,
                            r.status.as_str(),
                            r.note
                        )
                    } else if r.status == Status::Pass {
                        format!(
                            "improvement: {} passes now; change `{old}` to `{line}` in {FIXTURE} in the same change ({})",
                            r.id, r.note
                        )
                    } else {
                        format!("{} changed status: change `{old}` to `{line}` in {FIXTURE} ({})", r.id, r.note)
                    });
                }
            }
        }
        for (id, (step, status)) in expected {
            problems.push(format!(
                "check {id} is in {FIXTURE} (`{step} {id} {}`) but the test no longer records it",
                status.as_str()
            ));
        }
        problems
    }
}

/// The organization the scenario runs as. One constant so the two-organization
/// run (#2792) can point the same scenario body at A and at B instead of
/// forking it. Single-org behaviour is unchanged while this is the default org.
const SCENARIO_ORG: &str = ua_core::DEFAULT_ORG;

// --- the second organization (#2792) -----------------------------------------------------

/// The organization the isolation checks below run beside the default one.
///
/// Its row is a fixture rather than a product path: `org_create` is refused
/// `enrollment_closed` outside an identity-migration rehearsal until #2800, so
/// this provisions B the way an enrolled tenant will exist. What the checks
/// prove is isolation — that A and B cannot see each other — not enrolment.
const OTHER_ORG: &str = "org-b";

/// An id neither organization has, to compare a foreign answer against.
const ABSENT_ID: &str = "abcdef012345";

/// A name no organization holds: the unprovisioned tenant the refusal test
/// measures against, distinct from `OTHER_ORG` which the checks provision.
const UNPROVISIONED_ORG: &str = "org-unprovisioned";

/// Text B owns that must never appear in anything A reads.
const B_NOTE_TITLE: &str = "Wombat rotation plan";
const B_NOTE_BODY: &str = "Rotate the wombat signing key before the quarter ends.";
const B_TASK_TITLE: &str = "Wombat rotation task";
const B_MAIL_BODY: &str = "The wombat rotation is scheduled for Thursday.";
const B_STREAM_TITLE: &str = "Wombat stream sentinel";

/// How A's answer about B's row is compared with its answer about a row that
/// does not exist. The ids are normalized out, so the property is that the
/// answer is the same *shape*: the same code and the same message naming the
/// id it was asked about.
fn same_as_absent(
    got: &Result<Value, UaError>,
    absent: &Result<Value, UaError>,
    id: &str,
) -> Result<(), String> {
    match (got, absent) {
        (Err(e), Err(m)) => {
            ensure(e.code() == m.code(), format!("codes differ: {} / {}", e.code(), m.code()))?;
            ensure(
                e.to_string().replace(id, "ID") == m.to_string().replace(ABSENT_ID, "ID"),
                format!("messages differ: {e} / {m}"),
            )?;
            Ok(())
        }
        (Ok(g), Ok(m)) => ensure(g == m, format!("answers differ: {g} / {m}")),
        other => Err(format!("one answered and the other did not: {other:?}")),
    }
}

const B_OWNER: &str = "b-owner";
const B_OWNER_ID: &str = "0190a5b2-0000-7000-8000-00000000b001";
const A_AUDITOR_ID: &str = "0190a5b2-0000-7000-8000-00000000a002";
const B_AUDITOR_ID: &str = "0190a5b2-0000-7000-8000-00000000b002";
const B_OUTSIDER_TOKEN: &str = "builder-3-org-b-scenario-token-0003";

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn provision_other_org(hub: &Hub, scenario_org: &str) {
    let at = "2026-01-01T00:00:00+00:00";
    let b_tok_hash = sha256_hex(B_OUTSIDER_TOKEN);
    let register_b_outsider = scenario_org != ua_core::DEFAULT_ORG;
    hub.db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, allowed_profiles, created_at) \
                 VALUES ('org', ?1, ?1, 'Org B', ?2, ?3)",
                rusqlite::params![
                    OTHER_ORG,
                    r#"["developer","lead","reviewer","coordinator"]"#,
                    at,
                ],
            )?;
            tx.execute("INSERT INTO users (id, created_at) VALUES (?1, ?2)", rusqlite::params![B_OWNER_ID, at])?;
            tx.execute(
                "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                 VALUES (?1, ?2, ?3, 'org_owner', 'operator', ?4)",
                rusqlite::params![OTHER_ORG, B_OWNER_ID, B_OWNER, at],
            )?;
            // Provision a verified `OrgRole::Auditor` person in both orgs (#3155).
            for (org_id, uid) in [(ua_core::DEFAULT_ORG, A_AUDITOR_ID), (OTHER_ORG, B_AUDITOR_ID)] {
                tx.execute("INSERT INTO users (id, created_at) VALUES (?1, ?2)", rusqlite::params![uid, at])?;
                tx.execute(
                    "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
                     VALUES (?1, ?2, 'auditor-1', 'auditor', 'operator', ?3)",
                    rusqlite::params![org_id, uid, at],
                )?;
            }
            if register_b_outsider {
                tx.execute(
                    "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, issued_by, note) \
                     VALUES (?1, 'builder-3', ?2, ?3, ?4, 'L2 scenario outsider stream token')",
                    rusqlite::params![OTHER_ORG, b_tok_hash, at, B_OWNER],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, issued_by, note) \
                     VALUES ('default', 'builder-3', ?1, ?2, 'operator', 'L2 scenario default outsider stream token')",
                    rusqlite::params![sha256_hex(OUTSIDER_TOKEN), at],
                )?;
            }
            Ok(())
        })
        .unwrap();
}

fn b_owner_caller() -> Caller {
    Caller {
        label: B_OWNER.into(),
        kind: ActorKind::Human,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some(format!("{B_OWNER}-session")),
        transport: Transport::Http,
        org_id: OTHER_ORG.into(),
        principal_kind: Some(ua_core::names::PrincipalKind::User),
        principal_id: Some(B_OWNER_ID.into()),
        oauth: None,
    }
}

// --- identities -------------------------------------------------------------------------

fn caller_in(org: &str, label: &str, kind: ActorKind, profile: Profile, transport: Transport) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile,
        enforce_profile: true,
        session_key: Some(format!("{label}-session")),
        transport,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn caller(label: &str, kind: ActorKind, profile: Profile, transport: Transport) -> Caller {
    caller_in(SCENARIO_ORG, label, kind, profile, transport)
}

const OUTSIDER_TOKEN: &str = "builder-3-scenario-token-0001";
const HUMAN_TOKEN: &str = "operator-scenario-token-0002";
const REPO: &str = "example/widgets";
const OTHER_REPO: &str = "example/other";
/// A full head no commit has.
const OTHER_HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
const MARKERS: [&str; 3] = ["hidden-marker-mailbox", "hidden-marker-handoff", "hidden-marker-note"];

const SPEC: &str = "\
### Objective
Add a changelog generator to the release script.

### Scope
- scripts/changelog.sh

### Definition of Done
- Running the generator on a tagged history writes CHANGELOG.md with one section per tag
- Running it with no tags is refused with an error naming the missing tag
- Gates: the test suite, lint, format check and a review pass

### TDD Constraints
- Stub: none

### Boundaries
- Do not change the release tag format
";

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

// --- the disposable environment -------------------------------------------------------

/// A directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("ua-factory-{name}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `git` in `dir` and nowhere else: every inherited `GIT_*` variable is
/// dropped (inside a git hook, `GIT_DIR`, `GIT_WORK_TREE` or
/// `GIT_INDEX_FILE` would point at the developer's repository), and system
/// and global config are ignored.
fn git_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(&k);
        }
    }
    cmd.current_dir(dir).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir).args(args).output().expect("git is required by the factory scenario");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_file(dir: &Path, file: &str, content: &str, message: &str) -> String {
    std::fs::write(dir.join(file), content).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", message]);
    git(dir, &["rev-parse", "HEAD"])
}

fn init_repo(dir: &Path) {
    git(dir, &["init", "-q", "-b", "main"]);
    for (k, v) in [
        ("user.name", "builder-1"),
        ("user.email", "builder-1@example.com"),
        ("commit.gpgsign", "false"),
        ("core.hooksPath", "/dev/null"),
    ] {
        git(dir, &["config", k, v]);
    }
    commit_file(dir, ".gitignore", ".worktrees/\n", "chore: initial commit");
}

/// A CI verifier that confirms every run and job it is asked about, standing
/// in for the forge behind the hub's verifier interface.
struct ScriptedCi;

impl CiVerifier for ScriptedCi {
    fn verify_run<'a>(&'a self, run: &'a CiRun) -> VerifyFuture<'a> {
        let head = run.head_sha.clone();
        Box::pin(async move {
            CiOutcome::new(Verdict::Verified, "run looked up").observed(json!({ "head_sha": head }))
        })
    }

    fn verify_job<'a>(&'a self, _run: &'a CiRun, job: &'a str) -> VerifyFuture<'a> {
        Box::pin(
            async move { CiOutcome::new(Verdict::Verified, "job looked up").observed(json!({ "job": job })) },
        )
    }
}

/// One ledger row as stored.
#[derive(Debug, Clone)]
struct Ev {
    seq: i64,
    channel: String,
    originator: Option<String>,
    payload: Value,
}

struct Scenario {
    org: String,
    other_org: String,
    human: Caller,
    outsider_token: String,
    th: TestHub,
    ws: PathBuf,
    _home: Scratch,
    _ws: Scratch,
    _org_ws: Option<Scratch>,
}

impl Scenario {
    fn new() -> Self {
        Self::for_org(SCENARIO_ORG)
    }

    /// Build a fresh hub with both organizations provisioned and point the
    /// scenario's actors at `org` (and the cross-org partner at the other one).
    fn for_org(org: &str) -> Self {
        Self::for_org_with(org, |_| {})
    }

    fn for_org_with(org: &str, tweak: impl FnOnce(&mut Config)) -> Self {
        let home = Scratch::new("home");
        let ws = Scratch::new("ws");
        init_repo(&ws.0);
        let mut cfg = Config::for_home(&home.0);
        let policy_path = home.0.join("factory-policy.yaml");
        std::fs::write(
            &policy_path,
            "rules:\n  - {name: allow_factory, type: tool, tool: \"*\", action: allow}\n",
        )
        .unwrap();
        cfg.policy_file = Some(policy_path);
        cfg.workspace = Some(ws.0.clone());
        let org_ws = if org != ua_core::DEFAULT_ORG {
            let dir = Scratch::new("ws-org");
            init_repo(&dir.0);
            cfg.org_workspaces.insert(org.into(), dir.0.clone());
            Some(dir)
        } else {
            None
        };
        cfg.public_url = Some(common::BASE.into());
        cfg.enforce_auth = true;
        cfg.human_identities = vec!["operator".into()];
        cfg.agent_tokens = Some(SecretString::from(format!("operator:{HUMAN_TOKEN}")));
        // A profile is a tool list, not authority: the human's authority
        // comes from its identity. The coordinator list has every tool.
        cfg.profiles.insert("operator".into(), "coordinator".into());
        tweak(&mut cfg);
        // The forge is replaced by a scripted CI verifier, as the continuity
        // tests do; every other part of the hub is the real one.
        let hub = Hub::in_memory(cfg).unwrap().with_ci_verifier(Arc::new(ScriptedCi));
        // `ua serve` runs the hub-owner bootstrap before serving (slice M2);
        // a human bearer token acts as one only once it has (slice M2b).
        ua_tools::people::bootstrap(&hub).unwrap();
        // The second organization (#2792) the isolation checks run beside this
        // one. Provisioning only; the checks are what make the isolation claim.
        provision_other_org(&hub, org);
        let state = AppState::new(hub, Arc::new(builtin_registry()));
        let app = ua_server::router(state.clone(), CancellationToken::new());
        let th = TestHub { state, app };
        let other_org = if org == ua_core::DEFAULT_ORG { OTHER_ORG } else { ua_core::DEFAULT_ORG };
        let (human, outsider_token) = if org == ua_core::DEFAULT_ORG {
            let id = resolve_bearer_blocking(&th.state, HUMAN_TOKEN, "/api/tools/call")
                .expect("the human's token resolves");
            assert_eq!(id.kind, ActorKind::Human, "the operator token resolves to a human");
            let human = caller_for(&th.state, &id, Some("operator-session".into()), Transport::Http);
            (human, OUTSIDER_TOKEN.to_string())
        } else {
            (b_owner_caller(), B_OUTSIDER_TOKEN.to_string())
        };
        Self {
            org: org.into(),
            other_org: other_org.into(),
            human,
            outsider_token,
            th,
            ws: org_ws.as_ref().map_or_else(|| ws.0.clone(), |d| d.0.clone()),
            _home: home,
            _ws: ws,
            _org_ws: org_ws,
        }
    }

    fn caller(&self, label: &str, kind: ActorKind, profile: Profile, transport: Transport) -> Caller {
        caller_in(&self.org, label, kind, profile, transport)
    }

    fn other_caller(&self, label: &str, kind: ActorKind, profile: Profile, transport: Transport) -> Caller {
        caller_in(&self.other_org, label, kind, profile, transport)
    }

    fn lead(&self) -> Caller {
        self.caller("lead-1", ActorKind::Agent, Profile::Coordinator, Transport::Mcp)
    }

    fn builder(&self) -> Caller {
        self.caller("builder-1", ActorKind::Agent, Profile::Developer, Transport::Mcp)
    }

    fn reviewer(&self) -> Caller {
        self.caller("builder-2", ActorKind::Agent, Profile::Developer, Transport::Http)
    }

    fn worker(&self) -> Caller {
        self.caller("worker-1", ActorKind::Agent, Profile::Developer, Transport::Mcp)
    }

    fn outsider(&self) -> Caller {
        self.caller("builder-3", ActorKind::Agent, Profile::Developer, Transport::Mcp)
    }

    fn auditor(&self) -> Caller {
        let uid = if self.org == ua_core::DEFAULT_ORG { A_AUDITOR_ID } else { B_AUDITOR_ID };
        Caller {
            label: "auditor-1".into(),
            kind: ActorKind::Person,
            profile: Profile::Reviewer,
            enforce_profile: true,
            session_key: Some("auditor-1-session".into()),
            transport: Transport::Http,
            org_id: self.org.clone(),
            principal_kind: Some(ua_core::names::PrincipalKind::User),
            principal_id: Some(uid.into()),
            oauth: None,
        }
    }

    /// A non-auditor `Coordinator`-profile agent control: profile alone never
    /// confers org auditor authority (`#3155`).
    fn coordinator_agent(&self) -> Caller {
        self.caller("coord-agent-1", ActorKind::Agent, Profile::Coordinator, Transport::Mcp)
    }

    fn human(&self) -> Caller {
        self.human.clone()
    }

    fn unverified(&self) -> Caller {
        Caller { org_id: self.org.clone(), ..Caller::local(&self.human.label, Transport::Mcp) }
    }

    fn hub(&self) -> &Hub {
        &self.th.state.hub
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.th.state.registry.call(self.hub(), who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, String> {
        self.call(who, tool, args.clone()).await.map_err(|e| format!("{tool}({args}) as {}: {e}", who.label))
    }

    async fn act(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn act_ok(&self, who: &Caller, action: &str, params: Value) -> Result<Value, String> {
        self.act(who, action, params.clone())
            .await
            .map_err(|e| format!("{action}({params}) as {}: {e}", who.label))
    }

    /// A setup call the scenario cannot continue without.
    async fn must(&self, who: &Caller, tool: &str, args: Value) -> Value {
        self.ok(who, tool, args).await.unwrap_or_else(|e| panic!("scenario setup failed: {e}"))
    }

    async fn must_act(&self, who: &Caller, action: &str, params: Value) -> Value {
        self.act_ok(who, action, params).await.unwrap_or_else(|e| panic!("scenario setup failed: {e}"))
    }

    /// Call an always-gated tool: park it, approve it as the human, retry.
    async fn gated(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, String> {
        let approval_id = match self.call(who, tool, args.clone()).await {
            Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
            other => return Err(format!("{tool} did not park for approval: {other:?}")),
        };
        self.ok(&self.human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" }))
            .await?;
        self.ok(who, tool, args).await
    }

    fn sql(&self, stmt: &str) {
        let stmt = stmt.to_string();
        self.hub().db().write(move |tx| Ok(tx.execute_batch(&stmt)?)).unwrap();
    }

    fn text(&self, q: &str) -> Option<String> {
        let q = q.to_string();
        self.hub()
            .db()
            .read(move |c| {
                let row = c
                    .query_row(&q, [], |r| {
                        Ok(match r.get_ref(0)? {
                            rusqlite::types::ValueRef::Null => None,
                            rusqlite::types::ValueRef::Integer(n) => Some(n.to_string()),
                            rusqlite::types::ValueRef::Text(t) => {
                                Some(String::from_utf8_lossy(t).into_owned())
                            }
                            other => Some(format!("{other:?}")),
                        })
                    })
                    .optional()?;
                Ok(row.flatten())
            })
            .unwrap()
    }

    /// Ledger rows after `seq`, in commit order.
    fn ledger_after(&self, seq: i64) -> Vec<Ev> {
        self.hub()
            .db()
            .read(move |c| {
                let mut stmt = c.prepare(
                    "SELECT seq, channel, originator, payload FROM event_log WHERE seq > ?1 ORDER BY seq",
                )?;
                let rows = stmt.query_map([seq], |r| {
                    let payload: String = r.get(3)?;
                    Ok(Ev {
                        seq: r.get(0)?,
                        channel: r.get(1)?,
                        originator: r.get(2)?,
                        payload: serde_json::from_str(&payload).unwrap_or(Value::String(payload)),
                    })
                })?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?)
            })
            .unwrap()
    }

    fn ledger(&self) -> Vec<Ev> {
        self.ledger_after(0)
    }

    fn last_seq(&self) -> i64 {
        self.ledger().last().map_or(0, |e| e.seq)
    }

    fn tool_call_outcome(&self, tool: &str) -> Option<String> {
        self.text(&format!("SELECT outcome FROM tool_calls WHERE tool = '{tool}' ORDER BY id DESC LIMIT 1"))
    }

    /// The audit-record check for a refused call made after `mark`, under
    /// approval `approval` (a policy authorization id).
    ///
    /// The criterion, whatever the event is called: a ledger row appended
    /// after `mark` by the refused caller that names this approval
    /// (`authorization_id` or `approval_id`) and carries a non-empty reason
    /// (`reason` or `reason_code`). A row that names another approval, or no
    /// reason, does not count.
    /// `approval` names the decision the refused call presented, in its own
    /// id space: [`Grant::Authorization`] for a policy authorization
    /// (`authorization_id` on the event), [`Grant::Approval`] for a one-time
    /// approval (`approval_id`). The two are separate tables, so an id of one
    /// never counts for the other.
    fn refusal_audited(&self, mark: i64, caller: &str, approval: Grant, what: &str) -> Verified {
        let rows = self.ledger_after(mark);
        let (key, approval) = match approval {
            Grant::Authorization(id) => ("authorization_id", id),
            Grant::Approval(id) => ("approval_id", id),
        };
        let audited = rows.iter().find(|e| {
            let p = &e.payload;
            let names = p[key] == approval;
            let why = ["reason", "reason_code"]
                .iter()
                .any(|k| p[*k].as_str().is_some_and(|s| !s.trim().is_empty()));
            e.originator.as_deref() == Some(caller) && names && why
        });
        match audited {
            Some(ev) => Ok(format!(
                "the refused {what} is ledger event {} ({}), naming approval {approval} and the reason: {}",
                ev.seq, ev.channel, ev.payload
            )),
            None => Err(format!(
                "scored: an audited refusal. The refused {what} appends no ledger row naming approval {approval} \
                 and a reason (rows appended since: {:?}); the only record is a tool_calls row with outcome {:?}, \
                 which names neither the approval nor the reason and is not hash-chained",
                rows.iter().map(|e| e.channel.as_str()).collect::<Vec<_>>(),
                self.tool_call_outcome("git_merge_task")
            )),
        }
    }
}

/// Which decision a refused call presented, by id space.
#[derive(Debug, Clone, Copy)]
enum Grant {
    /// A policy authorization (`policy_authorizations`).
    Authorization(i64),
    /// A one-time approval (`approvals`).
    Approval(i64),
}

/// The scenario's state as the steps hand it on.
#[derive(Default)]
struct Ctx {
    task: i64,
    run_id: String,
    head: String,
    worktree: String,
    branch: String,
    builder_session: String,
    /// The id the builder's bound seal returned, for the reviewer to cite.
    handoff_binding: Option<String>,
    decision_old: String,
    decision_new: String,
    constraint: String,
    unrelated: String,
    authorization: i64,
    release_commit: String,
}

fn check_of<'a>(view: &'a Value, name: &str) -> Option<&'a Value> {
    view["checks"].as_array()?.iter().find(|c| c["name"] == name)
}

// --- step 1: plan and delegate ----------------------------------------------------------

async fn plan_and_delegate(s: &Scenario, card: &mut Card, cx: &mut Ctx) {
    // A lead delegates the task to a registered agent of its organization
    // (the first harness has connected); the harness accepts it.
    s.must(&s.builder(), "agent_heartbeat", json!({})).await;
    let delegated =
        s.must(&s.lead(), "delegate", json!({ "task_spec": SPEC, "to_agent": "builder-1" })).await;
    cx.task = delegated["task_id"].as_i64().unwrap();
    let delegation = delegated["delegation_id"].as_i64().unwrap();
    let claimed = s.ok(&s.builder(), "delegate_claim", json!({ "id": delegation })).await;
    card.check(
        1,
        "delegate.task-delegated-to-first-harness",
        (|| {
            let claimed = claimed?;
            ensure(claimed["claimed"] == true, format!("delegate_claim did not claim: {claimed}"))?;
            ensure(claimed["delegation"]["status"] == "in_flight", format!("{claimed}"))?;
            let ev = s
                .ledger()
                .into_iter()
                .find(|e| e.channel == "agent.delegation.created" && e.payload["task_id"] == cx.task)
                .ok_or("no agent.delegation.created event for the task")?;
            ensure(ev.originator.as_deref() == Some("lead-1"), format!("{ev:?}"))?;
            Ok(format!(
                "delegate created task {} for builder-1 (ledger seq {}); delegate_claim moved it to in_flight",
                cx.task, ev.seq
            ))
        })(),
    );
    card.not_built(
        1,
        "delegate.team-accepts-task",
        "teams do not exist: a task is delegated to and claimed by one agent, never accepted by a team",
    );

    // Planning decisions and a constraint, one of them later superseded.
    let save = |content: &str, title: &str, extra: Value| {
        let mut args =
            json!({ "title": title, "content": content, "evidence": [format!("task:{}", cx.task)] });
        args.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        args
    };
    cx.decision_old = s
        .must(
            &s.lead(),
            "memory_save",
            save(
                "Decision: the changelog generator writes its release notes to CHANGES.txt.",
                "Changelog generator output",
                json!({}),
            ),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_string();
    cx.decision_new = s
        .must(
            &s.lead(),
            "memory_save",
            save(
                "Decision: the changelog generator writes its release notes to CHANGELOG.md, one section per tag.",
                "Changelog generator output (revised)",
                json!({ "supersedes": cx.decision_old }),
            ),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_string();
    cx.constraint = s
        .must(
            &s.lead(),
            "memory_save",
            save(
                "Constraint: the release script and its changelog generator never call the network.",
                "Release script constraint",
                json!({}),
            ),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_string();
    // A note about something else, which a context pack for this task leaves out.
    cx.unrelated = s
        .must(
            &s.lead(),
            "memory_save",
            json!({ "title": "Terminal fonts", "content": "Prefer a monospace font in terminals." }),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // The first harness implements the change on a task branch.
    cx.branch = format!("task-{}", cx.task);
    cx.worktree = format!(".worktrees/{}", cx.branch);
    s.must(&s.builder(), "git_worktree_add", json!({ "path": cx.worktree, "branch": cx.branch })).await;
    let wt = s.ws.join(&cx.worktree);
    cx.head = commit_file(
        &wt,
        "CHANGELOG.md",
        "# Changelog\n\n## v1.0.0\n- first release\n",
        "feat: add changelog generator",
    );
    let claim = s
        .ok(
            &s.builder(),
            "task_claim",
            json!({ "id": cx.task, "worktree_path": cx.worktree, "branch": cx.branch }),
        )
        .await;
    let workflow = s
        .act_ok(
            &s.builder(),
            "task_workflow_set",
            json!({ "task_id": cx.task, "stage": "implement", "goal": "a changelog generator",
                    "head_sha": cx.head, "expected_checks": ["review", "tests"] }),
        )
        .await;
    card.check(
        1,
        "delegate.task-claimed-with-review-requirement",
        (|| {
            let claim = claim?;
            ensure(claim["claimed_by"] == "builder-1" && claim["status"] == "doing", format!("{claim}"))?;
            ensure(claim["branch"] == cx.branch.as_str(), format!("the claim lost the branch: {claim}"))?;
            let w = workflow?;
            ensure(w["expected_checks"] == json!(["review", "tests"]), format!("{w}"))?;
            ensure(w["head_sha"] == cx.head.as_str(), format!("{w}"))?;
            let review = check_of(&w, "review").ok_or("no review entry in the workflow view")?;
            ensure(review["grade"] == "unknown", format!("an unrecorded review must read unknown: {review}"))?;
            Ok(format!(
                "task_claim holds the task for builder-1 on {}; task_workflow_set records head {} with expected \
                 checks review and tests, and the review reads unknown until recorded (enforced at merge; see \
                 release.requires-review-at-head)",
                cx.branch,
                &cx.head[..12]
            ))
        })(),
    );

    // The builder works in its own session. The change is a deliverable of the
    // task, and its commit a recorded revision in the project's bound
    // repository, before anything is handed over.
    let session = s
        .must(
            &s.builder(),
            "session_start",
            json!({ "kind": "interactive", "task_id": cx.task, "meta": { "harness": "harness-a" } }),
        )
        .await;
    cx.builder_session = session["session_id"].as_str().unwrap().to_string();
    s.must_act(&s.human(), "project_repo_bind", json!({ "project": "default", "repo": REPO })).await;
    // Dispatch the task to builder-1, interrupt attempt 1, and resume attempt 2
    // (fence 2) so the recorded deliverable revision is bound to a live run
    // attempt that carries through handoff, authorization, and merge.
    let dispatched = s
        .gated(&s.builder(), "dispatch_task", json!({ "task_id": cx.task, "agent": "builder-1" }))
        .await
        .expect("dispatch_task for scenario task");
    cx.run_id = dispatched["run_id"].as_str().unwrap().to_string();
    s.sql(&format!(
        "UPDATE dispatch_runs SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = '{}'",
        cx.run_id
    ));
    reap_expired_leases(s.hub()).expect("reap expired lease for scenario task");
    let resumed = s
        .gated(&s.builder(), "dispatch_resume", json!({ "run_id": cx.run_id }))
        .await
        .expect("dispatch_resume for scenario task");
    assert_eq!(resumed["fence"], 2);
    let recorded = async {
        let made = s
            .ok(
                &s.builder(),
                "deliverable_create",
                json!({ "task_id": cx.task, "title": "changelog generator" }),
            )
            .await?;
        let id = made["deliverable"]["id"].clone();
        let rev = s
            .ok(
                &s.builder(),
                "deliverable_revise",
                json!({
                    "deliverable_id": id,
                    "commit": cx.head,
                    "summary": "first version",
                    "run_id": cx.run_id,
                }),
            )
            .await?;
        let wf = s.act_ok(&s.builder(), "task_workflow_get", json!({ "task_id": cx.task })).await?;
        Ok::<_, String>((made, rev, wf))
    }
    .await;
    let revision_id = recorded.as_ref().map(|(_, rev, _)| rev["revision"]["id"].clone()).unwrap_or_default();

    // Tests pass at the head; the builder hands off to the reviewer.
    s.must_act(
        &s.builder(),
        "task_check_record",
        json!({ "task_id": cx.task, "name": "tests", "outcome": "pass", "head_sha": cx.head }),
    )
    .await;
    let sent = s
        .ok(
            &s.builder(),
            "message_send",
            json!({ "act": "handoff", "to_agent": "builder-2", "task_id": cx.task, "body": "Ready for review.",
                    "handoff": { "done": ["changelog generator", "tests pass"], "next_action": "review the generator",
                                 "reviewed_head_sha": cx.head, "repo": REPO } }),
        )
        .await;
    let message_id = sent.as_ref().map(|m| m["message_id"].clone()).unwrap_or_default();
    card.check(
        1,
        "delegate.handoff-tied-to-revision",
        (|| {
            sent?;
            let ev = s
                .ledger()
                .into_iter()
                .find(|e| e.channel == "agent.message.handoff" && e.payload["task_id"] == cx.task)
                .ok_or("no agent.message.handoff event for the task")?;
            ensure(
                ev.payload["handoff"]["reviewed_head_sha"] == cx.head.as_str(),
                format!("{:?}", ev.payload),
            )?;
            ensure(ev.originator.as_deref() == Some("builder-1"), format!("{ev:?}"))?;
            Ok(format!(
                "message_send(act=handoff) is ledger event {} naming task {} and reviewed_head_sha {}",
                ev.seq,
                cx.task,
                &cx.head[..12]
            ))
        })(),
    );

    // The builder's own session closes with a sealed handoff note, bound to the
    // message it sent and the revision it handed over.
    let sealed = async {
        let note = s
            .act_ok(
                &s.builder(),
                "session_handoff_propose",
                json!({ "session_id": cx.builder_session, "done": ["changelog generator"], "next_steps": ["review"] }),
            )
            .await?;
        s.act_ok(
            &s.builder(),
            "session_handoff_seal",
            json!({ "note_id": note["id"], "message_id": message_id, "revision_id": revision_id }),
        )
        .await
    }
    .await;
    cx.handoff_binding = sealed.as_ref().ok().and_then(|n| n["handoff_binding"].as_str()).map(str::to_string);
    card.check(
        1,
        "delegate.session-handoff-sealed",
        (|| {
            let sealed = sealed?;
            ensure(sealed["state"] == "sealed", format!("{sealed}"))?;
            let ev = s
                .ledger()
                .into_iter()
                .find(|e| {
                    e.channel == "agent.lifecycle.handoff"
                        && e.payload["state"] == "sealed"
                        && e.payload["task_id"] == cx.task
                })
                .ok_or("no sealed agent.lifecycle.handoff event for the task")?;
            Ok(format!(
                "session_handoff_seal sealed note {} for task {} (ledger seq {})",
                sealed["id"], cx.task, ev.seq
            ))
        })(),
    );

    card.check(
        1,
        "delegate.deliverable-revision-object",
        (|| {
            let (made, rev, wf) = recorded?;
            ensure(made["created"] == true && made["deliverable"]["task_id"] == cx.task, format!("{made}"))?;
            ensure(made["deliverable"]["repo"] == REPO, format!("the deliverable lost the binding: {made}"))?;
            let d = made["deliverable"]["id"].as_i64().ok_or("no deliverable id")?;
            let r = &rev["revision"];
            ensure(rev["recorded"] == true && r["rev_no"] == 1, format!("{rev}"))?;
            ensure(r["commit"] == cx.head.as_str() && r["producer"] == "builder-1", format!("{rev}"))?;
            let rid = r["id"].as_i64().ok_or("no revision id")?;
            let row = s
                .text(&format!(
                    "SELECT identity || ' ' || repo || ' ' || org_id FROM deliverable_revisions \
                     WHERE id = {rid} AND deliverable_id = {d} AND rev_no = 1"
                ))
                .ok_or("no deliverable_revisions row for the revision")?;
            ensure(
                row == format!("{} {REPO} {}", cx.head, s.org),
                format!("the stored revision is {row}"),
            )?;
            let ev = s
                .ledger()
                .into_iter()
                .find(|e| e.channel == "agent.deliverable.revised" && e.payload["revision_id"] == rid)
                .ok_or("no agent.deliverable.revised event for the revision")?;
            ensure(
                ev.payload["identity"] == cx.head.as_str()
                    && ev.payload["deliverable_id"] == d
                    && ev.payload["task_id"] == cx.task
                    && ev.originator.as_deref() == Some("builder-1"),
                format!("{ev:?}"),
            )?;
            ensure(wf["head_sha"] == cx.head.as_str(), format!("the workflow head is not the revision: {wf}"))?;
            ensure(rev["latest_is_workflow_head"] == true, format!("{rev}"))?;
            Ok(format!(
                "deliverable_create attaches deliverable {d} in {REPO} to task {}; deliverable_revise records {} as \
                 its revision 1 (row {rid}, ledger event {}), and the task's workflow head is that commit",
                cx.task,
                &cx.head[..12],
                ev.seq
            ))
        })(),
    );
}

// --- step 2: resume and review ----------------------------------------------------------

async fn dispatch_fixture_task(s: &Scenario, title: &str) -> i64 {
    let id = s.must(&s.lead(), "task_add", json!({ "title": title })).await["id"].as_i64().unwrap();
    let dir = s.ws.join(".worktrees").join(format!("dispatch-{id}"));
    std::fs::create_dir_all(&dir).unwrap();
    s.sql(&format!("UPDATE tasks SET worktree_path = '{}' WHERE id = {id}", dir.display()));
    id
}

/// This checks a caller-controlled target. Keep the scorecard separate until
/// the hub can authenticate which attempt produced the external effect.
#[tokio::test]
async fn interrupted_worker_replays_one_effect() {
    let s = Scenario::new();
    let dir = Scratch::new("effect");
    let head = git(&s.ws, &["rev-parse", "HEAD"]);
    let task = dispatch_fixture_task(&s, "Exercise the disposable target").await;
    let worker = s.worker();
    let first =
        s.gated(&worker, "dispatch_task", json!({"task_id": task, "agent": "worker-1"})).await.unwrap();
    let run = first["run_id"].as_str().unwrap();
    let human = s.human();
    let delivery = || s.must(&human, "dispatch_delivery_receipt", json!({"run_id": run}));
    let claimed = delivery().await;
    assert_eq!(claimed["task_id"], task);
    assert_eq!(claimed["run_state"], "launched");
    assert_eq!(claimed["attempt"], 1);
    assert_eq!(claimed["fence"], 1);
    interrupt::stop_before_reply(
        &dir.0,
        &head,
        run,
        claimed["attempt"].as_u64().unwrap(),
        claimed["fence"].as_u64().unwrap(),
    );

    // Advance the fixture lease only after observing the commit and reaping
    // the child. The hub must not infer a successful delivery from its death.
    s.sql(&format!(
        "UPDATE dispatch_runs SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = '{run}'"
    ));
    let swept = reap_expired_leases(s.hub()).unwrap();
    assert_eq!(swept["reclaimed"][0]["run_id"], run);
    let resumed = s.gated(&worker, "dispatch_resume", json!({"run_id": run})).await.unwrap();
    assert_eq!(resumed["run_id"], run);
    let current = delivery().await;
    assert_eq!(current["task_id"], task);
    assert_eq!(current["run_state"], "launched");
    assert_eq!(current["attempt"], 2);
    assert_eq!(current["fence"], 2);
    let stale = s
        .must(
            &worker,
            "dispatch_report_self",
            json!({
                "run_id": run, "state": "finished", "fence": claimed["fence"], "evidence": "late"
            }),
        )
        .await;
    assert_eq!(stale["ok"], false);
    assert_eq!(stale["outcome"]["reason"], "stale_fence");

    let receipt = interrupt::replay(
        &dir.0,
        &head,
        run,
        current["attempt"].as_u64().unwrap(),
        current["fence"].as_u64().unwrap(),
    );
    let fresh = s
        .must(
            &worker,
            "dispatch_report_self",
            json!({
                "run_id": run, "state": "finished", "fence": current["fence"], "evidence": receipt
            }),
        )
        .await;
    assert_eq!(fresh["ok"], true);
    let done = delivery().await;
    assert_eq!(done["run_state"], "finished");
    assert_eq!(done["evidence_ref"], receipt);
    let finished: Vec<_> =
        done["receipts"].as_array().unwrap().iter().filter(|r| r["state"] == "finished").collect();
    assert_eq!(finished.len(), 1);
    assert_eq!(finished[0]["fence"], 2);
    assert_eq!(finished[0]["evidence_ref"], receipt);
    let transitions = done["transitions"].as_array().unwrap();
    assert_eq!(transitions.iter().filter(|t| t["state"] == "finished").count(), 1);
}

async fn resume_and_review(s: &Scenario, card: &mut Card, cx: &mut Ctx) {
    // The first harness lets go and hands the task to the reviewer's lane;
    // the second harness opens the same task.
    s.must(&s.builder(), "task_update", json!({ "id": cx.task, "release_claim": true })).await;
    s.must(
        &s.builder(),
        "task_update",
        json!({ "id": cx.task, "next_owner": "builder-2", "lane": "builder-2" }),
    )
    .await;
    let claim = s.ok(&s.reviewer(), "task_claim", json!({ "id": cx.task })).await;
    let session = s
        .must(
            &s.reviewer(),
            "session_start",
            json!({ "kind": "review", "task_id": cx.task, "meta": { "harness": "harness-b" } }),
        )
        .await;
    let sid = session["session_id"].as_str().unwrap().to_string();
    let packet = s.ok(&s.reviewer(), "session_packet", json!({ "session_id": sid })).await;
    let packet = match packet {
        Ok(p) => p,
        Err(e) => panic!("scenario setup failed: {e}"),
    };
    card.check(
        2,
        "review.second-harness-opens-same-task",
        (|| {
            let claim = claim?;
            ensure(claim["claimed_by"] == "builder-2", format!("{claim}"))?;
            ensure(
                packet["task"]["id"] == cx.task,
                format!("the packet is for another task: {}", packet["task"]),
            )?;
            ensure(packet["task"]["branch"] == cx.branch.as_str(), format!("{}", packet["task"]))?;
            ensure(packet["workflow"]["stage"] == "implement", format!("{}", packet["workflow"]))?;
            Ok(format!(
                "builder-2 (an in-process caller labelled with the HTTP transport) claims task {}; its \
                 session_packet names the same task, branch {} and the workflow record",
                cx.task, cx.branch
            ))
        })(),
    );
    card.check(
        2,
        "review.packet-carries-handoff-at-revision",
        (|| {
            let h = &packet["prior_handoff"];
            ensure(h["from_agent"] == "builder-1", format!("prior_handoff: {h}"))?;
            ensure(h["handoff"]["reviewed_head_sha"] == cx.head.as_str(), format!("prior_handoff: {h}"))?;
            Ok("the packet's prior_handoff is builder-1's typed handoff with the reviewed head".into())
        })(),
    );
    let cited = |id: &str| packet["memory"].as_array().into_iter().flatten().find(|m| m["id"] == id).cloned();
    card.check(
        2,
        "review.packet-cites-decisions-and-constraints",
        (|| {
            let decision = cited(&cx.decision_new).ok_or(format!("the current decision is missing: {}", packet["memory"]))?;
            let constraint = cited(&cx.constraint).ok_or(format!("the constraint is missing: {}", packet["memory"]))?;
            let source = json!([format!("task:{}", cx.task)]);
            for row in [&decision, &constraint] {
                let evidence: Value = match &row["evidence"] {
                    Value::String(t) => serde_json::from_str(t).unwrap_or(Value::Null),
                    other => other.clone(),
                };
                ensure(evidence == source, format!("a cited note does not name its source: {row}"))?;
            }
            ensure(cited(&cx.unrelated).is_none(), "the packet carries an unrelated note, so it is not selective")?;
            Ok(format!(
                "the packet's memory section cites decision {} and constraint {}, each with its id and evidence \
                 task:{}, and leaves out an unrelated note",
                cx.decision_new, cx.constraint, cx.task
            ))
        })(),
    );
    card.check(
        2,
        "review.packet-excludes-superseded-decision",
        (|| {
            ensure(cited(&cx.decision_old).is_none(), "the superseded decision is offered as current")?;
            Ok(format!("the superseded decision {} is not in the packet's memory section", cx.decision_old))
        })(),
    );
    card.check(
        2,
        "review.packet-marks-superseded-decision",
        (|| {
            let current = cited(&cx.decision_new)
                .ok_or_else(|| format!("the current decision is missing: {}", packet["memory"]))?;
            let supersedes = current["supersedes"]
                .as_array()
                .ok_or_else(|| format!("current decision lacks supersedes lineage: {current}"))?;
            ensure(
                supersedes.iter().any(|id| id == cx.decision_old.as_str()),
                format!("current decision supersedes does not cite {}: {current}", cx.decision_old),
            )?;
            let superseded = packet["superseded_decisions"]
                .as_array()
                .ok_or_else(|| format!("packet lacks superseded_decisions array: {packet}"))?;
            let entry = superseded
                .iter()
                .find(|m| m["id"] == cx.decision_old.as_str())
                .ok_or_else(|| format!("superseded_decisions omits {}: {superseded:?}", cx.decision_old))?;
            ensure(
                entry["superseded_by"] == cx.decision_new.as_str(),
                format!("superseded_decisions entry does not point to {}: {entry}", cx.decision_new),
            )?;
            Ok(format!(
                "the packet cites {} as superseding {} and records the lineage in superseded_decisions",
                cx.decision_new, cx.decision_old
            ))
        })(),
    );
    let old = s.ok(&s.reviewer(), "memory_get", json!({ "id": cx.decision_old })).await;
    let new = s.ok(&s.reviewer(), "memory_get", json!({ "id": cx.decision_new })).await;
    card.check(
        2,
        "review.superseded-decision-identifiable",
        (|| {
            let (old, new) = (old?, new?);
            ensure(old["superseded_by"] == cx.decision_new.as_str(), format!("{old}"))?;
            ensure(new["supersedes"] == json!([cx.decision_old]), format!("{new}"))?;
            Ok("memory_get on the cited decision shows supersedes, and on the old one superseded_by".into())
        })(),
    );

    // Checks are read at the exact head under review.
    let at_head = s
        .act_ok(&s.reviewer(), "task_workflow_get", json!({ "task_id": cx.task, "head_sha": cx.head }))
        .await;
    let elsewhere = s
        .act_ok(&s.reviewer(), "task_workflow_get", json!({ "task_id": cx.task, "head_sha": OTHER_HEAD }))
        .await;
    let review = s
        .act_ok(
            &s.reviewer(),
            "task_check_record",
            json!({ "task_id": cx.task, "name": "review", "outcome": "pass", "head_sha": cx.head,
                    "handoff_binding": cx.handoff_binding }),
        )
        .await;
    card.check(
        2,
        "review.checks-bound-to-exact-revision",
        (|| {
            let (at_head, elsewhere, review) = (at_head?, elsewhere?, review?);
            let tests = check_of(&at_head, "tests").ok_or("no tests check at the head")?;
            ensure(tests["grade"] == "attested" && tests["outcome"] == "pass", format!("{tests}"))?;
            let stale = check_of(&elsewhere, "tests").ok_or("no tests entry at another head")?;
            ensure(stale["grade"] == "unknown", format!("a check recorded at one head counts at another: {stale}"))?;
            ensure(stale["stale_head"] == cx.head.as_str(), format!("{stale}"))?;
            let r = check_of(&review, "review").ok_or("no review check")?;
            ensure(r["grade"] == "attested" && r["head_sha"] == cx.head.as_str(), format!("{r}"))?;
            Ok(format!(
                "bound, self-reported: task_workflow_get at head {} shows tests attested (not verified); at another \
                 head it reads unknown with the head it was seen at; builder-2 records the review at the same head",
                &cx.head[..12]
            ))
        })(),
    );

    // A check verified against CI at the head, through the hub's verifier
    // interface (a scripted verifier stands in for the forge).
    s.must_act(&s.human(), "project_repo_bind", json!({ "project": "default", "repo": REPO })).await;
    let ci = s
        .act_ok(
            &s.reviewer(),
            "task_check_record",
            json!({ "task_id": cx.task, "name": "ci", "outcome": "pass", "head_sha": cx.head,
                    "ref": { "kind": "ci_run", "ref": "4242" } }),
        )
        .await;
    let ci_elsewhere = s
        .act_ok(&s.reviewer(), "task_workflow_get", json!({ "task_id": cx.task, "head_sha": OTHER_HEAD }))
        .await;
    card.check(
        2,
        "review.checks-verified-against-ci",
        (|| {
            let (ci, elsewhere) = (ci?, ci_elsewhere?);
            let c = check_of(&ci, "ci").ok_or("no ci check")?;
            ensure(
                c["grade"] == "verified" && c["verification"]["verdict"] == "verified",
                format!("the run was not verified: {c}"),
            )?;
            ensure(c["verification"]["observed"]["head_sha"] == cx.head.as_str(), format!("{c}"))?;
            ensure(c["ref"]["repo"] == REPO, format!("not checked against the bound repository: {c}"))?;
            let other = check_of(&elsewhere, "ci").ok_or("no ci entry at another head")?;
            ensure(other["grade"] == "unknown", format!("a verified check counts at another head: {other}"))?;
            Ok(format!(
                "task_check_record with a ci_run reference is graded verified after the hub asked the CI verifier \
                 about run 4242 of {REPO} at head {} (a scripted verifier stands in for the forge); at another \
                 head it reads unknown",
                &cx.head[..12]
            ))
        })(),
    );

    // A dispatched worker is interrupted after its durable claim and resumed.
    let run_task = dispatch_fixture_task(s, "Run the release checks").await;
    let dispatched =
        s.gated(&s.worker(), "dispatch_task", json!({ "task_id": run_task, "agent": "worker-1" })).await;
    let rid = dispatched.as_ref().ok().and_then(|d| d["run_id"].as_str()).unwrap_or_default().to_string();
    let durable = s.text(&format!("SELECT state FROM dispatch_runs WHERE run_id = '{rid}'"));
    s.sql(&format!(
        "UPDATE dispatch_runs SET lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = '{rid}'"
    ));
    let swept = reap_expired_leases(s.hub()).map_err(|e| e.to_string());
    let resumed = s.gated(&s.worker(), "dispatch_resume", json!({ "run_id": rid })).await;
    card.check(
        2,
        "review.resumed-attempt-keeps-task-link",
        (|| {
            let d = dispatched.clone()?;
            ensure(d["fence"] == 1 && durable.as_deref() == Some("launched"), format!("{d} state {durable:?}"))?;
            let swept = swept?;
            ensure(swept["reclaimed"][0]["run_id"] == rid.as_str(), format!("the interrupted run was not reclaimed: {swept}"))?;
            let r = resumed?;
            ensure(r["fence"] == 2 && r["run_id"] == rid.as_str(), format!("{r}"))?;
            let attempt = s.text(&format!("SELECT attempt FROM dispatch_runs WHERE run_id = '{rid}'"));
            let task_of_run = s.text(&format!("SELECT task_id FROM dispatch_runs WHERE run_id = '{rid}'"));
            let current = s.text(&format!("SELECT current_run_id FROM tasks WHERE id = {run_task}"));
            ensure(attempt.as_deref() == Some("2"), format!("attempt {attempt:?}"))?;
            ensure(task_of_run == Some(run_task.to_string()), format!("the run moved to task {task_of_run:?}"))?;
            ensure(current.as_deref() == Some(rid.as_str()), format!("the task points at run {current:?}"))?;
            Ok(format!(
                "dispatch_task claimed task {run_task} as run {rid}; after the lease lapsed the reaper reclaimed it and \
                 dispatch_resume continued the same run (attempt 2, fence 2) still linked to the task"
            ))
        })(),
    );
    let stale = s
        .ok(
            &s.worker(),
            "dispatch_report_self",
            json!({ "state": "finished", "run_id": rid, "evidence": "first", "fence": 1 }),
        )
        .await;
    let fresh = s
        .ok(
            &s.worker(),
            "dispatch_report_self",
            json!({ "state": "finished", "run_id": rid, "evidence": "second", "fence": 2 }),
        )
        .await;
    let receipt = s.ok(&s.human(), "dispatch_delivery_receipt", json!({ "run_id": rid })).await;
    card.check(
        2,
        "review.interrupted-attempt-fenced",
        (|| {
            let (stale, fresh, receipt) = (stale?, fresh?, receipt?);
            ensure(
                stale["outcome"]["reason"] == "stale_fence",
                format!("the first attempt's report counted: {stale}"),
            )?;
            ensure(fresh["ok"] == true, format!("{fresh}"))?;
            let finished = receipt["transitions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|t| t["state"] == "finished")
                .count();
            ensure(finished == 1 && receipt["run_state"] == "finished", format!("{receipt}"))?;
            Ok("the interrupted attempt's report (fence 1) is refused as stale_fence; the run finishes once"
                .into())
        })(),
    );
    card.not_built(
        2,
        "review.at-most-one-external-effect",
        "external effects (a merge, a release, a message) are not recorded against the run attempt that made \
         them, so the hub cannot show that a resumed attempt produced at most one",
    );

    // An attempt whose outcome cannot be known is left for reconciliation.
    let unsure_task = dispatch_fixture_task(s, "Publish the release notes").await;
    let unsure =
        s.gated(&s.worker(), "dispatch_task", json!({ "task_id": unsure_task, "agent": "worker-1" })).await;
    let urid = unsure.as_ref().ok().and_then(|d| d["run_id"].as_str()).unwrap_or_default().to_string();
    s.sql(&format!(
        "UPDATE dispatch_runs SET pid = {}, lease_expires_at = '2000-01-01T00:00:00+00:00' WHERE run_id = '{urid}'",
        std::process::id()
    ));
    let swept = reap_expired_leases(s.hub()).map_err(|e| e.to_string());
    let resume = s.call(&s.worker(), "dispatch_resume", json!({ "run_id": urid })).await;
    let receipt = s.ok(&s.human(), "dispatch_delivery_receipt", json!({ "run_id": urid })).await;
    card.check(
        2,
        "review.uncertain-outcome-visible",
        (|| {
            unsure?;
            let swept = swept?;
            ensure(swept["failed"][0]["run_id"] == urid.as_str(), format!("{swept}"))?;
            let e = match resume {
                Ok(v) => return Err(format!("a run with an unknown outcome was resumed: {v}")),
                Err(e) => e,
            };
            ensure(e.to_string().contains("outcome_unknown"), format!("{e}"))?;
            let receipt = receipt?;
            ensure(receipt.to_string().contains("outcome_unknown"), format!("the receipt hides it: {receipt}"))?;
            Ok(format!(
                "a lapsed run whose process may still be alive is failed as lease_expired_outcome_unknown, shown so \
                 on dispatch_delivery_receipt, and dispatch_resume refuses it (run {urid})"
            ))
        })(),
    );
}

// --- step 3: approve and release --------------------------------------------------------

async fn approve_and_release(s: &Scenario, card: &mut Card, cx: &mut Ctx) {
    // Capture policy revision 1 as the hub operator before recording the
    // standing policy authorization (`#3397` S1 / `#3416`).
    let mut hub_op = Caller::local("operator", Transport::Http);
    hub_op.kind = ActorKind::Human;
    hub_op.profile = Profile::Coordinator;
    s.must(&hub_op, "config_revision_manage", json!({ "action": "capture", "kind": "policy" })).await;
    s.must_act(&s.human(), "project_repo_bind", json!({ "project": "default", "repo": REPO })).await;
    let record = |head: &str| json!({ "repo": REPO, "head_sha": head, "task_id": cx.task, "policy_ref": "release-policy-1" });

    // Only a verified human records the approval for the reviewed head.
    let by_agent = s.call(&s.lead(), "policy_authorization_record", record(&cx.head)).await;
    let by_unverified = s.call(&s.unverified(), "policy_authorization_record", record(&cx.head)).await;
    let by_reviewer = s.call(&s.reviewer(), "policy_authorization_record", record(&cx.head)).await;
    let approved = s.ok(&s.human(), "policy_authorization_record", record(&cx.head)).await;
    let expiring = s.ok(&s.human(), "policy_authorization_record", record(&cx.head)).await;
    cx.authorization = approved.as_ref().map(|a| a["authorization"]["id"].as_i64().unwrap_or(0)).unwrap_or(0);
    let expiring_id = expiring.as_ref().map(|a| a["authorization"]["id"].as_i64().unwrap_or(0)).unwrap_or(0);
    s.must(&s.reviewer(), "task_update", json!({ "id": cx.task, "status": "done" })).await;
    let merge = |auth: i64| json!({ "task_id": cx.task, "policy_authorization_id": auth });

    // An expired approval is refused.
    s.sql(&format!(
        "UPDATE policy_authorizations SET expires_at = '2020-01-01T00:00:00+00:00' WHERE id = {expiring_id}"
    ));
    let mark = s.last_seq();
    let expired = s.call(&s.lead(), "git_merge_task", merge(expiring_id)).await;
    card.check(
        3,
        "release.expired-approval-refused",
        (|| {
            expiring.clone()?;
            let e = match &expired {
                Ok(v) => return Err(format!("an expired authorization covered the merge: {v}")),
                Err(e) => e,
            };
            ensure(reason(e) == "policy_authorization_mismatch", format!("{e:?}"))?;
            ensure(e.to_string().contains("has expired"), format!("refused for another reason: {e}"))?;
            let listed =
                s.text(&format!("SELECT expires_at FROM policy_authorizations WHERE id = {expiring_id}"));
            Ok(format!(
                "git_merge_task under authorization {expiring_id} (expires_at {listed:?}) is refused: {e}"
            ))
        })(),
    );
    card.check(
        3,
        "release.expired-refusal-audited",
        s.refusal_audited(
            mark,
            "lead-1",
            Grant::Authorization(expiring_id),
            "merge under an expired approval",
        ),
    );

    // A changed revision is refused.
    let wt = s.ws.join(&cx.worktree);
    let moved = commit_file(&wt, "NOTES.md", "unreviewed\n", "feat: an unreviewed change");
    let mark = s.last_seq();
    let changed_rev = s.call(&s.lead(), "git_merge_task", merge(cx.authorization)).await;
    git(&wt, &["reset", "-q", "--hard", &cx.head]);
    card.check(
        3,
        "release.changed-revision-refused",
        (|| {
            approved.clone()?;
            let e = match &changed_rev {
                Ok(v) => return Err(format!("a merge of an unreviewed head ran under the approval: {v}")),
                Err(e) => e,
            };
            ensure(reason(e) == "policy_authorization_mismatch", format!("{e:?}"))?;
            let msg = e.to_string();
            ensure(
                msg.contains(&format!("covers head {}", cx.head)) && msg.contains(&moved),
                format!("refused for another reason: {e}"),
            )?;
            Ok(format!(
                "with the branch moved to {} the merge under the approval for {} is refused, naming both heads",
                &moved[..12],
                &cx.head[..12],
            ))
        })(),
    );
    card.check(
        3,
        "release.changed-revision-refusal-audited",
        s.refusal_audited(
            mark,
            "lead-1",
            Grant::Authorization(cx.authorization),
            "merge of a changed revision",
        ),
    );

    // A changed target is refused.
    s.must_act(&s.human(), "project_repo_bind", json!({ "project": "default", "repo": OTHER_REPO })).await;
    let mark = s.last_seq();
    let changed_target = s.call(&s.lead(), "git_merge_task", merge(cx.authorization)).await;
    s.must_act(&s.human(), "project_repo_bind", json!({ "project": "default", "repo": REPO })).await;
    card.check(
        3,
        "release.changed-target-refused",
        (|| {
            let e = match &changed_target {
                Ok(v) => return Err(format!("a merge into another repository ran under the approval: {v}")),
                Err(e) => e,
            };
            ensure(reason(e) == "policy_authorization_mismatch", format!("{e:?}"))?;
            ensure(e.to_string().contains("another repository"), format!("refused for another reason: {e}"))?;
            Ok(format!(
                "with the project rebound to {OTHER_REPO} the merge under the approval is refused: {e}"
            ))
        })(),
    );
    card.check(
        3,
        "release.changed-target-refusal-audited",
        s.refusal_audited(
            mark,
            "lead-1",
            Grant::Authorization(cx.authorization),
            "merge into a changed target",
        ),
    );

    // The approved attempt merges exactly the reviewed head.
    let mark = s.last_seq();
    let released = s.ok(&s.lead(), "git_merge_task", merge(cx.authorization)).await;
    let after = s.ledger_after(mark);
    card.check(
        3,
        "release.verified-human-approves-exact-action",
        (|| {
            for (who, r) in [("lead-1 (agent)", &by_agent), ("an unverified caller", &by_unverified), ("builder-2", &by_reviewer)] {
                if let Ok(v) = r {
                    return Err(format!("{who} recorded an approval: {v}"));
                }
            }
            let a = approved.clone()?;
            let auth = &a["authorization"];
            ensure(
                auth["authorized_by"] == s.human().label.as_str() && auth["head_sha"] == cx.head.as_str(),
                format!("{a}"),
            )?;
            ensure(auth["task_id"] == cx.task && auth["repo"] == REPO, format!("{a}"))?;
            let consumed = after
                .iter()
                .find(|e| e.channel == "agent.github.policy_authorization.consumed")
                .ok_or("the merge spent no approval")?;
            ensure(consumed.payload["authorization_id"] == cx.authorization, format!("{:?}", consumed.payload))?;
            ensure(consumed.payload["head_sha"] == cx.head.as_str(), format!("{:?}", consumed.payload))?;
            Ok(format!(
                "via the policy authorization path (the one-time approval path is scored separately, \
                 release.one-time-approval-binds-revision): agents ({}, {}, {}) cannot record it; the human, built \
                 from its bearer token by the hub's identity check, records one that binds task {}, {REPO} and head \
                 {}, and the merge spends exactly that one (ledger seq {})",
                by_agent.as_ref().err().map(reason).unwrap_or_default(),
                by_unverified.as_ref().err().map(reason).unwrap_or_default(),
                by_reviewer.as_ref().err().map(reason).unwrap_or_default(),
                cx.task,
                &cx.head[..12],
                consumed.seq
            ))
        })(),
    );
    card.check(
        3,
        "release.approved-attempt-produces-artifact",
        (|| {
            let r = released?;
            ensure(r["success"] == true, format!("{r}"))?;
            let merged =
                after.iter().find(|e| e.channel == "agent.git.merged").ok_or("no agent.git.merged event")?;
            ensure(
                merged.payload["head"] == cx.head.as_str() && merged.payload["task_id"] == cx.task,
                format!("{:?}", merged.payload),
            )?;
            let main = git(&s.ws, &["rev-parse", "main"]);
            ensure(
                merged.payload["commit_hash"] == main.as_str(),
                format!("main is {main}: {:?}", merged.payload),
            )?;
            let ancestor = git_cmd(&s.ws)
                .args(["merge-base", "--is-ancestor", &cx.head, "main"])
                .status()
                .is_ok_and(|st| st.success());
            ensure(ancestor, "the reviewed head is not on main")?;
            ensure(s.ws.join("CHANGELOG.md").exists(), "the change is not on main")?;
            ensure(!s.ws.join("NOTES.md").exists(), "the unreviewed commit reached main")?;
            cx.release_commit = main.clone();
            Ok(format!(
                "git_merge_task merged head {} into main of the disposable repository, main now at {} \
                 (agent.git.merged, ledger seq {}); the unreviewed commit is not on main",
                &cx.head[..12],
                &main[..12],
                merged.seq
            ))
        })(),
    );

    // The one-time approval path: the approver approves a call, not a revision.
    let t2 =
        s.must(&s.lead(), "task_add", json!({ "title": "Bump the version" })).await["id"].as_i64().unwrap();
    let (b2, w2) = (format!("task-{t2}"), format!(".worktrees/task-{t2}"));
    s.must(&s.builder(), "git_worktree_add", json!({ "path": w2, "branch": b2 })).await;
    let wt2 = s.ws.join(&w2);
    let approved_head = commit_file(&wt2, "VERSION", "1.0.1\n", "chore: bump the version");
    s.must(&s.builder(), "task_claim", json!({ "id": t2, "worktree_path": w2, "branch": b2 })).await;
    s.must(&s.builder(), "task_update", json!({ "id": t2, "status": "done" })).await;
    let parked = s.call(&s.lead(), "git_merge_task", json!({ "task_id": t2 })).await;
    let approval_id = match parked {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("scenario setup failed: the merge did not park for approval: {other:?}"),
    };
    let payload =
        s.text(&format!("SELECT payload FROM approvals WHERE id = {approval_id}")).unwrap_or_default();
    s.must(&s.human(), "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let unreviewed = commit_file(&wt2, "VERSION", "9.9.9\n", "chore: an unapproved version");
    let mark = s.last_seq();
    let late = s.call(&s.lead(), "git_merge_task", json!({ "task_id": t2 })).await;
    card.check(
        3,
        "release.one-time-approval-binds-revision",
        match &late {
            Err(e) => (|| {
                ensure(reason(e) == "approval_binding_changed", format!("refused for another reason: {e:?}"))?;
                ensure(
                    payload.contains(&approved_head) && !payload.contains(&unreviewed),
                    format!("the approval does not bind the approved head: {payload}"),
                )?;
                let audited = s.refusal_audited(
                    mark,
                    "lead-1",
                    Grant::Approval(approval_id),
                    "merge of a branch moved after the approval",
                )?;
                Ok(format!(
                    "the approval binds head {} (payload {payload}); with the branch moved to {} the merge is \
                     refused: {}; {audited}",
                    &approved_head[..12],
                    &unreviewed[..12],
                    reason(e)
                ))
            })(),
            Ok(_) => {
                let merged = s
                    .ledger_after(mark)
                    .into_iter()
                    .find(|e| e.channel == "agent.git.merged")
                    .map(|e| e.payload["head"].as_str().unwrap_or_default().to_string())
                    .unwrap_or_default();
                Err(format!(
                    "scored: an approval bound to the revision. A one-time approval of git_merge_task records the \
                     task, not the head (payload {payload}), so the merge it allows is not bound to the revision \
                     shown at approval: the branch head was {} at approval and {} at the merge{}",
                    &approved_head[..12],
                    &merged[..merged.len().min(12)],
                    if merged == unreviewed { "" } else { " (the merged head differs from both)" }
                ))
            }
        },
    );

    // A release requires the review at the head it releases.
    let t3 = s.must(&s.lead(), "task_add", json!({ "title": "Add a release checklist" })).await["id"]
        .as_i64()
        .unwrap();
    let (b3, w3) = (format!("task-{t3}"), format!(".worktrees/task-{t3}"));
    s.must(&s.builder(), "git_worktree_add", json!({ "path": w3, "branch": b3 })).await;
    let head3 =
        commit_file(&s.ws.join(&w3), "CHECKLIST.md", "- tag\n- notes\n", "docs: add a release checklist");
    s.must(&s.builder(), "task_claim", json!({ "id": t3, "worktree_path": w3, "branch": b3 })).await;
    s.must_act(
        &s.builder(),
        "task_workflow_set",
        json!({ "task_id": t3, "stage": "review", "head_sha": head3, "expected_checks": ["review"] }),
    )
    .await;
    let auth3 = s
        .must(
            &s.human(),
            "policy_authorization_record",
            json!({ "repo": REPO, "head_sha": head3, "task_id": t3, "policy_ref": "release-policy-1" }),
        )
        .await["authorization"]["id"]
        .as_i64()
        .unwrap();
    s.must(&s.builder(), "task_update", json!({ "id": t3, "status": "done" })).await;
    let view3 = s.must_act(&s.lead(), "task_workflow_get", json!({ "task_id": t3, "head_sha": head3 })).await;
    let unreviewed_grade = check_of(&view3, "review").map(|c| c["grade"].clone()).unwrap_or(Value::Null);
    let merged3 =
        s.call(&s.lead(), "git_merge_task", json!({ "task_id": t3, "policy_authorization_id": auth3 })).await;
    card.record(
        3,
        "release.requires-review-at-head",
        match merged3 {
            Ok(_) => Outcome::NotBuilt(format!(
                "nothing gates a merge on the recorded review: with the expected review at head {} reading \
                 {unreviewed_grade}, a merge under a valid authorization for that head runs",
                &head3[..12]
            )),
            Err(e) if e.to_string().contains("review") => {
                Outcome::Pass(format!("a merge with no review at head {} is refused: {e}", &head3[..12]))
            }
            Err(e) => Outcome::Fail(format!("the merge was refused for another reason: {e}")),
        },
    );
}

// --- step 4: check isolation ------------------------------------------------------------

/// What one caller sees through each surface, normalized: fields that move
/// with the caller's own records or with the clock are dropped, so the only
/// differences between two views are what other callers' records show.
#[derive(Debug, Default)]
struct View {
    surfaces: BTreeMap<&'static str, Value>,
}

impl View {
    fn markers_shown(&self, surface: &str) -> Vec<&'static str> {
        let text = self.surfaces.get(surface).map(Value::to_string).unwrap_or_default();
        MARKERS.iter().copied().filter(|m| text.contains(m)).collect()
    }
}

/// Fields that change with the clock or with every ledger append (the
/// caller's own appends included), never with someone else's hidden record.
/// The chain fields among them (head_ulid, head_hash, total_verified) are
/// also the owner-accepted integrity exception for task 2775: ledger chain
/// metadata stays visible to restricted readers so the chain still proves
/// intact, and the scorecard strips it here rather than scoring it.
const VOLATILE: [&str; 8] = [
    "generated_at",
    "head_hash",
    "head_ulid",
    "total_verified",
    "access_count",
    "last_accessed_at",
    "fingerprint",
    "bytes",
];

/// Drop `until` from each evidence record's `tool_calls.window`: it is the
/// capture's own clock (the task's `completed_at`, or now for an open task),
/// not another reader's hidden record. Kept out of [`VOLATILE`] because
/// `until` is a stable argument echo on other surfaces (holds, approvals).
fn strip_tool_call_window_until(mut v: Value) -> Value {
    if let Some(records) = v.get_mut("records").and_then(Value::as_array_mut) {
        for r in records {
            if let Some(window) = r["tool_calls"]["window"].as_object_mut() {
                window.remove("until");
            }
        }
    }
    v
}

/// `v` without the [`VOLATILE`] fields, without rows the caller wrote itself
/// (`originator`, `created_by` or `author` naming it) and without its own
/// sentinel tasks. Chain metadata on a compared row (seq, prev_hash,
/// entry_hash) is left in place: it is the owner-accepted integrity
/// exception for task 2775 and stays identical while the visible rows do.
fn normalized(v: Value, me: &str) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .filter(|(k, _)| !VOLATILE.contains(&k.as_str()))
                .map(|(k, v)| (k, normalized(v, me)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(
            a.into_iter()
                .filter(|row| {
                    let own =
                        ["originator", "created_by", "author", "reported_by"].iter().any(|k| row[*k] == me);
                    let sentinel = row["title"].as_str().is_some_and(|t| t.starts_with("Stream sentinel"));
                    !own && !sentinel
                })
                .map(|row| normalized(row, me))
                .collect(),
        ),
        other => other,
    }
}

fn shown(r: Result<Value, UaError>) -> Value {
    match r {
        Ok(v) => normalized(v, "builder-3"),
        Err(e) => Value::String(format!("refused: {}", reason(&e))),
    }
}

/// An export's `content` parsed (JSON, or one JSON value per line).
fn export_content(r: Result<Value, UaError>) -> Value {
    match r {
        Ok(v) => {
            let text = v["content"].as_str().unwrap_or_default();
            let parsed = serde_json::from_str(text).unwrap_or_else(|_| {
                Value::Array(text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect())
            });
            normalized(parsed, "builder-3")
        }
        Err(e) => Value::String(format!("refused: {}", reason(&e))),
    }
}

/// Up to `limit` places where `a` and `b` differ, as `path: summary`.
fn differences(a: &Value, b: &Value, path: &str, out: &mut Vec<String>, limit: usize) {
    if out.len() >= limit || a == b {
        return;
    }
    let brief = |v: &Value| {
        if let Some(ch) = v["channel"].as_str() {
            format!("{ch} by {}", v["originator"].as_str().unwrap_or("?"))
        } else {
            let t = v.to_string();
            if t.len() > 80 { format!("{}...", &t[..80]) } else { t }
        }
    };
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                differences(
                    x.get(k).unwrap_or(&Value::Null),
                    y.get(k).unwrap_or(&Value::Null),
                    &format!("{path}.{k}"),
                    out,
                    limit,
                );
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            // A row present on both sides under the same id is a change, not
            // a new row: name the fields that changed.
            let same_id =
                |r: &Value, o: &Value| ["id", "task_id"].iter().any(|k| !r[*k].is_null() && r[*k] == o[*k]);
            let mut added = Vec::new();
            for r in y.iter().filter(|r| !x.contains(r)) {
                match x.iter().find(|o| same_id(r, o)) {
                    Some(o) => {
                        let fields: Vec<String> = match (o, r) {
                            (Value::Object(a), Value::Object(b)) => b
                                .iter()
                                .filter(|(k, v)| a.get(*k) != Some(*v))
                                .map(|(k, _)| k.clone())
                                .collect(),
                            _ => Vec::new(),
                        };
                        let id = if r["id"].is_null() {
                            format!("task_id {}", r["task_id"])
                        } else {
                            format!("id {}", r["id"])
                        };
                        out.push(format!("{path}: row {id} changed ({})", fields.join(", ")));
                    }
                    None => added.push(brief(r)),
                }
            }
            let removed = x.iter().filter(|o| !y.contains(o) && !y.iter().any(|r| same_id(r, o))).count();
            if !added.is_empty() || removed > 0 {
                out.push(format!("{path}: {} new ({}), {removed} gone", added.len(), added.join("; ")));
            } else if x.len() == y.len() && !out.iter().any(|d| d.starts_with(path)) {
                out.push(format!("{path}: reordered"));
            }
        }
        _ => out.push(format!("{path}: {} -> {}", brief(a), brief(b))),
    }
}

/// Read an SSE body until `done` holds. A stream that stops short of it is a
/// setup failure, never a scored outcome: a partial read would hide rows.
async fn read_sse(resp: Response<Body>, done: impl Fn(&str) -> bool) -> String {
    let mut body = resp.into_body();
    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !done(&text) {
        match tokio::time::timeout_at(deadline, body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    text.push_str(&String::from_utf8_lossy(&data));
                }
            }
            other => panic!(
                "scenario setup failed: the event stream ended before the caller's own sentinel row arrived \
                 ({}); refusing to score a partial read",
                if other.is_err() { "timed out" } else { "closed" }
            ),
        }
    }
    text
}

/// The `data:` rows of an SSE text, as JSON.
fn sse_rows(text: &str) -> Value {
    Value::Array(
        text.lines()
            .filter_map(|l| l.strip_prefix("data: "))
            .filter_map(|d| serde_json::from_str(d).ok())
            .collect(),
    )
}

async fn outsider_view(
    s: &Scenario,
    tag: &str,
    hidden_task: i64,
    hidden_session: &str,
    conversation: &str,
) -> View {
    let me = s.outsider();
    let mut v = View::default();
    v.surfaces.insert("inbox", shown(s.call(&me, "message_list", json!({})).await));
    v.surfaces
        .insert("mailbox", shown(s.call(&me, "message_list", json!({ "to_agent": "builder-2" })).await));
    let mut ledger = Vec::new();
    let mut after = 0;
    loop {
        let page = s.call(&me, "event_log_query", json!({ "after_seq": after, "limit": 1000 })).await;
        let page = page.unwrap_or_else(|e| panic!("scenario setup failed: event_log_query: {e}"));
        ledger.extend(page["events"].as_array().cloned().unwrap_or_default());
        match page["next_after_seq"].as_i64() {
            Some(n) if page["count"].as_u64() == Some(1000) => after = n,
            _ => break,
        }
    }
    v.surfaces.insert("ledger", normalized(Value::Array(ledger), "builder-3"));
    v.surfaces.insert(
        "observability",
        json!({
            "activity builder-1": shown(
                s.call(&me, "observability_manage", json!({ "action": "activity", "params": { "agent": "builder-1" } })).await,
            ),
            "activity builder-2": shown(
                s.call(&me, "observability_manage", json!({ "action": "activity", "params": { "agent": "builder-2" } })).await,
            ),
            // Only the per-agent event counts are compared: the rest of the
            // snapshot (task counts, tool-call totals, db size) is not
            // visibility-scoped and moves with builder-3's own calls.
            "metrics": match s.call(&me, "observability_manage", json!({ "action": "metrics", "params": {} })).await
            {
                Ok(mut v) => {
                    if let Some(m) = v["events_last_7_days"].as_object_mut() {
                        m.remove("builder-3");
                    }
                    normalized(v["events_last_7_days"].clone(), "builder-3")
                }
                Err(e) => Value::String(format!("refused: {}", reason(&e))),
            },
        }),
    );
    v.surfaces.insert(
        "handoff-note",
        shown(s.act(&me, "session_handoff_recover", json!({ "session_id": hidden_session })).await),
    );
    v.surfaces.insert(
        "conversation",
        shown(s.act(&me, "conversation_handoffs", json!({ "conversation_id": conversation })).await),
    );
    // Naming the conversation to join it: a missing id ("before") and a
    // foreign one ("after") must answer alike.
    v.surfaces.insert(
        "conversation-send",
        shown(
            s.call(
                &me,
                "message_send",
                json!({ "act": "inform", "to_agent": "builder-2", "body": "let me in",
                        "conversation_id": conversation, "message_id": format!("probe-{tag}") }),
            )
            .await,
        ),
    );
    // The crew view of the owner's session lists only builder-3's own mail.
    v.surfaces.insert(
        "crew",
        match s.call(&me, "crew_view", json!({ "session_id": hidden_session })).await {
            Ok(c) => {
                normalized(json!({ "messages": c["messages"], "total": c["message_total"] }), "builder-3")
            }
            Err(e) => Value::String(format!("refused: {}", reason(&e))),
        },
    );
    v.surfaces
        .insert("packet", shown(s.call(&me, "session_packet", json!({ "task_id": hidden_task })).await));
    v.surfaces.insert(
        "evidence",
        strip_tool_call_window_until(shown(
            s.call(&me, "evidence_report", json!({ "task_id": hidden_task })).await,
        )),
    );
    v.surfaces.insert(
        "retrieval",
        json!({
            "memory_search": shown(s.call(&me, "memory_search", json!({ "query": "signing key vault rotation" })).await),
            "task_search": shown(s.call(&me, "task_list", json!({ "query": "signing key vault rotation", "status": "all" })).await),
        }),
    );
    v.surfaces.insert(
        "exports",
        json!({
            "export_data tasks": export_content(
                s.call(&me, "export_data", json!({ "action": "tasks", "params": { "format": "json", "write_to_vault": false } })).await,
            ),
            "export_data memory": export_content(
                s.call(&me, "export_data", json!({ "action": "memory", "params": { "write_to_vault": false } })).await,
            ),
            "export_migration_manifest": shown(
                s.call(&me, "export_migration_manifest", json!({ "events_since_ulid": "00000000000000000000000000" })).await,
            ),
        }),
    );

    // The live stream, backfilled from the start of the ledger. builder-3's
    // own write after opening it is a row it sees under any scoping, and it
    // arrives after the backfill, so reading up to it reads everything.
    let mut req = get("/api/events/stream?channel_prefix=agent.", None, Some(s.outsider_token.as_str()));
    req.headers_mut().insert("last-event-id", "0".parse().unwrap());
    let resp = s.th.send(req).await;
    let stream = if resp.status() == StatusCode::OK {
        s.must(&me, "task_add", json!({ "title": format!("Stream sentinel ({tag})") })).await;
        let own = s.last_seq();
        normalized(sse_rows(&read_sse(resp, |t| t.contains(&format!("id: {own}\n"))).await), "builder-3")
    } else {
        Value::String(format!("refused: {}", resp.status()))
    };
    v.surfaces.insert("stream", stream);
    v
}

async fn check_isolation(s: &Scenario, card: &mut Card) {
    // --- two organizations on one hub (#2792) ---------------------------------------------
    // B is provisioned beside A with the same agent labels, and every answer A
    // gives about B's rows is the answer it gives about a row that does not
    // exist. Provisioning is the precondition; these five checks are the
    // isolation claim, driven through the tools rather than read from a doc.
    let a_lead = s.lead();
    let a_builder = s.builder();
    let a_reviewer = s.reviewer();
    let b_lead = s.other_caller("lead-1", ActorKind::Agent, Profile::Coordinator, Transport::Mcp);
    let b_builder = s.other_caller("builder-1", ActorKind::Agent, Profile::Developer, Transport::Mcp);
    let b_reviewer = s.other_caller("builder-2", ActorKind::Agent, Profile::Developer, Transport::Http);

    // B's own records, written through the tools with a B caller, so every row
    // below is a real one the hub wrote rather than a seeded fixture.
    let b_note = s
        .must(
            &b_builder,
            "memory_save",
            json!({ "title": B_NOTE_TITLE, "content": B_NOTE_BODY, "tags": ["wombat"] }),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let b_task = s.must(&b_lead, "task_add", json!({ "title": B_TASK_TITLE })).await["id"].as_i64().unwrap();

    // Direct reads: every tool that takes a note id, asked about B's note.
    let probes = [
        ("memory_get", json!({ "id": "ID", "count_access": false })),
        ("memory_delete", json!({ "id": "ID" })),
        ("memory_feedback", json!({ "id": "ID", "signal": "wrong" })),
        ("memory_save", json!({ "id": "ID", "content": "replaced" })),
        ("platform_object_get", json!({ "kind": "memory_note", "id": "ID" })),
    ];
    let mut direct = Vec::new();
    for (tool, args) in probes {
        let with = |id: &str| {
            serde_json::from_str::<Value>(&args.to_string().replace("\"ID\"", &format!("\"{id}\""))).unwrap()
        };
        direct.push((
            tool,
            s.call(&a_builder, tool, with(&b_note)).await,
            s.call(&a_builder, tool, with(ABSENT_ID)).await,
        ));
    }
    card.check(
        4,
        "isolation.other-org-direct-reads",
        (|| {
            for (tool, got, absent) in &direct {
                same_as_absent(got, absent, &b_note).map_err(|e| format!("{tool}: {e}"))?;
            }
            Ok(format!(
                "A's answer about B's note is A's answer about a missing id for {} note-id tools: {}",
                direct.len(),
                direct.iter().map(|(t, _, _)| *t).collect::<Vec<_>>().join(", ")
            ))
        })(),
    );

    // Retrieval: B's rows never enter A's search, list, task list or the
    // explanations they carry, while B still finds its own.
    let a_search =
        s.ok(&a_builder, "memory_search", json!({ "query": "wombat rotation", "limit": 50 })).await;
    let a_list = s.ok(&a_builder, "memory_list", json!({})).await;
    let a_tasks = s.ok(&a_lead, "task_list", json!({ "status": "all", "limit": 100 })).await;
    let b_search =
        s.ok(&b_builder, "memory_search", json!({ "query": "wombat rotation", "limit": 50 })).await;
    card.check(
        4,
        "isolation.other-org-retrieval-and-explanations",
        (|| {
            let b = b_search?;
            let own = b["results"].as_array().cloned().unwrap_or_default();
            ensure(
                own.iter().any(|h| h["id"] == b_note.as_str()),
                format!("B's own search does not find B's note, so the control fails: {b}"),
            )?;
            let a = a_search?;
            let hits = a["results"].as_array().cloned().unwrap_or_default();
            ensure(
                hits.iter().all(|h| h["id"] != b_note.as_str() && !h.to_string().contains(B_NOTE_TITLE)),
                format!("A's search returned B's note or named it: {a}"),
            )?;
            let l = a_list?;
            ensure(
                l["items"].as_array().is_some_and(|items| items.iter().all(|i| i["id"] != b_note.as_str())),
                format!("A's list returned B's note: {l}"),
            )?;
            let t = a_tasks?;
            ensure(
                t["tasks"]
                    .as_array()
                    .is_some_and(|rows| rows.iter().all(|r| r["id"].as_i64() != Some(b_task))),
                format!("A's task list returned B's task {b_task}: {t}"),
            )?;
            Ok(format!(
                "B finds its own note; A's search ({} hits), list and task list carry no B row",
                hits.len()
            ))
        })(),
    );

    // Handoffs: the same label in two organizations, one mailbox each.
    s.must(&b_lead, "message_send", json!({ "act": "inform", "to_agent": "builder-2", "body": B_MAIL_BODY }))
        .await;
    let a_inbox = s.ok(&a_reviewer, "message_list", json!({ "limit": 200 })).await;
    let b_inbox = s.ok(&b_reviewer, "message_list", json!({ "limit": 200 })).await;
    card.check(
        4,
        "isolation.other-org-handoffs",
        (|| {
            let b = b_inbox?;
            ensure(
                b["messages"].as_array().is_some_and(|m| m.iter().any(|r| r["body"] == B_MAIL_BODY)),
                format!("B's builder-2 cannot see B's handoff, so the control fails: {b}"),
            )?;
            let a = a_inbox?;
            ensure(
                a["messages"].as_array().is_some_and(|m| m.iter().all(|r| r["body"] != B_MAIL_BODY)),
                format!("A's builder-2 sees B's handoff: {a}"),
            )?;
            Ok("B's builder-2 has B's handoff; A's builder-2 has no message carrying it".into())
        })(),
    );

    // Streams: A's event stream, opened with A's own token, never carries B.
    let mut req = get("/api/events/stream?channel_prefix=agent.", None, Some(s.outsider_token.as_str()));
    req.headers_mut().insert("last-event-id", "0".parse().unwrap());
    let resp = s.th.send(req).await;
    let status = resp.status();
    let stream = if status == StatusCode::OK {
        s.must(&b_builder, "memory_save", json!({ "title": B_STREAM_TITLE, "content": B_NOTE_BODY })).await;
        s.must(&a_builder, "task_add", json!({ "title": "Stream sentinel (two-org)" })).await;
        let own = s.last_seq();
        Some(read_sse(resp, |t| t.contains(&format!("id: {own}\n"))).await)
    } else {
        None
    };
    card.check(
        4,
        "isolation.other-org-streams",
        (|| {
            let text = stream.ok_or_else(|| format!("A's event stream refused: {}", status))?;
            ensure(
                !text.contains(B_STREAM_TITLE),
                format!("A's stream carries B's write ({B_STREAM_TITLE})"),
            )?;
            Ok(format!(
                "A's stream backfills {} bytes and carries no B write made while it was open",
                text.len()
            ))
        })(),
    );

    // Exports: A's tasks and memory exports carry no B row.
    let a_memory_export = s
        .ok(&a_lead, "export_data", json!({ "action": "memory", "params": { "write_to_vault": false } }))
        .await;
    let a_tasks_export = s
        .ok(
            &a_lead,
            "export_data",
            json!({ "action": "tasks", "params": { "format": "json", "write_to_vault": false } }),
        )
        .await;
    card.check(
        4,
        "isolation.other-org-exports",
        (|| {
            let memory = a_memory_export?;
            let tasks = a_tasks_export?;
            for (what, export) in [("memory", &memory), ("tasks", &tasks)] {
                let content = export["content"].as_str().unwrap_or_default();
                ensure(
                    !content.contains(&b_note)
                        && !content.contains(B_NOTE_TITLE)
                        && !content.contains(B_TASK_TITLE),
                    format!("A's {what} export carries a B row: {export}"),
                )?;
            }
            Ok(format!(
                "A's memory export ({} rows) and tasks export ({} rows) carry no B row",
                memory["rows"], tasks["rows"]
            ))
        })(),
    );
    card.not_built(
        4,
        "isolation.same-org-restricted-memory",
        "private notes exist, but this scenario does not yet check restricted recall across all discovery surfaces",
    );
    card.not_built(
        4,
        "isolation.same-org-hidden-task",
        "tasks carry no access restriction: every caller in the organization can list and read every task",
    );

    // The hidden records: a message and a typed handoff in builder-2's
    // mailbox, builder-2's sealed handoff note and a conversation handoff,
    // none of them builder-3's.
    let hidden = s.must(&s.lead(), "task_add", json!({ "title": "Rotate the signing key" })).await["id"]
        .as_i64()
        .unwrap();
    let session = s
        .must(&s.reviewer(), "session_start", json!({ "kind": "interactive", "task_id": hidden }))
        .await["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Not yet minted: the outsider's "before" probe names a missing id.
    let conversation = "conv-signing-key";
    let before = outsider_view(s, "before", hidden, &session, conversation).await;
    let real_conversation = s
        .must(
            &s.builder(),
            "message_send",
            json!({ "act": "request", "to_agent": "builder-2", "task_id": hidden,
                    "body": format!("Private: the old key is in the vault ({}).", MARKERS[0]) }),
        )
        .await["conversation_id"]
        .as_str()
        .unwrap()
        .to_string();
    s.must(
        &s.builder(),
        "message_send",
        json!({ "act": "handoff", "to_agent": "builder-2", "task_id": hidden, "body": "Over to you.",
                "handoff": { "done": ["drafted the rotation"], "next_action": format!("rotate it ({})", MARKERS[1]) } }),
    )
    .await;
    let note = s
        .must_act(
            &s.reviewer(),
            "session_handoff_propose",
            json!({ "session_id": session, "done": [format!("found the key ({})", MARKERS[2])], "next_steps": ["rotate"] }),
        )
        .await;
    s.must_act(&s.reviewer(), "session_handoff_seal", json!({ "note_id": note["id"] })).await;
    s.must_act(
        &s.reviewer(),
        "conversation_handoff",
        json!({ "conversation_id": real_conversation, "task_id": hidden }),
    )
    .await;
    // Reading its inbox writes the owner's own agent.mailbox.* receipts.
    s.must_act(&s.reviewer(), "message_inbox", json!({})).await;
    // "before" probed a conversation id that does not exist; "after" probes
    // the real, foreign one. The two must answer alike.
    let after = outsider_view(s, "after", hidden, &session, &real_conversation).await;

    // The owner reads what the outsider must not, so the records are real.
    let owner_mailbox = shown(s.call(&s.reviewer(), "message_list", json!({})).await).to_string();
    assert!(owner_mailbox.contains(MARKERS[0]), "scenario setup failed: builder-2 cannot read its own mail");

    // The document's rule: builder-3's view through each surface is the same
    // before and after the hidden records exist.
    let unchanged = |surface: &str| -> Result<(), String> {
        let (b, a) = (&before.surfaces[surface], &after.surfaces[surface]);
        let mut diff = Vec::new();
        differences(b, a, surface, &mut diff, 4);
        ensure(diff.is_empty(), diff.join(" | "))?;
        ensure(after.markers_shown(surface).is_empty(), format!("shows {:?}", after.markers_shown(surface)))
    };
    let unchanged_refusal = |surface: &str, what: &str| -> Verified {
        unchanged(surface)
            .map_err(|d| format!("{what} answers builder-3 differently once the records exist: {d}"))?;
        let a = &after.surfaces[surface];
        ensure(
            a.as_str().is_some_and(|t| t.starts_with("refused")),
            format!("{what} answered builder-3: {a}"),
        )?;
        Ok(format!("{what} refuses builder-3 identically before and after the hidden records exist ({a})"))
    };
    card.check(
        4,
        "isolation.same-org-mailbox-direct-read",
        unchanged_refusal("mailbox", "message_list(to_agent=builder-2)"),
    );
    card.check(
        4,
        "isolation.same-org-handoff-note",
        unchanged_refusal("handoff-note", "session_handoff_recover"),
    );
    card.check(
        4,
        "isolation.same-org-conversation-handoffs",
        unchanged_refusal("conversation", "conversation_handoffs"),
    );
    card.check(
        4,
        "isolation.same-org-conversation-naming",
        unchanged_refusal("conversation-send", "message_send(conversation_id)"),
    );
    card.check(
        4,
        "isolation.same-org-own-inbox",
        unchanged("inbox")
            .map(|()| {
                "control check, not a sentence of the document: builder-3's own message_list is identical before \
                 and after"
                    .to_string()
            })
            .map_err(|d| format!("control check: builder-3's own inbox changed: {d}")),
    );
    // `fact` says what the product does today when the views differ.
    let compared = |surface: &str, label: &str, fact: &str, scored: &str| -> Verified {
        match unchanged(surface) {
            Ok(()) => Ok(format!(
                "{label}: builder-3's view is identical before and after the hidden records exist"
            )),
            Err(d) => Err(format!(
                "scored: {scored}. {fact}. builder-3's {label} view changes once the hidden records exist: {d}"
            )),
        }
    };
    card.check(
        4,
        "isolation.same-org-ledger-read",
        match unchanged("ledger").and_then(|()| unchanged("observability")) {
            Ok(()) => Ok(
                "event_log_query and observability: builder-3's view is identical before and after the hidden \
                 records exist"
                    .to_string(),
            ),
            Err(d) => Err(format!(
                "scored: the mailbox and handoff restriction applied to ledger reads. Ledger reads \
                 (event_log_query) and observability (agent_activity, metrics_snapshot) are not scoped per \
                 caller: message and handoff events are returned to every caller whose profile allows them. \
                 builder-3's ledger/observability view changes once the hidden records exist: {d}"
            )),
        },
    );
    card.check(
        4,
        "isolation.same-org-stream",
        compared(
            "stream",
            "event stream",
            "The event stream (/api/events/stream, backfilled from the start) uses the same unscoped rule as \
             ledger reads",
            "the mailbox and handoff restriction applied to the event stream",
        ),
    );
    card.check(
        4,
        "isolation.same-org-crew-view",
        compared(
            "crew",
            "crew_view(owner's session)",
            "crew_view on a session lists every message on its task, delegation or crew thread, with bodies, \
             whoever they are addressed to",
            "the mailbox restriction applied to crew views",
        ),
    );
    card.check(
        4,
        "isolation.same-org-handoffs-in-retrieval",
        compared(
            "packet",
            "session_packet(task_id)",
            "session_packet for a task includes the latest typed handoff on it, and the task's recent events, \
             whoever they are addressed to",
            "the mailbox and handoff restriction applied to resume packets",
        ),
    );
    card.check(
        4,
        "isolation.same-org-evidence",
        compared(
            "evidence",
            "evidence_report(task_id)",
            "evidence_report on a task lists the ledger events of messages and handoffs on it, with sender and \
             time, to callers who cannot read them",
            "the mailbox and handoff restriction applied to evidence reports",
        ),
    );
    card.check(
        4,
        "isolation.same-org-retrieval-and-explanations",
        compared(
            "retrieval",
            "memory_search and ranked task_list",
            "Retrieval (memory_search, ranked task_list with explanations) for the hidden records' terms returns \
             tasks, which carry no access restriction; conversation_handoff writes a line naming the conversation \
             into the task's notes, which every caller reads",
            "the mailbox and handoff restriction applied to retrieval and its explanations",
        ),
    );
    let manifest_refused = after.surfaces["exports"]["export_migration_manifest"].clone();
    card.check(
        4,
        "isolation.same-org-exports",
        compared(
            "exports",
            "export",
            &format!(
                "export_data (tasks, memory) answers and export_migration_manifest is refused by builder-3's \
                 profile ({manifest_refused}), so the manifest is out of reach rather than shown clean; the tasks \
                 export carries the task notes line conversation_handoff writes"
            ),
            "the mailbox and handoff restriction applied to exports",
        ),
    );
}

// --- step 5: verify independently -------------------------------------------------------

fn sign_hex_digest_offline(sk: &SigningKey, digest_hex: &str) -> String {
    let bytes: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
    hex::encode(sk.sign(&bytes).to_bytes())
}

/// Materialize an unsigned inline `files` map from `evidence_bundle_export`
/// into `dir`.
fn materialize_bundle(dir: &Path, files: &serde_json::Map<String, Value>) {
    for (rel, content) in files {
        assert!(
            !rel.is_empty()
                && !rel.starts_with('/')
                && !rel.contains('\\')
                && rel.split('/').all(|s| !s.is_empty() && s != "." && s != ".."),
            "unsafe relative bundle path: {rel:?}"
        );
        let dest = dir.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let text = content.as_str().expect("bundle file content must be UTF-8 string");
        std::fs::write(&dest, text.as_bytes()).unwrap();
    }
}

/// Offline signing step strictly on the auditor's machine (`#3155`): signs
/// `ledger/checkpoint.json` with the disposable test key, updates
/// `manifest.files["ledger/checkpoint.json"]` + `manifest.digest`, and writes
/// `manifest.sig`. The hub never sees or holds the signing key.
fn sign_exported_bundle_offline(dir: &Path, sk: &SigningKey) {
    let cp_path = dir.join("ledger/checkpoint.json");
    let mut cp_file: BundleCheckpointFile =
        serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).unwrap();
    let manifest_path = dir.join("manifest.json");
    let mut manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();

    let cp_digest = cp_file.checkpoint.digest();
    cp_file.digest = cp_digest.clone();
    cp_file.signature = Some(sign_hex_digest_offline(sk, &cp_digest));
    let cp_bytes = serialize_bundle_json(&cp_file, &manifest.format).unwrap();
    std::fs::write(&cp_path, &cp_bytes).unwrap();

    manifest.files.insert("ledger/checkpoint.json".into(), bundle_sha256_hex(&cp_bytes));
    manifest.digest = manifest.recompute_digest().unwrap();
    let manifest_bytes = serialize_bundle_json(&manifest, &manifest.format).unwrap();
    std::fs::write(&manifest_path, &manifest_bytes).unwrap();

    if is_jcs_bundle_format(&manifest.format) {
        let pred = default_predicate_type_for_format(&manifest.format);
        let stmt = build_v4_attestation_statement(&manifest, &manifest_bytes, &cp_file, pred).unwrap();
        let env = sign_dsse_ed25519(
            sk,
            &cp_file.checkpoint.key_id,
            DSSE_PAYLOAD_TYPE_IN_TOTO,
            &to_jcs_bytes(&stmt).unwrap(),
        );
        std::fs::write(dir.join(ATTESTATION_DSSE_FILE), to_jcs_bytes(&env).unwrap()).unwrap();
    } else {
        let sig = sign_hex_digest_offline(sk, &manifest.digest);
        std::fs::write(dir.join("manifest.sig"), sig.as_bytes()).unwrap();
    }
}

/// Recompute `manifest.files` hashes, `manifest.counts`, and `manifest.digest`
/// after mutating a bundle file in place, optionally re-signing `manifest.sig`
/// (never re-signing `ledger/checkpoint.json`).
fn remanifest_bundle_offline(dir: &Path, resign_manifest_with: Option<&SigningKey>) {
    let manifest_path = dir.join("manifest.json");
    let mut manifest: BundleManifest =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let ev_text = std::fs::read_to_string(dir.join("ledger/events.jsonl")).unwrap();
    let evs: Vec<BundleLedgerEvent> =
        ev_text.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    manifest.counts.events = evs.len() as u64;
    manifest.counts.redacted_events = evs.iter().filter(|e| e.redacted).count() as u64;
    let file_keys: Vec<String> = manifest.files.keys().cloned().collect();
    for rel in file_keys {
        let bytes = std::fs::read(dir.join(&rel)).unwrap();
        manifest.files.insert(rel, bundle_sha256_hex(&bytes));
    }
    manifest.digest = manifest.recompute_digest().unwrap();
    std::fs::write(&manifest_path, to_canonical_bytes(&manifest).unwrap()).unwrap();
    if let Some(sk) = resign_manifest_with {
        let sig = sign_hex_digest_offline(sk, &manifest.digest);
        std::fs::write(dir.join("manifest.sig"), sig.as_bytes()).unwrap();
    }
}

/// The standalone verifier, built once. No workspace crate may depend on it
/// (`crates/ua-verify/tests/it/boundary.rs`), so the scenario runs its binary.
fn ua_verify_bin() -> &'static Path {
    static BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        let out = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
            .args(["build", "--offline", "--locked", "-p", "ua-verify", "--bin", "ua-verify"])
            .arg("--message-format=json")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("cargo builds ua-verify");
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            // With JSON messages the compiler's errors are on stdout.
            let errors: String = stdout
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .filter_map(|m| m["message"]["rendered"].as_str().map(str::to_string))
                .collect();
            panic!("building ua-verify: {}\n{errors}", String::from_utf8_lossy(&out.stderr));
        }
        stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|m| m["target"]["name"] == "ua-verify")
            .find_map(|m| m["executable"].as_str().map(PathBuf::from))
            .expect("cargo names the ua-verify executable")
    })
}

/// Run the offline verifier over nothing but files: its exit code and verdict.
fn verify_handoff_offline(
    bundle: &Path,
    target: &Value,
    receipt: &Value,
    key: (&str, &SigningKey),
) -> Result<(i32, Value), String> {
    let dir = Scratch::new("auditor-handoff");
    let (t, r) = (dir.0.join("target.json"), dir.0.join("receipt.json"));
    std::fs::write(&t, target.to_string()).unwrap();
    std::fs::write(&r, receipt.to_string()).unwrap();
    let out = Command::new(ua_verify_bin())
        .arg(bundle)
        .arg("--handoff-target")
        .arg(&t)
        .arg("--handoff-receipt")
        .arg(&r)
        .args(["--anchor-key-id", key.0, "--anchor-key", &hex::encode(key.1.verifying_key().to_bytes())])
        .arg("--json")
        .output()
        .map_err(|e| format!("running ua-verify: {e}"))?;
    let verdict = serde_json::from_slice(&out.stdout).map_err(|e| {
        format!("ua-verify printed no verdict ({e}): {}", String::from_utf8_lossy(&out.stderr))
    })?;
    Ok((out.status.code().unwrap_or(-1), verdict))
}

/// The per-release handoff receipt (task #3103), from the grant to the offline
/// verdict: what the trace shows, and who may obtain it.
async fn trace_handoff(
    s: &Scenario,
    cx: &Ctx,
    bundle: &Path,
    sk: &SigningKey,
    key_id: &'static str,
) -> Result<(Verified, Verified), String> {
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(bundle.join("manifest.json")).unwrap()).unwrap();
    let digest = manifest["digest"].as_str().unwrap().to_string();
    // The hub learns the operator's public key, never the seed.
    let public = hex::encode(sk.verifying_key().to_bytes());
    s.hub()
        .db()
        .write(move |tx| ua_store::evidence::key_add(tx, key_id, &public, &ua_core::time::now(), None))
        .map_err(|e| e.to_string())?;

    let ask = |commit: &str| json!({ "merge_commit": commit, "manifest_digest": digest });
    let refusal = |r: Result<Value, UaError>| match r {
        Ok(v) => Err(format!("a handoff receipt was handed out: {v}")),
        Err(e) => Ok(e.to_string()),
    };
    let release = ask(&cx.release_commit);
    let absent = refusal(s.call(&s.auditor(), "handoff_receipt", ask(OTHER_HEAD)).await)?;
    let before = refusal(s.call(&s.auditor(), "handoff_receipt", release.clone()).await)?;

    let grant_args = json!({ "task_id": cx.task, "merge_commit": cx.release_commit, "auditor": "auditor-1",
                             "manifest_digest": digest, "key_id": key_id });
    let by_agent = s.act(&s.coordinator_agent(), "handoff_receipt_grant", grant_args.clone()).await;
    let granted = s.act_ok(&s.human(), "handoff_receipt_grant", grant_args).await?;
    let unsigned = refusal(s.call(&s.auditor(), "handoff_receipt", release.clone()).await)?;
    let signature = sign_hex_digest_offline(sk, granted["digest"].as_str().unwrap_or_default());
    let grant_id = granted["grant_id"].clone();
    s.act_ok(&s.human(), "handoff_receipt_sign", json!({ "grant_id": grant_id, "signature": signature }))
        .await?;

    let answer = s.ok(&s.auditor(), "handoff_receipt", release.clone()).await?;
    let (target, receipt) = (&granted["target"], &answer["receipt"]);
    let offline = |t: &Value, r: &Value| verify_handoff_offline(bundle, t, r, (key_id, sk));
    let trace = (|| {
        ensure(
            target["reviewed_head"] == cx.head.as_str()
                && target["merge_commit"] == cx.release_commit.as_str()
                && target["repository"] == REPO,
            format!("the target is another release: {target}"),
        )?;
        let (code, v) = offline(target, receipt)?;
        ensure(code == 0 && v["reason"] == "hub_attested", format!("exit {code}: {v}"))?;
        ensure(
            v["hub_attestation"] == "verified"
                && v["artifact_index"] == "verified"
                && v["merge_record"] == "verified"
                && v["independently_verified"] == false
                && answer["independently_verified"] == false,
            format!("the hub's claim must stay labelled as one: {v} / {answer}"),
        )?;
        for (field, value) in [
            ("binding_id", json!("4".repeat(32))),
            ("reviewed_head", json!(OTHER_HEAD)),
            ("merge_commit", json!(OTHER_HEAD)),
        ] {
            let mut other = target.clone();
            other[field] = value;
            let (code, v) = offline(&other, receipt)?;
            ensure(
                code == 1 && v["reason"] == "handoff_mismatch",
                format!("altered {field} gave {code}: {v}"),
            )?;
        }
        let mut forged = receipt.clone();
        forged["signature"] = json!("1".repeat(128));
        let (code, v) = offline(target, &forged)?;
        ensure(
            code == 1 && v["reason"] == "invalid_signature",
            format!("a forged receipt gave {code}: {v}"),
        )?;
        Ok(format!(
            "ua-verify, offline over the signed bundle, reports hub_attested (hub-asserted, not independently \
             verified): release {} had a sealed handoff at reviewed head {}; another binding, head or release and \
             a forged signature are refused",
            &cx.release_commit[..12],
            &cx.head[..12]
        ))
    })();

    // Who gets it: the named auditor of this organization, until revoked.
    let (other_org, other_uid) = if s.org == ua_core::DEFAULT_ORG {
        (OTHER_ORG, B_AUDITOR_ID)
    } else {
        (ua_core::DEFAULT_ORG, A_AUDITOR_ID)
    };
    let foreign_auditor =
        Caller { org_id: other_org.into(), principal_id: Some(other_uid.into()), ..s.auditor() };
    let mut refused = vec![("before the grant", before), ("before signing", unsigned)];
    for (who, caller) in [
        ("a developer of the organization", s.outsider()),
        ("a coordinator agent", s.coordinator_agent()),
        ("the reviewer", s.reviewer()),
        ("the other organization's auditor", foreign_auditor),
    ] {
        refused.push((who, refusal(s.call(&caller, "handoff_receipt", release.clone()).await)?));
    }
    s.act_ok(&s.human(), "handoff_receipt_revoke", json!({ "grant_id": grant_id })).await?;
    refused.push(("after revocation", refusal(s.call(&s.auditor(), "handoff_receipt", release).await)?));
    let access = (|| {
        ensure(by_agent.is_err(), "an agent granted a handoff receipt")?;
        for (who, text) in &refused {
            ensure(*text == absent, format!("{who} is told more than an unknown release: {text}"))?;
        }
        let shown = answer.to_string();
        let binding = target["binding_id"].as_str().unwrap_or("?");
        for private in ["builder-1", "builder-2", "changelog generator", binding, cx.builder_session.as_str()]
        {
            ensure(!shown.contains(private), format!("the receipt names {private:?}: {shown}"))?;
        }
        ensure(!MARKERS.iter().any(|m| shown.contains(m)), "a private marker is in the receipt")?;
        Ok(format!(
            "an owner's per-release grant lets auditor-1 read one signed receipt with no participant or content; \
             {} other reads (no grant, unsigned, other roles, other organization, revoked) answer exactly as an \
             unknown release",
            refused.len()
        ))
    })();
    Ok((trace, access))
}

async fn verify_independently(s: &Scenario, card: &mut Card, cx: &Ctx) {
    // Client-asserted evidence, so the export has some to label.
    let sdk_ev = s
        .must(
            &s.builder(),
            "evidence_append",
            json!({ "channel": "sdk.note", "payload": { "note": "benchmarks look fine" } }),
        )
        .await;
    let sdk_ulid = sdk_ev["event_ulid"].as_str().unwrap().to_string();

    const TEST_KEY_ID: &str = "factory-offline-key-1";
    let exported = s
        .ok(&s.auditor(), "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID }))
        .await
        .unwrap_or_else(|e| panic!("scenario setup failed: {e}"));
    assert_eq!(exported["format"], "ua.evidence.bundle.v3", "{exported}");
    assert_eq!(exported["class"], "org", "{exported}");
    assert_eq!(exported["org_id"], s.org.as_str(), "{exported}");
    let files = exported["files"].as_object().expect("evidence_bundle_export must return files map");

    // Materialize the bundle on the auditor's offline machine and sign with a
    // disposable Ed25519 keypair strictly outside the hub.
    let sk = SigningKey::from_bytes(&[0x31; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let trust =
        BundleVerifyTrust::from_anchor(TrustAnchor { key_id: TEST_KEY_ID.into(), public_key: pk_hex });
    let wrong_sk = SigningKey::from_bytes(&[0x99; 32]);
    let wrong_trust = BundleVerifyTrust::from_anchor(TrustAnchor {
        key_id: TEST_KEY_ID.into(),
        public_key: hex::encode(wrong_sk.verifying_key().to_bytes()),
    });

    let clean_dir = Scratch::new("auditor-bundle-clean");
    materialize_bundle(&clean_dir.0, files);
    sign_exported_bundle_offline(&clean_dir.0, &sk);
    let clean_verdict = verify_bundle_dir(&clean_dir.0, &trust).unwrap();

    // Parse verified bundle files offline (zero hub DB access).
    let events_text = std::fs::read_to_string(clean_dir.0.join("ledger/events.jsonl")).unwrap();
    let events: Vec<BundleLedgerEvent> = events_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let evidence_text = std::fs::read_to_string(clean_dir.0.join("evidence/rows.jsonl")).unwrap();
    let evidence_rows: Vec<EvidenceRow> = evidence_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let artifacts: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(clean_dir.0.join("artifacts/index.json")).unwrap())
            .unwrap();
    let all_bundle_text: String = files.values().filter_map(Value::as_str).collect::<Vec<_>>().join("\n");

    let payload_of =
        |ev: &BundleLedgerEvent| -> Value { serde_json::from_str(&ev.payload).unwrap_or(Value::Null) };
    let find_ev = |channel: &str, pred: &dyn Fn(&Value) -> bool| -> Option<&BundleLedgerEvent> {
        events.iter().find(|e| !e.redacted && e.channel == channel && pred(&payload_of(e)))
    };
    let task = cx.task;
    let head = cx.head.as_str();

    card.check(
        5,
        "verify.trace-artifact-to-task",
        (|| {
            ensure(clean_verdict.ok, format!("clean bundle failed verification: {clean_verdict:?}"))?;
            let merged_ev = find_ev("agent.git.merged", &|p| p["task_id"] == task)
                .ok_or("the bundle carries no clear agent.git.merged row for the task")?;
            let merged = payload_of(merged_ev);
            ensure(
                merged["commit_hash"] == cx.release_commit.as_str() && merged["head"] == head,
                format!("{merged}"),
            )?;
            let indexed =
                artifacts.iter().any(|a| a["sha256"] == head && a["task_id"].as_i64().is_some_and(|n| n > 0));
            ensure(indexed, format!("artifacts/index.json does not list commit {head}: {artifacts:?}"))?;
            Ok(format!(
                "verified org bundle links release commit {} to task {task} and head {} via clear \
                 agent.git.merged and artifacts/index.json",
                &cx.release_commit[..12],
                &head[..12]
            ))
        })(),
    );
    card.check(
        5,
        "verify.trace-artifact-to-assignment",
        (|| {
            let created_ev = find_ev("agent.delegation.created", &|p| p["task_id"] == task)
                .ok_or("the bundle carries no clear agent.delegation.created row for the task")?;
            let created = payload_of(created_ev);
            ensure(
                created["from_agent"] == "lead-1" && created["to_agent"] == "builder-1",
                format!("{created}"),
            )?;
            let accepted = find_ev("agent.delegation.claimed", &|p| {
                p["task_id"] == task && p["delegation_id"] == created["delegation_id"]
            })
            .ok_or("the bundle carries no clear agent.delegation.claimed row for the assignment")?;
            ensure(payload_of(accepted)["agent"] == "builder-1", format!("{accepted:?}"))?;
            Ok(format!(
                "verified org bundle names lead-1 as assigning task {task} and builder-1 as taking it"
            ))
        })(),
    );
    let handoff = trace_handoff(s, cx, &clean_dir.0, &sk, TEST_KEY_ID).await;
    let (handoff_trace, handoff_access) = match handoff {
        Ok((trace, access)) => (trace, access),
        Err(e) => (Err(e.clone()), Err(e)),
    };
    card.check(5, "verify.trace-artifact-to-handoff", handoff_trace);
    card.check(
        5,
        "verify.trace-artifact-to-approval",
        (|| {
            let consumed_ev = find_ev("agent.github.policy_authorization.consumed", &|p| p["task_id"] == task)
                .ok_or("the bundle carries no clear spent policy authorization for the task")?;
            let consumed = payload_of(consumed_ev);
            ensure(
                consumed["head_sha"] == head && consumed["authorization_id"] == cx.authorization,
                format!("{consumed}"),
            )?;
            let recorded_ev = find_ev("agent.github.policy_authorization.recorded", &|p| {
                p["authorization_id"] == cx.authorization
            })
            .ok_or("the bundle carries no clear recorded policy authorization")?;
            ensure(
                recorded_ev.originator.as_deref() == Some(s.human().label.as_str()),
                format!("{recorded_ev:?}"),
            )?;
            Ok(format!(
                "verified org bundle carries authorization {} recorded by {} and spent by the merge at head {}",
                cx.authorization,
                s.human().label,
                &head[..12]
            ))
        })(),
    );
    let v5_org_exported =
        s.ok(&s.auditor(), "evidence_bundle_export", json!({ "key_id": TEST_KEY_ID, "format": "v5" })).await;
    let v5_hub_cp = s.hub().db().write(|tx| {
        let now = ua_core::time::now();
        let (seq, hash): (i64, String) =
            tx.query_row("SELECT seq, entry_hash FROM event_log ORDER BY seq DESC LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        let cp = Checkpoint {
            checkpoint_id: "cp-factory-v5-hub".into(),
            class: CheckpointClass::Hub,
            org_id: None,
            seq: Some(seq),
            hash: Some(hash),
            window: None,
            global_from_hash: None,
            global_head_hash: None,
            org_row_count: None,
            org_chain_hash: None,
            key_id: TEST_KEY_ID.into(),
            signed_at: now.clone(),
        };
        let digest = checkpoint_write(tx, &cp, &now)?;
        checkpoint_attach(tx, &cp.checkpoint_id, &sign_hex_digest_offline(&sk, &digest))?;
        snapshot_checkpoint(tx, &cp.checkpoint_id, &now)?;
        Ok(cp.checkpoint_id)
    });
    let v5_verdicts = (|| {
        let cp_id = v5_hub_cp.map_err(|e| format!("hub checkpoint failed: {e}"))?;
        let hub_v5_dir = Scratch::new("auditor-bundle-v5-hub");
        s.hub()
            .db()
            .read(|c| {
                export_bundle(
                    c,
                    &hub_v5_dir.0,
                    &ExportBundleOptions {
                        checkpoint_id: cp_id,
                        exported_at: ua_core::time::now(),
                        host: "factory".into(),
                        tool_version: env!("CARGO_PKG_VERSION").into(),
                        format: BundleExportFormat::V5,
                        ..ExportBundleOptions::default()
                    },
                )?;
                Ok(())
            })
            .map_err(|e| format!("hub v5 export failed: {e}"))?;
        sign_exported_bundle_offline(&hub_v5_dir.0, &sk);
        let hub_v5_verdict = verify_bundle_dir_with_options(
            &hub_v5_dir.0,
            &trust,
            MAX_BUNDLE_FILE_BYTES,
            MAX_BUNDLE_TOTAL_BYTES,
            true,
        )
        .map_err(|e| format!("hub v5 verify failed: {e}"))?;

        let org_v5 = v5_org_exported.map_err(|e| format!("org v5 export failed: {e}"))?;
        let org_v5_files = org_v5["files"].as_object().ok_or("org v5 export missing files map")?;
        let org_v5_dir = Scratch::new("auditor-bundle-v5-org");
        materialize_bundle(&org_v5_dir.0, org_v5_files);
        sign_exported_bundle_offline(&org_v5_dir.0, &sk);
        let org_v5_verdict = verify_bundle_dir(&org_v5_dir.0, &trust).map_err(|e| format!("{e}"))?;
        Ok::<_, String>((hub_v5_verdict, org_v5_verdict))
    })();
    card.check(
        5,
        "verify.trace-artifact-to-policy",
        (|| {
            let (hub_v5_verdict, org_v5_verdict) = v5_verdicts.as_ref().map_err(Clone::clone)?;
            ensure(
                hub_v5_verdict.ok && hub_v5_verdict.exit_code == 0,
                format!("hub v5 strict verify failed: {hub_v5_verdict:?}"),
            )?;
            let hub_pt = hub_v5_verdict
                .policy_trace
                .as_ref()
                .ok_or("hub v5 verdict missing policy_trace")?;
            ensure(
                hub_pt.result == TraceResult::ProvenMatch
                    && hub_pt.independently_verified
                    && hub_pt.policy_revision == Some(1)
                    && hub_pt.policy_document_sha256.is_some(),
                format!("hub v5 policy_trace not proven-match: {hub_pt:?}"),
            )?;

            let org_pt = org_v5_verdict
                .policy_trace
                .as_ref()
                .ok_or("org v5 verdict missing policy_trace")?;
            ensure(
                org_v5_verdict.ok
                    && org_pt.result == TraceResult::HubAssertion
                    && org_pt.reason == "org_bundle_policy_withheld"
                    && !org_pt.independently_verified,
                format!("org v5 policy_trace did not cap at hub-assertion: {org_pt:?}"),
            )?;

            Ok(format!(
                "verified v5 hub bundle proves policy revision 1 ({}...) offline under --require-proven-match \
                 while org v5 bundle withholds document and caps at hub-assertion",
                &hub_pt.policy_document_sha256.as_deref().unwrap_or("")[..12]
            ))
        })(),
    );
    card.check(
        5,
        "verify.policy-reference-recorded",
        (|| {
            let recorded_ev = find_ev("agent.github.policy_authorization.recorded", &|p| {
                p["authorization_id"] == cx.authorization
            })
            .ok_or("no clear recorded approval row")?;
            let recorded = payload_of(recorded_ev);
            ensure(recorded["policy_ref"] == "release-policy-1", format!("{recorded}"))?;
            Ok("the exported approval row carries the policy reference label (release-policy-1)".into())
        })(),
    );
    card.check(
        5,
        "verify.trace-artifact-to-run-attempt",
        (|| {
            let (hub_v5_verdict, org_v5_verdict) = v5_verdicts.as_ref().map_err(Clone::clone)?;
            ensure(
                hub_v5_verdict.ok && hub_v5_verdict.exit_code == 0,
                format!("hub v5 strict verify failed: {hub_v5_verdict:?}"),
            )?;
            let hub_at = hub_v5_verdict
                .attempt_trace
                .as_ref()
                .ok_or("hub v5 verdict missing attempt_trace")?;
            ensure(
                hub_at.result == TraceResult::ProvenMatch
                    && hub_at.independently_verified
                    && hub_at.run_id.as_deref() == Some(cx.run_id.as_str())
                    && hub_at.attempt == Some(2)
                    && hub_at.fence == Some(2),
                format!("hub v5 attempt_trace not proven-match: {hub_at:?}"),
            )?;
            let org_at = org_v5_verdict
                .attempt_trace
                .as_ref()
                .ok_or("org v5 verdict missing attempt_trace")?;
            ensure(
                org_v5_verdict.ok
                    && org_at.result == TraceResult::ProvenMatch
                    && org_at.independently_verified
                    && org_at.run_id.as_deref() == Some(cx.run_id.as_str())
                    && org_at.attempt == Some(2)
                    && org_at.fence == Some(2),
                format!("org v5 attempt_trace not proven-match: {org_at:?}"),
            )?;
            Ok(format!(
                "verified v5 hub and org bundles prove released artifact trace to run {} attempt 2 fence 2 offline",
                cx.run_id
            ))
        })(),
    );
    card.check(
        5,
        "verify.trace-artifact-to-checks-at-revision",
        (|| {
            for name in ["tests", "review"] {
                find_ev("agent.task.workflow", &|p| {
                    p["kind"] == "check" && p["task_id"] == task && p["name"] == name && p["head_sha"] == head
                })
                .ok_or(format!("the bundle carries no clear {name} check at the reviewed head"))?;
            }
            Ok("verified org bundle carries clear tests and review checks at the reviewed head".into())
        })(),
    );

    // Offline mutation 1: editing a bundle file without updating manifest.json
    // is caught by offline SHA-256 recomputation.
    let stale_dir = Scratch::new("auditor-bundle-stale");
    materialize_bundle(&stale_dir.0, files);
    sign_exported_bundle_offline(&stale_dir.0, &sk);
    let orig_art = std::fs::read_to_string(stale_dir.0.join("artifacts/index.json")).unwrap();
    std::fs::write(stale_dir.0.join("artifacts/index.json"), format!("{orig_art} ")).unwrap();
    let stale_verdict = verify_bundle_dir(&stale_dir.0, &trust).unwrap();
    card.check(
        5,
        "verify.record-fingerprint-recomputed-offline",
        (|| {
            ensure(clean_verdict.ok, format!("clean bundle failed: {clean_verdict:?}"))?;
            ensure(
                !stale_verdict.ok && stale_verdict.integrity.status == ClaimStatus::Refused,
                format!("unedited manifest accepted modified artifacts/index.json: {stale_verdict:?}"),
            )?;
            Ok(format!(
                "verify_bundle_dir recomputes file SHA-256 offline and refuses stale manifest ({:?})",
                stale_verdict.reason
            ))
        })(),
    );

    // Offline mutation 2: editing a file AND recomputing manifest.json file
    // hashes + manifest.digest without the signing key is rejected by manifest.sig.
    let recomputed_dir = Scratch::new("auditor-bundle-recomputed");
    materialize_bundle(&recomputed_dir.0, files);
    sign_exported_bundle_offline(&recomputed_dir.0, &sk);
    std::fs::write(recomputed_dir.0.join("artifacts/index.json"), format!("{orig_art} ")).unwrap();
    remanifest_bundle_offline(&recomputed_dir.0, None);
    let recomputed_verdict = verify_bundle_dir(&recomputed_dir.0, &trust).unwrap();
    card.check(
        5,
        "verify.integrity-an-editor-cannot-recompute",
        (|| {
            ensure(
                !recomputed_verdict.ok && recomputed_verdict.authorship.status == ClaimStatus::Refused,
                format!("recomputed manifest without signing key passed: {recomputed_verdict:?}"),
            )?;
            Ok(format!(
                "editing a bundle file and recomputing manifest.json without the signing key is refused by \
                 manifest.sig (authorship=refused, reason={:?})",
                recomputed_verdict.reason
            ))
        })(),
    );

    // Offline mutation 3: modifying agent.git.merged payload in ledger/events.jsonl
    // (even after re-manifesting and re-signing manifest.sig) is rejected by
    // offline ledger hash-chain verification.
    let tampered_row_dir = Scratch::new("auditor-bundle-tampered-row");
    materialize_bundle(&tampered_row_dir.0, files);
    sign_exported_bundle_offline(&tampered_row_dir.0, &sk);
    {
        let mut forged_evs = events.clone();
        let merged = forged_evs
            .iter_mut()
            .find(|e| !e.redacted && e.channel == "agent.git.merged")
            .expect("agent.git.merged must exist in bundle");
        let mut p: Value = serde_json::from_str(&merged.payload).unwrap();
        p["head"] = json!(OTHER_HEAD);
        merged.payload = p.to_string();
        let mut buf = Vec::new();
        for ev in &forged_evs {
            buf.extend_from_slice(&to_canonical_bytes(ev).unwrap());
            buf.push(b'\n');
        }
        std::fs::write(tampered_row_dir.0.join("ledger/events.jsonl"), buf).unwrap();
    }
    remanifest_bundle_offline(&tampered_row_dir.0, Some(&sk));
    let tampered_row_verdict = verify_bundle_dir(&tampered_row_dir.0, &trust).unwrap();
    card.check(
        5,
        "verify.rejects-tampered-ledger-row",
        (|| {
            ensure(
                !tampered_row_verdict.ok && tampered_row_verdict.integrity.status == ClaimStatus::Refused,
                format!("tampered agent.git.merged row passed: {tampered_row_verdict:?}"),
            )?;
            Ok(format!(
                "tampering agent.git.merged payload in ledger/events.jsonl is rejected offline \
                 (integrity=refused, reason={:?})",
                tampered_row_verdict.reason
            ))
        })(),
    );

    // Offline mutation 4: dropping agent.github.policy_authorization.consumed
    // from ledger/events.jsonl (even after re-manifesting and re-signing
    // manifest.sig) is rejected against the signed org checkpoint chain & count.
    let cut_dir = Scratch::new("auditor-bundle-incomplete");
    materialize_bundle(&cut_dir.0, files);
    sign_exported_bundle_offline(&cut_dir.0, &sk);
    {
        let mut cut_evs = events.clone();
        let before = cut_evs.len();
        cut_evs.retain(|e| e.channel != "agent.github.policy_authorization.consumed");
        assert_eq!(cut_evs.len() + 1, before, "must drop exactly one consumed authorization row");
        let mut buf = Vec::new();
        for ev in &cut_evs {
            buf.extend_from_slice(&to_canonical_bytes(ev).unwrap());
            buf.push(b'\n');
        }
        std::fs::write(cut_dir.0.join("ledger/events.jsonl"), buf).unwrap();
    }
    remanifest_bundle_offline(&cut_dir.0, Some(&sk));
    let incomplete_verdict = verify_bundle_dir(&cut_dir.0, &trust).unwrap();
    card.check(
        5,
        "verify.rejects-incomplete-bundle",
        (|| {
            ensure(
                !incomplete_verdict.ok
                    && (incomplete_verdict.integrity.status == ClaimStatus::Refused
                        || incomplete_verdict.completeness.status == ClaimStatus::Refused),
                format!("incomplete bundle missing consumed authorization passed: {incomplete_verdict:?}"),
            )?;
            Ok(format!(
                "dropping agent.github.policy_authorization.consumed is rejected offline against the signed \
                 checkpoint (reason={:?})",
                incomplete_verdict.reason
            ))
        })(),
    );

    // Authenticity against out-of-band pinned trust key vs unrelated key.
    let wrong_key_verdict = verify_bundle_dir(&clean_dir.0, &wrong_trust).unwrap();
    card.check(
        5,
        "verify.authenticity-against-trusted-key",
        (|| {
            ensure(
                clean_verdict.ok && clean_verdict.authorship.status == ClaimStatus::Verified,
                format!("clean bundle did not verify authorship: {clean_verdict:?}"),
            )?;
            ensure(
                !wrong_key_verdict.ok && wrong_key_verdict.authorship.status == ClaimStatus::Refused,
                format!("bundle verified under unrelated key: {wrong_key_verdict:?}"),
            )?;
            Ok(format!(
                "bundle verifies authorship=verified under out-of-band pinned test key and is refused under \
                 an unrelated key ({:?})",
                wrong_key_verdict.reason
            ))
        })(),
    );

    card.check(
        5,
        "verify.asserted-evidence-labelled",
        (|| {
            let row = evidence_rows
                .iter()
                .find(|r| r.id == sdk_ulid && r.kind == "sdk.note")
                .ok_or("evidence/rows.jsonl carries no metadata-only sdk.note row")?;
            ensure(
                row.labels == vec!["client_asserted", "untrusted", "author:builder-1"],
                format!("unexpected sdk.note labels: {:?}", row.labels),
            )?;
            let stub = events
                .iter()
                .find(|e| e.ulid == sdk_ulid)
                .ok_or("ledger/events.jsonl missing stub for sdk.note")?;
            ensure(
                stub.redacted && stub.redacted_class.as_deref() == Some(CLASS_UNLISTED_PAYLOAD),
                format!("sdk.note ledger row was not redacted as unlisted_payload: {stub:?}"),
            )?;
            ensure(
                !all_bundle_text.contains("benchmarks look fine"),
                "client sdk.note payload text leaked into exported bundle",
            )?;
            Ok("client sdk.note is labelled [client_asserted, untrusted, author:builder-1] in \
                evidence/rows.jsonl while its ledger row stays redacted with zero client payload bytes"
                .into())
        })(),
    );

    card.check(
        5,
        "verify.unavailable-and-unhashed-evidence-reported",
        (|| {
            ensure(
                clean_verdict.redacted_events.count > 0,
                format!("expected redacted_events.count > 0: {:?}", clean_verdict.redacted_events),
            )?;
            let withheld = clean_verdict.withheld.as_ref().ok_or("verdict missing withheld report")?;
            ensure(
                withheld.total > 0 && !withheld.classes.is_empty(),
                format!("empty withheld: {withheld:?}"),
            )?;
            ensure(
                clean_verdict.unhashed_legacy_prefix.count == 0
                    && clean_verdict.unhashed_legacy_prefix.first_seq.is_none()
                    && clean_verdict.unhashed_legacy_prefix.last_seq.is_none(),
                format!("unexpected unhashed_legacy_prefix: {:?}", clean_verdict.unhashed_legacy_prefix),
            )?;
            Ok(format!(
                "verifier verdict explicitly reports redacted_events={}, withheld.total={} ({:?}), and \
                 unhashed_legacy_prefix={}",
                clean_verdict.redacted_events.count,
                withheld.total,
                withheld.classes,
                clean_verdict.unhashed_legacy_prefix.count
            ))
        })(),
    );

    let auditor_mailbox = s.call(&s.auditor(), "message_list", json!({ "to_agent": "builder-2" })).await;
    card.check(
        5,
        "verify.private-content-kept-out",
        (|| {
            ensure(auditor_mailbox.is_err(), "the auditor may read builder-2's mailbox, so the check proves nothing")?;
            let shown_markers: Vec<&str> = MARKERS.iter().copied().filter(|m| all_bundle_text.contains(m)).collect();
            ensure(
                shown_markers.is_empty(),
                format!("private markers leaked into org evidence bundle: {shown_markers:?}"),
            )?;
            Ok("the org evidence bundle carries zero private content markers and auditor mailbox read is refused"
                .into())
        })(),
    );

    // Unauthorized callers (Developer agent AND non-auditor Coordinator agent)
    // are both refused `evidence_bundle_export`.
    let dev_unauth = s.call(&s.outsider(), "evidence_bundle_export", json!({})).await;
    let coord_unauth = s.call(&s.coordinator_agent(), "evidence_bundle_export", json!({})).await;
    card.check(
        5,
        "verify.unauthorized-caller-refused-export",
        match (dev_unauth, coord_unauth) {
            (Err(e1), Err(e2)) => Ok(format!(
                "builder-3 (developer) refused ({}) and non-auditor coordinator agent refused ({}); only \
                 verified OrgOwner/OrgAdmin/Auditor humans may export org evidence bundles",
                reason(&e1),
                reason(&e2)
            )),
            (Ok(_), _) => Err("a developer-profile agent exported the organization's evidence bundle".into()),
            (_, Ok(_)) => {
                Err("a non-auditor coordinator agent exported the organization's evidence bundle".into())
            }
        },
    );
    card.check(5, "verify.auditor-authorization", handoff_access);
}

// --- the test ---------------------------------------------------------------------------

/// An organization the hub holds no row for is refused before anything runs.
///
/// This is the first thing the two-organization run (#2792) depends on, and the
/// property every later slice inherits: an unprovisioned tenant is denied, not
/// quietly served as `default`. Measured rather than assumed - pointing the
/// scenario body at a second organization fails exactly here - which is why the
/// parameterization waits on org provisioning rather than on more refactoring.
#[tokio::test]
async fn an_unprovisioned_organization_is_denied_and_serves_nothing() {
    let s = Scenario::new();

    // An id no organization holds. `org-b` itself is provisioned for the
    // isolation checks, so the refusal is measured against a third name.
    let stranger = Caller {
        org_id: UNPROVISIONED_ORG.into(),
        ..caller("builder-1", ActorKind::Agent, Profile::Developer, Transport::Mcp)
    };
    let err = s
        .call(&stranger, "agent_heartbeat", json!({}))
        .await
        .expect_err("an unknown organization must not be served");
    let text = format!("{err}");
    assert!(text.contains("unknown organization"), "unexpected refusal: {text}");
    assert!(text.contains(UNPROVISIONED_ORG), "the refusal must name the organization: {text}");

    // Control: the identical call as the default organization succeeds, so the
    // refusal above is about the organization and not about the call.
    s.must(&s.builder(), "agent_heartbeat", json!({})).await;
}

#[tokio::test]
async fn software_factory_scenario_scorecard() {
    let s = Scenario::new();
    let revision = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    println!(
        "hub {} at revision {revision}; harnesses: builder-1 (mcp, harness-a) and builder-2 (http, harness-b); \
         features: {}; fixture inputs: one disposable git repository, the task spec and three memory notes in this file",
        env!("CARGO_PKG_VERSION"),
        ua_tools::build_features()
    );

    let card = run_scenario(&s).await;

    let report = card.render();
    println!("{report}");
    let fixture = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE))
        .unwrap_or_else(|e| panic!("cannot read {FIXTURE}: {e}"));
    let problems = card.ratchet(&fixture);
    assert!(
        problems.is_empty(),
        "the scorecard differs from {FIXTURE}:\n- {}\n{report}",
        problems.join("\n- ")
    );
}

async fn run_steps_1_to_4(s: &Scenario) -> (Card, Ctx) {
    let mut card = Card::default();
    let mut cx = Ctx::default();
    plan_and_delegate(s, &mut card, &mut cx).await;
    resume_and_review(s, &mut card, &mut cx).await;
    approve_and_release(s, &mut card, &mut cx).await;
    check_isolation(s, &mut card).await;
    (card, cx)
}

async fn run_scenario(s: &Scenario) -> Card {
    let (mut card, cx) = run_steps_1_to_4(s).await;
    verify_independently(s, &mut card, &cx).await;
    card
}

/// L2 (#2792, #3155): Run all 5 steps (65 checks) of the software factory
/// scenario as `default` (A) and as `org-b` (B) with identical agent/node
/// labels (`lead-1`, `builder-1`, `builder-2`, `worker-1`, `builder-3`,
/// `auditor-1`) and heterogeneous harnesses (`mcp`/`harness-a`,
/// `http`/`harness-b`), asserting exact line-for-line scorecard parity between
/// A and B across Steps 1–5. Also retains the control check that hub-wide
/// `export_migration_manifest` stays refused with `org_unsupported` for `org-b`.
#[tokio::test]
async fn two_org_software_factory_scorecard_parity() {
    let a = Scenario::for_org(ua_core::DEFAULT_ORG);
    let b = Scenario::for_org(OTHER_ORG);

    let card_a = run_scenario(&a).await;
    let card_b = run_scenario(&b).await;

    let report_a = card_a.render();
    let report_b = card_b.render();
    println!("=== ORG A ({}) Steps 1-5 ===\n{report_a}", ua_core::DEFAULT_ORG);
    println!("=== ORG B ({OTHER_ORG}) Steps 1-5 ===\n{report_b}");

    let lines_a: Vec<String> =
        card_a.rows.iter().map(|r| format!("{} {} {}", r.step, r.id, r.status.as_str())).collect();
    let lines_b: Vec<String> =
        card_b.rows.iter().map(|r| format!("{} {} {}", r.step, r.id, r.status.as_str())).collect();
    assert_eq!(lines_a.len(), 65, "expected 65 checks across Steps 1-5");
    let mut diffs = Vec::new();
    for (idx, (la, lb)) in lines_a.iter().zip(&lines_b).enumerate() {
        if la != lb {
            let note_b = &card_b.rows[idx].note;
            diffs.push(format!("A=`{la}` vs B=`{lb}` (B note: {note_b})"));
        }
    }
    assert!(
        lines_a.len() == lines_b.len() && diffs.is_empty(),
        "org B Steps 1-5 scorecard differs from org A ({} vs {} rows):\n- {}\n{report_b}",
        lines_a.len(),
        lines_b.len(),
        diffs.join("\n- ")
    );

    // Control: hub-wide export_migration_manifest stays default-only.
    let mig_b = b
        .call(
            &b.lead(),
            "export_migration_manifest",
            json!({ "events_since_ulid": "00000000000000000000000000" }),
        )
        .await;
    match mig_b {
        Err(e) => assert_eq!(reason(&e), "org_unsupported", "unexpected refusal: {e}"),
        Ok(_) => panic!("org-b must not export the hub-wide migration manifest"),
    }
}

/// L2 (#2792): Drive `Scenario::for_org("org-b")` with identical agent labels
/// (`lead-1`, `builder-1`, `builder-2`) through the software factory pipeline
/// (plan, task, memory, handoff, workspace/git worktree, file write/read),
/// proving #3101 lifts the workspace boundary so `org-b` continues past
/// phase 1 inside its own workspace root.
#[tokio::test]
async fn second_organization_factory_phase1_and_measured_blockers() {
    let s = Scenario::for_org(OTHER_ORG);
    let plan = s
        .must(
            &s.lead(),
            "plan_create",
            json!({
                "goal": "Org B changelog plan",
                "steps": [
                    { "description": "implement", "assigned_agent": "builder-1" },
                    { "description": "review", "assigned_agent": "builder-2" },
                ]
            }),
        )
        .await;
    let plan_id = plan["plan_id"].as_str().expect("org-b plan id");
    let task = s
        .must(
            &s.lead(),
            "task_add",
            json!({ "title": "Org B changelog task", "notes": format!("plan:{plan_id}") }),
        )
        .await;
    let task_id = task["id"].as_i64().expect("org-b task id");
    s.must(
        &s.builder(),
        "memory_save",
        json!({ "title": "Org B design note", "content": "Org B implementation note." }),
    )
    .await;
    s.must(
        &s.builder(),
        "message_send",
        json!({
            "act": "handoff",
            "to_agent": "builder-2",
            "task_id": task_id,
            "body": "Org B ready for review.",
            "handoff": { "done": ["planned"], "next_action": "review" }
        }),
    )
    .await;
    let inbox = s.must(&s.reviewer(), "message_list", json!({ "limit": 20 })).await;
    assert!(
        inbox["messages"]
            .as_array()
            .is_some_and(|m| m.iter().any(|r| r["body"] == "Org B ready for review.")),
        "org-b builder-2 did not receive org-b handoff: {inbox}"
    );

    // #3101: with `[org_workspaces]` configured for `org-b`, `git_worktree_add`
    // and file tools succeed inside `org-b`'s own workspace root, and
    // `git_merge_task` reaches its normal gate instead of `org_unsupported`.
    let wt = s
        .must(&s.builder(), "git_worktree_add", json!({ "branch": "task-1", "path": ".worktrees/task-1" }))
        .await;
    assert!(wt["path"].as_str().is_some(), "org-b worktree add should succeed: {wt}");
    s.must(
        &s.builder(),
        "fs_write",
        json!({ "path": ".worktrees/task-1/changelog.md", "content": "# Org B\n" }),
    )
    .await;
    let read_back =
        s.must(&s.builder(), "fs_read", json!({ "path": ".worktrees/task-1/changelog.md" })).await;
    assert_eq!(read_back["content"], "# Org B", "{read_back}");

    let merge_err = s
        .call(&s.lead(), "git_merge_task", json!({ "task_id": task_id }))
        .await
        .expect_err("task has no commit/binding yet, so merge stops past the workspace gate");
    assert_ne!(
        reason(&merge_err),
        "org_unsupported",
        "git_merge_task must pass the org workspace gate for a configured org: {merge_err}"
    );

    // #3102 + #3107: before binding a repo, `deliverable_create` stops at
    // `repo_unbound`; once `org-b`'s project binds a repo, `deliverable_create`
    // and `deliverable_revise` succeed in `org-b`, append `agent.deliverable.*`
    // strictly to `org-b`'s ledger (zero rows on `default`), and stay hidden
    // from `default`.
    s.must(&s.builder(), "task_claim", json!({ "id": task_id })).await;
    let del_err = s
        .call(
            &s.builder(),
            "deliverable_create",
            json!({ "task_id": task_id, "title": "org-b changelog generator" }),
        )
        .await
        .expect_err("org-b deliverable_create stops at the unbound project until a repo is bound");
    assert_eq!(reason(&del_err), "repo_unbound", "unexpected deliverable refusal: {del_err}");

    s.th.state
        .hub
        .db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO project_repo_bindings (org_id, project, repo, default_branch, bound_by, bound_at) \
                 VALUES (?1, 'default', ?2, 'main', 'b-owner', '2026-01-01T00:00:00+00:00')",
                rusqlite::params![OTHER_ORG, REPO],
            )?;
            Ok(())
        })
        .unwrap();
    let deliv = s
        .must(
            &s.builder(),
            "deliverable_create",
            json!({ "task_id": task_id, "title": "org-b changelog generator" }),
        )
        .await;
    let deliv_id = deliv["deliverable"]["id"].as_i64().expect("org-b deliverable id");
    let commit_sha = "b".repeat(40);
    s.must(
        &s.builder(),
        "deliverable_revise",
        json!({ "deliverable_id": deliv_id, "commit": commit_sha, "summary": "org-b initial" }),
    )
    .await;
    let (default_deliv_events, org_b_deliv_events): (i64, Vec<String>) = s
        .th
        .state
        .hub
        .db()
        .read(|c| {
            let def: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel LIKE 'agent.deliverable.%' AND org_id = 'default'",
                [],
                |r| r.get(0),
            )?;
            let mut stmt = c.prepare(
                "SELECT channel FROM event_log WHERE channel LIKE 'agent.deliverable.%' AND org_id = ?1 ORDER BY seq",
            )?;
            let b = stmt.query_map([OTHER_ORG], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
            Ok((def, b))
        })
        .unwrap();
    assert_eq!(default_deliv_events, 0, "org-b deliverable events must not land on default ledger");
    assert_eq!(org_b_deliv_events, ["agent.deliverable.created", "agent.deliverable.revised"]);
    let default_lead =
        caller_in(SCENARIO_ORG, "lead-1", ActorKind::Agent, Profile::Coordinator, Transport::Mcp);
    let cross_get = s.call(&default_lead, "deliverable_get", json!({ "id": deliv_id })).await;
    assert_eq!(cross_get.unwrap_err().code(), "not_found");
}

/// L2 (#2792): Scenario-level cross-organization isolation probes on one hub
/// with A (`default`) and B (`org-b`) active under identical agent labels:
/// 1. Foreign-vs-absent parity on direct reads and conversation handoffs;
/// 2. Approval non-transfer (A's approval never satisfies B, A cannot see or
///    resolve B's pending approval; B's own org owner resolves B's approval);
/// 3. Token non-transfer (A's managed bearer token for `builder-1` cannot act
///    as `builder-1` in B or observe B's tasks/notes);
/// 4. Bidirectional task, memory, ledger, and export isolation.
#[tokio::test]
async fn two_org_factory_cross_org_probes() {
    let s = Scenario::for_org_with(SCENARIO_ORG, |c| {
        c.approval_tools = vec!["plan_delete".into()];
    });
    let a_lead = s.lead();
    let a_builder = s.builder();
    let a_reviewer = s.reviewer();
    let a_human = s.human();

    let b_lead = s.other_caller("lead-1", ActorKind::Agent, Profile::Coordinator, Transport::Mcp);
    let b_builder = s.other_caller("builder-1", ActorKind::Agent, Profile::Developer, Transport::Mcp);
    let b_reviewer = s.other_caller("builder-2", ActorKind::Agent, Profile::Developer, Transport::Http);
    let b_human = b_owner_caller();

    // --- 1. Foreign-vs-absent parity (notes, tasks, handoffs) ---
    let b_task = s.must(&b_lead, "task_add", json!({ "title": "B secret release task" })).await["id"]
        .as_i64()
        .unwrap();
    let b_note = s
        .must(
            &b_builder,
            "memory_save",
            json!({ "title": "B secret release note", "content": "B-only signing key rotation" }),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let b_handoff = s
        .must(
            &b_builder,
            "message_send",
            json!({
                "act": "handoff",
                "to_agent": "builder-2",
                "task_id": b_task,
                "body": "B handoff payload",
                "handoff": { "done": ["b-work"], "next_action": "b-review" }
            }),
        )
        .await;
    let b_conv = b_handoff["conversation_id"].as_str().expect("b handoff conversation_id").to_string();

    // Direct reads of B's note match absent IDs byte-for-byte.
    let got_note = s.call(&a_builder, "memory_get", json!({ "id": b_note, "count_access": false })).await;
    let abs_note = s.call(&a_builder, "memory_get", json!({ "id": ABSENT_ID, "count_access": false })).await;
    same_as_absent(&got_note, &abs_note, &b_note).expect("memory_get foreign-vs-absent parity");

    // Foreign-vs-absent parity on conversation handoffs (plus controls that B's
    // reviewer sees both the handoff message and the conversation).
    let b_inbox = s.must(&b_reviewer, "message_list", json!({ "limit": 20 })).await;
    assert!(
        b_inbox.to_string().contains("B handoff payload"),
        "B's builder-2 did not see B's handoff message: {b_inbox}"
    );
    let b_ch = s.must_act(&b_reviewer, "conversation_handoffs", json!({ "conversation_id": b_conv })).await;
    assert_eq!(b_ch["conversation_id"], b_conv, "B's builder-2 did not see B's conversation: {b_ch}");
    let got_ch = s.act(&a_reviewer, "conversation_handoffs", json!({ "conversation_id": b_conv })).await;
    let abs_ch = s.act(&a_reviewer, "conversation_handoffs", json!({ "conversation_id": ABSENT_ID })).await;
    same_as_absent(&got_ch, &abs_ch, &b_conv).expect("conversation_handoffs foreign-vs-absent parity");

    // --- 2. Approval non-transfer ---
    let a_plan = s
        .must(
            &a_lead,
            "plan_create",
            json!({ "goal": "A disposable plan", "steps": [{ "description": "s1" }] }),
        )
        .await["plan_id"]
        .as_str()
        .unwrap()
        .to_string();
    let b_plan = s
        .must(
            &b_lead,
            "plan_create",
            json!({ "goal": "B disposable plan", "steps": [{ "description": "s1" }] }),
        )
        .await["plan_id"]
        .as_str()
        .unwrap()
        .to_string();

    let b_approval_id = match s.call(&b_lead, "plan_delete", json!({ "plan_id": b_plan })).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("B plan_delete did not park: {other:?}"),
    };
    let a_approval_id = match s.call(&a_lead, "plan_delete", json!({ "plan_id": a_plan })).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => panic!("A plan_delete did not park: {other:?}"),
    };

    // A's pending queue never lists B's pending approval (and does list A's own).
    let a_pending = s.must(&a_human, "approval_pending", json!({})).await;
    assert!(
        a_pending["pending"].as_array().is_some_and(|rows| {
            rows.iter().any(|r| r["id"] == a_approval_id) && rows.iter().all(|r| r["id"] != b_approval_id)
        }),
        "A's approval_pending leaked B's approval {b_approval_id} or missed A's {a_approval_id}: {a_pending}"
    );

    // A's human cannot resolve B's approval (foreign-vs-absent parity).
    let cross_resolve =
        s.call(&a_human, "approval_resolve", json!({ "id": b_approval_id, "decision": "approve" })).await;
    let absent_resolve =
        s.call(&a_human, "approval_resolve", json!({ "id": 999_999, "decision": "approve" })).await;
    match (&cross_resolve, &absent_resolve) {
        (Err(g), Err(m)) => {
            assert_eq!(g.code(), "not_found");
            assert_eq!(g.code(), m.code());
            assert_eq!(
                g.to_string().replace(&b_approval_id.to_string(), "ID"),
                m.to_string().replace("999999", "ID"),
            );
        }
        other => panic!("cross-org approval_resolve must refuse identically to absent: {other:?}"),
    }

    // Approving A's plan_delete lets A succeed, while B's identical call stays parked.
    s.must(&a_human, "approval_resolve", json!({ "id": a_approval_id, "decision": "approve" })).await;
    s.must(&a_lead, "plan_delete", json!({ "plan_id": a_plan })).await;
    let b_still_gated = s.call(&b_lead, "plan_delete", json!({ "plan_id": b_plan })).await;
    assert!(
        matches!(b_still_gated, Err(UaError::ApprovalRequired { .. })),
        "A's approval must not satisfy B's plan_delete: {b_still_gated:?}"
    );

    // #3102: B's own org owner now resolves B's pending approval (the
    // `DEFAULT_ORG` ceiling is lifted), and B's plan_delete then succeeds.
    s.must(&b_human, "approval_resolve", json!({ "id": b_approval_id, "decision": "approve" })).await;
    s.must(&b_lead, "plan_delete", json!({ "plan_id": b_plan })).await;

    // --- 3. Token non-transfer ---
    const A_BUILDER_TOKEN: &str = "a-builder-1-l2-probe-token-not-real-0004";
    s.must(&a_builder, "agent_heartbeat", json!({})).await;
    s.must(&a_human, "agent_token_issue", json!({ "agent_label": "builder-1", "value": A_BUILDER_TOKEN }))
        .await;
    let resolved = resolve_bearer_blocking(&s.th.state, A_BUILDER_TOKEN, "/api/tools/task_list")
        .expect("A's builder-1 token must resolve");
    assert_eq!(resolved.org_id, ua_core::DEFAULT_ORG);
    assert_eq!(resolved.label, "builder-1");
    let a_tok_caller = caller_for(&s.th.state, &resolved, Some("tok-session".into()), Transport::Http);
    let tok_tasks = s.must(&a_tok_caller, "task_list", json!({ "status": "all", "limit": 100 })).await;
    assert!(
        !tok_tasks.to_string().contains("B secret release task"),
        "A's bearer token saw B's task: {tok_tasks}"
    );

    // --- 4. Bidirectional task, memory, ledger, and export isolation ---
    s.must_act(&a_human, "project_repo_bind", json!({ "project": "default", "repo": REPO })).await;
    let a_task = s.must(&a_lead, "task_add", json!({ "title": "A exclusive release task" })).await["id"]
        .as_i64()
        .unwrap();
    s.must(&a_builder, "task_claim", json!({ "id": a_task })).await;
    s.must(
        &a_builder,
        "memory_save",
        json!({ "title": "A exclusive release note", "content": "A-only release artifact" }),
    )
    .await;
    s.must(
        &a_builder,
        "deliverable_create",
        json!({ "task_id": a_task, "title": "A exclusive release deliverable" }),
    )
    .await;

    let a_exp_tasks = s
        .must(
            &a_lead,
            "export_data",
            json!({ "action": "tasks", "params": { "format": "json", "write_to_vault": false } }),
        )
        .await;
    let a_exp_mem = s
        .must(&a_lead, "export_data", json!({ "action": "memory", "params": { "write_to_vault": false } }))
        .await;
    let a_events = s.must(&a_lead, "event_log_query", json!({ "limit": 200 })).await;
    let a_delivs = s.must(&a_lead, "deliverable_list", json!({ "task_id": a_task })).await;
    assert!(
        a_delivs.to_string().contains("A exclusive release deliverable"),
        "A did not list its own deliverable: {a_delivs}"
    );
    let b_on_a_delivs = s.call(&b_lead, "deliverable_list", json!({ "task_id": a_task })).await;
    let b_on_absent_delivs = s.call(&b_lead, "deliverable_list", json!({ "task_id": 987_654 })).await;
    match (&b_on_a_delivs, &b_on_absent_delivs) {
        (Ok(g), Ok(m)) => assert_eq!(g, m, "B deliverable_list on A's task differed from absent"),
        (Err(g), Err(m)) => assert_eq!(g.code(), m.code()),
        other => panic!("B deliverable_list foreign-vs-absent mismatch: {other:?}"),
    }
    for (label, val) in [
        ("A export tasks", &a_exp_tasks),
        ("A export memory", &a_exp_mem),
        ("A event_log_query", &a_events),
        ("A deliverable_list", &a_delivs),
    ] {
        let text = val.to_string();
        assert!(
            !text.contains("B secret release") && !text.contains("B handoff payload"),
            "{label} leaked B release data: {text}"
        );
    }

    let b_exp_tasks = s
        .must(
            &b_lead,
            "export_data",
            json!({ "action": "tasks", "params": { "format": "json", "write_to_vault": false } }),
        )
        .await;
    let b_exp_mem = s
        .must(&b_lead, "export_data", json!({ "action": "memory", "params": { "write_to_vault": false } }))
        .await;
    let b_events = s.must(&b_lead, "event_log_query", json!({ "limit": 200 })).await;
    for (label, val) in
        [("B export tasks", &b_exp_tasks), ("B export memory", &b_exp_mem), ("B event_log_query", &b_events)]
    {
        let text = val.to_string();
        assert!(!text.contains("A exclusive release"), "{label} leaked A release data: {text}");
    }
    // Control: B's own exports DO contain B's rows.
    assert!(b_exp_tasks.to_string().contains("B secret release task"));
    assert!(b_exp_mem.to_string().contains("B secret release note"));
}
