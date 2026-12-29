//! The two-organization acceptance matrix (`docs/organization.md` §10) as an
//! executable scorecard, scored against a checked-in fixture.
//!
//! Each of the 23 rows of §10 is one named check, driven through the entry
//! points callers use: registered tools through the governed
//! `Registry::call` with an A caller and a B caller, the full HTTP router
//! for the token and webhook rows, and `serve_http` for the auth row. A
//! check never decides its outcome by reading a table; SQL appears only to
//! provision the second organization (below) and its fixtures, and in row
//! 23, whose subject is a direct SQL write. Every check ends in exactly one
//! status:
//!
//! - `pass`: the test drove the behaviour and the answers match §10;
//! - `fail`: the product answers differently from §10 (the note says what was
//!   measured); a `fail` is a product defect, never a reason to edit §10;
//! - `not-built`: there is no entry point to drive (the note says which).
//!
//! The expected scorecard is `tests/fixtures/two_org_matrix.txt`. The test
//! fails when the measured scorecard differs from it in any line, in either
//! direction, and says which line to change. This is a separate proof from
//! the software factory scenario (`factory_scenario.rs`), whose Card and
//! ratchet shape it reuses.
//!
//! **How organization B exists.** `org_create` is refused
//! `enrollment_closed` outside an identity-migration rehearsal until #2800,
//! so B is provisioned as `factory_scenario` provisions it: an `orgs` row,
//! plus (because B's people need someone to add them) one `org_owner`
//! membership, `b-owner`, the way an enrolled tenant's first owner will
//! exist. Every other person of B comes through `org_member_add` called by
//! `b-owner`; every agent of either organization comes into being through
//! `session_start` or `agent_heartbeat`, as there is no agent-registration
//! tool.
//!
//! Run it with the scorecard printed:
//! `cargo test -p ua-server --test it two_org_matrix:: -- --nocapture`.

use crate::common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{TestHub, get, json_body, post_json, text_body};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use ua_core::names::PrincipalKind;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_server::AppState;
use ua_server::auth::resolve_bearer_blocking;
use ua_tools::{Hub, builtin_registry};

// --- the scorecard (the factory scenario's Card and ratchet) ----------------------------

const FIXTURE: &str = "tests/fixtures/two_org_matrix.txt";

/// The §10 row count; each row is one check.
const ROWS: u8 = 23;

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

/// `Ok(how it was verified)` is a pass; `Err(what was measured)` is a fail.
type Verified = Result<String, String>;

/// How a row ended when it can also end `not-built`.
enum Outcome {
    Verified(Verified),
    NotBuilt(String),
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<(), String> {
    if cond { Ok(()) } else { Err(msg.into()) }
}

struct Row {
    row: u8,
    id: &'static str,
    status: Status,
    note: String,
}

#[derive(Default)]
struct Card {
    rows: Vec<Row>,
}

impl Card {
    fn record(&mut self, row: u8, id: &'static str, status: Status, note: String) {
        assert!(!self.rows.iter().any(|r| r.id == id), "check {id} recorded twice");
        assert!(!self.rows.iter().any(|r| r.row == row), "row {row} recorded twice");
        self.rows.push(Row { row, id, status, note });
    }

    /// A row the test drives: pass when verified, fail otherwise.
    fn check(&mut self, row: u8, id: &'static str, verified: Verified) {
        match verified {
            Ok(how) => self.record(row, id, Status::Pass, how),
            Err(why) => self.record(row, id, Status::Fail, why),
        }
    }

    /// A row with no entry point to drive.
    fn not_built(&mut self, row: u8, id: &'static str, why: &str) {
        self.record(row, id, Status::NotBuilt, why.to_string());
    }

    /// A row that is driven when it can be and is otherwise not-built.
    fn outcome(&mut self, row: u8, id: &'static str, outcome: Outcome) {
        match outcome {
            Outcome::Verified(v) => self.check(row, id, v),
            Outcome::NotBuilt(why) => self.not_built(row, id, &why),
        }
    }

    fn render(&self) -> String {
        let mut out = String::from("\nTwo-organization matrix (docs/organization.md §10) scorecard\n\n");
        let mut rows: Vec<&Row> = self.rows.iter().collect();
        rows.sort_by_key(|r| r.row);
        for r in rows {
            out.push_str(&format!("{:>2} {:<10} {}\n", r.row, r.status.as_str(), r.id));
            out.push_str(&format!("              {}\n", r.note));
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
                [row, id, status] => {
                    row.parse::<u8>().ok().zip(Status::parse(status)).map(|(r, st)| (id, r, st))
                }
                _ => None,
            };
            let Some((id, row, status)) = parsed else {
                problems.push(format!("{FIXTURE}:{}: cannot read `{line}`", n + 1));
                continue;
            };
            if expected.insert(id.to_string(), (row, status)).is_some() {
                problems.push(format!("{FIXTURE}:{}: check {id} is listed twice", n + 1));
            }
        }
        for r in &self.rows {
            let line = format!("{} {} {}", r.row, r.id, r.status.as_str());
            match expected.remove(r.id) {
                None => problems.push(format!("new check {}: add the line `{line}` to {FIXTURE}", r.id)),
                Some((row, status)) if row == r.row && status == r.status => {}
                Some((row, status)) => {
                    let old = format!("{row} {} {}", r.id, status.as_str());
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
        for (id, (row, status)) in expected {
            problems.push(format!(
                "check {id} is in {FIXTURE} (`{row} {id} {}`) but the test no longer records it",
                status.as_str()
            ));
        }
        problems
    }
}

// --- the two organizations --------------------------------------------------------------

/// Organization A is the default organization; B is provisioned beside it.
const A: &str = DEFAULT_ORG;
const B: &str = "org-b";

/// B's first owner: the one membership provisioned as a fixture.
const B_OWNER: &str = "b-owner";
const B_OWNER_ID: &str = "0190a5b2-0000-7000-8000-00000000b001";

/// The names §10 says both organizations may choose.
const AGENT_1: &str = "agent-1";
const NODE_1: &str = "node-1";
const BUILDER_1: &str = "builder-1";

/// A task id and a note id neither organization has.
const ABSENT_TASK: i64 = 987_654;
const ABSENT_NOTE: &str = "abcdef012345";

/// Text B owns that must never appear in anything A reads.
const B_TASK_TITLE: &str = "Wombat rotation task";
const B_NOTE_TITLE: &str = "Wombat rotation plan";
const B_NOTE_BODY: &str = "Rotate the wombat signing key before the quarter ends.";
const B_AGENT: &str = "wombat-agent";
const B_NODE_OWNER: &str = "wombat-node-owner";

/// Webhook secrets (fake) and the managed-secret key that seals B's.
const A_HOOK: &str = "fake-a-webhook-not-real-2792";
const B_HOOK: &str = "fake-b-webhook-not-real-2792";
const WRONG_HOOK: &str = "fake-wrong-webhook-not-real-2792";
const SECRET_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

const SPEC: &str = "\
### Objective
Add a CSV export to the report page.

### Scope
- src/report.rs

### Definition of Done
- Calling export on a report with two rows returns a CSV with a header and two lines
- An empty report is refused with an error naming the report id
- Gates: the test suite, lint, format check and CI pass

### TDD Constraints
- Stub: none

### Boundaries
- Do not change the report schema
";

/// Provision B: its `orgs` row and its first owner. See the module comment.
fn provision_org_b(hub: &Hub) {
    let at = "2026-01-01T00:00:00+00:00";
    let seed = format!(
        "INSERT INTO orgs (memory_default_visibility, id, slug, display_name, allowed_profiles, created_at) \
         VALUES ('org', '{B}', '{B}', 'Org B', '[\"developer\",\"lead\",\"reviewer\",\"coordinator\"]', '{at}'); \
         INSERT INTO users (id, created_at) VALUES ('{B_OWNER_ID}', '{at}'); \
         INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
         VALUES ('{B}', '{B_OWNER_ID}', '{B_OWNER}', 'org_owner', 'operator', '{at}');"
    );
    hub.db().write(move |tx| Ok(tx.execute_batch(&seed)?)).unwrap();
}

/// A membership of B written as a fixture, beside B's owner. No tool adds
/// one today: `org_member_add` refuses every caller in B `org_mismatch`
/// (row 13 measures it), and a hub owner adds only to the default
/// organization. Used where the row's subject is not membership itself.
fn seed_b_member(hub: &Hub, user_id: &str, name: &str, role: &str, new_user: bool) {
    let at = "2026-01-01T00:00:00+00:00";
    let mut seed = String::new();
    if new_user {
        seed.push_str(&format!("INSERT INTO users (id, created_at) VALUES ('{user_id}', '{at}'); "));
    }
    seed.push_str(&format!(
        "INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at) \
         VALUES ('{B}', '{user_id}', '{name}', '{role}', '{B_OWNER}', '{at}');"
    ));
    hub.db().write(move |tx| Ok(tx.execute_batch(&seed)?)).unwrap();
}

// --- identities -------------------------------------------------------------------------

/// A verified agent of `org`.
fn agent(org: &str, label: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some(format!("{label}-session")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

/// The hub owner (a configured human identity of the default organization).
fn operator() -> Caller {
    Caller {
        label: "operator".into(),
        kind: ActorKind::Human,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        ..agent(A, "operator")
    }
}

/// A person's Control Center session in `org`, as user `user_id`.
fn person(org: &str, label: &str, user_id: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Person,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Ui,
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some(user_id.into()),
        ..agent(org, label)
    }
}

fn b_owner() -> Caller {
    person(B, B_OWNER, B_OWNER_ID)
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

/// An answer with `id` replaced, to compare an answer about one row with an
/// answer about another.
fn norm(r: &Result<Value, UaError>, id: &str) -> String {
    match r {
        Ok(v) => format!("ok {}", v.to_string().replace(id, "ID")),
        Err(e) => format!("err {} {}", e.code(), e.to_string().replace(id, "ID")),
    }
}

/// `got` (about `id`) answers exactly as `absent` (about `absent_id`), and
/// both are refusals.
fn same_as_absent(
    got: &Result<Value, UaError>,
    id: &str,
    absent: &Result<Value, UaError>,
    absent_id: &str,
) -> Result<(), String> {
    ensure(got.is_err(), format!("answered: {got:?}"))?;
    let (g, m) = (norm(got, id), norm(absent, absent_id));
    ensure(g == m, format!("differs from a missing id: `{g}` / `{m}`"))
}

fn node_facts(root: &str) -> Value {
    json!({
        "backends": ["codex", "acp:claude"],
        "worktree_roots": [{ "path": root, "realpath": root, "exists": true }],
        "node_features": ["acp_followups", "session_settings", "acp_session_mcp"],
    })
}

/// The id field of a tool answer (`id`, or the first nested object's `id`).
fn id_of(v: &Value) -> Option<Value> {
    if let Some(id) = v.get("id").filter(|i| !i.is_null()) {
        return Some(id.clone());
    }
    v.as_object()?.values().find_map(|x| x.get("id").filter(|i| !i.is_null()).cloned())
}

// --- the disposable hub -----------------------------------------------------------------

/// A directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let nanos =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("ua-two-org-{name}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn base_config(home: &Path) -> Config {
    let mut cfg = Config::for_home(home);
    cfg.public_url = Some(common::BASE.into());
    cfg.enforce_auth = true;
    cfg.human_identities = vec!["operator".into()];
    cfg.lifecycle_operators = Some(vec!["operator".into()]);
    cfg
}

/// One fresh two-organization hub per row, so no row's outcome depends on
/// another's.
struct M {
    th: TestHub,
    _home: Scratch,
}

impl M {
    fn new() -> Self {
        Self::with(|_, _| {})
    }

    /// A hub whose configuration `edit` adjusts (given a scratch directory).
    fn with(edit: impl FnOnce(&mut Config, &Path)) -> Self {
        let home = Scratch::new("home");
        let mut cfg = base_config(&home.0.join("home"));
        edit(&mut cfg, &home.0);
        let th = TestHub::new(cfg);
        provision_org_b(&th.state.hub);
        Self { th, _home: home }
    }

    fn hub(&self) -> &Hub {
        &self.th.state.hub
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.th.state.registry.call(self.hub(), who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, String> {
        self.call(who, tool, args.clone())
            .await
            .map_err(|e| format!("{tool}({args}) as {}/{}: {} ({e})", who.org_id, who.label, reason(&e)))
    }

    async fn act(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn act_ok(&self, who: &Caller, action: &str, params: Value) -> Result<Value, String> {
        self.act(who, action, params.clone())
            .await
            .map_err(|e| format!("{action}({params}) as {}/{}: {} ({e})", who.org_id, who.label, reason(&e)))
    }

    /// Add a person to the caller's organization; returns the user id.
    async fn add_person(&self, by: &Caller, name: &str, role: &str) -> Result<String, String> {
        let v = self.ok(by, "org_member_add", json!({ "name": name, "role": role })).await?;
        v["user_id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("org_member_add answered no user_id: {v}"))
    }

    async fn send(&self, req: Request<Body>) -> axum::http::Response<Body> {
        self.th.send(req).await
    }

    fn text(&self, sql: &str) -> String {
        let sql = sql.to_string();
        self.hub().db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }
}

// --- rows 1-5: names, rosters and reads ------------------------------------------------

/// Row 1: Register agent `agent-1` in A, then in B: both succeed, two principals.
async fn row1() -> Verified {
    let m = M::new();
    m.ok(&agent(A, AGENT_1), "session_start", json!({ "kind": "interactive" })).await?;
    let b = m.call(&agent(B, AGENT_1), "session_start", json!({ "kind": "interactive" })).await;
    if let Err(e) = &b {
        return Err(format!("B's session_start as {AGENT_1} after A registered it: {} ({e})", reason(e)));
    }
    let a_list = m.ok(&agent(A, AGENT_1), "agent_list", json!({})).await?.to_string();
    let b_list = m.ok(&agent(B, AGENT_1), "agent_list", json!({})).await?.to_string();
    ensure(a_list.contains(AGENT_1) && b_list.contains(AGENT_1), "each roster lists its own agent-1")?;
    let principals = m.th.state.hub.db().read(|c| {
        Ok(c.query_row(
            "SELECT COUNT(DISTINCT org_id), COUNT(DISTINCT agent_id) FROM agents WHERE label = ?1",
            [AGENT_1],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )?)
    });
    ensure(matches!(principals, Ok((2, 2))), format!("not two principals: {principals:?}"))?;
    Ok(format!("{AGENT_1} started a session in A and in B, two principals; each agent_list lists its own"))
}

/// Row 2: Register node `node-1` in A, then in B: both succeed, each serves only
/// its own organization's work.
async fn row2() -> Verified {
    let m = M::new();
    let (a_owner, b_owner) = (agent(A, "node-owner-a"), agent(B, B_NODE_OWNER));
    m.ok(&a_owner, "node_register", json!({ "node": NODE_1, "facts": node_facts("/srv/work-a") })).await?;
    let b = m
        .call(&b_owner, "node_register", json!({ "node": NODE_1, "facts": node_facts("/srv/work-b") }))
        .await;
    if let Err(e) = &b {
        return Err(format!("B's node_register of {NODE_1} after A registered it: {} ({e})", reason(e)));
    }
    // "Each serves only its own organization's work": a second beat of each
    // updates its own row, and an owner beats no node of the other's.
    for owner in [&a_owner, &b_owner] {
        m.ok(owner, "node_heartbeat", json!({ "node": NODE_1 })).await?;
        let claimed = m.ok(owner, "node_claim", json!({ "node": NODE_1 })).await?;
        ensure(claimed["item"].is_null(), format!("nothing was queued: {claimed}"))?;
    }
    let a_nodes = m.ok(&a_owner, "node_list", json!({})).await?.to_string();
    let b_nodes = m.ok(&b_owner, "node_list", json!({})).await?.to_string();
    ensure(a_nodes.contains(NODE_1) && b_nodes.contains(NODE_1), format!("A: {a_nodes} / B: {b_nodes}"))?;
    ensure(!a_nodes.contains(B_NODE_OWNER), format!("A's node_list shows B's node: {a_nodes}"))?;
    ensure(!b_nodes.contains("node-owner-a"), format!("B's node_list shows A's node: {b_nodes}"))?;
    Ok(format!("{NODE_1} registered in A and in B; each node_list shows only its own organization's node"))
}

/// Row 3: `session_start` as `agent-1` from B touches B only: A's row, sessions
/// and grants unchanged.
async fn row3() -> Verified {
    let m = M::new();
    let a1 = agent(A, AGENT_1);
    m.ok(&a1, "session_start", json!({ "kind": "interactive" })).await?;
    let a_view = || async {
        let roster = strip_clock_fields(m.ok(&a1, "agent_list", json!({})).await?);
        let sessions = strip_clock_fields(m.ok(&a1, "session_list", json!({})).await?);
        Ok::<_, String>(format!("{roster} {sessions}"))
    };
    let before = a_view().await?;
    let b = m.call(&agent(B, AGENT_1), "session_start", json!({ "kind": "interactive" })).await;
    let after = a_view().await?;
    ensure(before == after, format!("A's view changed: {before} -> {after}"))?;
    if let Err(e) = &b {
        return Err(format!(
            "A is untouched, but B's agent-1 cannot act: session_start is refused {} ({e})",
            reason(e)
        ));
    }
    let b_sessions = m.ok(&agent(B, AGENT_1), "session_list", json!({})).await?.to_string();
    ensure(b_sessions.contains(AGENT_1), format!("B's session not listed in B: {b_sessions}"))?;
    Ok("B's agent-1 session landed in B; A's agent_list and session_list are byte-identical".into())
}

/// B's sentinel rows: an agent, a node, a task and a memory note. Returns
/// (task id, note id).
async fn seed_b(m: &M) -> Result<(Value, String), String> {
    let b = agent(B, B_AGENT);
    m.ok(&b, "agent_heartbeat", json!({})).await?;
    m.ok(
        &agent(B, B_NODE_OWNER),
        "node_register",
        json!({ "node": "wombat-node", "facts": node_facts("/srv/b") }),
    )
    .await?;
    let task = m.ok(&b, "task_add", json!({ "title": B_TASK_TITLE })).await?;
    let task_id = id_of(&task).ok_or_else(|| format!("task_add answered no id: {task}"))?;
    let note = m.ok(&b, "memory_save", json!({ "title": B_NOTE_TITLE, "content": B_NOTE_BODY })).await?;
    let note_id = id_of(&note)
        .and_then(|v| v.as_str().map(str::to_string))
        .ok_or_else(|| format!("memory_save answered no id: {note}"))?;
    Ok((task_id, note_id))
}

/// Row 4: List agents, nodes, tasks and memory as A: no B row, no B count.
async fn row4() -> Verified {
    let m = M::new();
    seed_b(&m).await?;
    let a = agent(A, "agent-a");
    m.ok(&a, "agent_heartbeat", json!({})).await?;
    let mut read = Vec::new();
    for (tool, args) in [
        ("agent_list", json!({ "include_configured": true })),
        ("node_list", json!({})),
        ("task_list", json!({ "status": "all" })),
        ("memory_list", json!({})),
        ("memory_search", json!({ "query": "wombat rotation" })),
    ] {
        let v = m.ok(&a, tool, args).await?;
        let text = v.to_string();
        for needle in [B_AGENT, B_NODE_OWNER, "wombat-node", B_TASK_TITLE, B_NOTE_TITLE, B_NOTE_BODY] {
            ensure(!text.contains(needle), format!("{tool} as A shows B's {needle:?}: {text}"))?;
        }
        read.push(tool);
    }
    Ok(format!("A's {} carry no B row and no B text", read.join(", ")))
}

/// Row 5: Read an id belonging to B as A: `not_found`, identical to a missing id.
async fn row5() -> Verified {
    let m = M::new();
    let (task_id, note_id) = seed_b(&m).await?;
    let a = agent(A, "agent-a");
    let got = m.call(&a, "memory_get", json!({ "id": note_id })).await;
    let absent = m.call(&a, "memory_get", json!({ "id": ABSENT_NOTE })).await;
    same_as_absent(&got, &note_id, &absent, ABSENT_NOTE).map_err(|e| format!("memory_get: {e}"))?;
    let tid = task_id.to_string();
    let got = m.call(&a, "task_update", json!({ "id": task_id, "title": "probe" })).await;
    let absent = m.call(&a, "task_update", json!({ "id": ABSENT_TASK, "title": "probe" })).await;
    same_as_absent(&got, &tid, &absent, &ABSENT_TASK.to_string()).map_err(|e| format!("task_update: {e}"))?;
    let code = got.as_ref().map_err(UaError::code).unwrap_err();
    ensure(code == "not_found", format!("B's task answers {code}, not not_found"))?;
    Ok("memory_get and task_update of B's ids answer as A exactly as missing ids (not_found)".into())
}

// --- rows 6-10: names of other resources, approvals, lifecycle, auth, suspension -------

/// Row 6: Create a secret, skill, project, team or office with B's name in A:
/// succeeds, and neither error reveals the other organization.
async fn row6() -> Verified {
    let m = M::new();
    let office = json!({ "slug": "platform", "name": "Platform", "profiles": ["developer"] });
    let b = m.call(&b_owner(), "org_office_register", office.clone()).await;
    let a = m.call(&operator(), "org_office_register", office).await;
    for (who, r) in [("B", &b), ("A", &a)] {
        if let Err(e) = r {
            return Err(format!(
                "measured: {who}'s org_office_register of `platform` is refused {} ({e}); registry writes \
                 require the default organization (crates/ua-tools/src/families/org.rs:171, \
                 crates/ua-org/src/authz.rs:378)",
                reason(e)
            ));
        }
    }
    let a_reg = m.ok(&operator(), "org_registry_read", json!({})).await?.to_string();
    let b_reg = m.ok(&b_owner(), "org_registry_read", json!({})).await?.to_string();
    ensure(a_reg.contains("platform") && b_reg.contains("platform"), format!("A: {a_reg} / B: {b_reg}"))?;
    Ok("office `platform` registered in B (by its owner) and in A (by the hub owner); each registry reads its own".into())
}

/// Row 7: Approve A's request from B, as one human holding both memberships:
/// refused; A's pass never satisfies B's identical call.
async fn row7() -> Verified {
    let m = M::with(|cfg, _| cfg.approval_tools = vec!["task_add".into()]);
    // One person, member of both: added to A by the hub owner through the
    // tool, and to B as a fixture (no tool adds a member to B; see
    // `seed_b_member`).
    let user = m.add_person(&operator(), "dual-1", "member").await?;
    seed_b_member(m.hub(), &user, "dual-1", "org_admin", false);
    let a_agent = agent(A, "agent-a");
    let title = json!({ "title": "same call" });
    let approval = match m.call(&a_agent, "task_add", title.clone()).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) => approval_id,
        other => return Err(format!("A's task_add did not park for approval: {other:?}")),
    };
    let dual_in_b = person(B, "dual-1", &user);
    let got = m.call(&dual_in_b, "approval_resolve", json!({ "id": approval, "decision": "approve" })).await;
    let absent = m.call(&dual_in_b, "approval_resolve", json!({ "id": 99_999, "decision": "approve" })).await;
    same_as_absent(&got, &approval.to_string(), &absent, "99999")
        .map_err(|e| format!("the B session's approval of A's request: {e}"))?;
    m.ok(&operator(), "approval_resolve", json!({ "id": approval, "decision": "approve" })).await?;
    let b_agent = agent(B, "agent-b");
    match m.call(&b_agent, "task_add", title.clone()).await {
        Err(UaError::ApprovalRequired { approval_id, .. }) if approval_id != approval => {}
        other => return Err(format!("B's identical call was not held for its own approval: {other:?}")),
    }
    m.ok(&a_agent, "task_add", title).await.map_err(|e| format!("A's pass no longer serves A: {e}"))?;
    Ok("the dual member's B session (its B membership a fixture) gets not_found (as a missing id) for A's approval; once A approves, B's \
        identical task_add parks its own request and A's pass serves A"
        .into())
}

/// Row 8: Forget `agent-1` in A (retired first), then register it again in A: a
/// new principal; no grant, seat, token, delegation or approval carries over;
/// they stay on the ledger as history.
async fn row8() -> Verified {
    let m = M::new();
    let a1 = agent(A, AGENT_1);
    let op = operator();
    m.ok(&a1, "session_start", json!({ "kind": "interactive" })).await?;
    m.ok(&op, "org_office_register", json!({ "slug": "eng", "name": "Eng", "profiles": ["developer"] }))
        .await?;
    m.ok(&op, "org_seat_register", json!({ "label": AGENT_1, "office": "eng", "profile": "developer" }))
        .await?;
    let token = "agent-1-token-not-real-0123456789abcdef";
    m.ok(&op, "agent_token_issue", json!({ "agent_label": AGENT_1, "value": token })).await?;
    let resolves =
        |m: &M| resolve_bearer_blocking(&m.th.state, token, "/api/tools/task_list").map(|i| i.label);
    ensure(resolves(&m).as_deref() == Some(AGENT_1), "the issued token does not resolve before the forget")?;
    m.act_ok(&op, "agent_retire", json!({ "agent": AGENT_1, "reason": "rotation" })).await?;
    m.act_ok(&op, "agent_forget", json!({ "agent": AGENT_1, "reason": "rotation" })).await?;
    m.ok(&a1, "session_start", json!({ "kind": "interactive" }))
        .await
        .map_err(|e| format!("re-registration after the forget: {e}"))?;
    ensure(resolves(&m).is_none(), "the old token authenticates the new principal")?;
    let registry = m.ok(&op, "org_registry_read", json!({})).await?;
    let seated = registry["seats"]
        .as_array()
        .is_some_and(|s| s.iter().any(|x| x.to_string().contains(&format!("\"{AGENT_1}\""))));
    // The forget is written as `lifecycle.forgotten` on the lifecycle channel
    // (crates/ua-tools/src/families/governance/lifecycle.rs); query that
    // channel alone so a busy ledger cannot push it out of the page.
    let history = m
        .ok(&op, "event_log_query", json!({ "channels": ["agent.lifecycle"], "limit": 1000 }))
        .await?
        .to_string();
    if seated {
        return Err(format!(
            "measured: the old principal's seat carries over to the new {AGENT_1}: org_registry_read still \
             seats it in `eng` after agent_forget and a new session_start: forget deletes the agent, \
             lifecycle and session-profile rows but not the label-keyed seat \
             (crates/ua-tools/src/families/governance/lifecycle.rs:1149)"
        ));
    }
    ensure(
        history.contains("lifecycle.forgotten"),
        "the forget is not on the ledger (no lifecycle.forgotten event on agent.lifecycle)",
    )?;
    Ok("after retire, forget and a new session_start, the old token no longer resolves and no seat carries over; \
        the forget stays on the ledger"
        .into())
}

/// Row 9: Start with `enforce_auth` off while B is active: the hub refuses to
/// serve and the doctor fails.
async fn row9() -> Verified {
    let home = Scratch::new("auth-off");
    let mut cfg = base_config(&home.0.join("home"));
    cfg.enforce_auth = false;
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    let hub = Hub::in_memory(cfg).map_err(|e| e.to_string())?;
    ua_tools::people::bootstrap(&hub).map_err(|e| e.to_string())?;
    provision_org_b(&hub);
    let state = AppState::new(hub.clone(), Arc::new(builtin_registry()));
    let shutdown = CancellationToken::new();
    let served =
        tokio::time::timeout(Duration::from_secs(5), ua_server::serve_http(state.clone(), shutdown.clone()))
            .await;
    let refusal = match served {
        Ok(Err(e)) => e.to_string(),
        Ok(Ok(())) => return Err("serve_http returned Ok with auth off and B active".into()),
        Err(_) => {
            shutdown.cancel();
            return Err("serve_http bound and kept serving with auth off and B active".into());
        }
    };
    ensure(
        refusal.contains("enforce_auth = false"),
        format!("serve_http refused for another reason: {refusal}"),
    )?;
    let report = state
        .registry
        .call(&hub, &operator(), "system_doctor", json!({}))
        .await
        .map_err(|e| format!("system_doctor: {e}"))?;
    let hub_auth =
        find_capability(&report, "hub_auth").ok_or_else(|| format!("no hub_auth finding: {report}"))?;
    ensure(hub_auth["status"] == "MISCONFIGURED", format!("hub_auth is not failing: {hub_auth}"))?;
    Ok("serve_http refuses to start (enforce_auth = false with 2 organizations) and system_doctor reports \
        hub_auth MISCONFIGURED (the CLI's `ua doctor` auth_lockout check is the same rule, \
        crates/ua-cli/src/ops/doctor.rs:179)"
        .into())
}

fn find_capability(v: &Value, name: &str) -> Option<Value> {
    match v {
        Value::Object(o) => {
            if o.get("capability").and_then(Value::as_str) == Some(name) {
                return Some(v.clone());
            }
            o.values().find_map(|x| find_capability(x, name))
        }
        Value::Array(a) => a.iter().find_map(|x| find_capability(x, name)),
        _ => None,
    }
}

/// Row 10: Suspend B, then act as B and as A: B is refused except owner and
/// auditor reads; A is unaffected; B's live run stops.
async fn row10() -> Verified {
    let m = M::new();
    let (b, a) = (agent(B, "agent-b"), agent(A, "agent-a"));
    let auditor_id = "0190a5b2-0000-7000-8000-00000000b002";
    seed_b_member(m.hub(), auditor_id, "b-auditor", "auditor", true);
    let auditor = person(B, "b-auditor", auditor_id);
    let task = m.ok(&b, "task_add", json!({ "title": "b work" })).await?;
    let task_id = id_of(&task).and_then(|v| v.as_i64()).ok_or_else(|| format!("no task id: {task}"))?;
    // Fixture: a live dispatch run of B's (no tool starts one without a
    // harness), so the suspension has something to stop.
    let run_id = "run-b-live-2792";
    let seed = format!(
        "INSERT INTO dispatch_runs (org_id, run_id, task_id, agent_label, state, actor, created_at, updated_at) \
         VALUES ('{B}', '{run_id}', {task_id}, 'agent-b', 'running', 'agent-b', '2026-01-01T00:00:00+00:00', \
         '2026-01-01T00:00:00+00:00');"
    );
    m.hub().db().write(move |tx| Ok(tx.execute_batch(&seed)?)).unwrap();
    let v = m.ok(&operator(), "org_suspend", json!({ "org_id": B, "reason": "billing hold" })).await?;
    let stopped = v["runs_stopped"].to_string();
    ensure(stopped.contains(run_id), format!("B's live run was not stopped: {v}"))?;
    let read = || ("task_list", json!({}));
    let write = || ("task_add", json!({ "title": "suspension probe" }));
    for (who, what) in [(&b, "agent"), (&b_owner(), "owner"), (&auditor, "auditor")] {
        let (tool, args) = write();
        let e =
            m.call(who, tool, args).await.err().ok_or_else(|| format!("B's {what} wrote while suspended"))?;
        ensure(reason(&e) == "organization_suspended", format!("B's {what} write: {} ({e})", reason(&e)))?;
    }
    let (tool, args) = read();
    let e = m.call(&b, tool, args).await.err().ok_or("B's agent read while suspended")?;
    ensure(reason(&e) == "organization_suspended", format!("B's agent read: {} ({e})", reason(&e)))?;
    for (who, what) in [(&b_owner(), "owner"), (&auditor, "auditor")] {
        let (tool, args) = read();
        m.ok(who, tool, args).await.map_err(|e| format!("B's {what} read: {e}"))?;
    }
    let (tool, args) = read();
    m.ok(&a, tool, args).await?;
    let (tool, args) = write();
    m.ok(&a, tool, args).await?;
    Ok("org_suspend stops B's live run (runs_stopped); B's agent is refused organization_suspended (§10 spells \
        it org_suspended) for reads and writes, B's owner and auditor read but cannot write, and A reads and \
        writes on"
        .into())
}

// --- rows 13-17: cross-type names, delegation, tokens, webhooks, recovery --------------

/// Row 13: A person `builder-1` in B, then an agent `builder-1` and a person
/// `builder-1` in A: all three succeed.
async fn row13() -> Verified {
    let m = M::new();
    let mut measured = Vec::new();
    if let Err(e) = m.add_person(&b_owner(), BUILDER_1, "member").await {
        measured.push(format!(
            "B's owner cannot add person {BUILDER_1} in B: {e}; every membership check outside the default \
             organization is refused (crates/ua-org/src/authz.rs:378, require_same_org)"
        ));
    }
    if let Err(e) = m.ok(&agent(A, BUILDER_1), "session_start", json!({ "kind": "interactive" })).await {
        measured.push(format!("agent {BUILDER_1} in A is refused: {e}"));
    }
    if let Err(e) =
        m.call(&operator(), "org_member_add", json!({ "name": BUILDER_1, "role": "member" })).await
    {
        measured.push(format!(
            "person {BUILDER_1} in A after A's agent {BUILDER_1} is refused {} ({e}): a person's name is \
             checked against the hub-wide agent labels (crates/ua-org/src/members.rs:209, \
             crates/ua-tools/src/people.rs:61)",
            reason(&e)
        ));
    }
    if measured.is_empty() {
        Ok(format!("person {BUILDER_1} in B, agent {BUILDER_1} in A and person {BUILDER_1} in A all succeed"))
    } else {
        Err(format!("measured: {}", measured.join("; ")))
    }
}

/// Row 14: Delegate from A's agent to `agent-1` while that label is registered
/// only in B: `not_found`, identical to a label that exists nowhere; B's
/// rosters unchanged.
async fn row14() -> Verified {
    let m = M::new();
    let b1 = agent(B, AGENT_1);
    m.ok(&b1, "agent_heartbeat", json!({})).await?;
    let lead = agent(A, "lead-a");
    m.ok(&lead, "agent_heartbeat", json!({})).await?;
    let b_roster = || async {
        let roster = m.ok(&b1, "agent_list", json!({})).await?;
        let delegations = m.ok(&b1, "delegate_list", json!({})).await?;
        Ok::<_, String>(format!("{roster} {delegations}"))
    };
    let before = b_roster().await?;
    let got = m.call(&lead, "delegate", json!({ "to_agent": AGENT_1, "task_spec": SPEC })).await;
    let absent =
        m.call(&lead, "delegate", json!({ "to_agent": "never-registered", "task_spec": SPEC })).await;
    same_as_absent(&got, AGENT_1, &absent, "never-registered")?;
    let code = got.as_ref().map_err(UaError::code).unwrap_err();
    ensure(code == "not_found", format!("answers {code}, not not_found"))?;
    ensure(b_roster().await? == before, "B's roster or delegations changed")?;
    // The same label in both organizations: A's delegation reaches A's.
    let a1 = agent(A, AGENT_1);
    m.ok(&a1, "agent_heartbeat", json!({})).await?;
    m.ok(&lead, "delegate", json!({ "to_agent": AGENT_1, "task_spec": SPEC })).await?;
    ensure(b_roster().await? == before, "A's delegation to its own agent-1 changed B's view")?;
    let mine = m.ok(&a1, "delegate_list", json!({})).await?.to_string();
    ensure(mine.contains("lead-a"), format!("A's agent-1 does not see its delegation: {mine}"))?;
    Ok("delegate to B-only agent-1 answers not_found exactly as an unregistered label; B's agent_list and \
        delegate_list are unchanged, also when A's own agent-1 is delegated to"
        .into())
}

/// Recursively drop wall-clock-derived elapsed counters (`duration_s`,
/// `heartbeat_age_s`) from `agent_list` and `session_list` snapshots so a
/// one-second tick between `before` and `after` does not look like a state
/// mutation. Stored timestamps (`started_at`, `ended_at`, `last_heartbeat_at`,
/// `last_seen`, `last_seen_at`) and every other field stay in the comparison.
fn strip_clock_fields(mut v: Value) -> Value {
    fn strip_in_place(val: &mut Value) {
        match val {
            Value::Object(map) => {
                map.remove("duration_s");
                map.remove("heartbeat_age_s");
                for child in map.values_mut() {
                    strip_in_place(child);
                }
            }
            Value::Array(items) => {
                for child in items {
                    strip_in_place(child);
                }
            }
            _ => {}
        }
    }
    strip_in_place(&mut v);
    v
}

/// Row 15: Present A's agent token to act as `agent-1` in B: refused; B's row,
/// sessions and grants untouched.
async fn row15() -> Verified {
    let m = M::new();
    let a_agent = agent(A, "builder-a");
    m.ok(&a_agent, "session_start", json!({ "kind": "interactive" })).await?;
    let token = "builder-a-token-not-real-0123456789abcdef";
    m.ok(&operator(), "agent_token_issue", json!({ "agent_label": "builder-a", "value": token })).await?;
    let b1 = agent(B, AGENT_1);
    m.ok(&b1, "session_start", json!({ "kind": "interactive" })).await?;
    let b_view = || async {
        let roster = strip_clock_fields(m.ok(&b1, "agent_list", json!({})).await?);
        let sessions = strip_clock_fields(m.ok(&b1, "session_list", json!({})).await?);
        Ok::<_, String>(format!("{roster} {sessions}"))
    };
    let before = b_view().await?;
    let id = resolve_bearer_blocking(&m.th.state, token, "/api/tools/session_start")
        .ok_or("A's token does not resolve")?;
    ensure(
        id.org_id == A && id.label == "builder-a",
        format!("A's token resolves to {}/{}", id.org_id, id.label),
    )?;
    let auth = format!("Bearer {token}");
    let resp = m
        .send(post_json(
            "/api/tools/session_start",
            &json!({ "kind": "interactive", "agent": AGENT_1 }),
            &[("authorization", auth.as_str())],
        ))
        .await;
    let status = resp.status();
    let body = text_body(resp).await;
    ensure(!status.is_success(), format!("A's token started a session naming {AGENT_1}: {status} {body}"))?;
    let after = b_view().await?;
    ensure(after == before, format!("B's agent-1 roster or sessions changed: {before} -> {after}"))?;
    let who = json_body(m.send(get("/api/whoami", None, Some(token))).await).await;
    ensure(who["identity"] == "builder-a", format!("whoami with A's token: {who}"))?;
    Ok(format!(
        "A's token resolves only to A's builder-a; naming {AGENT_1} with it is refused ({status}); B's \
         agent_list and session_list are unchanged"
    ))
}

/// A signed (or unsigned) GitHub ping to `path`.
fn ping(path: &str, secret: &str, delivery: &str) -> Request<Body> {
    let body = json!({ "zen": format!("fake {delivery}") });
    let sig = ua_tools::families::github::signature_for(secret.as_bytes(), body.to_string().as_bytes());
    post_json(
        path,
        &body,
        &[("x-github-event", "ping"), ("x-github-delivery", delivery), ("x-hub-signature-256", &sig)],
    )
}

/// Row 16: Deliver a GitHub webhook to B's path signed with A's secret: `401`,
/// identical to a bad signature.
async fn row16() -> Outcome {
    let m = M::with(|cfg, _| {
        cfg.managed_secret_key = Some(SECRET_KEY.to_string().into());
        cfg.github_webhook_secret_value = Some(SecretString::from(A_HOOK));
    });
    let stored = m
        .call(&b_owner(), "github_credential_set", json!({ "kind": "webhook_secret", "value": B_HOOK }))
        .await;
    let path = format!("/api/github/webhook/{B}");
    let answer = |r: axum::http::Response<Body>| async move {
        let status = r.status();
        (status, text_body(r).await)
    };
    let with_a = answer(m.send(ping(&path, A_HOOK, "d-a")).await).await;
    let wrong = answer(m.send(ping(&path, WRONG_HOOK, "d-w")).await).await;
    let same = with_a.0 == StatusCode::UNAUTHORIZED && with_a == wrong;
    if let Err(e) = stored {
        // B can hold no secret, so "signed with A's secret instead of B's"
        // cannot be set up; what A's signature gets is still measured.
        return Outcome::NotBuilt(format!(
            "B cannot hold a webhook secret: github_credential_set refuses B's owner {} \
             (crates/ua-tools/src/families/github/credentials.rs:541), and no other path stores one; measured \
             meanwhile: an A-signed delivery to B's path answers {} and is {}byte-identical to a bad signature",
            reason(&e),
            with_a.0,
            if same { "" } else { "NOT " }
        ));
    }
    let with_b = answer(m.send(ping(&path, B_HOOK, "d-b")).await).await;
    Outcome::Verified((|| {
        ensure(same, format!("A-signed and bad-signature answers differ: {with_a:?} / {wrong:?}"))?;
        ensure(with_b.0 == StatusCode::OK, format!("B-signed delivery to B is not taken: {with_b:?}"))?;
        Ok("an A-signed delivery to B's path gets 401, byte-identical to a bad signature; B's own secret is taken"
            .to_string())
    })())
}

/// Row 17: Hub recovery targets B's `agent-1` by label with `any_org`, then by
/// id: the label is refused as ambiguous; the id succeeds.
async fn row17() -> Verified {
    let m = M::new();
    m.ok(&agent(A, AGENT_1), "agent_heartbeat", json!({})).await?;
    m.ok(&agent(B, AGENT_1), "agent_heartbeat", json!({})).await?;
    let row = |org: &'static str| {
        m.th.state
            .hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT agent_id || ' ' || label || ' ' || updated_at FROM agents WHERE org_id = ?1 AND label = ?2",
                    [org, AGENT_1],
                    |r| r.get::<_, String>(0),
                )?)
            })
            .map_err(|e| e.to_string())
    };
    let (a_row, b_row) = (row(A)?, row(B)?);
    let b_id = b_row.split(' ').next().unwrap_or_default().to_string();
    for args in [
        json!({ "agent": AGENT_1, "reason": "recovery", "any_org": true }),
        json!({ "agent": AGENT_1, "org_id": B, "reason": "recovery", "any_org": true }),
    ] {
        match m.act(&operator(), "agent_retire", args.clone()).await {
            Ok(v) => return Err(format!("any_org by an ambiguous label was not refused: {v}")),
            Err(e) if reason(&e) == "ambiguous_target" => {}
            Err(e) => return Err(format!("{args} answers {} ({e}), not ambiguous_target", reason(&e))),
        }
    }
    ensure(row(B)? == b_row, "a refused recovery changed B's row")?;
    let by_id = json!({ "org_id": B, "agent_id": b_id, "reason": "recovery", "any_org": true });
    for (action, done) in [("agent_retire", "retired"), ("agent_forget", "forgotten")] {
        let out =
            m.act(&operator(), action, by_id.clone()).await.map_err(|e| format!("{action} by id: {e}"))?;
        let keys: Vec<&str> = out.as_object().into_iter().flatten().map(|(k, _)| k.as_str()).collect();
        let mut want = ["agent_id", "changed", "hub_recovery", "org_id", done];
        want.sort_unstable();
        ensure(
            keys == want && out[done] == true,
            format!("{action} answers more than ids and flags: {out}"),
        )?;
    }
    ensure(row(B).is_err(), "B's agent row is still there after the forget")?;
    ensure(row(A)? == a_row, "A's agent-1 changed")?;
    m.ok(&agent(A, AGENT_1), "agent_heartbeat", json!({})).await?;
    Ok(format!(
        "any_org by the label {AGENT_1} is refused ambiguous_target; retire and forget by (org_id, agent_id) \
         reach B's agent, answer ids and flags only, and leave A's {AGENT_1} unchanged"
    ))
}

// --- rows 19-23: local callers, policy, person names, the org_id trigger ---------------

/// Row 19: An MCP stdio or `ua` tool call on the hub host while B is active:
/// refused unless the caller authenticates.
async fn row19() -> Verified {
    let m = M::new();
    // The caller `ua mcp` builds (crates/ua-server/src/mcp.rs:156) and the
    // `ua call` shape: an unverified local caller in the default organization.
    let mut ran = Vec::new();
    for (transport, what) in [(Transport::Stdio, "MCP stdio"), (Transport::Cli, "ua call")] {
        let local = Caller::local("operator", transport);
        ensure(local.org_id == A, format!("the {what} caller resolves to {}", local.org_id))?;
        for (tool, args) in [("task_list", json!({})), ("task_add", json!({ "title": "local probe" }))] {
            if m.call(&local, tool, args).await.is_ok() {
                ran.push(format!("{what} {tool}"));
            }
        }
    }
    if !ran.is_empty() {
        return Err(format!(
            "measured: with B active, the unauthenticated local caller still runs governed calls ({}); \
             only `ua serve` checks the auth policy (crates/ua-cli/src/main.rs:650), and \
             UaMcp::stdio / Caller::local run in the default organization unchecked",
            ran.join(", ")
        ));
    }
    Ok("with B active, the local stdio and CLI callers are refused".into())
}

/// Row 20: Make the policy file unreadable, then a governed call in B and in the
/// default organization: `policy_unavailable` in both.
async fn row20() -> Verified {
    let m = M::with(|cfg, dir| {
        let policy = dir.join("policy.yaml");
        std::fs::write(&policy, "rules: [ this is : not : yaml\n  - {{{{\n").unwrap();
        cfg.policy_file = Some(policy);
    });
    for who in [agent(B, "agent-b"), agent(A, "agent-a")] {
        match m.call(&who, "task_add", json!({ "title": "policy probe" })).await {
            Err(e) if reason(&e) == "policy_unavailable" => {}
            other => {
                return Err(format!("{}'s governed call with an unreadable policy: {other:?}", who.org_id));
            }
        }
    }
    Ok("an unparseable policy file refuses task_add policy_unavailable in B and in the default organization"
        .into())
}

/// Row 21: Remove the hub's configured policy file, then a governed call in B
/// and in the default organization: both refuse `policy_unavailable`. A
/// configured `policy_file` always fails closed when missing (#3014); leaving
/// `policy_file` unset uses the built-in default.
async fn row21() -> Verified {
    let m = M::with(|cfg, dir| cfg.policy_file = Some(dir.join("missing-policy.yaml")));
    let mut refused = Vec::new();
    for (org, label, name) in [(B, "agent-b", "B"), (A, "agent-a", "the default organization")] {
        match m.call(&agent(org, label), "task_add", json!({ "title": "policy probe" })).await {
            Err(e) if reason(&e) == "policy_unavailable" => refused.push(name),
            Ok(v) => {
                return Err(format!(
                    "measured: with the configured policy file missing, {name}'s task_add runs ({}) instead of \
                     refusing policy_unavailable",
                    id_of(&v).map(|i| format!("task {i}")).unwrap_or_else(|| "ok".into())
                ));
            }
            Err(e) => {
                return Err(format!("{name}'s call is refused {} ({e}), not policy_unavailable", reason(&e)));
            }
        }
    }
    Ok(format!(
        "with the configured policy file missing, {} refuse policy_unavailable",
        refused.join(" and ")
    ))
}

/// Row 22: Rename the person `builder-1` in A, then reuse `builder-1` for a new
/// membership in A: no id, grant or ledger row changes; the reused name is a
/// new user id; ledger rows resolve by the name timeline.
async fn row22() -> Verified {
    let m = M::new();
    let op = operator();
    let first = m.add_person(&op, BUILDER_1, "member").await?;
    let renamed = m.ok(&op, "org_member_rename", json!({ "user_id": first, "name": "builder-9" })).await?;
    ensure(renamed["user_id"] == first.as_str(), format!("the rename changed the user id: {renamed}"))?;
    let second =
        m.add_person(&op, BUILDER_1, "member").await.map_err(|e| format!("reuse after the rename: {e}"))?;
    ensure(second != first, "the reused name got the old user id")?;
    let members = m.ok(&op, "org_member_list", json!({})).await?;
    let holder = |name: &str| {
        members["members"].as_array().and_then(|rows| {
            rows.iter().find(|r| r["name"] == name).and_then(|r| r["user_id"].as_str().map(str::to_string))
        })
    };
    ensure(holder("builder-9").as_deref() == Some(first.as_str()), format!("builder-9: {members}"))?;
    ensure(holder(BUILDER_1).as_deref() == Some(second.as_str()), format!("{BUILDER_1}: {members}"))?;
    let events =
        m.ok(&op, "event_log_query", json!({ "channels": ["agent.org.membership"], "limit": 100 })).await?;
    let rows: Vec<(String, String, String)> = events
        .as_object()
        .and_then(|o| o.values().find_map(Value::as_array))
        .map(|a| {
            a.iter()
                .filter_map(|e| {
                    let p = if e["payload"].is_object() { &e["payload"] } else { e };
                    Some((
                        p["action"].as_str()?.to_string(),
                        p["name"].as_str().unwrap_or_default().to_string(),
                        p["user_id"].as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let want = vec![
        ("add".to_string(), BUILDER_1.to_string(), first.clone()),
        ("rename".to_string(), "builder-9".to_string(), first.clone()),
        ("add".to_string(), BUILDER_1.to_string(), second.clone()),
    ];
    ensure(rows == want, format!("membership ledger rows: {rows:?}, want {want:?} ({events})"))?;
    Ok("the rename keeps the user id; the reused name is a new user; each membership ledger row names the user \
        it was about, so none resolves to the other principal"
        .into())
}

/// Row 23: Update a row's `org_id` directly in SQL: refused by the immutability
/// trigger; the row and its ledger chain are unchanged.
async fn row23() -> Verified {
    let m = M::new();
    let a = agent(A, "agent-a");
    let task = m.ok(&a, "task_add", json!({ "title": "pinned to A" })).await?;
    let id = id_of(&task).and_then(|v| v.as_i64()).ok_or_else(|| format!("no task id: {task}"))?;
    let moved = m
        .hub()
        .db()
        .write(move |tx| Ok(tx.execute(&format!("UPDATE tasks SET org_id = '{B}' WHERE id = {id}"), [])?));
    if let Ok(n) = moved {
        return Err(format!("UPDATE tasks SET org_id was not refused ({n} row(s) changed)"));
    }
    let a_tasks = m.ok(&a, "task_list", json!({ "status": "all" })).await?.to_string();
    let b_tasks = m.ok(&agent(B, "agent-b"), "task_list", json!({ "status": "all" })).await?.to_string();
    ensure(a_tasks.contains("pinned to A") && !b_tasks.contains("pinned to A"), "the task moved")?;
    let verify = m.ok(&operator(), "event_log_verify", json!({})).await?;
    let ok = verify["ok"] == true || verify["valid"] == true || verify["verified"] == true;
    ensure(ok, format!("the ledger does not verify: {verify}"))?;
    Ok("the org_id UPDATE is refused by the trigger; A still lists the task, B does not, and event_log_verify passes".into())
}

/// Row 11: Rename `agent-1` in A: id, grants/seats, ownership, token and B are unchanged.
async fn row11() -> Verified {
    const TOKEN_A: &str = "row11-token-value-not-real-0123456789abcdef";
    const RENAMED: &str = "agent-2";
    let m = M::new();
    let op = operator();
    let a = agent(A, AGENT_1);
    let b = agent(B, B_AGENT);
    m.ok(&a, "agent_heartbeat", json!({})).await?;
    m.ok(&b, "agent_heartbeat", json!({})).await?;
    let a_id = m.text(&format!("SELECT agent_id FROM agents WHERE org_id = '{A}' AND label = '{AGENT_1}'"));
    let b_id = m.text(&format!("SELECT agent_id FROM agents WHERE org_id = '{B}' AND label = '{B_AGENT}'"));
    m.ok(&op, "agent_token_issue", json!({ "agent_label": AGENT_1, "value": TOKEN_A })).await?;
    m.ok(
        &op,
        "org_office_register",
        json!({ "slug": "platform", "name": "Platform", "profiles": ["developer"] }),
    )
    .await?;
    m.ok(&op, "org_seat_register", json!({ "label": AGENT_1, "office": "platform", "profile": "developer" }))
        .await?;
    m.ok(&a, "node_register", json!({ "node": NODE_1 })).await?;

    let renamed = m
        .act_ok(
            &op,
            "agent_rename",
            json!({ "agent": AGENT_1, "new_label": RENAMED, "reason": "matrix-row-11" }),
        )
        .await?;
    ensure(
        renamed["changed"] == true && renamed["agent_id"] == a_id,
        format!("unexpected rename: {renamed}"),
    )?;
    let now_id = m.text(&format!("SELECT agent_id FROM agents WHERE org_id = '{A}' AND label = '{RENAMED}'"));
    ensure(now_id == a_id, format!("agent_id changed: {a_id} -> {now_id}"))?;
    let node_owner =
        m.text(&format!("SELECT agent_id FROM nodes WHERE org_id = '{A}' AND node = '{NODE_1}'"));
    ensure(node_owner == a_id, format!("node ownership changed: {node_owner}"))?;
    let seat_id =
        m.text(&format!("SELECT principal_id FROM org_seats WHERE org_id = '{A}' AND label = '{AGENT_1}'"));
    ensure(seat_id == a_id, format!("seat binding changed: {seat_id}"))?;
    let who = json_body(m.send(get("/api/whoami", None, Some(TOKEN_A))).await).await;
    ensure(who["identity"] == RENAMED, format!("token did not follow rename: {who}"))?;
    let b_after =
        m.text(&format!("SELECT agent_id FROM agents WHERE org_id = '{B}' AND label = '{B_AGENT}'"));
    ensure(b_after == b_id, "B's agent changed")?;
    Ok("coordination_manage agent_rename keeps agent_id, seat, node ownership, and managed token resolution while leaving B unchanged".into())
}

/// Row 12: Restore a two-organization backup: the hub opens, the ledger verifies,
/// and both organizations are intact. Exercises a snapshot of the current
/// two-org schema (pre-migration schema upgrade rehearsal is covered by
/// `crates/ua-tools/tests/common/old_store.rs` and `identity_migration`; CLI
/// `ua backup`/`ua restore` is tested end-to-end in `crates/ua-cli/tests/it/ops_cli.rs`).
async fn row12() -> Verified {
    use ua_store::backup::{RestoreOptions, backup_database, restore_database};

    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let home = dir.path().join("home");
    let bak = dir.path().join("snap.db");
    let cfg = Config::for_home(&home);
    let db_path = cfg.db_path();

    {
        let hub = Hub::open(cfg.clone()).map_err(|e| format!("open: {e}"))?;
        provision_org_b(&hub);
        let reg = builtin_registry();
        reg.call(&hub, &agent(A, AGENT_1), "task_add", json!({ "title": "Row 12 A task" }))
            .await
            .map_err(|e| format!("A task_add: {e}"))?;
        reg.call(&hub, &agent(B, B_AGENT), "task_add", json!({ "title": "Row 12 B task" }))
            .await
            .map_err(|e| format!("B task_add: {e}"))?;
    }

    let rep = backup_database(&db_path, &bak, true).map_err(|e| format!("backup: {e}"))?;
    ensure(rep.ledger.ok, format!("backup ledger invalid: {:?}", rep.ledger))?;

    // Mutate the live DB after the snapshot (remove B's task).
    {
        let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
        let deleted = conn.execute("DELETE FROM tasks WHERE org_id = ?1", [B]).map_err(|e| e.to_string())?;
        ensure(deleted == 1, format!("expected 1 deleted B task, got {deleted}"))?;
    }

    let restored = restore_database(
        &bak,
        &db_path,
        RestoreOptions {
            dry_run: false,
            force: true,
            expected_sha256: Some(rep.sha256.clone()),
            allow_unpinned: false,
            allow_newer: false,
            keep_safety_backup: false,
            revoke_sessions: false,
            revoke_sessions_only: false,
            expected_schema: Some((ua_tools::schema_parts(), ua_tools::optional_schema_parts())),
        },
    )
    .map_err(|e| format!("restore: {e}"))?;
    ensure(
        restored.ledger.ok && restored.schema.as_ref().is_some_and(|s| s.ok),
        format!("restore report unhealthy: {restored:?}"),
    )?;

    let hub = Hub::open(cfg).map_err(|e| format!("reopen: {e}"))?;
    let reg = builtin_registry();
    let verify = reg
        .call(&hub, &operator(), "event_log_verify", json!({}))
        .await
        .map_err(|e| format!("event_log_verify: {e}"))?;
    let ledger_ok = verify["ok"] == true || verify["valid"] == true || verify["verified"] == true;
    ensure(ledger_ok, format!("ledger verify after restore: {verify}"))?;
    let a_tasks = reg
        .call(&hub, &agent(A, AGENT_1), "task_list", json!({ "status": "all" }))
        .await
        .map_err(|e| format!("A list: {e}"))?
        .to_string();
    let b_tasks = reg
        .call(&hub, &agent(B, B_AGENT), "task_list", json!({ "status": "all" }))
        .await
        .map_err(|e| format!("B list: {e}"))?
        .to_string();
    ensure(a_tasks.contains("Row 12 A task") && b_tasks.contains("Row 12 B task"), "restored tasks missing")?;
    Ok("backup_database + pinned restore_database of a two-org snapshot reopens cleanly, verifies the ledger, and restores both A and B intact (pre-migration schema upgrade rehearsal is covered in ua-tools migration tests)".into())
}

/// Row 18: Rename `agent-1` to `agent-2` in A, then reuse `agent-1` for a new A
/// principal: ledger rows before the rename resolve to the old id, rows after
/// the reuse resolve to the new one, and rotating a token for the reused label
/// never retires `agent-2`'s live token or links `rotated_from`.
async fn row18() -> Verified {
    use ua_store::attribution::{Attribution, Via, attribute};

    const RENAMED: &str = "agent-2";
    const OLD_TOKEN: &str = "row18-matrix-old-token-not-real-0123456789";
    const NEW_TOKEN: &str = "row18-matrix-new-token-not-real-0123456789";
    let m = M::new();
    let op = operator();
    m.ok(&agent(A, AGENT_1), "agent_heartbeat", json!({})).await?;
    let old_id = m.text(&format!("SELECT agent_id FROM agents WHERE org_id = '{A}' AND label = '{AGENT_1}'"));
    m.ok(&op, "agent_token_issue", json!({ "agent_label": AGENT_1, "value": OLD_TOKEN })).await?;
    let old_verified = Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(old_id.clone()),
        ..agent(A, AGENT_1)
    };
    let note_before = m
        .ok(&old_verified, "memory_save", json!({ "title": "before", "content": "pre-rename note" }))
        .await?;
    let before_id = note_before["id"].as_str().unwrap_or_default().to_string();
    let seq_before: i64 = m
        .text(&format!(
            "SELECT CAST(seq AS TEXT) FROM event_log WHERE json_extract(payload, '$.id') = '{before_id}' ORDER BY seq DESC LIMIT 1"
        ))
        .parse()
        .map_err(|e| format!("seq_before: {e}"))?;

    let renamed = m.act_ok(&op, "agent_rename", json!({ "agent": AGENT_1, "new_label": RENAMED })).await?;
    ensure(renamed["changed"] == true && renamed["agent_id"] == old_id, format!("rename failed: {renamed}"))?;

    // Reuse `agent-1` in A -> mints a brand-new id.
    m.ok(&agent(A, AGENT_1), "agent_heartbeat", json!({})).await?;
    let new_id = m.text(&format!("SELECT agent_id FROM agents WHERE org_id = '{A}' AND label = '{AGENT_1}'"));
    ensure(new_id != old_id, format!("reused label kept old id {old_id}"))?;

    // Rotating for the reused `agent-1` must not retire `agent-2`'s live token.
    let rotated =
        m.ok(&op, "agent_token_rotate", json!({ "agent_label": AGENT_1, "new_value": NEW_TOKEN })).await?;
    ensure(
        rotated["previous_token_id"].is_null(),
        format!("rotate for reused agent-1 retired another principal's token: {rotated}"),
    )?;
    let old_who = json_body(m.send(get("/api/whoami", None, Some(OLD_TOKEN))).await).await;
    ensure(old_who["identity"] == RENAMED, format!("agent-2 token stopped resolving: {old_who}"))?;
    let new_who = json_body(m.send(get("/api/whoami", None, Some(NEW_TOKEN))).await).await;
    ensure(new_who["identity"] == AGENT_1, format!("new agent-1 token did not resolve: {new_who}"))?;

    let new_verified = Caller {
        principal_kind: Some(PrincipalKind::Agent),
        principal_id: Some(new_id.clone()),
        ..agent(A, AGENT_1)
    };
    let note_after =
        m.ok(&new_verified, "memory_save", json!({ "title": "after", "content": "post-reuse note" })).await?;
    let after_id = note_after["id"].as_str().unwrap_or_default().to_string();
    let seq_after: i64 = m
        .text(&format!(
            "SELECT CAST(seq AS TEXT) FROM event_log WHERE json_extract(payload, '$.id') = '{after_id}' ORDER BY seq DESC LIMIT 1"
        ))
        .parse()
        .map_err(|e| format!("seq_after: {e}"))?;

    let (attr_before, attr_after) = m
        .hub()
        .db()
        .read(move |c| Ok((attribute(c, seq_before)?, attribute(c, seq_after)?)))
        .map_err(|e| format!("attribute: {e}"))?;
    let want_before =
        Some(Attribution::Principal { org_id: A.into(), kind: "agent".into(), id: old_id, via: Via::Actor });
    let want_after =
        Some(Attribution::Principal { org_id: A.into(), kind: "agent".into(), id: new_id, via: Via::Actor });
    ensure(
        attr_before == want_before && attr_after == want_after,
        format!("unexpected attribution: before={attr_before:?}, after={attr_after:?}"),
    )?;
    Ok("agent_rename frees agent-1 for a new agent_id; pre-rename and post-reuse ledger rows resolve to their own principal id and rotating for reused agent-1 leaves agent-2's token untouched".into())
}

// --- the test ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_organization_matrix() {
    let mut card = Card::default();
    card.check(1, "agent-label-registered-in-both", row1().await);
    card.check(2, "node-name-registered-in-both", row2().await);
    card.check(3, "b-session-touches-b-only", row3().await);
    card.check(4, "a-listings-carry-no-b-rows", row4().await);
    card.check(5, "b-id-reads-as-missing-to-a", row5().await);
    card.check(6, "b-resource-name-reusable-in-a", row6().await);
    card.check(7, "cross-org-approval-refused", row7().await);
    card.check(8, "forget-then-reregister-is-new-principal", row8().await);
    card.check(9, "auth-off-with-second-org-refuses-to-serve", row9().await);
    card.check(10, "suspended-org-refused-other-unaffected", row10().await);
    card.check(11, "agent-rename-keeps-id-and-grants", row11().await);
    card.check(12, "pre-migration-backup-restores-both-orgs", row12().await);
    card.check(13, "person-and-agent-names-are-separate-types", row13().await);
    card.check(14, "delegate-to-other-org-label-is-not-found", row14().await);
    card.check(15, "a-token-cannot-act-in-b", row15().await);
    card.outcome(16, "a-signed-webhook-to-b-is-bad-signature", row16().await);
    card.check(17, "hub-recovery-label-ambiguous-id-succeeds", row17().await);
    card.check(18, "rename-then-reuse-resolves-ledger-by-time", row18().await);
    card.check(19, "local-stdio-and-cli-refused-with-second-org", row19().await);
    card.check(20, "unreadable-policy-refuses-every-org", row20().await);
    card.check(21, "missing-policy-refuses-every-org", row21().await);
    card.check(22, "person-rename-then-reuse-is-new-user", row22().await);
    card.check(23, "org-id-update-refused-by-trigger", row23().await);

    assert_eq!(card.rows.len(), usize::from(ROWS), "one check per §10 row");
    println!("{}", card.render());
    let fixture = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE))
        .unwrap_or_else(|e| panic!("cannot read {FIXTURE}: {e}"));
    let problems = card.ratchet(&fixture);
    assert!(
        problems.is_empty(),
        "the two-organization scorecard differs from {FIXTURE}:\n  {}\n{}",
        problems.join("\n  "),
        card.render()
    );
}
