//! The agent and session tables are tenant data (`docs/organization.md`,
//! the agents and sessions family).
//!
//! - `organization.v1.tools.agents` gives `agents`, `agent_sessions`,
//!   `agent_tokens`, `agent_lifecycle`, `session_profiles`,
//!   `session_credentials`, `session_handoff_notes`, `session_wake` and
//!   `session_wake_offers` their `org_id` and triggers; `agents.v2.org_scope`
//!   adds the organization-led indexes and the triggers that keep every
//!   reference (a session's agent and task, a token's agent, a credential's
//!   node and item, a note's and a wake row's session) in one organization.
//! - An agent belongs to the organization of the credential it
//!   authenticates with; agent labels are local to it (slice I9).
//!
//! - `identity.v1.tools.credentials` (slice I5a of
//!   `docs/identity-migration.md`) puts the principal's id beside every label
//!   these tables (and the OAuth tables) carry, filled from the label in the
//!   row's own organization as the row is written; existing rows keep `NULL`
//!   until the backfill (I6), and reads still use the labels (I7).
//!
//! No upgrade moves, rewrites or drops a row: every existing row is the
//! default organization's. A second organization is created at the storage
//! level, as no tool creates one yet, and its callers are built by hand.
//! Every value here is fake.

use std::path::Path;

#[path = "../common/legacy_identity.rs"]
mod legacy_identity;

use legacy_identity as fx;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";
const SUSPENDED: &str = "org-suspended";
const UNKNOWN: &str = "missing-org";
const PARTS: [&str; 2] = ["organization.v1.tools.agents", "agents.v2.org_scope"];
const TABLES: [&str; 9] = [
    "agents",
    "agent_sessions",
    "agent_tokens",
    "agent_lifecycle",
    "session_profiles",
    "session_credentials",
    "session_handoff_notes",
    "session_wake",
    "session_wake_offers",
];

/// Default-organization labels.
const A_AGENT: &str = "heron-agent";
const A_LEAD: &str = "heron-lead";
const A_DEVICE: &str = "builder-1";
const A_NODE: &str = "node-a";
const A_ROOT: &str = "/srv/work-a";

/// Organization-B labels and text that must never reach the default
/// organization's ledger or replies.
const B_AGENT: &str = "osprey-agent-not-real";
const B_PEER: &str = "kestrel-peer-not-real";
const B_DEVICE: &str = "kestrel-device-not-real";
const B_SQUAT: &str = "falcon-squat-not-real";
const B_HOST: &str = "osprey-host-not-real";
const B_BRANCH: &str = "osprey-branch-not-real";
const B_EXT: &str = "osprey-external-session-not-real";
const B_WORKTREE: &str = "/srv/osprey-worktree-not-real";
const B_TRANSCRIPT: &str = "/srv/osprey-transcript-not-real";
const B_KIND: &str = "osprey-kind-not-real";
const B_EXIT: &str = "osprey-exit-not-real";
const B_TOOL: &str = "osprey_tool_not_real";
const B_REASON: &str = "osprey reason not real";
const B_DONE: &str = "osprey finished item not real";
const B_NODE: &str = "falcon-node-b";
const B_ROOT: &str = "/srv/osprey-root-not-real";
/// Every organization-B value a leak check looks for.
const B_SECRETS: [&str; 15] = [
    B_AGENT,
    B_PEER,
    B_DEVICE,
    B_SQUAT,
    B_HOST,
    B_BRANCH,
    B_EXT,
    B_WORKTREE,
    B_TRANSCRIPT,
    B_KIND,
    B_EXIT,
    B_TOOL,
    B_REASON,
    B_DONE,
    B_NODE,
];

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

fn old_parts() -> Vec<ua_store::Part> {
    ua_tools::schema_parts().into_iter().take_while(|p| !PARTS.contains(&p.name)).collect()
}

fn add_org(db: &ua_store::Db, id: &str, status: &str) {
    let (id, status) = (id.to_string(), status.to_string());
    db.write(move |tx| {
        tx.execute(
            "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at)
             VALUES (?1, ?1, 'Org', ?2, '[\"developer\",\"coordinator\",\"operator\",\"research\"]', '2026-01-01T00:00:00+00:00')",
            [&id, &status],
        )?;
        Ok(())
    })
    .unwrap();
}

fn agent(label: &str, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn human(label: &str, org: &str) -> Caller {
    Caller { kind: ActorKind::Human, profile: Profile::Operator, enforce_profile: false, ..agent(label, org) }
}

/// A verified human of organization B. **No resolver produces one today**:
/// human identities are hub configuration, the default organization's, and
/// a non-default organization has no human or operator path until
/// memberships exist (`docs/organization.md`, the agents and sessions
/// family). The calls made as this caller cover paths unreachable until
/// then (a wake grant, a token issue, an operator refusal), kept so those
/// paths stay organization-scoped when memberships land.
fn unreachable_b_human(label: &str) -> Caller {
    human(label, ORG_B)
}

fn operator() -> Caller {
    human("operator", DEFAULT_ORG)
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

/// An answer with `id` in its text replaced, to compare an answer about one
/// row with an answer about another.
fn norm(r: &Result<Value, UaError>, id: &str) -> String {
    match r {
        Ok(v) => format!("ok {v}"),
        Err(e) => format!("err {} {}", e.code(), e.to_string().replace(id, "ID")),
    }
}

fn same_as_missing(got: &Result<Value, UaError>, id: &str, missing: &Result<Value, UaError>, absent: &str) {
    assert!(got.is_err(), "another organization's row must not answer: {got:?}");
    assert_eq!(
        norm(got, id),
        norm(missing, absent),
        "another organization's row must answer as a missing one"
    );
}

fn facts(root: &str) -> Value {
    json!({
        "backends": ["codex", "acp:claude"],
        "worktree_roots": [{ "path": root, "realpath": root, "exists": true }],
        "node_features": ["acp_followups", "session_settings", "acp_session_mcp"],
    })
}

struct H {
    hub: Hub,
    reg: Registry,
    _dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        Self::with(|_, _| {})
    }

    /// A hub whose configuration `edit` adjusts (given the temporary
    /// directory, for a policy file).
    fn with(edit: impl FnOnce(&mut Config, &Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.human_identities = vec!["operator".into()];
        cfg.lifecycle_operators = Some(vec!["operator".into(), "fleet-bot".into()]);
        cfg.session_credentials_enabled = true;
        edit(&mut cfg, dir.path());
        let hub = Hub::in_memory(cfg).unwrap();
        add_org(hub.db(), ORG_B, "active");
        add_org(hub.db(), SUSPENDED, "suspended");
        Self { hub, reg: builtin_registry(), _dir: dir }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{}/{}: {tool}({args}) failed: {e:?}", who.org_id, who.label),
        }
    }

    async fn manage(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    async fn session(&self, who: &Caller, args: Value) -> String {
        self.ok(who, "session_start", args).await["session_id"].as_str().unwrap().to_string()
    }

    /// Grant a parked approval by SQL (no organization-B human can yet).
    fn approve(&self, id: i64) {
        let now = ua_core::time::now();
        self.sql(&format!(
            "UPDATE approvals SET status = 'approved', resolved_by = 'operator', resolved_at = '{now}', \
             updated_at = '{now}' WHERE id = {id}"
        ))
        .unwrap();
    }

    /// Park the call, approve each approval it asks for, and retry it.
    async fn gated(&self, who: &Caller, tool: &str, args: Value) -> Value {
        for _ in 0..3 {
            match self.call(who, tool, args.clone()).await {
                Err(UaError::ApprovalRequired { approval_id, .. }) => self.approve(approval_id),
                Ok(v) => return v,
                other => panic!("{tool}({args}): expected an approval, got {other:?}"),
            }
        }
        panic!("{tool}({args}): still gated")
    }

    fn count(&self, sql: &str) -> i64 {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    fn text(&self, sql: &str) -> String {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    fn sql(&self, sql: &str) -> Result<(), String> {
        let sql = sql.to_string();
        self.hub
            .db()
            .write(move |tx| {
                tx.execute_batch(&sql)?;
                Ok(())
            })
            .map_err(|e| e.to_string())
    }

    /// Every row of the nine tables and the event count, as text: a
    /// refused call leaves it identical.
    fn snapshot(&self) -> String {
        let mut out: Vec<String> = TABLES
            .iter()
            .map(|t| {
                let t = t.to_string();
                self.hub
                    .db()
                    .read(move |c| {
                        let mut stmt = c.prepare(&format!("SELECT * FROM {t} ORDER BY rowid"))?;
                        let n = stmt.column_count();
                        let rows = stmt.query_map([], |r| {
                            (0..n)
                                .map(|i| Ok(format!("{:?}", r.get_ref(i)?)))
                                .collect::<rusqlite::Result<Vec<_>>>()
                        })?;
                        let rows = rows.collect::<Result<Vec<_>, _>>()?;
                        Ok(format!("{t}: {rows:?}"))
                    })
                    .unwrap()
            })
            .collect();
        out.push(format!("events: {}", self.count("SELECT COUNT(*) FROM event_log")));
        out.join("\n")
    }

    /// The default organization's ledger as text, for cross-org leak checks.
    /// Migrated per-organization events (such as `agent.approval.*` since
    /// #3106) sit on their own `org_id` and never enter the default ledger.
    fn ledger_text(&self) -> String {
        self.hub
            .db()
            .read(|c| {
                let mut stmt = c.prepare(
                    "SELECT channel, COALESCE(originator, ''), payload, COALESCE(episode_id, ''), \
                     COALESCE(dedupe_key, '') FROM event_log WHERE org_id = 'default' ORDER BY seq",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok(format!(
                        "{} {} {} {} {}",
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?
                    ))
                })?;
                Ok(rows.collect::<Result<Vec<_>, _>>()?.join("\n"))
            })
            .unwrap()
    }
}

fn assert_no_b(text: &str, what: &str) {
    for needle in B_SECRETS {
        assert!(!text.contains(needle), "{what} leaks {needle:?}: {text}");
    }
}

fn names(c: &rusqlite::Connection, kind: &str, table: &str) -> Vec<String> {
    c.prepare("SELECT name FROM sqlite_master WHERE type = ?1 AND tbl_name = ?2 ORDER BY name")
        .unwrap()
        .query_map([kind, table], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

// --- the upgrade ---------------------------------------------------------------------------------

const LEGACY_ROWS: &str = "
INSERT INTO tasks (id, title, created_at, updated_at) VALUES (1, 'Legacy task', 't0', 't0');
INSERT INTO agents (label, kind, host, known, created_at, updated_at) VALUES ('builder-1', 'cli', 'box', 1, 't0', 't0');
INSERT INTO agent_sessions (id, agent, kind, status, started_at, last_heartbeat_at, task_id, host)
    VALUES ('s-legacy-1', 'builder-1', 'interactive', 'completed', 't0', 't0', 1, 'box'),
           ('s-legacy-2', 'builder-1', 'interactive', 'running', 't1', 't1', NULL, 'box');
INSERT INTO agent_tokens (agent_label, token_hash, issued_at) VALUES ('builder-1', 'legacy-token-hash', 't0');
INSERT INTO agent_lifecycle (agent, state, action, actor, since) VALUES ('builder-1', 'paused', 'pause', 'operator', 't0');
INSERT INTO session_profiles (identity, session_key, profile, updated_at) VALUES ('builder-1', 'k-1', 'research', 't0');
INSERT INTO nodes (node, agent, facts_json, registered_at, last_heartbeat, updated_at)
    VALUES ('legacy-node', 'builder-1', '{}', 't0', 't0', 't0');
INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, timeout_s, status, created_by, created_at, updated_at)
    VALUES ('nd-0000000000000001', 'legacy-node', 'builder-1', 'acp:claude', 'p', '/srv/work', 60, 'finished',
            'lead-1', 't1', 't1');
INSERT INTO session_credentials (credential_id, token_sha256, agent_label, node, item_id, attempt, tools_json,
                                 issued_by, issued_at, idle_expires_at, expires_at, revoked_at)
    VALUES ('0123456789abcdef', 'legacy-cred-hash', 'builder-1', 'legacy-node', 'nd-0000000000000001', 1, '[]',
            'builder-1', 't1', 't1', 't1', 't2');
INSERT INTO session_handoff_notes (session_id, agent, task_id, done, next_steps, state, created_at, updated_at)
    VALUES ('s-legacy-1', 'builder-1', 1, '[\"d\"]', '[\"n\"]', 'draft', 't0', 't0');
INSERT INTO session_wake (session_id, opted_in, node, updated_at) VALUES ('s-legacy-2', 1, 'legacy-node', 't0');
INSERT INTO session_wake_offers (offer_id, session_id, node, offered_seq, offered_at, expires_at)
    VALUES ('00000000000000000000000000000001', 's-legacy-2', 'legacy-node', 1, 1.0, 2.0);
";

#[test]
fn a_legacy_database_upgrades_every_row_into_the_default_organization() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.human_identities = vec!["operator".into()];
    let counts = |c: &rusqlite::Connection| -> Vec<i64> {
        TABLES
            .iter()
            .map(|t| c.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0)).unwrap())
            .collect()
    };
    let before = {
        let db = ua_store::Db::open(&cfg.db_path(), &old_parts()).unwrap();
        db.write(|tx| {
            tx.execute_batch(LEGACY_ROWS)?;
            Ok(())
        })
        .unwrap();
        db.read(|c| Ok(counts(c))).unwrap()
    };
    assert!(before.iter().all(|n| *n > 0), "every table has a legacy row: {before:?}");

    // Open the hub twice: the second open is idempotent.
    for _ in 0..2 {
        let hub = Hub::open(cfg.clone()).unwrap();
        hub.db()
            .read(|c| {
                assert_eq!(counts(c), before, "nothing dropped");
                for t in TABLES {
                    let other: i64 =
                        c.query_row(&format!("SELECT COUNT(*) FROM {t} WHERE org_id <> 'default'"), [], |r| r.get(0))?;
                    assert_eq!(other, 0, "{t}: every row lands in the default organization");
                    let triggers = names(c, "trigger", t);
                    for suffix in ["org_exists", "org_immutable"] {
                        assert!(triggers.contains(&format!("{t}_{suffix}")), "{t}: {triggers:?}");
                    }
                }
                // Three of them named only an agent label, which slice I8a
                // drops: their id checks stand instead.
                for t in TABLES.iter().filter(|t| !matches!(**t, "agents")) {
                    let triggers = names(c, "trigger", t);
                    let parent = match *t {
                        "agent_tokens" | "agent_lifecycle" => format!("{t}_agent_id_org_parent"),
                        "session_profiles" => format!("{t}_principal_id_org_parent"),
                        _ => format!("{t}_org_parent"),
                    };
                    assert!(triggers.contains(&parent), "{t}: {triggers:?}");
                }
                // The legacy trigger the continuity family installed survives.
                assert!(names(c, "trigger", "session_handoff_notes").contains(&"session_handoff_notes_forward_only".into()));
                let recorded: i64 = c.query_row(
                    "SELECT COUNT(*) FROM schema_parts WHERE name IN ('organization.v1.tools.agents', 'agents.v2.org_scope')",
                    [],
                    |r| r.get(0),
                )?;
                assert_eq!(recorded, 2);
                Ok(())
            })
            .unwrap();
    }
}

// --- isolation -------------------------------------------------------------------------------------

struct Seed {
    a_sid: String,
    b_sid: String,
}

async fn seed(h: &H) -> Seed {
    let (a, b) = (agent(A_AGENT, DEFAULT_ORG), agent(B_AGENT, ORG_B));
    h.ok(&a, "agent_heartbeat", json!({ "host": "heron-host", "kind": "cli" })).await;
    h.ok(&b, "agent_heartbeat", json!({ "host": B_HOST, "kind": "cli" })).await;
    let a_sid = h.session(&a, json!({ "kind": "interactive", "branch": "heron-branch" })).await;
    let b_sid = h
        .session(
            &b,
            json!({ "kind": B_KIND, "branch": B_BRANCH, "external_session_id": B_EXT,
                    "worktree_path": B_WORKTREE, "transcript_path": B_TRANSCRIPT, "host": B_HOST }),
        )
        .await;
    Seed { a_sid, b_sid }
}

/// `agent_roster` is configuration, the default organization's (#2930 CTO
/// hold on #266): it filters and synthesizes rows in that organization's
/// `agent_list` only. Another organization lists its own agents with the open
/// filter, never the default roster's unseen labels.
#[tokio::test]
async fn the_agent_roster_shapes_only_the_default_organizations_listing() {
    let h = H::with(|cfg, _| cfg.agent_roster = vec![A_AGENT.into(), "roster-only".into()]);
    seed(&h).await;
    let (a, b) = (agent(A_AGENT, DEFAULT_ORG), agent(B_AGENT, ORG_B));
    h.ok(&agent("b-extra", ORG_B), "agent_heartbeat", json!({ "host": B_HOST, "kind": "cli" })).await;
    let listing = |v: &Value| -> (Vec<String>, i64) {
        let mut l: Vec<String> = v["agents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["label"].as_str().unwrap().to_string())
            .collect();
        l.sort();
        (l, v["counts"].as_object().unwrap().values().filter_map(Value::as_i64).sum())
    };

    // Default organization: the roster, with the unseen label synthesized.
    let da = h.ok(&a, "agent_list", json!({})).await;
    assert_eq!(listing(&da), (vec![A_AGENT.to_string(), "roster-only".to_string()], 2), "{da}");
    let synth = da["agents"].as_array().unwrap().iter().find(|x| x["label"] == "roster-only").unwrap();
    assert_eq!(synth["status"], "unknown");

    // Organization B: its own agents, open filter, nothing synthesized, and
    // its agents are not drift against a roster that is not its own.
    let db = h.ok(&b, "agent_list", json!({})).await;
    assert_eq!(listing(&db), (vec!["b-extra".to_string(), B_AGENT.to_string()], 2), "{db}");
    assert!(!db.to_string().contains("roster-only") && !db.to_string().contains(A_AGENT), "{db}");
    assert_eq!(db["unregistered"], json!([]), "{db}");

    // Parity: without a roster, organization B's listing is the same.
    let open = H::new();
    seed(&open).await;
    open.ok(&agent("b-extra", ORG_B), "agent_heartbeat", json!({ "host": B_HOST, "kind": "cli" })).await;
    assert_eq!(listing(&open.ok(&b, "agent_list", json!({})).await), listing(&db));
}

#[tokio::test]
async fn every_read_is_isolated_per_organization() {
    let h = H::new();
    let s = seed(&h).await;
    let (a, b) = (agent(A_AGENT, DEFAULT_ORG), agent(B_AGENT, ORG_B));

    // Lists: each organization sees only its own agents and sessions.
    for (who, own_agent, own_sid, other_sid) in
        [(&a, A_AGENT, &s.a_sid, &s.b_sid), (&b, B_AGENT, &s.b_sid, &s.a_sid)]
    {
        let list = h.ok(who, "session_list", json!({})).await;
        let ids: Vec<&str> =
            list["sessions"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap()).collect();
        assert_eq!(ids, [own_sid.as_str()], "{}: {list}", who.org_id);
        let live = h.ok(who, "session_list", json!({ "live_only": true })).await;
        assert!(!live.to_string().contains(other_sid.as_str()), "{live}");
        let agents = h.ok(who, "agent_list", json!({})).await;
        let labels: Vec<&str> =
            agents["agents"].as_array().unwrap().iter().map(|x| x["label"].as_str().unwrap()).collect();
        assert_eq!(labels, [own_agent], "{}: {agents}", who.org_id);
        let ctx = h.ok(who, "agent_context", json!({})).await;
        assert!(!ctx.to_string().contains(other_sid.as_str()), "{ctx}");
        let runs = h.ok(who, "run_list", json!({ "kind": "session" })).await;
        assert!(
            runs.to_string().contains(own_sid.as_str()) && !runs.to_string().contains(other_sid.as_str()),
            "{runs}"
        );
        let states = h.manage(who, "agent_states", json!({})).await.unwrap();
        assert!(
            !states.to_string().contains(if who.org_id == ORG_B { A_AGENT } else { B_AGENT }),
            "{states}"
        );
    }
    assert_no_b(&h.ok(&a, "agent_context", json!({})).await.to_string(), "the default agent_context");

    // By id: the other organization's session, agent and handoff answer as
    // missing ones.
    for (who, other) in [(&b, &s.a_sid), (&a, &s.b_sid)] {
        for (tool, args) in [
            ("session_packet", json!({ "session_id": "SID" })),
            ("crew_view", json!({ "session_id": "SID" })),
            ("run_get", json!({ "run_id": "SID", "kind": "session" })),
            ("platform_object_get", json!({ "kind": "session", "id": "SID" })),
            ("session_end", json!({ "session_id": "SID" })),
        ] {
            let with =
                |id: &str| serde_json::from_str::<Value>(&args.to_string().replace("SID", id)).unwrap();
            let got = h.call(who, tool, with(other)).await;
            let missing = h.call(who, tool, with("no-such-session")).await;
            same_as_missing(&got, other, &missing, "no-such-session");
        }
        for (action, params) in [
            ("session_handoff_recover", json!({ "session_id": "SID" })),
            ("session_wake_status", json!({ "session_id": "SID" })),
            ("session_status_set", json!({ "session_id": "SID", "doing": "x" })),
        ] {
            let with =
                |id: &str| serde_json::from_str::<Value>(&params.to_string().replace("SID", id)).unwrap();
            let got = h.manage(who, action, with(other)).await;
            let missing = h.manage(who, action, with("no-such-session")).await;
            same_as_missing(&got, other, &missing, "no-such-session");
        }
    }
    let (got, missing) = (
        h.call(&b, "platform_object_get", json!({ "kind": "agent", "id": A_AGENT })).await,
        h.call(&b, "platform_object_get", json!({ "kind": "agent", "id": "nobody-here" })).await,
    );
    same_as_missing(&got, A_AGENT, &missing, "nobody-here");
    // An agent of another organization reads as one with no lifecycle record.
    let st = h.manage(&b, "agent_state", json!({ "agent": A_AGENT })).await.unwrap();
    let unknown = h.manage(&b, "agent_state", json!({ "agent": "nobody-here" })).await.unwrap();
    assert_eq!(st.to_string().replace(A_AGENT, "X"), unknown.to_string().replace("nobody-here", "X"));
    // An own session reads in full, without `org_id`.
    let own = h.ok(&b, "platform_object_get", json!({ "kind": "session", "id": s.b_sid })).await;
    assert!(own.get("org_id").is_none() && !own.to_string().contains("\"org_id\""), "{own}");
    let view = h.ok(&b, "crew_view", json!({ "session_id": s.b_sid })).await;
    assert_eq!(view["session"]["id"], json!(s.b_sid), "{view}");

    // A lifecycle observation naming another organization's session joins
    // no session: it is recorded without one, and answers as for a missing
    // session.
    let rec = h
        .ok(&a, "lifecycle_record", json!({ "kind": "tool_start", "session_id": s.b_sid, "tool": "fs_read" }))
        .await;
    assert_eq!(rec["accepted"], true);
    assert_eq!(rec["session_id"], json!(s.b_sid));
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM event_log WHERE episode_id = '{}' OR payload LIKE '%{}%'",
            s.b_sid, s.b_sid
        )),
        h.count(&format!(
            "SELECT COUNT(*) FROM event_log WHERE channel GLOB 'agent.session.*' AND payload LIKE '%{}%'",
            s.b_sid
        )),
        "only B's own session events name it"
    );
    assert_no_b(&h.ledger_text(), "the ledger");
}

// --- the token and auth path --------------------------------------------------------------------

#[tokio::test]
async fn a_managed_token_resolves_to_its_agents_organization() {
    use ua_tools::families::agents::Reserved;
    use ua_tools::families::tokens::{digest, resolve_managed_token};
    let h = H::new();
    let b = agent(B_AGENT, ORG_B);
    h.ok(&b, "agent_heartbeat", json!({})).await;
    let (b_value, a_value, odd_value) = (
        "b-token-value-not-real-0123456789abcdef",
        "a-token-value-0123456789abcdef-x",
        "odd-token-value-0123456789abcdef-x",
    );
    h.sql(&format!(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES
             ('{ORG_B}', '{B_AGENT}', '{}', 't0'),
             ('default', '{A_AGENT}', '{}', 't0'),
             ('{ORG_B}', 'odd-agent', '{}', 't0');",
        digest(b_value),
        digest(a_value),
        digest(odd_value)
    ))
    .unwrap();
    // An agent of the default organization registers under `odd-agent`
    // afterwards: another principal of the same name.
    h.ok(&agent("odd-agent", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    let resolve = |v: &str| {
        let v = v.to_string();
        let reserved = Reserved::of(h.hub.cfg());
        h.hub.db().read(move |c| resolve_managed_token(c, &reserved, &v)).unwrap()
    };
    let b_id = h.text(&format!("SELECT agent_id FROM agents WHERE label = '{B_AGENT}'"));
    let got = |v: &str| resolve(v).map(|s| (s.label, s.org_id, s.agent_id));
    assert_eq!(got(b_value), Some((B_AGENT.to_string(), ORG_B.to_string(), Some(b_id.clone()))));
    assert_eq!(
        got(a_value),
        Some((A_AGENT.to_string(), DEFAULT_ORG.to_string(), None)),
        "a token whose agent has no row yet resolves by its label and carries no id"
    );
    assert_eq!(
        got(odd_value),
        Some(("odd-agent".to_string(), ORG_B.to_string(), None)),
        "a token acts in its own organization, whoever holds its label in another, and never takes that id"
    );
    assert_eq!(got("never-issued-token-value-0123456789"), None);
    // SQL can write a token for another organization's label (the label is a
    // name of the token's own organization since slice I8a), but not one bound
    // to that agent's id: it carries no id, and never acts as B's agent.
    let stray = "stray-token-value-0123456789abcdef";
    let hash = hex::encode(Sha256::digest(stray.as_bytes()));
    let insert = |id: &str| {
        format!(
            "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, agent_id) \
             VALUES ('default', '{B_AGENT}', '{hash}', 't0', {id});"
        )
    };
    let e = h.sql(&insert(&format!("'{b_id}'"))).unwrap_err();
    assert!(e.contains("agent_tokens.agent_id is not the agent"), "{e}");
    h.sql(&insert("NULL")).unwrap();
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM agent_tokens WHERE token_hash = '{hash}' AND agent_id IS NULL"
        )),
        1
    );
    assert_eq!(got(stray), Some((B_AGENT.to_string(), DEFAULT_ORG.to_string(), None)));
}

/// Slice I7a, rename by SQL: a managed token bound to its agent's id keeps
/// resolving to that agent, under the label it holds now, after the label
/// is changed directly in the database; the token row still records the
/// old label. A token whose agent row is gone (forgotten) no longer
/// resolves, whatever label it recorded.
#[tokio::test]
async fn a_managed_token_follows_its_agent_id_through_a_rename() {
    use ua_tools::families::agents::Reserved;
    use ua_tools::families::tokens::{digest, resolve_managed_token};
    let h = H::new();
    let b = agent(B_AGENT, ORG_B);
    h.ok(&b, "agent_heartbeat", json!({})).await;
    let value = "b-token-value-not-real-0123456789abcdef";
    h.sql(&format!(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES ('{ORG_B}', '{B_AGENT}', '{}', 't0');",
        digest(value)
    ))
    .unwrap();
    let id = h.text(&format!("SELECT agent_id FROM agents WHERE label = '{B_AGENT}'"));
    assert_eq!(h.text("SELECT agent_id FROM agent_tokens"), id, "the token is bound to its agent's id");
    let resolve = || {
        let reserved = Reserved::of(h.hub.cfg());
        h.hub.db().read(move |c| resolve_managed_token(c, &reserved, value)).unwrap()
    };
    let renamed = "osprey-renamed-not-real";
    h.sql(&format!("UPDATE agents SET label = '{renamed}' WHERE agent_id = '{id}'")).unwrap();
    let s = resolve().expect("the binding holds through the rename");
    assert_eq!(
        (s.label.as_str(), s.org_id.as_str(), s.agent_id.as_deref()),
        (renamed, ORG_B, Some(id.as_str()))
    );
    assert_eq!(s.recorded, B_AGENT, "the row keeps the label it was issued for");
    assert_eq!(h.text("SELECT agent_label FROM agent_tokens"), B_AGENT);
    // The renamed agent acts under its new label with the same token.
    let renamed_caller = agent(renamed, ORG_B);
    h.ok(&renamed_caller, "agent_heartbeat", json!({})).await;
    assert_eq!(
        h.count(&format!("SELECT COUNT(*) FROM agents WHERE agent_id = '{id}' AND label = '{renamed}'")),
        1
    );
    // A token whose agent row is gone resolves to nothing.
    h.sql(&format!("DELETE FROM agents WHERE agent_id = '{id}'")).unwrap();
    assert_eq!(resolve(), None, "a token naming a forgotten agent's id is refused");
}

/// `agent_state` of `label`, read by the operator.
async fn state_of(h: &H, label: &str) -> Value {
    h.manage(&operator(), "agent_state", json!({ "agent": label })).await.unwrap()
}

/// Slice I7b, rename by SQL: retire, un-retire and forget act on the agent's
/// id. The agent is paused and given a token, a profile binding, a session
/// credential and an OAuth sign-in under its old label, then renamed directly
/// in the database, and a new agent registers the old label (a new id). A
/// read of the old label is the new agent's (active), not the renamed one's
/// stale row; retiring the new label finds the renamed agent's row by id,
/// moves it to the new label, and revokes the credentials bound to its id
/// (recorded under the old label) and none of the new agent's; un-retire and
/// forget find it the same way, and forget deletes the agent row, the
/// lifecycle row and the binding by id, leaving the new agent whole.
#[tokio::test]
async fn retire_unretire_and_forget_act_on_the_agent_id_through_a_rename() {
    use ua_tools::families::governance::is_retired;
    let h = H::new();
    let op = operator();
    let (old, renamed) = ("heron-old-name", "heron-new-name");
    let first = agent(old, DEFAULT_ORG);
    h.ok(&first, "agent_heartbeat", json!({})).await;
    let x = h.agent_id(old);
    h.ok(&op, "agent_token_issue", json!({ "agent_label": old, "value": "x".repeat(40) })).await;
    h.ok(&first, "profile_activate", json!({ "profile": "developer" })).await;
    h.sql(&format!(
        "INSERT INTO session_credentials (org_id, credential_id, token_sha256, agent_label, node, item_id,
             attempt, tools_json, issued_by, issued_at, idle_expires_at, expires_at)
         VALUES ('default', 'cred-x', 'cred-hash-x', '{old}', 'node-x', 'nd-x', 1, '[]', 'operator', 't0',
                 '2999-01-01T00:00:00+00:00', '2999-01-01T00:00:00+00:00');
         INSERT INTO oauth_grants (org_id, family_id, client_id, client_name, subject, approved_by, grant_type,
             scope, resource, created_at)
         VALUES ('default', 'grant-x', 'client-x', 'Client', '{old}', 'operator', 'authorization_code', 'mcp',
                 'https://hub.example.com/mcp', 't0');"
    ))
    .unwrap();
    h.manage(&op, "agent_pause", json!({ "agent": old, "reason": "maintenance" })).await.unwrap();
    assert_eq!(
        h.opt(&format!("SELECT agent_id FROM agent_lifecycle WHERE agent = '{old}'")),
        Some(x.clone())
    );

    // Rename by SQL; a new agent takes the old label, with its own token.
    h.sql(&format!("UPDATE agents SET label = '{renamed}' WHERE agent_id = '{x}'")).unwrap();
    let second = Caller { session_key: Some("second-s".into()), ..agent(old, DEFAULT_ORG) };
    h.ok(&second, "agent_heartbeat", json!({})).await;
    let y = h.agent_id(old);
    assert_ne!(x, y);
    h.ok(&op, "agent_token_issue", json!({ "agent_label": old, "value": "y".repeat(40) })).await;
    h.sql(&format!(
        "INSERT INTO oauth_grants (org_id, family_id, client_id, client_name, subject, approved_by, grant_type,
             scope, resource, created_at)
         VALUES ('default', 'grant-y', 'client-y', 'Client', '{old}', 'operator', 'authorization_code', 'mcp',
                 'https://hub.example.com/mcp', 't0');"
    ))
    .unwrap();
    assert_eq!(h.opt("SELECT subject_id FROM oauth_grants WHERE family_id = 'grant-y'"), Some(y.clone()));

    // The old label reads as the new agent's; the new label as the renamed one's.
    assert_eq!(state_of(&h, old).await["state"], "active");
    let s = state_of(&h, renamed).await;
    assert_eq!((s["agent"].as_str(), s["state"].as_str()), (Some(renamed), Some("paused")), "{s}");

    // Retire by the new label: the row bound to the id moves to it, and only
    // the credentials bound to the id are revoked.
    let out =
        h.manage(&op, "agent_retire", json!({ "agent": renamed, "reason": "decommissioned" })).await.unwrap();
    assert_eq!(out["state"], "retired", "{out}");
    assert_eq!(out["revoked"]["agent_tokens"].as_array().map(Vec::len), Some(1), "{out}");
    assert_eq!(out["revoked"]["oauth_sessions"], json!(["grant-x"]), "{out}");
    assert_eq!(out["revoked"]["session_credentials"], json!(["cred-x"]), "{out}");
    assert_eq!(
        h.text(&format!("SELECT agent || ':' || state FROM agent_lifecycle WHERE agent_id = '{x}'")),
        format!("{renamed}:retired")
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM agent_lifecycle"), 1, "one row, moved, not a second one");
    assert_eq!(
        h.text(&format!("SELECT group_concat(status) FROM agent_tokens WHERE agent_id = '{x}'")),
        "revoked"
    );
    assert_eq!(
        h.text(&format!("SELECT group_concat(status) FROM agent_tokens WHERE agent_id = '{y}'")),
        "active"
    );
    assert_eq!(
        h.count("SELECT COUNT(*) FROM oauth_grants WHERE family_id = 'grant-y' AND revoked_at IS NULL"),
        1
    );
    assert!(h.hub.db().read(move |c| is_retired(c, DEFAULT_ORG, renamed)).unwrap());
    assert!(
        !h.hub.db().read(move |c| is_retired(c, DEFAULT_ORG, old)).unwrap(),
        "the old label is the new agent's"
    );
    assert_eq!(state_of(&h, old).await["state"], "active");

    // Un-retire and retire again by the new label.
    let out = h.manage(&op, "agent_unretire", json!({ "agent": renamed })).await.unwrap();
    assert_eq!((out["state"].as_str(), out["changed"].as_bool()), (Some("active"), Some(true)), "{out}");
    h.manage(&op, "agent_retire", json!({ "agent": renamed, "reason": "decommissioned" })).await.unwrap();

    // Forget by the new label: the agent row, the lifecycle row and the
    // binding recorded under the old label go by id; the new agent stays.
    let out =
        h.manage(&op, "agent_forget", json!({ "agent": renamed, "reason": "decommissioned" })).await.unwrap();
    assert_eq!(out["forgotten"], true, "{out}");
    for (table, column) in
        [("agents", "agent_id"), ("agent_lifecycle", "agent_id"), ("session_profiles", "principal_id")]
    {
        assert_eq!(h.count(&format!("SELECT COUNT(*) FROM {table} WHERE {column} = '{x}'")), 0, "{table}");
    }
    assert_eq!(
        h.count(&format!("SELECT COUNT(*) FROM principal_names WHERE id = '{x}' AND to_at IS NULL")),
        0,
        "the forget closed the renamed agent's interval"
    );
    assert_eq!(h.agent_id(old), y);
    assert_eq!(
        h.text(&format!("SELECT group_concat(status) FROM agent_tokens WHERE agent_id = '{y}'")),
        "active"
    );
    assert_eq!(state_of(&h, old).await["state"], "active");
}

/// Slice I7b: a lifecycle row a rename stranded under a label is never
/// another agent's. A new agent holding that label cannot change the stale
/// row (refused as taken, nothing written); once the renamed agent's own
/// lifecycle action moves its row to its new name, the label is free.
#[tokio::test]
async fn a_lifecycle_row_stranded_by_a_rename_is_never_another_agents() {
    let h = H::new();
    let op = operator();
    let (old, renamed) = ("heron-old-name", "heron-new-name");
    h.ok(&agent(old, DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    let x = h.agent_id(old);
    h.manage(&op, "agent_pause", json!({ "agent": old, "reason": "maintenance" })).await.unwrap();
    h.sql(&format!("UPDATE agents SET label = '{renamed}' WHERE agent_id = '{x}'")).unwrap();
    let second = Caller { session_key: Some("second-s".into()), ..agent(old, DEFAULT_ORG) };
    h.ok(&second, "agent_heartbeat", json!({})).await;
    let before = h.snapshot();
    let e = h.manage(&op, "agent_pause", json!({ "agent": old, "reason": "maintenance" })).await.unwrap_err();
    assert_eq!(reason(&e), "agent_label_taken", "{e:?}");
    assert_eq!(h.snapshot(), before, "the stale row is not overwritten");
    assert_eq!(h.text(&format!("SELECT agent_id FROM agent_lifecycle WHERE agent = '{old}'")), x);
    // The renamed agent's resume moves its row to its new name.
    h.manage(&op, "agent_resume", json!({ "agent": renamed })).await.unwrap();
    assert_eq!(h.text(&format!("SELECT agent FROM agent_lifecycle WHERE agent_id = '{x}'")), renamed);
    let out = h.manage(&op, "agent_pause", json!({ "agent": old, "reason": "maintenance" })).await.unwrap();
    assert_eq!(out["state"], "paused", "{out}");
    let y = h.agent_id(old);
    assert_eq!(h.text(&format!("SELECT agent_id FROM agent_lifecycle WHERE agent = '{old}'")), y);
}

/// Slice I7b: a stop written for a label no agent holds has no id. When the
/// label is then registered, I6's birth propagation binds the row, except
/// where the label's earlier holder was forgotten before the stop was
/// written (open question 15: the row might be the earlier holder's). Such
/// a row is bound to the new agent's id by its next lifecycle write, so the
/// stop then follows a rename; without one it stays unbound and reads under
/// the old label only.
#[tokio::test]
async fn a_stop_written_before_registration_is_bound_by_the_next_lifecycle_write() {
    let h = H::new();
    let op = operator();
    let bound =
        |h: &H, label: &str| h.opt(&format!("SELECT agent_id FROM agent_lifecycle WHERE agent = '{label}'"));
    // The label is registered, retired and forgotten, paused while no agent
    // holds it, then registered again (a new id) with the row still unbound.
    let reregistered_while_paused = async |label: &str| {
        let who = agent(label, DEFAULT_ORG);
        h.ok(&who, "agent_heartbeat", json!({})).await;
        let first = h.agent_id(label);
        h.manage(&op, "agent_retire", json!({ "agent": label, "reason": "decommissioned" })).await.unwrap();
        h.manage(&op, "agent_forget", json!({ "agent": label, "reason": "decommissioned" })).await.unwrap();
        h.manage(&op, "agent_pause", json!({ "agent": label, "reason": "maintenance" })).await.unwrap();
        assert_eq!(bound(&h, label), None, "no agent held the label");
        h.ok(&who, "agent_heartbeat", json!({})).await;
        let id = h.agent_id(label);
        assert_ne!(id, first);
        assert_eq!(bound(&h, label), None, "registering binds nothing");
        id
    };

    // Bound by the next lifecycle write (a retire), then renamed.
    let (old, renamed) = ("egret-old-name", "egret-new-name");
    let x = reregistered_while_paused(old).await;
    let out =
        h.manage(&op, "agent_retire", json!({ "agent": old, "reason": "decommissioned" })).await.unwrap();
    assert_eq!(out["changed"], true, "{out}");
    assert_eq!(bound(&h, old).as_deref(), Some(x.as_str()), "the write binds the row");
    h.sql(&format!("UPDATE agents SET label = '{renamed}' WHERE agent_id = '{x}'")).unwrap();
    assert_eq!(state_of(&h, renamed).await["state"], "retired");

    // Renamed with no lifecycle write between: the row stays unbound.
    let (old, renamed) = ("ibis-old-name", "ibis-new-name");
    let y = reregistered_while_paused(old).await;
    h.sql(&format!("UPDATE agents SET label = '{renamed}' WHERE agent_id = '{y}'")).unwrap();
    assert_eq!(bound(&h, old), None);
    assert_eq!(state_of(&h, old).await["state"], "paused", "the stop stays under the old label");
    assert_eq!(state_of(&h, renamed).await["state"], "active", "and does not follow the rename");
}

// --- the label namespace and hub recovery --------------------------------------------------------

#[tokio::test]
async fn agent_labels_are_local_and_the_hub_recovers_an_agent_by_id() {
    let h = H::new();
    let (a, b) = (agent(A_AGENT, DEFAULT_ORG), agent(B_AGENT, ORG_B));
    h.ok(&a, "agent_heartbeat", json!({})).await;
    h.ok(&b, "agent_heartbeat", json!({})).await;
    // Each organization takes a label the other holds, in any letter case:
    // another principal, with its own id, token and profile binding.
    for (who, label) in [
        (agent(&A_AGENT.to_uppercase(), ORG_B), A_AGENT.to_uppercase()),
        (agent(B_AGENT, DEFAULT_ORG), B_AGENT.to_string()),
    ] {
        for (tool, args) in [
            ("agent_heartbeat", json!({})),
            ("session_start", json!({ "kind": "interactive" })),
            ("profile_activate", json!({ "profile": "research" })),
        ] {
            h.ok(&who, tool, args).await;
        }
        let issuer = if who.org_id == ORG_B {
            unreachable_b_human("operator")
        } else {
            human("operator", DEFAULT_ORG)
        };
        let value = format!("{}-token-value-not-real-0123456789abcdef", who.org_id);
        h.ok(&issuer, "agent_token_issue", json!({ "agent_label": label, "value": value })).await;
        for (table, col) in [
            ("agents", "label"),
            ("agent_sessions", "agent"),
            ("session_profiles", "identity"),
            ("agent_tokens", "agent_label"),
        ] {
            let n = h.count(&format!(
                "SELECT COUNT(*) FROM {table} WHERE org_id = '{}' AND {col} = '{label}'",
                who.org_id
            ));
            assert_eq!(n, 1, "{table}");
        }
    }
    for label in [A_AGENT, B_AGENT] {
        assert_eq!(
            h.count(&format!(
                "SELECT COUNT(DISTINCT agent_id) FROM agents WHERE label = '{label}' COLLATE NOCASE"
            )),
            2,
            "{label} is two principals"
        );
    }

    // A label only B holds is nobody's here: a default lifecycle change
    // without hub recovery neither reaches B's agent nor says it exists.
    let squat = agent(B_SQUAT, ORG_B);
    h.session(&squat, json!({ "kind": "interactive" })).await;
    h.sql(&format!(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES ('{ORG_B}', '{B_SQUAT}', 'squat-hash', 't0');"
    ))
    .unwrap();
    let fleet = agent("fleet-bot", DEFAULT_ORG);
    let b_id = h.agent_id(B_SQUAT);
    let e =
        h.manage(&fleet, "agent_forget", json!({ "agent": B_SQUAT, "reason": B_REASON })).await.unwrap_err();
    assert_eq!(reason(&e), "agent_not_retired", "{e:?}");
    let recover =
        |reason: &str| json!({ "org_id": ORG_B, "agent_id": b_id, "reason": reason, "any_org": true });
    // Only a hub owner recovers a label: a lifecycle operator that is an agent
    // is refused, and so is every caller of another organization.
    for (who, code) in [
        (agent(A_AGENT, DEFAULT_ORG), "hub_owner_required"),
        (fleet.clone(), "hub_owner_required"),
        (agent("fleet-bot", ORG_B), "hub_owner_required"),
        (unreachable_b_human("operator"), "org_mismatch"),
    ] {
        for action in ["agent_retire", "agent_forget"] {
            let e = h.manage(&who, action, recover(B_REASON)).await.unwrap_err();
            assert_eq!(reason(&e), code, "{}/{} {action}: {e:?}", who.org_id, who.label);
        }
    }
    let owner = operator();
    let e = h.manage(&owner, "agent_forget", recover(B_REASON)).await;
    assert_eq!(reason(&e.unwrap_err()), "agent_not_retired");
    // By `(org_id, id)` only: a label does not say whose agent is meant, and
    // an id of another organization than the named one is a missing agent.
    let before = h.snapshot();
    for args in [
        json!({ "agent": B_SQUAT, "reason": B_REASON, "any_org": true }),
        json!({ "agent": B_SQUAT, "org_id": ORG_B, "agent_id": b_id, "reason": B_REASON, "any_org": true }),
    ] {
        let e = h.manage(&owner, "agent_retire", args).await.unwrap_err();
        assert_eq!(reason(&e), "ambiguous_target", "{e:?}");
    }
    for (args, code) in [
        (json!({ "agent_id": b_id, "reason": "x", "any_org": true }), "invalid_argument"),
        (json!({ "org_id": ORG_B, "reason": "x", "any_org": true }), "invalid_argument"),
        (json!({ "org_id": ORG_B, "agent_id": b_id, "reason": "x" }), "invalid_argument"),
        (json!({ "reason": "x" }), "invalid_argument"),
        (json!({ "org_id": DEFAULT_ORG, "agent_id": b_id, "reason": "x", "any_org": true }), "not_found"),
        (json!({ "org_id": ORG_B, "agent_id": "no-such-id", "reason": "x", "any_org": true }), "not_found"),
    ] {
        let e = h.manage(&owner, "agent_retire", args.clone()).await.unwrap_err();
        assert_eq!(e.code(), code, "{args}: {e:?}");
    }
    assert_eq!(h.snapshot(), before, "nothing written");

    // Hub recovery: retire, then forget, in B's organization, answered
    // without B's fields.
    let out = h.manage(&owner, "agent_retire", recover(B_REASON)).await.unwrap();
    let keys: Vec<&str> = out.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, ["agent_id", "changed", "hub_recovery", "org_id", "retired"], "{out}");
    assert_eq!(out["org_id"], ORG_B);
    assert_eq!(
        h.text(&format!(
            "SELECT org_id || ':' || state || ':' || actor || ':' || COALESCE(imposed_by, '') \
             FROM agent_lifecycle WHERE agent = '{B_SQUAT}'"
        )),
        "org-b:retired:system:system",
        "cross-org hub recovery must record system, never the default-org operator label, in org B's row"
    );
    assert_eq!(h.text("SELECT status FROM agent_tokens WHERE token_hash = 'squat-hash'"), "revoked");
    // Idempotent second cross-org retire must not emit a duplicate hub_recovery event.
    let again = h.manage(&owner, "agent_retire", recover("second")).await.unwrap();
    assert_eq!(again["changed"], false, "{again}");
    let out = h.manage(&owner, "agent_forget", recover(B_REASON)).await.unwrap();
    let keys: Vec<&str> = out.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, ["agent_id", "changed", "forgotten", "hub_recovery", "org_id"], "{out}");
    assert_eq!(h.count(&format!("SELECT COUNT(*) FROM agents WHERE label = '{B_SQUAT}'")), 0);
    assert_eq!(h.count(&format!("SELECT COUNT(*) FROM agent_lifecycle WHERE agent = '{B_SQUAT}'")), 0);
    // B's history stays in B, and the default organization's own agent of
    // that name is unaffected.
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM agent_sessions WHERE agent = '{B_SQUAT}' AND org_id = 'org-b'"
        )),
        1
    );
    h.ok(&agent(B_SQUAT, DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    assert_eq!(h.text(&format!("SELECT org_id FROM agents WHERE label = '{B_SQUAT}'")), DEFAULT_ORG);
    // Cross-org hub recovery writes the `agent.lifecycle` rows onto the target
    // organization's own ledger partition (`org-b`) with `originator = "system"`,
    // redacted `reason`/`owner`, and zero default-org operator text, while
    // default's ledger holds only the `agent.governance.hub_recovery` audit rows
    // and names neither B's squatted label nor its reason.
    let ledger = h.ledger_text();
    let default_lifecycle: Vec<&str> = ledger.lines().filter(|l| l.starts_with("agent.lifecycle ")).collect();
    assert_eq!(default_lifecycle.len(), 0, "{ledger}");
    assert!(!ledger.contains(B_REASON), "{ledger}");
    let b_lifecycle: Vec<(Option<String>, String)> = h
        .hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT originator, payload FROM event_log \
                 WHERE org_id = ?1 AND channel = 'agent.lifecycle' ORDER BY seq",
            )?;
            let rows =
                stmt.query_map([ORG_B], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    assert_eq!(b_lifecycle.len(), 2, "{b_lifecycle:?}");
    for (originator, payload) in &b_lifecycle {
        assert_eq!(originator.as_deref(), Some("system"), "{payload}");
        let v: Value = serde_json::from_str(payload).unwrap();
        assert_eq!(v["agent"], B_SQUAT, "{payload}");
        assert!(v["reason"].is_null(), "{payload}");
        assert!(v.get("owner").is_none_or(Value::is_null), "{payload}");
        assert!(!payload.contains("operator") && !payload.contains(B_REASON), "{payload}");
    }
    // Default org gets an `agent.governance.hub_recovery` audit event for each
    // mutating cross-org recovery (retire + forget, not the idempotent re-retire),
    // naming the default-org operator, target org, verb, and target event_ulid,
    // with zero B content.
    let lifecycle_ulids: Vec<String> = h
        .hub
        .db()
        .read(|c| {
            let mut stmt =
                c.prepare("SELECT ulid FROM event_log WHERE channel = 'agent.lifecycle' ORDER BY seq")?;
            let rows = stmt.query_map([], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    assert_eq!(lifecycle_ulids.len(), 2, "{lifecycle_ulids:?}");
    let hub_recovery: Vec<(String, Option<String>, String)> = h
        .hub
        .db()
        .read(|c| {
            let mut stmt = c.prepare(
                "SELECT org_id, originator, payload FROM event_log \
                 WHERE channel = 'agent.governance.hub_recovery' ORDER BY seq",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap();
    assert_eq!(hub_recovery.len(), 2, "{hub_recovery:?}");
    for ((org_id, originator, payload), (verb, target_ulid)) in
        hub_recovery.iter().zip([("retire", &lifecycle_ulids[0]), ("forget", &lifecycle_ulids[1])])
    {
        assert_eq!(org_id, DEFAULT_ORG);
        assert_eq!(originator.as_deref(), Some("operator"));
        let v: Value = serde_json::from_str(payload).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["actor_label", "kind", "target_event_ulid", "target_id", "target_org_id", "verb"],
            "{payload}"
        );
        assert_eq!(v["target_id"], b_id.as_str());
        assert_eq!(v["kind"], "hub_recovery");
        assert_eq!(v["verb"], *verb);
        assert_eq!(v["actor_label"], "operator");
        assert_eq!(v["target_org_id"], ORG_B);
        assert_eq!(v["target_event_ulid"], target_ulid.as_str());
        assert!(!payload.contains(B_SQUAT) && !payload.contains(B_REASON), "{payload}");
    }

    // Same-org retire with any_org=true must NOT emit agent.governance.hub_recovery
    // and keeps the operator's own label as actor/imposed_by.
    let same = h
        .manage(
            &owner,
            "agent_retire",
            json!({ "org_id": DEFAULT_ORG, "agent_id": h.agent_id(B_SQUAT), "reason": "local retire", "any_org": true }),
        )
        .await
        .unwrap();
    assert_eq!(same["actor"], "operator", "{same}");
    assert_eq!(same["imposed_by"], "operator", "{same}");
    assert_eq!(
        h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.governance.hub_recovery'"),
        2,
        "same-org agent_retire must not emit hub_recovery"
    );

    // Cross-org hub recovery where the default-org operator shares a label
    // with org B's stale squatted agent row MUST still set actor=system and
    // imposed_by=system on org B's lifecycle row (the cross_org branch wins
    // over `!who.eq_ignore_ascii_case(&label)`).
    h.sql(&format!(
        "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id)
             VALUES ('{ORG_B}', 'operator', '2026-06-01T00:00:00+00:00', '2026-06-01T00:00:00+00:00', '{}');",
        ua_store::principals::mint_agent_id()
    ))
    .unwrap();
    let same_label_retire = h
        .manage(
            &owner,
            "agent_retire",
            json!({ "org_id": ORG_B, "agent_id": h.agent_id("operator"), "reason": "squat", "any_org": true }),
        )
        .await
        .unwrap();
    assert_eq!(same_label_retire["org_id"], ORG_B, "{same_label_retire}");
    assert_eq!(same_label_retire["hub_recovery"], true, "{same_label_retire}");
    assert_eq!(
        h.text(
            "SELECT org_id || ':' || state || ':' || actor || ':' || COALESCE(imposed_by, '') \
             FROM agent_lifecycle WHERE agent = 'operator'"
        ),
        "org-b:retired:system:system",
        "cross-org retire with matching operator label must still stamp system/system"
    );
}

// --- lifted carve-outs ----------------------------------------------------------------------------

#[tokio::test]
async fn handoff_notes_and_lifecycle_work_inside_another_organization() {
    let h = H::new();
    let s = seed(&h).await;
    let (a, b) = (agent(A_AGENT, DEFAULT_ORG), agent(B_AGENT, ORG_B));
    let note = h
        .manage(
            &b,
            "session_handoff_propose",
            json!({ "session_id": s.b_sid, "done": [B_DONE], "next_steps": [B_DONE] }),
        )
        .await
        .unwrap();
    assert!(note.get("org_id").is_none(), "{note}");
    let id = note["id"].as_i64().unwrap();
    h.manage(&b, "session_handoff_seal", json!({ "note_id": id })).await.unwrap();
    let rec = h.manage(&b, "session_handoff_recover", json!({ "session_id": s.b_sid })).await.unwrap();
    assert_eq!(rec["note"]["id"], id, "{rec}");
    assert_eq!(h.text(&format!("SELECT org_id FROM session_handoff_notes WHERE id = {id}")), ORG_B);
    // The default organization's agent of the same session id or note id
    // finds nothing.
    for (action, params, missing) in [
        (
            "session_handoff_update",
            json!({ "note_id": id, "done": ["x"] }),
            json!({ "note_id": 987_654, "done": ["x"] }),
        ),
        ("session_handoff_discard", json!({ "note_id": id }), json!({ "note_id": 987_654 })),
        ("session_handoff_ack", json!({ "note_id": id }), json!({ "note_id": 987_654 })),
    ] {
        let got = h.manage(&a, action, params).await;
        let gone = h.manage(&a, action, missing).await;
        same_as_missing(&got, &id.to_string(), &gone, "987654");
    }
    let e = h
        .manage(
            &a,
            "session_handoff_propose",
            json!({ "session_id": s.b_sid, "done": ["x"], "next_steps": ["y"] }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), "not_found", "{e:?}");

    // B pauses itself: the row is B's, the states list is B's.
    h.manage(&b, "agent_pause", json!({ "agent": B_AGENT, "reason": B_REASON })).await.unwrap();
    assert_eq!(h.text(&format!("SELECT org_id FROM agent_lifecycle WHERE agent = '{B_AGENT}'")), ORG_B);
    let states = h.manage(&b, "agent_states", json!({})).await.unwrap();
    assert_eq!(states["agents"][0]["state"], "paused", "{states}");
    let a_states = h.manage(&a, "agent_states", json!({})).await.unwrap();
    assert_no_b(&a_states.to_string(), "the default agent_states");
    h.manage(&b, "agent_resume", json!({ "agent": B_AGENT })).await.unwrap();
    assert_no_b(&h.ledger_text(), "the ledger");
}

#[tokio::test]
async fn session_credentials_and_wakes_work_per_organization() {
    let h = H::new();
    let (b_device, b_lead) = (agent(B_DEVICE, ORG_B), agent(B_PEER, ORG_B));
    let a_device = agent(A_DEVICE, DEFAULT_ORG);
    h.ok(&a_device, "node_register", json!({ "node": A_NODE, "facts": facts(A_ROOT) })).await;
    h.ok(&b_device, "node_register", json!({ "node": B_NODE, "facts": facts(B_ROOT) })).await;

    // A session credential for B's ACP item is B's, and verifies into B.
    let item = h
        .gated(
            &b_lead,
            "node_dispatch",
            json!({ "node": B_NODE, "backend": "acp:claude", "prompt": "p", "cwd": format!("{B_ROOT}/repo") }),
        )
        .await["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    let claimed = h.ok(&b_device, "node_claim", json!({ "node": B_NODE })).await;
    assert_eq!(claimed["item"]["item_id"], json!(item));
    let minted = h
        .ok(&b_device, "node_session_credential", json!({ "node": B_NODE, "item_id": item, "attempt": 1 }))
        .await;
    let value = minted["credential"].as_str().unwrap().to_string();
    assert_eq!(
        h.text(&format!(
            "SELECT org_id FROM session_credentials WHERE credential_id = '{}'",
            minted["credential_id"].as_str().unwrap()
        )),
        ORG_B
    );
    let v = ua_tools::families::node_queue::credentials::verify(&h.hub, &value).unwrap();
    assert_eq!((v.subject.as_str(), v.org.as_str()), (B_DEVICE, ORG_B));
    // The default organization's device cannot mint for B's item: B's node
    // is not its.
    let e = h
        .call(&a_device, "node_session_credential", json!({ "node": B_NODE, "item_id": item, "attempt": 1 }))
        .await
        .unwrap_err();
    let missing = h
        .call(
            &a_device,
            "node_session_credential",
            json!({ "node": "node-zz", "item_id": item, "attempt": 1 }),
        )
        .await
        .unwrap_err();
    assert_eq!(e.to_string().replace(B_NODE, "N"), missing.to_string().replace("node-zz", "N"));

    // Idle-session wakes: B's own session asks through B's node, a B human
    // grants it (unreachable until memberships exist, see
    // `unreachable_b_human`), and only B's node is offered it once trigger
    // mail waits.
    let b_sid = h
        .session(&b_device, json!({ "kind": "interactive", "external_session_id": B_EXT, "host": B_NODE }))
        .await;
    h.manage(&b_device, "session_wake_opt_in", json!({ "session_id": b_sid, "node": B_NODE })).await.unwrap();
    h.manage(&unreachable_b_human("b-human-not-real"), "session_wake_grant", json!({ "session_id": b_sid }))
        .await
        .unwrap();
    assert_eq!(h.text(&format!("SELECT org_id FROM session_wake WHERE session_id = '{b_sid}'")), ORG_B);
    h.ok(&b_lead, "message_send", json!({ "act": "request", "to_agent": B_DEVICE, "body": B_DONE })).await;
    h.sql("UPDATE message_index SET created_at = '2026-01-01T00:00:00+00:00' WHERE org_id = 'org-b';")
        .unwrap();
    // A default node (and the default organization's status) never sees it.
    let a_poll = h.ok(&a_device, "node_wake", json!({ "node": A_NODE, "offer_version": 3 })).await;
    assert_eq!(a_poll, json!({ "wakes": [] }));
    let status = h.manage(&operator(), "session_wake_status", json!({})).await.unwrap();
    assert_eq!(status["count"], 0, "{status}");
    let b_poll = h.ok(&b_device, "node_wake", json!({ "node": B_NODE, "offer_version": 3 })).await;
    let wakes = b_poll["wakes"].as_array().unwrap();
    assert_eq!(wakes.len(), 1, "{b_poll}");
    assert_eq!(wakes[0]["session_id"], json!(b_sid));
    assert_eq!(h.text("SELECT org_id FROM session_wake_offers"), ORG_B);
    let b_status = h.manage(&b_device, "session_wake_status", json!({})).await.unwrap();
    assert_eq!(b_status["count"], 1, "{b_status}");
    assert_no_b(&h.ledger_text(), "the ledger");
}

#[tokio::test]
async fn a_delegation_targets_only_a_registered_agent_of_the_delegators_organization() {
    // Owner decision: the target must be a registered agent of the
    // delegator's own organization, in every organization, the default too.
    let h = H::new();
    let (lead_a, b) = (agent(A_LEAD, DEFAULT_ORG), agent(B_AGENT, ORG_B));
    h.ok(&b, "agent_heartbeat", json!({})).await;
    h.ok(&agent(B_PEER, ORG_B), "agent_heartbeat", json!({})).await;
    h.ok(&agent(A_AGENT, DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    let before = h.count("SELECT COUNT(*) FROM delegations");
    let refused = |r: &Result<Value, UaError>| match r {
        Err(e) => format!("{} {:?} {e:?}", e.code(), e.reason_code()),
        Ok(v) => panic!("delegation accepted: {v}"),
    };
    // A label no agent has registered, then the same label once another
    // organization's agent holds it: byte-identical answers, so neither
    // reveals whether the label exists elsewhere.
    let unregistered =
        h.call(&lead_a, "delegate", json!({ "to_agent": "kite-agent-not-real", "task_spec": SPEC })).await;
    h.ok(&agent("kite-agent-not-real", ORG_B), "agent_heartbeat", json!({})).await;
    let elsewhere =
        h.call(&lead_a, "delegate", json!({ "to_agent": "kite-agent-not-real", "task_spec": SPEC })).await;
    assert!(refused(&unregistered).starts_with("not_found "), "{unregistered:?}");
    assert_eq!(refused(&unregistered), refused(&elsewhere));
    // The same through the other doors (`handoff`, `delegation_manage`), and
    // from organization B toward a default agent and an unregistered label.
    for (who, tool, args) in [
        (&lead_a, "delegate", json!({ "to_agent": B_AGENT, "task_spec": SPEC })),
        (&lead_a, "delegate", json!({ "to_agent": B_PEER.to_uppercase(), "task_spec": SPEC })),
        (&lead_a, "handoff", json!({ "to_agent": B_AGENT, "task_spec": SPEC })),
        (&lead_a, "handoff", json!({ "to_agent": "never-registered", "task_spec": SPEC })),
        (
            &lead_a,
            "delegation_manage",
            json!({ "action": "create", "params": { "to_agent": "never-registered", "task_spec": SPEC } }),
        ),
        (&b, "delegate", json!({ "to_agent": A_AGENT, "task_spec": SPEC })),
        (&b, "delegate", json!({ "to_agent": "never-registered", "task_spec": SPEC })),
    ] {
        let got = h.call(who, tool, args.clone()).await;
        assert_eq!(got.as_ref().map_err(UaError::code).unwrap_err(), "not_found", "{tool}({args}): {got:?}");
    }
    assert_eq!(h.count("SELECT COUNT(*) FROM delegations"), before, "nothing created");
    assert_eq!(h.count("SELECT COUNT(*) FROM tasks"), 0, "no task either");
    // A registered agent of the delegator's own organization, exactly as
    // registered, is delegated to, in either organization.
    h.ok(&lead_a, "delegate", json!({ "to_agent": A_AGENT, "task_spec": SPEC })).await;
    h.ok(&b, "delegate", json!({ "to_agent": B_PEER, "task_spec": SPEC })).await;
    assert_eq!(h.count("SELECT COUNT(*) FROM delegations WHERE org_id = 'org-b'"), 1);
    assert_eq!(h.count("SELECT COUNT(*) FROM delegations WHERE org_id = 'default'"), 1);
    // B's agent sees its own delegation.
    let mine = h.ok(&agent(B_PEER, ORG_B), "delegate_list", json!({})).await;
    assert!(mine.to_string().contains(B_PEER), "{mine}");
    // The target matches without regard to case, as the label namespace
    // does, and the registered spelling is what is stored.
    h.ok(&agent(A_DEVICE, DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    h.ok(&lead_a, "delegate", json!({ "to_agent": "Builder-1", "task_spec": SPEC })).await;
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM delegations WHERE org_id = 'default' AND to_agent = '{A_DEVICE}'"
        )),
        1
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM delegations WHERE to_agent = 'Builder-1'"), 0);
    // A case variant of the delegator itself is still a self-delegation.
    let e =
        h.call(&lead_a, "delegate", json!({ "to_agent": A_LEAD.to_uppercase(), "task_spec": SPEC })).await;
    assert!(e.is_err(), "{e:?}");
}

#[tokio::test]
async fn node_reassign_takes_a_label_of_its_own_organization_only() {
    let h = H::new();
    let a_device = agent(A_DEVICE, DEFAULT_ORG);
    h.ok(&a_device, "node_register", json!({ "node": A_NODE, "facts": facts(A_ROOT) })).await;
    // A label only B holds is one nobody holds here: the node goes to the
    // default organization's future agent of that name, never to B's.
    h.ok(&agent(B_AGENT, ORG_B), "agent_heartbeat", json!({})).await;
    let ok = h
        .manage(&operator(), "node_reassign", json!({ "node": A_NODE, "to_agent": B_AGENT, "reason": "x" }))
        .await
        .unwrap();
    assert_eq!(ok["changed"], true, "{ok}");
    assert_eq!(
        h.count(&format!("SELECT COUNT(*) FROM nodes WHERE node = '{A_NODE}' AND agent_id IS NULL")),
        1,
        "the node is not bound to B's agent"
    );
    let e = h.call(&agent(B_AGENT, ORG_B), "node_heartbeat", json!({ "node": A_NODE })).await.unwrap_err();
    assert_eq!(e.code(), "not_found", "{e:?}");
    let ok = h
        .manage(
            &operator(),
            "node_reassign",
            json!({ "node": A_NODE, "to_agent": "heron-second", "reason": "x" }),
        )
        .await
        .unwrap();
    assert_eq!(ok["changed"], true, "{ok}");
}

#[tokio::test]
async fn an_unknown_or_suspended_organization_is_refused_before_any_write() {
    let h = H::new();
    let s = seed(&h).await;
    let before = h.snapshot();
    for (org, want) in [(UNKNOWN, "unknown_organization"), (SUSPENDED, "organization_suspended")] {
        let who = agent("lark-agent", org);
        for (tool, args) in [
            ("agent_heartbeat", json!({})),
            ("session_start", json!({ "kind": "interactive" })),
            ("session_end", json!({ "session_id": s.a_sid })),
            ("profile_activate", json!({ "profile": "research" })),
        ] {
            let e = h.call(&who, tool, args).await.unwrap_err();
            assert_eq!(reason(&e), want, "{org}: {tool}: {e:?}");
        }
        for (action, params) in [
            ("session_handoff_propose", json!({ "session_id": s.a_sid, "done": ["x"], "next_steps": ["y"] })),
            ("session_wake_opt_in", json!({ "session_id": s.a_sid })),
            ("agent_pause", json!({ "agent": "lark-agent", "reason": "x" })),
        ] {
            let e = h.manage(&who, action, params).await.unwrap_err();
            assert_eq!(reason(&e), want, "{org}: {action}: {e:?}");
        }
        let e = h
            .call(
                &human("operator", org),
                "agent_token_issue",
                json!({ "agent_label": "lark-agent", "value": "v".repeat(40) }),
            )
            .await
            .unwrap_err();
        assert_eq!(reason(&e), want, "{org}: token issue: {e:?}");
        // The registry refuses the organization before any tool runs, so
        // even a fire-and-forget lifecycle observation is refused and
        // records nothing.
        let e = h.call(&who, "lifecycle_record", json!({ "kind": "stop" })).await.unwrap_err();
        assert_eq!(reason(&e), want, "{org}: lifecycle_record: {e:?}");
    }
    assert_eq!(h.snapshot(), before, "nothing changed");
}

#[test]
fn the_triggers_keep_every_reference_in_one_organization() {
    let h = H::new();
    h.sql(&format!(
        "INSERT INTO agents (org_id, label, created_at, updated_at) VALUES ('default', '{A_AGENT}', 't', 't');
         INSERT INTO agents (org_id, label, created_at, updated_at) VALUES ('{ORG_B}', '{B_AGENT}', 't', 't');
         INSERT INTO agent_sessions (org_id, id, agent, kind, started_at, last_heartbeat_at)
             VALUES ('default', 's-a', '{A_AGENT}', 'k', 't', 't'), ('{ORG_B}', 's-b', '{B_AGENT}', 'k', 't', 't');
         INSERT INTO nodes (org_id, node, agent, facts_json, registered_at, last_heartbeat, updated_at)
             VALUES ('default', '{A_NODE}', '{A_AGENT}', '{{}}', 't', 't', 't');"
    ))
    .unwrap();
    for bad in [
        format!(
            "INSERT INTO session_handoff_notes (org_id, session_id, agent, done, next_steps, created_at, updated_at) VALUES ('{ORG_B}', 's-a', '{B_AGENT}', '[]', '[]', 't', 't')"
        ),
        format!("INSERT INTO session_wake (org_id, session_id, updated_at) VALUES ('{ORG_B}', 's-a', 't')"),
        "UPDATE agents SET org_id = 'default' WHERE org_id = 'org-b'".to_string(),
    ] {
        let e = h.sql(&bad).unwrap_err();
        assert!(e.contains("another organization") || e.contains("org_id cannot change"), "{bad}: {e}");
    }
    // Inside one organization each reference is accepted.
    h.sql(&format!(
        "INSERT INTO session_handoff_notes (org_id, session_id, agent, done, next_steps, created_at, updated_at)
             VALUES ('{ORG_B}', 's-b', '{B_AGENT}', '[]', '[]', 't', 't');
         INSERT INTO session_wake (org_id, session_id, updated_at) VALUES ('{ORG_B}', 's-b', 't');"
    ))
    .unwrap();

    // An agent label is a name of the row's own organization (slice I8a), so
    // SQL may write one another organization's agent holds, in any letter
    // case. What it may not do is bind that agent: the row carries no id, and
    // naming the id is refused.
    let a_id = ua_store::principals::mint_agent_id();
    h.sql(&format!("UPDATE agents SET agent_id = '{a_id}' WHERE org_id = 'default' AND label = '{A_AGENT}'"))
        .unwrap();
    let upper = A_AGENT.to_uppercase();
    for (table, id, label, columns, values) in [
        (
            "agent_sessions",
            "agent_id",
            "agent",
            "id, kind, started_at, last_heartbeat_at",
            "'s-x', 'k', 't', 't'",
        ),
        ("agent_tokens", "agent_id", "agent_label", "token_hash, issued_at", "'h1', 't'"),
        (
            "agent_lifecycle",
            "agent_id",
            "agent",
            "state, action, actor, since",
            "'paused', 'pause', 'x', 't'",
        ),
        (
            "session_profiles",
            "principal_kind, principal_id",
            "identity",
            "session_key, profile, updated_at",
            "'k', 'research', 't'",
        ),
    ] {
        let bound = if id.contains(',') { format!("'agent', '{a_id}'") } else { format!("'{a_id}'") };
        for spelling in [A_AGENT, upper.as_str()] {
            let e = h
                .sql(&format!(
                    "INSERT INTO {table} (org_id, {label}, {columns}, {id}) VALUES ('{ORG_B}', '{spelling}', {values}, {bound})"
                ))
                .unwrap_err();
            assert!(e.contains("in this organization"), "{table}: {e}");
        }
        h.sql(&format!(
            "INSERT INTO {table} (org_id, {label}, {columns}) VALUES ('{ORG_B}', '{upper}', {values})"
        ))
        .unwrap();
        let id = id.rsplit(", ").next().unwrap();
        assert_eq!(
            h.count(&format!(
                "SELECT COUNT(*) FROM {table} WHERE org_id = '{ORG_B}' AND {label} = '{upper}' AND {id} IS NULL"
            )),
            1,
            "{table}"
        );
    }
    h.sql(&format!("UPDATE agent_sessions SET agent = '{A_AGENT}' WHERE id = 's-b'")).unwrap();
    assert_eq!(h.count("SELECT COUNT(*) FROM agent_sessions WHERE id = 's-b' AND agent_id IS NULL"), 1);

    // The same for a node name (slice I8b), on the three tables of this family
    // that carry one.
    let a_node = ua_store::principals::mint_node_id();
    h.sql(&format!("UPDATE nodes SET node_id = '{a_node}' WHERE org_id = 'default' AND node = '{A_NODE}'"))
        .unwrap();
    h.sql("DELETE FROM session_wake").unwrap();
    for (table, columns, values) in [
        ("session_wake", "session_id, updated_at", "'s-b', 't'".to_string()),
        (
            "session_wake_offers",
            "offer_id, session_id, offered_seq, offered_at, expires_at",
            "'o1', 's-b', 1, 1.0, 2.0".to_string(),
        ),
        (
            "session_credentials",
            "credential_id, token_sha256, agent_label, item_id, attempt, tools_json, issued_by, issued_at, \
             idle_expires_at, expires_at",
            format!("'c1', 'h2', '{B_AGENT}', 'nd-1', 1, '[]', 'x', 't', 't', 't'"),
        ),
    ] {
        let e = h
            .sql(&format!(
                "INSERT INTO {table} (org_id, node, {columns}, node_id) VALUES ('{ORG_B}', '{A_NODE}', {values}, '{a_node}')"
            ))
            .unwrap_err();
        assert!(e.contains("is not the node its node names in this organization"), "{table}: {e}");
        h.sql(&format!(
            "INSERT INTO {table} (org_id, node, {columns}) VALUES ('{ORG_B}', '{A_NODE}', {values})"
        ))
        .unwrap();
        assert_eq!(
            h.count(&format!(
                "SELECT COUNT(*) FROM {table} WHERE org_id = '{ORG_B}' AND node = '{A_NODE}' AND node_id IS NULL"
            )),
            1,
            "{table}"
        );
    }
}

#[tokio::test]
async fn no_label_host_path_or_text_of_another_organization_reaches_the_ledger() {
    let h = H::new();
    let s = seed(&h).await;
    let b = agent(B_AGENT, ORG_B);
    h.ok(
        &b,
        "lifecycle_record",
        json!({ "kind": "tool_end", "session_id": s.b_sid, "tool": B_TOOL,
                                          "payload": { "note": B_REASON }, "idempotency_key": "k-1" }),
    )
    .await;
    let again = h
        .ok(
            &b,
            "lifecycle_record",
            json!({ "kind": "tool_end", "session_id": s.b_sid, "tool": B_TOOL, "idempotency_key": "k-1" }),
        )
        .await;
    assert_eq!(again["duplicate"], true);
    // The same client key in the default organization is a fresh key.
    let a_rec = h
        .ok(
            &agent(A_AGENT, DEFAULT_ORG),
            "lifecycle_record",
            json!({ "kind": "tool_end", "session_id": s.b_sid, "tool": "x", "idempotency_key": "k-1" }),
        )
        .await;
    assert_eq!(a_rec["duplicate"], false);
    h.ok(&b, "profile_activate", json!({ "profile": "research" })).await;
    h.ok(&b, "profile_reset", json!({})).await;
    h.manage(&b, "agent_terminate", json!({ "agent": B_AGENT, "reason": B_REASON })).await.unwrap();
    h.ok(&agent(B_PEER, ORG_B), "session_start", json!({ "kind": "interactive", "host": B_HOST })).await;
    h.ok(&b, "session_end", json!({ "session_id": s.b_sid, "exit_status": B_EXIT, "summary": B_REASON }))
        .await;
    h.ok(
        &unreachable_b_human("b-human-not-real"),
        "agent_token_issue",
        json!({ "agent_label": B_PEER, "value": "w".repeat(40) }),
    )
    .await;
    let ledger = h.ledger_text();
    assert_no_b(&ledger, "the default ledger");
    // No B label ever reaches the default ledger's originator column (unconverted
    // families still use the neutral `"system"` originator in `default`).
    let b_events_in_default = h.count(&format!(
        "SELECT COUNT(*) FROM event_log WHERE org_id = '{DEFAULT_ORG}' \
         AND originator IN ('{B_AGENT}', '{B_PEER}', 'b-human-not-real')"
    ));
    assert_eq!(b_events_in_default, 0, "{ledger}");
    // B's converted agents-family and lifecycle events land on `org-b`'s own
    // ledger partition with B's real originator.
    let b_events_in_org_b = h.count(&format!(
        "SELECT COUNT(*) FROM event_log WHERE org_id = '{ORG_B}' \
         AND originator IN ('{B_AGENT}', '{B_PEER}')"
    ));
    assert!(
        b_events_in_org_b >= 5,
        "expected org-b attributed agents/lifecycle events, got {b_events_in_org_b}"
    );
    // The idempotency key of another organization is its own row of the
    // `(org_id, key)` table, beside the default organization's same key.
    assert_eq!(
        h.count(&format!(
            "SELECT COUNT(*) FROM idempotency_keys WHERE org_id = '{ORG_B}' AND tool = 'lifecycle_record'"
        )),
        1
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM idempotency_keys WHERE key LIKE 'org:%/lifecycle%'"), 0);
}

// --- forget, reserved labels and the lifecycle scope --------------------------------------------

/// A fake static token value (never a real credential).
const STATIC_VALUE: &str = "static-token-value-not-real-0123456789";

fn retire_args(label: &str) -> Value {
    json!({ "agent": label, "reason": "decommissioned in a test" })
}

#[tokio::test]
async fn forget_refuses_a_configured_label_and_revokes_credentials_issued_after_the_retire() {
    let h = H::with(|cfg, _| cfg.agent_tokens = Some(format!("deploy-bot:{STATIC_VALUE}").into()));
    let fleet = agent("fleet-bot", DEFAULT_ORG);
    // A static-token label: the retired row is all that keeps its token
    // refused, so it is never forgotten while configuration names it.
    h.ok(&agent("deploy-bot", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    h.manage(&fleet, "agent_retire", retire_args("deploy-bot")).await.unwrap();
    for label in ["deploy-bot", "DEPLOY-BOT"] {
        let e = h.manage(&fleet, "agent_forget", retire_args(label)).await.unwrap_err();
        assert_eq!(reason(&e), "agent_label_configured", "{e:?}");
    }
    assert!(
        h.hub
            .db()
            .read(|c| ua_tools::families::governance::is_retired(c, DEFAULT_ORG, "deploy-bot"))
            .unwrap()
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM agents WHERE label = 'deploy-bot'"), 1);

    // A managed token issued after the retire is revoked by the forget, so
    // it does not come back with the freed label.
    h.ok(&agent("plain-bot", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    h.manage(&fleet, "agent_retire", retire_args("plain-bot")).await.unwrap();
    h.ok(&operator(), "agent_token_issue", json!({ "agent_label": "plain-bot", "value": "p".repeat(40) }))
        .await;
    assert_eq!(h.text("SELECT status FROM agent_tokens WHERE agent_label = 'plain-bot'"), "active");
    let out = h.manage(&fleet, "agent_forget", retire_args("plain-bot")).await.unwrap();
    assert_eq!(out["forgotten"], true, "{out}");
    assert_eq!(out["revoked"]["agent_tokens"].as_array().map(Vec::len), Some(1), "{out}");
    assert_eq!(h.text("SELECT status FROM agent_tokens WHERE agent_label = 'plain-bot'"), "revoked");
    assert_eq!(h.count("SELECT COUNT(*) FROM agents WHERE label = 'plain-bot'"), 0);
}

#[tokio::test]
async fn configuration_reserved_labels_belong_to_the_default_organization() {
    use ua_tools::families::agents::Reserved;
    use ua_tools::families::tokens::{digest, resolve_managed_token};
    let h = H::with(|cfg, dir| {
        cfg.agent_tokens = Some(format!("deploy-bot:{STATIC_VALUE}").into());
        cfg.profiles.insert("profiled-bot".into(), "research".into());
        cfg.oauth_identities = vec!["oauth-bot".into()];
        let policy = dir.join("policy.yaml");
        std::fs::write(
            &policy,
            "profile_defaults:\n  defaulted-bot: coordinator\nrules:\n  - name: role_rule\n    type: role\n    \
             tool: approval_pending\n    roles: [\"agent:policy-bot\", \"profile:developer\"]\n",
        )
        .unwrap();
        cfg.policy_file = Some(policy);
    });
    let reserved = Reserved::of(h.hub.cfg());
    let labels = [
        "deploy-bot",    // a static token
        "profiled-bot",  // [profiles]
        "oauth-bot",     // oauth_identities
        "operator",      // human_identities
        "fleet-bot",     // lifecycle_operators
        "policy-bot",    // a policy role identity
        "defaulted-bot", // a policy profile_defaults identity
    ];
    for l in labels {
        assert!(reserved.contains(l) && reserved.contains(&l.to_uppercase()), "{l}");
    }
    assert!(!reserved.contains("developer"), "a `profile:` role names a profile, not a label");
    // This hub configures an uncaptured policy file (`unregistered_drift`), so
    // the very first governed call records the one-time `agent.policy.observed`
    // event (and initial ledger marker). Prime it with a harmless read before
    // snapshotting so every refused call below must write nothing at all.
    h.ok(&agent("warmup-bot", DEFAULT_ORG), "task_list", json!({})).await;
    let before = h.snapshot();
    for l in labels {
        for label in [l.to_string(), l.to_uppercase()] {
            let b = agent(&label, ORG_B);
            for (tool, args) in [
                ("agent_heartbeat", json!({})),
                ("session_start", json!({ "kind": "interactive" })),
                ("profile_activate", json!({ "profile": "research" })),
            ] {
                let e = h.call(&b, tool, args).await.unwrap_err();
                assert_eq!(reason(&e), "label_reserved", "{label}: {tool}: {e:?}");
            }
            let e = h
                .call(
                    &unreachable_b_human("b-human-not-real"),
                    "agent_token_issue",
                    json!({ "agent_label": label, "value": "r".repeat(40) }),
                )
                .await
                .unwrap_err();
            assert_eq!(reason(&e), "label_reserved", "{label}: {e:?}");
        }
    }
    assert_eq!(h.snapshot(), before, "nothing written");
    // A token stored for organization B by SQL never resolves, and the
    // default organization's credentials are not locked out by it.
    for (i, l) in labels.iter().enumerate() {
        let value = format!("reserved-token-value-not-real-{i:04}-0123456789");
        h.sql(&format!(
            "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES ('{ORG_B}', '{l}', '{}', 't0');",
            digest(&value)
        ))
        .unwrap();
        let r = reserved.clone();
        assert_eq!(h.hub.db().read(move |c| resolve_managed_token(c, &r, &value)).unwrap(), None, "{l}");
    }
    // The default organization registers its configured labels as before.
    h.ok(&agent("deploy-bot", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    h.ok(&agent("profiled-bot", DEFAULT_ORG), "session_start", json!({ "kind": "interactive" })).await;
}

/// The label-keyed settings (`agent_scopes`, `agent_workspaces`,
/// `revoked_agents`) are reserved like the rest of configuration, so another
/// organization's agent never takes the label and inherits the setting: a
/// workspace root (`ws-bot` → the hub's own directory) or a prod scope
/// (`scoped-bot` → merge).
#[tokio::test]
async fn label_keyed_settings_are_reserved_and_never_reach_another_organization() {
    let marker = std::sync::Arc::new(std::sync::Mutex::new(None));
    let m2 = marker.clone();
    let h = H::with(move |cfg, dir| {
        let ws = dir.join("ws-bot-root");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("hub-only-file-not-real.txt"), "x").unwrap();
        *m2.lock().unwrap() = Some(ws.clone());
        cfg.agent_scopes.insert("scoped-bot".into(), "merge".into());
        cfg.agent_workspaces.insert("ws-bot".into(), ws.to_string_lossy().into_owned());
        cfg.revoked_agents = vec!["revoked-bot".into()];
    });
    let ws = marker.lock().unwrap().clone().unwrap();
    let reserved = ua_tools::families::agents::Reserved::of(h.hub.cfg());
    let labels = ["scoped-bot", "ws-bot", "revoked-bot"];
    for l in labels {
        assert!(reserved.contains(l) && reserved.contains(&l.to_uppercase()), "{l}");
    }
    let before = h.snapshot();
    for l in labels {
        for label in [l.to_string(), l.to_uppercase()] {
            let b = agent(&label, ORG_B);
            for (tool, args) in [
                ("agent_heartbeat", json!({})),
                ("session_start", json!({ "kind": "interactive" })),
                ("profile_activate", json!({ "profile": "research" })),
                ("node_register", json!({ "node": format!("{label}-node"), "facts": facts(B_ROOT) })),
            ] {
                let e = h.call(&b, tool, args).await.unwrap_err();
                assert_eq!(reason(&e), "label_reserved", "{label}: {tool}: {e:?}");
            }
            let e = h
                .call(
                    &unreachable_b_human("b-human-not-real"),
                    "agent_token_issue",
                    json!({ "agent_label": label, "value": "r".repeat(40) }),
                )
                .await
                .unwrap_err();
            assert_eq!(reason(&e), "label_reserved", "{label}: {e:?}");
        }
    }
    assert_eq!(h.snapshot(), before, "nothing written");
    assert_eq!(h.count("SELECT COUNT(*) FROM nodes"), 0);
    // A caller of organization B carrying the label text (no resolver makes
    // one) never gets the default organization's workspace root for it.
    let b_ws = agent("ws-bot", ORG_B);
    for (tool, args) in [
        ("fs_list", json!({ "path": "." })),
        ("fs_list", json!({ "path": ws.to_string_lossy() })),
        ("run_cmd_check", json!({ "command": "ls" })),
    ] {
        let e = h.call(&b_ws, tool, args.clone()).await.unwrap_err();
        assert_eq!(reason(&e), "org_unsupported", "{tool}({args}): {e:?}");
        assert!(!e.to_string().contains("hub-only-file-not-real"), "{e:?}");
    }
    // The default organization's agent keeps its root.
    let listed = h.ok(&agent("ws-bot", DEFAULT_ORG), "fs_list", json!({ "path": "." })).await;
    assert!(listed.to_string().contains("hub-only-file-not-real"), "{listed}");
    // And none of them is forgotten while configuration names it.
    let fleet = agent("fleet-bot", DEFAULT_ORG);
    for l in labels {
        h.ok(&agent(l, DEFAULT_ORG), "agent_heartbeat", json!({})).await;
        h.manage(&fleet, "agent_retire", retire_args(l)).await.unwrap();
        let e = h.manage(&fleet, "agent_forget", retire_args(l)).await.unwrap_err();
        assert_eq!(reason(&e), "agent_label_configured", "{l}: {e:?}");
        assert!(e.to_string().contains("agent_scopes"), "{e:?}");
    }
}

/// While the policy file cannot be parsed its role labels are unknown, so
/// nothing lets another organization take a label: the policy gate refuses
/// every governed call, and the label check itself fails closed for a label
/// that organization does not already hold (`agents::require_label_free`,
/// covered by its unit test, for the paths no gate stands in front of).
#[tokio::test]
async fn an_unreadable_policy_file_fails_closed_for_new_labels_outside_the_default_organization() {
    let path = std::sync::Arc::new(std::sync::Mutex::new(None));
    let p2 = path.clone();
    let h = H::with(move |cfg, dir| {
        let policy = dir.join("policy.yaml");
        std::fs::write(&policy, "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n")
            .unwrap();
        *p2.lock().unwrap() = Some(policy.clone());
        cfg.policy_file = Some(policy);
    });
    let b = agent(B_AGENT, ORG_B);
    h.ok(&b, "agent_heartbeat", json!({})).await;
    let policy = path.lock().unwrap().clone().unwrap();
    // Unparseable YAML, and a different length so the cache reloads it.
    std::fs::write(&policy, "rules: [ this is : not : yaml\n  - {{{{\n").unwrap();
    let reserved = ua_tools::families::agents::Reserved::of(h.hub.cfg());
    assert!(reserved.policy_unreadable());
    // The agent tables only: a refused governed call may ledger its refusal.
    let tables = || h.snapshot().rsplit_once('\n').unwrap().0.to_string();
    let before = tables();
    let newcomer = agent("kite-newcomer-not-real", ORG_B);
    for (tool, args) in [("agent_heartbeat", json!({})), ("session_start", json!({ "kind": "interactive" }))]
    {
        let e = h.call(&newcomer, tool, args).await.unwrap_err();
        assert_eq!(reason(&e), "policy_unavailable", "{tool}: {e:?}");
    }
    let e = h
        .call(
            &unreachable_b_human("b-human-not-real"),
            "agent_token_issue",
            json!({ "agent_label": "kite-newcomer-not-real", "value": "n".repeat(40) }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "policy_unavailable", "{e:?}");
    assert_eq!(tables(), before, "nothing written");
    // Once the file is fixed, the label check admits B's label again.
    std::fs::write(
        &policy,
        "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n# fixed\n",
    )
    .unwrap();
    assert!(!ua_tools::families::agents::Reserved::of(h.hub.cfg()).policy_unreadable());
    h.ok(&b, "agent_heartbeat", json!({})).await;
}

/// Forgetting a label while it still owns a node in service would hand the
/// node to whoever registers the label next, so it is refused until the
/// nodes are retired.
#[tokio::test]
async fn forget_is_refused_while_the_agent_owns_a_node_in_service() {
    let h = H::new();
    let fleet = agent("fleet-bot", DEFAULT_ORG);
    let owner = agent("node-owner-bot", DEFAULT_ORG);
    h.ok(&owner, "node_register", json!({ "node": "owned-node-a", "facts": facts(A_ROOT) })).await;
    h.manage(&fleet, "agent_retire", retire_args("node-owner-bot")).await.unwrap();
    let before = h.snapshot();
    let e = h.manage(&fleet, "agent_forget", retire_args("node-owner-bot")).await.unwrap_err();
    assert_eq!(reason(&e), "agent_owns_nodes", "{e:?}");
    assert!(e.to_string().contains("owned-node-a"), "{e:?}");
    assert_eq!(h.snapshot(), before, "nothing changed");
    h.manage(&operator(), "node_retire", json!({ "node": "owned-node-a", "reason": "decommissioned" }))
        .await
        .unwrap();
    let out = h.manage(&fleet, "agent_forget", retire_args("node-owner-bot")).await.unwrap();
    assert_eq!(out["forgotten"], true, "{out}");
}

/// Every workspace, vault and Obsidian tool refuses another organization's
/// caller before any filesystem access or plugin request: the hub workspace
/// and the hub vault are the default organization's.
#[tokio::test]
async fn workspace_tools_refuse_another_organization_before_touching_the_filesystem() {
    let root = std::sync::Arc::new(std::sync::Mutex::new(None));
    let r2 = root.clone();
    let h = H::with(move |cfg, dir| {
        let ws = dir.join("hub-workspace");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("hub-only-file-not-real.txt"), "x").unwrap();
        let vault = dir.join("hub-vault");
        for d in ["Inbox", "Wiki", "Logs"] {
            std::fs::create_dir_all(vault.join(d)).unwrap();
        }
        std::fs::write(vault.join("hub-note.md"), "hub-vault-secret-not-real [[Wiki/page]]\n").unwrap();
        std::fs::write(vault.join("Wiki/page.md"), "hub-vault-secret-not-real\n").unwrap();
        std::fs::write(vault.join("Inbox/capture.md"), "hub-vault-secret-not-real\n").unwrap();
        std::fs::write(vault.join("Logs/2026-01-01.md"), "- 09:00 heron-agent: hub-vault-secret-not-real\n")
            .unwrap();
        *r2.lock().unwrap() = Some((ws.clone(), vault.clone()));
        cfg.workspace = Some(ws);
        cfg.vault_path = Some(vault);
        cfg.vault_write_dirs = vec!["Inbox".into(), "Wiki".into(), "Logs".into()];
        // Nothing listens here: a request that got out would fail, not answer.
        cfg.obsidian_api_url = Some("http://127.0.0.1:9".into());
        cfg.obsidian_api_key = Some(secrecy::SecretString::from("fake-obsidian-key-not-real"));
    });
    let (ws, vault) = root.lock().unwrap().clone().unwrap();
    let b = agent(B_AGENT, ORG_B);
    let tree = |root: &Path| {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let e = e.unwrap();
                let p = e.path();
                if p.is_dir() {
                    stack.push(p.clone());
                }
                let body = if p.is_file() { std::fs::read_to_string(&p).unwrap() } else { String::new() };
                out.push((p.strip_prefix(root).unwrap().to_string_lossy().into_owned(), body));
            }
        }
        out.sort();
        out
    };
    let listing = || (tree(&ws), tree(&vault));
    let before = listing();
    let ledger_before = h.snapshot();
    for (tool, args) in [
        ("vault_read", json!({ "path": "hub-note.md" })),
        ("vault_write", json!({ "path": "Inbox/b-wrote-this-not-real.md", "content": "y" })),
        ("vault_move", json!({ "source": "Inbox/capture.md", "destination": "Wiki/moved-not-real.md" })),
        ("vault_list", json!({})),
        ("vault_search", json!({ "pattern": "hub-vault-secret" })),
        ("vault_links", json!({ "path": "hub-note.md" })),
        ("vault_query", json!({ "query": "hub vault secret" })),
        ("vault_journal", json!({ "entry": "b wrote this not real", "agent": B_AGENT })),
        ("vault_briefing_digest", json!({})),
        ("vault_ingest_status", json!({ "path": "Inbox/capture.md" })),
        ("vault_archive_plan", json!({})),
        ("vault_wiki_custodian", json!({})),
        ("vault_to_memory_ingest", json!({})),
        ("memory_promote", json!({ "id": "1" })),
        ("obsidian_status", json!({})),
        ("obsidian_open", json!({ "path": "hub-note.md" })),
        ("obsidian_active_note", json!({})),
        ("obsidian_search", json!({ "query": "hub-vault-secret" })),
        ("obsidian_append", json!({ "path": "Inbox/capture.md", "content": "b appended not real" })),
        ("export_journal", json!({ "write_to_vault": false })),
    ] {
        let e = h.call(&b, tool, args.clone()).await.unwrap_err();
        assert_eq!(reason(&e), "org_unsupported", "{tool}({args}): {e:?}");
        assert!(!e.to_string().contains("hub-vault-secret"), "{tool}: {e:?}");
    }
    assert_eq!(listing(), before, "no vault note was read into an answer, written or moved");
    assert_eq!(h.snapshot(), ledger_before, "nothing recorded");
    // The default organization's caller still reads the vault.
    let read = h.ok(&agent(A_AGENT, DEFAULT_ORG), "vault_read", json!({ "path": "hub-note.md" })).await;
    assert!(read.to_string().contains("hub-vault-secret-not-real"), "{read}");
    for (tool, args) in [
        ("fs_list", json!({ "path": "." })),
        ("fs_read", json!({ "path": "hub-only-file-not-real.txt" })),
        ("fs_write", json!({ "path": "b-wrote-this-not-real.txt", "content": "y" })),
        ("fs_search", json!({ "pattern": "x" })),
        ("run_cmd_check", json!({ "command": "ls" })),
        ("run_cmd", json!({ "command": "touch b-ran-this-not-real.txt" })),
        ("git_diff_staged", json!({})),
    ] {
        let e = h.call(&b, tool, args.clone()).await.unwrap_err();
        assert_eq!(reason(&e), "org_unsupported", "{tool}({args}): {e:?}");
        assert!(!e.to_string().contains("hub-only-file-not-real"), "{tool}: {e:?}");
    }
    assert_eq!(listing(), before, "nothing was written or run");
    // The default organization's caller still works there.
    let listed = h.ok(&agent(A_AGENT, DEFAULT_ORG), "fs_list", json!({ "path": "." })).await;
    assert!(listed.to_string().contains("hub-only-file-not-real"), "{listed}");
}

#[tokio::test]
async fn lifecycle_stops_and_the_retire_refusal_stay_in_the_agents_organization() {
    let h = H::new();
    let b = agent(B_AGENT, ORG_B);
    h.ok(&b, "agent_heartbeat", json!({})).await;
    // A default-organization task whose claimant text is B's label is not
    // B's agent's work: the claim gate reads the claimant's organization.
    h.sql(&format!(
        "INSERT INTO tasks (org_id, id, title, status, claimed_by, created_at, updated_at)
             VALUES ('default', 77, 'Default work', 'doing', '{B_AGENT}', 't0', 't0');"
    ))
    .unwrap();
    let out = h.manage(&b, "agent_terminate", json!({ "agent": B_AGENT, "reason": B_REASON })).await.unwrap();
    assert!(!out["stops"].to_string().contains("task:77"), "{out}");
    assert_eq!(
        h.text("SELECT status || ':' || claimed_by FROM tasks WHERE id = 77"),
        format!("doing:{B_AGENT}")
    );
    h.manage(&b, "agent_resume", json!({ "agent": B_AGENT })).await.unwrap();
    // Hub recovery retires B's agent: the default task neither refuses it
    // nor is touched by it.
    let owner = operator();
    let out = h
        .manage(
            &owner,
            "agent_retire",
            json!({ "org_id": ORG_B, "agent_id": h.agent_id(B_AGENT), "reason": B_REASON, "any_org": true }),
        )
        .await
        .unwrap();
    assert_eq!(out["retired"], true, "{out}");
    assert_eq!(
        h.text("SELECT status || ':' || claimed_by FROM tasks WHERE id = 77"),
        format!("doing:{B_AGENT}")
    );
    // A doing claim of B's own still refuses the retire of B's agent.
    h.ok(&agent(B_PEER, ORG_B), "agent_heartbeat", json!({})).await;
    h.sql(&format!(
        "INSERT INTO tasks (org_id, id, title, status, claimed_by, created_at, updated_at)
             VALUES ('{ORG_B}', 78, 'B work', 'doing', '{B_PEER}', 't0', 't0');"
    ))
    .unwrap();
    let e = h
        .manage(
            &owner,
            "agent_retire",
            json!({ "org_id": ORG_B, "agent_id": h.agent_id(B_PEER), "reason": B_REASON, "any_org": true }),
        )
        .await
        .unwrap_err();
    assert_eq!(reason(&e), "agent_has_doing_claims", "{e:?}");
    // A refusal names the id the operator gave, never the label or the claim.
    let says = |e: &UaError| {
        let text = format!("{e} {e:?}");
        assert!(text.contains(&h.agent_id(B_PEER)), "{text}");
        assert!(!text.contains(B_PEER) && !text.contains("#78"), "{text}");
    };
    says(&e);
    let recover =
        json!({ "org_id": ORG_B, "agent_id": h.agent_id(B_PEER), "reason": B_REASON, "any_org": true });
    let e = h.manage(&owner, "agent_forget", recover.clone()).await.unwrap_err();
    assert_eq!(reason(&e), "agent_not_retired", "{e:?}");
    says(&e);
    h.sql("UPDATE tasks SET status = 'open', claimed_by = NULL WHERE id = 78;").unwrap();
    h.ok(&agent(B_PEER, ORG_B), "node_register", json!({ "node": B_NODE, "facts": facts(B_ROOT) })).await;
    h.manage(&owner, "agent_retire", recover.clone()).await.unwrap();
    let e = h.manage(&owner, "agent_forget", recover).await.unwrap_err();
    assert_eq!(reason(&e), "agent_owns_nodes", "{e:?}");
    says(&e);
}

/// Hub recovery is hub-owner authority, not `lifecycle_operators`
/// membership: a hub owner that list leaves out recovers, and a listed agent
/// keeps its local powers and gains nothing across organizations.
#[tokio::test]
async fn hub_recovery_follows_hub_ownership_not_the_lifecycle_operators_list() {
    let h = H::with(|cfg, _| cfg.lifecycle_operators = Some(vec!["fleet-bot".into()]));
    h.ok(&agent(B_AGENT, ORG_B), "agent_heartbeat", json!({})).await;
    h.ok(&agent(A_AGENT, DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    let args = json!({ "org_id": ORG_B, "agent_id": h.agent_id(B_AGENT), "reason": "x", "any_org": true });
    let fleet = agent("fleet-bot", DEFAULT_ORG);
    let person = Caller { kind: ActorKind::Person, ..operator() };
    let before = h.snapshot();
    for who in [&fleet, &person] {
        let e = h.manage(who, "agent_retire", args.clone()).await.unwrap_err();
        assert_eq!(reason(&e), "hub_owner_required", "{}: {e:?}", who.label);
    }
    assert_eq!(h.snapshot(), before, "a refusal writes nothing");
    let own = h.agent_id(A_AGENT);
    let local = json!({ "org_id": DEFAULT_ORG, "agent_id": own, "reason": "x", "any_org": true });
    let e = h.manage(&fleet, "agent_retire", local).await.unwrap_err();
    assert_eq!(reason(&e), "hub_owner_required", "any_org is refused on its own organization too: {e:?}");
    h.manage(&fleet, "agent_retire", retire_args(A_AGENT)).await.unwrap();
    let out = h.manage(&operator(), "agent_retire", args).await.unwrap();
    assert_eq!((&out["org_id"], &out["retired"]), (&json!(ORG_B), &json!(true)), "{out}");
}

#[tokio::test]
async fn forget_never_deletes_a_second_spelling_of_the_label() {
    let h = H::new();
    // A pre-I4 shape: since slice I4 the org-local key
    // `agents_org_label_nocase` refuses a second spelling in one
    // organization, and I4's procedure refuses to upgrade a store that holds
    // one. The guard below still exists for such a store, so the test drops
    // the key to build it.
    h.sql("DROP INDEX agents_org_label_nocase;").unwrap();
    h.sql(
        "INSERT INTO agents (org_id, label, created_at, updated_at) VALUES
             ('default', 'Twin-bot', 't0', 't0'), ('default', 'twin-bot', 't0', 't0');",
    )
    .unwrap();
    let fleet = agent("fleet-bot", DEFAULT_ORG);
    h.manage(&fleet, "agent_retire", retire_args("twin-bot")).await.unwrap();
    let e = h.manage(&fleet, "agent_forget", retire_args("twin-bot")).await.unwrap_err();
    assert_eq!(reason(&e), "agent_label_ambiguous", "{e:?}");
    assert_eq!(h.count("SELECT COUNT(*) FROM agents WHERE label = 'twin-bot' COLLATE NOCASE"), 2);
    // With one spelling left, forget deletes exactly it.
    h.sql("DELETE FROM agents WHERE label = 'Twin-bot';").unwrap();
    h.manage(&fleet, "agent_forget", retire_args("twin-bot")).await.unwrap();
    assert_eq!(h.count("SELECT COUNT(*) FROM agents WHERE label = 'twin-bot' COLLATE NOCASE"), 0);
}

#[tokio::test]
async fn a_session_credential_is_untouched_by_another_organizations_agent_of_the_same_name() {
    let h = H::new();
    let (b_device, b_lead) = (agent(B_DEVICE, ORG_B), agent(B_PEER, ORG_B));
    h.ok(&b_device, "agent_heartbeat", json!({})).await;
    h.ok(&b_device, "node_register", json!({ "node": B_NODE, "facts": facts(B_ROOT) })).await;
    let item = h
        .gated(
            &b_lead,
            "node_dispatch",
            json!({ "node": B_NODE, "backend": "acp:claude", "prompt": "p", "cwd": format!("{B_ROOT}/repo") }),
        )
        .await["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    h.ok(&b_device, "node_claim", json!({ "node": B_NODE })).await;
    let minted = h
        .ok(&b_device, "node_session_credential", json!({ "node": B_NODE, "item_id": item, "attempt": 1 }))
        .await;
    let value = minted["credential"].as_str().unwrap().to_string();
    let verify = |v: &str| ua_tools::families::node_queue::credentials::verify(&h.hub, v);
    assert!(verify(&value).is_ok());
    // The default organization registers an agent and a node under the same
    // names, and retires both: B's credential, and B's agent, are unaffected.
    let twin = agent(B_DEVICE, DEFAULT_ORG);
    h.ok(&twin, "node_register", json!({ "node": B_NODE, "facts": facts(A_ROOT) })).await;
    h.ok(&twin, "agent_heartbeat", json!({})).await;
    for (action, args) in [
        ("node_retire", json!({ "node": B_NODE, "reason": "x" })),
        ("agent_retire", json!({ "agent": B_DEVICE, "reason": "x" })),
    ] {
        h.manage(&agent("fleet-bot", DEFAULT_ORG), action, args).await.unwrap();
    }
    assert!(verify(&value).is_ok(), "{:?}", verify(&value).err().map(|e| e.check));
    h.ok(&b_device, "node_heartbeat", json!({ "node": B_NODE })).await;
    // Its own organization's retire refuses it.
    h.manage(
        &operator(),
        "agent_retire",
        json!({ "org_id": ORG_B, "agent_id": h.text(&format!(
            "SELECT agent_id FROM agents WHERE org_id = '{ORG_B}' AND label = '{B_DEVICE}'"
        )), "reason": "x", "any_org": true }),
    )
    .await
    .unwrap();
    assert!(verify(&value).is_err());
}

#[tokio::test]
async fn agent_context_shows_the_hub_workspace_to_the_default_organization_only() {
    let h = H::new();
    let a = h.ok(&agent(A_AGENT, DEFAULT_ORG), "agent_context", json!({})).await;
    assert!(a["workspace"].as_str().is_some_and(|w| !w.is_empty()), "{a}");
    let b = h.ok(&agent(B_AGENT, ORG_B), "agent_context", json!({})).await;
    assert_eq!(b["workspace"], Value::Null, "{b}");
}

// --- the insert guard --------------------------------------------------------------------------

/// Every `INSERT` into the nine tables in any crate's non-test source names
/// `org_id` (`org_classification.rs` runs the general guard; this pins
/// these tables).
#[test]
fn every_insert_into_the_agent_tables_names_its_organization() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let mut files = Vec::new();
    let mut stack = vec![crates];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if p.is_dir() {
                if !["tests", "target", "benches"].contains(&name.as_str()) {
                    stack.push(p);
                }
            } else if name.ends_with(".rs") {
                files.push(p);
            }
        }
    }
    let mut seen = 0;
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        // Unit tests at the end of a file build their own schemas.
        let text = text.split("#[cfg(test)]").next().unwrap_or("");
        for table in TABLES {
            let needle = format!("INSERT INTO {table} (");
            let mut from = 0;
            while let Some(at) = text[from..].find(&needle) {
                let start = from + at;
                let cols = &text[start + needle.len()..];
                let cols = &cols[..cols.find(')').unwrap_or(cols.len())];
                assert!(cols.contains("org_id"), "{}: {table} insert without org_id: {cols}", f.display());
                seen += 1;
                from = start + needle.len();
            }
        }
    }
    assert!(seen >= 10, "found only {seen} inserts");
}

// --- names (gate 1, slice I1) ---------------------------------------------------------------------

/// Labels stored before gate 1 under the old, wider agent-label shape (`.`,
/// `:`, `@`, a leading digit, up to 128 characters), as SQL is the only way
/// to make one now. They are not §3 names and still resolve
/// (`docs/identity-migration.md`, open question 1).
const LEGACY_LABELS: [&str; 3] = ["agent.v1", "1builder", "builder@host:7"];

fn refusal(r: Result<Value, UaError>) -> String {
    match r {
        Err(e) => format!("{} {:?} {e}", e.code(), e.reason_code()),
        Ok(v) => panic!("accepted: {v}"),
    }
}

#[tokio::test]
async fn a_new_label_outside_the_charset_is_refused_the_same_way_on_every_creation_path() {
    let h = H::new();
    let before = h.snapshot();
    for new in ["agent.v2", "2builder", "builder@host", &"a".repeat(65)] {
        let local = Caller { kind: ActorKind::System, ..agent("local-cli", DEFAULT_ORG) };
        let paths = [
            (agent(new, DEFAULT_ORG), "agent_heartbeat", json!({})),
            (local.clone(), "agent_heartbeat", json!({ "agent": new })),
            (agent(new, DEFAULT_ORG), "session_start", json!({ "kind": "interactive" })),
            (local, "session_start", json!({ "kind": "interactive", "agent": new })),
            (agent(new, DEFAULT_ORG), "profile_activate", json!({ "profile": "research" })),
            (agent(new, DEFAULT_ORG), "node_register", json!({ "node": "node-new", "facts": facts(A_ROOT) })),
            (operator(), "agent_token_issue", json!({ "agent_label": new, "value": "v".repeat(40) })),
            (
                operator(),
                "coordination_manage",
                json!({ "action": "agent_pause", "params": { "agent": new, "reason": "hold" } }),
            ),
        ];
        let mut answers = Vec::new();
        for (who, tool, args) in paths {
            let got = refusal(h.call(&who, tool, args.clone()).await);
            assert!(got.starts_with("invalid_argument Some(\"invalid_label\")"), "{tool}({args}): {got}");
            answers.push((tool, args, got));
        }
        let first = answers[0].2.clone();
        for (tool, args, got) in &answers {
            assert_eq!(got, &first, "{tool}({args}): one refusal on every creation path");
        }
    }
    assert_eq!(h.snapshot(), before, "nothing written");
    // In another organization the refusal is the same.
    let e = refusal(h.call(&agent("agent.v2", ORG_B), "agent_heartbeat", json!({})).await);
    assert!(e.contains("invalid_label") && !e.contains(ORG_B), "{e}");
}

/// No agent takes a name the hub sends its own messages under, on any path
/// that creates or moves an agent label, in any letter case and organization,
/// even when hub configuration names it; nothing is written.
#[tokio::test]
async fn a_name_kept_for_the_hubs_own_messages_is_refused_on_every_creation_path() {
    let h = H::with(|cfg, _| cfg.oauth_identities.push("hub-configured".into()));
    seed(&h).await;
    h.ok(&agent(A_AGENT, DEFAULT_ORG), "node_register", json!({ "node": A_NODE, "facts": facts(A_ROOT) }))
        .await;
    let before = h.snapshot();
    for new in ["hub-node", "HUB-anything", "hub-", "pr-watch", "System", "hub-configured"] {
        let local = Caller { kind: ActorKind::System, ..agent("local-cli", DEFAULT_ORG) };
        let mut paths = vec![
            (agent(new, DEFAULT_ORG), "agent_heartbeat", json!({})),
            (agent(new, ORG_B), "agent_heartbeat", json!({})),
            (local.clone(), "agent_heartbeat", json!({ "agent": new })),
            (agent(new, DEFAULT_ORG), "session_start", json!({ "kind": "interactive" })),
            (local, "session_start", json!({ "kind": "interactive", "agent": new })),
            (agent(new, DEFAULT_ORG), "profile_activate", json!({ "profile": "research" })),
            (agent(new, DEFAULT_ORG), "node_register", json!({ "node": "node-new", "facts": facts(A_ROOT) })),
            (operator(), "agent_token_issue", json!({ "agent_label": new, "value": "v".repeat(40) })),
            (
                operator(),
                "coordination_manage",
                json!({ "action": "node_reassign", "params": { "node": A_NODE, "to_agent": new, "reason": "x" } }),
            ),
            (
                agent(new, DEFAULT_ORG),
                "message_send",
                json!({ "act": "inform", "to_agent": A_AGENT, "body": "x" }),
            ),
        ];
        // A configured label is refused for a rename by its own older rule,
        // and may still be paused: that stops it and opens nothing.
        if new != "hub-configured" {
            paths.push((
                operator(),
                "coordination_manage",
                json!({ "action": "agent_rename", "params": { "agent": A_AGENT, "new_label": new } }),
            ));
            paths.push((
                operator(),
                "coordination_manage",
                json!({ "action": "agent_pause", "params": { "agent": new, "reason": "hold" } }),
            ));
        }
        for (who, tool, args) in paths {
            let got = refusal(h.call(&who, tool, args.clone()).await);
            assert!(got.starts_with("denied Some(\"reserved_sender\")"), "{tool}({args}): {got}");
        }
    }
    assert_eq!(h.snapshot(), before, "nothing written");

    // Pausing and resuming the configured name does not open it.
    for action in ["agent_pause", "agent_resume"] {
        h.manage(&operator(), action, json!({ "agent": "hub-configured", "reason": "hold" })).await.unwrap();
    }
    let e = refusal(h.call(&agent("hub-configured", DEFAULT_ORG), "agent_heartbeat", json!({})).await);
    assert!(e.contains("reserved_sender"), "{e}");
    // Names that only resemble one are free.
    for free in ["hubble-1", "my-hub-node", "systems", "pr-watcher"] {
        h.ok(&agent(free, DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    }
    // A person may be called so: no agent row or token carries the name.
    h.ok(&human("hub-owner", DEFAULT_ORG), "profile_activate", json!({ "profile": "research" })).await;
}

/// An agent registered, or given a token, under such a name before the rule
/// keeps working, and can be renamed away; the name is then closed.
#[tokio::test]
async fn an_agent_already_holding_a_hub_sender_name_keeps_working_until_renamed() {
    let h = H::new();
    h.ok(&agent(A_LEAD, DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    h.sql(
        "INSERT INTO agents (org_id, label, created_at, updated_at, agent_id) \
             VALUES ('default', 'hub-old', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', 'agt_hub_old');
         INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) \
             VALUES ('default', 'hub-token', 'hub-token-hash', 't0');",
    )
    .unwrap();
    for held in ["hub-old", "hub-token"] {
        let me = agent(held, DEFAULT_ORG);
        h.ok(&me, "agent_heartbeat", json!({})).await;
        h.session(&me, json!({ "kind": "interactive" })).await;
        h.ok(&me, "message_send", json!({ "act": "inform", "to_agent": A_LEAD, "body": "hello" })).await;
    }
    // It is this organization's holding only.
    let e = refusal(h.call(&agent("hub-old", ORG_B), "agent_heartbeat", json!({})).await);
    assert!(e.contains("reserved_sender"), "{e}");
    // The rename closes the name although the agent keeps an active token that
    // recorded it: that token now speaks as `old-agent`.
    h.sql(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, agent_id) \
             VALUES ('default', 'hub-old', 'hub-old-hash', 't0', 'agt_hub_old');",
    )
    .unwrap();
    h.manage(&operator(), "agent_rename", json!({ "agent": "hub-old", "new_label": "old-agent" }))
        .await
        .unwrap();
    assert_eq!(
        h.count("SELECT COUNT(*) FROM agent_tokens WHERE agent_label = 'hub-old' AND status = 'active'"),
        1
    );
    let before = h.snapshot();
    for (who, tool, args) in [
        (agent("hub-old", DEFAULT_ORG), "agent_heartbeat", json!({})),
        (operator(), "agent_token_issue", json!({ "agent_label": "hub-old", "value": "w".repeat(40) })),
        (
            agent("hub-old", DEFAULT_ORG),
            "message_send",
            json!({ "act": "inform", "to_agent": A_LEAD, "body": "x" }),
        ),
    ] {
        let e = refusal(h.call(&who, tool, args).await);
        assert!(e.contains("reserved_sender"), "{tool}: {e}");
    }
    assert_eq!(h.snapshot(), before, "nothing written");
}

#[tokio::test]
async fn a_legacy_label_stored_before_gate_1_still_resolves() {
    let h = H::new();
    let lead = agent(A_LEAD, DEFAULT_ORG);
    h.ok(&lead, "agent_heartbeat", json!({})).await;
    for legacy in LEGACY_LABELS {
        h.sql(&format!(
            "INSERT INTO agents (org_id, label, created_at, updated_at) VALUES ('default', '{legacy}', 't0', 't0');"
        ))
        .unwrap();
        let me = agent(legacy, DEFAULT_ORG);
        h.ok(&me, "agent_heartbeat", json!({})).await;
        h.session(&me, json!({ "kind": "interactive" })).await;
        h.ok(&me, "profile_activate", json!({ "profile": "research" })).await;
        h.ok(
            &operator(),
            "agent_token_issue",
            json!({ "agent_label": legacy, "value": format!("{legacy}-v").repeat(8) }),
        )
        .await;
        let state = h.manage(&operator(), "agent_state", json!({ "agent": legacy })).await.unwrap();
        assert_eq!(state["agent"], legacy, "{state}");
        h.ok(&lead, "message_send", json!({ "act": "inform", "to_agent": legacy, "body": "hello" })).await;
        h.ok(&lead, "delegate", json!({ "to_agent": legacy, "task_spec": SPEC })).await;
        h.manage(&operator(), "agent_pause", json!({ "agent": legacy, "reason": "hold" })).await.unwrap();
        assert_eq!(h.count(&format!("SELECT COUNT(*) FROM agents WHERE label = '{legacy}'")), 1);
    }
    // A label a token holds (issued before its agent connected) is stored
    // too: its first heartbeat registers it under the stored shape.
    h.sql("INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES ('default', 'tok.agent', 'tok-hash', 't0');")
        .unwrap();
    h.ok(&agent("tok.agent", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    // A label held only by a revoked token or an active token past its
    // `expires_at` is free, so registering it again is a new name; an
    // unexpired active token still holds its label (docs/organization.md §3).
    h.sql(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, status) \
             VALUES ('default', 'gone.agent', 'gone-hash', 't0', 'revoked');
         INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, expires_at) \
             VALUES ('default', 'stale.agent', 'stale-hash', 't0', '2000-01-01T00:00:00+00:00');
         INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, expires_at) \
             VALUES ('default', 'live.agent', 'live-hash', 't0', '2099-01-01T00:00:00+00:00');",
    )
    .unwrap();
    let e = refusal(h.call(&agent("gone.agent", DEFAULT_ORG), "agent_heartbeat", json!({})).await);
    assert!(e.contains("invalid_label"), "{e}");
    let e = refusal(h.call(&agent("stale.agent", DEFAULT_ORG), "agent_heartbeat", json!({})).await);
    assert!(e.contains("invalid_label"), "{e}");
    h.ok(&agent("live.agent", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    // A label hub configuration names is stored hub configuration, not a new name.
    let h = H::with(|cfg, _| {
        cfg.agent_scopes.insert("deploy.bot".into(), "prod".into());
    });
    h.ok(&agent("deploy.bot", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
}

/// An active managed token whose `expires_at` is in the past is not usable to
/// authenticate, and the label registers and gets a token elsewhere.
#[tokio::test]
async fn expired_active_token_releases_its_label_and_is_not_usable() {
    use ua_tools::families::agents::Reserved;
    use ua_tools::families::tokens::{digest, resolve_managed_token};
    let h = H::new();
    let expired_a = "expired-token-a-not-real-0123456789abcdef";
    let expired_b = "expired-token-b-not-real-0123456789abcdef";
    let fresh_a = "fresh-token-a-not-real-0123456789abcdef";
    let fresh_b = "fresh-token-b-not-real-0123456789abcdef";
    h.sql(&format!(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, expires_at, status) VALUES
             ('{ORG_B}', 'ephemeral-bot', '{}', 't0', '2000-01-01T00:00:00+00:00', 'active'),
             ('{ORG_B}', 'reissued-bot', '{}', 't0', '2000-01-01T00:00:00+00:00', 'active');",
        digest(expired_a),
        digest(expired_b),
    ))
    .unwrap();

    let resolve = |v: &str| {
        let v = v.to_string();
        let reserved = Reserved::of(h.hub.cfg());
        h.hub.db().read(move |c| resolve_managed_token(c, &reserved, &v)).unwrap()
    };

    // Expired tokens are unusable.
    assert_eq!(resolve(expired_a), None);
    assert_eq!(resolve(expired_b), None);

    // The default organization can re-register the label and issue a new token.
    h.ok(&agent("ephemeral-bot", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    h.ok(
        &operator(),
        "agent_token_issue",
        json!({ "agent_label": "ephemeral-bot", "value": fresh_a, "ttl_days": 7 }),
    )
    .await;
    let subject = resolve(fresh_a).expect("newly issued token resolves in default org");
    assert_eq!(subject.org_id, DEFAULT_ORG);
    assert_eq!(subject.label, "ephemeral-bot");

    // Issuing a token directly (without an agents row yet) also succeeds, and
    // the new token resolves even while the expired ORG_B row still exists.
    h.ok(
        &operator(),
        "agent_token_issue",
        json!({ "agent_label": "reissued-bot", "value": fresh_b, "ttl_days": 7 }),
    )
    .await;
    let subject = resolve(fresh_b).expect("new token resolves despite older expired row");
    assert_eq!(subject.org_id, DEFAULT_ORG);
    assert_eq!(subject.label, "reissued-bot");
    assert_eq!(resolve(expired_a), None, "expired token remains unusable");
    assert_eq!(resolve(expired_b), None, "expired token remains unusable");
}

/// An active managed token whose `expires_at` is in the future (or `NULL`)
/// resolves in its own organization, before and after another organization
/// takes the same label.
#[tokio::test]
async fn an_unexpired_token_keeps_its_organization_when_another_takes_its_label() {
    use ua_tools::families::agents::Reserved;
    use ua_tools::families::tokens::{digest, resolve_managed_token};
    let h = H::new();
    let future_val = "future-token-value-not-real-0123456789abc";
    let timeless_val = "timeless-token-value-not-real-0123456789a";
    h.sql(&format!(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, expires_at, status) VALUES
             ('{ORG_B}', 'future-bot', '{}', 't0', '2099-01-01T00:00:00+00:00', 'active'),
             ('{ORG_B}', 'timeless-bot', '{}', 't0', NULL, 'active');",
        digest(future_val),
        digest(timeless_val),
    ))
    .unwrap();

    let resolve = |v: &str| {
        let v = v.to_string();
        let reserved = Reserved::of(h.hub.cfg());
        h.hub.db().read(move |c| resolve_managed_token(c, &reserved, &v)).unwrap()
    };

    for (label, val) in [("future-bot", future_val), ("timeless-bot", timeless_val)] {
        let subject = resolve(val).expect("unexpired active token resolves");
        assert_eq!(subject.org_id, ORG_B, "{label}");
        assert_eq!(subject.label, label);

        let caller = agent(label, DEFAULT_ORG);
        h.ok(&caller, "agent_heartbeat", json!({})).await;
        h.ok(&caller, "session_start", json!({ "kind": "interactive" })).await;
        let own = format!("default-{label}-token-not-real-0123456789abcdef");
        h.ok(&operator(), "agent_token_issue", json!({ "agent_label": label, "value": own })).await;
        assert_eq!(resolve(&own).expect("the default organization's token").org_id, DEFAULT_ORG, "{label}");
        let subject = resolve(val).expect("B's token still resolves");
        assert_eq!((subject.org_id.as_str(), subject.agent_id), (ORG_B, None), "{label}");
    }
}

#[tokio::test]
async fn names_keep_their_letter_case_and_resolve_without_regard_to_it() {
    let h = H::new();
    // A new name in mixed case is a §3 name and is stored as written.
    h.ok(&agent("Kite-Agent", DEFAULT_ORG), "agent_heartbeat", json!({})).await;
    assert_eq!(h.text("SELECT label FROM agents WHERE label = 'kite-agent' COLLATE NOCASE"), "Kite-Agent");
    // A legacy label resolves in any letter case, and a case variant of it
    // is the stored name, not a new one: the namespace is case-insensitive.
    h.sql("INSERT INTO agents (org_id, label, created_at, updated_at) VALUES ('default', 'agent.v1', 't0', 't0');")
        .unwrap();
    let state = h.manage(&operator(), "agent_state", json!({ "agent": "AGENT.V1" })).await.unwrap();
    assert_eq!(state["state"], "active", "{state}");
    h.ok(&operator(), "agent_token_issue", json!({ "agent_label": "Agent.V1", "value": "w".repeat(40) }))
        .await;
    // Non-ASCII is refused, never folded, even where the old rule was wider.
    for bad in ["bücher", "\u{0430}gent"] {
        let e = refusal(h.call(&agent(bad, DEFAULT_ORG), "agent_heartbeat", json!({})).await);
        assert!(e.contains("invalid_label"), "{bad}: {e}");
    }
}

// --- reference ids (slice I5a, `identity.v1.tools.credentials`) ----------------------------------

/// Every reference column of `identity.v1.tools.credentials`: `(table, id)`.
const REF_IDS: [(&str, &str); 12] = [
    ("agent_tokens", "agent_id"),
    ("agent_sessions", "agent_id"),
    ("session_credentials", "agent_id"),
    ("session_credentials", "node_id"),
    ("session_handoff_notes", "agent_id"),
    ("session_wake", "node_id"),
    ("session_wake_offers", "node_id"),
    ("agent_lifecycle", "agent_id"),
    ("session_profiles", "principal_id"),
    ("oauth_grants", "subject_id"),
    ("oauth_codes", "subject_id"),
    ("oauth_tokens", "subject_id"),
];

/// An id no principal holds, in the id shape.
const NOBODY_ID: &str = "0190a5b2-0000-7000-8000-0000000000ff";

impl H {
    /// The single value `sql` selects, `NULL` as `None`.
    fn opt(&self, sql: &str) -> Option<String> {
        let sql = sql.to_string();
        self.hub
            .db()
            .read(move |c| {
                use rusqlite::OptionalExtension;
                Ok(c.query_row(&sql, [], |r| r.get::<_, Option<String>>(0)).optional()?.flatten())
            })
            .unwrap()
    }

    fn agent_id(&self, label: &str) -> String {
        self.opt(&format!("SELECT agent_id FROM agents WHERE label = '{label}'"))
            .expect("a new agent has an id")
    }

    fn node_id(&self, node: &str) -> String {
        self.opt(&format!("SELECT node_id FROM nodes WHERE node = '{node}'")).expect("a new node has an id")
    }
}

#[test]
fn the_credential_ids_upgrade_the_legacy_store_and_leave_its_rows_null() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ua.db");
    // Through I5d: the backfill (I6) that fills these rows is checked in
    // `identity_principals.rs`.
    let all = fx::parts_before_i6(ua_tools::schema_parts());
    let built = fx::build(&path, &fx::parts_before_i4(all.clone())).unwrap();
    for (table, _) in REF_IDS {
        assert!(built.filled.contains(&table), "the legacy fixture fills {table}");
    }
    // Resolve the fixture's case-variant pairs, then apply I4: the store
    // this part upgrades. Its principals then hold ids (as an I4 build's new
    // rows do), so a `NULL` below is the absence of a backfill, not of an id.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute("DELETE FROM agents WHERE label = ?1", [fx::AGENT_B]).unwrap();
        conn.execute("DELETE FROM nodes WHERE node = ?1", [fx::NODE_B]).unwrap();
    }
    drop(ua_store::Db::open(&path, &fx::parts_before_i5a(all.clone())).unwrap());
    let (agent_id, node_id) =
        ("0190a5b2-0000-7000-8000-00000000a001", "0190a5b2-0000-7000-8000-00000000a002");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute("UPDATE agents SET agent_id = ?2 WHERE label = ?1", [fx::AGENT, agent_id]).unwrap();
        conn.execute("UPDATE nodes SET node_id = ?2 WHERE node = ?1", [fx::NODE, node_id]).unwrap();
    }

    let before = ua_store::identity::census_at(&path).unwrap();
    drop(ua_store::Db::open(&path, &all).unwrap());
    let after = ua_store::identity::census_at(&path).unwrap();
    for (table, census) in &before {
        match table.as_str() {
            "schema_parts" | "schema_procedures" | "event_log" => {}
            // The grant table gains its organization (and I5c's retired Zulip cursors
            // and vault ledger theirs): every row is the default's, and no
            // row moves.
            "oauth_grants" | "zulip_fetch_cursors" | "vault_ingest_ledger" => {
                assert_eq!(after[table].rows, census.rows);
                assert_eq!(after[table].orgs, Some(1), "{:?}", after[table]);
            }
            _ => assert_eq!(after.get(table), Some(census), "{table} unchanged"),
        }
    }

    let conn = rusqlite::Connection::open(&path).unwrap();
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    let has = |kind: &str, name: &str| -> bool {
        count(&format!("SELECT COUNT(*) FROM sqlite_master WHERE type = '{kind}' AND name = '{name}'")) == 1
    };
    for (table, id) in REF_IDS {
        assert_eq!(
            count(&format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = '{id}'")),
            1
        );
        assert!(count(&format!("SELECT COUNT(*) FROM {table}")) > 0, "{table} has legacy rows");
        assert_eq!(
            count(&format!("SELECT COUNT(*) FROM {table} WHERE {id} IS NOT NULL")),
            0,
            "{table}.{id}: no backfill (I6)"
        );
        for suffix in ["fill", "follow", "org_parent", "org_parent_update"] {
            assert!(has("trigger", &format!("{table}_{id}_{suffix}")), "{table}_{id}_{suffix}");
        }
    }
    assert_eq!(count("SELECT COUNT(*) FROM session_profiles WHERE principal_kind IS NOT NULL"), 0);
    assert_eq!(count("SELECT COUNT(*) FROM oauth_grants WHERE org_id IS NOT 'default'"), 0);
    assert!(has("trigger", "oauth_grants_org_exists") && has("trigger", "oauth_grants_org_immutable"));

    // A row written after the upgrade names the id its label resolves to.
    conn.execute(
        "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at) VALUES ('default', ?1, 'h-new', 't1')",
        [fx::AGENT.to_uppercase()],
    )
    .unwrap();
    let got: Option<String> = conn
        .query_row("SELECT agent_id FROM agent_tokens WHERE token_hash = 'h-new'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(got.as_deref(), Some(agent_id), "resolved case-insensitively");
    drop(conn);
    // Re-open: idempotent.
    drop(ua_store::Db::open(&path, &all).unwrap());
}

#[tokio::test]
async fn new_token_session_credential_wake_and_lifecycle_rows_carry_their_principals_ids() {
    let h = H::new();
    let a = agent(A_AGENT, DEFAULT_ORG);
    let (b_device, b_lead) = (agent(B_DEVICE, ORG_B), agent(B_PEER, ORG_B));
    h.ok(&a, "agent_heartbeat", json!({})).await;
    h.ok(&b_device, "agent_heartbeat", json!({})).await;
    h.ok(&b_device, "node_register", json!({ "node": B_NODE, "facts": facts(B_ROOT) })).await;
    let (a_id, b_id, node_id) = (h.agent_id(A_AGENT), h.agent_id(B_DEVICE), h.node_id(B_NODE));

    // A managed token, issued in the default organization.
    h.ok(&operator(), "agent_token_issue", json!({ "agent_label": A_AGENT, "value": "v".repeat(40) })).await;
    assert_eq!(
        h.opt(&format!("SELECT agent_id FROM agent_tokens WHERE agent_label = '{A_AGENT}'")),
        Some(a_id.clone())
    );

    // Sessions in both organizations.
    let a_sid = h.session(&a, json!({ "kind": "interactive" })).await;
    let b_sid = h
        .session(&b_device, json!({ "kind": "interactive", "external_session_id": B_EXT, "host": B_NODE }))
        .await;
    for (sid, id) in [(&a_sid, &a_id), (&b_sid, &b_id)] {
        assert_eq!(
            h.opt(&format!("SELECT agent_id FROM agent_sessions WHERE id = '{sid}'")).as_ref(),
            Some(id)
        );
    }

    // A profile binding names the agent by kind and id.
    h.ok(&b_device, "profile_activate", json!({ "profile": "developer" })).await;
    assert_eq!(
        h.opt(&format!(
            "SELECT principal_kind || ':' || principal_id FROM session_profiles WHERE identity = '{B_DEVICE}'"
        )),
        Some(format!("agent:{b_id}"))
    );

    // A handoff note and a lifecycle row.
    let note = h
        .manage(
            &b_device,
            "session_handoff_propose",
            json!({ "session_id": b_sid, "done": ["d"], "next_steps": ["n"] }),
        )
        .await
        .unwrap();
    let note_id = note["id"].as_i64().unwrap();
    assert_eq!(
        h.opt(&format!("SELECT agent_id FROM session_handoff_notes WHERE id = {note_id}")),
        Some(b_id.clone())
    );
    h.manage(&b_device, "agent_pause", json!({ "agent": B_DEVICE, "reason": "r" })).await.unwrap();
    assert_eq!(
        h.opt(&format!("SELECT agent_id FROM agent_lifecycle WHERE agent = '{B_DEVICE}'")),
        Some(b_id.clone())
    );
    h.manage(&b_device, "agent_resume", json!({ "agent": B_DEVICE })).await.unwrap();

    // A node session credential names its agent and its node.
    let item = h
        .gated(
            &b_lead,
            "node_dispatch",
            json!({ "node": B_NODE, "backend": "acp:claude", "prompt": "p", "cwd": format!("{B_ROOT}/repo") }),
        )
        .await["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    h.ok(&b_device, "node_claim", json!({ "node": B_NODE })).await;
    let minted = h
        .ok(&b_device, "node_session_credential", json!({ "node": B_NODE, "item_id": item, "attempt": 1 }))
        .await;
    let cid = minted["credential_id"].as_str().unwrap();
    assert_eq!(
        h.opt(&format!(
            "SELECT agent_id || ' ' || node_id FROM session_credentials WHERE credential_id = '{cid}'"
        )),
        Some(format!("{b_id} {node_id}"))
    );

    // A wake row and its offer name the node.
    h.manage(&b_device, "session_wake_opt_in", json!({ "session_id": b_sid, "node": B_NODE })).await.unwrap();
    h.manage(&unreachable_b_human("b-human-not-real"), "session_wake_grant", json!({ "session_id": b_sid }))
        .await
        .unwrap();
    assert_eq!(
        h.opt(&format!("SELECT node_id FROM session_wake WHERE session_id = '{b_sid}'")),
        Some(node_id.clone())
    );
    h.ok(&b_lead, "message_send", json!({ "act": "request", "to_agent": B_DEVICE, "body": "wake" })).await;
    h.sql("UPDATE message_index SET created_at = '2026-01-01T00:00:00+00:00' WHERE org_id = 'org-b';")
        .unwrap();
    let polled = h.ok(&b_device, "node_wake", json!({ "node": B_NODE, "offer_version": 3 })).await;
    assert_eq!(polled["wakes"].as_array().unwrap().len(), 1, "{polled}");
    assert_eq!(h.opt("SELECT node_id FROM session_wake_offers"), Some(node_id));

    // No default-organization row names organization B's ids.
    for (table, id) in REF_IDS {
        let n = h.count(&format!(
            "SELECT COUNT(*) FROM {table} WHERE {id} IN ('{b_id}', '{}') \
             AND {}",
            h.node_id(B_NODE),
            if table.starts_with("oauth_") && table != "oauth_grants" { "1" } else { "org_id = 'default'" }
        ));
        assert_eq!(n, 0, "{table}.{id}");
    }
}

/// The two-organization negative: a label never resolves to another
/// organization's principal, and an id of another organization is refused
/// in the words used for an id nothing holds.
#[tokio::test]
async fn a_label_never_resolves_to_another_organizations_id() {
    let h = H::new();
    let (a, b) = (agent(A_AGENT, DEFAULT_ORG), agent(B_AGENT, ORG_B));
    h.ok(&a, "agent_heartbeat", json!({})).await;
    h.ok(&b, "agent_heartbeat", json!({})).await;
    h.ok(&agent(B_DEVICE, ORG_B), "node_register", json!({ "node": B_NODE, "facts": facts(B_ROOT) })).await;
    let (a_id, b_id, b_node) = (h.agent_id(A_AGENT), h.agent_id(B_AGENT), h.node_id(B_NODE));
    let a_sid = h.session(&a, json!({ "kind": "interactive" })).await;
    let a_sid2 = h.session(&a, json!({ "kind": "interactive" })).await;

    // Rows of the default organization that carry B's names (which only SQL
    // can write: the tools refuse the names first) resolve to nothing.
    h.sql(&format!(
        "INSERT INTO session_handoff_notes (org_id, session_id, agent, done, next_steps, created_at, updated_at)
             VALUES ('default', '{a_sid}', '{B_AGENT}', '[]', '[]', 't0', 't0');
         INSERT INTO session_handoff_notes (org_id, session_id, agent, done, next_steps, created_at, updated_at)
             VALUES ('default', '{a_sid2}', '{}', '[]', '[]', 't0', 't0');
         INSERT INTO oauth_grants (org_id, family_id, client_id, subject, approved_by, grant_type, scope, resource,
                                   created_at)
             VALUES ('default', 'fam-a', 'client-1', '{B_AGENT}', 'operator', 'authorization_code', 'mcp', 'r', 't0');
         INSERT INTO oauth_codes (code_hash, family_id, client_id, redirect_uri, code_challenge, scope, resource,
                                  subject, created_at, expires_at)
             VALUES ('code-a', 'fam-a', 'client-1', 'https://client.example.com/cb', 'c', 'mcp', 'r', '{B_AGENT}',
                     't0', 't9');",
        B_AGENT.to_uppercase()
    ))
    .unwrap();
    assert_eq!(h.count("SELECT COUNT(*) FROM session_handoff_notes WHERE agent_id IS NOT NULL"), 0);
    assert_eq!(h.opt("SELECT subject_id FROM oauth_grants WHERE family_id = 'fam-a'"), None);
    assert_eq!(h.opt("SELECT subject_id FROM oauth_codes WHERE code_hash = 'code-a'"), None);
    // The same names in B's own rows resolve to B's ids.
    h.sql(&format!(
        "INSERT INTO oauth_grants (org_id, family_id, client_id, subject, approved_by, grant_type, scope, resource,
                                   created_at)
             VALUES ('{ORG_B}', 'fam-b', 'client-1', '{B_AGENT}', 'operator', 'authorization_code', 'mcp', 'r', 't0');
         INSERT INTO oauth_codes (code_hash, family_id, client_id, redirect_uri, code_challenge, scope, resource,
                                  subject, created_at, expires_at)
             VALUES ('code-b', 'fam-b', 'client-1', 'https://client.example.com/cb', 'c', 'mcp', 'r', '{B_AGENT}',
                     't0', 't9');"
    ))
    .unwrap();
    assert_eq!(h.opt("SELECT subject_id FROM oauth_grants WHERE family_id = 'fam-b'"), Some(b_id.clone()));
    assert_eq!(h.opt("SELECT subject_id FROM oauth_codes WHERE code_hash = 'code-b'"), Some(b_id.clone()));

    // An explicit id of B in a default row is refused exactly as an id
    // nothing holds; the refusal names neither B nor the label.
    let refused = |sql: &str| -> (String, String) {
        let theirs = h.sql(&sql.replace("{ID}", &b_id).replace("{NODE}", &b_node)).unwrap_err();
        let nobody = h.sql(&sql.replace("{ID}", NOBODY_ID).replace("{NODE}", NOBODY_ID)).unwrap_err();
        (theirs, nobody)
    };
    for sql in [
        format!(
            "INSERT INTO agent_tokens (org_id, agent_label, token_hash, issued_at, agent_id) \
             VALUES ('default', '{A_AGENT}', 'h-1', 't0', '{{ID}}')"
        ),
        format!("UPDATE agent_sessions SET agent_id = '{{ID}}' WHERE id = '{a_sid}'"),
        format!(
            "INSERT INTO session_profiles (org_id, identity, session_key, profile, updated_at, principal_kind, \
             principal_id) VALUES ('default', '{A_AGENT}', 'k-1', 'developer', 't0', 'agent', '{{ID}}')"
        ),
        format!(
            "INSERT INTO session_wake (org_id, session_id, updated_at, node_id) VALUES ('default', '{a_sid}', 't0', \
             '{{NODE}}')"
        ),
        "UPDATE oauth_grants SET subject_id = '{ID}' WHERE family_id = 'fam-a'".to_string(),
        "UPDATE oauth_codes SET subject_id = '{ID}' WHERE code_hash = 'code-a'".to_string(),
    ] {
        let (theirs, nobody) = refused(&sql);
        assert_eq!(theirs, nobody, "{sql}");
        assert!(theirs.contains("names in this organization"), "{theirs}");
        assert!(!theirs.contains(ORG_B) && !theirs.contains(B_AGENT) && !theirs.contains(&b_id), "{theirs}");
    }
    // A's own id is accepted where B's was refused.
    h.sql(&format!("UPDATE agent_sessions SET agent_id = '{a_id}' WHERE id = '{a_sid}'")).unwrap();
}

/// `oauth_grants` carries its organization with the generated tenant
/// triggers: an unknown organization and a move are refused, and the
/// grant's organization is the one its subject id must belong to.
#[test]
fn the_grant_organization_triggers_refuse_a_cross_organization_write() {
    let h = H::new();
    let grant = |org: &str, family: &str| {
        format!(
            "INSERT INTO oauth_grants (org_id, family_id, client_id, subject, approved_by, grant_type, scope, \
             resource, created_at) VALUES ('{org}', '{family}', 'c-1', 'svc-1', 'operator', 'client_credentials', \
             'mcp', 'r', 't0');"
        )
    };
    let e = h.sql(&grant(UNKNOWN, "fam-x")).unwrap_err();
    assert!(e.contains("unknown organization"), "{e}");
    h.sql(&grant(DEFAULT_ORG, "fam-1")).unwrap();
    let e =
        h.sql(&format!("UPDATE oauth_grants SET org_id = '{ORG_B}' WHERE family_id = 'fam-1'")).unwrap_err();
    assert!(e.contains("org_id cannot change"), "{e}");
    assert_eq!(h.count(&format!("SELECT COUNT(*) FROM oauth_grants WHERE org_id = '{ORG_B}'")), 0);
    // A grant left out of the organization column is the default's.
    h.sql(
        "INSERT INTO oauth_grants (family_id, client_id, subject, approved_by, grant_type, scope, resource, \
         created_at) VALUES ('fam-2', 'c-1', 'svc-1', 'operator', 'client_credentials', 'mcp', 'r', 't0');",
    )
    .unwrap();
    assert_eq!(h.text("SELECT org_id FROM oauth_grants WHERE family_id = 'fam-2'"), DEFAULT_ORG);
}
