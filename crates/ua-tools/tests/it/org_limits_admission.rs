//! Per-organization admission through the registry
//! (`docs/organization-limits.md`): off changes nothing, a refusal writes
//! nothing, controls always answer, and a slot is held exactly as long as
//! the work it was taken for.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rusqlite::types::ValueRef;
use serde_json::{Map, Value, json};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_store::hold::Hold;
use ua_tools::approvals::with_verified_session_anchor;
use ua_tools::org_limits::{Clock, ORGANIZATION_LIMITED, ORGANIZATION_LIMITS_UNAVAILABLE, Permit, Work};
use ua_tools::{Hub, Registry, Spend, builtin_registry};

const LIMITED: Option<&str> = Some(ORGANIZATION_LIMITED);
const UNAVAILABLE: Option<&str> = Some(ORGANIZATION_LIMITS_UNAVAILABLE);

const GATED_DELETE: &str =
    "rules:\n  - {name: approve_delete, type: tool, tool: task_delete, action: require_approval}\n";

/// Time moves only when a test says so.
#[derive(Default)]
struct FakeClock(AtomicU64);

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

/// One request and one write accrue each second.
fn limits(in_flight: u32, writes_in_flight: u32) -> String {
    format!(
        "enabled: true\nceiling: {{requests_per_second: 1, request_burst: 50, writes_per_second: 1, \
         write_burst: 50, in_flight: {in_flight}, writes_in_flight: {writes_in_flight}}}\n"
    )
}

struct Harness {
    dir: tempfile::TempDir,
    limits: PathBuf,
    clock: Arc<FakeClock>,
    hub: Hub,
    reg: Registry,
}

/// `text` is the limits file. No token has accrued yet:
/// [`Harness::advance`] first.
fn setup_with(text: Option<&str>, tweak: impl FnOnce(&Path, &mut Config)) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let limits = dir.path().join("limits.yaml");
    let mut cfg = Config::for_home(dir.path());
    cfg.enforce_auth = true;
    cfg.human_identities = vec!["operator".into()];
    cfg.organization_limits_file = Some(limits.clone());
    tweak(dir.path(), &mut cfg);
    if let Some(text) = text {
        std::fs::write(&limits, text).unwrap();
    }
    let hub = Hub::in_memory(cfg).unwrap();
    let clock = Arc::new(FakeClock::default());
    hub.set_org_limits_clock(clock.clone());
    // Load the file now, so budgets accrue from second 0.
    hub.org_limits_fault();
    Harness { dir, limits, clock, hub, reg: builtin_registry() }
}

fn setup(text: &str) -> Harness {
    setup_with(Some(text), |_, _| {})
}

fn use_policy(dir: &Path, cfg: &mut Config, yaml: &str) {
    let path = dir.join("policy.yaml");
    std::fs::write(&path, yaml).unwrap();
    cfg.policy_file = Some(path);
}

fn caller(label: &str, kind: ActorKind, profile: Profile, org: &str) -> Caller {
    Caller {
        label: label.into(),
        kind,
        profile,
        enforce_profile: true,
        session_key: None,
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    }
}

fn dev_in(org: &str) -> Caller {
    caller("builder-1", ActorKind::Agent, Profile::Developer, org)
}

fn dev() -> Caller {
    dev_in(DEFAULT_ORG)
}

fn human() -> Caller {
    caller("operator", ActorKind::Human, Profile::Operator, DEFAULT_ORG)
}

/// The same person without a session profile: the operator profile exposes
/// neither `system_doctor` nor holding a task.
fn unrestricted() -> Caller {
    Caller { enforce_profile: false, ..human() }
}

fn pending(e: &UaError) -> i64 {
    match e {
        UaError::ApprovalRequired { approval_id, .. } => *approval_id,
        other => panic!("expected an approval to be needed: {other:?}"),
    }
}

fn hold_of(permit: &Option<Arc<Permit>>) -> Hold {
    permit.clone().expect("limits are on")
}

impl Harness {
    fn advance(&self, seconds: u64) {
        self.clock.0.fetch_add(seconds, Ordering::SeqCst);
    }

    /// Replace the limits file and move its modification time forward, so it
    /// reads as changed on a filesystem with coarse timestamps.
    fn rewrite(&self, text: &str) {
        std::fs::write(&self.limits, text).unwrap();
        let f = std::fs::File::options().write(true).open(&self.limits).unwrap();
        f.set_modified(SystemTime::now() + Duration::from_secs(60)).unwrap();
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        self.call(who, tool, args.clone()).await.unwrap_or_else(|e| panic!("{tool} {args}: {e:?}"))
    }

    async fn err(&self, who: &Caller, tool: &str, args: Value) -> UaError {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => panic!("{tool} {args} ran: {v}"),
            Err(e) => e,
        }
    }

    async fn coordinate(&self, who: &Caller, action: &str, params: Value) -> Result<Value, UaError> {
        self.call(who, "coordination_manage", json!({ "action": action, "params": params })).await
    }

    /// The permit of one whole request.
    async fn try_take(&self, who: &Caller, work: Work) -> Result<Option<Arc<Permit>>, UaError> {
        self.reg.org_permit(&self.hub, who, Spend::Work { operation: "held", work }).await
    }

    /// The permit an adapter takes ahead of one call.
    async fn ahead(&self, who: &Caller, name: &str, args: Value) -> Option<Arc<Permit>> {
        self.reg.org_permit(&self.hub, who, Spend::Call { name, args: &args }).await.unwrap()
    }

    async fn take(&self, who: &Caller, work: Work) -> Option<Arc<Permit>> {
        let permit = self.try_take(who, work).await.unwrap();
        assert!(permit.is_some(), "limits are off");
        permit
    }

    /// Spend every token the organization has; how many requests it had.
    async fn drain(&self, who: &Caller) -> u32 {
        let mut spent = 0;
        loop {
            match self.try_take(who, Work::Read).await {
                Ok(permit) => assert!(permit.is_some(), "limits are off"),
                Err(e) => {
                    assert_eq!(e.reason_code(), LIMITED);
                    return spent;
                }
            }
            spent += 1;
        }
    }

    /// Calls and writes running now.
    fn running(&self, who: &Caller) -> (u32, u32) {
        let u = self.hub.org_limits_usage(who).expect("limits are on");
        (u.in_flight, u.writes_in_flight)
    }

    /// Wait until the organization has `want` calls and writes running.
    async fn settles(&self, who: &Caller, want: (u32, u32)) {
        for _ in 0..500 {
            if self.running(who) == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("running {:?}, expected {want:?}", self.running(who));
    }

    /// Every row of every table, by table.
    fn database(&self) -> Map<String, Value> {
        self.hub
            .db()
            .read(|c| {
                let names: Vec<String> = c
                    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")?
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                let mut out = Map::new();
                for name in names {
                    let rows = rows(c, &name)?;
                    out.insert(name, rows);
                }
                Ok(out)
            })
            .unwrap()
    }
}

fn rows(c: &rusqlite::Connection, table: &str) -> rusqlite::Result<Value> {
    let mut stmt = c.prepare(&format!("SELECT * FROM \"{table}\""))?;
    let columns: Vec<String> = stmt.column_names().map(ToString::to_string).collect();
    let rows = stmt.query_map([], |r| {
        let mut row = Map::new();
        for (i, name) in columns.iter().enumerate() {
            let v = match r.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => json!(n),
                ValueRef::Real(f) => json!(f),
                ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                ValueRef::Blob(b) => json!(b),
            };
            row.insert(name.clone(), v);
        }
        Ok(Value::Object(row))
    })?;
    rows.collect::<Result<Vec<_>, _>>().map(Value::Array)
}

/// Blank what differs between two runs of the same calls: times, durations,
/// random ids and the hashes over them.
fn settled(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| {
                    let varies = k.contains("duration") || k.ends_with("_ms") || k.contains("hash");
                    (k.clone(), if varies && !v.is_null() { json!("<run>") } else { settled(v) })
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(settled).collect()),
        Value::String(s) => {
            if let Ok(inner @ (Value::Object(_) | Value::Array(_))) = serde_json::from_str::<Value>(s) {
                return settled(&inner);
            }
            let b = s.as_bytes();
            let time = b.len() >= 19 && b[4] == b'-' && b[10] == b'T' && b[13] == b':';
            let ulid = b.len() == 26 && b.iter().all(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
            if time || ulid { json!("<run>") } else { v.clone() }
        }
        other => other.clone(),
    }
}

fn add_org(hub: &Hub, id: &str, status: &str) {
    let row = [id.to_string(), status.to_string(), ua_core::time::now()];
    hub.db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES (?1, ?1, ?1, ?2, '[\"developer\",\"coordinator\",\"operator\"]', ?3)",
                row,
            )?;
            Ok(())
        })
        .unwrap();
}

// ---------------------------------------------------------------------------
// Off.

/// Outputs and refusals of one mixed session, in order.
async fn session(h: &Harness) -> Vec<Value> {
    let (me, op) = (dev(), human());
    let mut out = Vec::new();
    let mut record = |r: Result<Value, UaError>| {
        out.push(r.unwrap_or_else(|e| json!({ "code": e.code(), "error": e.to_string() })));
    };
    record(h.call(&me, "task_add", json!({ "title": "first" })).await);
    record(h.call(&me, "task_list", json!({})).await);
    record(h.call(&me, "plan_manage", json!({ "action": "list" })).await);
    record(h.call(&me, "plan_manage", json!({ "action": "no_such" })).await);
    record(h.call(&me, "task_add", json!({ "titel": "typo" })).await);
    record(h.call(&me, "no_such_tool", json!({})).await);
    record(h.call(&me, "profile_status", json!({})).await);
    record(h.call(&me, "task_delete", json!({ "id": 1 })).await);
    record(h.call(&op, "approval_resolve", json!({ "id": 1, "decision": "approve" })).await);
    record(h.call(&me, "task_delete", json!({ "id": 1 })).await);
    record(h.coordinate(&op, "task_hold", json!({ "root_task_id": 1 })).await);
    out
}

#[tokio::test]
async fn limits_that_are_off_change_no_output_and_no_row() {
    let policy =
        format!("{GATED_DELETE}  - {{name: no_status, type: tool, tool: profile_status, action: deny}}\n");
    let base = setup_with(None, |dir, cfg| {
        use_policy(dir, cfg, &policy);
        cfg.organization_limits_file = None;
    });
    let want = settled(&Value::Array(session(&base).await));
    assert_eq!(want[7]["code"], "approval_required", "{want}");
    assert!(want[9].get("error").is_none(), "{want}");
    let want_rows = base.database();
    assert!(!want_rows["tool_calls"].as_array().unwrap().is_empty());

    for off in ["{}\n", "enabled: false\n", "enabled: false\nceiling: {in_flight: 0}\n"] {
        let h = setup_with(Some(off), |dir, cfg| use_policy(dir, cfg, &policy));
        assert_eq!(settled(&Value::Array(session(&h).await)), want, "{off:?}");
        for (table, rows) in &h.database() {
            if ["tool_calls", "event_log", "approvals", "tasks"].contains(&table.as_str()) {
                assert_eq!(settled(rows), settled(&want_rows[table]), "{table} with {off:?}");
            }
            let count = |v: &Value| v.as_array().map(Vec::len);
            assert_eq!(count(rows), count(&want_rows[table]), "{table} with {off:?}");
        }
        let me = dev();
        assert!(h.hub.org_limits_usage(&me).is_none());
        assert!(h.hub.org_limits_fault().is_none());
        assert!(h.ahead(&me, "task_add", json!({ "title": "x" })).await.is_none());
    }
}

// ---------------------------------------------------------------------------
// Refusals.

/// Every kind of charged write is refused for `resource`, and the database
/// is the same afterwards.
async fn refuses_without_a_trace(
    h: &Harness,
    me: &Caller,
    approved: &Value,
    unasked: &Value,
    resource: &str,
) {
    let before = h.database();
    for (tool, args) in [
        ("task_add", json!({ "title": "x" })),
        ("task_delete", json!({ "id": approved })),
        ("task_delete", json!({ "id": unasked })),
        ("plan_manage", json!({ "action": "create", "params": { "title": "x" } })),
        ("coordination_manage", json!({ "action": "no_such_action" })),
        ("memory_search", json!({ "query": "x" })),
    ] {
        let e = h.err(me, tool, args.clone()).await;
        assert_eq!(e.reason_code(), LIMITED, "{tool} {args}: {e:?}");
        let UaError::Denied { details: Some(d), .. } = &e else { panic!("{e:?}") };
        assert_eq!(d["resource"], resource, "{tool} {args}");
        assert!(d["retry_after_seconds"].as_u64().unwrap() >= 1);
        let Err(e) = h.reg.approval_request(&h.hub, me, tool, args.clone()).await else {
            panic!("an approval for {tool} {args} was prepared")
        };
        assert_eq!(e.reason_code(), LIMITED, "{tool} {args}: {e:?}");
    }
    let after = h.database();
    for (table, rows) in &before {
        assert_eq!(rows, &after[table], "{table} changed on a refusal ({resource})");
    }
}

#[tokio::test]
async fn a_refused_call_writes_nothing_and_spends_no_approval() {
    let policy = format!(
        "{GATED_DELETE}  - {{name: budget, type: rate_limit, tool: task_add, max_calls: 9, window_seconds: 60}}\n"
    );
    let h = setup_with(Some(&limits(2, 1)), |dir, cfg| use_policy(dir, cfg, &policy));
    let (me, op) = (dev(), human());
    h.advance(20);
    let approved = h.ok(&me, "task_add", json!({ "title": "approved" })).await["id"].clone();
    let unasked = h.ok(&me, "task_add", json!({ "title": "unasked" })).await["id"].clone();
    // One approval is granted and waiting to be spent.
    let id = pending(&h.err(&me, "task_delete", json!({ "id": approved })).await);
    h.ok(&op, "approval_resolve", json!({ "id": id, "decision": "approve" })).await;

    // Slots first, while there are tokens: one running write holds the write
    // slot, then one more call holds the last call slot.
    let write = h.take(&me, Work::Write).await;
    refuses_without_a_trace(&h, &me, &approved, &unasked, "writes_in_flight").await;
    let read = h.take(&me, Work::Read).await;
    refuses_without_a_trace(&h, &me, &approved, &unasked, "in_flight").await;
    assert_eq!(h.err(&me, "task_list", json!({})).await.reason_code(), LIMITED);
    drop((write, read));
    h.drain(&me).await;
    refuses_without_a_trace(&h, &me, &approved, &unasked, "requests").await;

    // The approval is still there to spend.
    h.advance(1);
    h.ok(&me, "task_delete", json!({ "id": approved })).await;
}

#[tokio::test]
async fn an_unknown_or_suspended_organization_is_refused_before_it_has_a_budget() {
    let h = setup(&limits(2, 1));
    add_org(&h.hub, "org-b", "suspended");
    // Nothing has accrued, so a call that reached the budget would be
    // refused for it, and counted.
    for (org, want) in [("org-none", "unknown_organization"), ("org-b", "organization_suspended")] {
        let who = dev_in(org);
        for tool in ["task_list", "approval_pending"] {
            assert_eq!(h.err(&who, tool, json!({})).await.reason_code(), Some(want));
        }
        assert!(h.hub.org_limits_usage(&who).unwrap().refused.is_empty(), "{org}");
    }
    let me = dev();
    assert_eq!(h.err(&me, "task_list", json!({})).await.reason_code(), LIMITED);
    assert_eq!(h.hub.org_limits_usage(&me).unwrap().refused["requests"], 1);
}

#[tokio::test]
async fn one_organization_cannot_spend_or_see_anothers_budget() {
    let h = setup(&limits(2, 1));
    add_org(&h.hub, "org-a", "active");
    add_org(&h.hub, "org-b", "active");
    let (a, b) = (dev_in("org-a"), dev_in("org-b"));
    h.advance(5);
    let _slots = (h.take(&a, Work::Write).await, h.take(&a, Work::Read).await);
    let e = h.err(&a, "task_add", json!({ "title": "x" })).await;
    assert_eq!(e.reason_code(), LIMITED);
    assert!(!format!("{e:?}").contains("org-"), "a refusal names an organization: {e:?}");
    // A second identity of the same organization shares the budget.
    let peer = Caller { label: "builder-2".into(), ..a.clone() };
    assert_eq!(h.err(&peer, "task_list", json!({})).await.reason_code(), LIMITED);

    h.ok(&b, "task_add", json!({ "title": "x" })).await;
    h.ok(&b, "task_list", json!({})).await;
    let (of_a, of_b) = (h.hub.org_limits_usage(&a).unwrap(), h.hub.org_limits_usage(&b).unwrap());
    assert_eq!((of_a.in_flight, of_a.refused["in_flight"]), (2, 2));
    assert_eq!((of_b.in_flight, of_b.refused.len()), (0, 0));
    assert_eq!(h.drain(&b).await, 3, "org-b paid for its own two calls only");
}

// ---------------------------------------------------------------------------
// Controls.

/// An agent with a principal and a live session, whose approvals of
/// `task_add` can become reusable passes.
fn seed_pass_holder(hub: &Hub) -> (Caller, String) {
    let id = ua_store::principals::mint_agent_id().as_str().to_string();
    let (agent_id, now) = (id.clone(), ua_core::time::now());
    hub.db()
        .write(move |tx| {
            tx.execute(
                "INSERT INTO agents (org_id, label, agent_id, created_at, updated_at) \
                 VALUES ('default', 'builder-1', ?1, ?2, ?2)",
                [&agent_id, &now],
            )?;
            tx.execute(
                "INSERT INTO session_credentials \
                 (org_id, credential_id, token_sha256, agent_label, node, item_id, attempt, tools_json, \
                  issued_by, issued_at, idle_expires_at, expires_at, kind) \
                 VALUES ('default', 'cred-1', 'hash-1', 'builder-1', 'node-1', 'item-1', 1, \
                         '[\"task_add\"]', 'operator', ?1, '2099-01-01T00:00:00+00:00', \
                         '2099-01-01T00:00:00+00:00', 'node')",
                [&now],
            )?;
            tx.execute(
                "UPDATE orgs SET approval_reusable_pass_tools = '[\"task_add\"]' WHERE id = 'default'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let who = Caller { principal_kind: Some(PrincipalKind::Agent), principal_id: Some(id), ..dev() };
    (who, "cred:cred-1".into())
}

#[tokio::test]
async fn controls_answer_with_every_token_and_slot_spent() {
    let h = setup_with(Some(&limits(1, 1)), |_, cfg| {
        cfg.approval_tools = vec!["task_add".into(), "task_delete".into()];
        cfg.approval_reusable_passes_enabled = true;
        cfg.approval_reusable_pass_max_hours = 8.0;
        cfg.approval_reusable_pass_default_max_uses = 10;
    });
    let (me, anchor) = seed_pass_holder(&h.hub);
    let op = human();
    let add = |title: &'static str| {
        with_verified_session_anchor(Some(anchor.clone()), h.call(&me, "task_add", json!({ "title": title })))
    };
    h.advance(40);
    // A live reusable pass, one task and one more approval to decide.
    let first = pending(&add("one").await.unwrap_err());
    let approve = json!({ "id": first, "decision": "approve", "pass_scope": "session" });
    let approved = h.ok(&op, "approval_resolve", approve).await;
    let pass = approved["reusable_pass"]["id"].as_i64().unwrap();
    let task = add("two").await.unwrap()["id"].as_i64().unwrap();
    let extra = add("extra").await.unwrap()["id"].as_i64().unwrap();
    let to_deny = pending(&h.err(&me, "task_delete", json!({ "id": task })).await);
    let to_approve = pending(&h.err(&me, "task_delete", json!({ "id": extra })).await);

    h.drain(&me).await;
    h.advance(1);
    let slot = h.take(&me, Work::Write).await;
    assert_eq!(add("three").await.unwrap_err().reason_code(), LIMITED);
    assert_eq!(h.err(&op, "task_list", json!({})).await.reason_code(), LIMITED, "a person's work is charged");

    let listed = h.ok(&op, "approval_pending", json!({})).await;
    assert!(listed.to_string().contains("task_delete"), "{listed}");
    h.ok(&op, "approval_resolve", json!({ "id": to_deny, "decision": "deny", "reason": "no" })).await;
    h.ok(&op, "approval_resolve", json!({ "id": to_approve, "decision": "approve" })).await;
    h.ok(&op, "approval_pass_revoke", json!({ "pass_id": pass })).await;
    h.ok(&unrestricted(), "system_doctor", json!({})).await;
    let pause = json!({ "root_task_id": task, "reason": "stop", "mode": "pause" });
    h.coordinate(&unrestricted(), "task_hold", pause).await.unwrap();

    // Starting work again, and anything the handler would not accept, waits.
    for (action, params) in [
        ("task_hold", json!({ "root_task_id": task, "mode": "resume" })),
        ("task_hold", json!({ "root_task_id": task, "reason": "x", "mode": "stop" })),
        ("agent_pause", json!({ "agent": "builder-1", "reason": "x", "exempt": true })),
        ("agent_paused", json!({ "agent": "builder-1" })),
    ] {
        let e = h.coordinate(&unrestricted(), action, params.clone()).await.unwrap_err();
        assert_eq!(e.reason_code(), LIMITED, "{action} {params}: {e:?}");
    }
    assert_eq!(h.running(&me), (1, 1), "no control took a slot");

    // With capacity back, the approval given meanwhile is good and the
    // revoked pass admits nothing.
    drop(slot);
    h.advance(5);
    h.ok(&me, "task_delete", json!({ "id": extra })).await;
    pending(&add("four").await.unwrap_err());
}

/// Ending a credential never waits for the budget; making one does.
#[tokio::test]
async fn a_token_is_revoked_by_id_with_every_token_and_slot_spent() {
    let h = setup(&limits(1, 1));
    let (me, op) = (dev(), human());
    h.advance(40);
    let value = "test-token-value-aaaaaaaaaaaaaaaaaaaaaaaa";
    let issue = json!({ "agent_label": "builder-1", "value": value });
    let id = h.ok(&op, "agent_token_issue", issue).await["token_id"].as_i64().unwrap();

    h.drain(&me).await;
    h.advance(1);
    let slot = h.take(&me, Work::Write).await;
    let other = "test-token-value-bbbbbbbbbbbbbbbbbbbbbbbb";
    for (tool, args) in [
        ("agent_token_issue", json!({ "agent_label": "builder-1", "value": other })),
        ("agent_token_rotate", json!({ "agent_label": "builder-1", "new_value": other })),
    ] {
        assert_eq!(h.err(&op, tool, args).await.reason_code(), LIMITED, "{tool} is charged");
    }

    let revoked = h.ok(&op, "agent_token_revoke", json!({ "token_id": id })).await;
    assert_eq!(revoked, json!({ "token_id": id, "revoked": true }));
    assert_eq!(h.running(&me), (1, 1), "the revocation took no slot");
    drop(slot);
    let tokens = h.database().remove("agent_tokens").unwrap();
    let tokens = tokens.as_array().unwrap();
    assert_eq!(tokens.len(), 1, "a refused issue or rotation wrote nothing");
    assert!(tokens[0].to_string().contains("revoked"), "{tokens:?}");
}

// ---------------------------------------------------------------------------
// What one call costs, and how long it holds its slot.

#[tokio::test]
async fn a_routed_action_costs_one_request_and_one_slot() {
    // One slot in all: a second acquisition inside the call would refuse it.
    let h = setup(&limits(1, 1));
    let me = dev();
    h.advance(3);
    h.ok(&me, "plan_manage", json!({ "action": "list" })).await;
    assert_eq!(h.drain(&me).await, 2);
    h.advance(3);
    let lead = caller("lead-1", ActorKind::Agent, Profile::Coordinator, DEFAULT_ORG);
    let e = h.coordinate(&lead, "handoff", json!({})).await.unwrap_err();
    assert_eq!(e.code(), "invalid_argument", "{e:?}");
    assert_eq!(h.drain(&me).await, 2, "a call refused after admission still costs its request");
    h.advance(3);
    h.ok(&me, "goal_manage", json!({ "action": "list" })).await;
    h.ok(&me, "task_add", json!({ "title": "x" })).await;
    assert_eq!(h.drain(&me).await, 1);
    assert_eq!(h.running(&me), (0, 0));
}

#[tokio::test]
async fn a_nested_compare_with_full_output_uses_only_a_read_slot() {
    let h = setup(&limits(2, 1));
    let me = caller("lead-1", ActorKind::Agent, Profile::Coordinator, DEFAULT_ORG);
    h.advance(4);
    let export = h.ok(&me, "export_migration_manifest", json!({})).await;
    let manifest = &export["manifest"];
    let _write = h.take(&me, Work::Write).await;
    let args = json!({
        "action": "compare",
        "params": { "left": manifest, "right": manifest, "full_output": true }
    });
    assert_eq!(h.ok(&me, "export_data", args).await["same"], true);
    assert_eq!(h.drain(&me).await, 1, "the nested comparison costs one request");
}

#[tokio::test]
async fn a_profile_or_policy_refusal_has_spent_one_request() {
    let policy = "rules:\n  - {name: no_status, type: tool, tool: profile_status, action: deny}\n";
    let h = setup_with(Some(&limits(1, 1)), |dir, cfg| use_policy(dir, cfg, policy));
    let me = dev();
    h.advance(5);
    let reviewer = caller("reviewer-1", ActorKind::Agent, Profile::Reviewer, DEFAULT_ORG);
    assert_eq!(h.err(&reviewer, "delegate", json!({})).await.reason_code(), Some("profile_denied"));
    assert_eq!(h.err(&me, "profile_status", json!({})).await.reason_code(), Some("policy_deny"));
    assert_eq!(h.running(&me), (0, 0));
    assert_eq!(h.drain(&me).await, 3);
}

#[tokio::test]
async fn another_identity_in_the_same_request_pays_for_itself() {
    let h = setup(&limits(2, 1));
    let (me, op) = (dev(), human());
    h.advance(4);
    let mine = h.ahead(&me, "task_add", json!({ "title": "x" })).await;
    ua_store::hold::scope(hold_of(&mine), async {
        h.ok(&me, "task_list", json!({})).await;
        // Refused at once, not queued behind the permit it is nested in.
        let e = h.err(&op, "task_add", json!({ "title": "x" })).await;
        assert_eq!(e.reason_code(), LIMITED);
        h.ok(&op, "task_list", json!({})).await;
        // A task the call starts on its own does not ride on its slot.
        let (hub, reg, who) = (h.hub.clone(), h.reg.clone(), me.clone());
        let spawned = tokio::spawn(async move {
            assert!(ua_store::hold::current().is_none());
            reg.call(&hub, &who, "task_add", json!({ "title": "x" })).await
        });
        assert_eq!(spawned.await.unwrap().unwrap_err().reason_code(), LIMITED);
    })
    .await;
    drop(mine);
    assert_eq!(h.drain(&me).await, 2, "one for the request, one for the other identity");
}

#[tokio::test]
async fn a_held_permit_covers_equal_or_smaller_work_only() {
    let h = setup(&limits(2, 1));
    add_org(&h.hub, "org-b", "active");
    let me = dev();
    let list = || h.call(&me, "task_list", json!({}));
    let add = || h.call(&me, "task_add", json!({ "title": "x" }));

    // An adapter takes a write permit first: everything inside rides on it.
    h.advance(4);
    let write = h.ahead(&me, "task_add", json!({ "title": "x" })).await;
    assert_eq!(h.running(&me), (1, 1));
    ua_store::hold::scope(hold_of(&write), async {
        add().await.unwrap();
        list().await.unwrap();
    })
    .await;
    drop(write);
    assert_eq!(h.drain(&me).await, 3);

    // Under a read permit a read is covered and a write takes its own.
    h.advance(4);
    let read = h.ahead(&me, "task_list", json!({})).await;
    assert_eq!(h.running(&me), (1, 0));
    ua_store::hold::scope(hold_of(&read), async {
        list().await.unwrap();
        add().await.unwrap();
        // Another organization's permit covers nothing here.
        let theirs = h.take(&dev_in("org-b"), Work::Write).await;
        let e = ua_store::hold::scope(hold_of(&theirs), async {
            let _last = h.take(&me, Work::Write).await;
            add().await.unwrap_err()
        })
        .await;
        assert_eq!(e.reason_code(), LIMITED);
    })
    .await;
    drop(read);
    assert_eq!(h.drain(&me).await, 1, "the read, the write inside it and the last one");
    assert_eq!(h.running(&me), (0, 0));
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct EndArgs {
    /// How the call ends.
    end: String,
}

#[tokio::test]
async fn the_slot_is_released_once_when_the_work_ends() {
    for governed in [false, true] {
        // A policy budget moves the work to a task of its own.
        let mut h = setup_with(Some(&limits(3, 3)), |dir, cfg| {
            if governed {
                use_policy(
                    dir,
                    cfg,
                    "rules:\n  - {name: b, type: rate_limit, tool: ending_test_tool, max_calls: 50, \
                     window_seconds: 60}\n",
                );
            }
        });
        let entered = Arc::new(Notify::new());
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (signal, wait) = (entered.clone(), Arc::new(std::sync::Mutex::new(wait)));
        h.reg.add(ua_tools::tool("ending_test_tool", "test tool that ends as told", move |_, a: EndArgs| {
            let (signal, wait) = (signal.clone(), wait.clone());
            async move {
                match a.end.as_str() {
                    "error" => Err(UaError::invalid("told to fail")),
                    "panic" => panic!("told to panic"),
                    "blocking" => {
                        ua_tools::registry::blocking(move || {
                            signal.notify_one();
                            wait.lock().unwrap().recv().ok();
                            Ok(json!({}))
                        })
                        .await
                    }
                    "wait" => {
                        signal.notify_one();
                        std::future::pending().await
                    }
                    _ => Ok(json!({})),
                }
            }
        }));
        let me = Caller { enforce_profile: false, ..dev() };
        h.advance(20);
        // One other running write: a slot returned twice would lower this.
        let _other = h.take(&me, Work::Write).await;
        let start = |end: &'static str| {
            let (hub, reg, me) = (h.hub.clone(), h.reg.clone(), me.clone());
            tokio::spawn(async move { reg.call(&hub, &me, "ending_test_tool", json!({ "end": end })).await })
        };

        start("ok").await.unwrap().unwrap();
        h.settles(&me, (1, 1)).await;
        start("error").await.unwrap().unwrap_err();
        h.settles(&me, (1, 1)).await;
        assert!(!matches!(start("panic").await, Ok(Ok(_))));
        h.settles(&me, (1, 1)).await;

        // The client leaves; its blocking work does not, and keeps the slot.
        let client = start("blocking");
        tokio::time::timeout(Duration::from_secs(10), entered.notified()).await.unwrap();
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(h.running(&me), (2, 2), "governed: {governed}");
        release.send(()).unwrap();
        h.settles(&me, (1, 1)).await;

        // So does a call cancelled through its token.
        let cancel = CancellationToken::new();
        let deferred =
            h.reg.start_deferred(&h.hub, &me, "ending_test_tool", json!({ "end": "wait" })).await.unwrap();
        let (result, ()) = tokio::join!(deferred.finish_cancellable(cancel.clone()), async {
            tokio::time::timeout(Duration::from_secs(10), entered.notified()).await.unwrap();
            assert_eq!(h.running(&me), (2, 2), "governed: {governed}");
            cancel.cancel();
        });
        assert!(result.is_none());
        h.settles(&me, (1, 1)).await;

        // Work that a dropped client does cancel gives its slot back.
        if !governed {
            let client = start("wait");
            tokio::time::timeout(Duration::from_secs(10), entered.notified()).await.unwrap();
            assert_eq!(h.running(&me), (2, 2));
            client.abort();
            assert!(client.await.unwrap_err().is_cancelled());
            h.settles(&me, (1, 1)).await;
        }
    }
}

#[tokio::test]
async fn a_deferred_call_and_a_direct_read_hold_the_slot_too() {
    let h = setup(&limits(2, 1));
    let me = dev();
    h.advance(4);
    let deferred = h.reg.start_deferred(&h.hub, &me, "task_add", json!({ "title": "x" })).await.unwrap();
    assert_eq!(h.running(&me), (1, 1), "admitted and not yet run");
    let seen = h
        .reg
        .run_read(&h.hub, &me, "task_list", json!({}), |_, _| async { Ok(h.running(&me)) })
        .await
        .unwrap();
    assert_eq!(seen, (2, 1));
    deferred.finish().await.unwrap();
    assert_eq!(h.running(&me), (0, 0));
    drop(h.reg.start_deferred(&h.hub, &me, "task_add", json!({ "title": "never run" })).await.unwrap());
    h.settles(&me, (0, 0)).await;
    assert_eq!(h.drain(&me).await, 1);
}

/// Giving up a prepared call deletes its policy reservation: the slot stays
/// taken until that write ends, even if nobody waits for it.
#[tokio::test]
async fn an_aborted_call_holds_its_slot_until_the_reservation_is_gone() {
    let policy =
        "rules:\n  - {name: b, type: rate_limit, tool: task_add, max_calls: 5, window_seconds: 60}\n";
    let h = setup_with(Some(&limits(1, 1)), |dir, cfg| use_policy(dir, cfg, policy));
    let me = dev();
    h.advance(1);
    let deferred = h.reg.start_deferred(&h.hub, &me, "task_add", json!({ "title": "x" })).await.unwrap();
    // Another writer is busy, so the delete has to wait.
    let (locked, is_locked) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let hub = h.hub.clone();
    let writer = std::thread::spawn(move || {
        hub.db()
            .write(|_| {
                locked.send(()).unwrap();
                wait.recv().unwrap();
                Ok(())
            })
            .unwrap();
    });
    is_locked.await.unwrap();
    let abort = tokio::spawn(deferred.abort());
    tokio::time::sleep(Duration::from_millis(50)).await;
    abort.abort();
    assert!(abort.await.unwrap_err().is_cancelled());
    assert_eq!(h.running(&me), (1, 1));
    release.send(()).unwrap();
    writer.join().unwrap();
    h.settles(&me, (0, 0)).await;
    assert!(h.database()["tool_calls"].as_array().unwrap().iter().all(|r| r["outcome"] != "running"));
}

// ---------------------------------------------------------------------------
// The settings file.

#[tokio::test]
async fn an_edited_file_changes_ceilings_and_keeps_tokens_and_running_calls() {
    let h = setup(&limits(3, 2));
    let me = dev();
    h.advance(5);
    let held = [h.take(&me, Work::Write).await, h.take(&me, Work::Read).await];
    h.rewrite(&limits(1, 1));
    assert_eq!(h.err(&me, "task_list", json!({})).await.reason_code(), LIMITED);
    assert_eq!(h.running(&me), (2, 1), "running calls are not evicted");
    drop(held);
    h.ok(&me, "task_list", json!({})).await;

    // A broken edit keeps the last good settings and says so.
    for broken in ["enabled: true\n", "enabled: true\nceilings: {}\n"] {
        h.rewrite(broken);
        assert!(h.hub.org_limits_fault().is_some(), "{broken:?}");
        let _slot = h.take(&me, Work::Read).await;
        assert_eq!(h.err(&me, "task_list", json!({})).await.reason_code(), LIMITED);
    }
    std::fs::remove_file(&h.limits).unwrap();
    assert!(h.hub.org_limits_fault().unwrap().contains("does not exist"));
    assert!(h.hub.org_limits_usage(&me).is_some());

    h.rewrite(&limits(9, 9));
    assert_eq!(h.hub.org_limits_fault(), None);
    assert_eq!(h.drain(&me).await, 0, "5 accrued, 5 spent above: a reload refills nothing");
}

/// The last valid file decides, also when it said that limits are off.
#[tokio::test]
async fn a_broken_file_never_changes_whether_limits_are_on() {
    let me = dev();
    let broken = ["", "enabled: flase\n", "enabled: true\n"];
    // Off from the start, and off after having been on.
    for first in ["enabled: false\n".to_string(), limits(1, 1)] {
        let h = setup(&first);
        h.rewrite("enabled: false\n# off\n");
        assert_eq!(h.hub.org_limits_fault(), None);
        for text in broken {
            h.rewrite(text);
            // No token has accrued: earlier limits would refuse this.
            h.ok(&me, "task_list", json!({})).await;
            assert!(h.hub.org_limits_usage(&me).is_none(), "{text:?} after {first:?}");
            assert!(h.hub.org_limits_fault().is_some(), "{text:?} after {first:?}");
        }
        h.rewrite(&limits(1, 1));
        assert_eq!(h.err(&me, "task_list", json!({})).await.reason_code(), LIMITED);
        assert_eq!(h.hub.org_limits_fault(), None);
        // And on stays on.
        for text in broken {
            h.rewrite(text);
            assert_eq!(h.err(&me, "task_list", json!({})).await.reason_code(), LIMITED);
            assert!(h.hub.org_limits_fault().is_some());
        }
    }
}

/// The doctor's report is a control. Its deep checks read the whole ledger
/// and database file, so asking for them is charged as one read.
#[tokio::test]
async fn the_doctor_is_free_and_its_deep_checks_are_one_read() {
    let h = setup(&limits(2, 1));
    let me = unrestricted();
    h.advance(3);
    h.drain(&me).await;
    h.ok(&me, "system_doctor", json!({})).await;
    h.ok(&me, "system_doctor", json!({ "refresh": false })).await;
    // As a door sends a call with no arguments, and one with the output flag.
    h.ok(&me, "system_doctor", Value::Null).await;
    h.ok(&me, "system_doctor", json!({ "full_output": true })).await;
    let before = h.database();
    let e = h.err(&me, "system_doctor", json!({ "refresh": true })).await;
    assert_eq!(e.reason_code(), LIMITED, "{e:?}");
    assert_eq!(h.database(), before, "a refused doctor wrote something");

    h.advance(1);
    h.ok(&me, "system_doctor", json!({ "refresh": true })).await;
    assert_eq!(h.running(&me), (0, 0));
    // It spent the one request there was; the report still needs none.
    assert_eq!(h.err(&me, "task_list", json!({})).await.reason_code(), LIMITED);
    h.ok(&me, "system_doctor", json!({})).await;

    // Settings that never loaded refuse the deep checks and keep the report.
    let faulted = setup_with(Some("enabled: maybe\n"), |_, _| {});
    faulted.ok(&me, "system_doctor", json!({})).await;
    faulted.ok(&me, "system_doctor", Value::Null).await;
    let e = faulted.err(&me, "system_doctor", json!({ "refresh": true })).await;
    assert_eq!(e.reason_code(), UNAVAILABLE, "{e:?}");
}

#[tokio::test]
async fn settings_that_never_loaded_refuse_work_and_keep_controls() {
    for first in [
        None,
        Some(""),
        Some(" \n"),
        Some("enabled: true\nceiling: {in_flight: 1}\n"),
        Some("enabled: maybe\n"),
    ] {
        let h = setup_with(first, |_, _| {});
        let (me, op) = (dev(), human());
        let before = h.database();
        for (tool, args) in
            [("task_list", json!({})), ("profile_status", json!({})), ("task_add", json!({ "title": "x" }))]
        {
            let e = h.err(&me, tool, args).await;
            assert_eq!(e.reason_code(), UNAVAILABLE, "{first:?}: {e:?}");
            assert!(!e.to_string().contains(h.dir.path().to_str().unwrap()), "{e}");
        }
        assert_eq!(h.database(), before);
        assert!(h.hub.org_limits_fault().is_some());
        assert!(h.hub.org_limits_usage(&me).is_none());
        h.ok(&op, "approval_pending", json!({})).await;
        h.ok(&unrestricted(), "system_doctor", json!({})).await;

        // Fixing the file is enough.
        h.rewrite(&limits(1, 1));
        assert_eq!(h.err(&me, "task_list", json!({})).await.reason_code(), LIMITED);
        h.advance(1);
        h.ok(&me, "task_list", json!({})).await;
        assert_eq!(h.hub.org_limits_fault(), None);
    }
}

#[tokio::test]
async fn limits_need_no_policy_file() {
    let h = setup(&limits(1, 1));
    assert!(h.hub.cfg().policy_file.is_none());
    let me = dev();
    h.advance(1);
    h.ok(&me, "task_add", json!({ "title": "x" })).await;
    assert_eq!(h.err(&me, "task_add", json!({ "title": "y" })).await.reason_code(), LIMITED);
    // The hub's own jobs are not the organization's requests.
    h.ok(&Caller::system_for(DEFAULT_ORG), "task_list", json!({})).await;
}

#[tokio::test]
async fn editing_the_limits_leaves_an_open_approval_usable() {
    let h = setup_with(Some(&limits(2, 1)), |dir, cfg| use_policy(dir, cfg, GATED_DELETE));
    let (me, op) = (dev(), human());
    h.advance(9);
    let task = h.ok(&me, "task_add", json!({ "title": "x" })).await["id"].clone();
    let id = pending(&h.err(&me, "task_delete", json!({ "id": task })).await);
    h.rewrite(&limits(1, 1));
    h.ok(&op, "approval_resolve", json!({ "id": id, "decision": "approve" })).await;
    h.rewrite("enabled: false\n");
    h.ok(&me, "task_delete", json!({ "id": task })).await;

    let rows = h.database()["tool_calls"].clone();
    let mut digests: Vec<&str> =
        rows.as_array().unwrap().iter().filter_map(|r| r["policy_digest"].as_str()).collect();
    assert!(digests.len() >= 2, "{rows}");
    digests.dedup();
    assert_eq!(digests.len(), 1, "the policy digest moved with the limits file");
}

/// Only the process that serves a database alone may count for it.
#[cfg(unix)]
#[tokio::test]
async fn only_the_single_serving_process_enforces_limits() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path().join("home"));
    let file = dir.path().join("limits.yaml");
    std::fs::write(&file, limits(1, 1)).unwrap();
    cfg.organization_limits_file = Some(file.clone());
    let me = dev();
    let reg = builtin_registry();
    let permit =
        async |hub: &Hub| reg.org_permit(hub, &me, Spend::Work { operation: "held", work: Work::Read }).await;

    // A command line beside the hub has no budget to share.
    let cli = Hub::open(cfg.clone()).unwrap();
    assert!(permit(&cli).await.unwrap().is_none());
    assert!(cli.org_limits_fault().is_none());

    let own = ua_store::ServeLock::acquire(&cfg.db_path()).unwrap();
    let serving = Hub::open_serving(cfg.clone(), &own).unwrap();
    assert_eq!(permit(&serving).await.unwrap_err().reason_code(), LIMITED, "enforced, and no token yet");

    let other = ua_store::ServeLock::acquire(&dir.path().join("other").join("ua.db")).unwrap();
    let unproven = Hub::open_serving(cfg, &other).unwrap();
    assert_eq!(permit(&unproven).await.unwrap_err().reason_code(), UNAVAILABLE);
    assert!(unproven.org_limits_fault().unwrap().contains("serve lock"));
    std::fs::write(&file, "enabled: false\n").unwrap();
    assert!(permit(&unproven).await.unwrap().is_none(), "nothing to prove while limits are off");
    std::fs::write(&file, limits(1, 1)).unwrap();
    assert_eq!(
        permit(&unproven).await.unwrap_err().reason_code(),
        UNAVAILABLE,
        "a valid load before changes nothing"
    );
}

// ---------------------------------------------------------------------------
// Claims, which wait.

/// Register `node-a` to the claiming agent, for one write.
async fn register(h: &Harness) {
    let facts = json!({
        "backends": ["codex"],
        "worktree_roots": [{ "path": "/srv/work", "realpath": "/srv/work", "exists": true }],
    });
    h.ok(&dev(), "node_register", json!({ "node": "node-a", "facts": facts })).await;
}

/// Queue one item for `node-a`, for two writes. The item's id.
async fn queue_item(h: &Harness) -> Value {
    let lead = caller("lead-1", ActorKind::Agent, Profile::Developer, DEFAULT_ORG);
    let work = json!({ "node": "node-a", "backend": "codex", "prompt": "x", "cwd": "/srv/work/repo" });
    let id = pending(&h.err(&lead, "node_dispatch", work.clone()).await);
    h.ok(&human(), "approval_resolve", json!({ "id": id, "decision": "approve" })).await;
    h.ok(&lead, "node_dispatch", work).await["item_id"].clone()
}

/// A claim of `node-a` under one operation id, the same whenever it is asked.
fn claim(wait_s: f64) -> Value {
    static ISSUED: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| ua_core::time::now_ms() / 1000);
    let claim_op = json!({ "id": "0123456789abcdef0123456789abcdef", "mode": "claim", "issued_at": *ISSUED });
    json!({ "node": "node-a", "wait_s": wait_s, "claim_op": claim_op })
}

/// `column` of every row of `table` that `keep` keeps, in order.
fn column(h: &Harness, table: &str, column: &str, keep: impl Fn(&Value) -> bool) -> Vec<Value> {
    let rows = h.database()[table].clone();
    rows.as_array().unwrap().iter().filter(|r| keep(r)).map(|r| r[column].clone()).collect()
}

fn claim_ops(h: &Harness) -> Vec<Value> {
    column(h, "node_claim_ops", "state", |_| true)
}

/// Wait, in real time, until `done`.
async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never: {what}");
}

/// The first look is part of the call: without a budget for it nothing
/// happens, however long the claim would have waited.
#[tokio::test]
async fn a_claim_with_no_budget_changes_nothing_and_does_not_wait() {
    let h = setup_with(Some(&limits(2, 1)), |_, cfg| cfg.approval_tools.clear());
    let me = dev();
    h.advance(9);
    register(&h).await;
    let item = queue_item(&h).await;
    h.drain(&me).await;
    let before = h.database();
    for wait in [0.0, 20.0] {
        let refused = tokio::time::timeout(Duration::from_secs(5), h.err(&me, "node_claim", claim(wait)));
        assert_eq!(refused.await.expect("the claim waited").reason_code(), LIMITED);
        assert_eq!(h.database(), before, "a refused claim wrote something");
    }
    h.advance(1);
    let got = h.ok(&me, "node_claim", claim(0.0)).await;
    assert_eq!(got["item"]["item_id"], item, "{got}");
    assert_eq!(h.running(&me), (0, 0));
    assert_eq!(h.drain(&me).await, 0, "one look, one request");

    // Nothing left to claim: only the first look and the last are writes.
    h.advance(9);
    let empty = h.ok(&me, "node_claim", json!({ "node": "node-a", "wait_s": 2.5 })).await;
    assert_eq!(empty["item"], Value::Null);
    assert_eq!(h.drain(&me).await, 7);
    // One that could never run is charged and recorded like any bad call.
    h.advance(2);
    let bad = json!({ "node": "node-a", "claim_op": { "id": "x" } });
    assert_eq!(h.err(&me, "node_claim", bad).await.code(), "invalid_argument");
    assert_eq!(h.drain(&me).await, 1);
}

/// The budget comes before the approval gate, so an approved claim is never
/// used up by a refusal.
#[tokio::test]
async fn a_gated_claim_is_refused_before_it_files_or_spends_an_approval() {
    let h = setup_with(Some(&limits(2, 1)), |_, cfg| {
        cfg.approval_tools = vec!["node_dispatch".into(), "node_claim".into()];
    });
    let (me, op) = (dev(), human());
    h.advance(9);
    register(&h).await;
    let item = queue_item(&h).await;

    h.drain(&me).await;
    let before = h.database();
    assert_eq!(h.err(&me, "node_claim", claim(0.0)).await.reason_code(), LIMITED);
    assert_eq!(h.database(), before, "a refused claim filed something");

    h.advance(1);
    let id = pending(&h.err(&me, "node_claim", claim(0.0)).await);
    h.ok(&op, "approval_resolve", json!({ "id": id, "decision": "approve" })).await;
    h.drain(&me).await;
    let approved = h.database();
    for _ in 0..2 {
        assert_eq!(h.err(&me, "node_claim", claim(0.0)).await.reason_code(), LIMITED);
        assert_eq!(h.database(), approved, "a refused claim touched its approval");
    }

    h.advance(1);
    let got = h.ok(&me, "node_claim", claim(0.0)).await;
    assert_eq!(got["item"]["item_id"], item, "the approval was not usable: {got}");
    h.advance(1);
    assert_ne!(pending(&h.err(&me, "node_claim", claim(0.0)).await), id, "the approval was not spent");
}

/// A claim whose budget runs out while it waits holds no slot, and goes on
/// when there is budget again.
#[tokio::test]
async fn a_waiting_claim_holds_nothing_and_pays_for_each_later_look() {
    let h = setup_with(Some(&limits(2, 1)), |_, cfg| cfg.approval_tools.clear());
    let me = dev();
    h.advance(2);
    register(&h).await;
    let waiting = {
        let (hub, reg, me) = (h.hub.clone(), h.reg.clone(), me.clone());
        tokio::spawn(async move { reg.call(&hub, &me, "node_claim", claim(25.0)).await })
    };
    until("the first look", || !claim_ops(&h).is_empty()).await;
    h.settles(&me, (0, 0)).await;
    assert_eq!(h.drain(&me).await, 0, "the first look is the call's own write");
    let refused = || h.hub.org_limits_usage(&me).unwrap().refused["requests"];
    let drained = refused();

    // Just enough to queue an item, which the claim then has no budget for.
    h.advance(2);
    let item = queue_item(&h).await;
    until("a refused look", || refused() > drained).await;
    assert!(!waiting.is_finished());
    assert_eq!(h.running(&me), (0, 0), "a waiting claim holds a slot");
    h.advance(1);
    let got = waiting.await.unwrap().unwrap();
    assert_eq!(got["item"]["item_id"], item, "{got}");
    assert_eq!(h.running(&me), (0, 0));
    assert_eq!(h.drain(&me).await, 0, "the look that claimed was charged");
}

/// A claim refused after it had looked did run: it is recorded, it counts for
/// the caller's rate limit, and its operation stays open for the same id.
#[tokio::test]
async fn a_claim_refused_at_the_end_of_its_wait_is_recorded_and_can_be_repeated() {
    let policy = "rules:\n  - {name: claims, type: rate_limit, tool: node_claim, max_calls: 3, window_seconds: 3600}\n";
    let h = setup_with(Some(&limits(2, 1)), |dir, cfg| {
        use_policy(dir, cfg, policy);
        cfg.approval_tools.clear();
    });
    let me = dev();
    h.advance(2);
    register(&h).await;
    let e = h.err(&me, "node_claim", claim(0.5)).await;
    assert_eq!(e.reason_code(), LIMITED, "never an empty answer: {e:?}");
    let recorded = || column(&h, "tool_calls", "outcome", |r| r["tool"] == "node_claim");
    assert_eq!(recorded(), ["denied"], "the first look left no record");
    assert_eq!(claim_ops(&h), ["pending"]);
    assert_eq!(h.running(&me), (0, 0));

    h.advance(5);
    let item = queue_item(&h).await;
    for _ in 0..2 {
        let got = h.ok(&me, "node_claim", claim(0.0)).await;
        assert_eq!(got["item"]["item_id"], item, "{got}");
        assert_eq!(claim_ops(&h).len(), 1);
    }
    assert_eq!(h.err(&me, "node_claim", claim(0.0)).await.reason_code(), Some("rate_limited"));
}

/// A gated claim that ran out of budget while it waited did pass its gate:
/// the approval is spent, the operation stays open under its id, and asking
/// again needs a new approval.
#[tokio::test]
async fn a_gated_claim_refused_at_the_end_of_its_wait_has_spent_its_approval() {
    let h = setup_with(Some(&limits(2, 1)), |_, cfg| cfg.approval_tools = vec!["node_claim".into()]);
    let (me, op) = (dev(), human());
    h.advance(2);
    register(&h).await;
    let id = pending(&h.err(&me, "node_claim", claim(0.5)).await);
    h.ok(&op, "approval_resolve", json!({ "id": id, "decision": "approve" })).await;
    h.drain(&me).await;
    assert_eq!(claim_ops(&h), Vec::<Value>::new(), "a claim that only asked has looked");

    // Budget for the first look and for none after it.
    h.advance(1);
    let e = h.err(&me, "node_claim", claim(0.5)).await;
    assert_eq!(e.reason_code(), LIMITED, "{e:?}");
    assert_eq!(claim_ops(&h), ["pending"]);
    assert_eq!(h.running(&me), (0, 0));

    h.advance(1);
    assert_ne!(pending(&h.err(&me, "node_claim", claim(0.5)).await), id, "the approval was not spent");
    assert_eq!(claim_ops(&h), ["pending"], "the same id opened a second operation");
}

// ---------------------------------------------------------------------------
// What an organization sees of its limits.

/// The doctor's lines about limits, as `(capability, status, detail, usage)`.
async fn doctor(h: &Harness, who: &Caller) -> Vec<(String, String, String, Value)> {
    let out = h.ok(who, "system_doctor", json!({})).await;
    let text = |v: &Value| v.as_str().unwrap().to_string();
    let rows = out["checks"].as_array().unwrap().iter();
    rows.filter(|c| c["capability"].as_str().unwrap().starts_with("organization_limits"))
        .map(|c| (text(&c["capability"]), text(&c["status"]), text(&c["detail"]), c["usage"].clone()))
        .collect()
}

/// Both ways to the metrics.
async fn metrics(h: &Harness, who: &Caller) -> [Value; 2] {
    let direct = h.ok(who, "metrics_snapshot", json!({})).await;
    let args = json!({ "action": "metrics", "params": {} });
    [direct, h.ok(who, "observability_manage", args).await]
}

#[tokio::test]
async fn an_organization_sees_its_own_use_and_no_other() {
    let h = setup(&limits(3, 3));
    add_org(&h.hub, "org-b", "active");
    // Reads every organization's events, and still only its own limits.
    let (hub_wide, theirs) = (unrestricted(), Caller { enforce_profile: false, ..dev_in("org-b") });
    h.err(&hub_wide, "task_list", json!({})).await;
    h.err(&hub_wide, "task_list", json!({})).await;
    h.advance(3);
    let slot = h.take(&theirs, Work::Write).await;

    let mine = json!({ "revision": 1, "in_flight": 0, "writes_in_flight": 0, "refused": { "requests": 2 } });
    let rows = doctor(&h, &hub_wide).await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!((&*rows[0].0, &*rows[0].1, &rows[0].3), ("organization_limits", "LIVE", &mine));
    assert!(rows[0].2.contains("2 refused"), "{rows:?}");
    assert_eq!((&*rows[1].0, &*rows[1].1), ("organization_limits_file", "LIVE"));
    for out in metrics(&h, &hub_wide).await {
        // The call that asks is itself running.
        let want =
            json!({ "revision": 1, "in_flight": 1, "writes_in_flight": 0, "refused": { "requests": 2 } });
        assert_eq!(out["organization_limits"], want);
    }

    let rows = doctor(&h, &theirs).await;
    let want = json!({ "revision": 1, "in_flight": 1, "writes_in_flight": 1, "refused": {} });
    assert_eq!(rows[0].3, want);
    assert_eq!((&*rows[1].1, &*rows[1].2), ("DORMANT", "not available to this organization"));
    for out in metrics(&h, &theirs).await {
        let want = json!({ "revision": 1, "in_flight": 2, "writes_in_flight": 1, "refused": {} });
        assert_eq!(out["organization_limits"], want);
    }
    drop(slot);

    // A fault is the operator's to read, and what was in force stays so.
    h.rewrite("enabled: true\n");
    let rows = doctor(&h, &hub_wide).await;
    assert_eq!((&*rows[0].1, &rows[0].3), ("LIVE", &mine));
    assert_eq!(rows[1].1, "MISCONFIGURED");
    assert_eq!(Some(rows[1].2.clone()), h.hub.org_limits_fault());
    assert_eq!(doctor(&h, &theirs).await[1].2, "not available to this organization");
}

#[tokio::test]
async fn limits_nobody_turned_on_are_not_reported() {
    let me = unrestricted();
    let theirs = Caller { enforce_profile: false, ..dev_in("org-b") };
    for text in ["", "enabled: false\n"] {
        let h = setup_with((!text.is_empty()).then_some(text), |_, cfg| {
            if text.is_empty() {
                cfg.organization_limits_file = None;
            }
        });
        add_org(&h.hub, "org-b", "active");
        assert!(doctor(&h, &me).await.is_empty());
        for out in metrics(&h, &me).await {
            assert!(out.get("organization_limits").is_none());
        }
        if !text.is_empty() {
            // A file that no longer reads: the operator learns why it does
            // not apply, another organization learns nothing.
            h.rewrite("enabled: true\n");
            let rows = doctor(&h, &me).await;
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!((&*rows[0].0, &*rows[0].1), ("organization_limits_file", "MISCONFIGURED"));
            assert!(doctor(&h, &theirs).await.is_empty());
        }
    }
    // Enabled and never valid: everyone is told, the operator also why.
    let h = setup("enabled: true\n");
    add_org(&h.hub, "org-b", "active");
    for (who, file) in [(&me, "MISCONFIGURED"), (&theirs, "DORMANT")] {
        let rows = doctor(&h, who).await;
        assert_eq!((&*rows[0].0, &*rows[0].1), ("organization_limits", "MISCONFIGURED"));
        assert_eq!((&*rows[1].0, &*rows[1].1), ("organization_limits_file", file));
    }
}
