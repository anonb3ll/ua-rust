//! The cost ledger tools (`docs/cost-ledger.md`, slice S1, task #3077):
//! `cost_record` and `cost_rollup`, through `builtin_registry().call`.
//!
//! Each property below has a case that fails if the property is removed:
//! idempotent replay and conflict, sticky incompleteness and sticky `api`
//! billing per run, the row and its ledger event in one transaction, the run
//! fence and per-principal run keying, and two-organization isolation (a
//! second organization is created at the storage level, as no tool creates
//! one, and its callers are built by hand, as `plans_tenant.rs` does).

use serde_json::{Value, json};
use ua_core::{ActorKind, Caller, Config, DEFAULT_ORG, PrincipalKind, Profile, UaError, identity::Transport};
use ua_tools::{Hub, Registry, builtin_registry};

const ORG_B: &str = "org-b";
const CHANNEL: &str = "agent.cost.recorded";

fn add_org(hub: &Hub, id: &str) {
    hub.db()
        .write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, allowed_profiles, created_at)
                 VALUES (?1, ?1, 'Org B', '[\"developer\",\"research\"]', '2026-01-01T00:00:00+00:00')",
                [id],
            )?;
            Ok(())
        })
        .unwrap();
}

/// A verified agent of `org`, with a verified principal id when `id` is set.
fn agent(label: &str, org: &str, id: Option<&str>) -> Caller {
    Caller {
        label: label.into(),
        kind: ActorKind::Agent,
        profile: Profile::Developer,
        enforce_profile: true,
        session_key: Some(format!("{label}-s")),
        transport: Transport::Mcp,
        org_id: org.into(),
        principal_kind: id.map(|_| PrincipalKind::Agent),
        principal_id: id.map(str::to_string),
        oauth: None,
    }
}

/// A verified human of the default organization: an operator.
fn operator() -> Caller {
    Caller { kind: ActorKind::Human, ..Caller::local("operator", Transport::Http) }
}

fn reason(e: &UaError) -> String {
    e.reason_code().map(str::to_string).unwrap_or_else(|| e.code().to_string())
}

/// `base` with the keys of `extra` set (or removed, for `null`).
fn with(base: &Value, extra: Value) -> Value {
    let mut v = base.clone();
    for (k, x) in extra.as_object().unwrap() {
        if x.is_null() {
            v.as_object_mut().unwrap().remove(k);
        } else {
            v[k] = x.clone();
        }
    }
    v
}

fn spend(key: &str) -> Value {
    json!({ "idempotency_key": key, "source": "harness_reported", "billing": "api" })
}

struct H {
    hub: Hub,
    reg: Registry,
}

impl H {
    /// A hub with the default organization and [`ORG_B`].
    fn new() -> Self {
        let h = Self::single();
        add_org(&h.hub, ORG_B);
        h
    }

    /// A hub with the default organization only (an unauthenticated local
    /// caller is refused once another organization exists).
    fn single() -> Self {
        let hub = Hub::in_memory(Config::for_home(std::env::temp_dir())).unwrap();
        Self { hub, reg: builtin_registry() }
    }

    async fn call(&self, who: &Caller, tool: &str, args: Value) -> Result<Value, UaError> {
        self.reg.call(&self.hub, who, tool, args).await
    }

    async fn ok(&self, who: &Caller, tool: &str, args: Value) -> Value {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => v,
            Err(e) => panic!("{} {tool}({args}) failed: {e:?}", who.label),
        }
    }

    async fn err(&self, who: &Caller, tool: &str, args: Value) -> UaError {
        match self.call(who, tool, args.clone()).await {
            Ok(v) => panic!("{} {tool}({args}) should fail, got {v}", who.label),
            Err(e) => e,
        }
    }

    async fn record(&self, who: &Caller, args: Value) -> Value {
        self.ok(who, "cost_record", args).await
    }

    async fn rollup(&self, who: &Caller, args: Value) -> Value {
        self.ok(who, "cost_rollup", args).await
    }

    fn sql(&self, sql: &str) {
        let sql = sql.to_string();
        self.hub.db().write(move |tx| Ok(tx.execute_batch(&sql)?)).unwrap();
    }

    fn count(&self, sql: &str) -> i64 {
        let sql = sql.to_string();
        self.hub.db().read(move |c| Ok(c.query_row(&sql, [], |r| r.get(0))?)).unwrap()
    }

    fn rows(&self) -> i64 {
        self.count("SELECT COUNT(*) FROM cost_events")
    }

    fn events(&self) -> i64 {
        self.count(&format!("SELECT COUNT(*) FROM event_log WHERE channel = '{CHANNEL}'"))
    }

    /// `(org_id, principal_kind, principal_id, agent_label, cost_microusd,
    /// cost_complete, ledger_ulid, recorded_at)` of row `id`.
    #[allow(clippy::type_complexity)]
    fn row(&self, id: &str) -> (String, String, String, String, Option<i64>, i64, String, String) {
        let id = id.to_string();
        self.hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT org_id, principal_kind, principal_id, agent_label, cost_microusd, cost_complete, \
                     ledger_ulid, recorded_at FROM cost_events WHERE id = ?1",
                    [&id],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )?)
            })
            .unwrap()
    }

    /// `(org_id, originator, payload)` of ledger event `ulid`.
    fn event(&self, ulid: &str) -> (String, Option<String>, Value) {
        let ulid = ulid.to_string();
        self.hub
            .db()
            .read(move |c| {
                let (org, orig, payload, channel): (String, Option<String>, String, String) = c.query_row(
                    "SELECT org_id, originator, payload, channel FROM event_log WHERE ulid = ?1",
                    [&ulid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?;
                assert_eq!(channel, CHANNEL);
                Ok((org, orig, serde_json::from_str(&payload).unwrap()))
            })
            .unwrap()
    }

    fn verify_ledger(&self) {
        let report = self.hub.db().read(ua_store::ledger::verify).unwrap();
        assert!(report.ok, "ledger chain broken: {report:?}");
    }

    async fn task(&self, who: &Caller, title: &str) -> i64 {
        self.ok(who, "task_add", json!({ "title": title })).await["id"].as_i64().unwrap()
    }
}

/// The group of `rollup` whose key is `key`.
fn group(rollup: &Value, key: Value) -> &Value {
    rollup["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["key"] == key)
        .unwrap_or_else(|| panic!("no group {key} in {rollup}"))
}

fn keys(rollup: &Value) -> Vec<Value> {
    rollup["groups"].as_array().unwrap().iter().map(|g| g["key"].clone()).collect()
}

#[tokio::test]
async fn a_record_writes_its_row_and_one_ledger_event_attributed_to_the_caller() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let r = h
        .record(
            &a,
            with(
                &spend("agent-a-0001:run-1:1"),
                json!({
                    "run_id": "run-1", "session_id": "sess-1", "provider": "anthropic", "model": "model-a",
                    "input_tokens": 100, "output_tokens": 20, "cache_read_tokens": 3, "cache_write_tokens": 4,
                    "reasoning_tokens": 5, "cost_usd": "0.0125",
                }),
            ),
        )
        .await;
    assert_eq!(r["duplicate"], false);
    assert_eq!(r["budget_warnings"], json!([]));
    assert_eq!(r["budget_stop"], Value::Null);
    let id = r["cost_event_id"].as_str().unwrap();
    assert_eq!(id.len(), 26, "a ULID");
    let (org, kind, pid, label, cost, complete, ledger_ulid, _) = h.row(id);
    assert_eq!(
        (org.as_str(), kind.as_str(), pid.as_str(), label.as_str()),
        (DEFAULT_ORG, "agent", "agent-a-0001", "builder-1")
    );
    assert_eq!((cost, complete), (Some(12_500), 1), "integer micro-USD");
    assert_eq!(ledger_ulid, r["ledger_ulid"].as_str().unwrap());

    let (ev_org, originator, p) = h.event(&ledger_ulid);
    assert_eq!(ev_org, DEFAULT_ORG);
    assert_eq!(originator.as_deref(), Some("builder-1"));
    assert_eq!(p["org_id"], DEFAULT_ORG);
    assert_eq!(p["cost_event_id"], id);
    assert_eq!(p["run_id"], "run-1");
    assert_eq!(p["session_id"], "sess-1");
    assert_eq!(p["cost_microusd"], 12_500);
    assert_eq!(p["cost_complete"], true);
    assert_eq!(p["input_tokens"], 100);
    assert_eq!(p["reasoning_tokens"], 5);
    assert_eq!(p["actor"], json!({ "org_id": DEFAULT_ORG, "kind": "agent", "id": "agent-a-0001" }));
    assert!(p.get("idempotency_key").is_none() && p.get("agent_label").is_none(), "no caller text: {p}");
    assert_eq!((h.rows(), h.events()), (1, 1));
    h.verify_ledger();
}

/// Property 3: the row and its ledger event commit together. A failed insert
/// leaves no event (the event is appended first), and a failed append leaves
/// no row.
#[tokio::test]
async fn the_row_and_its_ledger_event_commit_together_or_not_at_all() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let args = with(&spend("atomic-1"), json!({ "cost_usd": "1.00" }));

    h.sql(
        "CREATE TRIGGER test_block_cost_insert BEFORE INSERT ON cost_events \
         BEGIN SELECT RAISE(ABORT, 'test: cost_events insert blocked'); END;",
    );
    h.err(&a, "cost_record", args.clone()).await;
    assert_eq!((h.rows(), h.events()), (0, 0), "a failed insert must not leave its ledger event");
    h.sql("DROP TRIGGER test_block_cost_insert;");

    h.sql(&format!(
        "CREATE TRIGGER test_block_cost_event BEFORE INSERT ON event_log WHEN NEW.channel = '{CHANNEL}' \
         BEGIN SELECT RAISE(ABORT, 'test: ledger append blocked'); END;"
    ));
    h.err(&a, "cost_record", args.clone()).await;
    assert_eq!((h.rows(), h.events()), (0, 0), "a failed append must not leave a row");
    h.sql("DROP TRIGGER test_block_cost_event;");

    let r = h.record(&a, args).await;
    assert_eq!(r["duplicate"], false);
    assert_eq!((h.rows(), h.events()), (1, 1));
    h.verify_ledger();
}

/// Property 1: a replay with the identical payload is one row, `duplicate:
/// true` and no second ledger event; a different payload is
/// `idempotency_conflict` and writes nothing.
#[tokio::test]
async fn a_replayed_key_is_a_duplicate_and_a_changed_payload_is_a_conflict() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let args = with(
        &spend("agent-a-0001:run-1:1"),
        json!({ "run_id": "run-1", "input_tokens": 10, "cost_usd": "1.00" }),
    );
    let first = h.record(&a, args.clone()).await;
    assert_eq!(first["duplicate"], false);

    let again = h.record(&a, args.clone()).await;
    assert_eq!(again["duplicate"], true);
    assert_eq!(again["cost_event_id"], first["cost_event_id"]);
    assert_eq!(again["ledger_ulid"], first["ledger_ulid"]);
    assert_eq!((h.rows(), h.events()), (1, 1), "a replay writes nothing");

    // The same amount as a JSON number is the same payload.
    let number = h.record(&a, with(&args, json!({ "cost_usd": 1.0 }))).await;
    assert_eq!(number["duplicate"], true);

    for changed in [
        json!({ "input_tokens": 11 }),
        json!({ "cost_usd": "1.000001" }),
        json!({ "cost_complete": false }),
        json!({ "billing": "subscription" }),
        json!({ "run_id": "run-2" }),
        json!({ "attempt": 2 }),
    ] {
        let e = h.err(&a, "cost_record", with(&args, changed.clone())).await;
        assert_eq!(reason(&e), "idempotency_conflict", "{changed}");
        assert_eq!((h.rows(), h.events()), (1, 1), "a conflict writes nothing ({changed})");
    }
    // Another principal of the same organization reusing the key conflicts.
    let b = agent("builder-2", DEFAULT_ORG, Some("agent-b-0002"));
    let e = h.err(&b, "cost_record", args).await;
    assert_eq!(reason(&e), "idempotency_conflict");
    assert_eq!((h.rows(), h.events()), (1, 1));
    h.verify_ledger();
}

/// Property 2: once any attempt of a run is incomplete, the run stays
/// incomplete, whatever later attempts report; an unpriced api report is
/// incomplete, never $0.
#[tokio::test]
async fn cost_complete_false_is_sticky_per_run() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let att = |run: &str, n: i64, cost: &str, complete: bool| {
        with(
            &spend(&format!("{run}:{n}")),
            json!({ "run_id": run, "attempt": n, "cost_usd": cost, "cost_complete": complete }),
        )
    };
    h.record(&a, att("run-s", 1, "0.50", true)).await;
    h.record(&a, att("run-s", 2, "0.25", false)).await;
    h.record(&a, att("run-s", 3, "0.10", true)).await;
    h.record(&a, att("run-p", 1, "0.20", true)).await;
    h.record(&a, att("run-p", 2, "0.30", true)).await;
    let unpriced =
        h.record(&a, with(&spend("run-u:1"), json!({ "run_id": "run-u", "output_tokens": 7 }))).await;
    let (.., cost, complete, _, _) = h.row(unpriced["cost_event_id"].as_str().unwrap());
    assert_eq!((cost, complete), (None, 0), "no dollars on api billing is recorded incomplete");

    let r = h.rollup(&a, json!({ "group_by": "run" })).await;
    let s = group(&r, json!("run-s"));
    assert_eq!(s["events"], 3);
    assert_eq!(s["runs"], 1);
    assert_eq!(s["cost_complete"], false, "the last attempt's true must not clear it: {s}");
    assert_eq!(s["unknown_cost_runs"], 1);
    assert_eq!(s["classes"]["unknown_cost"], 1);
    assert_eq!(s["classes"]["priced"], 0);
    assert_eq!(s["priced_microusd"], 850_000, "known dollars still count");
    let p = group(&r, json!("run-p"));
    assert_eq!((p["cost_complete"].clone(), p["classes"]["priced"].clone()), (json!(true), json!(1)));
    assert_eq!(p["priced_microusd"], 500_000);
    let u = group(&r, json!("run-u"));
    assert_eq!((u["cost_complete"].clone(), u["priced_microusd"].clone()), (json!(false), json!(0)));
    let t = &r["totals"];
    assert_eq!((t["runs"].clone(), t["unknown_cost_runs"].clone()), (json!(3), json!(2)));
    assert_eq!(t["cost_complete"], false);
}

/// Once any event of a run is billed api, a later subscription or local
/// report cannot reclassify the run, and its reported dollars count.
#[tokio::test]
async fn api_billing_is_sticky_per_run() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let ev = |run: &str, n: i64, billing: &str, cost: &str| {
        with(
            &spend(&format!("{run}:{n}")),
            json!({ "run_id": run, "attempt": n, "billing": billing, "cost_usd": cost, "input_tokens": 1 }),
        )
    };
    h.record(&a, ev("run-x", 1, "api", "1.00")).await;
    h.record(&a, ev("run-x", 2, "subscription", "0.40")).await;
    h.record(&a, ev("run-z", 1, "local", "0.05")).await;
    h.record(&a, ev("run-z", 2, "api", "0.10")).await;
    h.record(&a, ev("run-y", 1, "subscription", "0.30")).await;

    let r = h.rollup(&a, json!({ "group_by": "billing" })).await;
    assert_eq!(keys(&r), [json!("api"), json!("subscription")], "{r}");
    let api = group(&r, json!("api"));
    assert_eq!(api["runs"], 2);
    assert_eq!(api["events"], 4);
    assert_eq!(api["classes"]["priced"], 2);
    assert_eq!(api["priced_microusd"], 1_550_000, "the later subscription and local dollars count");
    let sub = group(&r, json!("subscription"));
    assert_eq!(sub["classes"]["subscription"], 1);
    assert_eq!(sub["priced_microusd"], 0, "a subscription run charges $0");
    assert_eq!(sub["input_tokens"], 1, "tokens are tracked");
    assert_eq!(sub["cost_complete"], true);

    let runs = h.rollup(&a, json!({ "group_by": "run" })).await;
    assert_eq!(group(&runs, json!("run-x"))["classes"]["priced"], 1);
    assert_eq!(group(&runs, json!("run-x"))["classes"]["subscription"], 0);
}

#[tokio::test]
async fn rollups_group_by_session_and_task() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let t1 = h.task(&a, "first").await;
    let t2 = h.task(&a, "second").await;
    let ev = |key: &str, session: Value, task: Value, tokens: i64| {
        with(
            &spend(key),
            json!({ "session_id": session, "task_id": task, "input_tokens": tokens, "cost_usd": "0.01" }),
        )
    };
    h.record(&a, ev("k1", json!("s1"), json!(t1), 100)).await;
    h.record(&a, ev("k2", json!("s1"), json!(t2), 10)).await;
    h.record(&a, ev("k3", json!("s2"), json!(t1), 1)).await;
    h.record(&a, ev("k4", Value::Null, Value::Null, 1000)).await;

    let s = h.rollup(&a, json!({ "group_by": "session" })).await;
    assert_eq!(keys(&s), [Value::Null, json!("s1"), json!("s2")]);
    assert_eq!(group(&s, json!("s1"))["input_tokens"], 110);
    assert_eq!(group(&s, json!("s1"))["events"], 2);
    assert_eq!(group(&s, json!("s1"))["priced_microusd"], 20_000);
    assert_eq!(group(&s, json!("s2"))["input_tokens"], 1);
    assert_eq!(group(&s, Value::Null)["input_tokens"], 1000);

    let t = h.rollup(&a, json!({ "group_by": "task" })).await;
    assert_eq!(keys(&t), [Value::Null, json!(t1), json!(t2)]);
    assert_eq!(group(&t, json!(t1))["input_tokens"], 101);
    assert_eq!(group(&t, json!(t2))["input_tokens"], 10);
    assert_eq!(t["totals"]["input_tokens"], 1111);
    assert_eq!(t["totals"]["priced_microusd"], 40_000);

    // A task id that names no task is refused.
    let e = h.err(&a, "cost_record", with(&spend("k5"), json!({ "task_id": 999_999 }))).await;
    assert_eq!(e.code(), "not_found");
}

/// `[since, until)`: an event exactly at `since` is in, exactly at `until`
/// is out; the default window is the current UTC month.
#[tokio::test]
async fn the_window_includes_since_excludes_until_and_defaults_to_the_month() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let r = h.record(&a, with(&spend("w1"), json!({ "cost_usd": "2.00" }))).await;
    let (.., at) = h.row(r["cost_event_id"].as_str().unwrap());

    let incl = h.rollup(&a, json!({ "since": &at, "until": "2999-01-01T00:00:00Z" })).await;
    assert_eq!(incl["totals"]["events"], 1, "an event at since is in");
    let excl = h.rollup(&a, json!({ "since": "2000-01-01T00:00:00Z", "until": &at })).await;
    assert_eq!(excl["totals"]["events"], 0, "an event at until is out");
    assert_eq!(excl["groups"], json!([]));

    let month = h.rollup(&a, json!({})).await;
    assert_eq!(month["totals"]["events"], 1);
    assert_eq!(month["group_by"], "org");
    let (since, until) = (month["since"].as_str().unwrap(), month["until"].as_str().unwrap());
    assert!(since.ends_with("-01T00:00:00+00:00") && until.ends_with("-01T00:00:00+00:00"), "{month}");
    assert!(since <= at.as_str() && at.as_str() < until, "{since} <= {at} < {until}");
    assert_eq!(group(&month, json!(DEFAULT_ORG))["priced_microusd"], 2_000_000);

    for bad in [
        json!({ "since": &at, "until": &at }),
        json!({ "since": "2999-01-01T00:00:00Z", "until": "2000-01-01T00:00:00Z" }),
        json!({ "since": "yesterday" }),
        json!({ "group_by": "principal" }),
    ] {
        assert_eq!(h.err(&a, "cost_rollup", bad.clone()).await.code(), "invalid_argument", "{bad}");
    }
}

/// A caller that is not an operator sees only its own principal's rows; an
/// operator sees the organization's. Only an operator may attribute spend to
/// another principal or record a manual reconcile.
#[tokio::test]
async fn non_operators_see_their_own_spend_and_operators_see_the_organization() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let b = agent("builder-2", DEFAULT_ORG, Some("agent-b-0002"));
    let op = operator();
    h.record(&a, with(&spend("a1"), json!({ "cost_usd": "1.00" }))).await;
    h.record(&a, with(&spend("a2"), json!({ "cost_usd": "1.00" }))).await;
    h.record(&b, with(&spend("b1"), json!({ "cost_usd": "5.00" }))).await;

    let own = h.rollup(&a, json!({ "group_by": "agent" })).await;
    assert_eq!(own["scope"], "own");
    assert_eq!(keys(&own), [json!("agent:agent-a-0001")]);
    assert_eq!(own["totals"]["events"], 2);
    assert_eq!(own["totals"]["priced_microusd"], 2_000_000);

    let all = h.rollup(&op, json!({ "group_by": "agent" })).await;
    assert_eq!(all["scope"], "org");
    assert_eq!(keys(&all), [json!("agent:agent-a-0001"), json!("agent:agent-b-0002")]);
    let gb = group(&all, json!("agent:agent-b-0002"));
    assert_eq!(
        (gb["principal_id"].clone(), gb["agent_label"].clone()),
        (json!("agent-b-0002"), json!("builder-2"))
    );
    assert_eq!(all["totals"]["priced_microusd"], 7_000_000);

    // Naming another principal: refused for an agent, recorded for an operator.
    let behalf = with(
        &spend("op-b1"),
        json!({ "principal_kind": "agent", "principal_id": "agent-b-0002", "agent_label": "builder-2", "cost_usd": "0.50" }),
    );
    let e = h.err(&a, "cost_record", behalf.clone()).await;
    assert_eq!(reason(&e), "operator_authorization_required");
    let r = h.record(&op, behalf).await;
    let (_, kind, pid, label, ..) = h.row(r["cost_event_id"].as_str().unwrap());
    assert_eq!((kind.as_str(), pid.as_str(), label.as_str()), ("agent", "agent-b-0002", "builder-2"));
    let (_, originator, _) = h.event(r["ledger_ulid"].as_str().unwrap());
    assert_eq!(originator.as_deref(), Some("operator"), "the event names who recorded it");
    let partial = with(&spend("op-b2"), json!({ "principal_id": "agent-b-0002" }));
    assert_eq!(h.err(&op, "cost_record", partial).await.code(), "invalid_argument");

    // A manual reconcile is the operator's.
    let reconcile = with(&spend("rec-1"), json!({ "source": "manual_reconcile", "cost_usd": "3.00" }));
    let e = h.err(&a, "cost_record", reconcile.clone()).await;
    assert_eq!(reason(&e), "operator_authorization_required");
    h.record(&op, reconcile).await;
    assert_eq!(h.rows(), 5);
    let b_own = h.rollup(&b, json!({})).await;
    assert_eq!(b_own["totals"]["events"], 2, "builder-2 sees its own and the spend attributed to it");
}

/// A caller whose credential names no principal id is attributed by label:
/// `agent` for an agent or an unauthenticated local caller, `user` for a
/// verified person. Such a caller that is not an operator still sees only
/// its own rows.
#[tokio::test]
async fn a_caller_without_a_principal_id_is_attributed_by_label() {
    let h = H::single();
    let local = Caller::local("local", Transport::Stdio);
    let op = operator();
    let plain = agent("builder-3", DEFAULT_ORG, None);
    for (who, key, want) in [(&local, "l1", "agent"), (&op, "o1", "user"), (&plain, "p1", "agent")] {
        let r = h.record(who, with(&spend(key), json!({ "cost_usd": "0.10" }))).await;
        let (_, kind, pid, label, ..) = h.row(r["cost_event_id"].as_str().unwrap());
        assert_eq!(
            (kind.as_str(), pid.as_str(), label.as_str()),
            (want, who.label.as_str(), who.label.as_str())
        );
    }
    let mine = h.rollup(&local, json!({ "group_by": "agent" })).await;
    assert_eq!(mine["scope"], "own");
    assert_eq!(keys(&mine), [json!("agent:local")]);
    assert_eq!(h.rollup(&op, json!({})).await["totals"]["events"], 3);
}

/// Property 4: two organizations. A foreign task answers exactly like a
/// missing one, idempotency keys and runs are per organization, rollups never
/// cross, and a row's organization cannot change.
#[tokio::test]
async fn organizations_are_isolated() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let bb = agent("builder-1", ORG_B, Some("agent-b-9001"));
    let op = operator();
    let task_a = h.task(&a, "default org task").await;

    let shared = with(
        &spend("shared-key"),
        json!({ "run_id": "shared-run", "cost_usd": "1.00", "cost_complete": false }),
    );
    let ra = h.record(&a, shared.clone()).await;
    // The same key in another organization is a new row, not a replay.
    let rb = h.record(&bb, with(&shared, json!({ "cost_complete": true }))).await;
    assert_eq!(rb["duplicate"], false);
    assert_ne!(rb["cost_event_id"], ra["cost_event_id"]);
    assert_eq!(h.rows(), 2);
    let (b_org, ..) = h.row(rb["cost_event_id"].as_str().unwrap());
    assert_eq!(b_org, ORG_B);
    let (ev_org, _, p) = h.event(rb["ledger_ulid"].as_str().unwrap());
    assert_eq!((ev_org.as_str(), p["org_id"].clone()), (ORG_B, json!(ORG_B)));
    assert_eq!(p["actor"], json!({ "org_id": ORG_B, "kind": "agent", "id": "agent-b-9001" }));

    // The default organization's incomplete run with the same id does not
    // make organization B's run incomplete.
    let b_runs = h.rollup(&bb, json!({ "group_by": "run" })).await;
    assert_eq!(keys(&b_runs), [json!("shared-run")]);
    assert_eq!(group(&b_runs, json!("shared-run"))["cost_complete"], true);
    assert_eq!(b_runs["totals"]["events"], 1);
    assert_eq!(b_runs["org_id"], ORG_B);
    let a_runs = h.rollup(&a, json!({ "group_by": "run" })).await;
    assert_eq!(group(&a_runs, json!("shared-run"))["cost_complete"], false);
    let org_wide = h.rollup(&op, json!({ "group_by": "org" })).await;
    assert_eq!(keys(&org_wide), [json!(DEFAULT_ORG)], "an operator's rollup stays in its organization");
    assert_eq!(org_wide["totals"]["events"], 1);

    // A foreign task answers exactly like a missing one.
    let foreign = h.err(&bb, "cost_record", with(&spend("t-foreign"), json!({ "task_id": task_a }))).await;
    let missing = h.err(&bb, "cost_record", with(&spend("t-missing"), json!({ "task_id": 999_999 }))).await;
    assert_eq!(foreign.to_json(), missing.to_json());
    assert_eq!(foreign.code(), "not_found");
    h.record(&a, with(&spend("t-own"), json!({ "task_id": task_a }))).await;

    // A row's organization cannot change, and an unknown one is refused.
    let moved = h
        .hub
        .db()
        .write(|tx| Ok(tx.execute("UPDATE cost_events SET org_id = 'org-b' WHERE org_id = 'default'", [])?));
    // Both the generated `cost_events_org_immutable` trigger and the
    // append-only trigger refuse it; either may fire first.
    let moved = moved.unwrap_err().to_string();
    assert!(moved.contains("org_id cannot change") || moved.contains("append-only"), "{moved}");
    let unknown = h.hub.db().write(|tx| {
        Ok(tx.execute(
            "INSERT INTO cost_events (id, org_id, principal_kind, principal_id, agent_label, idempotency_key, \
             source, billing, recorded_at, ledger_ulid) VALUES ('x', 'missing-org', 'agent', 'a', 'a', 'k', \
             'harness_reported', 'api', '2026-01-01T00:00:00+00:00', 'u')",
            [],
        )?)
    });
    assert!(unknown.unwrap_err().to_string().contains("unknown organization"));
    let overrides = h.hub.db().write(|tx| {
        Ok(tx.execute(
            "INSERT INTO budget_overrides (id, org_id, budget_name, scope_kind, scope_id, extra_microusd, reason, \
             approval_id, granted_by_kind, granted_by_id, created_at, expires_at, ledger_ulid) VALUES ('o', \
             'missing-org', 'cap', 'org', 'missing-org', 1, 'r', 1, 'user', 'u', '2026-01-01T00:00:00+00:00', \
             '2026-01-02T00:00:00+00:00', 'u')",
            [],
        )?)
    });
    assert!(overrides.unwrap_err().to_string().contains("unknown organization"));
    for trigger in [
        "cost_events_org_exists",
        "cost_events_org_immutable",
        "budget_overrides_org_exists",
        "budget_overrides_org_immutable",
    ] {
        let n = h.count(&format!(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = '{trigger}'"
        ));
        assert_eq!(n, 1, "{trigger}");
    }
    h.verify_ledger();
}

#[tokio::test]
async fn money_is_integer_micro_usd_and_overflow_is_refused() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    for (i, bad) in [
        json!({ "cost_usd": "10000000000000" }),
        json!({ "cost_usd": "-1" }),
        json!({ "cost_usd": -1 }),
        json!({ "cost_usd": "1e3" }),
        json!({ "cost_usd": "" }),
        json!({ "input_tokens": -1 }),
        json!({ "attempt": 0 }),
        json!({ "run_id": "has space" }),
        json!({ "model": "model with spaces" }),
        // One money argument: an integer micro-USD argument is unknown.
        json!({ "cost_microusd": 5 }),
    ]
    .into_iter()
    .enumerate()
    {
        let e = h.err(&a, "cost_record", with(&spend(&format!("bad-{i}")), bad.clone())).await;
        assert_eq!(e.code(), "invalid_argument", "{bad}: {e:?}");
    }
    assert_eq!((h.rows(), h.events()), (0, 0));

    let tiny = h.record(&a, with(&spend("tiny"), json!({ "cost_usd": "0.0000001" }))).await;
    let (.., cost, _, _, _) = h.row(tiny["cost_event_id"].as_str().unwrap());
    assert_eq!(cost, Some(1), "sub-microdollar spend rounds up");
    let max = h.record(&a, with(&spend("max"), json!({ "cost_usd": "9223372036854.775807" }))).await;
    let (.., cost, _, _, _) = h.row(max["cost_event_id"].as_str().unwrap());
    assert_eq!(cost, Some(i64::MAX));
    // The total no longer fits: refused, never wrapped.
    let e = h.err(&a, "cost_rollup", json!({})).await;
    assert_eq!(reason(&e), "cost_overflow");
}

/// Research may read rollups but not record; the public surface has neither.
#[tokio::test]
async fn profiles_expose_rollups_to_research_and_nothing_to_public() {
    let h = H::new();
    // The reviewer surface reads and reviews: rollups yes, recording no.
    let reviewer =
        Caller { profile: Profile::Reviewer, ..agent("reviewer-1", DEFAULT_ORG, Some("agent-w-0001")) };
    h.rollup(&reviewer, json!({})).await;
    let e = h.err(&reviewer, "cost_record", spend("w1")).await;
    assert_eq!(reason(&e), "profile_denied", "{e:?}");
    assert!(!Profile::Reviewer.allows_tool("cost_record"));
    assert!(Profile::Reviewer.allows_tool("cost_rollup"));
    // Lead keeps the developer surface.
    assert!(Profile::Lead.allows_tool("cost_record"));
    let lead = Caller { profile: Profile::Lead, ..agent("lead-1", DEFAULT_ORG, Some("agent-l-0001")) };
    h.record(&lead, spend("l1")).await;
    assert_eq!(h.rows(), 1);
    let research =
        Caller { profile: Profile::Research, ..agent("researcher-1", DEFAULT_ORG, Some("agent-r-0001")) };
    h.rollup(&research, json!({})).await;
    h.err(&research, "cost_record", spend("r1")).await;
    let public = Caller { profile: Profile::Public, ..agent("visitor-1", DEFAULT_ORG, Some("agent-v-0001")) };
    h.err(&public, "cost_rollup", json!({})).await;
    h.err(&public, "cost_record", spend("p1")).await;
    assert_eq!(h.rows(), 1);
    assert!(!Profile::Research.allows_tool("cost_record"));
    for p in [Profile::Public, Profile::RemoteAssistant, Profile::RemoteVaultCurator, Profile::AcpSession] {
        assert!(!p.allows_tool("cost_record") && !p.allows_tool("cost_rollup"), "{p:?}");
    }
}

/// `cost_events` is append-only: an `UPDATE` and a `DELETE` are refused.
#[tokio::test]
async fn cost_events_refuse_updates_and_deletes() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    h.record(&a, with(&spend("ao-1"), json!({ "cost_usd": "1.00" }))).await;
    for sql in ["UPDATE cost_events SET cost_microusd = 0", "DELETE FROM cost_events"] {
        let e = h.hub.db().write(|tx| Ok(tx.execute(sql, [])?)).unwrap_err().to_string();
        assert!(e.contains("append-only"), "{sql}: {e}");
    }
    assert_eq!(h.rows(), 1);
    assert_eq!(h.count("SELECT cost_microusd FROM cost_events"), 1_000_000);
}

/// An event explicitly recorded `cost_complete: false` keeps its run
/// incomplete whatever the billing; a subscription or local run still
/// charges $0.
#[tokio::test]
async fn an_explicitly_incomplete_subscription_or_local_run_stays_incomplete() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    for (run, billing) in [("run-sub", "subscription"), ("run-loc", "local")] {
        for (n, complete) in [(1, true), (2, false), (3, true)] {
            let args = json!({ "run_id": run, "attempt": n, "billing": billing, "cost_complete": complete });
            h.record(&a, with(&spend(&format!("{run}:{n}")), args)).await;
        }
    }
    h.record(&a, with(&spend("run-ok:1"), json!({ "run_id": "run-ok", "billing": "local" }))).await;
    let r = h.rollup(&a, json!({ "group_by": "run" })).await;
    for run in ["run-sub", "run-loc"] {
        let g = group(&r, json!(run));
        assert_eq!(g["cost_complete"], false, "{run}: {g}");
        assert_eq!(g["incomplete_runs"], 1, "{run}");
        assert_eq!(g["priced_microusd"], 0, "{run}");
    }
    assert_eq!(group(&r, json!("run-sub"))["classes"]["subscription"], 1);
    assert_eq!(group(&r, json!("run-loc"))["classes"]["local"], 1);
    assert_eq!(group(&r, json!("run-ok"))["cost_complete"], true);
    assert_eq!(r["totals"]["incomplete_runs"], 2);
    assert_eq!(r["totals"]["cost_complete"], false);
}

/// A principal id containing `:` stays whole in an `agent` group.
#[tokio::test]
async fn an_agent_group_keeps_a_principal_id_with_colons() {
    let h = H::new();
    let op = operator();
    let args = json!({
        "principal_kind": "node", "principal_id": "node:rack-2:7", "agent_label": "runner-7", "cost_usd": "0.50",
    });
    h.record(&op, with(&spend("colon-1"), args)).await;
    let r = h.rollup(&op, json!({ "group_by": "agent" })).await;
    let g = group(&r, json!("node:node:rack-2:7"));
    assert_eq!(g["principal_kind"], "node");
    assert_eq!(g["principal_id"], "node:rack-2:7");
    assert_eq!(g["agent_label"], "runner-7");
}

/// The run fence: a `run_id` belongs to the principal that first recorded
/// under it in the organization. Another principal's report under it is
/// refused (`run_fenced`, naming no principal) and writes nothing; the
/// holder keeps recording; an operator may record into the run for a named
/// principal, and such a row still never merges the two principals' runs.
#[tokio::test]
async fn a_run_id_is_fenced_to_the_principal_that_holds_it() {
    let h = H::new();
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let b = agent("builder-2", DEFAULT_ORG, Some("agent-b-0002"));
    let op = operator();
    let sub = |key: &str, n: i64| {
        with(
            &spend(key),
            json!({ "run_id": "main", "attempt": n, "billing": "subscription", "cost_usd": "2.00", "input_tokens": 10 }),
        )
    };
    h.record(&b, sub("b:main:1", 1)).await;

    // A non-operator cannot record into another principal's run.
    let hostile = with(&spend("a:main:1"), json!({ "run_id": "main", "cost_complete": false }));
    let e = h.err(&a, "cost_record", hostile.clone()).await;
    assert_eq!(reason(&e), "run_fenced", "{e:?}");
    let text = e.to_json().to_string();
    assert!(
        !text.contains("agent-b-0002") && !text.contains("builder-2"),
        "the refusal names no principal: {text}"
    );
    assert_eq!((h.rows(), h.events()), (1, 1), "a fenced report writes nothing");
    // The holder keeps recording into its own run, and a run id of another
    // organization never fences this one.
    h.record(&b, sub("b:main:2", 2)).await;
    h.record(
        &agent("builder-1", ORG_B, Some("agent-x-9001")),
        with(&spend("x:main:1"), json!({ "run_id": "main" })),
    )
    .await;

    // An operator may record for a named principal: into the holder's run,
    // and (the fence waived) into it for another principal.
    let named = |key: &str, id: &str, label: &str, extra: Value| {
        with(
            &with(
                &spend(key),
                json!({ "principal_kind": "agent", "principal_id": id, "agent_label": label }),
            ),
            extra,
        )
    };
    let r = h
        .record(
            &op,
            named(
                "op:b:main:3",
                "agent-b-0002",
                "builder-2",
                json!({ "run_id": "main", "attempt": 3, "billing": "subscription" }),
            ),
        )
        .await;
    let (_, _, pid, ..) = h.row(r["cost_event_id"].as_str().unwrap());
    assert_eq!(pid, "agent-b-0002");
    h.record(
        &op,
        named(
            "op:a:main:1",
            "agent-a-0001",
            "builder-1",
            json!({ "run_id": "main", "cost_complete": false }),
        ),
    )
    .await;
    assert_eq!(h.rows(), 5);
    // The operator's row for A does not hand A the run: A is still fenced.
    assert_eq!(reason(&h.err(&a, "cost_record", hostile).await), "run_fenced");

    // B's run stays subscription and complete, its notional dollars
    // uncounted, in B's own scope and in the operator's.
    for who in [&b, &op] {
        let r = h.rollup(who, json!({ "group_by": "billing" })).await;
        let s = group(&r, json!("subscription"));
        assert_eq!(s["runs"], 1, "{}: {r}", who.label);
        assert_eq!(s["events"], 3, "{}", who.label);
        assert_eq!(s["cost_complete"], true, "{}: {s}", who.label);
        assert_eq!(s["priced_microusd"], 0, "{}", who.label);
        assert_eq!(s["classes"]["subscription"], 1, "{}", who.label);
    }
    let own = h.rollup(&b, json!({ "group_by": "run" })).await;
    assert_eq!(keys(&own), [json!("main")]);
    assert_eq!(own["totals"]["runs"], 1);
    assert_eq!(own["totals"]["cost_complete"], true);
    let all = h.rollup(&op, json!({ "group_by": "run" })).await;
    let main = group(&all, json!("main"));
    assert_eq!(main["runs"], 2, "two principals' runs are counted apart: {main}");
    assert_eq!(main["incomplete_runs"], 1);
    assert_eq!(main["classes"]["subscription"], 1);
    assert_eq!(main["classes"]["unknown_cost"], 1);
    h.verify_ledger();
}

/// Rows written around the tool (a legacy or imported row, or one an
/// operator wrote) under another principal with the same `run_id` never
/// change the holder's run: run state is keyed by principal and `run_id`.
#[tokio::test]
async fn another_principals_rows_under_the_same_run_id_never_change_a_run() {
    let h = H::new();
    let b = agent("builder-2", DEFAULT_ORG, Some("agent-b-0002"));
    let op = operator();
    h.record(
        &b,
        with(
            &spend("b:main:1"),
            json!({ "run_id": "main", "billing": "subscription", "cost_usd": "2.00", "input_tokens": 10 }),
        ),
    )
    .await;
    // Agent A's api-billed rows under the same run id, one incomplete,
    // seeded below the tool and outside the current month, so in a monthly
    // rollup only run history could reach them.
    h.sql(
        "INSERT INTO cost_events (id, org_id, principal_kind, principal_id, agent_label, run_id, idempotency_key, \
         source, billing, cost_microusd, cost_complete, input_tokens, recorded_at, ledger_ulid) VALUES \
         ('seed-a-1', 'default', 'agent', 'agent-a-0001', 'builder-1', 'main', 'seed-a-1', 'harness_reported', \
         'api', 3000000, 0, 5, '2000-06-01T00:00:00+00:00', 'seed-ulid-1'), \
         ('seed-a-2', 'default', 'agent', 'agent-a-0001', 'builder-1', 'main', 'seed-a-2', 'harness_reported', \
         'api', 1000000, 1, 5, '2999-06-01T00:00:00+00:00', 'seed-ulid-2');",
    );
    let wide = json!({ "since": "2000-01-01T00:00:00Z", "until": "3000-01-01T00:00:00Z" });
    let month = json!({});

    for (who, window) in [(&b, &month), (&op, &month), (&b, &wide)] {
        let r = h.rollup(who, with(window, json!({ "group_by": "billing" }))).await;
        let s = group(&r, json!("subscription"));
        assert_eq!(s["runs"], 1, "{}: {r}", who.label);
        assert_eq!(s["events"], 1, "{}", who.label);
        assert_eq!(s["cost_complete"], true, "{}: {s}", who.label);
        assert_eq!(s["unknown_cost_runs"], 0, "{}", who.label);
        assert_eq!(s["priced_microusd"], 0, "B's notional dollars are not charged ({})", who.label);
        assert_eq!(s["classes"]["subscription"], 1, "{}", who.label);
    }
    let own = h.rollup(&b, with(&wide, json!({ "group_by": "run" }))).await;
    assert_eq!(own["totals"]["events"], 1, "B's own scope has only B's row");
    assert_eq!(
        (own["totals"]["runs"].clone(), own["totals"]["cost_complete"].clone()),
        (json!(1), json!(true))
    );

    let all = h.rollup(&op, with(&wide, json!({ "group_by": "run" }))).await;
    let main = group(&all, json!("main"));
    assert_eq!(main["events"], 3);
    assert_eq!(main["runs"], 2, "counted per principal and run: {main}");
    assert_eq!(main["classes"]["subscription"], 1);
    assert_eq!(main["classes"]["unknown_cost"], 1, "A's run keeps its own sticky incompleteness");
    assert_eq!(main["incomplete_runs"], 1);
    assert_eq!(main["priced_microusd"], 4_000_000, "only A's api dollars are charged");
    let billing = h.rollup(&op, with(&wide, json!({ "group_by": "billing" }))).await;
    assert_eq!(keys(&billing), [json!("api"), json!("subscription")], "{billing}");
    assert_eq!(group(&billing, json!("api"))["runs"], 1);
    assert_eq!(group(&billing, json!("api"))["events"], 2);
}

// --- Slice S2 (task #3078): policy.yaml budgets, budget_status, warnings, overrides ---

struct PolicyHub {
    h: H,
    _dir: tempfile::TempDir,
    policy_path: std::path::PathBuf,
}

impl PolicyHub {
    fn new(policy_yaml: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        std::fs::write(&policy_path, policy_yaml).unwrap();
        let mut cfg = Config::for_home(dir.path());
        cfg.policy_file = Some(policy_path.clone());
        cfg.human_identities = vec!["operator".into()];
        let hub = Hub::in_memory(cfg).unwrap();
        add_org(&hub, ORG_B);
        Self { h: H { hub, reg: builtin_registry() }, _dir: dir, policy_path }
    }

    fn set_policy(&self, yaml: &str) {
        std::fs::write(&self.policy_path, yaml).unwrap();
        ua_tools::policy::invalidate(&self.policy_path);
    }

    async fn bound(&self, label: &str, org: &str) -> Caller {
        let plain = agent(label, org, None);
        self.h.ok(&plain, "agent_heartbeat", json!({})).await;
        let (l, o) = (label.to_string(), org.to_string());
        let id: String = self
            .h
            .hub
            .db()
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT agent_id FROM agents WHERE label = ?1 AND org_id = ?2",
                    [&l, &o],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        agent(label, org, Some(&id))
    }
}

fn budget_entry<'a>(status: &'a Value, name: &str) -> &'a Value {
    status["budgets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["budget_name"] == name)
        .unwrap_or_else(|| panic!("budget {name:?} missing from {status}"))
}

#[tokio::test]
async fn malformed_policy_budgets_fail_closed_across_every_org() {
    let bad_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: bad-org-lifetime
    scope: org
    period: lifetime
    limit_usd: "10.00"
"#;
    let ph = PolicyHub::new(bad_yaml);
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let b = agent("builder-b", ORG_B, Some("agent-b-0001"));

    // Both organizations fail closed with `policy_unavailable` on governed calls.
    for who in [&a, &b] {
        let e1 = ph.h.err(who, "budget_status", json!({})).await;
        assert_eq!(reason(&e1), "policy_unavailable", "{}: {e1:?}", who.label);
        let e2 = ph.h.err(who, "cost_record", spend("k-fail")).await;
        assert_eq!(reason(&e2), "policy_unavailable", "{}: {e2:?}", who.label);
    }

    // Also reject unknown keys and reserve > limit fail-closed.
    ph.set_policy(
        r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: bad-unknown
    scope: org
    period: day
    limit_usd: "10.00"
    mystery_field: true
"#,
    );
    assert_eq!(reason(&ph.h.err(&a, "budget_status", json!({})).await), "policy_unavailable");

    ph.set_policy(
        r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: bad-reserve
    scope: org
    period: day
    limit_usd: "10.00"
    run_reserve_usd: "15.00"
"#,
    );
    assert_eq!(reason(&ph.h.err(&a, "budget_status", json!({})).await), "policy_unavailable");
}

#[tokio::test]
async fn budget_status_reports_committed_open_runs_and_uncovered_unknown_runs() {
    let policy_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: org-monthly-zero-reserve
    scope: org
    org_id: default
    period: month
    limit_usd: "10.00"
    warn_pct: 80
    action: block
  - name: builder-daily-reserved
    scope: agent
    org_id: default
    agents: ["builder-*"]
    period: day
    limit_usd: "10.00"
    warn_pct: 50
    run_reserve_usd: "2.00"
    action: block
  - name: task-lifetime
    scope: task
    period: lifetime
    limit_usd: "5.00"
    warn_pct: 60
    run_reserve_usd: "1.00"
    action: warn
"#;
    let ph = PolicyHub::new(policy_yaml);
    let a = ph.bound("builder-1", DEFAULT_ORG).await;
    let aid = a.principal_id.clone().unwrap();
    let op = operator();

    let task_id = ph.h.ok(&a, "task_add", json!({ "title": "Budgeted work" })).await["id"].as_i64().unwrap();

    // 1. Record a priced api run ($3.00) on task_id.
    ph.h.record(&a, with(&spend("r1:1"), json!({ "run_id": "r1", "task_id": task_id, "cost_usd": "3.00" })))
        .await;

    // 2. Record an incomplete unknown-cost run with partial known spend ($0.50 on attempt 1,
    //    unpriced attempt 2 -> sticky unknown_cost).
    ph.h.record(&a, with(&spend("r2:1"), json!({ "run_id": "r2", "task_id": task_id, "cost_usd": "0.50" })))
        .await;
    ph.h.record(
        &a,
        with(
            &spend("r2:2"),
            json!({ "run_id": "r2", "task_id": task_id, "attempt": 2, "cost_complete": false }),
        ),
    )
    .await;

    // 3. Record a subscription run ($99 notional) -> $0 budget charge.
    ph.h.record(
        &a,
        with(
            &spend("r3:1"),
            json!({ "run_id": "r3", "task_id": task_id, "billing": "subscription", "cost_usd": "99.00" }),
        ),
    )
    .await;

    // 4. Seed one active open dispatch_run (`run-open-1`) with no cost events yet.
    ph.h.sql(&format!(
        "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, created_at, updated_at, org_id, agent_id) \
         VALUES ('run-open-1', {task_id}, 'builder-1', 'running', 'builder-1', \
                 '2026-12-15T00:00:00+00:00', '2026-12-15T00:00:00+00:00', 'default', '{aid}');"
    ));

    let st = ph.h.ok(&a, "budget_status", json!({ "task_id": task_id })).await;

    // Zero-reserve org budget: committed = $3.50, uncovered_unknown_runs = 1, uncovered_unknown_microusd = $0.50.
    let org_b = budget_entry(&st, "org-monthly-zero-reserve");
    assert_eq!(org_b["committed_microusd"], 3_500_000, "{org_b}");
    assert_eq!(org_b["limit_microusd"], 10_000_000);
    assert_eq!(org_b["effective_limit_microusd"], 10_000_000);
    assert_eq!(org_b["remaining_microusd"], 6_500_000);
    assert_eq!(org_b["open_run_reserve_microusd"], 0);
    assert_eq!(org_b["uncovered_unknown_runs"], 1, "CTO bar item 6: {org_b}");
    assert_eq!(org_b["uncovered_unknown_microusd"], 500_000, "CTO bar item 6: {org_b}");
    assert_eq!(org_b["state"], "ok");

    // Reserved agent budget ($2.00 reserve):
    // recorded_known ($3.50) + 1 unknown finished run * $2.00 + 1 open run * $2.00 = $7.50 -> warning (>= 50%).
    let ag_b = budget_entry(&st, "builder-daily-reserved");
    assert_eq!(ag_b["committed_microusd"], 7_500_000, "{ag_b}");
    assert_eq!(ag_b["open_run_reserve_microusd"], 2_000_000, "{ag_b}");
    assert_eq!(ag_b["uncovered_unknown_runs"], 0, "reserved budget covers unknown runs: {ag_b}");
    assert_eq!(ag_b["uncovered_unknown_microusd"], 0, "{ag_b}");
    assert_eq!(ag_b["state"], "warning");

    // Task lifetime budget ($5.00 limit, $1.00 reserve):
    // $3.50 + $1.00 (unknown r2) + $1.00 (open run-open-1) = $5.50 >= $5.00 -> exhausted!
    let t_b = budget_entry(&st, "task-lifetime");
    assert_eq!(t_b["period_key"], "total");
    assert_eq!(t_b["committed_microusd"], 5_500_000, "{t_b}");
    assert_eq!(t_b["remaining_microusd"], 0);
    assert_eq!(t_b["state"], "exhausted");

    // Non-operator cannot inspect another principal's budget status; operator can.
    let e =
        ph.h.err(&a, "budget_status", json!({ "principal_id": "agent-other", "agent_label": "builder-2" }))
            .await;
    assert_eq!(reason(&e), "operator_authorization_required");
    let op_st =
        ph.h.ok(&op, "budget_status", json!({ "principal_id": aid, "agent_label": "builder-1" })).await;
    assert_eq!(budget_entry(&op_st, "builder-daily-reserved")["committed_microusd"], 7_500_000);
}

#[tokio::test]
async fn cost_record_emits_deduplicated_budget_warnings_per_period_key() {
    let policy_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: org-warn-cap
    scope: org
    org_id: default
    period: month
    limit_usd: "10.00"
    warn_pct: 80
    action: warn
"#;
    let ph = PolicyHub::new(policy_yaml);
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));

    // Below threshold ($5.00 / $10.00 = 50% < 80%): no warning.
    let r1 = ph.h.record(&a, with(&spend("w1"), json!({ "cost_usd": "5.00" }))).await;
    assert_eq!(r1["budget_warnings"], json!([]), "{r1}");
    assert_eq!(ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.warning'"), 0);

    // Unpriced run (sticky unknown_cost) + $3.50 crosses 80% ($8.50 / $10.00):
    // emits exactly ONE `agent.budget.warning` reporting `uncovered_unknown_runs: 1`.
    ph.h.record(&a, with(&spend("w-unk"), json!({ "run_id": "u1", "cost_complete": false }))).await;
    let r2 = ph.h.record(&a, with(&spend("w2"), json!({ "cost_usd": "3.50" }))).await;
    let warns = r2["budget_warnings"].as_array().unwrap();
    assert_eq!(warns.len(), 1, "{r2}");
    assert_eq!(warns[0]["budget_name"], "org-warn-cap");
    assert_eq!(warns[0]["state"], "warning");
    assert_eq!(warns[0]["uncovered_unknown_runs"], 1);
    assert!(warns[0]["ledger_ulid"].is_string(), "first crossing emits ledger event: {r2}");
    assert_eq!(ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.warning'"), 1);

    // Second spend in the same period_key returns the warning summary in response
    // but deduplicates the ledger event (`ledger_ulid: null`, still 1 event row).
    let r3 = ph.h.record(&a, with(&spend("w3"), json!({ "cost_usd": "2.00" }))).await;
    assert_eq!(r3["budget_warnings"][0]["state"], "exhausted", "{r3}");
    assert!(r3["budget_warnings"][0]["ledger_ulid"].is_null(), "deduped in same period_key: {r3}");
    assert_eq!(
        ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.warning'"),
        1,
        "agent.budget.warning must be deduplicated per (org, budget, scope, period_key)"
    );
    ph.h.verify_ledger();
}

#[tokio::test]
async fn budget_override_request_requires_operator_approval_and_revoke_restores_cap() {
    let policy_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: org-cap
    scope: org
    org_id: default
    period: month
    limit_usd: "10.00"
    warn_pct: 80
    action: block
"#;
    let ph = PolicyHub::new(policy_yaml);
    let a = ph.bound("builder-1", DEFAULT_ORG).await;
    let op = operator();
    // A verified non-operator person (`ActorKind::Person`, org member — NOT a hub `ActorKind::Human` operator)
    // and a coordinator-profile agent: neither holds `Authority::Operator`.
    ph.h.sql(
        "INSERT INTO users (id, created_at) VALUES ('user-member-1', '2026-01-01T00:00:00+00:00');
         INSERT INTO org_memberships (org_id, user_id, name, role, added_by, added_at)
         VALUES ('default', 'user-member-1', 'member-human', 'member', 'operator', '2026-01-01T00:00:00+00:00');",
    );
    let plain_person = Caller {
        label: "member-human".into(),
        kind: ActorKind::Person,
        profile: Profile::Coordinator,
        enforce_profile: false,
        session_key: None,
        transport: Transport::Http,
        org_id: DEFAULT_ORG.into(),
        principal_kind: Some(PrincipalKind::User),
        principal_id: Some("user-member-1".into()),
        oauth: None,
    };
    let coord_agent = Caller {
        label: "coord-bot".into(),
        kind: ActorKind::Agent,
        profile: Profile::Coordinator,
        enforce_profile: true,
        session_key: Some("coord-s".into()),
        transport: Transport::Mcp,
        org_id: DEFAULT_ORG.into(),
        principal_kind: None,
        principal_id: None,
        oauth: None,
    };

    // Exhaust the $10.00 cap.
    ph.h.record(&a, with(&spend("ov-1"), json!({ "cost_usd": "10.00" }))).await;
    let before = ph.h.ok(&a, "budget_status", json!({})).await;
    assert_eq!(budget_entry(&before, "org-cap")["state"], "exhausted");

    // 1. Agent calls `budget_override_request` -> parks for human approval.
    let req_args = json!({
        "budget_name": "org-cap",
        "scope_kind": "org",
        "scope_id": "default",
        "extra_usd": "15.00",
        "expires_in_seconds": 3600,
        "reason": "Release emergency headroom"
    });
    let pending = ph.h.err(&a, "budget_override_request", req_args.clone()).await;
    let approval_id = match pending {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };

    // 2. Neither a non-operator person member nor a coordinator agent can approve a budget override.
    for non_op in [&plain_person, &coord_agent] {
        let bad_appr =
            ph.h.err(non_op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
        assert_eq!(bad_appr.code(), "denied", "{}: {bad_appr:?}", non_op.label);
    }

    // 3. Human holding `Authority::Operator` approves it.
    ph.h.ok(&op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;

    // 4. Replaying the exact request consumes the approval receipt and inserts `budget_overrides`.
    let granted = ph.h.ok(&a, "budget_override_request", req_args.clone()).await;
    let override_id = granted["override_id"].as_str().unwrap().to_string();
    assert_eq!(granted["extra_microusd"], 15_000_000, "{granted}");
    assert_eq!(granted["approval_id"], approval_id);
    assert_eq!(
        ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.override_granted'"),
        1
    );

    // 5. Effective limit is now $25.00 ($10 spent -> 40% -> `ok`!).
    let during = ph.h.ok(&a, "budget_status", json!({})).await;
    let b_during = budget_entry(&during, "org-cap");
    assert_eq!(b_during["active_override_microusd"], 15_000_000, "{b_during}");
    assert_eq!(b_during["effective_limit_microusd"], 25_000_000);
    assert_eq!(b_during["remaining_microusd"], 15_000_000);
    assert_eq!(b_during["state"], "ok");

    // 6. Replaying again without a new approval parks a fresh approval (receipt was one-time!).
    let again = ph.h.err(&a, "budget_override_request", req_args).await;
    assert!(matches!(again, UaError::ApprovalRequired { .. }), "{again:?}");

    // 7. Non-operator cannot revoke; operator revokes and cap immediately reverts to `exhausted`.
    let bad_rev = ph.h.err(&a, "budget_override_revoke", json!({ "override_id": override_id })).await;
    assert_eq!(bad_rev.code(), "denied", "{bad_rev:?}");
    let revoked = ph.h.ok(&op, "budget_override_revoke", json!({ "override_id": override_id })).await;
    assert!(revoked["revoked_at"].is_string(), "{revoked}");
    assert_eq!(
        ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.override_revoked'"),
        1
    );

    let after = ph.h.ok(&a, "budget_status", json!({})).await;
    let b_after = budget_entry(&after, "org-cap");
    assert_eq!(b_after["active_override_microusd"], 0, "{b_after}");
    assert_eq!(b_after["effective_limit_microusd"], 10_000_000);
    assert_eq!(b_after["state"], "exhausted");
    ph.h.verify_ledger();
}

#[tokio::test]
async fn budget_overrides_and_status_isolate_two_organizations_and_enforce_profiles() {
    let policy_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: shared-task-cap
    scope: task
    period: lifetime
    limit_usd: "10.00"
  - name: org-a-only
    scope: org
    org_id: default
    period: month
    limit_usd: "20.00"
  - name: org-b-only
    scope: org
    org_id: org-b
    period: month
    limit_usd: "30.00"
"#;
    let ph = PolicyHub::new(policy_yaml);
    let a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let b = agent("builder-b", ORG_B, Some("agent-b-0001"));
    let op = operator();

    let task_a = ph.h.ok(&a, "task_add", json!({ "title": "Org A task" })).await["id"].as_i64().unwrap();

    // Org A sees only `org-a-only`; Org B sees only `org-b-only`.
    let st_a = ph.h.ok(&a, "budget_status", json!({})).await;
    let names_a: Vec<&str> =
        st_a["budgets"].as_array().unwrap().iter().map(|x| x["budget_name"].as_str().unwrap()).collect();
    assert_eq!(names_a, vec!["org-a-only"]);

    let st_b = ph.h.ok(&b, "budget_status", json!({})).await;
    let names_b: Vec<&str> =
        st_b["budgets"].as_array().unwrap().iter().map(|x| x["budget_name"].as_str().unwrap()).collect();
    assert_eq!(names_b, vec!["org-b-only"]);

    // Org B cannot inspect Org A's task budget or request a task override on Org A's task (`not_found`).
    assert_eq!(ph.h.err(&b, "budget_status", json!({ "task_id": task_a })).await.code(), "not_found");
    assert_eq!(
        ph.h.err(
            &b,
            "budget_override_request",
            json!({
                "budget_name": "shared-task-cap",
                "scope_kind": "task",
                "scope_id": task_a.to_string(),
                "extra_usd": "5.00",
                "expires_in_seconds": 3600,
                "reason": "cross-org probe"
            }),
        )
        .await
        .code(),
        "not_found"
    );

    // Org B cannot request an override on `org-a-only` (`not_found`).
    assert_eq!(
        ph.h.err(
            &b,
            "budget_override_request",
            json!({
                "budget_name": "org-a-only",
                "scope_kind": "org",
                "scope_id": "org-b",
                "extra_usd": "5.00",
                "expires_in_seconds": 3600,
                "reason": "wrong org budget"
            }),
        )
        .await
        .code(),
        "not_found"
    );

    // Profile matrix check:
    assert!(Profile::Developer.allows_tool("budget_status"));
    assert!(Profile::Developer.allows_tool("budget_override_request"));
    assert!(!Profile::Developer.allows_tool("budget_override_revoke"));
    assert!(Profile::Research.allows_tool("budget_status"));
    assert!(!Profile::Research.allows_tool("budget_override_request"));
    assert!(Profile::Reviewer.allows_tool("budget_status"));
    assert!(!Profile::Reviewer.allows_tool("budget_override_request"));
    assert!(!Profile::Reviewer.allows_tool("budget_override_revoke"));
    assert!(Profile::Operator.allows_tool("budget_status"));
    assert!(Profile::Operator.allows_tool("budget_override_request"));
    assert!(Profile::Operator.allows_tool("budget_override_revoke"));
    assert!(!Profile::Public.allows_tool("budget_status"));
    assert!(!Profile::AcpSession.allows_tool("budget_status"));
    // Smoke-check operator calling revoke on missing id -> not_found.
    assert_eq!(
        ph.h.err(&op, "budget_override_revoke", json!({ "override_id": "01JF0000000000000000000000" }))
            .await
            .code(),
        "not_found"
    );
}

// ---------------------------------------------------------------------------
// Slice S3 (task #3079): Hard-stop gates, run-scoped halts, and S2 follow-ups
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_task_claims_serialize_against_remaining_budget_headroom() {
    let policy_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: org-headroom
    scope: org
    org_id: default
    period: day
    limit_usd: "10.00"
    run_reserve_usd: "6.00"
    warn_pct: 50
    action: block
"#;
    let ph = PolicyHub::new(policy_yaml);
    let a1 = ph.bound("worker-a", DEFAULT_ORG).await;
    let a2 = ph.bound("worker-b", DEFAULT_ORG).await;
    let t1 = ph.h.task(&a1, "task one").await;
    let t2 = ph.h.task(&a2, "task two").await;
    let t3 = ph.h.task(&a1, "task three").await;

    // Two concurrent task_claim calls race against $10.00 headroom with a $6.00 reserve.
    // BEGIN IMMEDIATE serializes them: exactly one is admitted and the second is refused
    // with `budget_exceeded` and structured §7.2 details.
    let (r1, r2) = tokio::join!(
        ph.h.call(&a1, "task_claim", json!({ "id": t1 })),
        ph.h.call(&a2, "task_claim", json!({ "id": t2 })),
    );
    let (ok_res, err) = match (r1, r2) {
        (Ok(ok), Err(e)) | (Err(e), Ok(ok)) => (ok, e),
        (Ok(a), Ok(b)) => panic!("only one concurrent claim may be admitted; got {a} and {b}"),
        (Err(a), Err(b)) => panic!("one concurrent claim must succeed; got {a:?} and {b:?}"),
    };
    assert_eq!(ok_res["claimed"], true, "{ok_res}");
    assert_eq!(reason(&err), "budget_exceeded", "{err:?}");
    let wire = err.to_json();
    assert_eq!(wire["error"], "denied");
    assert_eq!(wire["reason_code"], "budget_exceeded");
    assert_eq!(wire["details"]["budget"], "org-headroom", "{wire}");
    assert_eq!(wire["details"]["scope"], "org");
    assert_eq!(wire["details"]["committed_microusd"], 6_000_000);
    assert_eq!(wire["details"]["limit_microusd"], 10_000_000);
    assert_eq!(wire["details"]["effective_limit_microusd"], 10_000_000);
    assert_eq!(wire["details"]["reserve_microusd"], 6_000_000);
    assert_eq!(wire["details"]["override_tool"], "budget_override_request");

    // `agent.budget.blocked` committed even though the claim was refused (and deduped on retry).
    assert_eq!(
        ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.blocked'"),
        1,
        "first refusal must persist agent.budget.blocked"
    );

    // `task_update(status="doing")` is gated identically to a new claim and dedupes blocked event.
    let e_upd = ph.h.err(&a1, "task_update", json!({ "id": t3, "status": "doing" })).await;
    assert_eq!(reason(&e_upd), "budget_exceeded", "{e_upd:?}");
    assert_eq!(
        ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.blocked'"),
        1,
        "agent.budget.blocked must deduplicate per (org, budget, scope, period_key)"
    );
    ph.h.verify_ledger();
}

/// Named regression test required by `docs/cost-ledger.md` §10:
/// raising a run-scoped halt cancels that run's queued `node_dispatch` items
/// atomically in the same `BEGIN IMMEDIATE` transaction and blocks claiming
/// them without blocking sibling runs in the same organization.
#[tokio::test]
async fn run_halt_cancels_queued_items_and_blocks_claim_without_blocking_sibling_runs() {
    let policy_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: run-daily-cap
    scope: agent
    org_id: default
    agents: ["worker-halted"]
    period: day
    limit_usd: "5.00"
    warn_pct: 80
    action: block
"#;
    let ph = PolicyHub::new(policy_yaml);
    let halted_agent = ph.bound("worker-halted", DEFAULT_ORG).await;
    let sibling_agent = ph.bound("worker-sibling", DEFAULT_ORG).await;
    let halted_aid = halted_agent.principal_id.clone().unwrap();
    let sibling_aid = sibling_agent.principal_id.clone().unwrap();

    // Register nodes for both agents in the same org (`default`).
    for (who, node) in [(&halted_agent, "node-halted"), (&sibling_agent, "node-sibling")] {
        ph.h.ok(
            who,
            "node_register",
            json!({
                "node": node,
                "facts": {
                    "backends": ["codex"],
                    "worktree_roots": [{ "path": "/tmp", "exists": true }]
                }
            }),
        )
        .await;
    }

    let t_halted = ph.h.task(&halted_agent, "halted run task").await;
    let t_sibling = ph.h.task(&sibling_agent, "sibling run task").await;
    let ts = "2026-12-15T00:00:00+00:00";

    // Seed two live dispatch runs (`run-halted`, `run-sibling`) and queued `node_dispatch`
    // items for both (two queued items for `run-halted`, one for `run-sibling`).
    ph.h.sql(&format!(
        "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, created_at, updated_at, org_id, agent_id)
         VALUES ('run-halted', {t_halted}, 'worker-halted', 'running', 'worker-halted', '{ts}', '{ts}', 'default', '{halted_aid}'),
                ('run-sibling', {t_sibling}, 'worker-sibling', 'running', 'worker-sibling', '{ts}', '{ts}', 'default', '{sibling_aid}');
         INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, settings_source, timeout_s, run_id, task_id, status, created_by, created_at, updated_at, org_id)
         VALUES ('nd-0000000000000001', 'node-halted', 'worker-halted', 'codex', 'p1', '/tmp', 'supervised_default', 60, 'run-halted', {t_halted}, 'queued', 'worker-halted', '{ts}', '{ts}', 'default'),
                ('nd-0000000000000002', 'node-halted', 'worker-halted', 'codex', 'p2', '/tmp', 'supervised_default', 60, 'run-halted', {t_halted}, 'queued', 'worker-halted', '{ts}', '{ts}', 'default'),
                ('nd-0000000000000003', 'node-sibling', 'worker-sibling', 'codex', 'p3', '/tmp', 'supervised_default', 60, 'run-sibling', {t_sibling}, 'queued', 'worker-sibling', '{ts}', '{ts}', 'default');"
    ));

    // In-flight `cost_record` crosses `run-daily-cap` ($5.00 / $5.00) on `run-halted`.
    let rec =
        ph.h.record(
            &halted_agent,
            with(
                &spend("stop-1"),
                json!({ "run_id": "run-halted", "task_id": t_halted, "cost_usd": "5.00" }),
            ),
        )
        .await;
    assert_eq!(rec["budget_stop"], json!(true), "crossing block budget must set budget_stop=true: {rec}");

    // 1. Atomicity: `cost_events`, `agent.cost.recorded`, `dispatch_run_halts`, and
    //    deduplicated `agent.budget.run_stop` are all present together.
    assert_eq!(ph.h.count("SELECT COUNT(*) FROM cost_events WHERE run_id = 'run-halted'"), 1);
    assert_eq!(ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.cost.recorded'"), 1);
    assert_eq!(
        ph.h.count(
            "SELECT COUNT(*) FROM dispatch_run_halts WHERE org_id = 'default' AND run_id = 'run-halted' AND cleared_at IS NULL"
        ),
        1
    );
    assert_eq!(ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.run_stop'"), 1);

    // 2. Both queued items belonging to `run-halted` were cancelled atomically, while
    //    `run-sibling`'s queued item remains `queued`.
    assert_eq!(
        ph.h.count(
            "SELECT COUNT(*) FROM node_dispatch WHERE run_id = 'run-halted' AND status = 'cancelled' AND cancel_requested = 1"
        ),
        2
    );
    assert_eq!(
        ph.h.count(
            "SELECT COUNT(*) FROM node_dispatch WHERE id = 'nd-0000000000000003' AND status = 'queued'"
        ),
        1
    );

    // 3. Global/org `active_halt` is NOT set, while `active_run_halt` sees ONLY `run-halted`.
    ph.h.hub
        .db()
        .read(|c| {
            assert!(ua_store::dispatch_halt::active_halt(c, DEFAULT_ORG)?.is_none());
            assert!(ua_store::dispatch_halt::active_run_halt(c, DEFAULT_ORG, "run-halted")?.is_some());
            assert!(ua_store::dispatch_halt::active_run_halt(c, DEFAULT_ORG, "run-sibling")?.is_none());
            Ok(())
        })
        .unwrap();

    // 4. Even if another queued item exists for `run-halted`, `node_claim` refuses to claim it
    //    while claiming a sibling item on the same node, AND `node-sibling` claims `run-sibling`.
    ph.h.sql(&format!(
        "INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, settings_source, timeout_s, run_id, task_id, status, created_by, created_at, updated_at, org_id)
         VALUES ('nd-0000000000000004', 'node-halted', 'worker-halted', 'codex', 'late', '/tmp', 'supervised_default', 60, 'run-halted', {t_halted}, 'queued', 'worker-halted', '{ts}', '{ts}', 'default');"
    ));
    let claim_halted = ph.h.ok(&halted_agent, "node_claim", json!({ "node": "node-halted" })).await;
    assert!(
        claim_halted["item"].is_null(),
        "node_claim must not claim queued item of a halted run: {claim_halted}"
    );
    let claim_sibling = ph.h.ok(&sibling_agent, "node_claim", json!({ "node": "node-sibling" })).await;
    assert_eq!(
        claim_sibling["item"]["item_id"], "nd-0000000000000003",
        "sibling run in same org must still be claimed: {claim_sibling}"
    );

    // 5. Reaper terminates `run-halted` with `dispatch_halted`/`halt` and stamps `cleared_at`
    //    on `dispatch_run_halts`, leaving `run-sibling` live.
    let sweep = ua_tools::families::dispatch::reaper::reap_expired_leases(&ph.h.hub).unwrap();
    let halted_ids: Vec<&str> =
        sweep["halted"].as_array().unwrap().iter().filter_map(|v| v["run_id"].as_str()).collect();
    assert_eq!(halted_ids, vec!["run-halted"], "{sweep}");
    assert_eq!(
        ph.h.count("SELECT COUNT(*) FROM dispatch_runs WHERE run_id = 'run-halted' AND state = 'cancelled' AND failure_reason = 'dispatch_halted' AND failure_class = 'halt'"),
        1
    );
    assert_eq!(
        ph.h.count("SELECT COUNT(*) FROM dispatch_runs WHERE run_id = 'run-sibling' AND state = 'running'"),
        1
    );
    assert_eq!(
        ph.h.count(
            "SELECT COUNT(*) FROM dispatch_run_halts WHERE org_id = 'default' AND run_id = 'run-halted' AND cleared_at IS NOT NULL"
        ),
        1,
        "terminal cancellation must clear dispatch_run_halts.cleared_at"
    );
    ph.h.verify_ledger();
}

#[tokio::test]
async fn task_claim_lease_renewal_refused_and_halts_active_run_past_block_cap() {
    let policy_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: org-renew-cap
    scope: org
    org_id: default
    period: month
    limit_usd: "10.00"
    run_reserve_usd: "4.00"
    warn_pct: 80
    action: block
"#;
    let ph = PolicyHub::new(policy_yaml);
    let a = ph.bound("worker-r", DEFAULT_ORG).await;
    let op = operator();
    let aid = a.principal_id.clone().unwrap();
    let tid = ph.h.task(&a, "renewable task").await;

    // 1. Initial claim succeeds ($4 reserve <= $10 limit).
    let c1 = ph.h.ok(&a, "task_claim", json!({ "id": tid })).await;
    assert_eq!(c1["claimed"], true);
    assert_eq!(c1["renewal"], false);

    // 2. Renewal while under cap succeeds (does NOT double-charge $4 reserve).
    let c2 = ph.h.ok(&a, "task_claim", json!({ "id": tid })).await;
    assert_eq!(c2["claimed"], true);
    assert_eq!(c2["renewal"], true);

    // 3. Attach an active dispatch run to the task, then record $10 standalone spend to exhaust cap.
    let ts = "2026-12-15T00:00:00+00:00";
    ph.h.sql(&format!(
        "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, created_at, updated_at, org_id, agent_id)
         VALUES ('run-renew-1', {tid}, 'worker-r', 'running', 'worker-r', '{ts}', '{ts}', 'default', '{aid}');
         UPDATE tasks SET current_run_id = 'run-renew-1', current_run_agent = 'worker-r' WHERE id = {tid};"
    ));
    ph.h.record(&a, with(&spend("ren-1"), json!({ "cost_usd": "10.00" }))).await;

    // 4. Lease renewal is REFUSED with `budget_exceeded` AND atomically halts `run-renew-1`.
    let err = ph.h.err(&a, "task_claim", json!({ "id": tid })).await;
    assert_eq!(reason(&err), "budget_exceeded", "{err:?}");
    assert_eq!(
        ph.h.count(
            "SELECT COUNT(*) FROM dispatch_run_halts WHERE org_id = 'default' AND run_id = 'run-renew-1' AND cleared_at IS NULL"
        ),
        1
    );
    assert_eq!(ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.run_stop'"), 1);
    assert_eq!(ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.blocked'"), 1);

    // 5. Operator grants a $10 override -> renewal succeeds again!
    let req_args = json!({
        "budget_name": "org-renew-cap",
        "scope_kind": "org",
        "scope_id": "default",
        "extra_usd": "10.00",
        "expires_in_seconds": 3600,
        "reason": "Allow lease renewal"
    });
    let pending = ph.h.err(&a, "budget_override_request", req_args.clone()).await;
    let approval_id = match pending {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    ph.h.ok(&op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    ph.h.ok(&a, "budget_override_request", req_args).await;

    let c3 = ph.h.ok(&a, "task_claim", json!({ "id": tid })).await;
    assert_eq!(c3["claimed"], true);
    assert_eq!(c3["renewal"], true);
    ph.h.verify_ledger();
}

#[tokio::test]
async fn dispatch_task_and_node_dispatch_hard_stop_refuse_and_warn_admits() {
    // 1. Block mode refuses both dispatch_task and node_dispatch before parking an approval.
    let block_policy = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: org-block
    scope: org
    org_id: default
    period: month
    limit_usd: "5.00"
    action: block
"#;
    let ph = PolicyHub::new(block_policy);
    let a = ph.bound("worker-d", DEFAULT_ORG).await;
    let tid = ph.h.task(&a, "gated dispatch").await;
    ph.h.ok(
        &a,
        "node_register",
        json!({
            "node": "node-d",
            "facts": {
                "backends": ["codex"],
                "worktree_roots": [{ "path": "/tmp", "exists": true }]
            }
        }),
    )
    .await;
    ph.h.record(&a, with(&spend("blk-1"), json!({ "cost_usd": "5.00" }))).await;

    let e_disp = ph.h.err(&a, "dispatch_task", json!({ "task_id": tid, "agent": "worker-d" })).await;
    assert_eq!(reason(&e_disp), "budget_exceeded", "{e_disp:?}");

    let e_node =
        ph.h.err(
            &a,
            "node_dispatch",
            json!({
                "node": "node-d",
                "backend": "codex",
                "prompt": "work",
                "cwd": "/tmp",
                "task_id": tid
            }),
        )
        .await;
    assert_eq!(reason(&e_node), "budget_exceeded", "{e_node:?}");
    assert_eq!(
        ph.h.count("SELECT COUNT(*) FROM approvals"),
        0,
        "budget refusal must happen before parking any human approval"
    );

    // 2. Warn mode admits task_claim and task_update(doing) with `budget_warnings`.
    let warn_policy = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: org-warn
    scope: org
    org_id: default
    period: month
    limit_usd: "5.00"
    warn_pct: 50
    action: warn
"#;
    let phw = PolicyHub::new(warn_policy);
    let aw = phw.bound("worker-w", DEFAULT_ORG).await;
    let tw1 = phw.h.task(&aw, "warn claim").await;
    let tw2 = phw.h.task(&aw, "warn doing").await;
    phw.h.record(&aw, with(&spend("wrn-1"), json!({ "cost_usd": "6.00" }))).await;

    let cw = phw.h.ok(&aw, "task_claim", json!({ "id": tw1 })).await;
    assert_eq!(cw["claimed"], true);
    assert_eq!(cw["budget_warnings"][0]["budget_name"], "org-warn", "{cw}");
    assert_eq!(cw["budget_warnings"][0]["state"], "exhausted");

    let uw = phw.h.ok(&aw, "task_update", json!({ "id": tw2, "status": "doing" })).await;
    assert_eq!(uw["status"], "doing");
    assert_eq!(uw["budget_warnings"][0]["budget_name"], "org-warn", "{uw}");
}

/// S2 override and scope-isolation coverage: expired override ignored, cross-org
/// revoke returns `not_found`, self-approval refusal on `budget_override_request`,
/// and non-agent (`user`) spend does not charge a `scope: agent` budget.
#[tokio::test]
async fn s2_override_edge_cases_and_agent_scope_isolation() {
    let policy_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: org-cap
    scope: org
    period: month
    limit_usd: "10.00"
    action: block
  - name: agent-cap
    scope: agent
    org_id: default
    agents: ["shared-id"]
    period: month
    limit_usd: "10.00"
    action: block
"#;
    let ph = PolicyHub::new(policy_yaml);
    let a = ph.bound("builder-1", DEFAULT_ORG).await;
    let op = operator();

    // 1. Self-approval refusal on `budget_override_request`: operator requesting an
    //    override cannot approve their own approval request.
    let op_req = json!({
        "budget_name": "org-cap",
        "scope_kind": "org",
        "scope_id": "default",
        "extra_usd": "5.00",
        "expires_in_seconds": 3600,
        "reason": "Self-approval test"
    });
    let op_pending = ph.h.err(&op, "budget_override_request", op_req).await;
    let op_approval_id = match op_pending {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    let self_err =
        ph.h.err(&op, "approval_resolve", json!({ "id": op_approval_id, "decision": "approve" })).await;
    assert_eq!(reason(&self_err), "self_approval", "{self_err:?}");

    // 2. Grant a real override for `default`, then confirm an operator in `org-b`
    //    cannot revoke it (`not_found`), AND that once expired it is ignored.
    let req_args = json!({
        "budget_name": "org-cap",
        "scope_kind": "org",
        "scope_id": "default",
        "extra_usd": "5.00",
        "expires_in_seconds": 3600,
        "reason": "Expiry and cross-org revoke test"
    });
    let pending = ph.h.err(&a, "budget_override_request", req_args.clone()).await;
    let approval_id = match pending {
        UaError::ApprovalRequired { approval_id, .. } => approval_id,
        other => panic!("expected approval_required, got {other:?}"),
    };
    ph.h.ok(&op, "approval_resolve", json!({ "id": approval_id, "decision": "approve" })).await;
    let granted = ph.h.ok(&a, "budget_override_request", req_args).await;
    let ov_id = granted["override_id"].as_str().unwrap().to_string();

    // Active override raises effective limit to $15.00.
    let st_active = ph.h.ok(&a, "budget_status", json!({ "budget_name": "org-cap" })).await;
    assert_eq!(budget_entry(&st_active, "org-cap")["effective_limit_microusd"], 15_000_000);

    // Cross-org revoke isolation: an override stored in `org-b` is invisible to
    // `default`'s operator (`not_found`), proving `budget_override_revoke` is
    // strictly org-scoped even for a hub operator.
    ph.h.sql(
        "INSERT INTO approvals (org_id, tool, payload, status, requested_by, created_at, updated_at)
         VALUES ('org-b', 'budget_override_request', '{}', 'consumed', 'op-b', '2026-12-15T00:00:00+00:00', '2026-12-15T00:00:00+00:00');
         INSERT INTO budget_overrides
             (id, org_id, budget_name, scope_kind, scope_id, extra_microusd, reason, approval_id,
              granted_by_kind, granted_by_id, created_at, expires_at, revoked_at, ledger_ulid)
         VALUES ('01JF0000000000000000000099', 'org-b', 'org-cap', 'org', 'org-b', 5000000, 'org-b ov',
                 (SELECT MAX(id) FROM approvals WHERE org_id = 'org-b'),
                 'user', 'op-b', '2026-12-15T00:00:00+00:00', '2026-12-20T00:00:00+00:00', NULL, '01JF0000000000000000000098');",
    );
    let xorg_err =
        ph.h.err(&op, "budget_override_revoke", json!({ "override_id": "01JF0000000000000000000099" })).await;
    assert_eq!(xorg_err.code(), "not_found", "{xorg_err:?}");

    // Backdate `created_at` and `expires_at` into the past -> expired override is ignored ($10.00 effective limit).
    ph.h.sql(&format!(
        "UPDATE budget_overrides SET created_at = '2019-12-31T00:00:00+00:00', expires_at = '2020-01-01T00:00:00+00:00' WHERE id = '{ov_id}';"
    ));
    let st_expired = ph.h.ok(&a, "budget_status", json!({ "budget_name": "org-cap" })).await;
    assert_eq!(budget_entry(&st_expired, "org-cap")["active_override_microusd"], 0);
    assert_eq!(budget_entry(&st_expired, "org-cap")["effective_limit_microusd"], 10_000_000);

    // 3. Non-agent (`user`) spend attributed to `principal_id = "shared-id"` does NOT
    //    charge `scope: agent` budget `agent-cap` (only `principal_kind == "agent"` does).
    ph.h.record(
        &op,
        with(
            &spend("user-vs-agent"),
            json!({
                "principal_kind": "user",
                "principal_id": "shared-id",
                "agent_label": "shared-id",
                "cost_usd": "7.00"
            }),
        ),
    )
    .await;
    let st_ag =
        ph.h.ok(
            &op,
            "budget_status",
            json!({ "budget_name": "agent-cap", "principal_id": "shared-id", "agent_label": "shared-id" }),
        )
        .await;
    assert_eq!(
        budget_entry(&st_ag, "agent-cap")["committed_microusd"],
        0,
        "user spend must not charge scope:agent budget: {st_ag}"
    );
}

/// Slice 2 (#3193): Token-count (`limit_tokens`) budgets enforce proactive
/// warning, active run-halt (`dispatch_run_halts`), and hard-stop gates
/// (`task_claim` admission + renewal, `task_update`, `dispatch_task`,
/// `node_dispatch`, `cost_record`) even for subscription-billed runs carrying
/// 0 micro-USD.
#[tokio::test]
async fn token_budget_enforces_subscription_runs_across_gates_and_halts_active_run() {
    let policy_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: sub-token-cap
    scope: agent
    org_id: default
    agents: ["sub-worker"]
    period: day
    limit_tokens: 1000
    warn_pct: 80
    action: block
"#;
    let ph = PolicyHub::new(policy_yaml);
    let a = ph.bound("sub-worker", DEFAULT_ORG).await;
    let aid = a.principal_id.clone().unwrap();
    let tid = ph.h.task(&a, "token-capped task").await;
    let tid2 = ph.h.task(&a, "second task").await;

    ph.h.ok(
        &a,
        "node_register",
        json!({
            "node": "node-tok",
            "facts": {
                "backends": ["codex"],
                "worktree_roots": [{ "path": "/tmp", "exists": true }]
            }
        }),
    )
    .await;

    // 1. Initial claim succeeds while under token ceiling.
    let c1 = ph.h.ok(&a, "task_claim", json!({ "id": tid })).await;
    assert_eq!(c1["claimed"], true);

    // 2. Record a subscription run at 800 tokens (500 input + 300 output;
    //    cache_read_tokens=900 and reasoning_tokens=100 are breakdowns already
    //    included in input/output and must NOT be double-counted).
    let w1 =
        ph.h.record(
            &a,
            json!({
                "idempotency_key": "tok-warn-1",
                "source": "harness_reported",
                "billing": "subscription",
                "input_tokens": 500,
                "output_tokens": 300,
                "cache_read_tokens": 900,
                "reasoning_tokens": 100,
                "task_id": tid
            }),
        )
        .await;
    assert_eq!(w1["budget_warnings"][0]["budget_name"], "sub-token-cap", "{w1}");
    assert_eq!(w1["budget_warnings"][0]["committed_tokens"], 800);
    assert_eq!(w1["budget_warnings"][0]["limit_tokens"], 1000);
    assert_eq!(w1["budget_warnings"][0]["state"], "warning");
    assert_eq!(w1["budget_stop"], Value::Null);
    assert_eq!(ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.warning'"), 1);

    // Inspect budget_status: token fields populated, USD limit is null.
    let st = ph.h.ok(&a, "budget_status", json!({ "budget_name": "sub-token-cap" })).await;
    let entry = budget_entry(&st, "sub-token-cap");
    assert_eq!(entry["committed_tokens"], 800, "{st}");
    assert_eq!(entry["limit_tokens"], 1000);
    assert_eq!(entry["remaining_tokens"], 200);
    assert_eq!(entry["limit_microusd"], Value::Null);
    assert_eq!(entry["effective_limit_microusd"], Value::Null);
    assert_eq!(entry["committed_microusd"], 0);
    assert_eq!(entry["state"], "warning");

    // 3. Second warning-band record does not emit a duplicate agent.budget.warning.
    ph.h.record(
        &a,
        json!({
            "idempotency_key": "tok-warn-2",
            "source": "harness_reported",
            "billing": "subscription",
            "input_tokens": 50,
            "output_tokens": 50,
            "task_id": tid
        }),
    )
    .await;
    assert_eq!(
        ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.warning'"),
        1,
        "agent.budget.warning must deduplicate per window for token budgets"
    );

    // 4. Seed an active run + queued node item, then cross 1,000 tokens via cost_record.
    let ts = "2026-12-15T00:00:00+00:00";
    ph.h.sql(&format!(
        "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, created_at, updated_at, org_id, agent_id)
         VALUES ('run-tok-stop', {tid}, 'sub-worker', 'running', 'sub-worker', '{ts}', '{ts}', 'default', '{aid}');
         UPDATE tasks SET current_run_id = 'run-tok-stop', current_run_agent = 'sub-worker' WHERE id = {tid};
         INSERT INTO node_dispatch (id, node, agent, backend, prompt, cwd, settings_source, timeout_s, run_id, task_id, status, created_by, created_at, updated_at, org_id)
         VALUES ('nd-0000000000000099', 'node-tok', 'sub-worker', 'codex', 'p', '/tmp', 'supervised_default', 60, 'run-tok-stop', {tid}, 'queued', 'sub-worker', '{ts}', '{ts}', 'default');"
    ));
    let stop =
        ph.h.record(
            &a,
            json!({
                "idempotency_key": "tok-stop-1",
                "source": "harness_reported",
                "billing": "subscription",
                "run_id": "run-tok-stop",
                "task_id": tid,
                "input_tokens": 100,
                "output_tokens": 50
            }),
        )
        .await;
    assert_eq!(stop["budget_stop"], json!(true), "crossing token cap must halt run: {stop}");
    assert_eq!(
        ph.h.count(
            "SELECT COUNT(*) FROM dispatch_run_halts WHERE org_id = 'default' AND run_id = 'run-tok-stop' AND cleared_at IS NULL"
        ),
        1
    );
    assert_eq!(
        ph.h.count(
            "SELECT COUNT(*) FROM node_dispatch WHERE id = 'nd-0000000000000099' AND status = 'cancelled'"
        ),
        1
    );
    assert_eq!(ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.run_stop'"), 1);
    ph.h.hub
        .db()
        .read(|c| {
            assert!(ua_store::dispatch_halt::active_halt(c, DEFAULT_ORG)?.is_none());
            assert!(ua_store::dispatch_halt::active_run_halt(c, DEFAULT_ORG, "run-tok-stop")?.is_some());
            Ok(())
        })
        .unwrap();

    // 5. All gates refuse with `budget_exceeded` carrying committed_tokens/limit_tokens:
    //    task_claim (renewal), task_claim (admission), task_update(doing), dispatch_task, node_dispatch.
    let e_renew = ph.h.err(&a, "task_claim", json!({ "id": tid })).await;
    assert_eq!(reason(&e_renew), "budget_exceeded", "{e_renew:?}");
    let wire = e_renew.to_json();
    assert_eq!(wire["details"]["committed_tokens"], 1050, "{wire}");
    assert_eq!(wire["details"]["limit_tokens"], 1000, "{wire}");
    assert_eq!(
        wire["details"]["override_tool"],
        Value::Null,
        "token refusal must not point to USD override tool: {wire}"
    );
    assert!(
        e_renew.to_string().contains("raise limit_tokens in policy.yaml"),
        "token refusal must direct operator to policy.yaml: {e_renew}"
    );

    let e_admit = ph.h.err(&a, "task_claim", json!({ "id": tid2 })).await;
    assert_eq!(reason(&e_admit), "budget_exceeded", "{e_admit:?}");

    let e_upd = ph.h.err(&a, "task_update", json!({ "id": tid2, "status": "doing" })).await;
    assert_eq!(reason(&e_upd), "budget_exceeded", "{e_upd:?}");

    let e_disp = ph.h.err(&a, "dispatch_task", json!({ "task_id": tid2, "agent": "sub-worker" })).await;
    assert_eq!(reason(&e_disp), "budget_exceeded", "{e_disp:?}");

    let e_node =
        ph.h.err(
            &a,
            "node_dispatch",
            json!({
                "node": "node-tok",
                "backend": "codex",
                "prompt": "work",
                "cwd": "/tmp",
                "task_id": tid2
            }),
        )
        .await;
    assert_eq!(reason(&e_node), "budget_exceeded", "{e_node:?}");
    assert_eq!(ph.h.count("SELECT COUNT(*) FROM event_log WHERE channel = 'agent.budget.blocked'"), 1);

    // 6. USD budget_override_request refuses a token-only budget cleanly.
    let e_ov =
        ph.h.err(
            &a,
            "budget_override_request",
            json!({
                "budget_name": "sub-token-cap",
                "scope_kind": "agent",
                "scope_id": aid,
                "extra_usd": "5.00",
                "expires_in_seconds": 3600,
                "reason": "token-only budget should refuse USD override"
            }),
        )
        .await;
    assert_eq!(e_ov.code(), "invalid_argument", "{e_ov:?}");
    ph.h.verify_ledger();
}

/// Slice 2 (#3193): Mission/epic subtree rollups (`cost_rollup` and
/// `budget_status` with `include_descendants`) plus mission-scoped
/// `include_descendants: true` token budget enforcement and two-org isolation.
#[tokio::test]
async fn mission_subtree_rollup_and_token_budget_with_two_org_isolation() {
    let policy_yaml = r#"
version: 1
rules:
  - { name: allow_all, type: tool, tool: "*", action: allow }
budgets:
  - name: mission-token-cap
    scope: task
    period: lifetime
    limit_tokens: 1000
    include_descendants: true
    warn_pct: 80
    action: block
"#;
    let ph = PolicyHub::new(policy_yaml);
    let a_org1 = ph.bound("worker-a", DEFAULT_ORG).await;
    let b_org2 = ph.bound("worker-b", "org-b").await;

    // Org 1: Mission M -> Child C1 -> Grandchild C2, plus Child C3, plus unrelated task U.
    let m = ph.h.task(&a_org1, "mission root").await;
    let c1 = ph.h.ok(&a_org1, "task_add", json!({ "title": "child 1", "parent_id": m })).await["id"]
        .as_i64()
        .unwrap();
    let c2 = ph.h.ok(&a_org1, "task_add", json!({ "title": "grandchild 2", "parent_id": c1 })).await["id"]
        .as_i64()
        .unwrap();
    let c3 = ph.h.ok(&a_org1, "task_add", json!({ "title": "child 3", "parent_id": m })).await["id"]
        .as_i64()
        .unwrap();
    let unrelated = ph.h.task(&a_org1, "unrelated mission").await;

    // Org 2: Mission Mb -> Child C1b.
    let mb = ph.h.task(&b_org2, "org-b mission").await;
    let c1b = ph.h.ok(&b_org2, "task_add", json!({ "title": "org-b child", "parent_id": mb })).await["id"]
        .as_i64()
        .unwrap();

    // Validation: include_descendants without task_id fails closed.
    let e_r = ph.h.err(&a_org1, "cost_rollup", json!({ "include_descendants": true })).await;
    assert_eq!(e_r.code(), "invalid_argument", "{e_r:?}");
    let e_b = ph.h.err(&a_org1, "budget_status", json!({ "include_descendants": true })).await;
    assert_eq!(e_b.code(), "invalid_argument", "{e_b:?}");

    // Spend 600 tokens on C1 and 400 tokens on C2 (grandchild), plus 500 on unrelated, plus 700 on org-b.
    ph.h.record(
        &a_org1,
        json!({
            "idempotency_key": "m-c1",
            "source": "harness_reported",
            "billing": "subscription",
            "task_id": c1,
            "input_tokens": 500,
            "output_tokens": 100
        }),
    )
    .await;
    ph.h.record(
        &a_org1,
        json!({
            "idempotency_key": "m-c2",
            "source": "harness_reported",
            "billing": "subscription",
            "task_id": c2,
            "input_tokens": 250,
            "output_tokens": 150,
            "reasoning_tokens": 50
        }),
    )
    .await;
    ph.h.record(
        &a_org1,
        json!({
            "idempotency_key": "m-unrel",
            "source": "harness_reported",
            "billing": "subscription",
            "task_id": unrelated,
            "input_tokens": 500,
            "output_tokens": 0
        }),
    )
    .await;
    ph.h.record(
        &b_org2,
        json!({
            "idempotency_key": "m-orgb",
            "source": "harness_reported",
            "billing": "subscription",
            "task_id": c1b,
            "input_tokens": 700,
            "output_tokens": 0
        }),
    )
    .await;

    // 1. Single-task rollup on M sees 0 events; subtree rollup on M sees C1+C2 = 1000 tokens
    //    and excludes unrelated and org-b.
    let single = ph.h.ok(&a_org1, "cost_rollup", json!({ "group_by": "task", "task_id": m })).await;
    assert_eq!(single["totals"]["events"], 0, "{single}");
    assert_eq!(single["totals"]["total_tokens"], 0);

    let subtree = ph
        .h
        .ok(&a_org1, "cost_rollup", json!({ "group_by": "task", "task_id": m, "include_descendants": true }))
        .await;
    assert_eq!(subtree["totals"]["events"], 2, "{subtree}");
    assert_eq!(subtree["totals"]["total_tokens"], 1000);
    assert_eq!(subtree["include_descendants"], true);
    let ids: Vec<i64> =
        subtree["subtree_task_ids"].as_array().unwrap().iter().map(|v| v.as_i64().unwrap()).collect();
    assert_eq!(ids, vec![m, c1, c2, c3]);

    // 2. budget_status on mission root M and child C3 both report mission root M exhausted (1000/1000).
    let st_m = ph.h.ok(&a_org1, "budget_status", json!({ "task_id": m, "include_descendants": true })).await;
    let bm = budget_entry(&st_m, "mission-token-cap");
    assert_eq!(bm["scope_id"], m.to_string(), "{st_m}");
    assert_eq!(bm["include_descendants"], true);
    assert_eq!(bm["committed_tokens"], 1000);
    assert_eq!(bm["state"], "exhausted");

    let st_c3 = ph.h.ok(&a_org1, "budget_status", json!({ "task_id": c3 })).await;
    let bc3 = budget_entry(&st_c3, "mission-token-cap");
    assert_eq!(bc3["scope_id"], m.to_string(), "{st_c3}");
    assert_eq!(bc3["committed_tokens"], 1000);
    assert_eq!(bc3["state"], "exhausted");

    // 3. Claiming sibling C3 under exhausted mission M is REFUSED, while unrelated task U and
    //    org-b's task C1b are ADMITTED.
    let e_c3 = ph.h.err(&a_org1, "task_claim", json!({ "id": c3 })).await;
    assert_eq!(reason(&e_c3), "budget_exceeded", "{e_c3:?}");

    let ok_u = ph.h.ok(&a_org1, "task_claim", json!({ "id": unrelated })).await;
    assert_eq!(ok_u["claimed"], true);

    let ok_b = ph.h.ok(&b_org2, "task_claim", json!({ "id": c1b })).await;
    assert_eq!(ok_b["claimed"], true);

    // 4. Two-org isolation: org-b querying org-a's mission task returns `not_found`.
    let x_roll = ph.h.err(&b_org2, "cost_rollup", json!({ "task_id": m, "include_descendants": true })).await;
    assert_eq!(x_roll.code(), "not_found", "{x_roll:?}");

    let x_bud =
        ph.h.err(&b_org2, "budget_status", json!({ "task_id": m, "include_descendants": true })).await;
    assert_eq!(x_bud.code(), "not_found", "{x_bud:?}");
    ph.h.verify_ledger();
}

#[tokio::test]
async fn task_update_run_usage_records_cost_event_atomically_with_profile_fence_and_org_isolation() {
    let h = H::new();
    let dev_a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let dev_c = agent("builder-2", DEFAULT_ORG, Some("agent-c-0002"));
    let reviewer =
        Caller { profile: Profile::Reviewer, ..agent("reviewer-1", DEFAULT_ORG, Some("agent-r-0003")) };
    let org_b = agent("builder-b", ORG_B, Some("agent-b-0001"));

    let task_id =
        h.ok(&dev_a, "task_add", json!({ "title": "Ship usage accounting" })).await["id"].as_i64().unwrap();

    // 1. Finishing task_update with run_usage records a harness_reported cost_event
    //    atomically in cost_events and surfaces it in cost_rollup.
    let updated = h
        .ok(
            &dev_a,
            "task_update",
            json!({
                "id": task_id,
                "status": "done",
                "idempotency_key": "finish-usage-1",
                "run_usage": {
                    "billing": "api",
                    "provider": "anthropic",
                    "model": "claude-opus-4-6",
                    "input_tokens": 1200,
                    "output_tokens": 300,
                    "cache_read_tokens": 500,
                    "cost_usd": "0.025",
                    "run_id": "sp-run-1"
                }
            }),
        )
        .await;
    assert_eq!(updated["status"], "done");
    let cost_id = updated["cost_event_id"].as_str().unwrap().to_string();
    assert!(!cost_id.is_empty());
    assert!(updated["cost_ledger_ulid"].as_str().is_some_and(|s| !s.is_empty()));

    let roll = h.rollup(&dev_a, json!({ "group_by": "task", "task_id": task_id })).await;
    assert_eq!(roll["totals"]["events"], 1, "{roll}");
    assert_eq!(roll["totals"]["total_tokens"], 1500, "{roll}");
    assert_eq!(roll["totals"]["cache_read_tokens"], 500, "{roll}");
    assert_eq!(roll["totals"]["priced_microusd"], 25_000, "{roll}");

    // 2. Idempotent replay returns the original cost_event_id and inserts no second row.
    let replayed = h
        .ok(
            &dev_a,
            "task_update",
            json!({
                "id": task_id,
                "status": "done",
                "idempotency_key": "finish-usage-1",
                "run_usage": {
                    "billing": "api",
                    "provider": "anthropic",
                    "model": "claude-opus-4-6",
                    "input_tokens": 1200,
                    "output_tokens": 300,
                    "cache_read_tokens": 500,
                    "cost_usd": "0.025",
                    "run_id": "sp-run-1"
                }
            }),
        )
        .await;
    assert_eq!(replayed["cost_event_id"], cost_id);
    let roll_after = h.rollup(&dev_a, json!({ "group_by": "task", "task_id": task_id })).await;
    assert_eq!(roll_after["totals"]["events"], 1, "{roll_after}");

    // 3. Invalid run_usage fails before mutating the task.
    let task2 =
        h.ok(&dev_a, "task_add", json!({ "title": "Validation check" })).await["id"].as_i64().unwrap();
    let bad = h
        .err(
            &dev_a,
            "task_update",
            json!({
                "id": task2,
                "status": "done",
                "run_usage": { "billing": "api", "input_tokens": -5 }
            }),
        )
        .await;
    assert_eq!(bad.code(), "invalid_argument", "{bad:?}");

    // 4. Reviewer profile (allows task_update, denies cost_record) is refused
    //    profile_denied when passing run_usage and leaves the task unchanged.
    let rev_err = h
        .err(
            &reviewer,
            "task_update",
            json!({
                "id": task2,
                "status": "blocked",
                "run_usage": { "billing": "subscription", "input_tokens": 100 }
            }),
        )
        .await;
    assert_eq!(reason(&rev_err), "profile_denied", "{rev_err:?}");

    // 5. Run fence: another non-operator agent cannot write into dev_a's run_id,
    //    and the refusal rolls back the task status change.
    let fence_err = h
        .err(
            &dev_c,
            "task_update",
            json!({
                "id": task2,
                "status": "done",
                "run_usage": { "billing": "api", "cost_usd": "0.01", "run_id": "sp-run-1" }
            }),
        )
        .await;
    assert_eq!(reason(&fence_err), "run_fenced", "{fence_err:?}");
    let still_open = h.ok(&dev_a, "task_list", json!({ "status": "open" })).await;
    assert!(
        still_open["tasks"].as_array().unwrap().iter().any(|t| t["id"] == task2),
        "refused run_usage must leave task2 open: {still_open}"
    );

    // 6. Non-default org isolation: org-b's run_usage stays in org-b.
    let org_b_task = h.ok(&org_b, "task_add", json!({ "title": "Org B work" })).await["id"].as_i64().unwrap();
    let org_b_upd = h
        .ok(
            &org_b,
            "task_update",
            json!({
                "id": org_b_task,
                "status": "done",
                "run_usage": { "billing": "subscription", "input_tokens": 400, "output_tokens": 100 }
            }),
        )
        .await;
    assert!(org_b_upd["cost_event_id"].as_str().is_some_and(|s| !s.is_empty()));
    let org_b_roll = h.rollup(&org_b, json!({ "group_by": "task", "task_id": org_b_task })).await;
    assert_eq!(org_b_roll["totals"]["events"], 1, "{org_b_roll}");
    assert_eq!(org_b_roll["totals"]["total_tokens"], 500, "{org_b_roll}");
    let default_all = h.rollup(&operator(), json!({ "group_by": "org" })).await;
    assert_eq!(default_all["totals"]["events"], 1, "org-b usage must not leak into default: {default_all}");

    h.verify_ledger();
}

#[tokio::test]
async fn task_update_run_usage_inherits_current_run_id_only_for_claimant() {
    let h = H::new();
    let dev_a = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let dev_c = agent("builder-2", DEFAULT_ORG, Some("agent-c-0002"));

    let task_id =
        h.ok(&dev_a, "task_add", json!({ "title": "Claimed run fence" })).await["id"].as_i64().unwrap();
    h.ok(&dev_a, "task_claim", json!({ "id": task_id })).await;
    let claimed_run_id = "run-claimant-1".to_string();
    h.sql(&format!(
        "UPDATE tasks SET current_run_id = '{claimed_run_id}', current_run_agent = 'builder-1' WHERE id = {task_id};"
    ));

    // Another permitted caller updating the claimed task without run_id must
    // NOT inherit the claimant's current_run_id (so it cannot take the run
    // fence or halt the claimant's run).
    let other_upd = h
        .ok(
            &dev_c,
            "task_update",
            json!({
                "id": task_id,
                "append_note": "triaged by peer",
                "run_usage": { "billing": "api", "input_tokens": 50, "cost_usd": "0.001" }
            }),
        )
        .await;
    let other_cost_id = other_upd["cost_event_id"].as_str().unwrap().to_string();
    let other_run_id: Option<String> = h
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row("SELECT run_id FROM cost_events WHERE id = ?1", [&other_cost_id], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(other_run_id, None, "non-claimant must not inherit task's current_run_id");

    // The claimant can still record directly against its own run_id without
    // hitting run_fenced, and omitting run_id on task_update DOES inherit it.
    let direct = h
        .record(
            &dev_a,
            json!({
                "source": "harness_reported",
                "billing": "api",
                "task_id": task_id,
                "run_id": &claimed_run_id,
                "input_tokens": 100,
                "cost_usd": "0.002",
                "idempotency_key": "claimant-direct-1"
            }),
        )
        .await;
    assert_eq!(direct["ok"], true);

    let claimant_upd = h
        .ok(
            &dev_a,
            "task_update",
            json!({
                "id": task_id,
                "status": "done",
                "run_usage": { "billing": "api", "input_tokens": 200, "cost_usd": "0.004" }
            }),
        )
        .await;
    let claimant_cost_id = claimant_upd["cost_event_id"].as_str().unwrap().to_string();
    let claimant_run_id: Option<String> = h
        .hub
        .db()
        .read(move |c| {
            Ok(c.query_row("SELECT run_id FROM cost_events WHERE id = ?1", [&claimant_cost_id], |r| {
                r.get(0)
            })?)
        })
        .unwrap();
    assert_eq!(
        claimant_run_id.as_deref(),
        Some(claimed_run_id.as_str()),
        "claimant omitting run_id should inherit task's current_run_id"
    );
    h.verify_ledger();
}

#[tokio::test]
async fn task_update_run_usage_enforces_cost_record_policy_deny_and_require_approval() {
    // 1. policy.yaml deny on cost_record refuses task_update(run_usage) and leaves the task unchanged.
    let deny_hub = PolicyHub::new(
        r#"
enabled: true
rules:
  - name: block-cost-record
    type: tool
    tool: cost_record
    action: deny
"#,
    );
    let dev = agent("builder-1", DEFAULT_ORG, Some("agent-a-0001"));
    let t1 = deny_hub.h.ok(&dev, "task_add", json!({ "title": "Policy deny target" })).await["id"]
        .as_i64()
        .unwrap();
    let denied = deny_hub
        .h
        .err(
            &dev,
            "task_update",
            json!({
                "id": t1,
                "status": "done",
                "run_usage": { "billing": "api", "input_tokens": 100, "cost_usd": "0.01" }
            }),
        )
        .await;
    assert_eq!(denied.code(), "denied", "{denied:?}");
    assert_eq!(deny_hub.h.rows(), 0, "denied run_usage must insert no cost_events");
    let t1_open = deny_hub.h.ok(&dev, "task_list", json!({ "status": "open" })).await;
    assert!(
        t1_open["tasks"].as_array().unwrap().iter().any(|t| t["id"] == t1),
        "denied run_usage must leave task unchanged: {t1_open}"
    );
    // Normal task_update without run_usage is unaffected by the cost_record rule.
    let t1_plain = deny_hub.h.ok(&dev, "task_update", json!({ "id": t1, "status": "done" })).await;
    assert_eq!(t1_plain["status"], "done");

    // 2. policy.yaml require_approval on cost_record refuses with approval_required
    //    directing the caller to call cost_record itself, leaving the task unchanged.
    let appr_hub = PolicyHub::new(
        r#"
enabled: true
rules:
  - name: gate-cost-record
    type: tool
    tool: cost_record
    action: require_approval
"#,
    );
    let t2 = appr_hub.h.ok(&dev, "task_add", json!({ "title": "Policy approval target" })).await["id"]
        .as_i64()
        .unwrap();
    let gated = appr_hub
        .h
        .err(
            &dev,
            "task_update",
            json!({
                "id": t2,
                "status": "done",
                "run_usage": { "billing": "api", "input_tokens": 100, "cost_usd": "0.01" }
            }),
        )
        .await;
    assert_eq!(reason(&gated), "approval_required", "{gated:?}");
    assert!(gated.to_string().contains("call cost_record itself"), "{gated}");
    assert_eq!(appr_hub.h.rows(), 0, "approval-gated run_usage must insert no cost_events");
    let t2_open = appr_hub.h.ok(&dev, "task_list", json!({ "status": "open" })).await;
    assert!(
        t2_open["tasks"].as_array().unwrap().iter().any(|t| t["id"] == t2),
        "approval-gated run_usage must leave task unchanged: {t2_open}"
    );

    // 3. `cost_record` in `cfg.approval_tools` refuses `task_update(run_usage)` with
    //    `approval_required`, inserts no `cost_events` row, and leaves the task unchanged.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::for_home(dir.path());
    cfg.approval_tools = vec!["cost_record".into()];
    let tools_hub = H { hub: Hub::in_memory(cfg).unwrap(), reg: builtin_registry() };
    let t3 = tools_hub.ok(&dev, "task_add", json!({ "title": "Approval-tools target" })).await["id"]
        .as_i64()
        .unwrap();
    let gated_tools = tools_hub
        .err(
            &dev,
            "task_update",
            json!({
                "id": t3,
                "status": "done",
                "run_usage": { "billing": "api", "input_tokens": 100, "cost_usd": "0.01" }
            }),
        )
        .await;
    assert_eq!(reason(&gated_tools), "approval_required", "{gated_tools:?}");
    assert!(gated_tools.to_string().contains("call cost_record itself"), "{gated_tools}");
    assert_eq!(tools_hub.rows(), 0, "approval_tools-gated run_usage must insert no cost_events");
    let t3_open = tools_hub.ok(&dev, "task_list", json!({ "status": "open" })).await;
    assert!(
        t3_open["tasks"].as_array().unwrap().iter().any(|t| t["id"] == t3),
        "approval_tools-gated run_usage must leave task unchanged: {t3_open}"
    );
}
