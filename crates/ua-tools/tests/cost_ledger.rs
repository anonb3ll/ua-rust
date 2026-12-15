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
