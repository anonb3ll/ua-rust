//! Rollups of recorded spend (`docs/cost-ledger.md` §8, `cost_rollup`).
//!
//! A rollup groups the rows of one organization recorded in a window
//! `[since, until)` by one dimension and totals each group. Every figure is
//! an integer; sums are checked and refused rather than wrapped.
//!
//! Classes are per **run** (a row with no `run_id` is a run of its own) and
//! decided over the run's whole history. A run is its principal and its
//! `run_id` together: two principals' events under the same `run_id` are two
//! runs, counted apart, and one never changes the other's class or
//! completeness. The sticky rules of [`crate::class`] hold in a rollup
//! too: a run is grouped under `billing` by its effective billing, and its
//! class counts once in each group it has rows in. `priced_microusd` is the reported dollars of the rows whose run
//! is billed `api` (§6.2's `recorded_known`); `subscription` and `local`
//! runs contribute tokens and `$0`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_store::cost_events::{CostEventRow, RunEventFacts};

use crate::class::{Billing, CostClass, RunState};
use crate::money::checked_sum;

/// The dimension a rollup groups by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    Org,
    Agent,
    Task,
    Session,
    Run,
    Provider,
    Model,
    Billing,
}

impl GroupBy {
    pub const ALL: [GroupBy; 8] = [
        GroupBy::Org,
        GroupBy::Agent,
        GroupBy::Task,
        GroupBy::Session,
        GroupBy::Run,
        GroupBy::Provider,
        GroupBy::Model,
        GroupBy::Billing,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            GroupBy::Org => "org",
            GroupBy::Agent => "agent",
            GroupBy::Task => "task",
            GroupBy::Session => "session",
            GroupBy::Run => "run",
            GroupBy::Provider => "provider",
            GroupBy::Model => "model",
            GroupBy::Billing => "billing",
        }
    }

    pub fn parse(s: &str) -> UaResult<Self> {
        Self::ALL.into_iter().find(|g| g.as_str() == s).ok_or_else(|| {
            UaError::invalid(format!(
                "group_by must be one of {}; got {s:?}",
                Self::ALL.map(GroupBy::as_str).join(", ")
            ))
        })
    }
}

/// The current UTC calendar month containing `now`, as storage-form
/// timestamps `[first instant, first instant of the next month)`.
pub fn month_window(now: Timestamp) -> (String, String) {
    let today = now.to_zoned_datetime(TimeZone::UTC).date();
    let first = today.first_of_month();
    let next = first.last_of_month().tomorrow().unwrap_or(Date::MAX);
    let at = |d: Date| {
        TimeZone::UTC.to_timestamp(d.at(0, 0, 0, 0)).map(ua_core::time::format_ts).unwrap_or_default()
    };
    (at(first), at(next))
}

/// A group key: absent (`null`), an integer (a task id), text, or a
/// principal (its kind and id kept apart, so an id containing `:` is never
/// re-parsed).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Null,
    Int(i64),
    Text(String),
    Principal { kind: String, id: String },
}

impl Key {
    fn json(&self) -> Value {
        match self {
            Key::Null => Value::Null,
            Key::Int(n) => json!(n),
            Key::Text(s) => json!(s),
            Key::Principal { kind, id } => json!(format!("{kind}:{id}")),
        }
    }
}

/// The run a row belongs to: its principal and `run_id`, or the row itself.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum RunKey {
    Run { kind: String, id: String, run: String },
    Event(String),
}

#[derive(Debug, Default)]
struct Acc {
    events: i64,
    input_tokens: i64,
    output_tokens: i64,
    cache_read_tokens: i64,
    cache_write_tokens: i64,
    reasoning_tokens: i64,
    total_tokens: i64,
    priced_microusd: i64,
    runs: BTreeSet<RunKey>,
    /// For `agent` groups: the label of the newest row.
    label: Option<(String, String)>,
}

impl Acc {
    fn add(&mut self, row: &CostEventRow, run: &RunKey, billing: Billing) -> UaResult<()> {
        self.events = checked_sum(self.events, 1)?;
        self.input_tokens = checked_sum(self.input_tokens, row.input_tokens)?;
        self.output_tokens = checked_sum(self.output_tokens, row.output_tokens)?;
        self.cache_read_tokens = checked_sum(self.cache_read_tokens, row.cache_read_tokens)?;
        self.cache_write_tokens = checked_sum(self.cache_write_tokens, row.cache_write_tokens)?;
        self.reasoning_tokens = checked_sum(self.reasoning_tokens, row.reasoning_tokens)?;
        let row_tokens =
            checked_sum(checked_sum(row.input_tokens, row.output_tokens)?, row.reasoning_tokens)?;
        self.total_tokens = checked_sum(self.total_tokens, row_tokens)?;
        if billing == Billing::Api
            && let Some(c) = row.cost_microusd
        {
            self.priced_microusd = checked_sum(self.priced_microusd, c)?;
        }
        self.runs.insert(run.clone());
        if self.label.as_ref().is_none_or(|(at, _)| *at <= row.recorded_at) {
            self.label = Some((row.recorded_at.clone(), row.agent_label.clone()));
        }
        Ok(())
    }

    fn totals(&self, states: &HashMap<RunKey, RunState>) -> Value {
        let mut classes: BTreeMap<&'static str, i64> =
            CostClass::ALL.iter().map(|c| (c.as_str(), 0)).collect();
        let mut unknown = 0i64;
        let mut incomplete = 0i64;
        for run in &self.runs {
            let state = states.get(run).copied().unwrap_or_else(|| {
                let mut s = RunState::default();
                s.observe(Billing::Unknown, false, false);
                s
            });
            let class = state.class();
            *classes.entry(class.as_str()).or_default() += 1;
            if class == CostClass::UnknownCost {
                unknown += 1;
            }
            if !state.cost_complete() {
                incomplete += 1;
            }
        }
        json!({
            "events": self.events,
            "runs": self.runs.len(),
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "total_tokens": self.total_tokens,
            "priced_microusd": self.priced_microusd,
            "unknown_cost_runs": unknown,
            "incomplete_runs": incomplete,
            "cost_complete": incomplete == 0,
            "classes": classes,
        })
    }
}

fn run_key(row: &CostEventRow) -> RunKey {
    match &row.run_id {
        Some(r) => {
            RunKey::Run { kind: row.principal_kind.clone(), id: row.principal_id.clone(), run: r.clone() }
        }
        None => RunKey::Event(row.id.clone()),
    }
}

/// Group `rows` by `group_by` and total each group. `facts` holds every
/// event of every run in `rows` (`ua_store::cost_events::run_facts`), so a
/// run's class covers its whole history. Returns `{groups: [...], totals}`;
/// each group carries its `key` (and, for `agent`, the principal and its
/// newest label).
pub fn rollup(group_by: GroupBy, rows: &[CostEventRow], facts: &[RunEventFacts]) -> UaResult<Value> {
    let mut states: HashMap<RunKey, RunState> = HashMap::new();
    for f in facts {
        let billing = Billing::parse(&f.billing)?;
        let run =
            RunKey::Run { kind: f.principal_kind.clone(), id: f.principal_id.clone(), run: f.run_id.clone() };
        states.entry(run).or_default().observe(billing, f.has_cost, f.cost_complete);
    }
    // A standalone row is its own run. A run with no facts (never the case
    // for facts read with the same window) is decided by its rows here.
    let covered: BTreeSet<RunKey> = states.keys().cloned().collect();
    for row in rows {
        let run = run_key(row);
        if !covered.contains(&run) {
            let billing = Billing::parse(&row.billing)?;
            states.entry(run).or_default().observe(billing, row.cost_microusd.is_some(), row.cost_complete);
        }
    }
    let mut groups: BTreeMap<Key, Acc> = BTreeMap::new();
    let mut total = Acc::default();
    for row in rows {
        let run = run_key(row);
        let billing = states.get(&run).map_or(Billing::Unknown, RunState::billing);
        let key = match group_by {
            GroupBy::Org => Key::Text(row.org_id.clone()),
            GroupBy::Agent => {
                Key::Principal { kind: row.principal_kind.clone(), id: row.principal_id.clone() }
            }
            GroupBy::Task => row.task_id.map_or(Key::Null, Key::Int),
            GroupBy::Session => row.session_id.clone().map_or(Key::Null, Key::Text),
            GroupBy::Run => row.run_id.clone().map_or(Key::Null, Key::Text),
            GroupBy::Provider => Key::Text(row.provider.clone()),
            GroupBy::Model => Key::Text(row.model.clone()),
            GroupBy::Billing => Key::Text(billing.as_str().to_string()),
        };
        groups.entry(key).or_default().add(row, &run, billing)?;
        total.add(row, &run, billing)?;
    }
    let groups: Vec<Value> = groups
        .iter()
        .map(|(key, acc)| {
            let mut g = acc.totals(&states);
            g["key"] = key.json();
            if let Key::Principal { kind, id } = key {
                g["principal_kind"] = json!(kind);
                g["principal_id"] = json!(id);
                g["agent_label"] = json!(acc.label.as_ref().map(|(_, l)| l.as_str()));
            }
            g
        })
        .collect();
    Ok(json!({ "groups": groups, "totals": total.totals(&states) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_window_is_the_utc_calendar_month() {
        let ts: Timestamp = "2026-12-14T23:59:59Z".parse().unwrap();
        assert_eq!(
            month_window(ts),
            ("2026-12-01T00:00:00+00:00".to_string(), "2027-01-01T00:00:00+00:00".to_string())
        );
        let ts: Timestamp = "2028-02-29T00:00:00Z".parse().unwrap();
        assert_eq!(
            month_window(ts),
            ("2028-02-01T00:00:00+00:00".to_string(), "2028-03-01T00:00:00+00:00".to_string())
        );
        // A local offset does not move the UTC month.
        let ts: Timestamp = "2026-07-01T01:00:00+05:00".parse().unwrap();
        assert_eq!(month_window(ts).0, "2026-06-01T00:00:00+00:00");
    }

    #[test]
    fn group_by_spellings_round_trip() {
        for g in GroupBy::ALL {
            assert_eq!(GroupBy::parse(g.as_str()).unwrap(), g);
        }
        assert!(GroupBy::parse("principal").is_err());
    }

    fn row(id: &str, run: Option<&str>, billing: &str, cost: Option<i64>, complete: bool) -> CostEventRow {
        CostEventRow {
            id: id.into(),
            org_id: "default".into(),
            principal_kind: "agent".into(),
            principal_id: "a1".into(),
            agent_label: "builder-1".into(),
            run_id: run.map(str::to_string),
            task_id: None,
            session_id: None,
            attempt: 1,
            idempotency_key: id.into(),
            source: "harness_reported".into(),
            billing: billing.into(),
            provider: String::new(),
            model: String::new(),
            input_tokens: 1,
            output_tokens: 2,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            cost_microusd: cost,
            cost_complete: complete,
            recorded_at: format!("2026-12-01T00:00:0{}+00:00", id.len() % 10),
            ledger_ulid: id.into(),
        }
    }

    fn facts(rows: &[CostEventRow]) -> Vec<RunEventFacts> {
        rows.iter()
            .filter_map(|r| {
                Some(RunEventFacts {
                    principal_kind: r.principal_kind.clone(),
                    principal_id: r.principal_id.clone(),
                    run_id: r.run_id.clone()?,
                    billing: r.billing.clone(),
                    has_cost: r.cost_microusd.is_some(),
                    cost_complete: r.cost_complete,
                })
            })
            .collect()
    }

    #[test]
    fn a_run_outside_the_window_still_decides_the_class() {
        let early = row("e1", Some("r"), "api", Some(5), false);
        let late = row("e2", Some("r"), "api", Some(7), true);
        // Only the late row is in the window; the early one is in the facts.
        let out = rollup(GroupBy::Run, std::slice::from_ref(&late), &facts(&[early, late.clone()])).unwrap();
        let g = &out["groups"][0];
        assert_eq!(g["key"], "r");
        assert_eq!(g["cost_complete"], false);
        assert_eq!(g["unknown_cost_runs"], 1);
        assert_eq!(g["priced_microusd"], 7);
    }

    #[test]
    fn standalone_rows_are_runs_of_their_own() {
        let rows = [row("a", None, "api", Some(1), true), row("bb", None, "api", None, false)];
        let out = rollup(GroupBy::Org, &rows, &facts(&rows)).unwrap();
        let t = &out["totals"];
        assert_eq!(t["runs"], 2);
        assert_eq!(t["unknown_cost_runs"], 1);
        assert_eq!(t["classes"]["priced"], 1);
        assert_eq!(t["priced_microusd"], 1);
        assert_eq!(out["groups"][0]["key"], "default");
    }

    #[test]
    fn an_agent_group_keeps_a_principal_id_with_colons_whole() {
        let mut r = row("a", None, "api", Some(1), true);
        r.principal_id = "node:host:7".into();
        let out = rollup(GroupBy::Agent, std::slice::from_ref(&r), &[]).unwrap();
        let g = &out["groups"][0];
        assert_eq!(g["key"], "agent:node:host:7");
        assert_eq!(g["principal_kind"], "agent");
        assert_eq!(g["principal_id"], "node:host:7");
    }

    #[test]
    fn an_explicitly_incomplete_subscription_run_reports_incomplete() {
        let rows = [
            row("a", Some("s"), "subscription", None, true),
            row("bb", Some("s"), "subscription", None, false),
        ];
        let out = rollup(GroupBy::Run, &rows, &facts(&rows)).unwrap();
        let g = &out["groups"][0];
        assert_eq!(g["cost_complete"], false);
        assert_eq!(g["incomplete_runs"], 1);
        assert_eq!(g["unknown_cost_runs"], 0);
        assert_eq!(g["classes"]["subscription"], 1);
        assert_eq!(g["priced_microusd"], 0);
    }

    #[test]
    fn two_principals_with_one_run_id_are_two_runs() {
        let mine = row("a", Some("main"), "subscription", None, true);
        let mut theirs = row("bb", Some("main"), "api", None, false);
        theirs.principal_id = "a2".into();
        let rows = [mine.clone(), theirs];
        let out = rollup(GroupBy::Run, &rows, &facts(&rows)).unwrap();
        let g = &out["groups"][0];
        assert_eq!(g["key"], "main");
        assert_eq!(g["runs"], 2, "{g}");
        assert_eq!(g["classes"]["subscription"], 1);
        assert_eq!(g["classes"]["unknown_cost"], 1);
        // The other principal's api, incomplete event does not reach this one.
        let own = rollup(GroupBy::Billing, std::slice::from_ref(&mine), &facts(&rows)).unwrap();
        let g = &own["groups"][0];
        assert_eq!(g["key"], "subscription");
        assert_eq!((g["runs"].clone(), g["cost_complete"].clone()), (json!(1), json!(true)));
    }

    #[test]
    fn sums_refuse_to_overflow() {
        let rows = [row("a", None, "api", Some(i64::MAX), true), row("bb", None, "api", Some(1), true)];
        let e = rollup(GroupBy::Org, &rows, &facts(&rows)).unwrap_err();
        assert_eq!(e.reason_code(), Some("cost_overflow"));
    }
}
