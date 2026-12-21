//! Budget rules, committed-spend evaluation, warning deduplication and
//! operator overrides (`docs/cost-ledger.md` §§5, 6, 7.2, 7.3, 8; slice S2,
//! task #3078).
//!
//! Budgets are declared beside tool rules in `policy.yaml` and parsed
//! fail-closed: any unknown key, duplicate name, invalid USD amount, or
//! invalid scope/period combination fails the whole policy load.
//!
//! All monetary values are signed 64-bit integer microdollars (`$1.00` =
//! `1_000_000`). Threshold comparisons use 128-bit integer arithmetic so
//! `effective_limit * warn_pct` never overflows.

use std::collections::{BTreeSet, HashMap};

use globset::{Glob, GlobMatcher};
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use rusqlite::Connection;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_store::WriteTx;
use ua_store::cost_events::{self, BudgetOverrideRow, CostEventRow, OpenRunRow, RunEventFacts};
use ua_store::ledger::{self, EventInput};

use crate::class::{Billing, CostClass, RunState};
use crate::money::{Rounding, checked_sum, parse_usd, parse_usd_f64};

/// Ledger channel for budget warning crossings (deduplicated per
/// `(org_id, budget_name, scope_kind, scope_id, period_key)`).
pub const CHANNEL_WARNING: &str = "agent.budget.warning";
/// Ledger channel for hard-stop admission refusals (wired in S3).
pub const CHANNEL_BLOCKED: &str = "agent.budget.blocked";
/// Ledger channel for in-flight run halts (wired in S3).
pub const CHANNEL_RUN_STOP: &str = "agent.budget.run_stop";
/// Ledger channel for approved budget overrides.
pub const CHANNEL_OVERRIDE_GRANTED: &str = "agent.budget.override_granted";
/// Ledger channel for early revocation of a budget override.
pub const CHANNEL_OVERRIDE_REVOKED: &str = "agent.budget.override_revoked";

/// Maximum lifetime of one operator-approved budget override (7 days, §7.3).
pub const MAX_OVERRIDE_EXPIRES_SECONDS: i64 = 7 * 24 * 60 * 60;
/// Maximum length of an override reason string.
pub const MAX_OVERRIDE_REASON_CHARS: usize = 500;
/// Maximum length of a `scope_id` identifier (`Id` allow-list in export_schema).
pub const MAX_SCOPE_ID_CHARS: usize = 128;

const ALLOWED_BUDGET_KEYS: &[&str] = &[
    "name",
    "scope",
    "org_id",
    "agents",
    "period",
    "limit_usd",
    "limit_tokens",
    "warn_pct",
    "run_reserve_usd",
    "include_descendants",
    "action",
];

/// What dimension a budget caps (`docs/cost-ledger.md` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetScope {
    Org,
    Agent,
    Task,
}

impl BudgetScope {
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetScope::Org => "org",
            BudgetScope::Agent => "agent",
            BudgetScope::Task => "task",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "org" => Ok(BudgetScope::Org),
            "agent" => Ok(BudgetScope::Agent),
            "task" => Ok(BudgetScope::Task),
            _ => Err(format!("scope must be org, agent or task; got {s:?}")),
        }
    }
}

/// Budget accumulation window (`docs/cost-ledger.md` §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetPeriod {
    Day,
    Month,
    Lifetime,
}

impl BudgetPeriod {
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetPeriod::Day => "day",
            BudgetPeriod::Month => "month",
            BudgetPeriod::Lifetime => "lifetime",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "day" => Ok(BudgetPeriod::Day),
            "month" => Ok(BudgetPeriod::Month),
            "lifetime" => Ok(BudgetPeriod::Lifetime),
            _ => Err(format!("period must be day, month or lifetime; got {s:?}")),
        }
    }
}

/// Action taken once committed spend reaches `effective_limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetAction {
    Block,
    Warn,
}

impl BudgetAction {
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetAction::Block => "block",
            BudgetAction::Warn => "warn",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "block" => Ok(BudgetAction::Block),
            "warn" => Ok(BudgetAction::Warn),
            _ => Err(format!("action must be block or warn; got {s:?}")),
        }
    }
}

/// Live state of a budget evaluation (`docs/cost-ledger.md` §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetState {
    Ok,
    Warning,
    Exhausted,
}

impl BudgetState {
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetState::Ok => "ok",
            BudgetState::Warning => "warning",
            BudgetState::Exhausted => "exhausted",
        }
    }
}

/// One validated budget rule parsed from `policy.yaml` (`docs/cost-ledger.md` §6,
/// `docs/team-board-and-steering.md` §4).
#[derive(Debug, Clone)]
pub struct BudgetRule {
    pub name: String,
    pub scope: BudgetScope,
    /// `None` matches every organization (omitted or `"*"`).
    pub org_id: Option<String>,
    /// Agent label / principal-id globs (non-empty for `Agent`, empty otherwise).
    pub agents: Vec<String>,
    agent_matchers: Vec<GlobMatcher>,
    pub period: BudgetPeriod,
    /// Optional dollar ceiling in integer microdollars (`> 0` when set).
    pub limit_microusd: Option<i64>,
    /// Optional token ceiling over `input_tokens + output_tokens` across all
    /// billing classes (`> 0` when set). `cache_read_tokens`,
    /// `cache_write_tokens`, and `reasoning_tokens` are breakdown columns
    /// already accounted for in `input_tokens` / `output_tokens` and are not
    /// double-counted.
    pub limit_tokens: Option<i64>,
    pub warn_pct: u8,
    pub run_reserve_microusd: i64,
    /// For `scope: task`, aggregate across the mission root and all descendant tasks.
    pub include_descendants: bool,
    pub action: BudgetAction,
}

impl BudgetRule {
    /// Whether this budget applies to organization `org`.
    pub fn matches_org(&self, org: &str) -> bool {
        self.org_id.as_deref().is_none_or(|target| target == org)
    }

    /// Whether an `agent`-scoped budget matches `(principal_id, agent_label)`.
    pub fn matches_agent(&self, principal_id: &str, agent_label: &str) -> bool {
        self.scope == BudgetScope::Agent
            && self.agent_matchers.iter().any(|m| m.is_match(principal_id) || m.is_match(agent_label))
    }
}

fn valid_budget_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_scope_id(s: &str) -> bool {
    (1..=MAX_SCOPE_ID_CHARS).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn parse_policy_usd(v: &Value, key: &str, rule: &str) -> Result<i64, String> {
    let parsed = match v {
        Value::String(s) => parse_usd(s, Rounding::Down),
        Value::Number(n) => match n.as_f64() {
            Some(f) => parse_usd_f64(f, Rounding::Down),
            None => Err(UaError::invalid("non-finite number")),
        },
        _ => {
            return Err(format!(
                "budget {rule:?}: {key:?} must be a USD decimal string or non-negative number, got {v}"
            ));
        }
    };
    parsed.map_err(|e| format!("budget {rule:?}: {key:?}: {e}"))
}

/// Parse and validate the top-level `budgets:` list from `policy.yaml`
/// (`docs/cost-ledger.md` §6.1). Fails closed on any unknown field, duplicate
/// name, or invalid value.
pub fn parse_budgets_value(raw: Option<&Value>) -> Result<Vec<BudgetRule>, String> {
    let list = match raw {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => return Err("policy 'budgets' must be a list".into()),
    };
    let mut out = Vec::with_capacity(list.len());
    let mut seen_names = BTreeSet::new();
    for (idx, item) in list.iter().enumerate() {
        let Some(map) = item.as_object() else {
            return Err(format!("budget[{idx}]: each budget must be a YAML mapping"));
        };
        // Reject unknown keys (`#[serde(deny_unknown_fields)]`, §6.1).
        for key in map.keys() {
            if !ALLOWED_BUDGET_KEYS.contains(&key.as_str()) {
                return Err(format!(
                    "budget[{idx}]: unknown field {key:?}; allowed: {}",
                    ALLOWED_BUDGET_KEYS.join(", ")
                ));
            }
        }
        let name = map
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| format!("budget[{idx}]: missing string field 'name'"))?;
        if !valid_budget_name(name) {
            return Err(format!("budget {name:?}: name must be 1-64 characters of [a-zA-Z0-9_-]"));
        }
        if !seen_names.insert(name.to_string()) {
            return Err(format!("budget {name:?}: duplicate budget name"));
        }

        let scope_str = map
            .get("scope")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| format!("budget {name:?}: missing string field 'scope'"))?;
        let scope = BudgetScope::parse(scope_str).map_err(|e| format!("budget {name:?}: {e}"))?;

        let org_id = match map.get("org_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    return Err(format!("budget {name:?}: 'org_id' must not be empty"));
                }
                if t == "*" { None } else { Some(t.to_string()) }
            }
            Some(other) => {
                return Err(format!("budget {name:?}: 'org_id' must be a string, got {other}"));
            }
        };

        let (agents, agent_matchers) = match map.get("agents") {
            None | Some(Value::Null) => {
                if scope == BudgetScope::Agent {
                    return Err(format!("budget {name:?}: scope 'agent' requires a non-empty 'agents' list"));
                }
                (Vec::new(), Vec::new())
            }
            Some(Value::Array(arr)) => {
                if scope != BudgetScope::Agent {
                    return Err(format!(
                        "budget {name:?}: 'agents' is forbidden for scope '{}'",
                        scope.as_str()
                    ));
                }
                if arr.is_empty() {
                    return Err(format!("budget {name:?}: 'agents' must not be empty"));
                }
                let mut patterns = Vec::with_capacity(arr.len());
                let mut matchers = Vec::with_capacity(arr.len());
                for entry in arr {
                    let pat = entry.as_str().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
                        format!("budget {name:?}: each 'agents' entry must be a non-empty string")
                    })?;
                    let matcher = Glob::new(pat)
                        .map_err(|e| format!("budget {name:?}: invalid agent glob {pat:?}: {e}"))?
                        .compile_matcher();
                    patterns.push(pat.to_string());
                    matchers.push(matcher);
                }
                (patterns, matchers)
            }
            Some(_) => return Err(format!("budget {name:?}: 'agents' must be a list of strings")),
        };

        let period_str = map
            .get("period")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| format!("budget {name:?}: missing string field 'period'"))?;
        let period = BudgetPeriod::parse(period_str).map_err(|e| format!("budget {name:?}: {e}"))?;
        if period == BudgetPeriod::Lifetime && scope != BudgetScope::Task {
            return Err(format!(
                "budget {name:?}: period 'lifetime' is valid only for scope 'task', not '{}'",
                scope.as_str()
            ));
        }

        let limit_microusd = match map.get("limit_usd") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let parsed = parse_policy_usd(v, "limit_usd", name)?;
                if parsed <= 0 {
                    return Err(format!("budget {name:?}: 'limit_usd' must be strictly positive"));
                }
                Some(parsed)
            }
        };

        let limit_tokens = match map.get("limit_tokens") {
            None | Some(Value::Null) => None,
            Some(v) => {
                if v.is_boolean() {
                    return Err(format!(
                        "budget {name:?}: 'limit_tokens' must be a positive integer, got {v}"
                    ));
                }
                let n = v.as_i64().ok_or_else(|| {
                    format!("budget {name:?}: 'limit_tokens' must be a positive integer, got {v}")
                })?;
                if n <= 0 {
                    return Err(format!("budget {name:?}: 'limit_tokens' must be strictly positive"));
                }
                Some(n)
            }
        };

        if limit_microusd.is_none() && limit_tokens.is_none() {
            return Err(format!(
                "budget {name:?}: must specify at least one of 'limit_usd' or 'limit_tokens'"
            ));
        }

        let run_reserve_microusd = match map.get("run_reserve_usd") {
            None | Some(Value::Null) => 0,
            Some(v) => parse_policy_usd(v, "run_reserve_usd", name)?,
        };
        if run_reserve_microusd < 0 {
            return Err(format!("budget {name:?}: 'run_reserve_usd' must be >= 0"));
        }
        match limit_microusd {
            Some(lim) if run_reserve_microusd > lim => {
                return Err(format!("budget {name:?}: 'run_reserve_usd' must be >= 0 and <= limit_usd"));
            }
            None if run_reserve_microusd > 0 => {
                return Err(format!("budget {name:?}: 'run_reserve_usd' requires 'limit_usd'"));
            }
            _ => {}
        }

        let include_descendants = match map.get("include_descendants") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(other) => {
                return Err(format!("budget {name:?}: 'include_descendants' must be a boolean, got {other}"));
            }
        };
        if include_descendants && scope != BudgetScope::Task {
            return Err(format!(
                "budget {name:?}: 'include_descendants' is valid only for scope 'task', not '{}'",
                scope.as_str()
            ));
        }

        let warn_pct = match map.get("warn_pct") {
            None | Some(Value::Null) => 80u8,
            Some(v) => {
                let n = v.as_i64().ok_or_else(|| {
                    format!("budget {name:?}: 'warn_pct' must be an integer 1..=100, got {v}")
                })?;
                if !(1..=100).contains(&n) {
                    return Err(format!("budget {name:?}: 'warn_pct' must be in 1..=100, got {n}"));
                }
                n as u8
            }
        };

        let action = match map.get("action") {
            None | Some(Value::Null) => BudgetAction::Block,
            Some(Value::String(s)) => {
                BudgetAction::parse(s.trim()).map_err(|e| format!("budget {name:?}: {e}"))?
            }
            Some(other) => {
                return Err(format!("budget {name:?}: 'action' must be block or warn, got {other}"));
            }
        };

        out.push(BudgetRule {
            name: name.to_string(),
            scope,
            org_id,
            agents,
            agent_matchers,
            period,
            limit_microusd,
            limit_tokens,
            warn_pct,
            run_reserve_microusd,
            include_descendants,
            action,
        });
    }
    Ok(out)
}

/// Canonical UTC `period_key` and optional `[since, until)` storage-form
/// bounds for `period` at `now` (`docs/cost-ledger.md` §§5, 6.1).
pub fn period_window(period: BudgetPeriod, now: Timestamp) -> (String, Option<(String, String)>) {
    let today = now.to_zoned_datetime(TimeZone::UTC).date();
    let at = |d: Date| {
        TimeZone::UTC.to_timestamp(d.at(0, 0, 0, 0)).map(ua_core::time::format_ts).unwrap_or_default()
    };
    match period {
        BudgetPeriod::Day => {
            let key = format!("{:04}-{:02}-{:02}", today.year(), today.month(), today.day());
            let next = today.tomorrow().unwrap_or(Date::MAX);
            (key, Some((at(today), at(next))))
        }
        BudgetPeriod::Month => {
            let key = format!("{:04}-{:02}", today.year(), today.month());
            let first = today.first_of_month();
            let next = first.last_of_month().tomorrow().unwrap_or(Date::MAX);
            (key, Some((at(first), at(next))))
        }
        BudgetPeriod::Lifetime => ("total".to_string(), None),
    }
}

/// Result of evaluating one budget rule against live spend, open runs, and
/// active overrides (`docs/cost-ledger.md` §§6.2, 8; `docs/team-board-and-steering.md` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetEvaluation {
    pub org_id: String,
    pub budget_name: String,
    pub scope_kind: BudgetScope,
    pub scope_id: String,
    pub period: BudgetPeriod,
    pub period_key: String,
    pub action: BudgetAction,
    pub limit_microusd: Option<i64>,
    pub active_override_microusd: i64,
    pub effective_limit_microusd: Option<i64>,
    pub recorded_known_microusd: i64,
    pub unknown_finished_runs: i64,
    pub open_run_reserve_microusd: i64,
    pub committed_microusd: i64,
    pub remaining_microusd: Option<i64>,
    pub limit_tokens: Option<i64>,
    pub committed_tokens: i64,
    pub remaining_tokens: Option<i64>,
    pub include_descendants: bool,
    pub run_reserve_microusd: i64,
    pub warn_pct: u8,
    pub uncovered_unknown_runs: i64,
    pub uncovered_unknown_microusd: i64,
    pub state: BudgetState,
}

impl BudgetEvaluation {
    /// Whether this budget has reached or exceeded its USD or token ceiling.
    pub fn is_exhausted(&self) -> bool {
        self.state == BudgetState::Exhausted
    }

    /// Whether the USD limit (when configured) is exhausted.
    pub fn is_usd_exhausted(&self) -> bool {
        self.effective_limit_microusd.is_some_and(|lim| self.committed_microusd >= lim)
    }

    /// Whether the token limit (when configured) is exhausted.
    pub fn is_tokens_exhausted(&self) -> bool {
        self.limit_tokens.is_some_and(|lim| self.committed_tokens >= lim)
    }

    /// Wire JSON representation for `budget_status` (`docs/cost-ledger.md` §8).
    pub fn to_status_json(&self) -> Value {
        json!({
            "budget_name": self.budget_name,
            "scope_kind": self.scope_kind.as_str(),
            "scope_id": self.scope_id,
            "period": self.period.as_str(),
            "period_key": self.period_key,
            "action": self.action.as_str(),
            "committed_microusd": self.committed_microusd,
            "limit_microusd": self.limit_microusd,
            "effective_limit_microusd": self.effective_limit_microusd,
            "remaining_microusd": self.remaining_microusd,
            "committed_tokens": self.committed_tokens,
            "limit_tokens": self.limit_tokens,
            "remaining_tokens": self.remaining_tokens,
            "include_descendants": self.include_descendants,
            "open_run_reserve_microusd": self.open_run_reserve_microusd,
            "active_override_microusd": self.active_override_microusd,
            "run_reserve_microusd": self.run_reserve_microusd,
            "warn_pct": self.warn_pct,
            "uncovered_unknown_runs": self.uncovered_unknown_runs,
            "uncovered_unknown_microusd": self.uncovered_unknown_microusd,
            "state": self.state.as_str(),
        })
    }

    /// Warning summary returned inside `cost_record.budget_warnings`.
    pub fn to_warning_json(&self, warning_ulid: Option<&str>) -> Value {
        json!({
            "budget_name": self.budget_name,
            "scope_kind": self.scope_kind.as_str(),
            "scope_id": self.scope_id,
            "period_key": self.period_key,
            "committed_microusd": self.committed_microusd,
            "limit_microusd": self.limit_microusd,
            "effective_limit_microusd": self.effective_limit_microusd,
            "committed_tokens": self.committed_tokens,
            "limit_tokens": self.limit_tokens,
            "warn_pct": self.warn_pct,
            "uncovered_unknown_runs": self.uncovered_unknown_runs,
            "uncovered_unknown_microusd": self.uncovered_unknown_microusd,
            "state": self.state.as_str(),
            "ledger_ulid": warning_ulid,
        })
    }

    /// Ledger payload for `agent.budget.warning` (`docs/cost-ledger.md` §5).
    /// Leaves `"actor"` absent so `ledger::stamp_actor` stamps the principal.
    pub fn warning_event_payload(&self) -> Value {
        json!({
            "org_id": self.org_id,
            "budget_name": self.budget_name,
            "scope_kind": self.scope_kind.as_str(),
            "scope_id": self.scope_id,
            "period_key": self.period_key,
            "committed_microusd": self.committed_microusd,
            "limit_microusd": self.limit_microusd,
            "effective_limit_microusd": self.effective_limit_microusd,
            "committed_tokens": self.committed_tokens,
            "limit_tokens": self.limit_tokens,
            "warn_pct": self.warn_pct,
            "uncovered_unknown_runs": self.uncovered_unknown_runs,
            "uncovered_unknown_microusd": self.uncovered_unknown_microusd,
        })
    }
    /// Ledger payload for `agent.budget.blocked` (`docs/cost-ledger.md` §5).
    /// Leaves `"actor"` absent so `ledger::stamp_actor` stamps the principal.
    pub fn blocked_event_payload(&self, gate: &str) -> Value {
        json!({
            "org_id": self.org_id,
            "budget_name": self.budget_name,
            "scope_kind": self.scope_kind.as_str(),
            "scope_id": self.scope_id,
            "period_key": self.period_key,
            "committed_microusd": self.committed_microusd,
            "limit_microusd": self.limit_microusd,
            "effective_limit_microusd": self.effective_limit_microusd,
            "reserve_microusd": self.run_reserve_microusd,
            "committed_tokens": self.committed_tokens,
            "limit_tokens": self.limit_tokens,
            "gate": gate,
        })
    }

    /// Ledger payload for `agent.budget.run_stop` (`docs/cost-ledger.md` §5).
    /// Leaves `"actor"` absent so `ledger::stamp_actor` stamps the principal.
    pub fn run_stop_event_payload(&self, run_id: &str, halt_scope: &str) -> Value {
        json!({
            "org_id": self.org_id,
            "budget_name": self.budget_name,
            "run_id": run_id,
            "period_key": self.period_key,
            "committed_microusd": self.committed_microusd,
            "limit_microusd": self.limit_microusd,
            "effective_limit_microusd": self.effective_limit_microusd,
            "committed_tokens": self.committed_tokens,
            "limit_tokens": self.limit_tokens,
            "halt_scope": halt_scope,
        })
    }
}
/// Format integer microdollars as `$X.XX` (or up to 6 decimals if fractional cents).
fn format_usd(microusd: i64) -> String {
    let sign = if microusd < 0 { "-" } else { "" };
    let abs = microusd.unsigned_abs();
    let dollars = abs / 1_000_000;
    let rem = abs % 1_000_000;
    if rem.is_multiple_of(10_000) {
        format!("{sign}${dollars}.{:02}", rem / 10_000)
    } else {
        let frac = format!("{rem:06}");
        format!("{sign}${dollars}.{}", frac.trim_end_matches('0'))
    }
}

/// Structured machine-readable refusal details (`docs/cost-ledger.md` §7.2).
/// Sets `override_tool` to `null` when a token ceiling blocks the action,
/// because `budget_override_request` grants USD headroom only and cannot clear
/// a token block.
pub fn budget_exceeded_details(eval: &BudgetEvaluation) -> Value {
    let override_tool =
        if eval.is_tokens_exhausted() { Value::Null } else { json!("budget_override_request") };
    json!({
        "budget": eval.budget_name,
        "scope": eval.scope_kind.as_str(),
        "period": eval.period_key,
        "committed_microusd": eval.committed_microusd,
        "limit_microusd": eval.limit_microusd,
        "effective_limit_microusd": eval.effective_limit_microusd,
        "reserve_microusd": eval.run_reserve_microusd,
        "committed_tokens": eval.committed_tokens,
        "limit_tokens": eval.limit_tokens,
        "override_tool": override_tool,
    })
}

/// Refusal error for an exhausted `block` budget (`docs/cost-ledger.md` §7.2).
pub fn budget_exceeded_error(eval: &BudgetEvaluation) -> UaError {
    let usd_blocked = eval.effective_limit_microusd.is_some_and(|eff| {
        eval.committed_microusd >= eff
            || eval.committed_microusd.saturating_add(eval.run_reserve_microusd) > eff
    });
    let tokens_blocked = eval.is_tokens_exhausted();
    let msg = match (usd_blocked, eval.effective_limit_microusd, tokens_blocked, eval.limit_tokens) {
        (true, Some(eff), true, Some(tok_lim)) => format!(
            "budget {:?} ({} scope, period {}) exhausted: {} / {} committed (reserve {}); {} / {} tokens committed; raise limit_tokens in policy.yaml",
            eval.budget_name,
            eval.scope_kind.as_str(),
            eval.period_key,
            format_usd(eval.committed_microusd),
            format_usd(eff),
            format_usd(eval.run_reserve_microusd),
            eval.committed_tokens,
            tok_lim,
        ),
        (true, Some(eff), _, _) => format!(
            "budget {:?} ({} scope, period {}) exhausted: {} / {} committed (reserve {})",
            eval.budget_name,
            eval.scope_kind.as_str(),
            eval.period_key,
            format_usd(eval.committed_microusd),
            format_usd(eff),
            format_usd(eval.run_reserve_microusd),
        ),
        (_, _, true, Some(tok_lim)) => format!(
            "budget {:?} ({} scope, period {}) exhausted: {} / {} tokens committed; raise limit_tokens in policy.yaml",
            eval.budget_name,
            eval.scope_kind.as_str(),
            eval.period_key,
            eval.committed_tokens,
            tok_lim,
        ),
        _ => format!(
            "budget {:?} ({} scope, period {}) exhausted",
            eval.budget_name,
            eval.scope_kind.as_str(),
            eval.period_key,
        ),
    };
    UaError::denied_with_details("budget_exceeded", msg, budget_exceeded_details(eval))
}

/// Run identity key matching `rollup.rs`: `(principal_kind, principal_id, run_id)`
/// for run-backed rows, or `event:<id>` for standalone rows (`run_id IS NULL`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RunKey {
    Run { kind: String, id: String, run: String },
    Event(String),
}

fn run_key_of(row: &CostEventRow) -> RunKey {
    match &row.run_id {
        Some(r) => {
            RunKey::Run { kind: row.principal_kind.clone(), id: row.principal_id.clone(), run: r.clone() }
        }
        None => RunKey::Event(row.id.clone()),
    }
}

fn build_run_states(rows: &[CostEventRow], facts: &[RunEventFacts]) -> HashMap<RunKey, RunState> {
    let mut states: HashMap<RunKey, RunState> = HashMap::new();
    for f in facts {
        let billing = Billing::parse(&f.billing).unwrap_or(Billing::Unknown);
        let key =
            RunKey::Run { kind: f.principal_kind.clone(), id: f.principal_id.clone(), run: f.run_id.clone() };
        states.entry(key).or_default().observe(billing, f.has_cost, f.cost_complete);
    }
    for row in rows {
        if row.run_id.is_none() {
            let billing = Billing::parse(&row.billing).unwrap_or(Billing::Unknown);
            let mut s = RunState::default();
            s.observe(billing, row.cost_microusd.is_some(), row.cost_complete);
            states.insert(RunKey::Event(row.id.clone()), s);
        }
    }
    states
}

fn row_matches_scope(
    rule: &BudgetRule,
    scope_id: &str,
    row: &CostEventRow,
    task_ids: Option<&BTreeSet<i64>>,
) -> bool {
    match rule.scope {
        BudgetScope::Org => true,
        BudgetScope::Agent => row.principal_kind == "agent" && row.principal_id == scope_id,
        BudgetScope::Task => row.task_id.is_some_and(|tid| task_ids.is_some_and(|set| set.contains(&tid))),
    }
}

fn open_run_matches_scope(
    rule: &BudgetRule,
    scope_id: &str,
    open: &OpenRunRow,
    task_ids: Option<&BTreeSet<i64>>,
) -> bool {
    match rule.scope {
        BudgetScope::Org => true,
        BudgetScope::Agent => match open.agent_id.as_deref() {
            Some(aid) => aid == scope_id,
            None => open.agent_label == scope_id,
        },
        BudgetScope::Task => open.task_id.is_some_and(|tid| task_ids.is_some_and(|set| set.contains(&tid))),
    }
}

/// Evaluate one budget rule for `(org_id, scope_id)` at `now` (`docs/cost-ledger.md` §6.2).
///
/// - For `scope: org`, `scope_id` is `org_id`.
/// - For `scope: agent`, `scope_id` is the principal's stable `principal_id`.
/// - For `scope: task`, `scope_id` is the canonical base-10 decimal `task_id.to_string()`.
pub fn evaluate_budget(
    conn: &Connection,
    rule: &BudgetRule,
    org_id: &str,
    scope_id: &str,
    now: Timestamp,
) -> UaResult<BudgetEvaluation> {
    evaluate_budget_with_descendants(conn, rule, org_id, scope_id, rule.include_descendants, now)
}

/// Like [`evaluate_budget`], optionally aggregating across `scope_id` and all
/// of its descendant tasks in `org_id` when `rule.scope == BudgetScope::Task`
/// and `include_descendants` is `true`.
pub fn evaluate_budget_with_descendants(
    conn: &Connection,
    rule: &BudgetRule,
    org_id: &str,
    scope_id: &str,
    include_descendants: bool,
    now: Timestamp,
) -> UaResult<BudgetEvaluation> {
    let use_descendants = rule.scope == BudgetScope::Task && include_descendants;
    let task_ids_vec: Option<Vec<i64>> = if rule.scope == BudgetScope::Task {
        let tid = scope_id.parse::<i64>().map_err(|_| {
            UaError::invalid(format!("task budget scope_id must be a positive integer; got {scope_id:?}"))
        })?;
        if use_descendants {
            Some(cost_events::task_subtree_ids(conn, org_id, tid)?)
        } else {
            Some(vec![tid])
        }
    } else {
        None
    };
    let task_id_set: Option<BTreeSet<i64>> = task_ids_vec.as_ref().map(|ids| ids.iter().copied().collect());

    let now_str = ua_core::time::format_ts(now);
    let (period_key, window_owned) = period_window(rule.period, now);
    let window = window_owned.as_ref().map(|(s, u)| (s.as_str(), u.as_str()));

    let rows = cost_events::budget_window_rows_for_tasks(conn, org_id, window, task_ids_vec.as_deref())?;
    let facts = cost_events::budget_run_facts_for_tasks(conn, org_id, window, task_ids_vec.as_deref())?;
    let open_runs = cost_events::open_active_runs_for_tasks(conn, org_id, task_ids_vec.as_deref(), &now_str)?;
    let overrides =
        cost_events::active_overrides(conn, org_id, &rule.name, rule.scope.as_str(), scope_id, &now_str)?;

    let mut active_override_microusd: i64 = 0;
    for ov in &overrides {
        active_override_microusd = checked_sum(active_override_microusd, ov.extra_microusd)?;
    }
    let effective_limit_microusd = match rule.limit_microusd {
        Some(lim) => Some(checked_sum(lim, active_override_microusd)?),
        None => None,
    };

    let states = build_run_states(&rows, &facts);

    // Collect open run IDs matching this budget's scope so open runs are
    // partitioned cleanly into `open_run_exposure` without double-counting.
    let mut matching_open_run_ids: BTreeSet<String> = BTreeSet::new();
    for open in &open_runs {
        if open_run_matches_scope(rule, scope_id, open, task_id_set.as_ref()) {
            matching_open_run_ids.insert(open.run_id.clone());
        }
    }

    // Aggregate per-run known USD spend and total token spend
    // (`input_tokens + output_tokens`, across ALL billing classes) over
    // matching window rows. `reasoning_tokens` is a breakdown subset of
    // `output_tokens` (matching Codex and ACP conventions) and is not
    // double-counted.
    let mut per_run_known: HashMap<RunKey, i64> = HashMap::new();
    let mut open_run_keys: HashMap<String, Vec<RunKey>> = HashMap::new();
    let mut committed_tokens: i64 = 0;
    for row in &rows {
        if !row_matches_scope(rule, scope_id, row, task_id_set.as_ref()) {
            continue;
        }
        let row_tokens = checked_sum(row.input_tokens, row.output_tokens)?;
        committed_tokens = checked_sum(committed_tokens, row_tokens)?;
        let rk = run_key_of(row);
        let state = states.get(&rk).copied().unwrap_or_default();
        let entry = per_run_known.entry(rk.clone()).or_insert(0);
        if state.billing() == Billing::Api
            && let Some(c) = row.cost_microusd
        {
            *entry = checked_sum(*entry, c)?;
        }
        if let RunKey::Run { ref run, .. } = rk
            && matching_open_run_ids.contains(run)
        {
            let list = open_run_keys.entry(run.clone()).or_default();
            if !list.contains(&rk) {
                list.push(rk);
            }
        }
    }

    let mut recorded_known_microusd: i64 = 0;
    let mut unknown_finished_runs: i64 = 0;
    let mut open_run_exposure: i64 = 0;
    let mut open_run_reserve_microusd: i64 = 0;
    let mut uncovered_unknown_runs: i64 = 0;
    let mut uncovered_unknown_microusd: i64 = 0;

    // 1. Finished runs (and standalone events with run_id IS NULL).
    for (rk, known) in &per_run_known {
        if let RunKey::Run { run, .. } = rk
            && matching_open_run_ids.contains(run)
        {
            continue;
        }
        let state = states.get(rk).copied().unwrap_or_default();
        match state.class() {
            CostClass::Priced => {
                recorded_known_microusd = checked_sum(recorded_known_microusd, *known)?;
            }
            CostClass::UnknownCost => {
                recorded_known_microusd = checked_sum(recorded_known_microusd, *known)?;
                unknown_finished_runs = checked_sum(unknown_finished_runs, 1)?;
                if rule.run_reserve_microusd == 0 {
                    uncovered_unknown_runs = checked_sum(uncovered_unknown_runs, 1)?;
                    uncovered_unknown_microusd = checked_sum(uncovered_unknown_microusd, *known)?;
                }
            }
            CostClass::Subscription | CostClass::Local => {}
        }
    }

    // 2. Active open runs (partitioned out of `recorded_known`).
    for run_id in &matching_open_run_ids {
        match open_run_keys.get(run_id) {
            Some(keys) if !keys.is_empty() => {
                for rk in keys {
                    let open_known = per_run_known.get(rk).copied().unwrap_or(0);
                    let state = states.get(rk).copied().unwrap_or_default();
                    if matches!(state.billing(), Billing::Subscription | Billing::Local) {
                        continue;
                    }
                    if state.class() == CostClass::UnknownCost || !state.cost_complete() {
                        let exp = checked_sum(open_known, rule.run_reserve_microusd)?;
                        open_run_exposure = checked_sum(open_run_exposure, exp)?;
                        open_run_reserve_microusd =
                            checked_sum(open_run_reserve_microusd, rule.run_reserve_microusd)?;
                        if rule.run_reserve_microusd == 0 {
                            uncovered_unknown_runs = checked_sum(uncovered_unknown_runs, 1)?;
                            uncovered_unknown_microusd = checked_sum(uncovered_unknown_microusd, open_known)?;
                        }
                    } else {
                        let exp = rule.run_reserve_microusd.max(open_known);
                        let reserve_part = exp.saturating_sub(open_known);
                        open_run_exposure = checked_sum(open_run_exposure, exp)?;
                        open_run_reserve_microusd = checked_sum(open_run_reserve_microusd, reserve_part)?;
                    }
                }
            }
            _ => {
                // Active open run with no cost events yet: reserve `run_reserve_microusd`.
                open_run_exposure = checked_sum(open_run_exposure, rule.run_reserve_microusd)?;
                open_run_reserve_microusd =
                    checked_sum(open_run_reserve_microusd, rule.run_reserve_microusd)?;
            }
        }
    }

    let unknown_reserve = unknown_finished_runs.checked_mul(rule.run_reserve_microusd).ok_or_else(|| {
        UaError::conflict_code("cost_overflow", "budget unknown-run reserve overflowed i64")
    })?;
    let committed_microusd =
        checked_sum(checked_sum(recorded_known_microusd, unknown_reserve)?, open_run_exposure)?;
    let remaining_microusd =
        effective_limit_microusd.map(|eff| eff.saturating_sub(committed_microusd).max(0));
    let remaining_tokens = rule.limit_tokens.map(|lim| lim.saturating_sub(committed_tokens).max(0));

    let usd_state = match effective_limit_microusd {
        Some(eff) if committed_microusd >= eff => BudgetState::Exhausted,
        Some(eff) if i128::from(committed_microusd) * 100 >= i128::from(eff) * i128::from(rule.warn_pct) => {
            BudgetState::Warning
        }
        _ => BudgetState::Ok,
    };
    let token_state = match rule.limit_tokens {
        Some(lim) if committed_tokens >= lim => BudgetState::Exhausted,
        Some(lim) if i128::from(committed_tokens) * 100 >= i128::from(lim) * i128::from(rule.warn_pct) => {
            BudgetState::Warning
        }
        _ => BudgetState::Ok,
    };
    let state = match (usd_state, token_state) {
        (BudgetState::Exhausted, _) | (_, BudgetState::Exhausted) => BudgetState::Exhausted,
        (BudgetState::Warning, _) | (_, BudgetState::Warning) => BudgetState::Warning,
        _ => BudgetState::Ok,
    };

    Ok(BudgetEvaluation {
        org_id: org_id.to_string(),
        budget_name: rule.name.clone(),
        scope_kind: rule.scope,
        scope_id: scope_id.to_string(),
        period: rule.period,
        period_key,
        action: rule.action,
        limit_microusd: rule.limit_microusd,
        active_override_microusd,
        effective_limit_microusd,
        recorded_known_microusd,
        unknown_finished_runs,
        open_run_reserve_microusd,
        committed_microusd,
        remaining_microusd,
        limit_tokens: rule.limit_tokens,
        committed_tokens,
        remaining_tokens,
        include_descendants: use_descendants,
        run_reserve_microusd: rule.run_reserve_microusd,
        warn_pct: rule.warn_pct,
        uncovered_unknown_runs,
        uncovered_unknown_microusd,
        state,
    })
}

/// Evaluate every rule in `rules` that matches `(org_id, principal_id,
/// agent_label, task_id)` at `now`.
pub fn evaluate_matching_budgets(
    conn: &Connection,
    rules: &[BudgetRule],
    org_id: &str,
    principal_id: &str,
    agent_label: &str,
    task_id: Option<i64>,
    now: Timestamp,
) -> UaResult<Vec<BudgetEvaluation>> {
    evaluate_matching_budgets_with_descendants(
        conn,
        rules,
        org_id,
        principal_id,
        agent_label,
        task_id,
        false,
        now,
    )
}

/// Like [`evaluate_matching_budgets`], allowing the caller (`budget_status`) to
/// evaluate `task`-scoped budgets across `task_id` and its descendants even
/// when the rule itself does not set `include_descendants: true`. When a rule
/// DOES set `include_descendants: true`, `task_id` resolves to its mission root
/// in `org_id` so every child task shares the mission budget ceiling.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_matching_budgets_with_descendants(
    conn: &Connection,
    rules: &[BudgetRule],
    org_id: &str,
    principal_id: &str,
    agent_label: &str,
    task_id: Option<i64>,
    include_descendants: bool,
    now: Timestamp,
) -> UaResult<Vec<BudgetEvaluation>> {
    let mut out = Vec::new();
    for rule in rules {
        if !rule.matches_org(org_id) {
            continue;
        }
        let (scope_id, use_descendants) = match rule.scope {
            BudgetScope::Org => (org_id.to_string(), false),
            BudgetScope::Agent => {
                if !rule.matches_agent(principal_id, agent_label) {
                    continue;
                }
                (principal_id.to_string(), false)
            }
            BudgetScope::Task => match task_id {
                Some(tid) => {
                    if rule.include_descendants {
                        let root = cost_events::task_root_id(conn, org_id, tid)?.unwrap_or(tid);
                        (root.to_string(), true)
                    } else {
                        (tid.to_string(), include_descendants)
                    }
                }
                None => continue,
            },
        };
        out.push(evaluate_budget_with_descendants(conn, rule, org_id, &scope_id, use_descendants, now)?);
    }
    Ok(out)
}

/// Emit `agent.budget.warning` once per `(org_id, budget_name, scope_kind,
/// scope_id, period_key)` when `eval.state` is `Warning` or `Exhausted`
/// (`docs/cost-ledger.md` §5). Returns `Some(ulid)` on first emission and
/// `None` if already emitted for this window or if state is `Ok`.
pub fn emit_warning_if_needed(
    tx: &mut WriteTx<'_>,
    eval: &BudgetEvaluation,
    originator: &str,
) -> UaResult<Option<String>> {
    if eval.state == BudgetState::Ok {
        return Ok(None);
    }
    let org = eval.org_id.as_str();
    let dedupe_key = format!(
        "budget.warning:{}:{}:{}:{}:{}",
        org,
        eval.budget_name,
        eval.scope_kind.as_str(),
        eval.scope_id,
        eval.period_key
    );
    let appended = ledger::append(
        tx,
        EventInput::new(org, CHANNEL_WARNING, eval.warning_event_payload()).by(originator).dedupe(dedupe_key),
    )?;
    Ok(appended.map(|e| e.ulid))
}

/// Emit `agent.budget.blocked` once per `(org_id, budget_name, scope_kind,
/// scope_id, period_key)` (`docs/cost-ledger.md` §5).
pub fn emit_blocked_if_needed(
    tx: &mut WriteTx<'_>,
    eval: &BudgetEvaluation,
    gate: &str,
    originator: &str,
) -> UaResult<Option<String>> {
    let org = eval.org_id.as_str();
    let dedupe_key = format!(
        "budget.blocked:{}:{}:{}:{}:{}",
        org,
        eval.budget_name,
        eval.scope_kind.as_str(),
        eval.scope_id,
        eval.period_key
    );
    let appended = ledger::append(
        tx,
        EventInput::new(org, CHANNEL_BLOCKED, eval.blocked_event_payload(gate))
            .by(originator)
            .dedupe(dedupe_key),
    )?;
    Ok(appended.map(|e| e.ulid))
}

/// Emit `agent.budget.run_stop` once per `(org_id, budget_name, run_id,
/// period_key)` (`docs/cost-ledger.md` §5).
pub fn emit_run_stop_if_needed(
    tx: &mut WriteTx<'_>,
    eval: &BudgetEvaluation,
    run_id: &str,
    halt_scope: &str,
    originator: &str,
) -> UaResult<Option<String>> {
    let org = eval.org_id.as_str();
    let dedupe_key = format!("budget.run_stop:{}:{}:{}:{}", org, eval.budget_name, run_id, eval.period_key);
    let appended = ledger::append(
        tx,
        EventInput::new(org, CHANNEL_RUN_STOP, eval.run_stop_event_payload(run_id, halt_scope))
            .by(originator)
            .dedupe(dedupe_key),
    )?;
    Ok(appended.map(|e| e.ulid))
}

/// Whether a budget gate is admitting new work (charging `run_reserve_microusd`
/// headroom) or renewing an existing lease (`committed >= effective_limit` only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateMode {
    Admission,
    Renewal,
}

/// Outcome of evaluating all matching budgets inside a `BEGIN IMMEDIATE` gate.
#[derive(Debug)]
pub enum GateDecision {
    Admitted { warnings: Vec<Value> },
    Blocked { eval: Box<BudgetEvaluation>, error: UaError },
}

/// Evaluate every matching budget for `(org_id, principal_id, agent_label,
/// task_id)` inside the caller's `BEGIN IMMEDIATE` write transaction
/// (`docs/cost-ledger.md` §§6.2, 7.1).
///
/// - Under `BudgetAction::Block`: refuses if `committed >= effective_limit`, or
///   (for [`GateMode::Admission`]) if `committed + run_reserve > effective_limit`.
///   Emits deduplicated `agent.budget.blocked` before returning
///   [`GateDecision::Blocked`]; the caller should commit the transaction while
///   skipping the guarded mutation so the audit event persists.
/// - Otherwise: emits deduplicated `agent.budget.warning` for every crossed
///   budget and returns [`GateDecision::Admitted`] with `warnings`.
#[allow(clippy::too_many_arguments)]
pub fn check_budget_gate(
    tx: &mut WriteTx<'_>,
    rules: &[BudgetRule],
    org_id: &str,
    principal_id: &str,
    agent_label: &str,
    task_id: Option<i64>,
    gate: &str,
    mode: GateMode,
    now: Timestamp,
    originator: &str,
) -> UaResult<GateDecision> {
    if rules.is_empty() {
        return Ok(GateDecision::Admitted { warnings: Vec::new() });
    }
    let evals = evaluate_matching_budgets(tx, rules, org_id, principal_id, agent_label, task_id, now)?;
    for eval in &evals {
        if eval.action != BudgetAction::Block {
            continue;
        }
        let usd_exceeded = match (eval.effective_limit_microusd, mode) {
            (Some(eff), GateMode::Admission) => {
                eval.committed_microusd >= eff
                    || checked_sum(eval.committed_microusd, eval.run_reserve_microusd)? > eff
            }
            (Some(eff), GateMode::Renewal) => eval.committed_microusd >= eff,
            (None, _) => false,
        };
        let tokens_exceeded = eval.is_tokens_exhausted();
        if usd_exceeded || tokens_exceeded {
            emit_blocked_if_needed(tx, eval, gate, originator)?;
            return Ok(GateDecision::Blocked {
                error: budget_exceeded_error(eval),
                eval: Box::new(eval.clone()),
            });
        }
    }
    let mut warnings = Vec::new();
    for eval in &evals {
        if eval.state != BudgetState::Ok {
            let ulid = emit_warning_if_needed(tx, eval, originator)?;
            warnings.push(eval.to_warning_json(ulid.as_deref()));
        }
    }
    Ok(GateDecision::Admitted { warnings })
}

/// Validated inputs for inserting a new approved budget override (§7.3).
#[derive(Debug, Clone)]
pub struct NewOverride {
    pub org_id: String,
    pub budget_name: String,
    pub scope_kind: BudgetScope,
    pub scope_id: String,
    pub extra_microusd: i64,
    pub reason: String,
    pub approval_id: i64,
    pub granted_by_kind: String,
    pub granted_by_id: String,
    pub expires_in_seconds: i64,
}

impl NewOverride {
    /// Validate override arguments (pure validation; task existence in org is
    /// checked against the database by the caller / `grant_override`).
    pub fn validate(&self) -> UaResult<()> {
        if !valid_budget_name(&self.budget_name) {
            return Err(UaError::invalid(format!(
                "budget_name {:?} must be 1-64 characters of [a-zA-Z0-9_-]",
                self.budget_name
            )));
        }
        if self.extra_microusd <= 0 {
            return Err(UaError::invalid("extra_usd must be strictly positive"));
        }
        if !(1..=MAX_OVERRIDE_EXPIRES_SECONDS).contains(&self.expires_in_seconds) {
            return Err(UaError::invalid(format!(
                "expires_in_seconds must be between 1 and {MAX_OVERRIDE_EXPIRES_SECONDS} (7 days)"
            )));
        }
        let reason = self.reason.trim();
        if reason.is_empty() || reason.chars().count() > MAX_OVERRIDE_REASON_CHARS {
            return Err(UaError::invalid(format!("reason must be 1-{MAX_OVERRIDE_REASON_CHARS} characters")));
        }
        match self.scope_kind {
            BudgetScope::Org => {
                if self.scope_id != self.org_id {
                    return Err(UaError::invalid(format!(
                        "for scope_kind='org', scope_id must match organization {:?}",
                        self.org_id
                    )));
                }
            }
            BudgetScope::Agent => {
                if !valid_scope_id(&self.scope_id) {
                    return Err(UaError::invalid(format!(
                        "scope_id {:?} must be 1-{MAX_SCOPE_ID_CHARS} characters of [A-Za-z0-9._:-]",
                        self.scope_id
                    )));
                }
            }
            BudgetScope::Task => {
                let parsed: i64 = self.scope_id.parse().map_err(|_| {
                    UaError::invalid(format!(
                        "for scope_kind='task', scope_id must be a positive canonical decimal task id; got {:?}",
                        self.scope_id
                    ))
                })?;
                if parsed <= 0 || parsed.to_string() != self.scope_id {
                    return Err(UaError::invalid(format!(
                        "for scope_kind='task', scope_id must be canonical base-10 decimal (no leading zeros or sign); got {:?}",
                        self.scope_id
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Insert an approved `budget_overrides` row and append
/// `agent.budget.override_granted` in one write transaction (§4.2, §7.3).
pub fn grant_override(
    tx: &mut WriteTx<'_>,
    req: &NewOverride,
    now: Timestamp,
    originator: &str,
) -> UaResult<BudgetOverrideRow> {
    req.validate()?;
    let org = req.org_id.as_str();
    if req.scope_kind == BudgetScope::Task {
        let tid: i64 = req.scope_id.parse().map_err(|_| UaError::invalid("invalid task scope_id"))?;
        if !cost_events::task_exists(tx, org, tid)? {
            return Err(UaError::not_found(format!("no task with id {tid}")));
        }
    }
    let id = cost_events::new_id();
    let created_at = ua_core::time::format_ts(now);
    let expires_ts = now
        .checked_add(SignedDuration::from_secs(req.expires_in_seconds))
        .map_err(|_| UaError::invalid("override expiry timestamp overflow"))?;
    let expires_at = ua_core::time::format_ts(expires_ts);
    let event = ledger::append(
        tx,
        EventInput::new(
            org,
            CHANNEL_OVERRIDE_GRANTED,
            json!({
                "org_id": org,
                "override_id": id,
                "budget_name": req.budget_name,
                "scope_kind": req.scope_kind.as_str(),
                "scope_id": req.scope_id,
                "extra_microusd": req.extra_microusd,
                "approval_id": req.approval_id,
                "expires_at": expires_at,
            }),
        )
        .by(originator),
    )?
    .ok_or_else(|| UaError::internal("agent.budget.override_granted was not appended"))?;

    let row = BudgetOverrideRow {
        id,
        org_id: req.org_id.clone(),
        budget_name: req.budget_name.clone(),
        scope_kind: req.scope_kind.as_str().to_string(),
        scope_id: req.scope_id.clone(),
        extra_microusd: req.extra_microusd,
        reason: req.reason.trim().to_string(),
        approval_id: req.approval_id,
        granted_by_kind: req.granted_by_kind.clone(),
        granted_by_id: req.granted_by_id.clone(),
        created_at,
        expires_at,
        revoked_at: None,
        ledger_ulid: event.ulid,
    };
    cost_events::insert_override(tx, &row)?;
    Ok(row)
}

/// Revoke an active `budget_overrides` row in `org` and append
/// `agent.budget.override_revoked` in one write transaction (§7.3).
pub fn revoke_override(
    tx: &mut WriteTx<'_>,
    org: &str,
    override_id: &str,
    now: Timestamp,
    originator: &str,
) -> UaResult<(BudgetOverrideRow, String)> {
    let Some(mut row) = cost_events::get_override(tx, org, override_id)? else {
        return Err(UaError::not_found(format!("no budget override with id {override_id}")));
    };
    if row.revoked_at.is_some() {
        return Err(UaError::conflict(format!("budget override {override_id} is already revoked")));
    }
    let revoked_at = ua_core::time::format_ts(now);
    let updated = cost_events::mark_override_revoked(tx, org, override_id, &revoked_at)?;
    if !updated {
        return Err(UaError::conflict(format!("budget override {override_id} is already revoked")));
    }
    let event = ledger::append(
        tx,
        EventInput::new(
            org,
            CHANNEL_OVERRIDE_REVOKED,
            json!({
                "org_id": org,
                "override_id": row.id,
                "budget_name": row.budget_name,
                "scope_kind": row.scope_kind,
                "scope_id": row.scope_id,
                "revoked_at": revoked_at,
            }),
        )
        .by(originator),
    )?
    .ok_or_else(|| UaError::internal("agent.budget.override_revoked was not appended"))?;
    row.revoked_at = Some(revoked_at);
    Ok((row, event.ulid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_accepts_valid_budgets_and_defaults_reserve_to_zero() {
        let raw = json!([
            {
                "name": "org-monthly",
                "scope": "org",
                "org_id": "default",
                "period": "month",
                "limit_usd": "500.00"
            },
            {
                "name": "builder-daily",
                "scope": "agent",
                "agents": ["builder-*", "agent-uuid-1"],
                "period": "day",
                "limit_usd": 50.0,
                "warn_pct": 75,
                "run_reserve_usd": "2.50",
                "action": "warn"
            },
            {
                "name": "task-cap",
                "scope": "task",
                "org_id": "*",
                "period": "lifetime",
                "limit_usd": "25.00"
            }
        ]);
        let rules = parse_budgets_value(Some(&raw)).unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].limit_microusd, Some(500_000_000));
        assert_eq!(rules[0].limit_tokens, None);
        assert!(!rules[0].include_descendants);
        assert_eq!(rules[0].run_reserve_microusd, 0);
        assert_eq!(rules[0].warn_pct, 80);
        assert_eq!(rules[0].action, BudgetAction::Block);
        assert!(rules[0].matches_org("default"));
        assert!(!rules[0].matches_org("other"));

        assert!(rules[1].matches_org("any-org"));
        assert!(rules[1].matches_agent("pid-x", "builder-42"));
        assert!(rules[1].matches_agent("agent-uuid-1", "renamed"));
        assert!(!rules[1].matches_agent("pid-y", "reviewer-1"));
        assert_eq!(rules[1].run_reserve_microusd, 2_500_000);
        assert_eq!(rules[1].action, BudgetAction::Warn);

        assert_eq!(rules[2].org_id, None);
        assert_eq!(rules[2].period, BudgetPeriod::Lifetime);
    }

    #[test]
    fn parser_accepts_token_only_and_dual_budgets_with_descendants() {
        let raw = json!([
            {
                "name": "sub-tokens",
                "scope": "agent",
                "agents": ["builder-*"],
                "period": "day",
                "limit_tokens": 250000,
                "warn_pct": 80
            },
            {
                "name": "mission-dual",
                "scope": "task",
                "period": "lifetime",
                "limit_usd": "10.00",
                "limit_tokens": 500000,
                "include_descendants": true
            }
        ]);
        let rules = parse_budgets_value(Some(&raw)).unwrap();
        assert_eq!(rules[0].limit_microusd, None);
        assert_eq!(rules[0].limit_tokens, Some(250_000));
        assert_eq!(rules[1].limit_microusd, Some(10_000_000));
        assert_eq!(rules[1].limit_tokens, Some(500_000));
        assert!(rules[1].include_descendants);
    }

    #[test]
    fn parser_fails_closed_on_malformed_rules() {
        let bad_cases = [
            // Unknown key
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_usd": "10", "extra": 1 }]),
            // Duplicate name
            json!([
                { "name": "dup", "scope": "org", "period": "day", "limit_usd": "10" },
                { "name": "dup", "scope": "org", "period": "month", "limit_usd": "20" }
            ]),
            // Invalid name characters
            json!([{ "name": "bad name", "scope": "org", "period": "day", "limit_usd": "10" }]),
            // Empty agents on agent scope
            json!([{ "name": "a", "scope": "agent", "agents": [], "period": "day", "limit_usd": "10" }]),
            // Missing agents on agent scope
            json!([{ "name": "a", "scope": "agent", "period": "day", "limit_usd": "10" }]),
            // Agents forbidden on org / task
            json!([{ "name": "a", "scope": "org", "agents": ["*"], "period": "day", "limit_usd": "10" }]),
            json!([{ "name": "a", "scope": "task", "agents": ["*"], "period": "lifetime", "limit_usd": "10" }]),
            // Lifetime forbidden on org / agent
            json!([{ "name": "a", "scope": "org", "period": "lifetime", "limit_usd": "10" }]),
            json!([{ "name": "a", "scope": "agent", "agents": ["b*"], "period": "lifetime", "limit_usd": "10" }]),
            // Non-positive limit
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_usd": "0" }]),
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_usd": "-5" }]),
            // Reserve > limit
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_usd": "10", "run_reserve_usd": "10.01" }]),
            // warn_pct out of 1..=100
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_usd": "10", "warn_pct": 0 }]),
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_usd": "10", "warn_pct": 101 }]),
            // Unknown action
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_usd": "10", "action": "allow" }]),
            // Missing both limit_usd and limit_tokens
            json!([{ "name": "a", "scope": "org", "period": "day" }]),
            // Non-positive or non-integer limit_tokens
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_tokens": 0 }]),
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_tokens": -100 }]),
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_tokens": 12.5 }]),
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_tokens": true }]),
            // run_reserve_usd without limit_usd
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_tokens": 1000, "run_reserve_usd": "1.00" }]),
            // include_descendants on non-task scope
            json!([{ "name": "a", "scope": "org", "period": "day", "limit_tokens": 1000, "include_descendants": true }]),
            json!([{ "name": "a", "scope": "agent", "agents": ["b*"], "period": "day", "limit_tokens": 1000, "include_descendants": true }]),
        ];
        for (i, bad) in bad_cases.iter().enumerate() {
            assert!(parse_budgets_value(Some(bad)).is_err(), "case {i} must fail closed: {bad}");
        }
    }

    #[test]
    fn period_windows_produce_canonical_utc_keys() {
        let ts = ua_core::time::parse_ts("2026-12-15T18:30:00Z").unwrap();
        let (dk, dw) = period_window(BudgetPeriod::Day, ts);
        assert_eq!(dk, "2026-12-15");
        assert_eq!(dw, Some(("2026-12-15T00:00:00+00:00".into(), "2026-12-16T00:00:00+00:00".into())));

        let (mk, mw) = period_window(BudgetPeriod::Month, ts);
        assert_eq!(mk, "2026-12");
        assert_eq!(mw, Some(("2026-12-01T00:00:00+00:00".into(), "2027-01-01T00:00:00+00:00".into())));

        let (lk, lw) = period_window(BudgetPeriod::Lifetime, ts);
        assert_eq!(lk, "total");
        assert_eq!(lw, None);
    }

    #[test]
    fn budget_exceeded_details_match_design_shape() {
        let eval = BudgetEvaluation {
            org_id: "default".into(),
            budget_name: "builder-daily".into(),
            scope_kind: BudgetScope::Agent,
            scope_id: "pid-1".into(),
            period: BudgetPeriod::Day,
            period_key: "2026-12-12".into(),
            action: BudgetAction::Block,
            limit_microusd: Some(50_000_000),
            active_override_microusd: 0,
            effective_limit_microusd: Some(50_000_000),
            recorded_known_microusd: 50_000_000,
            unknown_finished_runs: 0,
            open_run_reserve_microusd: 0,
            committed_microusd: 50_000_000,
            remaining_microusd: Some(0),
            limit_tokens: None,
            committed_tokens: 0,
            remaining_tokens: None,
            include_descendants: false,
            run_reserve_microusd: 2_000_000,
            warn_pct: 80,
            uncovered_unknown_runs: 0,
            uncovered_unknown_microusd: 0,
            state: BudgetState::Exhausted,
        };
        let d = budget_exceeded_details(&eval);
        assert_eq!(d["budget"], "builder-daily");
        assert_eq!(d["scope"], "agent");
        assert_eq!(d["period"], "2026-12-12");
        assert_eq!(d["committed_microusd"], 50_000_000);
        assert_eq!(d["override_tool"], "budget_override_request");
        let err = budget_exceeded_error(&eval);
        assert_eq!(err.reason_code(), Some("budget_exceeded"));
        assert!(err.to_string().contains("$50.00 / $50.00 committed (reserve $2.00)"), "{err}");
        assert_eq!(err.details(), Some(&d));
        let wire = err.to_json();
        assert_eq!(wire["error"], "denied");
        assert_eq!(wire["reason_code"], "budget_exceeded");
        assert_eq!(wire["details"], d);

        // Token-blocked refusal sets override_tool to null and directs operator to policy.yaml.
        let mut tok_eval = eval.clone();
        tok_eval.limit_microusd = None;
        tok_eval.effective_limit_microusd = None;
        tok_eval.remaining_microusd = None;
        tok_eval.limit_tokens = Some(100_000);
        tok_eval.committed_tokens = 120_000;
        tok_eval.remaining_tokens = Some(0);
        let td = budget_exceeded_details(&tok_eval);
        assert_eq!(td["override_tool"], Value::Null);
        let terr = budget_exceeded_error(&tok_eval);
        assert!(terr.to_string().contains("raise limit_tokens in policy.yaml"), "{terr}");

        // Dual budget blocked by tokens also sets override_tool to null.
        let mut dual_eval = eval;
        dual_eval.limit_tokens = Some(100_000);
        dual_eval.committed_tokens = 100_000;
        dual_eval.remaining_tokens = Some(0);
        assert_eq!(budget_exceeded_details(&dual_eval)["override_tool"], Value::Null);
        assert!(budget_exceeded_error(&dual_eval).to_string().contains("raise limit_tokens in policy.yaml"));
    }
}
