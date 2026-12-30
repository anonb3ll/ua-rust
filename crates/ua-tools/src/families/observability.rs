//! Observability: activity, metrics, performance, anomalies, the capability
//! doctor and MCP schema telemetry.
//!
//! Tools: `observability_manage` (actions `activity`, `metrics`, `anomalies`,
//! `performance`, `agents`, `context`, `delegation_stats`), the legacy standalone tools
//! `agent_activity`, `metrics_snapshot`, `perf_summary` and `check_anomalies`,
//! plus `system_doctor` and `mcp_health_telemetry`.
//!
//! Everything here reads existing rows and never writes: activity comes from
//! the ledger (`event_log`), performance from `tool_calls` (one row per
//! completed call, written by the registry wrapper), task health from `tasks`
//! and `approvals`, delegation stats from `delegations`. The family owns no tables.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params_from_iter};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ua_core::time::{format_ts, parse_ts};
use ua_core::{Caller, Config, UaError, UaResult};
use ua_store::ledger;
use ua_store::metrics::{FilterOp, MetricFilter, MetricQueryRequest, MetricScope, execute_metric};

use crate::families::agents::{self, AgentContextArgs, AgentListArgs};
use crate::families::events::{CALL_SCOPE, EventReader, VISIBLE_EVENT};
use crate::families::nodes;
use crate::families::plans::parse_params;
use crate::registry::{Registry, ToolCtx, tool};

const ACTIVITY_LIMIT_CAP: i64 = 1000;
const PERF_WINDOW_HOURS_DEFAULT: f64 = 24.0;
/// Rows read for one percentile computation; older rows past this are ignored.
const PERF_ROW_CAP: usize = 500_000;

// Anomaly thresholds (the original hub's defaults).
const STALE_DOING_DAYS: i64 = 5;
const REVIEW_WAIT_HOURS: i64 = 2;
const REASSIGN_WINDOW_DAYS: i64 = 7;
const REASSIGN_MIN_CLAIMS: i64 = 3;
const NEVER_COMPLETES_MIN_CLAIMS: i64 = 3;
const APPROVAL_AGE_HOURS: i64 = 2;
const LOW_MEM_PERCENT: f64 = 15.0;
const TOOL_ERROR_MIN_CALLS: i64 = 20;
const TOOL_ERROR_RATE: f64 = 0.5;
/// WAL size past which the doctor reports a lagging checkpoint.
const WAL_WARN_BYTES: u64 = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Shared helpers (also used by the evidence and export families).

/// Normalize a lower-bound timestamp argument to the storage form.
///
/// Accepts a date (`2026-07-10`, start of day UTC), an RFC 3339 timestamp, or
/// a naive `YYYY-MM-DDTHH:MM:SS` read as UTC.
pub(crate) fn normalize_since(field: &str, raw: &str) -> UaResult<String> {
    normalize_ts(field, raw, false)
}

/// Like [`normalize_since`], but a bare date means the end of that day.
pub(crate) fn normalize_until(field: &str, raw: &str) -> UaResult<String> {
    normalize_ts(field, raw, true)
}

fn normalize_ts(field: &str, raw: &str, end_of_day: bool) -> UaResult<String> {
    let s = raw.trim();
    if let Ok(d) = s.parse::<jiff::civil::Date>()
        && s.len() == 10
    {
        let time = if end_of_day { "23:59:59" } else { "00:00:00" };
        return Ok(format!("{d}T{time}+00:00"));
    }
    if let Some(ts) = parse_ts(s) {
        return Ok(format_ts(ts));
    }
    if let Ok(dt) = s.parse::<jiff::civil::DateTime>()
        && let Some(ts) = parse_ts(&format!("{dt}Z"))
    {
        return Ok(format_ts(ts));
    }
    Err(UaError::invalid(format!(
        "{field} must be an ISO-8601 date or timestamp (e.g. 2026-07-10 or 2026-07-10T00:00:00+00:00), got {raw:?}"
    )))
}

/// The ledger `kind` of a channel: `agent.task.updated` -> `task`.
pub(crate) fn channel_kind(channel: &str) -> String {
    let rest = channel.strip_prefix("agent.").unwrap_or(channel);
    rest.split('.').next().unwrap_or(rest).to_string()
}

/// The object a ledger payload is about, as text.
pub(crate) fn payload_ref(payload: &Value) -> Option<String> {
    const KEYS: [&str; 9] = [
        "task_id",
        "id",
        "note_id",
        "plan_id",
        "session_id",
        "delegation_id",
        "goal_id",
        "approval_id",
        "outbox_id",
    ];
    KEYS.iter().find_map(|k| match payload.get(*k)? {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    })
}

/// Nearest-rank percentile of an ascending slice.
pub(crate) fn percentile(sorted: &[i64], p: f64) -> Option<i64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    Some(sorted[rank.clamp(1, sorted.len()) - 1])
}

fn round(x: f64, places: i32) -> f64 {
    let f = 10f64.powi(places);
    (x * f).round() / f
}

fn rate(errors: i64, calls: i64) -> f64 {
    if calls == 0 { 0.0 } else { round(errors as f64 / calls as f64, 4) }
}

/// The database file and WAL sizes, in bytes (`None` in memory).
pub(crate) fn db_file_sizes(cfg_db: Option<&Path>) -> (Option<u64>, Option<u64>) {
    let Some(path) = cfg_db else { return (None, None) };
    let main = std::fs::metadata(path).ok().map(|m| m.len());
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let wal = std::fs::metadata(Path::new(&wal)).ok().map(|m| m.len());
    (main, wal)
}

fn pragma_i64(c: &Connection, name: &str) -> UaResult<i64> {
    Ok(c.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))?)
}

// ---------------------------------------------------------------------------
// agent_activity

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActivityArgs {
    /// Exact agent label (the ledger originator). A label is local to one
    /// organization, so a hub-wide reader pairs it with `org_id`.
    pub agent: Option<String>,
    /// Only events of this organization, for a hub-wide reader; any other
    /// reader may pass only its own organization id (another is refused with
    /// `org_forbidden`). Pre-migration session and lifecycle rows written
    /// before `#3431` remain under `default` as `system`; new rows are
    /// recorded in their own organization.
    pub org_id: Option<String>,
    /// ISO-8601 lower bound, e.g. `2026-07-10` or `2026-07-10T12:00:00+00:00`.
    pub since: Option<String>,
    /// Event kind: the ledger channel's noun, e.g. `task`, `memory`, `plan`.
    pub kind: Option<String>,
    /// Default 200, capped at 1000.
    pub limit: Option<i64>,
}

fn agent_activity(c: &Connection, reader: &EventReader, a: ActivityArgs) -> UaResult<Value> {
    let org_filter = reader.check_org_filter(a.org_id.as_deref())?;
    let mut sql =
        String::from("SELECT seq, originator, created_at, channel, payload, org_id FROM event_log WHERE 1=1");
    let mut args: Vec<String> = Vec::new();
    if let Some(agent) = a.agent.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        sql.push_str(" AND originator = ?");
        args.push(agent.to_string());
    }
    if let Some(org) = org_filter {
        sql.push_str(" AND org_id = ?");
        args.push(org);
    }
    if let Some(since) = a.since.as_deref() {
        sql.push_str(" AND created_at >= ?");
        args.push(normalize_since("since", since)?);
    }
    if let Some(kind) = a.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let prefix = format!("agent.{kind}.");
        sql.push_str(" AND (substr(channel, 1, length(?)) = ? OR channel = ?)");
        args.push(prefix.clone());
        args.push(prefix);
        args.push(format!("agent.{kind}"));
    }
    sql.push_str(&format!(" AND ({VISIBLE_EVENT})"));
    let capped = a.limit.unwrap_or(200).clamp(1, ACTIVITY_LIMIT_CAP);
    sql.push_str(&format!(" ORDER BY created_at DESC, seq DESC LIMIT {}", capped + 1));
    let mut stmt = c.prepare(&sql)?;
    let args = args.iter().map(|s| s as &dyn rusqlite::ToSql).chain(reader.bindings());
    let rows = stmt.query_map(params_from_iter(args), |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut events = Vec::new();
    for row in rows {
        let (seq, agent, ts, channel, payload, org) = row?;
        let payload: Value = serde_json::from_str(&payload).unwrap_or(Value::Null);
        events.push(json!({
            "id": seq,
            "agent": agent,
            "org_id": org,
            "ts": ts,
            "kind": channel_kind(&channel),
            "ref_id": payload_ref(&payload),
            "summary": channel,
        }));
    }
    let truncated = events.len() as i64 > capped;
    events.truncate(capped as usize);
    Ok(json!({ "events": events, "truncated": truncated }))
}

// ---------------------------------------------------------------------------
// metrics_snapshot

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoArgs {}

/// `org` is the reader's organization: the task counts are its own. The event
/// counts cover every organization the reader may read; an agent of another
/// one is counted as `<org id>/<label>`, since two organizations may each
/// hold the label.
fn metrics_snapshot(
    c: &Connection,
    org: &str,
    reader: &EventReader,
    db_path: Option<&Path>,
    wal_peak: Option<u64>,
    now: Timestamp,
) -> UaResult<Value> {
    let as_of = format_ts(now);
    let week = format_ts(now.checked_sub(jiff::SignedDuration::from_secs(7 * 86_400)).unwrap_or(now));
    let scope = reader.metric_scope();
    let mut events: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    {
        let sql = format!(
            "SELECT COALESCE(originator, '(unattributed)'), channel, COUNT(*), org_id FROM event_log \
             WHERE created_at >= ?1 AND ({VISIBLE_EVENT}) GROUP BY 1, 2, 4"
        );
        let mut stmt = c.prepare(&sql)?;
        let args = std::iter::once(&week as &dyn rusqlite::ToSql).chain(reader.bindings());
        let rows = stmt.query_map(params_from_iter(args), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?))
        })?;
        for row in rows {
            let (agent, channel, n, event_org) = row?;
            let agent = if event_org == org { agent } else { format!("{event_org}/{agent}") };
            *events.entry(agent).or_default().entry(channel_kind(&channel)).or_default() += n;
        }
    }
    let mut by_status = Map::new();
    {
        let res = execute_metric(
            c,
            &MetricQueryRequest {
                metric: "tasks_by_status".into(),
                dimensions: vec!["status".into()],
                limit: Some(1000),
                ..Default::default()
            },
            &scope,
            now,
        )?;
        if let Some(rows) = res["rows"].as_array() {
            for row in rows {
                if let Some(status) = row["dimensions"]["status"].as_str() {
                    by_status.insert(status.to_string(), row["value"].clone());
                }
            }
        }
    }
    let cycle_avg_res = execute_metric(
        c,
        &MetricQueryRequest { metric: "done_task_cycle_days".into(), ..Default::default() },
        &scope,
        now,
    )?;
    let cycle_avg = cycle_avg_res["rows"]
        .as_array()
        .and_then(|r| r.first())
        .and_then(|r| r["value"].as_f64())
        .map_or(Value::Null, |v| json!(round(v, 3)));
    let mut cycle: Vec<f64> = Vec::new();
    {
        let mut stmt = c.prepare(
            "SELECT created_at, completed_at FROM tasks WHERE org_id = ?1 AND status = 'done' \
             AND completed_at IS NOT NULL AND created_at <= ?2",
        )?;
        let rows = stmt.query_map([org, &as_of], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (created, completed) = row?;
            if let (Some(a), Some(b)) = (parse_ts(&created), parse_ts(&completed)) {
                cycle.push(((b.as_second() - a.as_second()) as f64 / 86_400.0).max(0.0));
            }
        }
    }
    // The call totals carry the same rule as perf_summary: the reader's
    // organization only, and in it restricted readers count only their own
    // calls — sourced from the governed `tool_call_error_rate` metric definition.
    let tc_res = execute_metric(
        c,
        &MetricQueryRequest {
            metric: "tool_call_error_rate".into(),
            since: Some(week.clone()),
            ..Default::default()
        },
        &scope,
        now,
    )?;
    let tc_row = tc_res["rows"].as_array().and_then(|r| r.first());
    let calls = tc_row.and_then(|r| r["denominator"].as_i64()).unwrap_or(0);
    let errors = tc_row.and_then(|r| r["numerator"].as_i64()).unwrap_or(0);
    let error_rate = tc_row.and_then(|r| r["value"].as_f64()).map_or(0.0, |v| round(v, 4));
    let scope_label =
        tc_res["scope_mode"].as_str().unwrap_or(if reader.unrestricted() { "all" } else { "own_calls" });
    let (main_size, wal_size) = db_file_sizes(db_path);
    let size = match main_size {
        Some(main) => main as i64,
        None => pragma_i64(c, "page_count")? * pragma_i64(c, "page_size")?,
    };
    let stat = |f: fn(&[f64]) -> f64| if cycle.is_empty() { Value::Null } else { json!(round(f(&cycle), 3)) };
    let mut out = json!({
        "generated_at": as_of,
        "events_last_7_days": events,
        "tasks_by_status": by_status,
        "done_task_cycle_days": {
            "count": cycle.len(),
            "avg": cycle_avg,
            "min": stat(|v| v.iter().copied().fold(f64::INFINITY, f64::min)),
            "max": stat(|v| v.iter().copied().fold(0.0, f64::max)),
        },
        "tool_calls_last_7_days": {
            "calls": calls,
            "errors": errors,
            "error_rate": error_rate,
            "scope": scope_label,
        },
        "db_size_bytes": size,
    });
    // Shared-hub WAL telemetry is reported for the default organization only.
    if org == ua_core::DEFAULT_ORG
        && let Some(obj) = out.as_object_mut()
    {
        let peak = wal_peak.map(|p| p.max(wal_size.unwrap_or(0)));
        obj.insert("wal_bytes".into(), json!(wal_size));
        obj.insert("wal_peak_bytes".into(), json!(peak));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// perf_summary

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerfArgs {
    /// Window in hours (default 24; non-positive values use the default).
    pub since_hours: Option<f64>,
}

#[derive(Default)]
struct Bucket {
    durations: Vec<i64>,
    errors: i64,
    outcomes: BTreeMap<String, i64>,
}

impl Bucket {
    fn add(&mut self, ms: i64, outcome: &str) {
        self.durations.push(ms);
        if outcome != "ok" {
            self.errors += 1;
        }
        *self.outcomes.entry(outcome.to_string()).or_default() += 1;
    }

    fn summary(mut self, with_outcomes: bool) -> Value {
        self.durations.sort_unstable();
        let d = &self.durations;
        let calls = d.len() as i64;
        let avg = if d.is_empty() {
            Value::Null
        } else {
            json!(round(d.iter().sum::<i64>() as f64 / d.len() as f64, 3))
        };
        let mut out = json!({
            "calls": calls,
            "errors": self.errors,
            "error_rate": rate(self.errors, calls),
            "avg_latency_ms": avg,
            "min_latency_ms": d.first(),
            "max_latency_ms": d.last(),
            "p50_latency_ms": percentile(d, 50.0),
            "p95_latency_ms": percentile(d, 95.0),
        });
        if with_outcomes {
            out["outcomes"] = json!(self.outcomes);
        }
        out
    }
}

/// Current resident set size of this process, where the OS exposes it.
fn rss_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

fn perf_summary(c: &Connection, reader: &EventReader, a: PerfArgs, now: Timestamp) -> UaResult<Value> {
    let hours = a.since_hours.filter(|h| h.is_finite() && *h > 0.0).unwrap_or(PERF_WINDOW_HOURS_DEFAULT);
    let as_of = format_ts(now);
    let cutoff = format_ts(
        now.checked_sub(jiff::SignedDuration::from_secs((hours * 3600.0).min(1e12) as i64)).unwrap_or(now),
    );
    let scope = reader.metric_scope();
    // Other callers' governed calls are private activity: a reader counts
    // only its own organization's calls, and a restricted reader's buckets
    // count only its own calls, like evidence's tool_call_window.
    let mut stmt = c.prepare(&format!(
        "SELECT tool, caller, duration_ms, outcome FROM tool_calls WHERE started_at >= ? AND started_at <= ? \
         AND page = 0 AND {CALL_SCOPE} ORDER BY id DESC"
    ))?;
    let bounds: [&dyn rusqlite::ToSql; 2] = [&cutoff, &as_of];
    let args = bounds.into_iter().chain(reader.call_bindings());
    let rows = stmt.query_map(params_from_iter(args), |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?))
    })?;
    let mut by_tool: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut by_caller: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut total = Bucket::default();
    let mut capped = false;
    for (n, row) in rows.enumerate() {
        if n >= PERF_ROW_CAP {
            capped = true;
            break;
        }
        let (tool, caller, ms, outcome) = row?;
        by_tool.entry(tool).or_default().add(ms, &outcome);
        by_caller.entry(caller).or_default().add(ms, &outcome);
        total.add(ms, &outcome);
    }
    let tc_res = execute_metric(
        c,
        &MetricQueryRequest {
            metric: "tool_call_error_rate".into(),
            since: Some(cutoff.clone()),
            ..Default::default()
        },
        &scope,
        now,
    )?;
    let mut total_json = total.summary(true);
    if !capped && let Some(row) = tc_res["rows"].as_array().and_then(|r| r.first()) {
        total_json["calls"] = json!(row["denominator"].as_i64().unwrap_or(0));
        total_json["errors"] = json!(row["numerator"].as_i64().unwrap_or(0));
        total_json["error_rate"] = json!(row["value"].as_f64().map_or(0.0, |v| round(v, 4)));
    }
    let scope_label =
        tc_res["scope_mode"].as_str().unwrap_or(if reader.unrestricted() { "all" } else { "own_calls" });
    let rss = rss_bytes();
    Ok(json!({
        "window_hours": hours,
        "since": cutoff,
        "source": "tool_calls",
        "scope": scope_label,
        "by_tool": by_tool.into_iter().map(|(k, b)| (k, b.summary(true))).collect::<Map<_, _>>(),
        "by_caller": by_caller.into_iter().map(|(k, b)| (k, b.summary(false))).collect::<Map<_, _>>(),
        "total": total_json,
        "row_cap_reached": capped,
        "memory_rss_bytes": {
            "count": u64::from(rss.is_some()),
            "avg": rss, "min": rss, "max": rss, "latest": rss,
        },
    }))
}

// ---------------------------------------------------------------------------
// check_anomalies

fn anomaly(rule: &str, subject: String, detail: String, severity: &str) -> Value {
    json!({ "rule": rule, "subject": subject, "detail": detail, "severity": severity })
}

fn mem_available_percent() -> Option<(f64, u64, u64)> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let field = |name: &str| -> Option<u64> {
        text.lines().find(|l| l.starts_with(name))?.split_whitespace().nth(1)?.parse().ok()
    };
    let total = field("MemTotal:")?;
    let avail = field("MemAvailable:")?;
    (total > 0).then_some((avail as f64 * 100.0 / total as f64, avail, total))
}

/// How old a kept full ledger verify ([`crate::Hub::record_ledger_verify`])
/// may be for [`hub_ledger_ok`] to reuse it instead of verifying again.
const LEDGER_STATUS_REUSE: std::time::Duration = std::time::Duration::from_secs(300);

/// Whether the hub's ledger verifies, for a reader outside the default
/// organization, which learns only that (no count, seq or reason). A full
/// verify reads every ledger row, so it reuses the last one any caller ran
/// in this process (a default-organization doctor or anomaly check runs one
/// on every call) when that is at most [`LEDGER_STATUS_REUSE`] old, and
/// otherwise runs one and keeps it: other organizations together cause at
/// most one full verify per interval. The answer can therefore be up to that
/// old.
fn hub_ledger_ok(c: &Connection, hub: &crate::Hub) -> UaResult<bool> {
    if let Some(ok) = hub.ledger_verified_within(LEDGER_STATUS_REUSE) {
        return Ok(ok);
    }
    let ok = ledger::verify(c)?.ok;
    hub.record_ledger_verify(ok);
    Ok(ok)
}

/// The `host_low_memory` anomaly for `mem` ([`mem_available_percent`]):
/// the hub's RAM, so only a default-organization reader (`org`) gets it.
fn host_low_memory(org: &str, mem: Option<(f64, u64, u64)>) -> Option<Value> {
    if org != ua_core::DEFAULT_ORG {
        return None;
    }
    let (pct, avail, total) = mem.filter(|(pct, _, _)| *pct < LOW_MEM_PERCENT)?;
    Some(anomaly(
        "host_low_memory",
        "host:memory".into(),
        format!("{pct:.1}% of RAM available ({avail} of {total} kB), below {LOW_MEM_PERCENT}%"),
        "warning",
    ))
}

/// The anomaly rules over organization `org`. The two hub-wide rules are
/// the default organization's: `ledger_chain` gives another organization
/// only whether the hub's ledger is broken ([`hub_ledger_ok`]), never where
/// or why, and `host_low_memory` (the hub's RAM) never runs for it.
fn check_anomalies(
    c: &Connection,
    org: &str,
    reader: &EventReader,
    hub: &crate::Hub,
    now: Timestamp,
) -> UaResult<Value> {
    let mut out: Vec<Value> = Vec::new();

    // stale_doing_task
    {
        let cutoff = agents::ago(STALE_DOING_DAYS * 86_400);
        let mut stmt = c.prepare(
            "SELECT id, title, updated_at, claimed_by FROM tasks \
             WHERE org_id = ?2 AND status = 'doing' AND archived_at IS NULL AND updated_at < ?1 ORDER BY id",
        )?;
        let rows = stmt.query_map([cutoff.as_str(), org], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in rows {
            let (id, title, updated, holder) = row?;
            out.push(anomaly(
                "stale_doing_task",
                format!("task:{id}"),
                format!(
                    "{title:?} has been doing since {updated} (over {STALE_DOING_DAYS} days), claimed by {}",
                    holder.as_deref().unwrap_or("nobody")
                ),
                "warning",
            ));
        }
    }

    // review_wait
    {
        let cutoff = agents::ago(REVIEW_WAIT_HOURS * 3600);
        let mut stmt = c.prepare(
            "SELECT id, updated_at FROM tasks WHERE org_id = ?2 AND status NOT IN ('done','cancelled') \
             AND archived_at IS NULL AND instr(COALESCE(notes, ''), '[waiting-for: review]') > 0 \
             AND instr(COALESCE(notes, ''), '[review:') = 0 AND updated_at < ?1 ORDER BY id",
        )?;
        let rows =
            stmt.query_map([cutoff.as_str(), org], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (id, updated) = row?;
            out.push(anomaly(
                "review_wait",
                format!("task:{id}"),
                format!("waiting for review with no outcome since {updated} (over {REVIEW_WAIT_HOURS} h)"),
                "warning",
            ));
        }
    }

    // Claims from the ledger: (task, agent, created_at), renewals excluded.
    let mut claims: Vec<(i64, String, String, bool)> = Vec::new();
    {
        let mut stmt = c.prepare(
            "SELECT payload, COALESCE(originator, ''), created_at, org_id FROM event_log \
             WHERE channel = 'agent.task.claimed'",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (payload, originator, at, event_org) = row?;
            let p: Value = serde_json::from_str(&payload).unwrap_or(Value::Null);
            if p.get("renewal").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(task) = p.get("task_id").and_then(Value::as_i64) else { continue };
            let agent = p.get("agent").and_then(Value::as_str).map(str::to_string).unwrap_or(originator);
            claims.push((task, agent, at, event_org == org));
        }
    }
    // Claims of another organization's tasks are not this reader's. A
    // deleted task has no organization left: its claim is this reader's when
    // the event is, so another organization's same-named agent never counts
    // against this one's.
    let claims: Vec<(i64, String, String)> = {
        let mut foreign = BTreeSet::new();
        for (task, _, _, own_event) in &claims {
            let owner: Option<String> =
                c.query_row("SELECT org_id FROM tasks WHERE id = ?1", [task], |r| r.get(0)).optional()?;
            if owner.map_or(!own_event, |o| o != org) {
                foreign.insert(*task);
            }
        }
        claims.retain(|(task, _, _, _)| !foreign.contains(task));
        claims.into_iter().map(|(task, agent, at, _)| (task, agent, at)).collect()
    };
    let task_status = |id: i64| -> UaResult<Option<String>> {
        Ok(c.query_row(
            "SELECT status FROM tasks WHERE org_id = ?1 AND id = ?2",
            rusqlite::params![org, id],
            |r| r.get(0),
        )
        .optional()?)
    };

    // task_reassignment_thrash
    {
        let cutoff = agents::ago(REASSIGN_WINDOW_DAYS * 86_400);
        let mut per_task: BTreeMap<i64, (i64, BTreeSet<String>)> = BTreeMap::new();
        for (task, agent, at) in &claims {
            if at.as_str() >= cutoff.as_str() {
                let e = per_task.entry(*task).or_default();
                e.0 += 1;
                e.1.insert(agent.clone());
            }
        }
        for (task, (n, agents_seen)) in per_task {
            let threshold =
                if agents_seen.len() >= 2 { REASSIGN_MIN_CLAIMS } else { REASSIGN_MIN_CLAIMS * 2 };
            if n < threshold {
                continue;
            }
            match task_status(task)?.as_deref() {
                Some("done") | Some("cancelled") | None => continue,
                _ => {}
            }
            out.push(anomaly(
                "task_reassignment_thrash",
                format!("task:{task}"),
                format!(
                    "claimed {n} times in {REASSIGN_WINDOW_DAYS} days by {}",
                    agents_seen.into_iter().collect::<Vec<_>>().join(", ")
                ),
                "warning",
            ));
        }
    }

    // agent_never_completes
    {
        let mut per_agent: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
        for (task, agent, _) in &claims {
            if !agent.is_empty() {
                per_agent.entry(agent.clone()).or_default().insert(*task);
            }
        }
        for (agent, tasks) in per_agent {
            if (tasks.len() as i64) < NEVER_COMPLETES_MIN_CLAIMS {
                continue;
            }
            let mut any_done = false;
            for t in &tasks {
                if task_status(*t)?.as_deref() == Some("done") {
                    any_done = true;
                    break;
                }
            }
            if !any_done {
                out.push(anomaly(
                    "agent_never_completes",
                    format!("agent:{agent}"),
                    format!("claimed {} distinct tasks and none is done", tasks.len()),
                    "warning",
                ));
            }
        }
    }

    // approval_queue_age
    {
        let cutoff = agents::ago(APPROVAL_AGE_HOURS * 3600);
        let (n, oldest): (i64, Option<String>) = c.query_row(
            "SELECT COUNT(*), MIN(created_at) FROM approvals WHERE org_id = ?2 AND status = 'pending' \
             AND created_at < ?1",
            rusqlite::params![cutoff, org],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if n > 0 {
            out.push(anomaly(
                "approval_queue_age",
                "approvals:pending".into(),
                format!(
                    "{n} pending approval(s) older than {APPROVAL_AGE_HOURS} h; oldest since {}",
                    oldest.unwrap_or_default()
                ),
                "warning",
            ));
        }
    }

    // unverified_done
    {
        let mut stmt = c.prepare(
            "SELECT id FROM tasks WHERE org_id = ?1 AND status = 'done' AND archived_at IS NULL \
             AND instr(COALESCE(notes, ''), '[code-task]') > 0 \
             AND COALESCE(trim(evidence_ref), '') = '' \
             AND instr(COALESCE(notes, ''), '[review:') = 0 \
             AND instr(COALESCE(notes, ''), '[merged commit:') = 0 ORDER BY id",
        )?;
        let ids = stmt.query_map([org], |r| r.get::<_, i64>(0))?;
        for id in ids {
            let id = id?;
            out.push(anomaly(
                "unverified_done",
                format!("task:{id}"),
                "a [code-task] reached done with no evidence_ref and no review or merge marker".into(),
                "warning",
            ));
        }
    }

    // tool_error_rate (from tool_calls, last 24 h): the reader's
    // organization only, and a restricted reader's rule counts only its own
    // calls — sourced from the governed `tool_call_error_rate` metric definition.
    {
        let cutoff = format_ts(now.checked_sub(jiff::SignedDuration::from_secs(86_400)).unwrap_or(now));
        let res = execute_metric(
            c,
            &MetricQueryRequest {
                metric: "tool_call_error_rate".into(),
                dimensions: vec!["tool".into()],
                since: Some(cutoff),
                limit: Some(1000),
                ..Default::default()
            },
            &reader.metric_scope(),
            now,
        )?;
        if let Some(rows) = res["rows"].as_array() {
            for row in rows {
                let Some(tool) = row["dimensions"]["tool"].as_str() else {
                    continue;
                };
                let calls = row["denominator"].as_i64().unwrap_or(0);
                if calls < TOOL_ERROR_MIN_CALLS {
                    continue;
                }
                let errors = row["numerator"].as_i64().unwrap_or(0);
                let r = row["value"].as_f64().map_or(0.0, |v| round(v, 4));
                if r >= TOOL_ERROR_RATE {
                    out.push(anomaly(
                        "tool_error_rate",
                        format!("tool:{tool}"),
                        format!("{errors} of {calls} calls failed in the last 24 h ({:.0}%)", r * 100.0),
                        "warning",
                    ));
                }
            }
        }
    }

    // ledger_chain
    if org == ua_core::DEFAULT_ORG {
        let report = ledger::verify(c)?;
        hub.record_ledger_verify(report.ok);
        if !report.ok {
            out.push(anomaly(
                "ledger_chain",
                "ledger:event_log".into(),
                format!(
                    "hash chain broken at seq {}: {}",
                    report.first_bad_seq.unwrap_or_default(),
                    report.reason.unwrap_or_default()
                ),
                "critical",
            ));
        }
    } else if !hub_ledger_ok(c, hub)? {
        out.push(anomaly(
            "ledger_chain",
            "ledger:event_log".into(),
            "the hub's ledger is broken".into(),
            "critical",
        ));
    }

    // host_low_memory: the hub's own RAM, the default organization's only
    // (another organization's check never reads it).
    if org == ua_core::DEFAULT_ORG {
        out.extend(host_low_memory(org, mem_available_percent()));
    }

    Ok(json!({ "anomalies": out, "count": out.len(), "checked_at": ua_core::time::now() }))
}

// ---------------------------------------------------------------------------
// delegation_stats

const DELEGATION_WINDOW_DAYS_DEFAULT: f64 = 30.0;
/// Delegation rows read for one report; older rows past this are ignored.
const DELEGATION_ROW_CAP: usize = 100_000;

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegationStatsArgs {
    /// Only delegations this agent sent or received.
    pub agent: Option<String>,
    /// Window in days, counted back from now (default 30; non-positive values
    /// use the default). Ignored when `since` is given.
    pub window_days: Option<f64>,
    /// ISO-8601 lower bound on the delegation's `created_at`.
    pub since: Option<String>,
}

#[derive(Default)]
struct DelegationBucket {
    sent: i64,
    received: i64,
    by_state: BTreeMap<String, i64>,
    completion_secs: Vec<i64>,
    first_claim_secs: Vec<i64>,
}

fn secs_between(from: &str, to: Option<&str>) -> Option<i64> {
    let (a, b) = (parse_ts(from)?, parse_ts(to?)?);
    let d = b.as_second() - a.as_second();
    (d >= 0).then_some(d)
}

fn latency(mut v: Vec<i64>) -> Value {
    v.sort_unstable();
    let avg = (!v.is_empty()).then(|| round(v.iter().sum::<i64>() as f64 / v.len() as f64, 1));
    json!({
        "count": v.len(),
        "avg": avg,
        "p50": percentile(&v, 50.0),
        "p95": percentile(&v, 95.0),
        "max": v.last(),
    })
}

/// Per-agent delegation counts, states and latencies over a window, read
/// from the `delegations` table. Latencies are in seconds: `completion` from
/// creation to a terminal state (`completed_at`), `first_claim` from creation
/// to the claim of delegations claimed exactly once. Only the reader's
/// organization `org`'s delegations are counted.
fn delegation_stats(c: &Connection, org: &str, a: DelegationStatsArgs, now: Timestamp) -> UaResult<Value> {
    let until = format_ts(now);
    let since = match a.since.as_deref() {
        Some(raw) => normalize_since("since", raw)?,
        None => {
            let days =
                a.window_days.filter(|d| d.is_finite() && *d > 0.0).unwrap_or(DELEGATION_WINDOW_DAYS_DEFAULT);
            let secs = (days * 86_400.0) as i64;
            format_ts(now.checked_sub(jiff::SignedDuration::from_secs(secs)).unwrap_or(now))
        }
    };
    let agent = a.agent.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let mut sql = String::from(
        "SELECT from_agent, to_agent, status, created_at, completed_at, attempts, last_attempt_at \
         FROM delegations WHERE org_id = ?1 AND created_at >= ?2 AND created_at <= ?3",
    );
    let mut args = vec![org.to_string(), since.clone(), until.clone()];
    if let Some(ag) = &agent {
        sql.push_str(" AND (from_agent = ?4 OR to_agent = ?4)");
        args.push(ag.clone());
    }
    sql.push_str(&format!(" ORDER BY created_at DESC LIMIT {}", DELEGATION_ROW_CAP + 1));
    let mut stmt = c.prepare(&sql)?;
    type DelegationRow = (String, String, String, String, Option<String>, i64, Option<String>);
    let mut rows: Vec<DelegationRow> = stmt
        .query_map(params_from_iter(args.iter()), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
        })?
        .collect::<Result<_, _>>()?;
    let truncated = rows.len() > DELEGATION_ROW_CAP;
    rows.truncate(DELEGATION_ROW_CAP);

    let mut rate_filters = Vec::new();
    if let Some(ref ag) = agent {
        rate_filters.push(MetricFilter {
            dimension: "to_agent".into(),
            op: FilterOp::Eq,
            operand: Some(json!(ag)),
        });
    }
    let del_scope = MetricScope {
        org_id: org.to_string(),
        unrestricted: true,
        own_caller: None,
        cost_operator: false,
        own_principal: None,
    };
    let rate_res = execute_metric(
        c,
        &MetricQueryRequest {
            metric: "delegation_completion_rate".into(),
            dimensions: vec!["to_agent".into()],
            filters: rate_filters,
            since: Some(since.clone()),
            limit: Some(1000),
            ..Default::default()
        },
        &del_scope,
        now,
    )?;
    let rate_truncated = rate_res["truncated"].as_bool().unwrap_or(false);
    let mut rates_by_agent: BTreeMap<String, Option<f64>> = BTreeMap::new();
    if let Some(rrows) = rate_res["rows"].as_array() {
        for r in rrows {
            if let Some(to) = r["dimensions"]["to_agent"].as_str() {
                rates_by_agent.insert(to.to_string(), r["value"].as_f64().map(|v| round(v, 4)));
            }
        }
    }

    let mut per_agent: BTreeMap<String, DelegationBucket> = BTreeMap::new();
    let mut pairs: BTreeMap<(String, String), BTreeMap<String, i64>> = BTreeMap::new();
    let mut states: BTreeMap<String, i64> =
        crate::families::delegation::DELEGATION_STATUSES.iter().map(|s| (s.to_string(), 0)).collect();
    for (from, to, status, created, completed, attempts, claimed) in &rows {
        *states.entry(status.clone()).or_default() += 1;
        per_agent.entry(from.clone()).or_default().sent += 1;
        let recv = per_agent.entry(to.clone()).or_default();
        recv.received += 1;
        *recv.by_state.entry(status.clone()).or_default() += 1;
        if matches!(status.as_str(), "completed" | "failed" | "cancelled")
            && let Some(d) = secs_between(created, completed.as_deref())
        {
            recv.completion_secs.push(d);
        }
        if *attempts == 1
            && let Some(d) = secs_between(created, claimed.as_deref())
        {
            recv.first_claim_secs.push(d);
        }
        *pairs.entry((from.clone(), to.clone())).or_default().entry(status.clone()).or_default() += 1;
    }
    let agents: Vec<Value> = per_agent
        .into_iter()
        .filter(|(label, _)| agent.as_ref().is_none_or(|a| a == label))
        .map(|(label, b)| {
            let count = |s: &str| b.by_state.get(s).copied().unwrap_or(0);
            let finished = count("completed") + count("failed") + count("cancelled");
            let rate = if !truncated && !rate_truncated {
                rates_by_agent.get(&label).copied().flatten()
            } else {
                (finished > 0).then(|| round(count("completed") as f64 / finished as f64, 4))
            };
            json!({
                "agent": label,
                "sent": b.sent,
                "received": b.received,
                "received_by_state": b.by_state,
                "open": count("pending") + count("in_flight"),
                "completion_rate": rate,
                "latency_seconds": {
                    "completion": latency(b.completion_secs),
                    "first_claim": latency(b.first_claim_secs),
                },
            })
        })
        .collect();
    let pairs: Vec<Value> = pairs
        .into_iter()
        .map(|((from, to), by_state)| {
            let total: i64 = by_state.values().sum();
            json!({ "from_agent": from, "to_agent": to, "total": total, "by_state": by_state })
        })
        .collect();
    Ok(json!({
        "window": { "since": since, "until": until },
        "agent": agent,
        "total": rows.len(),
        "truncated": truncated,
        "states": states,
        "agents": agents,
        "pairs": pairs,
    }))
}

// ---------------------------------------------------------------------------
// observability_manage

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageArgs {
    /// One of activity, metrics, anomalies, performance, agents, context,
    /// delegation_stats. The underlying function names (agent_activity,
    /// metrics_snapshot, check_anomalies, perf_summary, agent_list,
    /// agent_context, delegation_ledger) are accepted too. The Python hub's
    /// heartbeat, run, budget, allowance, scorecard and eval actions are not
    /// ported: each answers with what to use instead.
    pub action: String,
    /// The action's keyword arguments.
    pub params: Option<Value>,
}

/// Every action the handler accepts: the ported ones, then the Python hub's
/// actions it refuses by name (`routes::NOT_PORTED`).
pub(crate) const ACTIONS: [&str; 18] = [
    "activity",
    "metrics",
    "anomalies",
    "performance",
    "agents",
    "context",
    "delegation_stats",
    "anomalies_notify",
    "heartbeat",
    "runs_in_flight",
    "run_history",
    "run_coverage",
    "cost_rollup",
    "budget_status",
    "tool_allowance",
    "scorecard",
    "eval_suites",
    "eval_record",
];

pub(crate) fn canonical_action(action: &str) -> UaResult<&'static str> {
    let a = action.trim().to_ascii_lowercase();
    let a = match a.as_str() {
        "agent_activity" => "activity",
        "metrics_snapshot" => "metrics",
        "check_anomalies" => "anomalies",
        "perf_summary" => "performance",
        "agent_list" => "agents",
        "agent_context" => "context",
        "delegation_ledger" => "delegation_stats",
        other => other,
    };
    ACTIONS.iter().find(|x| **x == a).copied().ok_or_else(|| {
        let ported: Vec<&str> = ACTIONS
            .iter()
            .copied()
            .filter(|x| !crate::routes::is_refused("observability_manage", x))
            .collect();
        UaError::invalid(format!("action must be one of {ported:?}"))
    })
}

async fn read<T: Send + 'static>(
    ctx: &ToolCtx,
    f: impl FnOnce(&Connection) -> UaResult<T> + Send + 'static,
) -> UaResult<T> {
    ctx.hub.db().read_async(f).await
}

/// [`metrics_snapshot`], and while organization limits are in force the use
/// the caller's own organization makes of them: that organization's alone,
/// whichever organizations the reader's events cover.
async fn metrics(ctx: &ToolCtx) -> UaResult<Value> {
    let path = ctx.hub.db().path().map(Path::to_path_buf);
    let wal_peak = ctx.hub.db().wal_peak_bytes();
    let reader = EventReader::new(ctx.hub.cfg(), &ctx.caller);
    let org = ctx.caller.org_id.clone();
    let now = ctx.hub.cfg().clock.timestamp();
    let mut out =
        read(ctx, move |c| metrics_snapshot(c, &org, &reader, path.as_deref(), wal_peak, now)).await?;
    if let Some(usage) = ctx.hub.org_limits_usage(&ctx.caller) {
        out["organization_limits"] = json!(usage);
    }
    Ok(out)
}

async fn manage(ctx: ToolCtx, a: ManageArgs) -> UaResult<Value> {
    let act = canonical_action(&a.action)?;
    let p = a.params;
    match act {
        "activity" => {
            let args: ActivityArgs = parse_params("observability", act, p)?;
            let reader = EventReader::new(ctx.hub.cfg(), &ctx.caller);
            read(&ctx, move |c| agent_activity(c, &reader, args)).await
        }
        "metrics" => {
            let _: NoArgs = parse_params("observability", act, p)?;
            metrics(&ctx).await
        }
        "anomalies" => {
            let _: NoArgs = parse_params("observability", act, p)?;
            let reader = EventReader::new(ctx.hub.cfg(), &ctx.caller);
            let org = ctx.caller.org_id.clone();
            let hub = ctx.hub.clone();
            let now = ctx.hub.cfg().clock.timestamp();
            read(&ctx, move |c| check_anomalies(c, &org, &reader, &hub, now)).await
        }
        "performance" => {
            let args: PerfArgs = parse_params("observability", act, p)?;
            let reader = EventReader::new(ctx.hub.cfg(), &ctx.caller);
            let now = ctx.hub.cfg().clock.timestamp();
            read(&ctx, move |c| perf_summary(c, &reader, args, now)).await
        }
        "agents" => {
            let args: AgentListArgs = parse_params("observability", act, p)?;
            agents::agent_list(ctx, args).await
        }
        "context" => {
            let args: AgentContextArgs = parse_params("observability", act, p)?;
            agents::agent_context(ctx, args).await
        }
        "delegation_stats" => {
            let args: DelegationStatsArgs = parse_params("observability", act, p)?;
            let org = ctx.caller.org_id.clone();
            let now = ctx.hub.cfg().clock.timestamp();
            read(&ctx, move |c| delegation_stats(c, &org, args, now)).await
        }
        other if crate::routes::is_refused("observability_manage", other) => {
            Err(crate::routes::not_ported("observability_manage", other))
        }
        other => Err(crate::routes::unhandled("observability_manage", other)),
    }
}

// ---------------------------------------------------------------------------
// system_doctor

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DoctorArgs {
    /// Run the slower probes too (SQLite `quick_check`; the default
    /// organization only). Every report is computed fresh, except that
    /// another organization's ledger line may reuse the hub's last full
    /// ledger verify, up to five minutes old.
    #[serde(default)]
    pub refresh: bool,
}

/// Whether a `system_doctor` call asks for the report alone. `refresh: true`
/// adds the deep checks, which read the whole ledger and database file.
pub(crate) fn is_plain_doctor(args: &Value) -> bool {
    serde_json::from_value::<DoctorArgs>(args.clone()).is_ok_and(|a| !a.refresh)
}

const LIVE: &str = "LIVE";
const DORMANT: &str = "DORMANT";
const DEGRADED: &str = "DEGRADED";
const MISCONFIGURED: &str = "MISCONFIGURED";
const UNKNOWN: &str = "UNKNOWN";

fn finding(capability: &str, status: &str, detail: impl Into<String>, gate: &str) -> Value {
    json!({ "capability": capability, "status": status, "detail": detail.into(), "gate": gate })
}

/// What the doctor reads from the database in one pass.
struct DbFacts {
    journal_mode: String,
    page_count: i64,
    page_size: i64,
    freelist: i64,
    /// The default organization's only (`None` for another).
    schema_compat: Option<Result<ua_store::backup::SchemaCompatibility, String>>,
    /// The full verify: the default organization's only (`None` for
    /// another, which reads [`hub_ledger_ok`] instead).
    chain: Option<ledger::VerifyReport>,
    notes: i64,
    embedded: i64,
    stale_embedded: i64,
    /// The caller's organization's own code links.
    code_links: super::code_links::DoctorFacts,
    embedder_availability: super::memory::doctor::DoctorEmbedderAvailability,
    allow_remote_embedder: bool,
    kg_model_extraction: bool,
    kg_accept_threshold: Option<f64>,
    active_tokens: i64,
    /// The default organization's only.
    last_delivery: Option<(String, Option<String>)>,
    quick_check: Option<String>,
    /// Observation time shared by fleet status and the displayed ages.
    fleet_at: Timestamp,
    /// The reader organization's registered nodes, or why they could not be read.
    fleet: Result<nodes::Fleet, String>,
    /// Idempotency receipts the `idempotency.v2.tenant_keys` rebuild kept in
    /// the default organization under an organization prefix no single
    /// organization held (`families::idempotency::unplaced_rows`). A
    /// hub-wide count, so only a default-organization reader gets it.
    idempotency_unplaced: Option<i64>,
    /// Harness config approvals `harness_config.v3.tenant_keys` expired
    /// (`families::harness_config::upgrade_expired_approvals`): the upgrade
    /// left no ledger event, so the doctor reports them. Default-organization
    /// readers only.
    harness_approvals_expired_at_upgrade: Option<i64>,
    /// Store-wide organization counts (active and suspended), or `Err` when
    /// the `orgs` table is missing or unreadable. Default-organization readers
    /// only, so non-default organizations never learn hub-wide org counts.
    org_counts: Option<Result<ua_store::org::OrgCounts, String>>,
    /// Migration counts recorded by `tasks.v3.depends_on_graph`
    /// (`families::tasks::depends_on_migration_summary`): copied and skipped
    /// `task_dependencies` rows. Default-organization readers only.
    depends_on_migration: Option<Value>,
    /// Migration counts recorded by `tasks.v4.depends_on_graph_all_orgs`
    /// (`families::tasks::depends_on_all_orgs_migration_summary`): copied and
    /// skipped non-default-organization `task_dependencies` rows.
    /// Default-organization readers only.
    depends_on_all_orgs_migration: Option<Value>,
    /// Migration counts recorded by `goals.v3.serves_goal_graph`
    /// (`families::tasks::serves_goal_migration_summary`): copied and skipped
    /// default-organization `task_goal_links` rows. A schema part cannot
    /// append to the ledger, so the doctor reports them. Default-organization
    /// readers only.
    serves_goal_migration: Option<Value>,
    /// Migration counts recorded by `goals.v4.serves_goal_graph_all_orgs`
    /// (`families::tasks::serves_goal_all_orgs_migration_summary`): copied and
    /// skipped non-default-organization `task_goal_links` rows.
    /// Default-organization readers only.
    serves_goal_all_orgs_migration: Option<Value>,
    /// What the identity backfill (`identity.v1.backfill`,
    /// `docs/identity-migration.md` slice I6) could not resolve, one counter
    /// per table, column and class, never summed
    /// (`ua_store::principal_backfill::unresolved`); `None` before the part
    /// ran. Hub-wide counts: default-organization readers only.
    identity_backfill: Option<Vec<ua_store::principal_backfill::Unresolved>>,
    /// Off-box ledger anchor health facts (`ledger_anchor_state` + unanchored
    /// count/age), or `Err` when reading anchor state failed. Hub-wide:
    /// default-organization readers only.
    ledger_anchor: Option<Result<ua_store::ledger_anchor::AnchorDoctorFacts, String>>,
    /// Downstream MCP server `read_profiles` audit against known assignable
    /// profiles. Hub-wide: default-organization readers only.
    mcp_servers: Option<Result<crate::families::mcp::ReadProfilesAudit, String>>,
    /// Live policy drift against `config_revisions` (`kind = 'policy'`).
    /// Hub-wide: default-organization readers only (`#3416`).
    policy_drift: Option<Result<crate::policy_binding::PolicyDriftStatus, String>>,
}

/// Database facts for `system_doctor`. The memory counts and the fleet are
/// organization `org`'s (the caller's), so another organization learns
/// nothing of the hub's other notes or nodes. The hub-wide facts (schema,
/// the full ledger verify, the webhook's last delivery) are read for the
/// default organization only.
fn db_facts(c: &Connection, cfg: &Config, org: &str, deep: bool) -> UaResult<DbFacts> {
    let hub_reader = org == ua_core::DEFAULT_ORG;
    let schema_compat = hub_reader.then(|| {
        ua_store::backup::check_schema_compatibility(
            c,
            &crate::schema_parts(),
            &crate::optional_schema_parts(),
        )
        .map_err(|e| e.to_string())
    });
    // The hub's webhook is the default organization's destination
    // (`families::notify`): its health is that organization's last delivery.
    let last_delivery = if hub_reader {
        c.query_row(
            "SELECT status, last_error FROM notify_outbox WHERE org_id = ?1 ORDER BY id DESC LIMIT 1",
            [ua_core::DEFAULT_ORG],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .optional()
        .unwrap_or(None)
    } else {
        None
    };
    let quick_check =
        if deep { Some(c.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))?) } else { None };
    let allow_remote_embedder = ua_memory::org_allows_remote_embedder(c, org);
    let kg_model_extraction = ua_store::org::kg_model_extraction_enabled(c, org);
    let kg_accept_threshold = ua_store::org::kg_accept_threshold_for(c, org);
    let embedder_state = super::memory::doctor::inspect_embedder_for_doctor(cfg, allow_remote_embedder);
    let mem_counts = ua_memory::embedding_freshness_counts(c, org, embedder_state.active_identity.as_deref())
        .unwrap_or_default();
    // Grade and describe each heartbeat at the same observation time.
    let fleet_at = cfg.clock.timestamp();
    Ok(DbFacts {
        journal_mode: c.query_row("PRAGMA journal_mode", [], |r| r.get(0))?,
        page_count: pragma_i64(c, "page_count")?,
        page_size: pragma_i64(c, "page_size")?,
        freelist: pragma_i64(c, "freelist_count")?,
        schema_compat,
        chain: if hub_reader { Some(ledger::verify(c)?) } else { None },
        notes: mem_counts.live_notes,
        embedded: mem_counts.fresh_embedded,
        stale_embedded: mem_counts.stale_embedded,
        code_links: super::code_links::doctor_facts(c, org)?,
        embedder_availability: embedder_state.availability,
        allow_remote_embedder,
        kg_model_extraction,
        kg_accept_threshold,
        active_tokens: c
            .query_row(
                "SELECT COUNT(*) FROM agent_tokens WHERE org_id = ?1 AND status = 'active'",
                [org],
                |r| r.get(0),
            )
            .unwrap_or(0),
        last_delivery,
        quick_check,
        fleet_at,
        fleet: nodes::fleet(c, org, fleet_at).map_err(|e| e.to_string()),
        idempotency_unplaced: (org == ua_core::DEFAULT_ORG)
            .then(|| crate::families::idempotency::unplaced_rows(c).ok())
            .flatten(),
        harness_approvals_expired_at_upgrade: (org == ua_core::DEFAULT_ORG)
            .then(|| crate::families::harness_config::upgrade_expired_approvals(c).ok())
            .flatten(),
        org_counts: (org == ua_core::DEFAULT_ORG).then(|| match ua_store::org::org_counts(c) {
            Ok(Some(counts)) => Ok(counts),
            Ok(None) => Err("orgs table is missing".to_string()),
            Err(e) => Err(format!("could not read orgs table: {e}")),
        }),
        depends_on_migration: (org == ua_core::DEFAULT_ORG)
            .then(|| crate::families::tasks::depends_on_migration_summary(c))
            .flatten(),
        depends_on_all_orgs_migration: (org == ua_core::DEFAULT_ORG)
            .then(|| crate::families::tasks::depends_on_all_orgs_migration_summary(c))
            .flatten(),
        serves_goal_migration: (org == ua_core::DEFAULT_ORG)
            .then(|| crate::families::tasks::serves_goal_migration_summary(c))
            .flatten(),
        serves_goal_all_orgs_migration: (org == ua_core::DEFAULT_ORG)
            .then(|| crate::families::tasks::serves_goal_all_orgs_migration_summary(c))
            .flatten(),
        identity_backfill: (org == ua_core::DEFAULT_ORG)
            .then(|| ua_store::principal_backfill::unresolved(c).ok().flatten())
            .flatten(),
        ledger_anchor: hub_reader
            .then(|| ua_store::ledger_anchor::doctor_facts(c).map_err(|e| e.to_string())),
        mcp_servers: hub_reader
            .then(|| crate::families::mcp::audit_read_profiles(cfg, Some(c)).map_err(|e| e.to_string())),
        policy_drift: hub_reader
            .then(|| crate::policy_binding::inspect_policy_drift(Some(c), cfg).map_err(|e| e.to_string())),
    })
}

#[cfg(unix)]
fn writable(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return false };
    // SAFETY: `c` is a valid NUL-terminated path; access(2) only reads it.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(not(unix))]
fn writable(p: &Path) -> bool {
    std::fs::metadata(p).map(|m| !m.permissions().readonly()).unwrap_or(false)
}

fn hub_auth_check(cfg: &Config, facts: &DbFacts) -> Value {
    let static_tokens = cfg.static_tokens().len();
    let issued = facts.active_tokens;
    let any = static_tokens > 0 || issued > 0;
    if !cfg.enforce_auth
        && let Some(counts) = &facts.org_counts
    {
        match counts {
            Ok(counts) if counts.has_non_default() => {
                return finding(
                    "hub_auth",
                    MISCONFIGURED,
                    format!(
                        "enforce_auth=false while the store holds {} organizations ({} non-default, \
                         active or suspended): unauthenticated mode is single-organization only; \
                         enable enforce_auth=true",
                        counts.total, counts.non_default
                    ),
                    "UA_ENFORCE_AUTH, UA_AGENT_TOKENS",
                );
            }
            Ok(_) => {}
            Err(reason) => {
                return finding(
                    "hub_auth",
                    MISCONFIGURED,
                    format!(
                        "enforce_auth=false and cannot verify single-organization constraint ({reason}): \
                         enable enforce_auth=true"
                    ),
                    "UA_ENFORCE_AUTH, UA_AGENT_TOKENS",
                );
            }
        }
    }
    let detail = format!(
        "enforce_auth={}; static tokens configured: {static_tokens}; active issued tokens: {issued}; humans configured: {}",
        cfg.enforce_auth,
        cfg.human_identities.len()
    );
    let status = match (cfg.enforce_auth, any) {
        (true, true) => LIVE,
        (true, false) => MISCONFIGURED,
        (false, true) => DEGRADED,
        (false, false) => DORMANT,
    };
    finding("hub_auth", status, detail, "UA_ENFORCE_AUTH, UA_AGENT_TOKENS")
}

fn bind_check(cfg: &Config, facts: &DbFacts) -> Value {
    let loopback = cfg.bind.ip().is_loopback();
    if !cfg.enforce_auth
        && let Some(counts) = &facts.org_counts
    {
        match counts {
            Ok(counts) if counts.has_non_default() => {
                return finding(
                    "http_bind",
                    MISCONFIGURED,
                    format!(
                        "bind {} has enforce_auth=false while the store holds {} organizations \
                         ({} non-default, active or suspended): unauthenticated mode is \
                         single-organization only, even on loopback",
                        cfg.bind, counts.total, counts.non_default
                    ),
                    "UA_BIND, UA_ENFORCE_AUTH",
                );
            }
            Ok(_) => {}
            Err(reason) => {
                return finding(
                    "http_bind",
                    MISCONFIGURED,
                    format!(
                        "bind {} has enforce_auth=false and cannot verify single-organization \
                         constraint ({reason}): enable enforce_auth=true",
                        cfg.bind
                    ),
                    "UA_BIND, UA_ENFORCE_AUTH",
                );
            }
        }
    }
    let (status, detail) = match (loopback, cfg.enforce_auth) {
        (true, _) => (LIVE, format!("listening on loopback port {}", cfg.bind.port())),
        (false, true) => {
            (LIVE, format!("listening beyond loopback on port {} with auth enforced", cfg.bind.port()))
        }
        (false, false) => (
            MISCONFIGURED,
            format!(
                "listening beyond loopback on port {} without enforced auth: anyone who can reach it can read \
                 every mailbox and conversation",
                cfg.bind.port()
            ),
        ),
    };
    finding("http_bind", status, detail, "UA_BIND, UA_ENFORCE_AUTH")
}

fn approval_check(cfg: &Config, reg: &Registry) -> Value {
    let always: Vec<&str> = reg.all().filter(|t| t.always_gated).map(|t| t.name).collect();
    // A `tool:action` key names an action of a consolidated tool with no
    // standalone tool (see `crate::routes`); any other name must be a tool.
    let unknown: Vec<String> = cfg
        .approval_tools
        .iter()
        .filter(|t| reg.get(t).is_none())
        .filter_map(|t| match t.contains(':') {
            true => crate::routes::check_gate_name(t).err(),
            false => Some(t.clone()),
        })
        .collect();
    let configured = cfg.approval_tools.len();
    let mut detail = format!("{configured} configured gated tool(s); {} always-gated tool(s)", always.len());
    let status = if configured == 0 && always.is_empty() {
        DORMANT
    } else if cfg.human_identities.is_empty() {
        detail.push_str("; no human identities are configured, so nobody can resolve an approval");
        MISCONFIGURED
    } else if !unknown.is_empty() {
        detail.push_str(&format!("; not registered here: {}", unknown.join(", ")));
        DEGRADED
    } else if configured == 0 {
        detail.push_str("; only the built-in always-gated tools are gated");
        LIVE
    } else {
        LIVE
    };
    finding("approval_gating", status, detail, "UA_APPROVAL_TOOLS, UA_HUMAN_IDENTITIES")
}

/// A check of the hub's own resources, which belong to the default
/// organization: its filesystem (the vault, the workspace), the shared
/// database file (its size, WAL size and page counts) and schema, the
/// policy file, notification webhook, HTTP listener and
/// approval and auth configuration.
/// Another organization's caller gets one neutral line, the same whatever
/// the hub holds, and the check never runs for it: it learns neither
/// whether a path exists, whether a directory is writable, how large the
/// hub's database is or which schema objects drifted, whether a policy file
/// is configured or broken, where the webhook points or how its last
/// delivery went, nor the listener configuration, approval
/// count or number of static tokens or humans
/// (`docs/organization.md`, hub resources).
fn hub_resource_check(caller: &Caller, capability: &str, gate: &str, check: impl FnOnce() -> Value) -> Value {
    if caller.org_id == ua_core::DEFAULT_ORG {
        return check();
    }
    finding(capability, DORMANT, "not available to this organization", gate)
}

/// The database writer: whether it was restored after a panic in a write,
/// and whether it gave up and refuses every write (`docs/operations.md`).
fn writer_check(health: &ua_store::WriterHealth) -> Value {
    const GATE: &str = "hub restart";
    match (&health.unusable, health.recovered_panics) {
        (Some(why), _) => finding(
            "store_writer",
            DEGRADED,
            format!("every write is refused until the hub restarts: {why}"),
            GATE,
        ),
        (None, 0) => {
            finding("store_writer", LIVE, "no panic under the database writer since the hub started", GATE)
        }
        (None, n) => finding(
            "store_writer",
            LIVE,
            format!(
                "{n} panic(s) under the database writer since the hub started; any open transaction was \
                 rolled back and the writer went on. A panic is a defect: the log line marked {} names it",
                ua_store::db::WRITER_RECOVERED_MARKER
            ),
            GATE,
        ),
    }
}

/// Organization limits (`docs/organization-limits.md`), once a file turns them
/// on: the caller's own organization's use, and whether the file is sound.
/// The fault text can name a path or another organization, so it is a hub
/// resource. Nothing while limits are off, except the fault that keeps a
/// changed file from turning them on, for the one organization that can fix it.
fn organization_limits_checks(hub: &crate::Hub, caller: &Caller) -> Vec<Value> {
    const GATE: &str = "organization_limits_file";
    // Before the use: reading the fault loads a changed file.
    let fault = hub.org_limits_fault();
    let usage = hub.org_limits_usage(caller);
    let refusing = matches!(hub.org_limits(), crate::admission::Limits::Faulted);
    let mut checks = Vec::new();
    if let Some(usage) = &usage {
        let refused = usage.refused.values().sum::<u64>();
        let detail = format!(
            "{} call(s) running, {} of them writes; {refused} refused since the hub started; settings \
             revision {}",
            usage.in_flight, usage.writes_in_flight, usage.revision
        );
        let mut row = finding("organization_limits", LIVE, detail, GATE);
        row["usage"] = json!(usage);
        checks.push(row);
    } else if refusing {
        let detail = "limits are enabled and cannot be enforced; only control calls are answered";
        checks.push(finding("organization_limits", MISCONFIGURED, detail, GATE));
    }
    if usage.is_some() || refusing || (fault.is_some() && caller.org_id == ua_core::DEFAULT_ORG) {
        checks.push(hub_resource_check(caller, GATE, GATE, || match &fault {
            Some(fault) => finding(GATE, MISCONFIGURED, fault.as_str(), GATE),
            None => finding(GATE, LIVE, "the file is valid and in force", GATE),
        }));
    }
    checks
}

/// Whether each coding-agent harness of the hub's OS user has its own sandbox
/// on (`crate::harness_sandbox`). Read from that user's files, so other
/// organizations get the neutral line, like every other hub resource.
fn harness_sandbox_checks(caller: &Caller) -> Vec<Value> {
    use crate::harness_sandbox::{ROWS, Sources, State, check};
    if caller.org_id != ua_core::DEFAULT_ORG {
        return ROWS
            .iter()
            .map(|(row, gate)| hub_resource_check(caller, row, gate, || Value::Null))
            .collect();
    }
    check(&Sources::for_this_user())
        .into_iter()
        .zip(ROWS)
        .map(|(r, (_, gate))| {
            let status = match r.state {
                Some(State::On) => LIVE,
                Some(State::Partial) => DEGRADED,
                Some(State::Unknown) => UNKNOWN,
                Some(State::Off) | None => DORMANT,
            };
            finding(r.row, status, r.detail, gate)
        })
        .collect()
}

fn vault_check(cfg: &Config) -> Value {
    let gate = "UA_VAULT_PATH, UA_VAULT_WRITE_DIRS";
    let Some(vault) = &cfg.vault_path else {
        return finding("vault", DORMANT, "no vault path is configured", gate);
    };
    if !vault.is_dir() {
        return finding(
            "vault",
            MISCONFIGURED,
            "the configured vault path is not a directory on this host",
            gate,
        );
    }
    let mut missing = Vec::new();
    let mut readonly = Vec::new();
    for d in &cfg.vault_write_dirs {
        let p = vault.join(d);
        if !p.is_dir() {
            missing.push(d.as_str());
        } else if !writable(&p) {
            readonly.push(d.as_str());
        }
    }
    let n = cfg.vault_write_dirs.len();
    if !readonly.is_empty() {
        finding("vault", MISCONFIGURED, format!("write dirs not writable: {}", readonly.join(", ")), gate)
    } else if n == 0 {
        finding("vault", DEGRADED, "vault is readable; no write directories are configured", gate)
    } else if !missing.is_empty() {
        finding(
            "vault",
            DEGRADED,
            format!("write dirs missing (created on first write): {}", missing.join(", ")),
            gate,
        )
    } else {
        finding("vault", LIVE, format!("vault readable; {n} write dir(s) present and writable"), gate)
    }
}

fn workspace_check(cfg: &Config) -> Value {
    let gate = "UA_WORKSPACE, UA_AGENT_WORKSPACES";
    let root = cfg.workspace_root();
    let denied = cfg.agent_workspaces.values().filter(|v| v.trim().eq_ignore_ascii_case("deny")).count();
    let missing = cfg
        .agent_workspaces
        .values()
        .filter(|v| !v.trim().eq_ignore_ascii_case("deny"))
        .filter(|v| {
            let raw = v.trim();
            let p = match raw.strip_prefix("~/").zip(std::env::var_os("HOME")) {
                Some((rest, home)) => Path::new(&home).join(rest),
                None => Path::new(raw).to_path_buf(),
            };
            !p.is_dir()
        })
        .count();
    let bindings = format!("{} per-agent binding(s), {denied} deny", cfg.agent_workspaces.len());
    if !root.is_dir() {
        let status = if cfg.workspace.is_some() { MISCONFIGURED } else { DORMANT };
        return finding("workspace_root", status, format!("workspace root does not exist; {bindings}"), gate);
    }
    if missing > 0 {
        return finding(
            "workspace_root",
            DEGRADED,
            format!("workspace root present; {missing} per-agent root(s) missing; {bindings}"),
            gate,
        );
    }
    let w = if writable(&root) { "writable" } else { "read-only" };
    let status = if w == "writable" { LIVE } else { DEGRADED };
    finding("workspace_root", status, format!("workspace root present and {w}; {bindings}"), gate)
}

fn org_workspaces_check(cfg: &Config) -> Value {
    let gate = "[org_workspaces]";
    if cfg.org_workspaces.is_empty() {
        return finding("org_workspaces", DORMANT, "no per-organization workspaces configured", gate);
    }
    let mut entries = Vec::with_capacity(cfg.org_workspaces.len());
    let mut missing = 0usize;
    let mut overlapping = 0usize;
    for (org, path) in &cfg.org_workspaces {
        let canonical = path.canonicalize().ok();
        let exists = canonical.as_ref().is_some_and(|p| p.is_dir());
        let overlap_ok =
            canonical.as_ref().is_none_or(|c| !super::workspace::org_root_overlaps_canonical(cfg, org, c));
        if !exists {
            missing += 1;
        }
        if !overlap_ok {
            overlapping += 1;
        }
        entries.push(json!({
            "org_id": org,
            "exists": exists,
            "overlap_ok": overlap_ok,
        }));
    }
    let status = if overlapping > 0 {
        MISCONFIGURED
    } else if missing > 0 {
        DEGRADED
    } else {
        LIVE
    };
    let mut row = finding(
        "org_workspaces",
        status,
        format!(
            "{} configured organization workspace(s); {missing} missing, {overlapping} overlapping",
            cfg.org_workspaces.len()
        ),
        gate,
    );
    row["orgs"] = json!(entries);
    row
}

fn org_workspaces_for_caller(caller: &Caller, cfg: &Config) -> Value {
    if caller.org_id == ua_core::DEFAULT_ORG {
        return org_workspaces_check(cfg);
    }
    let gate = "[org_workspaces]";
    let Some(path) = cfg.org_workspaces.get(&caller.org_id) else {
        return finding("org_workspaces", DORMANT, "no workspace is configured for this organization", gate);
    };
    match path.canonicalize() {
        Ok(canon) if canon.is_dir() => {
            if super::workspace::org_root_overlaps_canonical(cfg, &caller.org_id, &canon) {
                finding(
                    "org_workspaces",
                    MISCONFIGURED,
                    "workspace is configured for this organization but overlaps another path",
                    gate,
                )
            } else {
                finding("org_workspaces", LIVE, "workspace is configured for this organization", gate)
            }
        }
        _ => finding(
            "org_workspaces",
            DEGRADED,
            "workspace is configured for this organization but does not exist on this host",
            gate,
        ),
    }
}

const SEARCH_GATE: &str = "search_provider, brave_api_key / BRAVE_API_KEY, tavily_api_key / TAVILY_API_KEY";

fn search_check(cfg: &Config, reg: &Registry) -> Value {
    let gate = SEARCH_GATE;
    if reg.get("web_search").is_none() {
        return finding("search_provider", DORMANT, "web search tools are not part of this build", gate);
    }
    match super::web::doctor_search_provider(cfg) {
        super::web::SearchProviderStatus::Live(p) => {
            finding("search_provider", LIVE, format!("provider resolves to {p}"), gate)
        }
        super::web::SearchProviderStatus::MissingKey(p) => {
            finding("search_provider", MISCONFIGURED, format!("named provider {p} has no API key set"), gate)
        }
        super::web::SearchProviderStatus::Unknown(other) => finding(
            "search_provider",
            MISCONFIGURED,
            format!("unknown search provider {other:?}; available: auto, ddg, brave, tavily"),
            gate,
        ),
    }
}

/// The default Cargo features this build left out, and what each one's
/// absence costs. `embeddings` is off by default and has its own row
/// (semantic_search).
fn build_features_check() -> Value {
    let gate = "cargo features code-intel, readability, mcp-gateway, mcp-server, slack-socket (all default)";
    let off: Vec<String> = crate::BUILD_FEATURES
        .iter()
        .filter(|f| !f.enabled && f.feature != "embeddings" && f.feature != "otel")
        .map(|f| format!("{}: {}", f.feature, f.without))
        .collect();
    if off.is_empty() {
        finding("build_features", LIVE, "every default feature is compiled in", gate)
    } else {
        finding("build_features", DORMANT, format!("built without {}", off.join("; ")), gate)
    }
}

const TELEMETRY_GATE: &str = "cargo feature `otel`, [telemetry].enabled";

fn telemetry_check(cfg: &Config) -> Value {
    let result = |status, detail: String| finding("telemetry", status, detail, TELEMETRY_GATE);
    if !cfg.telemetry.enabled {
        return result(DORMANT, format!("trace export disabled (otel compiled: {})", cfg!(feature = "otel")));
    }
    if !cfg!(feature = "otel") {
        return result(MISCONFIGURED, "trace export requires the otel build feature".into());
    }
    let crate::telemetry::CollectorSettings { endpoint, headers } =
        match crate::telemetry::collector(&cfg.telemetry) {
            Ok(settings) => settings,
            Err(error) => return result(MISCONFIGURED, error.to_string()),
        };
    let origin = ua_core::redact_url_origin(endpoint.as_str());
    let dropped = crate::telemetry::dropped();
    let queue_drops = crate::telemetry::queue_drops();
    let (status, detail) = if !crate::telemetry::active() {
        (MISCONFIGURED, "exporter is not active".to_string())
    } else if dropped > 0 || queue_drops > 0 {
        (
            DEGRADED,
            format!("exporter dropped {dropped} batches and {queue_drops} queue messages since startup"),
        )
    } else {
        (LIVE, "exporter active".to_string())
    };
    let mut row = result(status, format!("{detail} at {origin}"));
    row["endpoint_origin"] = json!(origin);
    row["headers_configured"] = json!(!headers.is_empty());
    row["dropped_batches"] = json!(dropped);
    row["dropped_queue_messages"] = json!(queue_drops);
    row
}

/// Links from merged tasks to the code they changed (`docs/graph.md`).
fn code_links_check(facts: &DbFacts) -> Value {
    let f = &facts.code_links;
    let status = if f.recorded == 0 && f.skipped.is_empty() {
        DORMANT
    } else if f.skipped.is_empty() {
        LIVE
    } else {
        DEGRADED
    };
    finding("code_links", status, f.detail(), "project_repo_bind, GitHub webhook or poll")
}

fn embeddings_check(cfg: &Config, facts: &DbFacts) -> Value {
    let gate = "cargo feature `embeddings`, [memory].embedder, UA_EMBED_MODEL";
    let mode = cfg.memory.embedder.as_str();
    if mode == "off" {
        return finding(
            "semantic_search",
            DORMANT,
            "memory.embedder is off; memory search is lexical (FTS5) only",
            gate,
        );
    }
    let stale_note =
        if facts.stale_embedded > 0 { format!(" ({} stale)", facts.stale_embedded) } else { String::new() };
    if mode == "ollama" {
        let origin = ua_core::redact_url_origin(&cfg.memory.ollama_url);
        return match facts.embedder_availability {
            super::memory::doctor::DoctorEmbedderAvailability::Unavailable => finding(
                "semantic_search",
                DEGRADED,
                format!(
                    "Ollama model {:?} at {origin} is unavailable for this organization \
                     (allow_remote_embedder={}, endpoint blocked, or invalid URL); search is lexical-only",
                    cfg.memory.ollama_model, facts.allow_remote_embedder
                ),
                gate,
            ),
            super::memory::doctor::DoctorEmbedderAvailability::Unprobed => finding(
                "semantic_search",
                DEGRADED,
                format!(
                    "configured for Ollama model {:?} at {origin} (not yet probed; \
                     system_doctor makes no network calls); {} of {} notes embedded{stale_note}",
                    cfg.memory.ollama_model, facts.embedded, facts.notes
                ),
                gate,
            ),
            super::memory::doctor::DoctorEmbedderAvailability::Available => finding(
                "semantic_search",
                LIVE,
                format!(
                    "configured for Ollama model {:?} at {origin}; {} of {} notes embedded{stale_note}",
                    cfg.memory.ollama_model, facts.embedded, facts.notes
                ),
                gate,
            ),
        };
    }
    if mode == "openai_compat" {
        let Some(raw_url) = cfg.memory.openai_compat_url.as_deref() else {
            return finding(
                "semantic_search",
                MISCONFIGURED,
                "memory.embedder = \"openai_compat\" requires memory.openai_compat_url",
                gate,
            );
        };
        let origin = ua_core::redact_url_origin(raw_url);
        if facts.embedder_availability != super::memory::doctor::DoctorEmbedderAvailability::Available {
            return finding(
                "semantic_search",
                DEGRADED,
                format!(
                    "openai_compat endpoint {origin} is unavailable for this organization \
                     (allow_remote_embedder={}, https required when UA_EMBED_API_KEY is set, \
                     or host not yet verified as loopback); search is lexical-only",
                    facts.allow_remote_embedder
                ),
                gate,
            );
        }
        return finding(
            "semantic_search",
            LIVE,
            format!(
                "configured for openai_compat endpoint {origin} (UA_EMBED_API_KEY set: {}); {} of {} notes embedded{stale_note}",
                cfg.embed_api_key().is_some(),
                facts.embedded,
                facts.notes
            ),
            gate,
        );
    }
    // `local` or `auto`: check local ONNX readiness without ever downloading.
    if !ua_memory::EMBEDDINGS_ENABLED {
        if mode == "local" {
            return finding(
                "semantic_search",
                DEGRADED,
                "memory.embedder = \"local\" requested, but binary was built without the `embeddings` feature; \
                 search is lexical-only",
                gate,
            );
        }
        return finding(
            "semantic_search",
            DORMANT,
            "built without the `embeddings` feature; memory search is lexical (FTS5) only",
            gate,
        );
    }
    match ua_memory::models::check_local_model_presence(&cfg.home, &cfg.embed_model) {
        ua_memory::models::LocalModelPresence::UnknownModel { requested } => finding(
            "semantic_search",
            DEGRADED,
            format!(
                "local embedding model {requested:?} is not a pinned local model; search is lexical-only"
            ),
            gate,
        ),
        ua_memory::models::LocalModelPresence::Missing { spec, missing_or_wrong_size, .. } => finding(
            "semantic_search",
            DEGRADED,
            format!(
                "local embedding model {}@{} is not fetched ({}); run `ua memory models fetch` (or `ua init`); \
                 search is lexical-only",
                spec.canonical_id,
                &spec.revision[..12.min(spec.revision.len())],
                missing_or_wrong_size.join(", ")
            ),
            gate,
        ),
        ua_memory::models::LocalModelPresence::Present { spec, .. } => {
            let missing = facts.notes - facts.embedded;
            if facts.notes == 0 {
                finding(
                    "semantic_search",
                    LIVE,
                    format!(
                        "local model {}@{} present; no memory notes yet",
                        spec.canonical_id,
                        &spec.revision[..12.min(spec.revision.len())]
                    ),
                    gate,
                )
            } else if missing > 0 {
                finding(
                    "semantic_search",
                    DEGRADED,
                    format!(
                        "local model {}@{} present; {missing} of {} notes lack fresh embeddings{stale_note} (run recall_maintenance)",
                        spec.canonical_id,
                        &spec.revision[..12.min(spec.revision.len())],
                        facts.notes
                    ),
                    gate,
                )
            } else {
                finding(
                    "semantic_search",
                    LIVE,
                    format!(
                        "local model {}@{} present; all {} notes embedded",
                        spec.canonical_id,
                        &spec.revision[..12.min(spec.revision.len())],
                        facts.notes
                    ),
                    gate,
                )
            }
        }
    }
}

/// Zero-network diagnostic for `[kg.extract]` and per-organization
/// `orgs.kg_model_extraction`.
fn kg_model_extractor_check(cfg: &Config, facts: &DbFacts) -> Value {
    let gate = "[kg.extract], UA_KG_EXTRACT_API_KEY, org_settings_update(kg_model_extraction)";
    let (raw_status, detail) =
        super::kg_model_extract::doctor_check(cfg, facts.kg_model_extraction, facts.kg_accept_threshold);
    let status = match raw_status {
        "live" => LIVE,
        "degraded" => DEGRADED,
        "misconfigured" => MISCONFIGURED,
        _ => DORMANT,
    };
    finding("kg_model_extractor", status, detail, gate)
}

/// The full ledger line, the default organization's; another organization
/// gets [`neutral_ledger_check`].
fn ledger_check(c: &ledger::VerifyReport) -> Value {
    let gate = "event_log";
    if !c.ok {
        return finding(
            "ledger_chain",
            DEGRADED,
            format!(
                "hash chain broken at seq {}: {}",
                c.first_bad_seq.unwrap_or_default(),
                c.reason.clone().unwrap_or_default()
            ),
            gate,
        );
    }
    if c.checked == 0 {
        let text = if c.unhashed_legacy_prefix > 0 {
            format!("only {} imported legacy (unhashed) rows; nothing hashed yet", c.unhashed_legacy_prefix)
        } else {
            "the ledger is empty".to_string()
        };
        return finding("ledger_chain", DORMANT, text, gate);
    }
    finding(
        "ledger_chain",
        LIVE,
        format!("{} entries verify ({} unhashed legacy prefix)", c.checked, c.unhashed_legacy_prefix),
        gate,
    )
}

/// The ledger line for another organization: whether the hub's ledger
/// verifies ([`hub_ledger_ok`]), with no count, seq or reason, so it is no
/// gauge of the hub's activity.
fn neutral_ledger_check(ok: bool) -> Value {
    match ok {
        true => finding("ledger_chain", LIVE, "the hub's ledger verifies", "event_log"),
        false => finding("ledger_chain", DEGRADED, "the hub's ledger is broken", "event_log"),
    }
}

fn database_check(
    facts: &DbFacts,
    path: Option<&Path>,
    wal_peak: Option<u64>,
    wal_probe: Option<ua_store::db::WalCheckpointInfo>,
) -> (Value, Value) {
    let (main, wal) = db_file_sizes(path);
    database_check_with_sizes(facts, path.is_some(), main, wal, wal_peak, wal_probe)
}

fn database_check_with_sizes(
    facts: &DbFacts,
    file_backed: bool,
    main: Option<u64>,
    wal: Option<u64>,
    wal_peak: Option<u64>,
    wal_probe: Option<ua_store::db::WalCheckpointInfo>,
) -> (Value, Value) {
    let mut detail = format!(
        "journal_mode={}; {} pages of {} bytes; {} free pages",
        facts.journal_mode, facts.page_count, facts.page_size, facts.freelist
    );
    if let Some(m) = main {
        detail.push_str(&format!("; file {m} bytes"));
    }
    let page_bytes = facts.page_size.max(0) as u64;
    let uncheckpointed_frames = wal_probe.map(ua_store::db::WalCheckpointInfo::uncheckpointed_frames);
    let uncheckpointed_bytes = uncheckpointed_frames.map(|n| (n.max(0) as u64).saturating_mul(page_bytes));
    let log_bytes = wal_probe.map(|p| (p.log_frames.max(0) as u64).saturating_mul(page_bytes));
    let effective_peak = wal_peak.map(|p| p.max(wal.unwrap_or(0)));
    if let Some(w) = wal {
        let peak_note = effective_peak.map(|p| format!("peak {p} bytes since start; ")).unwrap_or_default();
        if let Some(p) = wal_probe {
            detail.push_str(&format!(
                "; WAL {w} bytes ({peak_note}{} of {} frames uncheckpointed)",
                p.uncheckpointed_frames(),
                p.log_frames
            ));
        } else if let Some(p) = effective_peak {
            detail.push_str(&format!("; WAL {w} bytes (peak {p} bytes since start)"));
        } else {
            detail.push_str(&format!("; WAL {w} bytes"));
        }
    }
    let mut status = LIVE;
    if !file_backed {
        detail.push_str("; in-memory database");
    } else if !facts.journal_mode.eq_ignore_ascii_case("wal") {
        status = DEGRADED;
        detail.push_str("; expected WAL mode");
    } else if let Some(unckpt) = uncheckpointed_bytes {
        if unckpt > WAL_WARN_BYTES {
            status = DEGRADED;
            detail.push_str("; WAL checkpoints are lagging");
        } else if log_bytes.unwrap_or(0) > WAL_WARN_BYTES {
            status = DEGRADED;
            detail.push_str("; WAL exceeds threshold (the log has not restarted yet)");
        } else if wal.unwrap_or(0) > WAL_WARN_BYTES {
            detail.push_str("; WAL file size reflects a past peak (checkpoints are current)");
        }
    } else if wal.unwrap_or(0) > WAL_WARN_BYTES {
        status = DEGRADED;
        detail.push_str("; WAL is large (size alone may be a past peak; passive checkpoint skipped)");
    }
    if let Some(q) = &facts.quick_check {
        if q != "ok" {
            status = MISCONFIGURED;
        }
        detail.push_str(&format!("; quick_check={q}"));
    }
    // Informational: such a receipt never replays to anyone, it is kept
    // rather than dropped (`docs/organization.md`, idempotency keys).
    if let Some(n) = facts.idempotency_unplaced.filter(|n| *n > 0) {
        detail.push_str(&format!(
            "; {n} idempotency key(s) kept in the default organization under an organization prefix no \
             organization holds"
        ));
    }
    // Informational: the harness config upgrade expired these approvals in
    // a schema part, which cannot append to the ledger.
    if let Some(n) = facts.harness_approvals_expired_at_upgrade.filter(|n| *n > 0) {
        detail.push_str(&format!(
            "; {n} harness config approval(s) expired by the organization upgrade (payload without org_id; \
             no ledger event)"
        ));
    }
    if let Some(ref summary) = facts.depends_on_migration
        && let Some(skipped) = summary.get("skipped_total").and_then(Value::as_u64).filter(|n| *n > 0)
    {
        let copied = summary.get("copied").and_then(Value::as_u64).unwrap_or(0);
        detail.push_str(&format!(
            "; tasks.v3.depends_on_graph migrated {copied} dependency edge(s) and skipped {skipped} row(s) \
             (kept in task_dependencies)"
        ));
    }
    if let Some(ref summary) = facts.depends_on_all_orgs_migration
        && let Some(skipped) = summary.get("skipped_total").and_then(Value::as_u64).filter(|n| *n > 0)
    {
        let copied = summary.get("copied").and_then(Value::as_u64).unwrap_or(0);
        detail.push_str(&format!(
            "; tasks.v4.depends_on_graph_all_orgs migrated {copied} dependency edge(s) and skipped {skipped} \
             row(s) (kept in task_dependencies)"
        ));
    }
    // Informational: a skipped legacy goal link stays in `task_goal_links`,
    // where no one is served it (its task or goal is not the default
    // organization's) or the task's live edge hides it.
    if let Some(ref summary) = facts.serves_goal_migration
        && let Some(skipped) = summary.get("skipped_total").and_then(Value::as_u64).filter(|n| *n > 0)
    {
        let copied = summary.get("copied").and_then(Value::as_u64).unwrap_or(0);
        detail.push_str(&format!(
            "; goals.v3.serves_goal_graph copied {copied} task goal link(s) onto serves_goal edges and skipped \
             {skipped} (kept in task_goal_links, not served: task or goal outside the default organization, or \
             hidden behind the task's live edge)"
        ));
    }
    if let Some(ref summary) = facts.serves_goal_all_orgs_migration
        && let Some(skipped) = summary.get("skipped_total").and_then(Value::as_u64).filter(|n| *n > 0)
    {
        let copied = summary.get("copied").and_then(Value::as_u64).unwrap_or(0);
        detail.push_str(&format!(
            "; goals.v4.serves_goal_graph_all_orgs copied {copied} task goal link(s) onto serves_goal edges \
             and skipped {skipped} (kept in task_goal_links, not served)"
        ));
    }
    // Informational: the identity backfill ran in a schema part, which cannot
    // append to the ledger. Each counter on its own, never summed: a
    // reference whose label nothing in its organization holds, one left
    // unbound because its label's holder may not be the principal it meant
    // (forget and reuse), and forget-and-reuse agents no forget event
    // explains (dangling, I4 budget).
    if let Some(counters) = facts.identity_backfill.as_ref().filter(|c| !c.is_empty()) {
        let listed: Vec<String> =
            counters.iter().map(|u| format!("{}.{} {}={}", u.table, u.column, u.class, u.count)).collect();
        detail.push_str(&format!(
            "; identity.v1.backfill left reference ids unresolved (identity_backfill_unresolved): {}",
            listed.join(", ")
        ));
    }
    let stats = json!({
        "file_bytes": main,
        "wal_bytes": wal,
        "wal_peak_bytes": effective_peak,
        "wal_frames": wal_probe.map(|p| p.log_frames),
        "wal_checkpointed_frames": wal_probe.map(|p| p.checkpointed_frames),
        "wal_uncheckpointed_frames": uncheckpointed_frames,
        "page_count": facts.page_count,
        "page_size": facts.page_size,
        "freelist_count": facts.freelist,
        "journal_mode": facts.journal_mode,
        "quick_check": facts.quick_check,
        "idempotency_keys_unplaced": facts.idempotency_unplaced,
        "harness_config_approvals_expired_at_upgrade": facts.harness_approvals_expired_at_upgrade,
        "depends_on_migration": facts.depends_on_migration,
        "depends_on_all_orgs_migration": facts.depends_on_all_orgs_migration,
        "serves_goal_migration": facts.serves_goal_migration,
        "serves_goal_all_orgs_migration": facts.serves_goal_all_orgs_migration,
        "identity_backfill_unresolved": facts.identity_backfill,
    });
    (finding("database", status, detail, "UA_DB_PATH"), stats)
}

fn schema_check(schema_compat: &Result<ua_store::backup::SchemaCompatibility, String>) -> Value {
    let gate = "schema_parts";
    let compat = match schema_compat {
        Ok(c) => c,
        Err(e) => return finding("schema", DEGRADED, format!("schema check failed: {e}"), gate),
    };
    // Retired parts a newer database never had are not expected of it.
    let expected = crate::schema_parts().len() - compat.retired.len();
    if compat.has_tampering_or_unowned_objects() {
        let mut issues = Vec::new();
        if let Some(ref err) = compat.reference_error {
            issues.push(format!("reference schema error: {err}"));
        }
        if !compat.drifted.is_empty() {
            issues.push(format!("applied parts differ from this build: {}", compat.drifted.join(", ")));
        }
        if !compat.missing_objects.is_empty() {
            issues.push(format!("missing objects: {}", compat.missing_objects.join(", ")));
        }
        if !compat.modified_objects.is_empty() {
            issues.push(format!("modified DDL: {}", compat.modified_objects.join(", ")));
        }
        if !compat.conflicting_objects.is_empty() {
            issues.push(format!("conflicting objects: {}", compat.conflicting_objects.join(", ")));
        }
        if !compat.unexpected_indexes_on_known_tables.is_empty() {
            issues.push(format!(
                "unexpected indexes on known tables: {}",
                compat.unexpected_indexes_on_known_tables.join(", ")
            ));
        }
        if !compat.reserved_name_objects.is_empty() {
            issues.push(format!("reserved sqlite_ names: {}", compat.reserved_name_objects.join(", ")));
        }
        if !compat.unexpected_foreign_keys_to_known_tables.is_empty() {
            issues.push(format!(
                "foreign keys into known tables: {}",
                compat.unexpected_foreign_keys_to_known_tables.join(", ")
            ));
        }
        if !compat.unexpected_tables.is_empty() {
            issues.push(format!("unexpected tables/views: {}", compat.unexpected_tables.join(", ")));
        }
        if !compat.unexpected_indexes.is_empty() {
            issues.push(format!("unexpected indexes: {}", compat.unexpected_indexes.join(", ")));
        }
        if !compat.unexpected_triggers.is_empty() {
            issues.push(format!("unexpected triggers: {}", compat.unexpected_triggers.join(", ")));
        }
        finding("schema", DEGRADED, issues.join("; "), gate)
    } else if !compat.missing.is_empty() {
        finding(
            "schema",
            MISCONFIGURED,
            format!("schema parts not applied: {}", compat.missing.join(", ")),
            gate,
        )
    } else if !compat.extra.is_empty() {
        // Only reachable with the override: a fenced open refuses this database.
        finding(
            "schema",
            DEGRADED,
            format!(
                "all {expected} schema parts applied, and {} part(s) from a newer build ({}) that this build ignores; \
                 it opened the database only because --allow-newer-schema or UA_ALLOW_NEWER_SCHEMA is set",
                compat.extra.len(),
                compat.extra.join(", ")
            ),
            gate,
        )
    } else {
        finding("schema", LIVE, format!("all {expected} schema parts applied"), gate)
    }
}

fn notify_check(cfg: &Config, facts: &DbFacts) -> Value {
    let gate = "UA_NOTIFY_WEBHOOK_URL, UA_NOTIFY_WEBHOOK_SECRET";
    let Some(raw) = cfg.notify_webhook_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return finding(
            "notify_webhook",
            DORMANT,
            "no webhook URL is configured; notifications stay in the outbox",
            gate,
        );
    };
    // Webhook URLs often embed a credential in their path: report only scheme and host.
    let Ok(url) = reqwest::Url::parse(raw) else {
        return finding("notify_webhook", MISCONFIGURED, "the webhook URL does not parse", gate);
    };
    let host = url.host_str().unwrap_or("").to_string();
    let loopback = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    let secret = cfg.notify_webhook_secret.is_some();
    let base = format!("{}://{host}; secret header configured: {secret}", url.scheme());
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        "http" => {
            return finding("notify_webhook", DEGRADED, format!("{base}; plain http to a remote host"), gate);
        }
        _ => return finding("notify_webhook", MISCONFIGURED, "the webhook URL must be http or https", gate),
    }
    match &facts.last_delivery {
        Some((status, _)) if status == "failed" => {
            finding("notify_webhook", DEGRADED, format!("{base}; the last delivery failed"), gate)
        }
        _ => finding("notify_webhook", LIVE, base, gate),
    }
}

/// `approval_notify`: whether parking an approval would actually reach a chat.
/// Off is DORMANT; on without a public URL or without a webhook cannot deliver
/// the notify-only notice. No value of any secret is reported.
fn approval_notify_check(cfg: &Config) -> Value {
    let gate = "approval_notify, public_url, UA_NOTIFY_WEBHOOK_URL";
    if !cfg.approval_notify {
        return finding(
            "approval_notify",
            DORMANT,
            "approval_notify is off; parking an approval sends nothing",
            gate,
        );
    }
    let set = |v: &Option<String>| v.as_deref().map(str::trim).is_some_and(|s| !s.is_empty());
    if !set(&cfg.public_url) {
        return finding(
            "approval_notify",
            MISCONFIGURED,
            "approval_notify is on but public_url is unset, so a notice has no link to send",
            gate,
        );
    }
    if !set(&cfg.notify_webhook_url) {
        return finding(
            "approval_notify",
            MISCONFIGURED,
            "approval_notify is on but no notification webhook is configured",
            gate,
        );
    }
    finding(
        "approval_notify",
        LIVE,
        "approval_notify is on; a parked approval sends its tool name and a link to its page",
        gate,
    )
}

/// Organizations the GitHub credential line names at most.
const GITHUB_ORGS_SHOWN: usize = 50;

/// Each organization's GitHub credentials: `configured`, `off` or
/// `unusable` and where from, never a value. Only a hub operator (a
/// verified human of the default organization) sees each organization by
/// name; any other caller sees counts only, over every organization for a
/// default-organization caller and over its own for any other. The
/// automation runs per organization, so the line also counts, over the same
/// organizations, repositories whose last poll failed (no values, no
/// names): only those still bound, in an organization whose token is still
/// usable. It also counts, over the same organizations, webhook routes
/// refused because another route shares their secret (`shared`, from
/// [`crate::Hub::shared_webhook_routes_for_report`]; `None` when that check
/// failed and every route is refused). LIVE when one is configured,
/// DEGRADED when a stored one is unusable, a poll is failing or a webhook
/// route is refused, DORMANT when all are off.
fn github_credentials_check(
    c: &Connection,
    cfg: &Config,
    caller: &ua_core::Caller,
    shared: Option<&crate::families::github::credentials::SharedWebhookRoutes>,
) -> UaResult<Value> {
    use crate::families::github::credentials::{self, CredentialKind, CredentialSource, CredentialState};
    let gate = "github_token_env, github_webhook_secret_env (default organization); github_credential_set \
                (another organization)";
    let caller_org = caller.org_id.as_str();
    let orgs: Vec<String> = if caller_org == ua_core::DEFAULT_ORG {
        let mut stmt = c.prepare("SELECT id FROM orgs ORDER BY id = ?1 DESC, id")?;
        stmt.query_map([ua_core::DEFAULT_ORG], |r| r.get(0))?.collect::<Result<_, _>>()?
    } else {
        vec![caller_org.to_string()]
    };
    let full_view =
        caller_org == ua_core::DEFAULT_ORG && crate::families::managed_secrets::is_secret_admin(cfg, caller);
    let (mut lines, mut configured, mut unusable) = (Vec::new(), false, false);
    // Per kind: configured, unusable, off.
    let mut counts = [[0usize; 3]; 2];
    for (i, org) in orgs.iter().enumerate() {
        let mut parts = Vec::new();
        for (k, kind) in CredentialKind::ALL.into_iter().enumerate() {
            let s = credentials::credential_status(c, cfg, org, kind)?;
            configured |= s.state == CredentialState::Configured;
            unusable |= s.state == CredentialState::Unusable;
            let slot = match s.state {
                CredentialState::Configured => 0,
                CredentialState::Unusable => 1,
                CredentialState::Off => 2,
            };
            counts[k][slot] += 1;
            if !full_view || i >= GITHUB_ORGS_SHOWN {
                continue;
            }
            let state = match (s.state, s.source) {
                (CredentialState::Configured, Some(CredentialSource::HubConfig)) => "configured (hub config)",
                (CredentialState::Configured, _) => "configured (managed secret)",
                (CredentialState::Unusable, _) => {
                    "unusable (its key is not configured or its form is refused)"
                }
                (CredentialState::Off, _) => "off",
            };
            parts.push(format!("{} {state}", kind.as_str()));
        }
        if full_view && i < GITHUB_ORGS_SHOWN {
            lines.push(format!("{org}: {}", parts.join(", ")));
        }
    }
    if full_view && orgs.len() > GITHUB_ORGS_SHOWN {
        lines.push(format!("and {} more organization(s)", orgs.len() - GITHUB_ORGS_SHOWN));
    }
    if !full_view {
        let per_kind = CredentialKind::ALL.into_iter().zip(counts).map(|(kind, [ok, bad, off])| {
            format!("{} {ok} configured, {bad} unusable, {off} off", kind.as_str())
        });
        lines.push(format!("{} organization(s): {}", orgs.len(), per_kind.collect::<Vec<_>>().join(", ")));
    }
    // Only repositories the poller still polls: bound now, in an
    // organization whose token is still usable. A row left by a repository
    // since unbound, or by a token since cleared, is history, not a failure.
    let mut failing = 0i64;
    for org in &orgs {
        if credentials::credential_status(c, cfg, org, CredentialKind::Token)?.state
            != CredentialState::Configured
        {
            continue;
        }
        failing += c.query_row(
            "SELECT count(*) FROM github_poll_repos p WHERE p.org_id = ?1 AND p.last_error IS NOT NULL \
             AND EXISTS (SELECT 1 FROM project_repo_bindings b WHERE b.org_id = p.org_id AND lower(b.repo) = p.repo)",
            [org],
            |r| r.get::<_, i64>(0),
        )?;
    }
    // Counted over the organizations this caller sees; never which value.
    let refused = match shared {
        Some(shared) => format!(
            "{} webhook route(s) refused because another route shares their secret",
            orgs.iter().filter(|o| shared.contains(o.as_str())).count()
        ),
        None => "every webhook route refused because the webhook secret sharing check failed".to_string(),
    };
    let detail = format!(
        "{}; automation runs per organization under its own credentials; {failing} bound repositor{} whose \
         last poll failed; {refused}",
        lines.join("; "),
        if failing == 1 { "y" } else { "ies" }
    );
    let status = if unusable || failing > 0 || !refused.starts_with("0 ") {
        DEGRADED
    } else if configured {
        LIVE
    } else {
        DORMANT
    };
    Ok(finding("github_credentials", status, detail, gate))
}

const SLACK_GATE: &str = "slack_enabled, UA_SLACK_SIGNING_SECRET, slack_socket_mode, UA_SLACK_APP_TOKEN, slack_identities, \
     cargo feature slack-socket";

/// Slack: the HTTP routes (mounted or why not) and the Socket Mode
/// transport (off, not compiled, connecting, connected, auth failed). The
/// signing secret and the app token are only checked for presence.
fn slack_check(cfg: &Config) -> Value {
    use crate::families::slack;
    let gate = SLACK_GATE;
    if !cfg.slack_enabled && !cfg.slack_socket_mode {
        return finding(
            "slack",
            DORMANT,
            "Slack is off (slack_enabled and slack_socket_mode are false)",
            gate,
        );
    }
    if cfg.check_slack_identities().is_err() {
        return finding("slack", MISCONFIGURED, "slack_identities is invalid; Slack is not served", gate);
    }
    let http = match (cfg.slack_enabled, cfg.slack_signing_secret().is_some()) {
        (false, _) => "HTTP routes off",
        (true, true) => "HTTP routes mounted",
        (true, false) => "HTTP routes not mounted (UA_SLACK_SIGNING_SECRET unset)",
    };
    let socket = match (cfg.slack_socket_mode, slack::socket_status(cfg)) {
        (false, _) => "Socket Mode off".to_string(),
        (true, Err(why)) => why.to_string(),
        (true, Ok(_)) => match slack::socket_state() {
            Some(s) => match slack::socket_busy_count() {
                0 => format!("Socket Mode {}", s.as_str()),
                n => format!("Socket Mode {} ({n} envelope(s) turned away busy since start)", s.as_str()),
            },
            None => "Socket Mode configured (its state is known only inside ua serve)".to_string(),
        },
    };
    let mappings = cfg.slack_identities.len();
    let detail = format!("{http}; {socket}; {mappings} mapped Slack user(s)");
    let broken = (cfg.slack_enabled && cfg.slack_signing_secret().is_none())
        || (cfg.slack_socket_mode && slack::socket_status(cfg).is_err());
    let failed = matches!(slack::socket_state(), Some(slack::SocketState::AuthFailed));
    let status = if failed {
        DEGRADED
    } else if broken {
        MISCONFIGURED
    } else {
        LIVE
    };
    finding("slack", status, detail, gate)
}

fn mcp_servers_check(facts: &DbFacts) -> Value {
    let gate = "mcp_servers, profile_definitions";
    match &facts.mcp_servers {
        None => finding("mcp_servers", UNKNOWN, "MCP server read_profiles audit unavailable", gate),
        Some(Err(err)) => {
            finding("mcp_servers", UNKNOWN, format!("could not audit MCP server read_profiles: {err}"), gate)
        }
        Some(Ok(audit)) if audit.server_count == 0 => {
            finding("mcp_servers", DORMANT, "no downstream MCP servers configured", gate)
        }
        Some(Ok(audit)) if audit.unknown.is_empty() => finding(
            "mcp_servers",
            LIVE,
            format!("{} MCP server(s) checked; all read_profiles exist", audit.server_count),
            gate,
        ),
        Some(Ok(audit)) => finding(
            "mcp_servers",
            DEGRADED,
            format!(
                "MCP server read_profiles names unknown profile(s): {}",
                crate::families::mcp::format_unknown_read_profiles(&audit.unknown)
            ),
            gate,
        ),
    }
}

#[cfg(test)]
fn policy_check(cfg: &Config) -> Value {
    policy_check_with_drift(cfg, None)
}

fn policy_check_with_drift(
    cfg: &Config,
    drift: Option<&Result<crate::policy_binding::PolicyDriftStatus, String>>,
) -> Value {
    let gate = "UA_POLICY_FILE";
    match &cfg.policy_file {
        None => {
            if cfg.require_captured_policy {
                finding(
                    "policy_file",
                    MISCONFIGURED,
                    "require_captured_policy is enabled, but no policy file is configured",
                    gate,
                )
            } else {
                finding("policy_file", DORMANT, "no policy file is configured", gate)
            }
        }
        Some(p) => match crate::policy::load(p) {
            Err(err) => {
                let detail = if err.starts_with("policy file does not exist") {
                    "the configured policy file does not exist"
                } else if err.starts_with("cannot read the policy file") {
                    "the configured policy file cannot be read"
                } else {
                    "the configured policy file is invalid"
                };
                finding("policy_file", MISCONFIGURED, detail, gate)
            }
            Ok(policy) if policy.is_empty() => {
                finding("policy_file", MISCONFIGURED, "configured policy file has no rules (deny-all)", gate)
            }
            Ok(policy) => {
                let actions = crate::policy::unknown_action_keys(&policy);
                let mut problems = Vec::new();
                let mut notes = Vec::new();
                if !actions.is_empty() {
                    problems.push(format!("rules name no known tool action: {}", actions.join("; ")));
                }
                let mut drift_fail = false;
                if let Some(d) = drift {
                    match d {
                        Ok(crate::policy_binding::PolicyDriftStatus::UncapturedDrift {
                            digest,
                            latest_captured_revision,
                        }) => {
                            if cfg.require_captured_policy {
                                let latest = latest_captured_revision
                                    .map(|r| format!("revision {r}"))
                                    .unwrap_or_else(|| "none".into());
                                problems.push(format!(
                                    "uncaptured policy drift (live sha256={}..., latest captured: {latest}; \
                                     run config_revision_manage capture kind=policy)",
                                    &digest[..12]
                                ));
                                drift_fail = true;
                            } else if let Some(rev) = latest_captured_revision {
                                problems.push(format!(
                                    "uncaptured policy drift (live sha256={}..., latest captured: revision {rev}; \
                                     run config_revision_manage capture kind=policy)",
                                    &digest[..12]
                                ));
                            } else {
                                notes.push(format!(
                                    "policy has not been captured yet (live sha256={}...; \
                                     run config_revision_manage capture kind=policy)",
                                    &digest[..12]
                                ));
                            }
                        }
                        Err(e) => {
                            problems.push(format!("policy drift check failed: {e}"));
                            if cfg.require_captured_policy {
                                drift_fail = true;
                            }
                        }
                        Ok(_) => {}
                    }
                }
                if problems.is_empty() {
                    let detail = if notes.is_empty() {
                        "policy file present".to_string()
                    } else {
                        format!("policy file present; {}", notes.join("; "))
                    };
                    finding("policy_file", LIVE, detail, gate)
                } else {
                    let detail = format!("policy file present; {}", problems.join("; "));
                    finding("policy_file", if drift_fail { MISCONFIGURED } else { DEGRADED }, detail, gate)
                }
            }
        },
    }
}

/// `90s`, `12m`, `3h`, `2d`.
fn human_age(secs: i64) -> String {
    match secs.max(0) {
        s if s < 120 => format!("{s}s"),
        s if s < 7200 => format!("{}m", s / 60),
        s if s < 172_800 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

/// The reader organization's registered remote nodes: LIVE when every node
/// in service is live, DEGRADED naming the ones that are not, DORMANT when
/// none is registered. Retired nodes are not hosts; they are named once and
/// never change the status. Only a default-organization reader (`hub_reader`)
/// gets the `other_org_*` counts; another organization sees its own nodes
/// and nothing of anyone else's.
fn fleet_nodes_check(facts: &DbFacts, require_acceptance: bool, hub_reader: bool) -> Value {
    let gate = "node_register / node_heartbeat (POST /api/node/*)";
    let fleet = match &facts.fleet {
        Ok(f) => f,
        Err(e) => {
            return finding("fleet_nodes", UNKNOWN, format!("cannot read the node registry: {e}"), gate);
        }
    };
    let now = facts.fleet_at.as_second();
    let describe = |n: &nodes::FleetNode| match n.last_heartbeat.as_deref().and_then(parse_ts) {
        Some(beat) if beat.as_second() > now => {
            format!(
                "{} {} (heartbeat stamped {} in the future)",
                n.node,
                n.status,
                human_age(beat.as_second() - now)
            )
        }
        Some(beat) => {
            format!("{} {} (last heartbeat {} ago)", n.node, n.status, human_age(now - beat.as_second()))
        }
        None => format!("{} {} (no readable heartbeat)", n.node, n.status),
    };
    let live: Vec<&str> =
        fleet.active.iter().filter(|n| n.status == "live").map(|n| n.node.as_str()).collect();
    let down: Vec<String> = fleet.active.iter().filter(|n| n.status != "live").map(describe).collect();
    let mut parts = Vec::new();
    let status = if fleet.active.is_empty() {
        parts.push("no node registered".to_string());
        DORMANT
    } else if down.is_empty() {
        parts.push(format!("{} node(s) live: {}", live.len(), live.join(", ")));
        LIVE
    } else {
        parts.extend(down);
        if !live.is_empty() {
            parts.push(format!("live: {}", live.join(", ")));
        }
        DEGRADED
    };
    if !fleet.retired.is_empty() {
        parts.push(format!(
            "{} retired node row(s) excluded: {}",
            fleet.retired.len(),
            fleet.retired.join(", ")
        ));
    }
    let blocked = if require_acceptance && hub_reader { fleet.other_org_unaccepted } else { 0 };
    if blocked > 0 {
        parts.push(format!(
            "{blocked} other-organization node(s) in service take no real work: node_require_acceptance is on \
             and device acceptance runs only for the default organization's nodes"
        ));
    }
    let mut row = finding("fleet_nodes", status, parts.join("; "), gate);
    row["hosts"] = fleet
        .active
        .iter()
        .map(|n| json!({ "node": n.node, "state": n.status, "last_heartbeat": n.last_heartbeat }))
        .collect();
    if !fleet.retired.is_empty() {
        row["retired"] = json!(fleet.retired);
    }
    // A hub-wide view lists only the default organization's nodes; the
    // other organizations' are counts, never names or hosts.
    if hub_reader && fleet.other_org_active + fleet.other_org_retired > 0 {
        row["other_org_nodes"] =
            json!({ "active": fleet.other_org_active, "retired": fleet.other_org_retired });
    }
    // Device acceptance runs only for default nodes, so with acceptance
    // required another organization's node takes no real work.
    if blocked > 0 {
        row["other_org_nodes_not_accepted"] = json!(blocked);
    }
    // Another organization's command notices are mailed within it; one still
    // unsent (its delivery keeps failing) is counted here, never named.
    if hub_reader && fleet.other_org_unsent_notices > 0 {
        row["other_org_unsent_command_notices"] = json!(fleet.other_org_unsent_notices);
    }
    row
}

fn host_name() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

async fn system_doctor(ctx: ToolCtx, a: DoctorArgs) -> UaResult<Value> {
    let clock = std::time::Instant::now();
    // The hub's host, its shared database file, schema, ledger, webhook and
    // auth configuration are the default organization's: another
    // organization gets neutral lines for them (`docs/organization.md`,
    // hub resources) and none of those checks runs for it (no deep
    // `quick_check`, no schema comparison, at most one shared full ledger
    // verify per interval, see `hub_ledger_ok`). Its own counts (memory
    // notes, embeddings) and its own fleet stay in their checks.
    let hub_reader = ctx.caller.org_id == ua_core::DEFAULT_ORG;
    let deep = a.refresh && hub_reader;
    let org = ctx.caller.org_id.clone();
    let cfg_for_facts = ctx.hub.cfg().clone();
    let facts = ctx.hub.db().read_async(move |c| db_facts(c, &cfg_for_facts, &org, deep)).await?;
    let ledger_row = match &facts.chain {
        Some(chain) => {
            ctx.hub.record_ledger_verify(chain.ok);
            ledger_check(chain)
        }
        None => {
            let hub = ctx.hub.clone();
            neutral_ledger_check(ctx.hub.db().read_async(move |c| hub_ledger_ok(c, &hub)).await?)
        }
    };
    let github = {
        let (cfg, caller) = (ctx.hub.cfg().clone(), ctx.caller.clone());
        let shared = ctx.hub.shared_webhook_routes_for_report().await;
        ctx.hub.db().read_async(move |c| github_credentials_check(c, &cfg, &caller, shared.as_ref())).await?
    };
    let registry = {
        let org = ctx.caller.org_id.clone();
        ctx.hub.db().read_async(move |c| super::org::registry_health(c, &org)).await?
    };
    let registry_status = if registry.live { LIVE } else { MISCONFIGURED };
    let cfg = ctx.hub.cfg();
    let reg = crate::builtin_registry_shared();
    let path = ctx.hub.db().path();
    let (db_row, db_stats) = if hub_reader {
        let wal_probe = ctx.hub.db().wal_checkpoint_passive_try_async().await;
        let wal_peak = ctx.hub.db().wal_peak_bytes();
        database_check(&facts, path, wal_peak, wal_probe)
    } else {
        (hub_resource_check(&ctx.caller, "database", "UA_DB_PATH", || Value::Null), Value::Null)
    };
    let writer_row = hub_resource_check(&ctx.caller, "store_writer", "hub restart", || {
        writer_check(&ctx.hub.db().writer_health())
    });
    let mut checks = vec![
        hub_resource_check(&ctx.caller, "hub_auth", "UA_ENFORCE_AUTH, UA_AGENT_TOKENS", || {
            hub_auth_check(cfg, &facts)
        }),
        hub_resource_check(&ctx.caller, "http_bind", "UA_BIND, UA_ENFORCE_AUTH", || bind_check(cfg, &facts)),
        hub_resource_check(&ctx.caller, "approval_gating", "UA_APPROVAL_TOOLS, UA_HUMAN_IDENTITIES", || {
            approval_check(cfg, reg)
        }),
        hub_resource_check(&ctx.caller, "vault", "UA_VAULT_PATH, UA_VAULT_WRITE_DIRS", || vault_check(cfg)),
        hub_resource_check(&ctx.caller, "workspace_root", "UA_WORKSPACE, UA_AGENT_WORKSPACES", || {
            workspace_check(cfg)
        }),
        org_workspaces_for_caller(&ctx.caller, cfg),
        hub_resource_check(&ctx.caller, "search_provider", SEARCH_GATE, || search_check(cfg, reg)),
        build_features_check(),
        embeddings_check(cfg, &facts),
        code_links_check(&facts),
        kg_model_extractor_check(cfg, &facts),
        hub_resource_check(&ctx.caller, "telemetry", TELEMETRY_GATE, || telemetry_check(cfg)),
        ledger_row,
        hub_resource_check(&ctx.caller, "ledger_anchor", super::ledger_anchor::DOCTOR_GATE, || match &facts
            .ledger_anchor
        {
            Some(Ok(anchor_facts)) => super::ledger_anchor::doctor_check(cfg, anchor_facts),
            Some(Err(err)) => super::ledger_anchor::doctor_read_error(cfg, err),
            None => super::ledger_anchor::doctor_read_error(cfg, "ledger anchor facts unavailable"),
        }),
        db_row,
        writer_row,
        match &facts.schema_compat {
            Some(compat) => schema_check(compat),
            None => hub_resource_check(&ctx.caller, "schema", "schema_parts", || Value::Null),
        },
        hub_resource_check(
            &ctx.caller,
            "notify_webhook",
            "UA_NOTIFY_WEBHOOK_URL, UA_NOTIFY_WEBHOOK_SECRET",
            || notify_check(cfg, &facts),
        ),
        hub_resource_check(
            &ctx.caller,
            "approval_notify",
            "approval_notify, public_url, UA_NOTIFY_WEBHOOK_URL",
            || approval_notify_check(cfg),
        ),
        hub_resource_check(&ctx.caller, "slack", SLACK_GATE, || slack_check(cfg)),
        github,
        hub_resource_check(&ctx.caller, "policy_file", "UA_POLICY_FILE", || {
            policy_check_with_drift(cfg, facts.policy_drift.as_ref())
        }),
        hub_resource_check(&ctx.caller, "mcp_servers", "mcp_servers, profile_definitions", || {
            mcp_servers_check(&facts)
        }),
        fleet_nodes_check(&facts, cfg.node_require_acceptance, hub_reader),
        finding("org_registry", registry_status, registry.detail, "org registry"),
        finding("edition", LIVE, format!("edition {}", cfg.edition), "UA_EDITION"),
    ];
    checks.extend(harness_sandbox_checks(&ctx.caller));
    checks.extend(organization_limits_checks(&ctx.hub, &ctx.caller));
    let mut summary: BTreeMap<String, i64> = ["live", "dormant", "degraded", "misconfigured", "unknown"]
        .iter()
        .map(|k| (k.to_string(), 0))
        .collect();
    for c in &checks {
        if let Some(s) = c["status"].as_str() {
            *summary.entry(s.to_ascii_lowercase()).or_default() += 1;
        }
    }
    Ok(json!({
        "checks": checks,
        "summary": summary,
        "host": if hub_reader { host_name() } else { None },
        "as_of": ua_core::time::now(),
        "cached": false,
        "refreshing": false,
        "deep_checks": deep,
        "run_duration_s": round(clock.elapsed().as_secs_f64(), 3),
        "database": db_stats,
        "build": {
            "name": "ua-rust",
            "version": env!("CARGO_PKG_VERSION"),
            "features": crate::build_features(),
            "compiled_out_tools": crate::compiled_out_tools()
                .map(|(tool, feature)| json!({ "tool": tool, "feature": feature }))
                .collect::<Vec<_>>(),
            "tool_count": reg.len(),
        },
    }))
}

// ---------------------------------------------------------------------------
// mcp_health_telemetry

/// Version 1: tool names plus required and optional argument keys, 16 hex.
pub(crate) fn schema_fingerprint<'a>(tools: impl Iterator<Item = &'a crate::ToolDef>) -> String {
    let mut lines: Vec<String> = tools
        .map(|t| {
            let required: BTreeSet<String> = t.input_schema["required"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let all: BTreeSet<String> = t.input_schema["properties"]
                .as_object()
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            let optional: Vec<&String> = all.difference(&required).collect();
            let required: Vec<&String> = required.iter().collect();
            format!(
                "{}:{}|{}",
                t.name,
                required.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","),
                optional.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",")
            )
        })
        .collect();
    lines.sort();
    hex::encode(Sha256::digest(lines.join("\n").as_bytes()))[..16].to_string()
}

/// Version 2: names plus the full canonical input schemas, full SHA-256.
pub(crate) fn semantic_fingerprint<'a>(tools: impl Iterator<Item = &'a crate::ToolDef>) -> String {
    let mut entries: Vec<(String, String)> =
        tools.map(|t| (t.name.to_string(), ua_core::canonical::to_string(&t.input_schema))).collect();
    entries.sort();
    let mut h = Sha256::new();
    for (name, schema) in entries {
        h.update(name.as_bytes());
        h.update([0u8]);
        h.update(schema.as_bytes());
        h.update(*b"\n");
    }
    hex::encode(h.finalize())
}

fn call_counts(c: &Connection, reader: &EventReader, now: Timestamp) -> UaResult<Value> {
    // Every bucket is fed by the same scoped rows as perf_summary: the
    // reader's organization only, and a restricted reader counts only its
    // own calls — 24h totals, per-transport, and top-tools all come from
    // the governed `tool_call_error_rate` metric definition.
    let scope = format!("AND {CALL_SCOPE}");
    let day = format_ts(now.checked_sub(jiff::SignedDuration::from_secs(86_400)).unwrap_or(now));
    let metric_scope = reader.metric_scope();
    let (total, last_call): (i64, Option<String>) = c.query_row(
        &format!("SELECT COUNT(*), MAX(started_at) FROM tool_calls WHERE page = 0 {scope}"),
        params_from_iter(reader.call_bindings()),
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let last_24_res = execute_metric(
        c,
        &MetricQueryRequest {
            metric: "tool_call_error_rate".into(),
            since: Some(day.clone()),
            ..Default::default()
        },
        &metric_scope,
        now,
    )?;
    let last_24_row = last_24_res["rows"].as_array().and_then(|r| r.first());
    let calls = last_24_row.and_then(|r| r["denominator"].as_i64()).unwrap_or(0);
    let errors = last_24_row.and_then(|r| r["numerator"].as_i64()).unwrap_or(0);
    let error_rate = last_24_row.and_then(|r| r["value"].as_f64()).map_or(0.0, |v| round(v, 4));
    let scope_label =
        last_24_res["scope_mode"].as_str().unwrap_or(if reader.unrestricted() { "all" } else { "own_calls" });

    let mut by_transport = Map::new();
    {
        let tr_res = execute_metric(
            c,
            &MetricQueryRequest {
                metric: "tool_call_error_rate".into(),
                dimensions: vec!["transport".into()],
                since: Some(day.clone()),
                limit: Some(1000),
                ..Default::default()
            },
            &metric_scope,
            now,
        )?;
        if let Some(rows) = tr_res["rows"].as_array() {
            for row in rows {
                if let Some(t) = row["dimensions"]["transport"].as_str() {
                    let n = row["denominator"].as_i64().unwrap_or(0);
                    let e = row["numerator"].as_i64().unwrap_or(0);
                    by_transport.insert(t.to_string(), json!({ "calls": n, "errors": e }));
                }
            }
        }
    }
    let mut top_pairs: Vec<(String, i64, i64)> = Vec::new();
    {
        let tool_res = execute_metric(
            c,
            &MetricQueryRequest {
                metric: "tool_call_error_rate".into(),
                dimensions: vec!["tool".into()],
                since: Some(day),
                limit: Some(1000),
                ..Default::default()
            },
            &metric_scope,
            now,
        )?;
        if let Some(rows) = tool_res["rows"].as_array() {
            for row in rows {
                if let Some(t) = row["dimensions"]["tool"].as_str() {
                    let n = row["denominator"].as_i64().unwrap_or(0);
                    let e = row["numerator"].as_i64().unwrap_or(0);
                    top_pairs.push((t.to_string(), n, e));
                }
            }
        }
    }
    top_pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_pairs.truncate(20);
    let top: Vec<Value> =
        top_pairs.into_iter().map(|(t, n, e)| json!({ "tool": t, "calls": n, "errors": e })).collect();
    Ok(json!({
        "total_calls": total,
        "last_call_at": last_call,
        "scope": scope_label,
        "last_24h": { "calls": calls, "errors": errors, "error_rate": error_rate },
        "by_transport_24h": by_transport,
        "top_tools_24h": top,
    }))
}

async fn mcp_health_telemetry(ctx: ToolCtx, _a: NoArgs) -> UaResult<Value> {
    let reg = crate::builtin_registry_shared();
    let reader = EventReader::new(ctx.hub.cfg(), &ctx.caller);
    let now = ctx.hub.cfg().clock.timestamp();
    let calls = ctx.hub.db().read_async(move |c| call_counts(c, &reader, now)).await?;
    let visible = reg.visible_to(&ctx.hub, &ctx.caller);
    let callable_count = visible.len();
    let schema = schema_fingerprint(visible.iter().copied());
    let semantic = semantic_fingerprint(visible.iter().copied());
    let calls_24 = calls["last_24h"]["calls"].as_i64().unwrap_or(0);
    let rate_24 = calls["last_24h"]["error_rate"].as_f64().unwrap_or(0.0);
    let status =
        if calls_24 >= TOOL_ERROR_MIN_CALLS && rate_24 >= TOOL_ERROR_RATE { "degraded" } else { "healthy" };
    Ok(json!({
        "status": status,
        "server": { "name": "ua-rust", "version": env!("CARGO_PKG_VERSION") },
        "profile": ctx.caller.profile.as_str(),
        "profile_enforced": ctx.caller.enforce_profile,
        "transport": ctx.caller.transport,
        "tool_count": reg.len(),
        "callable_tool_count": callable_count,
        "schema_fingerprint": schema,
        "manifest_schema_fingerprint": schema,
        "registry_schema_fingerprint": schema_fingerprint(reg.all()),
        "semantic_schema_fingerprint_version": 2,
        "semantic_schema_fingerprint": semantic,
        "manifest_semantic_schema_fingerprint": semantic,
        "registry_semantic_schema_fingerprint": semantic_fingerprint(reg.all()),
        "calls": calls,
        "checked_at": Timestamp::now().to_string(),
    }))
}

// ---------------------------------------------------------------------------
// Registration.

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "observability_manage",
            "Agent visibility, metrics, anomalies and performance in one tool. action: activity (ledger activity, \
             newest first), metrics (cluster snapshot), anomalies (deterministic health rules), performance \
             (p50/p95 latency and error rates per tool and caller from tool_calls; a restricted reader's \
             buckets count only its own calls), agents (agent_list), \
             context (agent_context), delegation_stats (params agent, window_days, since: per-agent delegation \
             counts sent and received, states, completion rate, and completion and first-claim latencies in \
             seconds, plus per-pair state counts). `params` holds the action's arguments. Read-only. The Python \
             hub's heartbeat, run, cost, budget, allowance, scorecard and eval actions are not ported: each \
             answers action_not_ported naming what to use instead (agent_heartbeat, run_list, \
             autonomous_cycle_manage).",
            manage,
        )
        .family("observability")
        .read_only(),
    );
    r.add(
        tool(
            "agent_activity",
            "Ledger activity newest first, filtered by agent label, since (ISO-8601) and kind (the channel noun: \
             task, memory, plan...). limit defaults to 200, max 1000. Returns {events: [{id, agent, ts, kind, \
             ref_id, summary}], truncated}.",
            |ctx: ToolCtx, a: ActivityArgs| async move {
                let reader = EventReader::new(ctx.hub.cfg(), &ctx.caller);
                read(&ctx, move |c| agent_activity(c, &reader, a)).await
            },
        )
        .family("observability")
        .pre_gate(super::events::org_filter_pre_gate)
        .read_only(),
    );
    r.add(
        tool(
            "metrics_snapshot",
            "Cluster snapshot: per-agent ledger event counts by kind for the last 7 days, tasks by status, \
             done-task cycle time in days, tool-call totals (own calls only for a restricted reader) \
             and the database size.",
            |ctx: ToolCtx, _a: NoArgs| async move { metrics(&ctx).await },
        )
        .family("observability")
        .read_only(),
    );
    r.add(
        tool(
            "perf_summary",
            "Latency and error rates from tool_calls over the last since_hours (default 24): per tool (calls, \
             errors, error_rate, avg/min/max/p50/p95 latency in ms, outcome codes), per caller, and in total. \
             scope is all for a mail-unrestricted reader and own_calls otherwise.",
            |ctx: ToolCtx, a: PerfArgs| async move {
                let reader = EventReader::new(ctx.hub.cfg(), &ctx.caller);
                let now = ctx.hub.cfg().clock.timestamp();
                read(&ctx, move |c| perf_summary(c, &reader, a, now)).await
            },
        )
        .family("observability")
        .read_only(),
    );
    r.add(
        tool(
            "check_anomalies",
            "Run the deterministic anomaly rules (no LLM): stale_doing_task, review_wait, \
             task_reassignment_thrash, agent_never_completes, approval_queue_age, unverified_done, \
             tool_error_rate (counting only the caller's own calls unless it may read every mailbox), \
             ledger_chain, host_low_memory. Returns {anomalies: [{rule, subject, detail, \
             severity}]}; empty when healthy.",
            |ctx: ToolCtx, _a: NoArgs| async move {
                let reader = EventReader::new(ctx.hub.cfg(), &ctx.caller);
                let org = ctx.caller.org_id.clone();
                let hub = ctx.hub.clone();
                let now = ctx.hub.cfg().clock.timestamp();
                read(&ctx, move |c| check_anomalies(c, &org, &reader, &hub, now)).await
            },
        )
        .family("observability")
        .read_only(),
    );
    r.add(
        tool(
            "system_doctor",
            "Read-only LIVE/DORMANT/DEGRADED/MISCONFIGURED/UNKNOWN report over every config-gated capability of \
             this build: hub auth and token sources, HTTP bind, approval gating, vault, workspace root, search \
             provider, optional Cargo features left out of this build (build_features; build.features lists \
             code_intel, readability, mcp_gateway, mcp_server, slack_socket and embeddings, build.compiled_out_tools \
             the tools a disabled feature removes), semantic search (embeddings feature), ledger chain, database \
             size and WAL, schema parts, notification webhook, Slack ingress (HTTP routes and Socket Mode state) \
             and policy file, and the org registry. Each finding names the setting that gates it. Never returns \
             secret values. refresh=true adds SQLite quick_check.",
            system_doctor,
        )
        .family("observability")
        .read_only(),
    );
    r.add(
        tool(
            "mcp_health_telemetry",
            "Tool-surface health: schema_fingerprint (16 hex over the callable tools' names and argument keys; \
             re-list tools when it changes), registry and semantic (full input-schema) fingerprints, tool counts, \
             and tool-call counts and error rates from tool_calls (own calls only for a restricted \
             reader). No secrets.",
            mcp_health_telemetry,
        )
        .family("observability")
        .read_only(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hub's RAM is the default organization's: another organization
    /// never gets the `host_low_memory` anomaly or its kB figures, however
    /// low memory is.
    #[test]
    fn host_low_memory_is_the_default_organizations_only() {
        let low = Some((1.5, 12_345, 987_654));
        let row = host_low_memory(ua_core::DEFAULT_ORG, low).expect("the default organization gets it");
        assert!(row["detail"].as_str().unwrap().contains("12345 of 987654 kB"), "{row}");
        assert_eq!(host_low_memory("org-b", low), None);
        assert_eq!(host_low_memory(ua_core::DEFAULT_ORG, Some((50.0, 500, 1000))), None);
        assert_eq!(host_low_memory(ua_core::DEFAULT_ORG, None), None);
    }

    /// A missing or unreadable `orgs` table must not be hidden by `.ok().flatten()`
    /// when `enforce_auth = false`: both `hub_auth` and `http_bind` report
    /// `MISCONFIGURED`.
    #[test]
    fn failed_org_count_read_reports_misconfigured_when_auth_off() {
        let mut cfg = Config::for_home(std::env::temp_dir());
        cfg.enforce_auth = false;
        cfg.bind = "127.0.0.1:8788".parse().unwrap();
        let hub = crate::Hub::in_memory(cfg.clone()).unwrap();

        // Missing `orgs` table -> Err in DbFacts -> MISCONFIGURED.
        hub.db()
            .write(|tx| {
                tx.execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE orgs;")?;
                Ok(())
            })
            .unwrap();
        let missing_facts = hub.db().read(|c| db_facts(c, hub.cfg(), ua_core::DEFAULT_ORG, false)).unwrap();
        assert!(matches!(missing_facts.org_counts, Some(Err(_))));
        assert_eq!(hub_auth_check(&cfg, &missing_facts)["status"], MISCONFIGURED);
        assert_eq!(bind_check(&cfg, &missing_facts)["status"], MISCONFIGURED);

        // Unreadable `orgs` table (query error) -> Err in DbFacts -> MISCONFIGURED.
        hub.db()
            .write(|tx| {
                tx.execute_batch("CREATE TABLE orgs (broken INTEGER);")?;
                Ok(())
            })
            .unwrap();
        let unreadable_facts =
            hub.db().read(|c| db_facts(c, hub.cfg(), ua_core::DEFAULT_ORG, false)).unwrap();
        assert!(matches!(unreadable_facts.org_counts, Some(Err(_))));
        assert_eq!(hub_auth_check(&cfg, &unreadable_facts)["status"], MISCONFIGURED);
        assert_eq!(bind_check(&cfg, &unreadable_facts)["status"], MISCONFIGURED);
    }

    #[test]
    fn policy_check_reports_three_state_ruling_without_leaking_paths() {
        let dir = tempfile::tempdir().unwrap();
        let dir_str = dir.path().to_string_lossy().to_string();

        // 1. Unset -> DORMANT.
        let mut cfg = Config::for_home(dir.path());
        cfg.policy_file = None;
        let row = policy_check(&cfg);
        assert_eq!(row["status"], DORMANT, "{row}");

        // 2. Missing -> MISCONFIGURED (and no host path leaked).
        let missing = dir.path().join("missing.yaml");
        cfg.policy_file = Some(missing);
        let row = policy_check(&cfg);
        assert_eq!(row["status"], MISCONFIGURED, "{row}");
        assert!(!row.to_string().contains(&dir_str), "leaked host path: {row}");

        // 3. Unreadable (directory path) -> MISCONFIGURED (and no host path leaked).
        let as_dir = dir.path().join("policy-dir");
        std::fs::create_dir(&as_dir).unwrap();
        cfg.policy_file = Some(as_dir);
        let row = policy_check(&cfg);
        assert_eq!(row["status"], MISCONFIGURED, "{row}");
        assert!(!row.to_string().contains(&dir_str), "leaked host path: {row}");

        // 4. Invalid YAML -> MISCONFIGURED (previously swallowed as LIVE!).
        let invalid = dir.path().join("invalid.yaml");
        std::fs::write(&invalid, "rules: [broken\n").unwrap();
        cfg.policy_file = Some(invalid);
        let row = policy_check(&cfg);
        assert_eq!(row["status"], MISCONFIGURED, "{row}");
        assert!(!row.to_string().contains(&dir_str), "leaked host path: {row}");

        // 5. Empty policy variants -> MISCONFIGURED.
        for (i, empty) in
            ["", "   \n", "# comment\n", "{}\n", "version: 1\n", "rules: []\n"].iter().enumerate()
        {
            let p = dir.path().join(format!("empty-{i}.yaml"));
            std::fs::write(&p, empty).unwrap();
            cfg.policy_file = Some(p);
            let row = policy_check(&cfg);
            assert_eq!(row["status"], MISCONFIGURED, "{empty:?}: {row}");
            assert!(row["detail"].as_str().unwrap().contains("no rules"), "{row}");
            assert!(!row.to_string().contains(&dir_str), "leaked host path: {row}");
        }

        // 6. Unknown action key -> DEGRADED.
        let degraded = dir.path().join("degraded.yaml");
        std::fs::write(
            &degraded,
            "rules:\n  - {name: typo, type: tool, tool: \"plan_manage:nonexistent_action\", action: deny}\n",
        )
        .unwrap();
        cfg.policy_file = Some(degraded);
        let row = policy_check(&cfg);
        assert_eq!(row["status"], DEGRADED, "{row}");

        // 7. Valid non-empty policy -> LIVE.
        let valid = dir.path().join("valid.yaml");
        std::fs::write(&valid, "rules:\n  - {name: allow_all, type: tool, tool: \"*\", action: allow}\n")
            .unwrap();
        cfg.policy_file = Some(valid);
        let row = policy_check(&cfg);
        assert_eq!(row["status"], LIVE, "{row}");

        // 8. Explicit enabled: false -> LIVE.
        let disabled = dir.path().join("disabled.yaml");
        std::fs::write(&disabled, "enabled: false\nrules: []\n").unwrap();
        cfg.policy_file = Some(disabled);
        let row = policy_check(&cfg);
        assert_eq!(row["status"], LIVE, "{row}");
    }

    #[test]
    fn the_writer_row_says_when_writes_panicked_and_when_they_are_refused() {
        let health = |recovered_panics, unusable: Option<&str>| ua_store::WriterHealth {
            recovered_panics,
            unusable: unusable.map(str::to_string),
        };
        let row = writer_check(&health(0, None));
        assert_eq!((row["capability"].as_str(), row["status"].as_str()), (Some("store_writer"), Some(LIVE)));
        let row = writer_check(&health(2, None));
        assert_eq!(row["status"], LIVE);
        let detail = row["detail"].as_str().unwrap();
        assert!(detail.starts_with("2 panic(s) under the database writer"), "{detail}");
        assert!(detail.contains(ua_store::db::WRITER_RECOVERED_MARKER), "{detail}");
        // Refusing wins over having recovered before.
        let row = writer_check(&health(2, Some("its open transaction did not roll back")));
        assert_eq!(row["status"], DEGRADED);
        let detail = row["detail"].as_str().unwrap();
        assert!(detail.contains("every write is refused until the hub restarts"), "{detail}");
        assert!(detail.contains("did not roll back"), "{detail}");
    }

    #[test]
    fn database_check_distinguishes_wal_peak_from_lagging_checkpoints() {
        let home = tempfile::tempdir().unwrap();
        let hub = crate::Hub::in_memory(Config::for_home(home.path())).unwrap();
        let mut facts = hub.db().read(|c| db_facts(c, hub.cfg(), ua_core::DEFAULT_ORG, false)).unwrap();
        facts.journal_mode = "wal".into();
        facts.page_size = 4096;

        // 1. Large WAL file size (> 64 MiB), small log_frames and 0 uncheckpointed -> LIVE (past peak).
        let peak_wal = Some(73_735_672u64);
        let probe_current =
            Some(ua_store::db::WalCheckpointInfo { busy: false, log_frames: 120, checkpointed_frames: 120 });
        let (row, stats) =
            database_check_with_sizes(&facts, true, Some(640_000_000), peak_wal, peak_wal, probe_current);
        assert_eq!(row["status"], LIVE, "{row}");
        assert!(row["detail"].as_str().unwrap().contains("past peak"), "{row}");
        assert!(row["detail"].as_str().unwrap().contains("peak 73735672 bytes since start"), "{row}");
        assert_eq!(stats["wal_uncheckpointed_frames"], 0, "{stats}");
        assert_eq!(stats["wal_peak_bytes"], 73_735_672, "{stats}");

        // 2. Large log_frames (> 64 MiB) even when passive checkpoints kept uncheckpointed_frames low -> DEGRADED.
        let probe_unrestarted = Some(ua_store::db::WalCheckpointInfo {
            busy: false,
            log_frames: 18_000,
            checkpointed_frames: 17_980,
        });
        let (row, stats) = database_check_with_sizes(
            &facts,
            true,
            Some(640_000_000),
            Some(75_000_000),
            Some(80_000_000),
            probe_unrestarted,
        );
        assert_eq!(row["status"], DEGRADED, "{row}");
        assert!(row["detail"].as_str().unwrap().contains("the log has not restarted yet"), "{row}");
        assert_eq!(stats["wal_uncheckpointed_frames"], 20, "{stats}");
        assert_eq!(stats["wal_peak_bytes"], 80_000_000, "{stats}");

        // 3. Uncheckpointed frames exceed 64 MiB (17,000 * 4096 = 69.6 MiB) -> DEGRADED.
        let probe_lagging = Some(ua_store::db::WalCheckpointInfo {
            busy: true,
            log_frames: 18_000,
            checkpointed_frames: 1_000,
        });
        let (row, stats) = database_check_with_sizes(
            &facts,
            true,
            Some(640_000_000),
            Some(80_000_000),
            Some(80_000_000),
            probe_lagging,
        );
        assert_eq!(row["status"], DEGRADED, "{row}");
        assert!(row["detail"].as_str().unwrap().contains("checkpoints are lagging"), "{row}");
        assert_eq!(stats["wal_uncheckpointed_frames"], 17_000, "{stats}");
        assert_eq!(stats["wal_peak_bytes"], 80_000_000, "{stats}");

        // 4. No passive checkpoint probe available (e.g. writer busy) with large WAL -> honest peak caveat.
        let (row, stats) =
            database_check_with_sizes(&facts, true, Some(640_000_000), peak_wal, peak_wal, None);
        assert_eq!(row["status"], DEGRADED, "{row}");
        assert!(row["detail"].as_str().unwrap().contains("size alone may be a past peak"), "{row}");
        assert!(stats["wal_uncheckpointed_frames"].is_null(), "{stats}");
        assert_eq!(stats["wal_peak_bytes"], 73_735_672, "{stats}");
    }

    #[test]
    fn mcp_servers_check_flags_unknown_read_profiles_and_stays_clean_for_valid_profiles() {
        let home = tempfile::tempdir().unwrap();

        // 1. No MCP servers -> DORMANT.
        let cfg = Config::for_home(home.path());
        let hub = crate::Hub::in_memory(cfg.clone()).unwrap();
        let facts = hub.db().read(|c| db_facts(c, hub.cfg(), ua_core::DEFAULT_ORG, false)).unwrap();
        let row = mcp_servers_check(&facts);
        assert_eq!(row["status"], DORMANT, "{row}");

        // 2. Valid built-ins, legacy aliases, and custom config profile -> LIVE.
        let mut cfg_ok = Config::for_home(home.path());
        cfg_ok.profile_definitions.insert(
            "docs-reader".into(),
            ua_core::profiles::ProfileDef { extends: Some("reviewer".into()), ..Default::default() },
        );
        let mut profiles: Vec<Value> = vec![json!("developer"), json!("docs-reader")];
        profiles.extend(ua_core::Profile::LEGACY_ALIASES.iter().map(|(alias, _)| json!(alias)));
        cfg_ok.mcp_servers.insert(
            "docs".into(),
            json!({
                "transport": "streamable_http",
                "url": "https://docs.example.com/mcp",
                "tools": { "search": "read" },
                "read_profiles": profiles,
            }),
        );
        let hub_ok = crate::Hub::in_memory(cfg_ok).unwrap();
        let facts_ok = hub_ok.db().read(|c| db_facts(c, hub_ok.cfg(), ua_core::DEFAULT_ORG, false)).unwrap();
        let row_ok = mcp_servers_check(&facts_ok);
        assert_eq!(row_ok["status"], LIVE, "{row_ok}");

        // 3. Unknown profile in read_profiles -> DEGRADED naming the server and profile.
        let mut cfg_bad = Config::for_home(home.path());
        cfg_bad.mcp_servers.insert(
            "docs".into(),
            json!({
                "transport": "streamable_http",
                "url": "https://docs.example.com/mcp",
                "tools": { "search": "read" },
                "read_profiles": ["developer", "nonexistent-profile"],
            }),
        );
        let hub_bad = crate::Hub::in_memory(cfg_bad).unwrap();
        let facts_bad =
            hub_bad.db().read(|c| db_facts(c, hub_bad.cfg(), ua_core::DEFAULT_ORG, false)).unwrap();
        let row_bad = mcp_servers_check(&facts_bad);
        assert_eq!(row_bad["status"], DEGRADED, "{row_bad}");
        let detail = row_bad["detail"].as_str().unwrap();
        assert!(detail.contains("docs: nonexistent-profile"), "{row_bad}");
    }
}
