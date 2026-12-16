//! Read-only cost ledger view (`/ui/costs`), backed by the governed
//! `cost_rollup` tool so profile checks, organization scoping, and operator vs
//! own-principal visibility match MCP and `GET /api/costs`.

use askama::Template;
use askama_web::WebTemplate;
use axum::extract::Query;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use ua_tools::families::cost::format_microusd;

use super::{PageCtx, Ui, int, list, non_empty, text};

const GROUP_BYS: [&str; 8] = ["org", "agent", "task", "session", "run", "provider", "model", "billing"];

#[derive(Debug, Default, Deserialize)]
pub struct CostsQuery {
    pub group_by: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CostGroupRow {
    pub label: String,
    pub events: i64,
    pub runs: i64,
    pub priced_usd: String,
    pub unknown_cost_runs: i64,
    pub incomplete_runs: i64,
    pub cost_complete: bool,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
}

impl CostGroupRow {
    fn from_value(v: &Value) -> Self {
        let key = text(v, "key");
        let agent_label = text(v, "agent_label");
        let label = if !agent_label.is_empty() && agent_label != key {
            format!("{agent_label} ({key})")
        } else if key.is_empty() {
            "(none)".into()
        } else {
            key.clone()
        };
        let priced_microusd = int(v, "priced_microusd");
        Self {
            label,
            events: int(v, "events"),
            runs: int(v, "runs"),
            priced_usd: format_microusd(priced_microusd),
            unknown_cost_runs: int(v, "unknown_cost_runs"),
            incomplete_runs: int(v, "incomplete_runs"),
            cost_complete: v.get("cost_complete").and_then(Value::as_bool).unwrap_or(true),
            input_tokens: int(v, "input_tokens"),
            output_tokens: int(v, "output_tokens"),
            cache_read_tokens: int(v, "cache_read_tokens"),
            cache_write_tokens: int(v, "cache_write_tokens"),
            reasoning_tokens: int(v, "reasoning_tokens"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CostReport {
    pub org_id: String,
    pub scope: String,
    pub since: String,
    pub until: String,
    pub totals: CostGroupRow,
    pub groups: Vec<CostGroupRow>,
}

#[derive(Template, WebTemplate)]
#[template(path = "ui/costs.html")]
pub struct CostsPage {
    pub page: PageCtx,
    pub report: Result<CostReport, String>,
    pub group_by: String,
    pub since: String,
    pub until: String,
    pub group_bys: [&'static str; 8],
    pub api_href: String,
}

fn encode_query_val(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `GET /ui/costs`: read-only spend rollup view over `cost_rollup`.
pub async fn page(ui: Ui, Query(q): Query<CostsQuery>) -> CostsPage {
    let group_by =
        non_empty(&q.group_by).filter(|g| GROUP_BYS.contains(&g.as_str())).unwrap_or_else(|| "org".into());
    let since = non_empty(&q.since);
    let until = non_empty(&q.until);

    let mut args = Map::new();
    args.insert("group_by".into(), json!(group_by));
    let mut api_href = format!("/api/costs?group_by={}", encode_query_val(&group_by));
    if let Some(s) = &since {
        args.insert("since".into(), json!(s));
        api_href.push_str(&format!("&since={}", encode_query_val(s)));
    }
    if let Some(u) = &until {
        args.insert("until".into(), json!(u));
        api_href.push_str(&format!("&until={}", encode_query_val(u)));
    }

    let report = ui.read("cost_rollup", Value::Object(args)).await.map(|v| {
        let totals = CostGroupRow::from_value(v.get("totals").unwrap_or(&Value::Null));
        let groups = list(&v, "groups").iter().map(CostGroupRow::from_value).collect();
        CostReport {
            org_id: text(&v, "org_id"),
            scope: text(&v, "scope"),
            since: text(&v, "since"),
            until: text(&v, "until"),
            totals,
            groups,
        }
    });

    CostsPage {
        page: ui.page("costs", "Costs", None),
        report,
        group_by,
        since: since.unwrap_or_default(),
        until: until.unwrap_or_default(),
        group_bys: GROUP_BYS,
        api_href,
    }
}
