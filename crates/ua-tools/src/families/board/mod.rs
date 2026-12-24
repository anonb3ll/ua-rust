//! Mission Gist Board tools (`docs/team-board-and-steering.md` §3, slice 1,
//! task #3192): `board_post`, `board_read`, `board_grep`, `board_unfold`, plus
//! the compact `session_packet` projection.
//!
//! All SQL lives in `ua_store::board`; this module validates inputs, enforces
//! caller attribution and tenant scoping, computes live snapshots, and runs
//! every tool through `Registry::call`.

pub mod query;
pub mod verify;
pub mod view;

use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{Caller, UaError, UaResult};
use ua_store::board::{self, NewBoardEntry};

use crate::families::injection::mark_untrusted;
use crate::registry::{Registry, ToolCtx, tool};

pub use ua_store::board::{SCHEMA, TENANT_PART};

const DEFAULT_GREP_LIMIT: usize = 50;
const MAX_GREP_LIMIT: usize = 200;
const PACKET_MAX_CLAIMS: usize = 5;
const PACKET_MAX_PATCHES: usize = 5;
const PACKET_MAX_FINDINGS: usize = 10;

fn caller_principal(caller: &Caller) -> (String, String, String) {
    match caller.principal() {
        Some((kind, id)) => (kind.as_str().to_string(), id.to_string(), caller.label.clone()),
        None => {
            let kind = if caller.kind == ua_core::ActorKind::System {
                "system"
            } else if ua_org::authz::person(caller) {
                "user"
            } else {
                "agent"
            };
            (kind.to_string(), caller.label.clone(), caller.label.clone())
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PostArgs {
    /// Board identifier (ASCII `[A-Za-z0-9._:-]`, max 128 chars). Defaults to
    /// `task:<task_id>` when `task_id` is supplied.
    #[serde(default)]
    pub board_id: Option<String>,
    /// Optional task id in your organization; binds the entry to that task and
    /// defaults `board_id` to `task:<task_id>`.
    #[serde(default)]
    pub task_id: Option<i64>,
    /// Entry type: FACT, OBSERVED, FAIL, CLAIM, PATCH_SUMMARY, SUGGESTION,
    /// ONBOARD, or RETIRE.
    pub entry_type: verify::EntryType,
    /// Concise gist text (max 100 chars; 300 chars for PATCH_SUMMARY and
    /// SUGGESTION, which require a concrete `evidence=` pipe-delimited field).
    pub content: String,
    /// Optional fuller trace or diff stored for on-demand `board_unfold`
    /// (`G<seq>`), capped at 64 KiB.
    #[serde(default)]
    pub detail: Option<String>,
    /// Optional work label linking an author's `PATCH_SUMMARY` revisions and
    /// subsequent `FAIL` invalidations.
    #[serde(default)]
    pub work_label: Option<String>,
    /// TTL in seconds for `CLAIM` entries (1..=86400; default 3600). Rejected
    /// for non-CLAIM entries.
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadArgs {
    /// Board identifier. Defaults to `task:<task_id>` when `task_id` is supplied.
    #[serde(default)]
    pub board_id: Option<String>,
    /// Optional task id in your organization (defaults `board_id` to
    /// `task:<task_id>`).
    #[serde(default)]
    pub task_id: Option<i64>,
    /// Maximum number of recent rows considered (1..=2000; default 2000).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Include ONBOARD / RETIRE lifecycle markers in the response (default false).
    #[serde(default)]
    pub include_lifecycle: Option<bool>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrepArgs {
    /// Board identifier. Defaults to `task:<task_id>` when `task_id` is supplied.
    #[serde(default)]
    pub board_id: Option<String>,
    /// Optional task id in your organization (defaults `board_id` to
    /// `task:<task_id>`).
    #[serde(default)]
    pub task_id: Option<i64>,
    /// Boolean text expression (`&`, `|`, `(...)`, backslash escapes, max depth 32).
    /// Omit to filter by `types` only.
    #[serde(default)]
    pub query: Option<String>,
    /// Flat separator list of entry types to match, e.g. `FAIL|FACT` or `OBSERVED,CLAIM`.
    #[serde(default)]
    pub types: Option<String>,
    /// Also search stored `detail` payloads (default false; searches `content` only).
    #[serde(default)]
    pub include_detail: Option<bool>,
    /// Maximum matches returned, newest first (1..=200; default 50).
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnfoldArgs {
    /// Board identifier. Defaults to `task:<task_id>` when `task_id` is supplied.
    #[serde(default)]
    pub board_id: Option<String>,
    /// Optional task id in your organization (defaults `board_id` to
    /// `task:<task_id>`).
    #[serde(default)]
    pub task_id: Option<i64>,
    /// Entry handle (`G<seq>`) or positive sequence string (alternative to `entry_seq`).
    #[serde(default)]
    pub handle: Option<String>,
    /// Positive entry sequence number (alternative to `handle`).
    #[serde(default)]
    pub entry_seq: Option<i64>,
}

async fn board_post(ctx: ToolCtx, a: PostArgs) -> UaResult<Value> {
    let board_id = verify::resolve_board_id(a.board_id.as_deref(), a.task_id)?;
    let validated = verify::validate_entry(
        a.entry_type,
        &a.content,
        a.detail.as_deref(),
        a.work_label.as_deref(),
        a.ttl_seconds,
    )?;

    let org = ctx.caller.org_id.clone();
    let originator = ctx.caller.label.clone();
    let (principal_kind, principal_id, agent_label) = caller_principal(&ctx.caller);
    let now = jiff::Timestamp::now();
    let created_at = ua_core::time::format_ts(now);
    let expires_at = validated.ttl_seconds.map(|ttl| {
        let exp = now + jiff::SignedDuration::from_secs(ttl);
        ua_core::time::format_ts(exp)
    });
    let task_id = a.task_id;

    let redacted_secrets = validated.redacted_secrets;
    let row = ctx
        .hub
        .db()
        .write_async(move |tx| {
            if let Some(tid) = task_id
                && !board::task_exists(tx, &org, tid)?
            {
                return Err(UaError::not_found("task_id does not name a task in this organization"));
            }
            let input = NewBoardEntry {
                board_id: &board_id,
                task_id,
                principal_kind: &principal_kind,
                principal_id: &principal_id,
                agent_label: &agent_label,
                entry_type: validated.entry_type.as_str(),
                content: &validated.content,
                detail: validated.detail.as_deref(),
                work_label: validated.work_label.as_deref(),
                expires_at: expires_at.as_deref(),
                created_at: &created_at,
            };
            board::insert_with_event(tx, &org, &originator, &input)
        })
        .await?;

    let handle = row.detail.as_ref().map(|_| view::handle_for(row.entry_seq));
    let verified_checkpoint =
        row.entry_type == "PATCH_SUMMARY" && verify::is_verified_checkpoint(&row.content);

    Ok(json!({
        "ok": true,
        "id": row.id,
        "board_id": row.board_id,
        "entry_seq": row.entry_seq,
        "handle": handle,
        "task_id": row.task_id,
        "entry_type": row.entry_type,
        "content": row.content,
        "work_label": row.work_label,
        "expires_at": row.expires_at,
        "created_at": row.created_at,
        "ledger_ulid": row.ledger_ulid,
        "verified_checkpoint": verified_checkpoint,
        "redacted_secrets": redacted_secrets,
    }))
}

async fn board_read(ctx: ToolCtx, a: ReadArgs) -> UaResult<Value> {
    let board_id = verify::resolve_board_id(a.board_id.as_deref(), a.task_id)?;
    let limit = a.limit.unwrap_or(view::MAX_RECENT_WINDOW);
    if limit == 0 || limit > view::MAX_RECENT_WINDOW {
        return Err(UaError::invalid(format!("limit must be between 1 and {}", view::MAX_RECENT_WINDOW)));
    }
    let include_lifecycle = a.include_lifecycle.unwrap_or(false);
    let org = ctx.caller.org_id.clone();
    let task_id = a.task_id;
    let bid_query = board_id.clone();

    let rows = ctx
        .hub
        .db()
        .read_async(move |conn| {
            if let Some(tid) = task_id
                && !board::task_exists(conn, &org, tid)?
            {
                return Err(UaError::not_found("task_id does not name a task in this organization"));
            }
            board::recent_entries(conn, &org, &bid_query, limit)
        })
        .await?;

    let now = jiff::Timestamp::now();
    let snap = view::build_snapshot(&board_id, &rows, now);

    let mut out = json!({
        "board_id": snap.board_id,
        "total_in_window": snap.total_in_window,
        "expired_claims_hidden": snap.expired_claims_hidden,
        "active_claims": tag_untrusted_board_items(snap.active_claims),
        "patches": tag_untrusted_board_items(snap.patches.iter().map(view::PatchView::to_json).collect()),
        "suggestions": tag_untrusted_board_items(snap.suggestions.iter().map(view::FoldedItem::to_json).collect()),
        "findings": tag_untrusted_board_items(snap.findings.iter().map(view::FoldedItem::to_json).collect()),
        "rendered": ua_core::redact::redact_secrets(&snap.rendered).0,
    });
    if include_lifecycle {
        out["lifecycle"] = json!(tag_untrusted_board_items(snap.lifecycle));
    }
    mark_untrusted(&mut out, "board", None);
    Ok(out)
}

async fn board_grep(ctx: ToolCtx, a: GrepArgs) -> UaResult<Value> {
    let board_id = verify::resolve_board_id(a.board_id.as_deref(), a.task_id)?;
    let limit = a.limit.unwrap_or(DEFAULT_GREP_LIMIT);
    if limit == 0 || limit > MAX_GREP_LIMIT {
        return Err(UaError::invalid(format!("limit must be between 1 and {MAX_GREP_LIMIT}")));
    }
    let expr = match a.query.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(q) => Some(query::parse_grep_expr(q)?),
        None => None,
    };
    let types = match a.types.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => query::parse_type_list(t)?,
        None => Vec::new(),
    };
    if expr.is_none() && types.is_empty() {
        return Err(UaError::invalid("provide query, types, or both"));
    }
    let include_detail = a.include_detail.unwrap_or(false);
    let org = ctx.caller.org_id.clone();
    let task_id = a.task_id;
    let bid_query = board_id.clone();

    let grep = ctx
        .hub
        .db()
        .read_async(move |conn| {
            if let Some(tid) = task_id
                && !board::task_exists(conn, &org, tid)?
            {
                return Err(UaError::not_found("task_id does not name a task in this organization"));
            }
            let type_strs: Vec<&str> = types.iter().map(|t| t.as_str()).collect();
            board::grep_entries(
                conn,
                &org,
                &bid_query,
                expr.as_ref(),
                &type_strs,
                include_detail,
                limit,
                board::DEFAULT_MAX_GREP_SCAN,
            )
        })
        .await?;

    let matches: Vec<Value> = grep
        .rows
        .into_iter()
        .map(|r| {
            let mut item = json!({
                "id": r.id,
                "entry_seq": r.entry_seq,
                "handle": r.detail.as_ref().map(|_| view::handle_for(r.entry_seq)),
                "entry_type": r.entry_type,
                "agent_label": r.agent_label,
                "content": ua_core::redact::redact_secrets(&r.content).0,
                "work_label": r.work_label,
                "expires_at": r.expires_at,
                "created_at": r.created_at,
                "has_detail": r.detail.is_some(),
            });
            mark_untrusted(&mut item, "board", Some(&r.agent_label));
            item
        })
        .collect();

    Ok(json!({
        "board_id": board_id,
        "count": matches.len(),
        "scanned": grep.scanned,
        "truncated": grep.truncated,
        "matches": matches,
    }))
}

async fn board_unfold(ctx: ToolCtx, a: UnfoldArgs) -> UaResult<Value> {
    let board_id = verify::resolve_board_id(a.board_id.as_deref(), a.task_id)?;
    let entry_seq = match (a.handle.as_deref(), a.entry_seq) {
        (Some(h), None) => query::parse_unfold_handle(h)?,
        (None, Some(s)) => {
            if s < 1 {
                return Err(UaError::invalid("entry_seq must be >= 1"));
            }
            s
        }
        (Some(h), Some(s)) => {
            let parsed = query::parse_unfold_handle(h)?;
            if parsed != s {
                return Err(UaError::invalid("handle and entry_seq disagree"));
            }
            s
        }
        (None, None) => return Err(UaError::invalid("provide handle (e.g. 'G1') or entry_seq")),
    };

    let org = ctx.caller.org_id.clone();
    let task_id = a.task_id;
    let bid_query = board_id.clone();

    let row = ctx
        .hub
        .db()
        .read_async(move |conn| {
            if let Some(tid) = task_id
                && !board::task_exists(conn, &org, tid)?
            {
                return Err(UaError::not_found("task_id does not name a task in this organization"));
            }
            board::get_by_seq(conn, &org, &bid_query, entry_seq)
        })
        .await?
        .ok_or_else(|| UaError::not_found("board entry not found in this organization"))?;

    let mut out = json!({
        "board_id": row.board_id,
        "entry_seq": row.entry_seq,
        "handle": view::handle_for(row.entry_seq),
        "entry_type": row.entry_type,
        "agent_label": row.agent_label,
        "content": ua_core::redact::redact_secrets(&row.content).0,
        "detail": row.detail.as_deref().map(|d| ua_core::redact::redact_secrets(d).0),
        "work_label": row.work_label,
        "created_at": row.created_at,
        "ledger_ulid": row.ledger_ulid,
    });
    mark_untrusted(&mut out, "board", Some(&row.agent_label));
    Ok(out)
}

fn tag_untrusted_board_items(items: Vec<Value>) -> Vec<Value> {
    items
        .into_iter()
        .map(|mut item| {
            if let Some(content) = item["content"].as_str().map(str::to_string) {
                item["content"] = json!(ua_core::redact::redact_secrets(&content).0);
            }
            let author = item["agent_label"].as_str().map(str::to_string);
            mark_untrusted(&mut item, "board", author.as_deref());
            item
        })
        .collect()
}

/// Append a `RETIRE` lifecycle gist inside an existing `BEGIN IMMEDIATE`
/// transaction (used by atomic `session_rotate`).
pub(crate) fn post_retire_in_tx(
    tx: &mut ua_store::WriteTx<'_>,
    caller: &Caller,
    board_id: &str,
    task_id: Option<i64>,
    content: &str,
    created_at: &str,
) -> UaResult<board::BoardEntryRow> {
    let resolved_board_id = verify::resolve_board_id(Some(board_id), task_id)?;
    let validated = verify::validate_entry(verify::EntryType::Retire, content, None, None, None)?;
    if let Some(tid) = task_id
        && !board::task_exists(tx, &caller.org_id, tid)?
    {
        return Err(UaError::not_found("task_id does not name a task in this organization"));
    }
    let (principal_kind, principal_id, agent_label) = caller_principal(caller);
    let input = NewBoardEntry {
        board_id: &resolved_board_id,
        task_id,
        principal_kind: &principal_kind,
        principal_id: &principal_id,
        agent_label: &agent_label,
        entry_type: validated.entry_type.as_str(),
        content: &validated.content,
        detail: None,
        work_label: None,
        expires_at: None,
        created_at,
    };
    board::insert_with_event(tx, &caller.org_id, &caller.label, &input)
}

/// Compact board projection for `session_packet` (`docs/team-board-and-steering.md` §3.5).
///
/// Returns `None` when `task_id` is absent or `task:<id>` has no board entries
/// in `org`, so tasks without boards incur zero packet bloat. Every entry is
/// defensively secret-redacted and marked untrusted before entering the packet.
pub(crate) fn packet_section(conn: &Connection, org: &str, task_id: Option<i64>) -> Option<Value> {
    let tid = task_id?;
    let board_id = format!("task:{tid}");
    let rows = board::recent_entries(conn, org, &board_id, view::MAX_RECENT_WINDOW).ok()?;
    if rows.is_empty() {
        return None;
    }
    let now = jiff::Timestamp::now();
    let snap = view::build_snapshot(&board_id, &rows, now);
    let claims = tag_untrusted_board_items(
        snap.active_claims.into_iter().rev().take(PACKET_MAX_CLAIMS).rev().collect(),
    );
    let patches = tag_untrusted_board_items(
        snap.patches.iter().rev().take(PACKET_MAX_PATCHES).rev().map(view::PatchView::to_json).collect(),
    );
    let mut combined: Vec<&view::FoldedItem> = snap.findings.iter().chain(snap.suggestions.iter()).collect();
    let keep_from = combined.len().saturating_sub(PACKET_MAX_FINDINGS);
    let findings =
        tag_untrusted_board_items(combined.drain(keep_from..).map(view::FoldedItem::to_json).collect());
    Some(json!({
        "board_id": snap.board_id,
        "total_in_window": snap.total_in_window,
        "expired_claims_hidden": snap.expired_claims_hidden,
        "active_claims": claims,
        "patches": patches,
        "findings": findings,
    }))
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "board_post",
            "Append a typed, length-capped gist (FACT, OBSERVED, FAIL, CLAIM, PATCH_SUMMARY, SUGGESTION, ONBOARD, RETIRE) to a mission or task board in your organization. Deterministically rejects placeholder evidence= on PATCH_SUMMARY and SUGGESTION, enforces TTL on CLAIM entries, and appends a hash-chained agent.board.posted ledger event.",
            board_post,
        )
        .family("board")
        .reusable_pass_allowed(),
    );
    r.add(
        tool(
            "board_read",
            "Read the live working-memory snapshot of a mission or task board in your organization: active (non-expired) claims, latest patch summaries with verified/invalidated status, code-anchor-folded findings and suggestions, and a compact markdown rendering.",
            board_read,
        )
        .family("board")
        .read_only(),
    );
    r.add(
        tool(
            "board_grep",
            "Boolean search (&, |, parentheses, backslash escapes) and type filter (e.g. FAIL|FACT) over the full append-only history of a board in your organization, including expired claims and superseded patch summaries.",
            board_grep,
        )
        .family("board")
        .read_only(),
    );
    r.add(
        tool(
            "board_unfold",
            "Fetch the full stored detail payload for a board entry by handle (G<seq>) or entry_seq in your organization.",
            board_unfold,
        )
        .family("board")
        .read_only(),
    );
}
