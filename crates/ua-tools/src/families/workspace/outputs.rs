//! Output handles (task #3071): `run_cmd` keeps a stream it cut short, and
//! `tool_output_read` pages through it.
//!
//! `run_cmd` returns at most [`super::shell::CMD_OUTPUT_CAP`] bytes in all.
//! When it cuts output, each non-empty stream is stored (secrets redacted,
//! at most [`STORE_CAP`] bytes, kept for `tool_output_retention_hours`) under
//! one random handle, and the result names it. The caller then reads a line
//! window, or the lines containing a substring, instead of running the
//! command again. A handle is readable only by the caller that made it, in
//! its organization: anything else, an expired handle included, answers
//! `not_found`.

use rand::RngCore;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_store::tool_outputs::{self, NewOutput};
use ua_store::{Procedure, SchemaPart};

use crate::families::audit::rules::redact_secrets;
use crate::registry::{Registry, ToolCtx, ToolDef, tool};

/// Bytes of one stream `run_cmd` keeps for a handle. Output past this is
/// counted (`total_bytes`) but not stored (`stored_truncated`).
pub const STORE_CAP: usize = 4 * 1024 * 1024;
/// Longest window `tool_output_read` returns, lines.
pub const MAX_READ_LINES: usize = 2000;
/// Default window, lines.
const DEFAULT_READ_LINES: usize = 200;
/// Text one `tool_output_read` returns at most, bytes; the window stops
/// early (with `next_offset`) rather than exceed it.
pub const READ_BUDGET: usize = 64 * 1024;
/// Characters of one line returned; a longer line is cut and flagged.
pub const LINE_CAP: usize = 4000;
/// Maximum bytes of redacted preview text included in a generic oversized
/// result envelope from `Registry::call` (task #3072).
pub const RESULT_PREVIEW_CAP: usize = 2048;
/// Per-call boolean argument that opts out of generic oversized-result
/// spilling at `Registry::call` (task #3072).
pub const RESULT_CAP_OPT_OUT_ARG: &str = "full_output";

/// Explicit allowlist of agent-context read, search, and listing tools
/// eligible for generic oversized-result spilling at `Registry::call` (task
/// #3072). Machine payloads (`node_config`), self-capping proxies
/// (`mcp_gateway`), C1 handle producers/readers (`run_cmd`,
/// `tool_output_read`), cursor-paged contracts (`task_list`,
/// `event_log_query`), token-budgeted packets (`context_pack`,
/// `session_packet`), exports/manifests, and mutating tools are intentionally
/// absent. Pinned by `c2_eligible_allowlist_is_pinned_and_registered` in
/// `crates/ua-tools/tests/tool_outputs.rs` so joining this list is a
/// deliberate, reviewed change.
pub const RESULT_CAP_ELIGIBLE: &[&str] = &[
    "agent_activity",
    "agent_list",
    "check_anomalies",
    "dash_list",
    "dash_search",
    "dash_view",
    "delegate_list",
    "deliverable_list",
    "fs_list",
    "fs_list_symbols",
    "fs_query_ast",
    "fs_read",
    "fs_search",
    "fs_search_symbols",
    "git_diff_staged",
    "git_worktree_list",
    "graph_canvas_history",
    "graph_canvas_read",
    "graph_expand",
    "graph_neighbors",
    "graph_shortest_path",
    "graph_traverse",
    "handoff_list",
    "memory_get",
    "memory_list",
    "memory_search",
    "message_list",
    "obsidian_active_note",
    "obsidian_search",
    "perf_summary",
    "plan_list",
    "run_list",
    "vault_briefing_digest",
    "vault_links",
    "vault_list",
    "vault_query",
    "vault_read",
    "vault_search",
    "web_fetch",
    "web_search",
];

/// Whether `tool` name is on the explicit [`RESULT_CAP_ELIGIBLE`] allowlist.
pub fn result_cap_eligible(tool: &str) -> bool {
    RESULT_CAP_ELIGIBLE.binary_search(&tool).is_ok()
}

/// Whether `def` is eligible for generic oversized-result spilling at
/// `Registry::call` (task #3072): must be declared `read_only` AND listed on
/// [`RESULT_CAP_ELIGIBLE`]. A write tool's receipt can never turn into a
/// handle.
pub fn tool_result_cap_eligible(def: &ToolDef) -> bool {
    def.read_only && result_cap_eligible(def.name)
}

/// Largest UTF-8 character boundary in `s` at or before `max` bytes.
fn floor_char_boundary(s: &str, max: usize) -> usize {
    if max >= s.len() {
        return s.len();
    }
    let mut i = max;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Spill an oversized structured tool result into `tool_outputs` (`stream =
/// "stdout"`, pretty-printed JSON so `tool_output_read` can page and search
/// line-by-line) and return a bounded `{oversized: true, output_handle, bytes,
/// preview, ...}` envelope.
///
/// Applies only on interactive agent transports (`Transport::Mcp`,
/// `Transport::Stdio`), only when `tool_result_cap_bytes > 0` and
/// `tool_output_retention_hours > 0`, and never to excluded tools (either by
/// outer name or consolidated action route). Fails open to the original
/// value if serialization or storage fails so a completed call never loses its
/// result.
pub(crate) async fn maybe_spill_result(
    hub: &crate::Hub,
    caller: &ua_core::Caller,
    def: &ToolDef,
    routed_def: Option<&ToolDef>,
    value: Value,
) -> Value {
    use ua_core::identity::Transport;
    if !matches!(caller.transport, Transport::Mcp | Transport::McpOAuth | Transport::Stdio) {
        return value;
    }
    let cfg = hub.cfg();
    let cap = cfg.tool_result_cap_bytes;
    let hours = cfg.tool_output_retention_hours;
    if cap == 0 || hours == 0 {
        return value;
    }
    if !tool_result_cap_eligible(def) && !routed_def.is_some_and(tool_result_cap_eligible) {
        return value;
    }
    let tool = def.name;
    let Ok(compact) = serde_json::to_vec(&value) else {
        return value;
    };
    let wire_bytes = compact.len();
    if wire_bytes <= cap {
        return value;
    }
    let Ok(pretty) = serde_json::to_string_pretty(&value) else {
        return value;
    };
    let stored_end = floor_char_boundary(&pretty, STORE_CAP);
    let stored_truncated = stored_end < pretty.len();
    let (redacted, redactions) = redact_secrets(&pretty[..stored_end]);
    let total_lines = line_count(&redacted);
    let preview_end = floor_char_boundary(&redacted, cap.min(RESULT_PREVIEW_CAP));
    let preview = redacted[..preview_end].to_string();

    let handle = new_handle();
    let now = jiff::Timestamp::now();
    let created_at = ua_core::time::format_ts(now);
    let Ok(expires_ts) = now.checked_add(jiff::SignedDuration::from_hours(hours.min(24 * 30) as i64)) else {
        return value;
    };
    let expires_at = ua_core::time::format_ts(expires_ts);
    let org_id = caller.org_id.clone();
    let owner_label = caller.label.clone();
    let owner_principal_id = caller.principal_id.clone();
    let tool_owned = tool.to_string();
    let (h, c, e, content) = (handle.clone(), created_at, expires_at.clone(), redacted);
    let total_pretty_bytes = pretty.len() as i64;
    let redactions_i64 = redactions as i64;
    let write_res = hub
        .db()
        .write_async(move |tx| {
            tool_outputs::purge_expired(tx, &c)?;
            tool_outputs::insert(
                tx,
                &NewOutput {
                    org_id: &org_id,
                    handle: &h,
                    stream: "stdout",
                    owner_label: &owner_label,
                    owner_principal_id: owner_principal_id.as_deref(),
                    tool: &tool_owned,
                    created_at: &c,
                    expires_at: &e,
                    total_bytes: total_pretty_bytes,
                    stored_truncated,
                    redactions: redactions_i64,
                    content: &content,
                },
            )?;
            Ok(())
        })
        .await;
    if let Err(err) = write_res {
        tracing::warn!(tool, error = %err, "failed to store oversized tool result; returning inline");
        return value;
    }
    json!({
        "oversized": true,
        "tool": tool,
        "output_handle": handle,
        "bytes": wire_bytes,
        "total_lines": total_lines,
        "stored_truncated": stored_truncated,
        "redactions": redactions,
        "output_expires_at": expires_at,
        "preview": preview,
        "hint": "Use tool_output_read(handle=...) to page or search the redacted pretty-printed JSON stored behind this handle (bytes is the compact wire size), or re-call with full_output=true to return the raw unredacted result inline.",
    })
}

/// `tool_outputs.v1`: stored streams behind a handle. Born tenant-scoped
/// (`org_id NOT NULL`); [`TENANT_PART`] adds the generated organization
/// triggers and the no-move guards. Hub-local scratch data: rows expire.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "tool_outputs.v1",
    sql: "
CREATE TABLE IF NOT EXISTS tool_outputs (
    org_id             TEXT NOT NULL,
    handle             TEXT NOT NULL,
    stream             TEXT NOT NULL CHECK (stream IN ('stdout','stderr')),
    owner_label        TEXT NOT NULL,
    owner_principal_id TEXT,
    tool               TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    expires_at         TEXT NOT NULL,
    total_bytes        INTEGER NOT NULL,
    stored_truncated   INTEGER NOT NULL DEFAULT 0,
    redactions         INTEGER NOT NULL DEFAULT 0,
    content            TEXT NOT NULL,
    PRIMARY KEY (org_id, handle, stream)
);
CREATE INDEX IF NOT EXISTS idx_tool_outputs_expires ON tool_outputs(expires_at);
",
};

/// `organization.v1.tools.tool_outputs`: the generated
/// `tool_outputs_org_exists` / `_org_immutable` triggers and the no-move
/// guards. The table already carries `org_id NOT NULL` from [`SCHEMA`].
pub const TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.tools.tool_outputs", &["tool_outputs"]);

/// One stream `run_cmd` produced: its name, the bytes it captured (at most
/// [`STORE_CAP`]) and the bytes the program wrote in all.
pub(crate) struct Stream<'a> {
    pub name: &'static str,
    pub bytes: &'a [u8],
    pub total: usize,
}

/// Store the non-empty `streams` under one new handle for `tool`, purging a
/// batch of expired rows in the same write. Returns the result fragment
/// (`output_handle`, `output_streams`, `output_expires_at`), or `None` when
/// retention is off or every stream is empty.
pub(crate) async fn keep(
    ctx: &ToolCtx,
    tool: &'static str,
    streams: &[Stream<'_>],
) -> UaResult<Option<Value>> {
    let hours = ctx.hub.cfg().tool_output_retention_hours;
    if hours == 0 {
        return Ok(None);
    }
    let mut rows = Vec::new();
    let mut described = serde_json::Map::new();
    for s in streams.iter().filter(|s| !s.bytes.is_empty()) {
        let (text, redactions) = redact_secrets(&String::from_utf8_lossy(s.bytes));
        let stored_truncated = s.total > s.bytes.len();
        described.insert(
            s.name.to_string(),
            json!({
                "total_bytes": s.total,
                "total_lines": line_count(&text),
                "stored_truncated": stored_truncated,
                "redactions": redactions,
            }),
        );
        rows.push((s.name, text, s.total as i64, stored_truncated, redactions as i64));
    }
    if rows.is_empty() {
        return Ok(None);
    }
    let handle = new_handle();
    let now = jiff::Timestamp::now();
    let created_at = ua_core::time::format_ts(now);
    let expires_at = ua_core::time::format_ts(
        now.checked_add(jiff::SignedDuration::from_hours(hours.min(24 * 30) as i64))
            .map_err(|e| UaError::internal(format!("tool output expiry: {e}")))?,
    );
    let org_id = ctx.caller.org_id.clone();
    let owner_label = ctx.caller.label.clone();
    let owner_principal_id = ctx.caller.principal_id.clone();
    let (h, c, e) = (handle.clone(), created_at, expires_at.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            tool_outputs::purge_expired(tx, &c)?;
            for (stream, text, total, stored_truncated, redactions) in &rows {
                tool_outputs::insert(
                    tx,
                    &NewOutput {
                        org_id: &org_id,
                        handle: &h,
                        stream,
                        owner_label: &owner_label,
                        owner_principal_id: owner_principal_id.as_deref(),
                        tool,
                        created_at: &c,
                        expires_at: &e,
                        total_bytes: *total,
                        stored_truncated: *stored_truncated,
                        redactions: *redactions,
                        content: text,
                    },
                )?;
            }
            Ok(())
        })
        .await?;
    Ok(Some(json!({
        "output_handle": handle,
        "output_streams": described,
        "output_expires_at": expires_at,
    })))
}

fn new_handle() -> String {
    let mut raw = [0u8; 16];
    rand::rng().fill_bytes(&mut raw);
    format!("out_{}", hex::encode(raw))
}

fn line_count(text: &str) -> usize {
    lines(text).len()
}

/// The lines of `text`; a final newline does not start an empty line.
fn lines(text: &str) -> Vec<&str> {
    let t = text.strip_suffix('\n').unwrap_or(text);
    if t.is_empty() { Vec::new() } else { t.split('\n').collect() }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadArgs {
    /// The `output_handle` a tool returned (`out_` followed by 32 hex digits).
    pub handle: String,
    /// `stdout` (default) or `stderr`.
    #[serde(default = "default_stream")]
    pub stream: String,
    /// First line to consider, counted from 0 (default 0). Pass the previous
    /// call's `next_offset` to continue.
    #[serde(default)]
    pub offset: usize,
    /// Lines to return, 1-2000 (default 200). With `contains`, matching lines.
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Return only lines containing this text (case-sensitive), with their
    /// line numbers, instead of a contiguous window.
    #[serde(default)]
    pub contains: Option<String>,
}

fn default_stream() -> String {
    "stdout".into()
}

fn default_limit() -> usize {
    DEFAULT_READ_LINES
}

fn valid_handle(h: &str) -> bool {
    h.strip_prefix("out_").is_some_and(|rest| {
        rest.len() == 32 && rest.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

async fn tool_output_read(ctx: ToolCtx, a: ReadArgs) -> UaResult<Value> {
    if a.stream != "stdout" && a.stream != "stderr" {
        return Err(UaError::invalid("stream must be stdout or stderr"));
    }
    if a.limit == 0 || a.limit > MAX_READ_LINES {
        return Err(UaError::invalid(format!("limit must be 1-{MAX_READ_LINES}")));
    }
    if a.contains.as_deref() == Some("") {
        return Err(UaError::invalid("contains must not be empty"));
    }
    let not_found = || UaError::not_found("no such output handle (unknown, expired, or not yours)");
    if !valid_handle(&a.handle) {
        return Err(not_found());
    }
    let org_id = ctx.caller.org_id.clone();
    let owner_label = ctx.caller.label.clone();
    let owner_principal_id = ctx.caller.principal_id.clone();
    let (handle, stream) = (a.handle.clone(), a.stream.clone());
    let now = ua_core::time::now();
    let stored = ctx
        .hub
        .db()
        .read_async(move |conn| {
            tool_outputs::get_owned(
                conn,
                &org_id,
                &handle,
                &stream,
                &owner_label,
                owner_principal_id.as_deref(),
                &now,
            )
        })
        .await?
        .ok_or_else(not_found)?;
    let all = lines(&stored.content);
    let total_lines = all.len();
    let mut out = Vec::new();
    let mut used = 0usize;
    let mut next = None;
    for (n, line) in all.iter().enumerate().skip(a.offset) {
        if let Some(needle) = a.contains.as_deref()
            && !line.contains(needle)
        {
            continue;
        }
        if out.len() == a.limit {
            next = Some(n);
            break;
        }
        let (text, cut) = cap_line(line);
        if !out.is_empty() && used + text.len() > READ_BUDGET {
            next = Some(n);
            break;
        }
        used += text.len();
        let mut row = json!({ "n": n, "text": text });
        if cut {
            row["cut"] = json!(true);
        }
        out.push(row);
    }
    Ok(json!({
        "handle": a.handle,
        "stream": a.stream,
        "tool": stored.tool,
        "offset": a.offset,
        "total_lines": total_lines,
        "total_bytes": stored.total_bytes,
        "stored_truncated": stored.stored_truncated,
        "redactions": stored.redactions,
        "expires_at": stored.expires_at,
        "lines": out,
        "next_offset": next,
    }))
}

/// `line` cut to [`LINE_CAP`] characters, and whether it was cut.
fn cap_line(line: &str) -> (&str, bool) {
    match line.char_indices().nth(LINE_CAP) {
        Some((i, _)) => (&line[..i], true),
        None => (line, false),
    }
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "tool_output_read",
            "Read output a tool cut short or spilled behind an output_handle (from run_cmd or an oversized \
             read-only tool result). The stored copy is secret-redacted (up to 4 MiB, kept for a limited \
             time), whereas re-calling the tool with full_output=true returns the raw unredacted value \
             inline. Pass output_handle here to page by line window (offset, limit up to 2000) or to list \
             only lines containing a substring. Only the caller that produced the handle can read it. \
             Returns {lines:[{n,text}], total_lines, next_offset, stored_truncated, redactions, expires_at}.",
            tool_output_read,
        )
        .family("workspace")
        .read_only(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_ignore_a_final_newline() {
        assert_eq!(lines(""), Vec::<&str>::new());
        assert_eq!(lines("a\n"), vec!["a"]);
        assert_eq!(lines("a\n\nb"), vec!["a", "", "b"]);
    }

    #[test]
    fn handles_are_lowercase_hex_with_the_prefix() {
        let h = new_handle();
        assert!(valid_handle(&h), "{h}");
        assert!(!valid_handle("out_XYZ"));
        assert!(!valid_handle(&h.to_uppercase()));
        assert!(!valid_handle(&h[4..]));
    }

    #[test]
    fn long_lines_are_cut_on_a_char_boundary() {
        let line = "é".repeat(LINE_CAP + 5);
        let (text, cut) = cap_line(&line);
        assert!(cut);
        assert_eq!(text.chars().count(), LINE_CAP);
        assert_eq!(cap_line("short"), ("short", false));
    }
}
