//! Shared token budgeting, stateless opaque cursors, and reversible compact
//! tabular formatting for the code-intelligence tools (`#3287`, CG5).
//!
//! Used by `fs_call_graph`, `fs_change_impact`, `fs_contracts`, `fs_reference_candidates`,
//! `fs_search_symbols`, and `fs_list_symbols`. When none of `max_tokens`, `cursor`, or `format` is set,
//! callers receive the exact legacy JSON object unchanged.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ua_core::{UaError, UaResult};
use ua_store::code_views::View;

use super::index::estimate_tokens;

const CURSOR_VERSION: u8 = 1;

/// Output representation for code-intelligence row lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    /// Structured JSON array of row objects (default).
    #[default]
    Json,
    /// Tab-separated header line plus one lossless text line per row.
    Compact,
}

/// Optional pagination and formatting arguments shared by the code tools.
#[derive(Debug, Default, Clone)]
pub struct PageArgs {
    pub max_tokens: Option<i64>,
    pub cursor: Option<String>,
    pub format: Option<OutputFormat>,
}

impl PageArgs {
    pub fn new(max_tokens: Option<i64>, cursor: Option<String>, format: Option<OutputFormat>) -> Self {
        Self { max_tokens, cursor, format }
    }

    /// True when any CG5 option is set (otherwise the caller gets the exact
    /// legacy JSON response with zero extra keys).
    pub fn is_active(&self) -> bool {
        self.max_tokens.is_some() || self.cursor.is_some() || self.format.is_some()
    }

    pub fn effective_format(&self) -> OutputFormat {
        self.format.unwrap_or(OutputFormat::Json)
    }

    pub fn validate(&self) -> UaResult<()> {
        if let Some(budget) = self.max_tokens
            && budget < 1
        {
            return Err(UaError::invalid("max_tokens must be a positive integer"));
        }
        if let Some(c) = &self.cursor
            && c.trim().is_empty()
        {
            return Err(UaError::invalid("cursor must not be empty"));
        }
        Ok(())
    }
}

/// Row schema identifier for compact rendering and lossless round-trip parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowSchema {
    CallGraph,
    CallPath,
    ReferenceCandidates,
    SearchSymbols,
    ListSymbols,
    Contracts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColKind {
    Str,
    OptStr,
    OptStrAbsent,
    OptStrListAbsent,
    Int,
    OptInt,
    OptIntAbsent,
    Bool,
    OptBoolTrue,
    IntList,
}

#[derive(Debug, Clone, Copy)]
struct ColSpec {
    name: &'static str,
    kind: ColKind,
    /// When true, the column is included in the compact header only if at least
    /// one row on the page carries the key.
    optional_col: bool,
}

const CALL_GRAPH_COLS: &[ColSpec] = &[
    ColSpec { name: "name", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "file_path", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "line_no", kind: ColKind::OptInt, optional_col: false },
    ColSpec { name: "depth", kind: ColKind::Int, optional_col: false },
    ColSpec { name: "evidence", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "in_test", kind: ColKind::Bool, optional_col: false },
    ColSpec { name: "call_lines", kind: ColKind::IntList, optional_col: false },
    ColSpec { name: "calls", kind: ColKind::Int, optional_col: false },
    ColSpec { name: "passed_as_value", kind: ColKind::OptBoolTrue, optional_col: true },
    ColSpec { name: "candidates", kind: ColKind::OptIntAbsent, optional_col: true },
    ColSpec { name: "calls_symbol", kind: ColKind::OptStrListAbsent, optional_col: true },
    ColSpec { name: "called_by", kind: ColKind::OptStrListAbsent, optional_col: true },
    ColSpec { name: "also_changed", kind: ColKind::OptBoolTrue, optional_col: true },
];

const CALL_PATH_COLS: &[ColSpec] = &[
    ColSpec { name: "name", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "file_path", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "line_no", kind: ColKind::Int, optional_col: false },
    ColSpec { name: "called_at", kind: ColKind::OptInt, optional_col: false },
];

const REFERENCE_COLS: &[ColSpec] = &[
    ColSpec { name: "file_path", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "language", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "name", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "occurrence", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "line_no", kind: ColKind::Int, optional_col: false },
    ColSpec { name: "column", kind: ColKind::Int, optional_col: false },
    ColSpec { name: "evidence", kind: ColKind::Str, optional_col: false },
];

const SEARCH_SYMBOL_COLS: &[ColSpec] = &[
    ColSpec { name: "file_path", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "language", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "name", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "qualified_name", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "type", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "kind", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "parent", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "signature", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "docstring", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "line_no", kind: ColKind::Int, optional_col: false },
];

const LIST_SYMBOL_COLS: &[ColSpec] = &[
    ColSpec { name: "name", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "qualified_name", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "type", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "kind", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "parent", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "signature", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "docstring", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "line_no", kind: ColKind::Int, optional_col: false },
];

const CONTRACT_COLS: &[ColSpec] = &[
    ColSpec { name: "key", kind: ColKind::Str, optional_col: false },
    ColSpec { name: "method", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "match", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "cross_repository", kind: ColKind::Bool, optional_col: false },
    ColSpec { name: "provider_repo", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "provider_file", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "provider_line", kind: ColKind::OptInt, optional_col: false },
    ColSpec { name: "provider_symbol", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "user_repo", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "user_file", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "user_line", kind: ColKind::OptInt, optional_col: false },
    ColSpec { name: "user_symbol", kind: ColKind::OptStr, optional_col: false },
    ColSpec { name: "called_as", kind: ColKind::OptStrAbsent, optional_col: true },
    ColSpec { name: "reason", kind: ColKind::OptStrAbsent, optional_col: true },
    ColSpec { name: "ambiguous", kind: ColKind::OptBoolTrue, optional_col: true },
    ColSpec { name: "partial", kind: ColKind::OptBoolTrue, optional_col: true },
    ColSpec { name: "other_host", kind: ColKind::OptBoolTrue, optional_col: true },
    ColSpec { name: "in_test", kind: ColKind::OptBoolTrue, optional_col: true },
];

fn schema_cols(schema: RowSchema) -> &'static [ColSpec] {
    match schema {
        RowSchema::CallGraph => CALL_GRAPH_COLS,
        RowSchema::CallPath => CALL_PATH_COLS,
        RowSchema::ReferenceCandidates => REFERENCE_COLS,
        RowSchema::SearchSymbols => SEARCH_SYMBOL_COLS,
        RowSchema::ListSymbols => LIST_SYMBOL_COLS,
        RowSchema::Contracts => CONTRACT_COLS,
    }
}

fn escape_str(s: &str, escape_dash: bool) -> String {
    if escape_dash && s == "-" {
        return "\\-".to_string();
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out
}

fn escape_list_item(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            ',' => out.push_str("\\,"),
            other => out.push(other),
        }
    }
    out
}

fn unescape_str(cell: &str) -> UaResult<String> {
    let mut out = String::with_capacity(cell.len());
    let mut chars = cell.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('-') => out.push('-'),
                Some(',') => out.push(','),
                Some(other) => {
                    return Err(UaError::invalid(format!("invalid escape \\{other} in compact cell")));
                }
                None => return Err(UaError::invalid("dangling backslash in compact cell")),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn decode_str_list(cell: &str) -> UaResult<Vec<Value>> {
    if cell.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut chars = cell.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => cur.push('\\'),
                Some('t') => cur.push('\t'),
                Some('n') => cur.push('\n'),
                Some('r') => cur.push('\r'),
                Some('-') => cur.push('-'),
                Some(',') => cur.push(','),
                Some(other) => {
                    return Err(UaError::invalid(format!("invalid escape \\{other} in compact list cell")));
                }
                None => return Err(UaError::invalid("dangling backslash in compact list cell")),
            }
        } else if ch == ',' {
            items.push(Value::String(std::mem::take(&mut cur)));
        } else {
            cur.push(ch);
        }
    }
    items.push(Value::String(cur));
    Ok(items)
}

fn encode_cell(row: &Value, col: ColSpec) -> String {
    let v = row.get(col.name);
    match col.kind {
        ColKind::Str => escape_str(v.and_then(Value::as_str).unwrap_or(""), false),
        ColKind::OptStr | ColKind::OptStrAbsent => match v.and_then(Value::as_str) {
            Some(s) => escape_str(s, true),
            None => "-".to_string(),
        },
        ColKind::OptStrListAbsent => match v.and_then(Value::as_array) {
            Some(arr) => {
                if arr.len() == 1 && arr[0].as_str() == Some("-") {
                    "\\-".to_string()
                } else {
                    arr.iter().filter_map(Value::as_str).map(escape_list_item).collect::<Vec<_>>().join(",")
                }
            }
            None => "-".to_string(),
        },
        ColKind::Int => v.and_then(Value::as_i64).map(|n| n.to_string()).unwrap_or_default(),
        ColKind::OptInt | ColKind::OptIntAbsent => {
            v.and_then(Value::as_i64).map(|n| n.to_string()).unwrap_or_default()
        }
        ColKind::Bool => {
            if v.and_then(Value::as_bool).unwrap_or(false) {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        ColKind::OptBoolTrue => {
            if v.and_then(Value::as_bool) == Some(true) {
                "true".to_string()
            } else {
                String::new()
            }
        }
        ColKind::IntList => v
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter().filter_map(Value::as_i64).map(|n| n.to_string()).collect::<Vec<_>>().join(",")
            })
            .unwrap_or_default(),
    }
}

/// Format `rows` as one tab-separated header line plus one text line per row.
pub fn format_compact_rows(rows: &[Value], schema: RowSchema) -> String {
    let all_cols = schema_cols(schema);
    let cols: Vec<ColSpec> = all_cols
        .iter()
        .copied()
        .filter(|c| !c.optional_col || rows.iter().any(|r| r.get(c.name).is_some()))
        .collect();
    let mut lines = Vec::with_capacity(rows.len() + 1);
    lines.push(cols.iter().map(|c| c.name).collect::<Vec<_>>().join("\t"));
    for row in rows {
        let cells: Vec<String> = cols.iter().map(|&c| encode_cell(row, c)).collect();
        lines.push(cells.join("\t"));
    }
    lines.join("\n")
}

/// Parse compact tabular output back into JSON row objects for lossless
/// round-trip verification.
pub fn parse_compact_rows(text: &str, schema: RowSchema) -> UaResult<Vec<Value>> {
    let all_cols = schema_cols(schema);
    let mut lines = text.split('\n');
    let Some(header) = lines.next() else {
        return Err(UaError::invalid("compact table is empty"));
    };
    let mut cols = Vec::new();
    for name in header.split('\t') {
        let Some(&spec) = all_cols.iter().find(|c| c.name == name) else {
            return Err(UaError::invalid(format!("unknown compact column {name:?}")));
        };
        if cols.iter().any(|c: &ColSpec| c.name == name) {
            return Err(UaError::invalid(format!("duplicate compact column {name:?}")));
        }
        cols.push(spec);
    }
    let mut out = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cells: Vec<&str> = line.split('\t').collect();
        if cells.len() != cols.len() {
            return Err(UaError::invalid(format!(
                "compact row has {} column(s), expected {}",
                cells.len(),
                cols.len()
            )));
        }
        let mut obj = Map::new();
        for (&col, cell) in cols.iter().zip(cells) {
            match col.kind {
                ColKind::Str => {
                    obj.insert(col.name.into(), Value::String(unescape_str(cell)?));
                }
                ColKind::OptStr => {
                    let v = if cell == "-" { Value::Null } else { Value::String(unescape_str(cell)?) };
                    obj.insert(col.name.into(), v);
                }
                ColKind::OptStrAbsent => {
                    if cell != "-" {
                        obj.insert(col.name.into(), Value::String(unescape_str(cell)?));
                    }
                }
                ColKind::OptStrListAbsent => {
                    if cell != "-" {
                        obj.insert(col.name.into(), Value::Array(decode_str_list(cell)?));
                    }
                }
                ColKind::Int => {
                    let n: i64 = cell.parse().map_err(|_| {
                        UaError::invalid(format!("invalid integer in {}: {cell:?}", col.name))
                    })?;
                    obj.insert(col.name.into(), json!(n));
                }
                ColKind::OptInt => {
                    let v = if cell.is_empty() {
                        Value::Null
                    } else {
                        let n: i64 = cell.parse().map_err(|_| {
                            UaError::invalid(format!("invalid integer in {}: {cell:?}", col.name))
                        })?;
                        json!(n)
                    };
                    obj.insert(col.name.into(), v);
                }
                ColKind::OptIntAbsent => {
                    if !cell.is_empty() {
                        let n: i64 = cell.parse().map_err(|_| {
                            UaError::invalid(format!("invalid integer in {}: {cell:?}", col.name))
                        })?;
                        obj.insert(col.name.into(), json!(n));
                    }
                }
                ColKind::Bool => {
                    let b = match cell {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(UaError::invalid(format!("invalid bool in {}: {cell:?}", col.name)));
                        }
                    };
                    obj.insert(col.name.into(), Value::Bool(b));
                }
                ColKind::OptBoolTrue => match cell {
                    "" => {}
                    "true" => {
                        obj.insert(col.name.into(), Value::Bool(true));
                    }
                    _ => {
                        return Err(UaError::invalid(format!(
                            "invalid optional bool in {}: {cell:?}",
                            col.name
                        )));
                    }
                },
                ColKind::IntList => {
                    let items = if cell.is_empty() {
                        Vec::new()
                    } else {
                        cell.split(',')
                            .map(|part| {
                                part.parse::<i64>().map(Value::from).map_err(|_| {
                                    UaError::invalid(format!(
                                        "invalid int list item in {}: {part:?}",
                                        col.name
                                    ))
                                })
                            })
                            .collect::<UaResult<Vec<_>>>()?
                    };
                    obj.insert(col.name.into(), Value::Array(items));
                }
            }
        }
        out.push(Value::Object(obj));
    }
    Ok(out)
}

#[derive(Debug, Serialize, Deserialize)]
struct CursorPayload {
    v: u8,
    t: String,
    q: String,
    i: String,
    o: usize,
}

fn short_hash(canonical_text: &str) -> String {
    let digest = Sha256::digest(canonical_text.as_bytes());
    hex::encode(&digest[..16])
}

/// Deterministic query-argument hash bound into cursors.
pub fn query_fingerprint(args: &Value) -> String {
    short_hash(&ua_core::canonical::to_string(args))
}

/// Index state bound into cursors: the view that answered and its revision, so
/// a refresh between pages, or a deeper view that now answers, is refused.
pub fn view_state(view: Option<&View>) -> String {
    view.map_or_else(|| "none".into(), |v| format!("{}.{}", v.id, v.revision))
}

/// [`view_state`] for `fs_list_symbols` when it parses a file that is not
/// indexed: also binds the file's contents.
pub fn parse_state(view: Option<&View>, file_bytes: &[u8]) -> String {
    format!("{}:{}", view_state(view), hex::encode(&Sha256::digest(file_bytes)[..16]))
}

fn encode_cursor(tool: &str, query_hash: &str, index_hash: &str, offset: usize) -> UaResult<String> {
    let payload = CursorPayload {
        v: CURSOR_VERSION,
        t: tool.to_string(),
        q: query_hash.to_string(),
        i: index_hash.to_string(),
        o: offset,
    };
    let bytes = serde_json::to_vec(&payload)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn decode_and_verify_cursor(
    raw: &str,
    expected_tool: &str,
    expected_query: &str,
    expected_index: &str,
    total_rows: usize,
) -> UaResult<usize> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw.trim())
        .map_err(|_| UaError::invalid("invalid cursor: malformed cursor token"))?;
    let payload: CursorPayload = serde_json::from_slice(&bytes)
        .map_err(|_| UaError::invalid("invalid cursor: malformed cursor payload"))?;
    if payload.v != CURSOR_VERSION {
        return Err(UaError::invalid(format!("invalid cursor: unsupported cursor version {}", payload.v)));
    }
    if payload.t != expected_tool {
        return Err(UaError::invalid(format!(
            "invalid cursor: cursor belongs to tool {:?}, not {expected_tool:?}",
            payload.t
        )));
    }
    if payload.q != expected_query {
        return Err(UaError::invalid("invalid cursor: cursor does not match these query arguments"));
    }
    if payload.i != expected_index {
        return Err(UaError::invalid(
            "stale cursor: code index changed since this cursor was issued; re-run without cursor",
        ));
    }
    if payload.o > total_rows || (total_rows > 0 && payload.o == total_rows) {
        return Err(UaError::invalid("invalid cursor: cursor offset is past the end of results"));
    }
    Ok(payload.o)
}

/// Apply optional `cursor`, `max_tokens`, and `format` to a list-shaped code
/// answer (`results` or `symbols`).
///
/// When `page.is_active()` is false, returns `body` completely unchanged.
/// Counts, `degraded_reasons`, and `absence` are never cut; only whole rows are
/// trimmed to satisfy `max_tokens` (using `code::index::estimate_tokens` over
/// the entire serialized answer).
pub fn apply_paging(
    mut body: Value,
    rows_key: &str,
    schema: RowSchema,
    tool: &str,
    query_hash: &str,
    index_hash: &str,
    page: &PageArgs,
) -> UaResult<Value> {
    page.validate()?;
    if !page.is_active() {
        return Ok(body);
    }
    let format = page.effective_format();
    let all_rows = body
        .as_object_mut()
        .and_then(|o| o.remove(rows_key))
        .and_then(|v| match v {
            Value::Array(a) => Some(a),
            _ => None,
        })
        .unwrap_or_default();
    let base_truncated = body.get("truncated").and_then(Value::as_bool);

    let offset = match page.cursor.as_deref() {
        Some(raw) => decode_and_verify_cursor(raw, tool, query_hash, index_hash, all_rows.len())?,
        None => 0,
    };
    let remaining = &all_rows[offset..];
    let emit_next_cursor = page.max_tokens.is_some() || page.cursor.is_some();

    let render = |slice: &[Value], next_cursor: Option<String>, page_cut: bool| -> Value {
        let mut out = body.clone();
        let Some(obj) = out.as_object_mut() else { return out };
        match format {
            OutputFormat::Json => {
                obj.insert(rows_key.into(), Value::Array(slice.to_vec()));
            }
            OutputFormat::Compact => {
                obj.insert("format".into(), json!("compact"));
                obj.insert("compact".into(), Value::String(format_compact_rows(slice, schema)));
            }
        }
        if emit_next_cursor {
            if page_cut {
                obj.insert("truncated".into(), Value::Bool(true));
            } else if let Some(orig) = base_truncated {
                obj.insert("truncated".into(), Value::Bool(orig));
            }
            obj.insert("next_cursor".into(), next_cursor.map(Value::String).unwrap_or(Value::Null));
        }
        out
    };

    let Some(budget) = page.max_tokens else {
        return Ok(render(remaining, None, false));
    };

    // Fast path: all remaining rows fit within `max_tokens`.
    let full = render(remaining, None, false);
    let full_tokens = estimate_tokens(&full.to_string());
    if full_tokens <= budget {
        return Ok(full);
    }

    if remaining.is_empty() {
        return Err(UaError::invalid(format!(
            "max_tokens {budget} is too small for this response (minimum needed: {full_tokens})"
        )));
    }

    // Verify whether at least one whole row fits (including the real next_cursor when cut).
    let one_cursor = if remaining.len() > 1 {
        Some(encode_cursor(tool, query_hash, index_hash, offset + 1)?)
    } else {
        None
    };
    let one_page = render(&remaining[..1], one_cursor, remaining.len() > 1);
    let min_needed = estimate_tokens(&one_page.to_string());
    if min_needed > budget {
        return Err(UaError::invalid(format!(
            "max_tokens {budget} is too small for one row (minimum needed: {min_needed})"
        )));
    }

    // Binary search for the largest whole-row prefix `k` in `1..remaining.len()`
    // that fits within `budget`. (We already know `remaining.len()` does not fit.)
    let mut lo = 1usize;
    let mut hi = remaining.len() - 1;
    let mut best_page = one_page;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let cur = encode_cursor(tool, query_hash, index_hash, offset + mid)?;
        let candidate = render(&remaining[..mid], Some(cur), true);
        if estimate_tokens(&candidate.to_string()) <= budget {
            lo = mid;
            best_page = candidate;
        } else {
            hi = mid - 1;
        }
    }
    Ok(best_page)
}

/// Apply optional `format` and `max_tokens` to a `fs_call_graph(to=...)` call
/// chain response (`cursor` is already refused before calling this).
pub fn apply_call_path_format(mut body: Value, page: &PageArgs) -> UaResult<Value> {
    page.validate()?;
    if !page.is_active() {
        return Ok(body);
    }
    if page.effective_format() == OutputFormat::Compact {
        let steps = body.as_object_mut().and_then(|o| o.remove("call_path"));
        if let Some(obj) = body.as_object_mut() {
            obj.insert("format".into(), json!("compact"));
            match steps {
                Some(Value::Array(rows)) => {
                    obj.insert(
                        "compact".into(),
                        Value::String(format_compact_rows(&rows, RowSchema::CallPath)),
                    );
                }
                _ => {
                    obj.insert("call_path".into(), Value::Null);
                }
            }
        }
    }
    if let Some(budget) = page.max_tokens {
        let needed = estimate_tokens(&body.to_string());
        if needed > budget {
            return Err(UaError::invalid(format!(
                "max_tokens {budget} is too small for this call_path response (minimum needed: {needed})"
            )));
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_round_trips_special_chars_and_optional_fields() {
        let rows = vec![
            json!({
                "file_path": "dir with spaces/café_日本語/a\"b'c.py",
                "language": "python",
                "name": "déjà_vu",
                "qualified_name": "pkg.déjà_vu",
                "type": "function",
                "kind": "function",
                "parent": "-",
                "signature": "def déjà_vu(a=\"hi\\tthere\", b='x\\ny'):",
                "docstring": "line1\n\t\"quoted\"\r\n\\-backslash",
                "line_no": 42,
            }),
            json!({
                "file_path": "plain.rs",
                "language": "rust",
                "name": "f",
                "qualified_name": "plain.f",
                "type": "function",
                "kind": "function",
                "parent": null,
                "signature": "",
                "docstring": "",
                "line_no": 1,
            }),
        ];
        let compact = format_compact_rows(&rows, RowSchema::SearchSymbols);
        let parsed = parse_compact_rows(&compact, RowSchema::SearchSymbols).unwrap();
        assert_eq!(parsed, rows);

        let cg_rows = vec![
            json!({
                "name": null,
                "file_path": "a b/test.rs",
                "line_no": null,
                "depth": 1,
                "evidence": "scoped",
                "in_test": true,
                "call_lines": [10, 22],
                "calls": 2,
                "passed_as_value": true,
            }),
            json!({
                "name": "Caller.run",
                "file_path": "src/main.rs",
                "line_no": 5,
                "depth": 2,
                "evidence": "syntactic",
                "in_test": false,
                "call_lines": [9],
                "calls": 1,
                "candidates": 3,
                "calls_symbol": ["target.fn", "other,fn", "-"],
            }),
        ];
        let cg_compact = format_compact_rows(&cg_rows, RowSchema::CallGraph);
        let cg_parsed = parse_compact_rows(&cg_compact, RowSchema::CallGraph).unwrap();
        assert_eq!(cg_parsed, cg_rows);
    }
}
