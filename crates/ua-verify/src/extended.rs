//! Open-schema extended verification checks (`spec/evidence/SPEC.md` §10,
//! `docs/evidence-export.md`, `docs/attested-computations.md` §5).
//!
//! These checks depend solely on the open bundle schemas and optional
//! verifier-supplied inputs (`pinned_org`, `hub_cross_check`, and optional
//! [`EgressPolicy`]), with zero database or network dependencies.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::{Value, json};

use crate::canonical::{
    GENESIS, cmp_ts, empty_org_chain_hash, is_safe_label, is_strict_rfc3339, normalize_ts_utc,
    org_chain_fold, parse_strict, parse_strict_json, sha256_hex, to_hub_canonical_string, ts_nanos,
};
use crate::model::*;
use crate::verify::{Claim, ComputationsReport, EgressPolicy, Status, Trust, Verdict};

/// Whether two identity labels name the same identity (trimmed, ASCII
/// case-insensitive, as the hub matches labels).
pub fn labels_equal(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// Normalize an approval decision (`approve` / `approved` -> `approved`, ...).
pub fn normalize_decision(raw: &str) -> String {
    match raw.trim() {
        "approve" | "approved" => "approved",
        "deny" | "denied" => "denied",
        "revoke" | "revoked" => "revoked",
        other => other,
    }
    .to_string()
}

/// Whether a ledger channel produces an `evidence/rows.jsonl` row.
pub fn is_evidence_channel(channel: &str) -> bool {
    channel.starts_with("evidence.")
        || channel.starts_with("agent.approval.")
        || channel.starts_with("agent.deliverable.")
        || channel.starts_with("agent.computation.")
        || channel.starts_with("sdk.")
}

/// Zero-dependency glob matcher for policy tool patterns (`*`, `?`, `[...]`,
/// and simple `{a,b}` alternation), matching the tool-glob semantics of
/// `policy.rs` without pulling `globset` into the standalone `ua-verify` crate.
///
/// Fails closed (returns `true`, treating the pattern as covering `tool`) for
/// `globset` syntax this lightweight matcher does not parse directly — namely
/// backslash escapes (`\`), nested or unbalanced braces, character classes
/// combined with braces, or more than 4 brace groups — so a policy SoD rule
/// accepted by `globset` can never fail open and permit self-approval.
pub fn sod_pattern_matches_tool(pattern: &str, tool: &str) -> bool {
    let p = pattern.trim();
    if p.is_empty() {
        return false;
    }
    if has_unsupported_sod_glob_syntax(p) {
        return true;
    }
    sod_pattern_matches_simple(p, tool)
}

fn has_unsupported_sod_glob_syntax(p: &str) -> bool {
    if p.contains('\\') {
        return true;
    }
    if p.contains('[') && (p.contains('{') || p.contains('}')) {
        return true;
    }
    let mut brace_depth = 0usize;
    let mut brace_groups = 0usize;
    for b in p.bytes() {
        match b {
            b'{' => {
                brace_depth += 1;
                if brace_depth > 1 {
                    return true;
                }
                brace_groups += 1;
                if brace_groups > 4 {
                    return true;
                }
            }
            b'}' => {
                if brace_depth == 0 {
                    return true;
                }
                brace_depth -= 1;
            }
            _ => {}
        }
    }
    brace_depth != 0
}

fn sod_pattern_matches_simple(p: &str, tool: &str) -> bool {
    if let (Some(open), Some(close)) = (p.find('{'), p.find('}'))
        && open < close
    {
        let prefix = &p[..open];
        let suffix = &p[close + 1..];
        return p[open + 1..close].split(',').any(|alt| {
            let mut candidate = String::with_capacity(prefix.len() + alt.len() + suffix.len());
            candidate.push_str(prefix);
            candidate.push_str(alt);
            candidate.push_str(suffix);
            sod_pattern_matches_simple(&candidate, tool)
        });
    }
    glob_match_bytes(p.as_bytes(), tool.as_bytes())
}

fn glob_match_bytes(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < text.len() {
        if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < pat.len() && pat[pi] == b'?' {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'[' {
            if let Some((next_pi, matched)) = match_char_class(pat, pi, text[ti]) {
                if matched {
                    pi = next_pi;
                    ti += 1;
                    continue;
                }
            } else if text[ti] == b'[' {
                pi += 1;
                ti += 1;
                continue;
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < pat.len() && pat[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

fn match_char_class(pat: &[u8], start: usize, ch: u8) -> Option<(usize, bool)> {
    let mut i = start + 1;
    if i >= pat.len() {
        return None;
    }
    let negate = pat[i] == b'!' || pat[i] == b'^';
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < pat.len() {
        if pat[i] == b']' && !first {
            return Some((i + 1, if negate { !matched } else { matched }));
        }
        first = false;
        if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            if ch >= pat[i] && ch <= pat[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == pat[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

/// Whether any separation-of-duties pattern in `sod_tools` covers `tool`.
pub fn sod_tools_cover(sod_tools: &[String], tool: &str) -> bool {
    sod_tools.iter().any(|pat| sod_pattern_matches_tool(pat, tool))
}

/// Extract the sorted list of tool patterns requiring separation of duties from
/// a parsed `config_revisions.document` JSON value.
///
/// Matches `policy.rs`: an explicit `require_approval` rule that omits `tool`
/// defaults to `"*"`, and any of the three SoD keys set to `true` activates
/// separation of duties even if another alias is `false`.
pub fn extract_sod_tools_from_doc(doc: &Value) -> Vec<String> {
    let mut tools = BTreeSet::new();
    let Some(obj) = doc.as_object() else {
        return Vec::new();
    };
    if let Some(arr) = obj.get("sod_tools").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                tools.insert(s.to_string());
            }
        }
    }
    if let Some(rules) = obj.get("rules").and_then(Value::as_array) {
        for rule in rules {
            let Some(r) = rule.as_object() else { continue };
            if r.get("action").and_then(Value::as_str) != Some("require_approval") {
                continue;
            }
            let explicit_sod = ["separation_of_duties", "require_distinct_approver", "different_approver"]
                .iter()
                .any(|k| r.get(*k).and_then(Value::as_bool) == Some(true));
            if !explicit_sod {
                continue;
            }
            match r.get("tool") {
                None | Some(Value::Null) => {
                    tools.insert("*".to_string());
                }
                Some(Value::String(raw)) => {
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() {
                        tools.insert(trimmed.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    tools.into_iter().collect()
}

const NANOS_PER_SEC: i128 = 1_000_000_000;

/// The policy revisions a bundle knows, and which one was in force for a
/// given ledger row.
#[derive(Debug, Clone, Default)]
pub struct PolicyTimeline {
    bound: Vec<(usize, i64, i128)>,
    bound_by_time: Vec<(i128, i64)>,
    positioned: Vec<(usize, i64)>,
    listed: Vec<(i128, i64)>,
    listed_by_time: Vec<(i128, i64)>,
}

impl PolicyTimeline {
    pub fn build(events: &[Event], revisions: &[PolicyRevision]) -> Self {
        let mut t = Self::default();
        let mut bound_revs = BTreeSet::new();
        for (pos, rev, ts) in config_policy_events(events) {
            if bound_revs.insert(rev)
                && let Some(n) = ts_nanos(&ts)
            {
                t.bound.push((pos, rev, n));
                t.bound_by_time.push((n, rev));
            }
        }
        let ulid_pos: HashMap<&str, usize> =
            events.iter().enumerate().map(|(i, e)| (e.ulid.as_str(), i)).collect();
        for r in revisions.iter().filter(|r| r.kind == "policy") {
            if bound_revs.contains(&r.revision) {
                continue;
            }
            let Some(n) = ts_nanos(&r.created_at) else { continue };
            t.listed_by_time.push((n, r.revision));
            match r.event_ulid.as_deref().and_then(|u| ulid_pos.get(u)) {
                Some(&pos) => t.positioned.push((pos, r.revision)),
                None => t.listed.push((n, r.revision)),
            }
        }
        t.bound.sort_unstable();
        t.bound_by_time.sort_unstable();
        t.positioned.sort_unstable();
        t.listed.sort_unstable();
        t.listed_by_time.sort_unstable();
        t
    }

    pub fn bound_position(&self, rev: i64) -> Option<usize> {
        self.bound.iter().find(|(_, r, _)| *r == rev).map(|(p, _, _)| *p)
    }

    pub fn same_second_candidates(&self, ts: &str) -> Vec<Option<i64>> {
        let Some(at) = ts_nanos(ts) else { return Vec::new() };
        let sec = at.div_euclid(NANOS_PER_SEC) * NANOS_PER_SEC;
        let before =
            |list: &[(i128, i64)]| list.partition_point(|(n, _)| *n < sec).checked_sub(1).map(|i| list[i].1);
        let mut out = vec![before(&self.bound_by_time).max(before(&self.listed_by_time))];
        for list in [&self.bound_by_time, &self.listed_by_time] {
            out.extend(
                list.iter().filter(|(n, _)| *n >= sec && *n < sec + NANOS_PER_SEC).map(|(_, r)| Some(*r)),
            );
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.bound.is_empty() && self.listed_by_time.is_empty()
    }

    pub fn in_force_at(&self, pos: Option<usize>, ts: &str) -> Option<(i64, bool)> {
        let at = ts_nanos(ts)?;
        let bound = match pos {
            Some(p) => {
                let idx = self.bound.partition_point(|(q, _, _)| *q < p);
                idx.checked_sub(1).map(|i| (self.bound[i].1, true))
            }
            None => {
                let idx = self.bound_by_time.partition_point(|(n, _)| *n <= at);
                idx.checked_sub(1).map(|i| {
                    let (n, rev) = self.bound_by_time[i];
                    (rev, n.div_euclid(NANOS_PER_SEC) != at.div_euclid(NANOS_PER_SEC))
                })
            }
        };
        let listed = match pos {
            Some(p) => {
                let by_pos = self
                    .positioned
                    .partition_point(|(q, _)| *q < p)
                    .checked_sub(1)
                    .map(|i| self.positioned[i].1);
                let idx = self.listed.partition_point(|(n, _)| *n <= at);
                let by_time = idx.checked_sub(1).map(|i| self.listed[i].1);
                by_pos.max(by_time)
            }
            None => {
                let idx = self.listed_by_time.partition_point(|(n, _)| *n <= at);
                idx.checked_sub(1).map(|i| self.listed_by_time[i].1)
            }
        }
        .map(|rev| (rev, false));
        match (bound, listed) {
            (Some(b), Some(l)) => Some(if l.0 > b.0 { l } else { b }),
            (b, l) => b.or(l),
        }
    }
}

/// Who owns a default-ledger row, as far as recorded facts prove it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowOwner {
    Default,
    Foreign,
    Unknown,
}

/// The entity kinds a row's owner can be looked up by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnedEntity {
    Approval,
    Deliverable,
    Task,
    Token,
    Credential,
    Session,
    Checkpoint,
}

/// Ownership facts beyond the row itself.
pub trait OwnerFacts {
    fn entity(&self, kind: OwnedEntity, id: &str) -> Option<bool>;
}

/// Payload keys that carry a caller label.
pub const OWNER_LABEL_KEYS: [&str; 6] =
    ["agent", "agent_label", "node", "actor", "requested_by", "resolved_by"];

/// Families whose writers neutralize other organizations' rows.
pub fn neutral_originator_family(channel: &str) -> bool {
    channel.starts_with("agent.approval.")
        || channel.starts_with("agent.task.")
        || channel.starts_with("agent.token.")
        || channel.starts_with("agent.session.")
        || channel.starts_with("hub.session_credential.")
}

/// Whether [`row_owner`] has a rule for `channel`.
pub fn has_ownership_arm(channel: &str) -> bool {
    channel == CONFIG_REVISION_CHANNEL
        || channel == "agent.policy.observed"
        || channel == ACTOR_MARKER_CHANNEL
        || channel == "agent.mcp_server"
        || channel.starts_with("agent.oauth.")
        || channel.starts_with("evidence.key.")
        || channel.starts_with("evidence.checkpoint.")
        || channel.starts_with("agent.deliverable.")
        || channel == "agent.board.posted"
        || channel == "agent.cost.recorded"
        || channel.starts_with("agent.budget.")
        || channel == "agent.steering.nudge"
        || channel == "agent.steering.halt"
        || channel.starts_with("agent.computation.")
        || channel == "agent.profile.revision"
        || channel == "agent.git.merged"
        || channel == "agent.github.pr_merged"
        || channel.starts_with("agent.github.policy_authorization.")
        || channel == "agent.dispatch.transition"
        || channel == "agent.delegation.created"
        || channel == "agent.delegation.claimed"
        || neutral_originator_family(channel)
}

fn id_text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string).or_else(|| v.as_i64().map(|n| n.to_string()))
}

fn owner_of_all(facts: &dyn OwnerFacts, kind: OwnedEntity, ids: Option<&Value>) -> RowOwner {
    let ids: Vec<Option<String>> = match ids {
        Some(Value::Array(a)) if !a.is_empty() => a.iter().map(id_text).collect(),
        Some(v @ (Value::String(_) | Value::Number(_))) => vec![id_text(v)],
        _ => return RowOwner::Unknown,
    };
    let mut all_default = true;
    for id in ids {
        match id.and_then(|id| facts.entity(kind, &id)) {
            Some(false) => return RowOwner::Foreign,
            Some(true) => {}
            None => all_default = false,
        }
    }
    if all_default { RowOwner::Default } else { RowOwner::Unknown }
}

/// The owner of an allow-listed default-ledger row.
pub fn row_owner(
    channel: &str,
    payload: &Value,
    originator: Option<&str>,
    facts: &dyn OwnerFacts,
) -> RowOwner {
    use OwnedEntity as E;
    if let Some(o) = payload.get("org_id") {
        return match o.as_str() {
            Some(o) if o == DEFAULT_ORG => RowOwner::Default,
            Some(_) => RowOwner::Foreign,
            None => RowOwner::Unknown,
        };
    }
    if channel == CONFIG_REVISION_CHANNEL
        || channel == "agent.policy.observed"
        || channel == ACTOR_MARKER_CHANNEL
        || channel == "agent.mcp_server"
        || channel.starts_with("agent.oauth.")
        || channel.starts_with("evidence.key.")
    {
        return RowOwner::Default;
    }
    if channel.starts_with("evidence.checkpoint.") {
        if payload.get("class").and_then(Value::as_str) == Some("hub") {
            return RowOwner::Default;
        }
        return owner_of_all(facts, E::Checkpoint, payload.get("checkpoint_id"));
    }
    if !has_ownership_arm(channel) {
        return RowOwner::Unknown;
    }
    if neutral_originator_family(channel) {
        let labelled_originator = originator.is_some_and(|o| !o.trim().is_empty() && o != "system");
        let labelled_payload = OWNER_LABEL_KEYS
            .iter()
            .any(|k| payload.get(*k).and_then(Value::as_str).is_some_and(|l| !l.trim().is_empty()));
        if labelled_originator || labelled_payload {
            return RowOwner::Default;
        }
    }
    let by_id = match channel {
        c if c.starts_with("agent.approval.") => owner_of_all(facts, E::Approval, payload.get("approval_id")),
        c if c.starts_with("agent.deliverable.") => {
            owner_of_all(facts, E::Deliverable, payload.get("deliverable_id"))
        }
        c if c.starts_with("agent.task.") => owner_of_all(facts, E::Task, payload.get("task_id")),
        "agent.git.merged" | "agent.github.pr_merged" | "agent.dispatch.transition" => {
            owner_of_all(facts, E::Task, payload.get("task_id"))
        }
        // A delegation is always its task's organization's.
        "agent.delegation.created" | "agent.delegation.claimed" => {
            owner_of_all(facts, E::Task, payload.get("task_id"))
        }
        c if c.starts_with("agent.github.policy_authorization.") => {
            owner_of_all(facts, E::Task, payload.get("task_id"))
        }
        "agent.token.issued" => owner_of_all(facts, E::Token, payload.get("token_id")),
        "agent.token.rotated" => owner_of_all(facts, E::Token, payload.get("new_token_id")),
        "agent.token.revoked" => owner_of_all(facts, E::Token, payload.get("token_ids")),
        c if c.starts_with("hub.session_credential.") => {
            owner_of_all(facts, E::Credential, payload.get("credential_id"))
        }
        "agent.session.reaped" => owner_of_all(facts, E::Session, payload.get("session_ids")),
        _ => RowOwner::Unknown,
    };
    if by_id == RowOwner::Unknown && channel.starts_with("agent.approval.") {
        return RowOwner::Foreign;
    }
    by_id
}

/// Whether a bundle holds every row since genesis in clear.
pub fn bundle_complete_from_genesis(class: Class, events: &[Event], unhashed_legacy_rows: u64) -> bool {
    class == Class::Hub
        && unhashed_legacy_rows == 0
        && !events.iter().any(|e| e.redacted)
        && events.first().and_then(|e| e.seq) == Some(1)
}

/// `(bundle position, revision, created_at)` of every hash-verified
/// `kind = "policy"` `agent.config.revision` event in `events`.
pub fn config_policy_events(events: &[Event]) -> Vec<(usize, i64, String)> {
    let mut out = Vec::new();
    for (pos, ev) in
        events.iter().enumerate().filter(|(_, e)| e.hash_verified() && e.channel == CONFIG_REVISION_CHANNEL)
    {
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        if p.get("kind").and_then(Value::as_str) == Some("policy")
            && let Some(rev) = p.get("revision").and_then(Value::as_i64)
        {
            out.push((pos, rev, ev.created_at.clone()));
        }
    }
    out
}

/// Bundle position of the hash-verified `agent.deliverable.revised` event
/// recording each raw revision id.
pub fn revised_event_positions(events: &[Event]) -> HashMap<i64, usize> {
    let mut out = HashMap::new();
    for (pos, ev) in events
        .iter()
        .enumerate()
        .filter(|(_, e)| e.hash_verified() && e.channel == "agent.deliverable.revised")
    {
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        if let Some(rid) = p.get("revision_id").and_then(Value::as_i64) {
            out.entry(rid).or_insert(pos);
        }
    }
    out
}

pub fn requested_approval_id(payload: &Value) -> Option<i64> {
    requested_approval_id_and_source(payload).map(|(aid, _)| aid)
}

pub fn requested_approval_id_and_source(payload: &Value) -> Option<(i64, &'static str)> {
    if let Some(aid) = payload.get("approval_id").and_then(Value::as_i64) {
        return Some((aid, REQUESTED_ID_BY_APPROVAL_ID));
    }
    if payload.get("kind").and_then(Value::as_str) != Some("approval") {
        return None;
    }
    let raw = payload.get("ref_id").and_then(Value::as_str)?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok().map(|aid| (aid, REQUESTED_ID_BY_REF_ID))
}

/// The one tool covered by the `#3467` default-organization hub-owner
/// browser-session self-approval exception.
const OWNER_DISPATCH_SELF_APPROVE_TOOL: &str = "dispatch_task";

/// Collect every `approval_id` associated with a reusable (non-one-shot)
/// approval pass in the bundle's hash-verified events:
/// - any `source_approval_id` of an `agent.approval.pass_granted` event, or
/// - any `approval_id` of an `agent.approval.consumed` event carrying a
///   `pass_id` or a `pass_scope` other than `"once"`.
pub(crate) fn reusable_approval_ids(events: &[Event]) -> BTreeSet<i64> {
    let mut ids = BTreeSet::new();
    for ev in events {
        if !ev.hash_verified() {
            continue;
        }
        match ev.channel.as_str() {
            "agent.approval.pass_granted" => {
                if let Ok(p) = parse_strict_json(&ev.payload)
                    && let Some(aid) = p.get("source_approval_id").and_then(Value::as_i64)
                {
                    ids.insert(aid);
                }
            }
            "agent.approval.consumed" => {
                if let Ok(p) = parse_strict_json(&ev.payload) {
                    let has_pass_id = p.get("pass_id").is_some_and(|v| !v.is_null());
                    let non_once_scope =
                        p.get("pass_scope").is_some_and(|v| !v.is_null() && v.as_str() != Some("once"));
                    if (has_pass_id || non_once_scope)
                        && let Some(aid) = p.get("approval_id").and_then(Value::as_i64)
                    {
                        ids.insert(aid);
                    }
                }
            }
            _ => {}
        }
    }
    ids
}

/// Canonical SHA-256 of the hub's built-in default allow policy (`policy_file`
/// unset), matching `ua_tools::policy_binding::builtin_default_sha256`.
fn builtin_default_policy_sha256() -> String {
    let doc = serde_json::json!({
        "version": 1,
        "enabled": true,
        "default_action": "allow",
        "rules": []
    });
    sha256_hex(to_hub_canonical_string(&doc).as_bytes())
}

/// Fail-closed check of a single bundled `PolicyRevision`: returns `true` only
/// when the revision carries a valid JSON `document` whose canonical SHA-256
/// matches `document_sha256` and neither `extract_sod_tools_from_doc` nor
/// `pol.sod_tools` covers `dispatch_task`.
fn policy_revision_allows_dispatch_self_approval(pol: &PolicyRevision) -> bool {
    if sod_tools_cover(&pol.sod_tools, OWNER_DISPATCH_SELF_APPROVE_TOOL) {
        return false;
    }
    let Some(doc_str) = pol.document.as_deref() else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(doc_str) else {
        return false;
    };
    let recomputed = sha256_hex(to_hub_canonical_string(&parsed).as_bytes());
    if !recomputed.eq_ignore_ascii_case(&pol.document_sha256) {
        return false;
    }
    !sod_tools_cover(&extract_sod_tools_from_doc(&parsed), OWNER_DISPATCH_SELF_APPROVE_TOOL)
}

/// Whether a requester-approved (`same == true`) `agent.approval.resolved`
/// event qualifies for the narrow `#3467` exception in the offline verifier.
///
/// Accepts **only** when all five hold:
/// 1. resolved event payload carries `self_approved: true`,
/// 2. event (and receipt / bundle, when scoped) is in organization `"default"`,
/// 3. tool is exactly `"dispatch_task"`,
/// 4. approval is one-shot (no reusable pass grant or non-`once` scope),
/// 5. bundled policy document in force names no separation-of-duties rule
///    covering `"dispatch_task"` (failing closed on `unregistered_drift`,
///    unmatched non-builtin `policy_document_sha256`, duplicate policy revision
///    numbers, missing/tampered `document`, or matching SoD rules/globs).
#[allow(clippy::too_many_arguments)]
pub(crate) fn owner_dispatch_self_approval_permitted(
    ev: &Event,
    ev_idx: usize,
    payload: &Value,
    raw_aid: i64,
    receipt: Option<&Receipt>,
    bundle_org_id: Option<&str>,
    reusable_ids: &BTreeSet<i64>,
    policy_revisions: &[PolicyRevision],
    timeline: &PolicyTimeline,
) -> bool {
    if payload.get("self_approved") != Some(&Value::Bool(true)) {
        return false;
    }
    if ev.org_id != DEFAULT_ORG
        || receipt.is_some_and(|r| r.org_id != DEFAULT_ORG)
        || bundle_org_id.is_some_and(|o| o != DEFAULT_ORG)
    {
        return false;
    }
    if payload.get("tool").and_then(Value::as_str) != Some(OWNER_DISPATCH_SELF_APPROVE_TOOL)
        || receipt.is_some_and(|r| r.tool != OWNER_DISPATCH_SELF_APPROVE_TOOL)
    {
        return false;
    }
    if reusable_ids.contains(&raw_aid)
        || payload.get("pass_scope").is_some_and(|v| !v.is_null() && v.as_str() != Some("once"))
    {
        return false;
    }

    let binding_mode = payload.get("policy_binding_mode").and_then(Value::as_str);
    if binding_mode == Some("unregistered_drift") {
        return false;
    }

    let mut policy_by_rev: HashMap<i64, &PolicyRevision> = HashMap::new();
    for pol in policy_revisions.iter().filter(|p| p.kind == "policy") {
        // Fail closed in Core mode too if duplicate policy revision numbers appear.
        if policy_by_rev.insert(pol.revision, pol).is_some() {
            return false;
        }
    }
    let mut checked_any = false;

    if let Some(pr) = payload.get("policy_revision").and_then(Value::as_i64) {
        checked_any = true;
        let Some(pol) = policy_by_rev.get(&pr) else {
            return false;
        };
        if !policy_revision_allows_dispatch_self_approval(pol) {
            return false;
        }
    }
    if let Some(sha) = payload.get("policy_document_sha256").and_then(Value::as_str) {
        let mut matched_sha = false;
        for pol in policy_by_rev.values() {
            if pol.document_sha256.eq_ignore_ascii_case(sha) {
                matched_sha = true;
                checked_any = true;
                if !policy_revision_allows_dispatch_self_approval(pol) {
                    return false;
                }
            }
        }
        if !matched_sha {
            let is_builtin = sha.eq_ignore_ascii_case(&builtin_default_policy_sha256())
                && binding_mode != Some("config_revision");
            if !is_builtin {
                return false;
            }
            checked_any = true;
        }
    }
    if let Some((rev, _)) = timeline.in_force_at(Some(ev_idx), &ev.created_at) {
        checked_any = true;
        let Some(pol) = policy_by_rev.get(&rev) else {
            return false;
        };
        if !policy_revision_allows_dispatch_self_approval(pol) {
            return false;
        }
    }
    if !checked_any {
        // No revision was explicitly cited or placed by the timeline; require
        // at least one verified bundled policy revision at or before this
        // event, failing closed when the bundle carries no policy evidence.
        for pol in policy_by_rev.values() {
            if cmp_ts(&pol.created_at, &ev.created_at) != std::cmp::Ordering::Greater {
                if !policy_revision_allows_dispatch_self_approval(pol) {
                    return false;
                }
                checked_any = true;
            }
        }
    }
    checked_any
}

#[cfg(test)]
mod sod_self_approval_tests {
    use super::*;

    #[test]
    fn sod_glob_and_doc_extraction_rules() {
        assert!(sod_pattern_matches_tool("dispatch_task", "dispatch_task"));
        assert!(sod_pattern_matches_tool("dispatch_*", "dispatch_task"));
        assert!(sod_pattern_matches_tool("*", "dispatch_task"));
        assert!(sod_pattern_matches_tool("dispatch_?ask", "dispatch_task"));
        assert!(sod_pattern_matches_tool("dispatch_[a-z]ask", "dispatch_task"));
        assert!(sod_pattern_matches_tool("{run_cmd,dispatch_task}", "dispatch_task"));
        assert!(sod_pattern_matches_tool(r"dispatch\_task", "dispatch_task"));
        assert!(sod_pattern_matches_tool("{run_cmd,{plan_delete,dispatch_task}}", "dispatch_task"));
        assert!(sod_pattern_matches_tool("dispatch_[t{,]ask", "dispatch_task"));
        assert!(!sod_pattern_matches_tool("{run_cmd,plan_delete}", "dispatch_task"));
        assert!(!sod_pattern_matches_tool("dispatch_resume", "dispatch_task"));
        assert!(!sod_pattern_matches_tool("plan_*", "dispatch_task"));
        assert!(!sod_pattern_matches_tool("dispatch_[!t]ask", "dispatch_task"));

        // Omitted `tool` defaults to "*" and multi-key aliases must not short-circuit on false.
        let doc = serde_json::json!({
            "version": 1,
            "rules": [
                {
                    "name": "all_sod",
                    "action": "require_approval",
                    "separation_of_duties": false,
                    "require_distinct_approver": true
                }
            ]
        });
        let extracted = extract_sod_tools_from_doc(&doc);
        assert_eq!(extracted, vec!["*".to_string()]);
        assert!(sod_tools_cover(&extracted, "dispatch_task"));
    }

    #[test]
    fn owner_self_approval_fails_closed_on_duplicates_drift_and_non_string_pass_scope() {
        let clean_doc = serde_json::json!({ "version": 1, "rules": [] });
        let clean_str = to_hub_canonical_string(&clean_doc);
        let clean_sha = sha256_hex(clean_str.as_bytes());
        let sod_doc = serde_json::json!({
            "version": 1,
            "rules": [{ "name": "sod", "action": "require_approval", "tool": "dispatch_*", "separation_of_duties": true }]
        });
        let sod_str = to_hub_canonical_string(&sod_doc);
        let sod_sha = sha256_hex(sod_str.as_bytes());

        let ev = Event {
            seq: Some(1),
            org_seq: None,
            ulid: "01TEST".into(),
            channel: "agent.approval.resolved".into(),
            payload: String::new(),
            originator: Some("operator".into()),
            episode_id: None,
            causal_parent_id: None,
            created_at: "2026-11-20T00:05:00Z".into(),
            dedupe_key: None,
            prev_hash: None,
            entry_hash: Some("h".into()),
            org_id: DEFAULT_ORG.into(),
            hash_v: 1,
            redacted: false,
            redacted_class: None,
        };
        let rev_clean = PolicyRevision {
            id: Some(1),
            kind: "policy".into(),
            revision: 1,
            action: "commit".into(),
            actor: "operator".into(),
            document: Some(clean_str),
            document_sha256: clean_sha.clone(),
            raw_sha256: clean_sha.clone(),
            sod_tools: Vec::new(),
            approval_id: None,
            event_ulid: None,
            created_at: "2026-11-20T00:01:00Z".into(),
        };
        let rev_sod = PolicyRevision {
            document: Some(sod_str),
            document_sha256: sod_sha.clone(),
            raw_sha256: sod_sha,
            sod_tools: vec!["dispatch_*".into()],
            ..rev_clean.clone()
        };
        let empty_reusable = BTreeSet::new();
        let timeline = PolicyTimeline::default();

        let base_payload = serde_json::json!({
            "self_approved": true,
            "tool": "dispatch_task",
            "policy_revision": 1,
            "policy_document_sha256": clean_sha,
            "policy_binding_mode": "config_revision"
        });
        assert!(owner_dispatch_self_approval_permitted(
            &ev,
            0,
            &base_payload,
            10,
            None,
            Some(DEFAULT_ORG),
            &empty_reusable,
            std::slice::from_ref(&rev_clean),
            &timeline,
        ));

        // Duplicate revision number (first SoD, second clean) must fail closed even in Core mode.
        assert!(!owner_dispatch_self_approval_permitted(
            &ev,
            0,
            &base_payload,
            10,
            None,
            Some(DEFAULT_ORG),
            &empty_reusable,
            &[rev_sod, rev_clean.clone()],
            &timeline,
        ));

        // Unregistered drift must fail closed.
        let drift_payload = serde_json::json!({
            "self_approved": true,
            "tool": "dispatch_task",
            "policy_document_sha256": clean_sha,
            "policy_binding_mode": "unregistered_drift"
        });
        assert!(!owner_dispatch_self_approval_permitted(
            &ev,
            0,
            &drift_payload,
            10,
            None,
            Some(DEFAULT_ORG),
            &empty_reusable,
            std::slice::from_ref(&rev_clean),
            &timeline,
        ));

        // Unmatched non-builtin policy_document_sha256 with empty revisions must fail closed.
        let unmatched_payload = serde_json::json!({
            "self_approved": true,
            "tool": "dispatch_task",
            "policy_document_sha256": "f".repeat(64)
        });
        assert!(!owner_dispatch_self_approval_permitted(
            &ev,
            0,
            &unmatched_payload,
            10,
            None,
            Some(DEFAULT_ORG),
            &empty_reusable,
            &[],
            &timeline,
        ));

        // No policy evidence at all (no policy_revision, no policy_document_sha256,
        // empty timeline, empty policy_revisions) must fail closed.
        let empty_policy_payload = serde_json::json!({
            "self_approved": true,
            "tool": "dispatch_task"
        });
        assert!(!owner_dispatch_self_approval_permitted(
            &ev,
            0,
            &empty_policy_payload,
            10,
            None,
            Some(DEFAULT_ORG),
            &empty_reusable,
            &[],
            &timeline,
        ));

        // Built-in default SHA with unregistered_builtin mode and empty revisions is accepted.
        let builtin_payload = serde_json::json!({
            "self_approved": true,
            "tool": "dispatch_task",
            "policy_document_sha256": builtin_default_policy_sha256(),
            "policy_binding_mode": "unregistered_builtin"
        });
        assert!(owner_dispatch_self_approval_permitted(
            &ev,
            0,
            &builtin_payload,
            10,
            None,
            Some(DEFAULT_ORG),
            &empty_reusable,
            &[],
            &timeline,
        ));

        // Non-string non-null pass_scope must fail closed.
        let bad_scope = serde_json::json!({
            "self_approved": true,
            "tool": "dispatch_task",
            "pass_scope": 123,
            "policy_revision": 1,
            "policy_document_sha256": clean_sha,
            "policy_binding_mode": "config_revision"
        });
        assert!(!owner_dispatch_self_approval_permitted(
            &ev,
            0,
            &bad_scope,
            10,
            None,
            Some(DEFAULT_ORG),
            &empty_reusable,
            std::slice::from_ref(&rev_clean),
            &timeline,
        ));
    }
}

/// Canonical wording required by `#3467` whenever a default-org `dispatch_task`
/// approval was resolved by its own requester: a bundle cannot prove hub-owner
/// identity on its own, so the verifier reports it as a hub statement rather
/// than independent approval.
pub(crate) const OWNER_SELF_APPROVED_PHRASE: &str =
    "approved by its requester (hub owner, as recorded by the hub)";

/// The hash-verified approval history in a bundle's unredacted rows.
#[derive(Debug, Clone, Default)]
pub struct ApprovalHistory {
    pub resolved: BTreeMap<i64, Vec<usize>>,
    pub requested: BTreeMap<i64, usize>,
    pub payloads: BTreeMap<usize, Value>,
}

impl ApprovalHistory {
    pub fn build(events: &[Event]) -> Self {
        let mut h = Self::default();
        for (idx, ev) in events.iter().enumerate() {
            if !ev.hash_verified() || !ev.channel.starts_with("agent.approval.") {
                continue;
            }
            let Ok(p) = parse_strict_json(&ev.payload) else { continue };
            let aid = if ev.channel == "agent.approval.requested" {
                requested_approval_id(&p)
            } else {
                p.get("approval_id").and_then(Value::as_i64)
            };
            let Some(aid) = aid else { continue };
            match ev.channel.as_str() {
                "agent.approval.resolved" => h.resolved.entry(aid).or_default().push(idx),
                "agent.approval.requested" => {
                    h.requested.insert(aid, idx);
                }
                _ => continue,
            }
            h.payloads.insert(idx, p);
        }
        h
    }

    pub fn latest_decision(&self, aid: i64) -> Option<String> {
        let idx = *self.resolved.get(&aid)?.last()?;
        self.payloads.get(&idx)?.get("decision").and_then(Value::as_str).map(normalize_decision)
    }
}

/// A release lifecycle event (`agent.deliverable.released` or
/// `.release_cancelled`) in a bundle's unredacted rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseEvent {
    pub idx: usize,
    pub cancelled: bool,
    pub revision_id: Option<i64>,
    pub deliverable_id: Option<i64>,
    pub sha256: String,
    pub approval_id: Option<i64>,
}

pub fn release_events(events: &[Event]) -> Vec<ReleaseEvent> {
    let mut out = Vec::new();
    for (idx, ev) in events.iter().enumerate() {
        let cancelled = match ev.channel.as_str() {
            "agent.deliverable.released" => false,
            "agent.deliverable.release_cancelled" => true,
            _ => continue,
        };
        if !ev.hash_verified() {
            continue;
        }
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        out.push(ReleaseEvent {
            idx,
            cancelled,
            revision_id: p.get("revision_id").and_then(Value::as_i64),
            deliverable_id: p.get("deliverable_id").and_then(Value::as_i64),
            sha256: p.get("sha256").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase(),
            approval_id: p.get("approval_id").and_then(Value::as_i64),
        });
    }
    out
}

/// What the hash-verified rows say about one artifact revision's release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseState {
    NoEvent,
    Released(i64),
    Revoked,
    ApprovalNotInBundle,
}

pub fn release_state(matching: &[&ReleaseEvent], history: &ApprovalHistory) -> ReleaseState {
    let Some(last_release) = matching.iter().rev().find(|e| !e.cancelled) else {
        return if matching.is_empty() { ReleaseState::NoEvent } else { ReleaseState::Revoked };
    };
    let cancelled_after = matching
        .iter()
        .any(|e| e.cancelled && e.idx > last_release.idx && e.approval_id == last_release.approval_id);
    if cancelled_after {
        return ReleaseState::Revoked;
    }
    let Some(aid) = last_release.approval_id else { return ReleaseState::ApprovalNotInBundle };
    match history.latest_decision(aid).as_deref() {
        Some("approved") => ReleaseState::Released(aid),
        Some(_) => ReleaseState::Revoked,
        None => ReleaseState::ApprovalNotInBundle,
    }
}

pub fn derive_evidence_row(pos: usize, ev: &Event, parsed: &Value, policies: &PolicyTimeline) -> EvidenceRow {
    let mut labels = vec![ev.channel.clone()];
    if ev.channel.starts_with("sdk.") {
        labels.push("client_asserted".into());
    }
    EvidenceRow {
        id: ev.ulid.clone(),
        kind: ev.channel.clone(),
        org_id: ev.org_id.clone(),
        task_id: parsed.get("task_id").and_then(Value::as_i64),
        run_id: parsed.get("run_id").and_then(Value::as_str).map(str::to_string),
        attempt: parsed.get("attempt").and_then(Value::as_i64),
        policy_revision: policies.in_force_at(Some(pos), &ev.created_at).map(|(rev, _)| rev),
        approval_id: parsed.get("approval_id").and_then(Value::as_i64),
        labels,
        created_at: normalize_ts_utc(&ev.created_at),
    }
}

pub fn receipt_resolver_is_requester_source(
    requester_pair: Option<&ReceiptPair>,
    resolver_pair: Option<&ReceiptPair>,
    requester_label: &str,
    resolver_label: &str,
) -> &'static str {
    if requester_pair.is_some() && resolver_pair.is_some() {
        RESOLVER_IS_REQUESTER_BY_PAIR
    } else if requester_label == LABEL_PLACEHOLDER || resolver_label == LABEL_PLACEHOLDER {
        RESOLVER_IS_REQUESTER_BY_SNAPSHOT
    } else {
        RESOLVER_IS_REQUESTER_BY_LABEL
    }
}

pub fn receipt_resolver_is_requester(
    requester_pair: Option<&ReceiptPair>,
    resolver_pair: Option<&ReceiptPair>,
    requester_label: &str,
    resolver_label: &str,
) -> Option<bool> {
    if let (Some(req), Some(res)) = (requester_pair, resolver_pair) {
        return Some(req == res);
    }
    if requester_label == LABEL_PLACEHOLDER || resolver_label == LABEL_PLACEHOLDER {
        return None;
    }
    Some(labels_equal(requester_label, resolver_label))
}

// ---------------------------------------------------------------------------
// Extended verification checks
// ---------------------------------------------------------------------------

pub(crate) fn verify_policy_revisions(
    verdict: &mut Verdict,
    policy_revisions: &[PolicyRevision],
) -> Result<(), ()> {
    let mut seen: BTreeSet<(&str, i64)> = BTreeSet::new();
    for pol in policy_revisions {
        if !is_strict_rfc3339(&pol.created_at) {
            verdict.integrity = Claim::new(Status::Refused, "policy revision time is not RFC 3339");
            verdict.set_refuse(
                "invalid_timestamp",
                format!(
                    "policy/revisions.json ({:?}, rev {}) created_at {:?} is not strict RFC 3339",
                    pol.kind, pol.revision, pol.created_at
                ),
                Some(json!({ "kind": pol.kind, "revision": pol.revision })),
            );
            return Err(());
        }
        if !seen.insert((pol.kind.as_str(), pol.revision)) {
            verdict.integrity = Claim::new(
                Status::Refused,
                format!("duplicate policy revision ({:?}, rev {})", pol.kind, pol.revision),
            );
            verdict.set_refuse(
                "duplicate_policy_revision",
                format!(
                    "policy/revisions.json contains duplicate entry for kind {:?} revision {}",
                    pol.kind, pol.revision
                ),
                Some(json!({ "kind": pol.kind, "revision": pol.revision })),
            );
            return Err(());
        }
        if let Some(doc_str) = pol.document.as_deref() {
            let parsed: Value = match serde_json::from_str(doc_str) {
                Ok(v) => v,
                Err(e) => {
                    verdict.integrity = Claim::new(
                        Status::Refused,
                        format!("invalid JSON in policy document ({:?}, rev {})", pol.kind, pol.revision),
                    );
                    verdict.set_refuse(
                        "invalid_policy_document",
                        format!(
                            "policy/revisions.json ({:?}, rev {}) document is not valid JSON: {e}",
                            pol.kind, pol.revision
                        ),
                        Some(json!({ "kind": pol.kind, "revision": pol.revision })),
                    );
                    return Err(());
                }
            };
            let recomputed_sha = sha256_hex(to_hub_canonical_string(&parsed).as_bytes());
            if !recomputed_sha.eq_ignore_ascii_case(&pol.document_sha256) {
                verdict.integrity = Claim::new(
                    Status::Refused,
                    format!("policy document digest mismatch ({:?}, rev {})", pol.kind, pol.revision),
                );
                verdict.set_refuse(
                    "policy_document_digest_mismatch",
                    format!(
                        "policy/revisions.json ({:?}, rev {}) document SHA-256 ({recomputed_sha}) disagrees with document_sha256 ({})",
                        pol.kind, pol.revision, pol.document_sha256
                    ),
                    Some(json!({ "kind": pol.kind, "revision": pol.revision })),
                );
                return Err(());
            }
            let expected_sod = extract_sod_tools_from_doc(&parsed);
            let mut claimed_sod = pol.sod_tools.clone();
            claimed_sod.sort();
            claimed_sod.dedup();
            if claimed_sod != expected_sod {
                verdict.integrity = Claim::new(
                    Status::Refused,
                    format!(
                        "policy sod_tools disagrees with document ({:?}, rev {})",
                        pol.kind, pol.revision
                    ),
                );
                verdict.set_refuse(
                    "policy_sod_mismatch",
                    format!(
                        "policy/revisions.json ({:?}, rev {}) sod_tools ({claimed_sod:?}) does not match policy document ({expected_sod:?})",
                        pol.kind, pol.revision
                    ),
                    Some(json!({ "kind": pol.kind, "revision": pol.revision })),
                );
                return Err(());
            }
        } else if !pol.sod_tools.is_empty() {
            verdict.integrity = Claim::new(
                Status::Refused,
                format!(
                    "policy sod_tools claimed without backing document ({:?}, rev {})",
                    pol.kind, pol.revision
                ),
            );
            verdict.set_refuse(
                "policy_sod_unverifiable",
                format!(
                    "policy/revisions.json ({:?}, rev {}) claims sod_tools without including its hashed document",
                    pol.kind, pol.revision
                ),
                Some(json!({ "kind": pol.kind, "revision": pol.revision })),
            );
            return Err(());
        }
    }
    Ok(())
}

pub(crate) fn integrity_basis_extended(chain_desc: &str, payload_verified: u64, redacted: u64) -> String {
    if redacted == 0 {
        format!(
            "manifest digest, all per-file SHA-256 digests, all {payload_verified} hashed row(s) payload-hash-verified under hash_v, and {chain_desc}"
        )
    } else {
        let total = payload_verified + redacted;
        format!(
            "manifest digest, all per-file SHA-256 digests, {payload_verified} of {total} hashed row(s) payload-hash-verified under hash_v; \
             {redacted} redacted hash-only row(s) chain-linked only (payload omitted and not row-hash-verified), and {chain_desc}"
        )
    }
}

struct HubBundleFacts {
    deliverable_org: HashMap<i64, bool>,
    hub_checkpoints: HashSet<String>,
}

impl HubBundleFacts {
    fn build(hub_events: &[Event]) -> Self {
        let mut deliverable_org = HashMap::new();
        let mut hub_checkpoints = HashSet::new();
        for h in hub_events.iter().filter(|h| h.hash_verified()) {
            let Ok(p) = parse_strict_json(&h.payload) else { continue };
            if h.channel.starts_with("agent.deliverable.")
                && let (Some(d), Some(o)) =
                    (p.get("deliverable_id").and_then(Value::as_i64), p.get("org_id").and_then(Value::as_str))
            {
                deliverable_org.entry(d).or_insert(o == DEFAULT_ORG);
            }
            if h.channel == "evidence.checkpoint.written"
                && p.get("class").and_then(Value::as_str) == Some("hub")
                && let Some(id) = p.get("checkpoint_id").and_then(Value::as_str)
            {
                hub_checkpoints.insert(id.to_string());
            }
        }
        Self { deliverable_org, hub_checkpoints }
    }
}

impl OwnerFacts for HubBundleFacts {
    fn entity(&self, kind: OwnedEntity, id: &str) -> Option<bool> {
        match kind {
            OwnedEntity::Deliverable => {
                id.parse::<i64>().ok().and_then(|d| self.deliverable_org.get(&d).copied())
            }
            OwnedEntity::Checkpoint => self.hub_checkpoints.contains(id).then_some(true),
            _ => None,
        }
    }
}

pub(crate) type DeferredFinding = Option<(&'static str, String, Option<Value>)>;

pub(crate) fn verify_org_chain_extended(
    verdict: &mut Verdict,
    cp: &Checkpoint,
    events: &[Event],
    payload_verified_rows: u64,
    trust: &Trust,
    egress: Option<&dyn EgressPolicy>,
    deferred: &mut DeferredFinding,
) -> Result<(), ()> {
    let target_org = cp.org_id.as_deref().expect("validated org checkpoint");
    let global_from = cp.global_from_hash.as_deref().expect("validated org checkpoint");
    let global_head = cp.global_head_hash.as_deref().expect("validated org checkpoint");
    let expected_count = cp.org_row_count.expect("validated org checkpoint");
    let expected_chain = cp.org_chain_hash.as_deref().expect("validated org checkpoint");

    let mut seen_org_seqs = BTreeSet::new();
    for (idx, ev) in events.iter().enumerate() {
        if ev.seq.is_some() {
            verdict.integrity = Claim::new(Status::Refused, "org bundle leaks global seq");
            verdict.set_refuse(
                "org_scope_violation",
                format!("org bundle event at index {idx} must not carry global seq"),
                Some(json!({ "index": idx, "seq": ev.seq })),
            );
            return Err(());
        }
        let Some(cur_seq) = ev.org_seq else {
            verdict.integrity = Claim::new(Status::Refused, "org bundle event missing org_seq");
            verdict.set_refuse(
                "invalid_sequence_field",
                format!("org bundle event at index {idx} is missing org_seq"),
                Some(json!({ "index": idx })),
            );
            return Err(());
        };
        if ev.org_id != target_org {
            verdict.integrity = Claim::new(Status::Refused, "org bundle contains foreign org_id");
            verdict.set_refuse(
                "org_scope_violation",
                format!("org bundle for {target_org:?} contains row for {:?}", ev.org_id),
                Some(json!({ "org_seq": ev.org_seq, "expected_org_id": target_org, "found_org_id": ev.org_id })),
            );
            return Err(());
        }
        if !seen_org_seqs.insert(cur_seq) {
            verdict.integrity = Claim::new(Status::Refused, format!("duplicate org_seq {cur_seq}"));
            verdict.completeness = Claim::new(Status::Refused, format!("duplicate org_seq {cur_seq}"));
            verdict.set_refuse(
                "sequence_duplicate",
                format!("duplicate org_seq {cur_seq} in ledger/events.jsonl"),
                Some(json!({ "org_seq": cur_seq })),
            );
            return Err(());
        }
        if idx > 0 {
            let prev_seq = events[idx - 1].org_seq.expect("checked");
            if cur_seq < prev_seq {
                verdict.integrity =
                    Claim::new(Status::Refused, format!("out-of-order org_seq {cur_seq} after {prev_seq}"));
                verdict.completeness =
                    Claim::new(Status::Refused, format!("out-of-order org_seq {cur_seq} after {prev_seq}"));
                verdict.set_refuse(
                    "sequence_out_of_order",
                    format!("org_seq {cur_seq} appears after {prev_seq} in ledger/events.jsonl"),
                    Some(json!({ "org_seq": cur_seq, "prev_org_seq": prev_seq })),
                );
                return Err(());
            }
        }
    }
    for idx in 1..events.len() {
        let prev_seq = events[idx - 1].org_seq.expect("checked");
        let cur_seq = events[idx].org_seq.expect("checked");
        if cur_seq != prev_seq + 1 {
            verdict.integrity =
                Claim::new(Status::Refused, format!("org_seq gap between {prev_seq} and {cur_seq}"));
            verdict.completeness = Claim::new(Status::Refused, format!("missing org_seq {}", prev_seq + 1));
            verdict.set_refuse(
                "sequence_gap",
                format!("missing org_seq {} between {prev_seq} and {cur_seq}", prev_seq + 1),
                Some(json!({ "expected_org_seq": prev_seq + 1, "found_org_seq": cur_seq })),
            );
            return Err(());
        }
    }

    if let Some(pin) = &trust.pinned_org {
        if pin.org_id != target_org {
            verdict.completeness = Claim::new(Status::Refused, "pinned org checkpoint org_id mismatch");
            verdict.set_refuse(
                "pinned_org_mismatch",
                format!("pinned org checkpoint is for {:?}, bundle is for {target_org:?}", pin.org_id),
                Some(json!({ "expected_org_id": pin.org_id, "found_org_id": target_org })),
            );
            return Err(());
        }
        if pin.org_row_count > expected_count {
            verdict.completeness = Claim::new(
                Status::Refused,
                format!("org_row_count {expected_count} regressed below pinned {}", pin.org_row_count),
            );
            verdict.set_refuse(
                "shortened_range",
                format!(
                    "org checkpoint org_row_count {expected_count} is less than pinned {}",
                    pin.org_row_count
                ),
                Some(json!({ "pinned_org_row_count": pin.org_row_count, "org_row_count": expected_count })),
            );
            return Err(());
        }
        if !pin.global_head_hash.eq_ignore_ascii_case(global_from) {
            verdict.completeness = Claim::new(
                Status::Refused,
                "org checkpoint global_from_hash does not continue from pinned global_head_hash",
            );
            verdict.set_refuse(
                "org_window_gap",
                format!(
                    "org checkpoint global_from_hash {global_from:?} does not match pinned global_head_hash {:?}",
                    pin.global_head_hash
                ),
                Some(json!({ "expected": pin.global_head_hash, "found": global_from })),
            );
            return Err(());
        }
    }

    let seed: Option<(i64, String)> = if let Some(pin) = &trust.pinned_org {
        let initial = if pin.org_row_count == 0 { String::new() } else { pin.org_chain_hash.clone() };
        Some((pin.org_row_count, initial))
    } else if global_from.eq_ignore_ascii_case(GENESIS) {
        Some((0, String::new()))
    } else {
        None
    };

    if let Some((base_count, mut chain)) = seed {
        for (idx, ev) in events.iter().enumerate() {
            let expected_seq = base_count + 1 + idx as i64;
            let actual_seq = ev.org_seq.expect("checked");
            if actual_seq != expected_seq {
                verdict.integrity =
                    Claim::new(Status::Refused, format!("expected org_seq {expected_seq}, got {actual_seq}"));
                verdict.completeness = Claim::new(Status::Refused, format!("missing org_seq {expected_seq}"));
                verdict.set_refuse(
                    "sequence_gap",
                    format!(
                        "expected org_seq {expected_seq} in range {}..={expected_count}, found {actual_seq}",
                        base_count + 1
                    ),
                    Some(json!({ "expected_org_seq": expected_seq, "found_org_seq": actual_seq })),
                );
                return Err(());
            }
            if let Some(eh) = ev.entry_hash.as_deref() {
                chain = org_chain_fold(&chain, eh);
            }
        }
        let actual_total = base_count + events.len() as i64;
        if actual_total != expected_count {
            verdict.integrity = Claim::new(
                Status::Refused,
                format!(
                    "org_row_count mismatch: checkpoint claims {expected_count}, bundle reaches {actual_total}"
                ),
            );
            verdict.completeness = Claim::new(
                Status::Refused,
                format!("org_row_count mismatch: expected {expected_count}, got {actual_total}"),
            );
            verdict.set_refuse(
                "org_row_count_mismatch",
                format!(
                    "org checkpoint claims org_row_count {expected_count}, but bundle covers {actual_total}"
                ),
                Some(
                    json!({ "expected_org_row_count": expected_count, "actual_org_row_count": actual_total }),
                ),
            );
            return Err(());
        }
        let final_chain = if expected_count == 0 { empty_org_chain_hash() } else { chain };
        if !final_chain.eq_ignore_ascii_case(expected_chain) {
            verdict.integrity = Claim::new(Status::Refused, "refolded org_chain_hash mismatch");
            verdict.completeness = Claim::new(Status::Refused, "refolded org_chain_hash mismatch");
            verdict.set_refuse(
                "org_chain_hash_mismatch",
                format!(
                    "refolded org_chain_hash {final_chain} disagrees with signed checkpoint {expected_chain}"
                ),
                Some(json!({ "expected": expected_chain, "computed": final_chain })),
            );
            return Err(());
        }
    } else {
        if let Some(last) = events.last()
            && last.org_seq != Some(expected_count)
        {
            verdict.completeness = Claim::new(
                Status::Refused,
                format!(
                    "last org_seq {:?} disagrees with checkpoint org_row_count {expected_count}",
                    last.org_seq
                ),
            );
            verdict.set_refuse(
                "org_row_count_mismatch",
                format!(
                    "last event org_seq {:?} does not match checkpoint org_row_count {expected_count}",
                    last.org_seq
                ),
                Some(json!({ "expected_org_row_count": expected_count, "last_org_seq": last.org_seq })),
            );
            return Err(());
        }
        if deferred.is_none() {
            *deferred = Some((
                "missing_pinned_checkpoint",
                "incremental org bundle requires --prev-checkpoint to refold org_chain_hash from the prior window".into(),
                Some(json!({ "global_from_hash": global_from })),
            ));
        }
    }

    let mut unattributed = 0usize;
    if let Some(hub_cc) = &trust.hub_cross_check {
        let start_idx: usize = if global_from.eq_ignore_ascii_case(GENESIS) {
            0
        } else {
            let Some(pos) = hub_cc
                .events
                .iter()
                .position(|e| e.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(global_from)))
            else {
                verdict.completeness =
                    Claim::new(Status::Refused, "global_from_hash not found in hub cross-check chain");
                verdict.set_refuse(
                    "hub_cross_check_mismatch",
                    format!("org checkpoint global_from_hash {global_from:?} does not exist in hub chain"),
                    Some(json!({ "global_from_hash": global_from })),
                );
                return Err(());
            };
            pos + 1
        };
        let end_exclusive: usize = if global_head.eq_ignore_ascii_case(GENESIS) {
            0
        } else {
            let Some(pos) = hub_cc
                .events
                .iter()
                .position(|e| e.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(global_head)))
            else {
                verdict.completeness =
                    Claim::new(Status::Refused, "global_head_hash not found in hub cross-check chain");
                verdict.set_refuse(
                    "hub_cross_check_mismatch",
                    format!("org checkpoint global_head_hash {global_head:?} does not exist in hub chain"),
                    Some(json!({ "global_head_hash": global_head })),
                );
                return Err(());
            };
            pos + 1
        };
        if end_exclusive < start_idx {
            verdict.completeness =
                Claim::new(Status::Refused, "global_head_hash precedes global_from_hash in hub chain");
            verdict.set_refuse(
                "hub_cross_check_mismatch",
                "org checkpoint global_head_hash precedes global_from_hash in hub chain",
                Some(json!({ "global_from_hash": global_from, "global_head_hash": global_head })),
            );
            return Err(());
        }
        let hub_org_hashes: Vec<&str> = hub_cc.events[start_idx..end_exclusive]
            .iter()
            .filter(|e| e.org_id == target_org)
            .filter_map(|e| e.entry_hash.as_deref())
            .collect();
        let bundle_hashes: Vec<&str> = events.iter().filter_map(|e| e.entry_hash.as_deref()).collect();
        if hub_org_hashes.len() != bundle_hashes.len()
            || !hub_org_hashes.iter().zip(bundle_hashes.iter()).all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            verdict.completeness = Claim::new(
                Status::Refused,
                "org bundle rows disagree with global hub chain in [global_from_hash..global_head_hash]",
            );
            verdict.set_refuse(
                "hub_cross_check_mismatch",
                format!(
                    "hub chain holds {} row(s) for org {target_org:?} in window, bundle holds {} (omission or tampering detected)",
                    hub_org_hashes.len(),
                    bundle_hashes.len()
                ),
                Some(json!({ "hub_rows": hub_org_hashes.len(), "bundle_rows": bundle_hashes.len() })),
            );
            return Err(());
        }
        let hub_facts = HubBundleFacts::build(&hub_cc.events);
        let window: HashMap<String, &Event> = hub_cc.events[start_idx..end_exclusive]
            .iter()
            .filter_map(|h| h.entry_hash.as_deref().map(|x| (x.to_ascii_lowercase(), h)))
            .collect();
        for stub in events.iter().filter(|e| e.redacted) {
            let Some(eh) = stub.entry_hash.as_deref() else { continue };
            let Some(hub_row) = window.get(&eh.to_ascii_lowercase()).copied() else {
                continue;
            };
            if hub_row.redacted {
                continue;
            }
            let owner = parse_strict_json(&hub_row.payload).map_or(RowOwner::Unknown, |p| {
                row_owner(&hub_row.channel, &p, hub_row.originator.as_deref(), &hub_facts)
            });
            let cross_org = stub.redacted_class.as_deref() == Some(CLASS_CROSS_ORG_EVENTS);
            if cross_org && owner == RowOwner::Unknown {
                unattributed += 1;
            }
            let org_rules_stub = stub.redacted_class.as_deref() != Some(CLASS_CROSS_ORG_EVENTS)
                && egress.is_some_and(|ep| ep.check_ledger_row(Class::Org, hub_row).is_err());
            let justified = (cross_org && owner != RowOwner::Default) || org_rules_stub;
            if !justified {
                verdict.integrity = Claim::new(
                    Status::Refused,
                    format!("redacted stub at org_seq {:?} is unredacted in the hub chain", stub.org_seq),
                );
                verdict.completeness =
                    Claim::new(Status::Refused, "a redaction stub hides a non-private row");
                verdict.set_refuse(
                    "unjustified_redaction",
                    format!(
                        "org bundle stubs the row at org_seq {:?} as {:?}, but the verified hub bundle carries it \
                         unredacted on non-restricted channel {:?}",
                        stub.org_seq, stub.redacted_class, hub_row.channel
                    ),
                    Some(json!({ "org_seq": stub.org_seq, "class": stub.redacted_class, "channel": hub_row.channel })),
                );
                return Err(());
            }
        }
    }

    verdict.integrity = Claim::new(
        Status::Verified,
        integrity_basis_extended(
            "org_seq ordering and org_chain_hash verified",
            payload_verified_rows,
            verdict.redacted_events,
        ),
    );
    verdict.completeness = if trust.hub_cross_check.is_some() && unattributed > 0 {
        Claim::new(
            Status::HubAsserted,
            format!(
                "org class ({target_org}): org_seq and org_chain_hash verified and cross-checked against global hub chain \
                 between global_from_hash and global_head_hash; {unattributed} cross_org_events stub(s) hide rows the hub \
                 bundle cannot attribute to an organization, so that they are another organization's is the hub's word"
            ),
        )
    } else if trust.hub_cross_check.is_some() {
        Claim::new(
            Status::Verified,
            format!(
                "org class ({target_org}): org_seq and org_chain_hash verified and cross-checked against global hub chain \
                 between global_from_hash and global_head_hash"
            ),
        )
    } else if trust.pinned_org.is_some() {
        Claim::new(
            Status::Verified,
            format!(
                "org class ({target_org}): org_seq and refolded org_chain_hash match the hub's signed window statement \
                 from the pinned org checkpoint; cross-organization linkage and hub omission mid-window are not provable \
                 without a hub cross-check"
            ),
        )
    } else {
        Claim::new(
            Status::Unverified,
            format!(
                "org class ({target_org}) without a pinned checkpoint or hub cross-check: org_seq and org_chain_hash \
                 match the hub's signed window statement, but cross-organization linkage and hub omission are not provable \
                 from this bundle alone"
            ),
        )
    };
    Ok(())
}

fn policy_ledger_bindings(
    verdict: &mut Verdict,
    events: &[Event],
    policy_revisions: &[PolicyRevision],
) -> Result<BTreeSet<(String, i64)>, ()> {
    let mut bound = BTreeSet::new();
    let by_kind_rev: HashMap<(&str, i64), &PolicyRevision> =
        policy_revisions.iter().map(|r| ((r.kind.as_str(), r.revision), r)).collect();
    for ev in events.iter().filter(|e| e.hash_verified() && e.channel == CONFIG_REVISION_CHANNEL) {
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        let (Some(kind), Some(rev), Some(sha)) = (
            p.get("kind").and_then(Value::as_str),
            p.get("revision").and_then(Value::as_i64),
            p.get("document_sha256").and_then(Value::as_str),
        ) else {
            continue;
        };
        if !is_strict_rfc3339(&ev.created_at) {
            verdict.integrity = Claim::new(Status::Refused, "config revision event time is not RFC 3339");
            verdict.set_refuse(
                "invalid_timestamp",
                format!(
                    "agent.config.revision ({kind:?}, rev {rev}) created_at {:?} is not RFC 3339",
                    ev.created_at
                ),
                Some(json!({ "kind": kind, "revision": rev })),
            );
            return Err(());
        }
        match by_kind_rev.get(&(kind, rev)) {
            Some(pol) if !pol.document_sha256.eq_ignore_ascii_case(sha) => {
                verdict.integrity = Claim::new(
                    Status::Refused,
                    format!("policy revision ({kind:?}, {rev}) digest disagrees with its ledger event"),
                );
                verdict.set_refuse(
                    "policy_ledger_mismatch",
                    format!(
                        "policy/revisions.json ({kind:?}, rev {rev}) document_sha256 {} disagrees with the \
                         agent.config.revision event's {sha}",
                        pol.document_sha256
                    ),
                    Some(json!({ "kind": kind, "revision": rev })),
                );
                return Err(());
            }
            Some(_) => {
                bound.insert((kind.to_string(), rev));
            }
            None if kind == "policy" => {
                verdict.integrity = Claim::new(
                    Status::Refused,
                    format!("policy revision {rev} has a ledger event but no policy/revisions.json entry"),
                );
                verdict.set_refuse(
                    "policy_revision_missing",
                    format!(
                        "the bundle carries the agent.config.revision event for policy revision {rev}, but \
                         policy/revisions.json does not list it"
                    ),
                    Some(json!({ "kind": kind, "revision": rev })),
                );
                return Err(());
            }
            None => {}
        }
    }
    Ok(bound)
}

fn refuse_receipt(
    verdict: &mut Verdict,
    aid: i64,
    reason: &str,
    detail: String,
    field: &str,
) -> Result<(), ()> {
    verdict.integrity = Claim::new(Status::Refused, format!("receipt {aid}: {detail}"));
    verdict.set_refuse(
        reason,
        format!("approvals/{aid}.json: {detail}"),
        Some(json!({ "approval_id": aid, "field": field })),
    );
    Err(())
}

fn ledger_pair_ref_violation(
    class: Class,
    events: &[Event],
    pair_ref: &ReceiptPairRef,
) -> Option<(&'static str, String)> {
    let pos_of = |e: &Event| match class {
        Class::Hub => e.seq,
        Class::Org => e.org_seq,
    };
    let (pos, other) = match class {
        Class::Hub => (pair_ref.seq, pair_ref.org_seq),
        Class::Org => (pair_ref.org_seq, pair_ref.seq),
    };
    let field = if class == Class::Hub { "seq" } else { "org_seq" };
    let mismatch = "receipt_event_mismatch";
    let Some(pos) = pos.filter(|_| other.is_none()) else {
        return Some((
            mismatch,
            format!("requester_pair_ref must carry only {field}, the bundle's own sequence"),
        ));
    };
    let first = events.iter().filter_map(pos_of).min();
    let last = events.iter().filter_map(pos_of).max();
    if last.is_some_and(|l| pos > l) {
        return Some((mismatch, format!("requester_pair_ref {field} {pos} lies after the bundle's head")));
    }
    if first.is_some_and(|f| pos >= f) {
        let Some(at) = events.iter().find(|e| pos_of(e) == Some(pos)) else {
            return Some((
                REQUESTER_PAIR_UNAVAILABLE,
                format!(
                    "requester_pair_ref {field} {pos} lies inside the bundle's event window, but the \
                     bundle holds no event at that position"
                ),
            ));
        };
        if !at.redacted {
            return Some((
                mismatch,
                format!(
                    "requester_pair_ref {field} {pos} lies inside the bundle's event window; the \
                     agent.approval.requested event there must be requester_pair_source \"bundle\""
                ),
            ));
        }
        if !at.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(&pair_ref.head_hash)) {
            return Some((
                mismatch,
                format!(
                    "requester_pair_ref {field} {pos} names head_hash {:?}, but the hash-only stub \
                     the bundle holds there has {:?}",
                    pair_ref.head_hash, at.entry_hash
                ),
            ));
        }
    }
    None
}

fn stub_prefix(events: &[Event]) -> Vec<usize> {
    let mut out = Vec::with_capacity(events.len() + 1);
    out.push(0usize);
    for e in events {
        out.push(out.last().copied().unwrap_or(0) + usize::from(e.redacted));
    }
    out
}

fn unbroken_citation(timeline: &PolicyTimeline, stubs_before: &[usize], rev: i64, row: usize) -> bool {
    timeline.bound_position(rev).is_some_and(|q| q < row && stubs_before[row] == stubs_before[q + 1])
}

fn pair_of<'a>(payload: &'a Value, side: &str) -> Option<(&'a str, &'a str)> {
    let kind = payload.get(format!("{side}_kind"))?.as_str()?;
    let id = payload.get(format!("{side}_id"))?.as_str()?;
    Some((kind, id))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_receipts_and_cross_links_extended(
    verdict: &mut Verdict,
    class: Class,
    bundle_org_id: Option<&str>,
    format: &str,
    events: &[Event],
    receipts: &BTreeMap<i64, Receipt>,
    policy_revisions: &[PolicyRevision],
    timeline: &PolicyTimeline,
    artifacts: &[ArtifactEntry],
    withheld: &Withheld,
    policy_absence_provable: bool,
) -> Result<(), ()> {
    let pairs_in_receipts =
        matches!(format, BUNDLE_FORMAT_V2 | BUNDLE_FORMAT_V3 | BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5);
    for ev in events {
        if !ev.hash_verified() || !ev.channel.starts_with("agent.approval.") {
            continue;
        }
        let at = Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq }));
        let Ok(p) = parse_strict_json(&ev.payload) else {
            verdict.integrity = Claim::new(Status::Refused, "an approval row's payload is unreadable");
            verdict.set_refuse(
                "invalid_approval_payload",
                format!("{} event's payload is not strict JSON", ev.channel),
                at,
            );
            return Err(());
        };
        if ev.channel == "agent.approval.resolved" && p.get("approval_id").and_then(Value::as_i64).is_none() {
            verdict.integrity = Claim::new(Status::Refused, "agent.approval.resolved missing approval_id");
            verdict.set_refuse(
                "cross_link_missing_receipt",
                "agent.approval.resolved event carries no approval_id",
                at,
            );
            return Err(());
        }
    }
    let history = ApprovalHistory::build(events);
    let latest: BTreeMap<i64, usize> =
        history.resolved.iter().filter_map(|(aid, idxs)| idxs.last().map(|i| (*aid, *i))).collect();
    let latest_by_org_seq: HashMap<i64, (i64, usize)> =
        latest.iter().filter_map(|(aid, idx)| events[*idx].org_seq.map(|os| (os, (*aid, *idx)))).collect();

    let bound_policies = policy_ledger_bindings(verdict, events, policy_revisions)?;
    let stubs_before = stub_prefix(events);
    let unbroken = |rev: i64, row: usize| unbroken_citation(timeline, &stubs_before, rev, row);
    let policy_by_rev: HashMap<i64, &PolicyRevision> =
        policy_revisions.iter().filter(|p| p.kind == "policy").map(|p| (p.revision, p)).collect();
    let artifact_index: HashMap<(&str, i64), &ArtifactEntry> =
        artifacts.iter().map(|a| ((a.id.as_str(), a.revision), a)).collect();

    let mut matched_raw: BTreeSet<i64> = BTreeSet::new();
    let mut receipt_for_raw: HashMap<i64, &Receipt> = HashMap::new();
    let mut resolver_asserted = 0usize;
    let mut requester_pair_asserted = 0usize;
    let mut decided_by_label = 0usize;
    let mut decided_by_snapshot = 0usize;
    let mut policy_asserted = 0usize;
    let withheld_default = withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER).copied().unwrap_or(0);
    let mut legacy_default_receipts = 0usize;
    let mut partial_legacy_pair_receipts = 0usize;

    for (&aid, receipt) in receipts {
        let matched = match class {
            Class::Hub => latest.get(&aid).map(|idx| (aid, *idx)),
            Class::Org => receipt.ledger.org_seq.and_then(|os| latest_by_org_seq.get(&os).copied()),
        };
        let Some((raw_aid, ev_idx)) = matched else {
            verdict.integrity =
                Claim::new(Status::Refused, format!("receipt {aid} has no matching ledger event"));
            verdict.set_refuse(
                "cross_link_missing_event",
                format!("approvals/{aid}.json has no matching agent.approval.resolved event in ledger/events.jsonl"),
                Some(json!({ "approval_id": aid })),
            );
            return Err(());
        };
        if !matched_raw.insert(raw_aid) {
            return refuse_receipt(
                verdict,
                aid,
                "cross_link_duplicate_receipt",
                "binds an approval event another receipt already binds".into(),
                "ledger",
            );
        }
        receipt_for_raw.insert(raw_aid, receipt);
        let ev = &events[ev_idx];
        let ev_payload = &history.payloads[&ev_idx];

        if let Some(expected_org) = bundle_org_id
            && receipt.org_id != expected_org
        {
            verdict.integrity = Claim::new(Status::Refused, "receipt org_id disagrees with bundle");
            verdict.set_refuse(
                "org_scope_violation",
                format!("receipt {aid} carries org_id {:?}, expected {expected_org:?}", receipt.org_id),
                Some(json!({ "approval_id": aid, "org_id": receipt.org_id })),
            );
            return Err(());
        }

        let recomputed_id = match receipt.compute_receipt_id_for_format(format) {
            Ok(id) => id,
            Err(e) => {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_id_mismatch",
                    format!("failed to recompute receipt_id: {e}"),
                    "receipt_id",
                );
            }
        };
        if !receipt.receipt_id.eq_ignore_ascii_case(&recomputed_id) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_id_mismatch",
                format!("claims receipt_id {} but recomputed {recomputed_id}", receipt.receipt_id),
                "receipt_id",
            );
        }

        let pointer_ok = match class {
            Class::Hub => receipt.ledger.seq == ev.seq && receipt.ledger.org_seq.is_none(),
            Class::Org => receipt.ledger.org_seq == ev.org_seq && receipt.ledger.seq.is_none(),
        };
        let hash_ok = ev.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(&receipt.ledger.hash));
        if !pointer_ok || !hash_ok {
            verdict.integrity = Claim::new(Status::Refused, format!("receipt {aid} ledger pointer mismatch"));
            verdict.set_refuse(
                "cross_link_hash_mismatch",
                format!("approvals/{aid}.json ledger reference does not match the resolved event in ledger/events.jsonl"),
                Some(json!({ "approval_id": aid, "seq": ev.seq, "org_seq": ev.org_seq })),
            );
            return Err(());
        }

        let ev_digest = ev_payload
            .get("payload_sha256")
            .or_else(|| ev_payload.get("action_digest"))
            .and_then(Value::as_str);
        match ev_digest {
            Some(d) if d.eq_ignore_ascii_case(&receipt.action_digest) => {}
            Some(d) => {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_action_digest_mismatch",
                    format!(
                        "action_digest ({}) does not match ledger event payload digest ({d})",
                        receipt.action_digest
                    ),
                    "action_digest",
                );
            }
            None => {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_action_digest_missing",
                    "agent.approval.resolved carries neither payload_sha256 nor action_digest".into(),
                    "action_digest",
                );
            }
        }

        let ev_tool = ev_payload.get("tool").and_then(Value::as_str);
        if ev_tool != Some(receipt.tool.as_str()) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_event_mismatch",
                format!("tool {:?} disagrees with the ledger event's {ev_tool:?}", receipt.tool),
                "tool",
            );
        }
        let ev_decision = ev_payload.get("decision").and_then(Value::as_str).map(normalize_decision);
        if ev_decision.as_deref() != Some(receipt.decision.as_str()) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_event_mismatch",
                format!("decision {:?} disagrees with the ledger event's {ev_decision:?}", receipt.decision),
                "decision",
            );
        }
        let ev_transport = ev_payload.get("transport").and_then(Value::as_str);
        if ev_transport != receipt.resolver.transport.as_deref() {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_event_mismatch",
                format!(
                    "resolver transport {:?} disagrees with the ledger event's {ev_transport:?}",
                    receipt.resolver.transport
                ),
                "resolver.transport",
            );
        }
        let ev_expires = ev_payload.get("expires_at").and_then(Value::as_str).map(normalize_ts_utc);
        if ev_expires != receipt.expires_at.as_deref().map(normalize_ts_utc) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_event_mismatch",
                format!(
                    "expires_at {:?} disagrees with the ledger event's {ev_expires:?}",
                    receipt.expires_at
                ),
                "expires_at",
            );
        }
        if !is_strict_rfc3339(&receipt.decided_at)
            || !is_strict_rfc3339(&ev.created_at)
            || cmp_ts(&receipt.decided_at, &ev.created_at) != std::cmp::Ordering::Equal
        {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_decided_at_out_of_range",
                format!(
                    "decided_at {:?} must be RFC 3339 and equal the time of the event that recorded the decision ({})",
                    receipt.decided_at, ev.created_at
                ),
                "decided_at",
            );
        }

        let legacy_resolved = receipt.org_id != DEFAULT_ORG && ev.org_id == DEFAULT_ORG;
        let placeholders =
            receipt.resolver.label == LABEL_PLACEHOLDER || receipt.requester.label == LABEL_PLACEHOLDER;
        if placeholders && (class != Class::Hub || !legacy_resolved) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_label_placeholder",
                "carries a label placeholder outside a hub bundle's pre-migration non-default organization receipt"
                    .into(),
                "resolver",
            );
        }
        match ev_payload.get("resolved_by") {
            Some(Value::String(l)) => {
                if !labels_equal(l, &receipt.resolver.label) {
                    return refuse_receipt(
                        verdict,
                        aid,
                        "receipt_event_mismatch",
                        format!(
                            "resolver {:?} disagrees with the ledger event's resolved_by {l:?}",
                            receipt.resolver.label
                        ),
                        "resolver.label",
                    );
                }
            }
            None | Some(Value::Null) => resolver_asserted += 1,
            Some(other) => {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_event_mismatch",
                    format!("ledger event resolved_by is not a label: {other}"),
                    "resolver.label",
                );
            }
        }
        let requested_payload = history.requested.get(&raw_aid).and_then(|i| history.payloads.get(i));
        let requested_label = requested_payload.and_then(|p| p.get("requested_by")).and_then(Value::as_str);
        if let Some(l) = requested_label
            && !labels_equal(l, &receipt.requester.label)
        {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_event_mismatch",
                format!(
                    "requester {:?} disagrees with the agent.approval.requested event's {l:?}",
                    receipt.requester.label
                ),
                "requester.label",
            );
        }

        if !pairs_in_receipts {
            if let Some(field) = receipt.v2_only_field() {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_format_mismatch",
                    format!("carries {field}, which bundle format {BUNDLE_FORMAT_V1:?} does not define"),
                    field,
                );
            }
        } else {
            if legacy_resolved
                && let Some(field) = [
                    receipt.requester_pair.as_ref().map(|_| "requester_pair"),
                    receipt.resolver_pair.as_ref().map(|_| "resolver_pair"),
                    receipt.requester_pair_source.as_ref().map(|_| "requester_pair_source"),
                    receipt.requester_pair_ref.as_ref().map(|_| "requester_pair_ref"),
                    receipt.requested_id_source.as_ref().map(|_| "requested_id_source"),
                ]
                .into_iter()
                .flatten()
                .next()
            {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_event_mismatch",
                    format!(
                        "carries {field} for a pre-migration non-default organization approval whose resolved \
                         event sits in the default organization's ledger (ORG-EVENT-DEFAULT)"
                    ),
                    field,
                );
            }
            let ev_resolver_pair = ReceiptPair::from_event(ev_payload, "resolved_by");
            if receipt.resolver_pair != ev_resolver_pair {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_event_mismatch",
                    format!(
                        "resolver_pair {:?} disagrees with the ledger event's {ev_resolver_pair:?}",
                        receipt.resolver_pair
                    ),
                    "resolver_pair",
                );
            }
            if !legacy_resolved {
                let source = receipt.requester_pair_source.as_deref();
                match (source, requested_payload) {
                    (Some(REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT), req) => {
                        if class != Class::Org || receipt.org_id == DEFAULT_ORG {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                "requester_pair_source \"legacy_default\" is permitted only in a non-default \
                                 organization's org bundle"
                                    .into(),
                                "requester_pair_source",
                            );
                        }
                        if req.is_some() {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                "requester_pair_source is \"legacy_default\" but the agent.approval.requested \
                                 event is in this bundle; the source must be \"bundle\""
                                    .into(),
                                "requester_pair_source",
                            );
                        }
                        if let Some(field) = [
                            receipt.requester_pair.as_ref().map(|_| "requester_pair"),
                            receipt.requester_pair_ref.as_ref().map(|_| "requester_pair_ref"),
                            receipt.requested_id_source.as_ref().map(|_| "requested_id_source"),
                        ]
                        .into_iter()
                        .flatten()
                        .next()
                        {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                format!("carries {field} with requester_pair_source \"legacy_default\""),
                                field,
                            );
                        }
                        legacy_default_receipts += 1;
                    }
                    (Some(REQUESTER_PAIR_SOURCE_BUNDLE), Some(p)) => {
                        if receipt.requester_pair_ref.is_some() {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                "carries requester_pair_ref with requester_pair_source \"bundle\"".into(),
                                "requester_pair_ref",
                            );
                        }
                        let ev_id_source = requested_approval_id_and_source(p).map(|(_, s)| s);
                        if receipt.requested_id_source.as_deref() != ev_id_source {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                format!(
                                    "requested_id_source {:?} disagrees with the agent.approval.requested \
                                     event, which names the approval by {ev_id_source:?}",
                                    receipt.requested_id_source
                                ),
                                "requested_id_source",
                            );
                        }
                        let ev_requester_pair = ReceiptPair::from_event(p, "requested_by");
                        if receipt.requester_pair != ev_requester_pair {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                format!(
                                    "requester_pair {:?} disagrees with the agent.approval.requested event's \
                                     {ev_requester_pair:?}",
                                    receipt.requester_pair
                                ),
                                "requester_pair",
                            );
                        }
                        if receipt.org_id != DEFAULT_ORG
                            && receipt.requester_pair.is_none()
                            && receipt.resolver_pair.is_some()
                        {
                            partial_legacy_pair_receipts += 1;
                        }
                    }
                    (Some(REQUESTER_PAIR_SOURCE_BUNDLE), None) => {
                        return refuse_receipt(
                            verdict,
                            aid,
                            "receipt_event_mismatch",
                            "requester_pair_source is \"bundle\" but the agent.approval.requested event is \
                             not in this bundle"
                                .into(),
                            "requester_pair_source",
                        );
                    }
                    (Some(REQUESTER_PAIR_SOURCE_LEDGER), Some(_)) => {
                        return refuse_receipt(
                            verdict,
                            aid,
                            "receipt_event_mismatch",
                            "requester_pair_source is \"ledger\" but the agent.approval.requested event is \
                             in this bundle; the source must be \"bundle\""
                                .into(),
                            "requester_pair_source",
                        );
                    }
                    (Some(REQUESTER_PAIR_SOURCE_LEDGER), None) => {
                        let Some(pair_ref) = receipt.requester_pair_ref.as_ref() else {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                "requester_pair_source is \"ledger\" without a requester_pair_ref naming the \
                                 agent.approval.requested row"
                                    .into(),
                                "requester_pair_ref",
                            );
                        };
                        if let Some((code, detail)) = ledger_pair_ref_violation(class, events, pair_ref) {
                            return refuse_receipt(verdict, aid, code, detail, "requester_pair_ref");
                        }
                        if !matches!(
                            receipt.requested_id_source.as_deref(),
                            Some(REQUESTED_ID_BY_APPROVAL_ID | REQUESTED_ID_BY_REF_ID)
                        ) {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                format!(
                                    "requested_id_source {:?} is not \"approval_id\" or \"ref_id\"; format \
                                     {format:?} requires one",
                                    receipt.requested_id_source
                                ),
                                "requested_id_source",
                            );
                        }
                        requester_pair_asserted += 1;
                        if receipt.org_id != DEFAULT_ORG
                            && receipt.requester_pair.is_none()
                            && receipt.resolver_pair.is_some()
                        {
                            partial_legacy_pair_receipts += 1;
                        }
                    }
                    (other, _) => {
                        return refuse_receipt(
                            verdict,
                            aid,
                            "receipt_event_mismatch",
                            format!(
                                "requester_pair_source {other:?} is not \"bundle\", \"ledger\", or \
                                 \"legacy_default\"; format {format:?} requires one"
                            ),
                            "requester_pair_source",
                        );
                    }
                }
            }
            let expected = receipt_resolver_is_requester_source(
                receipt.requester_pair.as_ref(),
                receipt.resolver_pair.as_ref(),
                &receipt.requester.label,
                &receipt.resolver.label,
            );
            if receipt.resolver_is_requester_source.as_deref() != Some(expected) {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_event_mismatch",
                    format!(
                        "resolver_is_requester_source {:?} disagrees with the pairs and labels present, which \
                         decide by {expected:?}",
                        receipt.resolver_is_requester_source
                    ),
                    "resolver_is_requester_source",
                );
            }
            match expected {
                RESOLVER_IS_REQUESTER_BY_LABEL => decided_by_label += 1,
                RESOLVER_IS_REQUESTER_BY_SNAPSHOT => decided_by_snapshot += 1,
                _ => {}
            }
        }
        let both_pairs = receipt.requester_pair.is_some() && receipt.resolver_pair.is_some();
        if let Some(computed) = receipt_resolver_is_requester(
            receipt.requester_pair.as_ref(),
            receipt.resolver_pair.as_ref(),
            &receipt.requester.label,
            &receipt.resolver.label,
        ) && computed != receipt.resolver_is_requester
        {
            let detail = if both_pairs {
                format!(
                    "resolver_is_requester {} disagrees with the pairs (resolver {:?}, requester {:?})",
                    receipt.resolver_is_requester, receipt.resolver_pair, receipt.requester_pair
                )
            } else {
                format!(
                    "resolver_is_requester {} disagrees with the labels (resolver {:?}, requester {:?})",
                    receipt.resolver_is_requester, receipt.resolver.label, receipt.requester.label
                )
            };
            return refuse_receipt(verdict, aid, "receipt_event_mismatch", detail, "resolver_is_requester");
        }
        if receipt.decision == "approved"
            && (receipt.resolver.kind != "human" || receipt.resolver.label.trim().is_empty())
        {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_resolver_not_human",
                format!(
                    "approved decision requires resolver kind=\"human\" with non-empty label, got kind={:?} label={:?}",
                    receipt.resolver.kind, receipt.resolver.label
                ),
                "resolver",
            );
        }

        let in_force = timeline.in_force_at(Some(ev_idx), &ev.created_at);
        let citation_bound = match in_force {
            None => policy_absence_provable,
            Some((rev, bound)) => {
                bound && bound_policies.contains(&("policy".to_string(), rev)) && unbroken(rev, ev_idx)
            }
        };
        if !citation_bound {
            policy_asserted += 1;
        }
        if receipt.policy_revision != in_force.map(|(rev, _)| rev) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_policy_mismatch",
                format!(
                    "cites policy revision {:?}, but the revision in force when the decision was recorded is {:?}",
                    receipt.policy_revision,
                    in_force.map(|(rev, _)| rev)
                ),
                "policy_revision",
            );
        }
        let pol = in_force.and_then(|(rev, _)| policy_by_rev.get(&rev).copied());
        let digest_ok = match (pol, receipt.policy_digest.as_deref()) {
            (Some(p), Some(d)) => d.eq_ignore_ascii_case(&p.document_sha256),
            (None, None) => true,
            _ => false,
        };
        if !digest_ok {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_policy_digest_mismatch",
                "policy_digest disagrees with the policy in force".into(),
                "policy_digest",
            );
        }

        for cov in &receipt.covers {
            let ok = artifact_index.get(&(cov.id.as_str(), cov.revision)).is_some_and(|a| {
                a.sha256.eq_ignore_ascii_case(&cov.sha256)
                    && a.release_status == RELEASE_RELEASED
                    && a.approval_id == Some(aid)
            });
            if !ok {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_covers_mismatch",
                    format!(
                        "covers ({}, rev {}, sha256 {}), which does not match a released artifact in artifacts/index.json",
                        cov.id, cov.revision, cov.sha256
                    ),
                    "covers",
                );
            }
        }
    }

    if (legacy_default_receipts as u64) > withheld_default {
        verdict.integrity = Claim::new(
            Status::Refused,
            format!(
                "{legacy_default_receipts} receipt(s) claim requester_pair_source \
                 {REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT:?}, exceeding {CLASS_APPROVALS_IN_DEFAULT_LEDGER} \
                 ({withheld_default})"
            ),
        );
        verdict.set_refuse(
            "receipt_event_mismatch",
            format!(
                "{legacy_default_receipts} receipt(s) claim requester_pair_source \
                 {REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT:?}, which exceeds \
                 withheld.classes[{CLASS_APPROVALS_IN_DEFAULT_LEDGER:?}] ({withheld_default})"
            ),
            Some(json!({
                "field": "requester_pair_source",
                "legacy_default_receipts": legacy_default_receipts,
                "withheld_default": withheld_default,
            })),
        );
        return Err(());
    }

    for (&raw_aid, &idx) in &latest {
        if !matched_raw.contains(&raw_aid) {
            let ev = &events[idx];
            verdict.integrity =
                Claim::new(Status::Refused, format!("missing approval receipt for approval {raw_aid}"));
            verdict.set_refuse(
                "cross_link_missing_receipt",
                format!(
                    "agent.approval.resolved event for approval {raw_aid} has no matching approval receipt"
                ),
                Some(json!({ "approval_id": raw_aid, "seq": ev.seq, "org_seq": ev.org_seq })),
            );
            return Err(());
        }
    }

    let reusable_ids = reusable_approval_ids(events);
    let mut approves = 0usize;
    let mut owner_self_approves = 0usize;
    let mut approves_bound = 0usize;
    let mut approves_by_pair = 0usize;
    let mut pair_missing_resolver = 0usize;
    let mut pair_missing_requester = 0usize;
    let mut label_agreed_pair_differed = 0usize;
    let mut sod_policy_governed = 0usize;
    let mut asserted_notes: BTreeSet<&'static str> = BTreeSet::new();
    for (raw_aid, idxs) in &history.resolved {
        let receipt = receipt_for_raw.get(raw_aid).copied();
        let requested_label = history
            .requested
            .get(raw_aid)
            .and_then(|i| history.payloads[i].get("requested_by"))
            .and_then(Value::as_str);
        let requested_pair =
            history.requested.get(raw_aid).and_then(|i| pair_of(&history.payloads[i], "requested_by"));
        for idx in idxs {
            let p = &history.payloads[idx];
            if p.get("decision").and_then(Value::as_str).map(normalize_decision).as_deref()
                != Some("approved")
            {
                continue;
            }
            approves += 1;
            let resolver = p.get("resolved_by").and_then(Value::as_str);
            let requester = requested_label
                .or_else(|| receipt.map(|r| r.requester.label.as_str()).filter(|l| *l != LABEL_PLACEHOLDER));
            let resolver_pair = pair_of(p, "resolved_by");
            let by_pair = match (resolver_pair, requested_pair) {
                (Some(a), Some(b)) => Some(a == b),
                _ => None,
            };
            let same = match by_pair {
                Some(same) => same,
                None => match (resolver, requester) {
                    (Some(a), Some(b)) => labels_equal(a, b),
                    _ => receipt.is_some_and(|r| r.resolver_is_requester && idxs.last() == Some(idx)),
                },
            };
            if same {
                if owner_dispatch_self_approval_permitted(
                    &events[*idx],
                    *idx,
                    p,
                    *raw_aid,
                    receipt,
                    bundle_org_id,
                    &reusable_ids,
                    policy_revisions,
                    timeline,
                ) {
                    owner_self_approves += 1;
                } else {
                    let aid = receipt.map_or(*raw_aid, |r| r.approval_id);
                    verdict.separation_of_duties = Claim::new(
                        Status::Refused,
                        format!("approval {aid}: an approve was resolved by its requester"),
                    );
                    verdict.set_refuse(
                        "receipt_sod_violation",
                        format!(
                            "approval {aid} was approved by its own requester {:?} (separation of duties)",
                            resolver.unwrap_or("[redacted-label]")
                        ),
                        Some(json!({ "approval_id": aid, "field": "resolver" })),
                    );
                    return Err(());
                }
            }
            let ev_time = &events[*idx].created_at;
            let in_force = timeline.in_force_at(Some(*idx), ev_time);
            let policy_bound = match in_force {
                None => policy_absence_provable,
                Some((rev, bound)) => {
                    bound && bound_policies.contains(&("policy".to_string(), rev)) && unbroken(rev, *idx)
                }
            };
            let tool = p.get("tool").and_then(Value::as_str).unwrap_or("");
            if in_force
                .and_then(|(rev, _)| policy_by_rev.get(&rev))
                .is_some_and(|r| r.sod_tools.iter().any(|t| t == tool))
            {
                sod_policy_governed += 1;
            }
            if resolver.is_none() {
                asserted_notes.insert("resolver label not recorded in the ledger (ORG-EVENT-DEFAULT)");
            }
            if requested_label.is_none() {
                asserted_notes
                    .insert("requester label not bound to an agent.approval.requested event in this bundle");
            }
            if !policy_bound {
                asserted_notes
                    .insert("policy in force not bound to an agent.config.revision event in this bundle");
            }
            if resolver.is_some() && requested_label.is_some() && policy_bound {
                approves_bound += 1;
            }
            match by_pair {
                Some(_) => approves_by_pair += 1,
                None => {
                    if resolver_pair.is_none() {
                        pair_missing_resolver += 1;
                    }
                    if requested_pair.is_none() {
                        pair_missing_requester += 1;
                    }
                }
            }
            if by_pair == Some(false) && resolver.zip(requester).is_some_and(|(a, b)| labels_equal(a, b)) {
                label_agreed_pair_differed += 1;
            }
        }
    }

    verdict.receipts = if withheld_default > 0 && receipts.is_empty() {
        Claim::new(
            Status::Unverified,
            format!(
                "not covered: organization {:?} has {withheld_default} resolved approval(s) in the default \
                 organization's ledger (ORG-EVENT-DEFAULT), withheld as {CLASS_APPROVALS_IN_DEFAULT_LEDGER}; \
                 this org bundle carries none of its approvals",
                bundle_org_id.unwrap_or_default()
            ),
        )
    } else if withheld_default > 0 {
        Claim::new(
            Status::Unverified,
            format!(
                "incomplete: {} receipt(s) bound to hash-verified agent.approval.resolved events, but \
                 {withheld_default} approval(s) in this window still have request or resolution events in the \
                 default organization's ledger (withheld as {CLASS_APPROVALS_IN_DEFAULT_LEDGER})",
                receipts.len()
            ),
        )
    } else if receipts.is_empty() {
        Claim::new(Status::NotApplicable, "no approval resolution in clear in this bundle")
    } else {
        let mut base = format!(
            "{} receipt(s) bound to hash-verified agent.approval.resolved events (tool, decision, transport, \
             expiry, action digest, decision time{}); hub-asserted: resolver kind, requester kind, \
             request_digest, run_id/attempt",
            receipts.len(),
            if resolver_asserted == 0 { ", resolver label" } else { "" }
        );
        if requester_pair_asserted > 0 {
            base.push_str(&format!(
                ", and the requester pair of {requester_pair_asserted} receipt(s) whose \
                 agent.approval.requested event is not in this bundle (requester_pair_source \"ledger\")"
            ));
        }
        if decided_by_label > 0 {
            base.push_str(&format!(
                "; resolver_is_requester decided by label for {decided_by_label} receipt(s) (a pair is \
                 missing; the resolver kind follows the labels)"
            ));
        }
        if decided_by_snapshot > 0 {
            base.push_str(&format!(
                "; resolver_is_requester decided by the checkpoint's recorded fact for {decided_by_snapshot} \
                 receipt(s) (a pair is missing and a label is redacted)"
            ));
        }
        if resolver_asserted > 0 || policy_asserted > 0 || partial_legacy_pair_receipts > 0 {
            let mut extra = Vec::new();
            if resolver_asserted > 0 || policy_asserted > 0 {
                extra.push(format!(
                    "{resolver_asserted} resolver label(s) the ledger does not record (ORG-EVENT-DEFAULT) and \
                     {policy_asserted} policy citation(s) the bundle cannot prove (an unbound revision, or no \
                     revision in force outside a bundle that starts at genesis)"
                ));
            }
            if partial_legacy_pair_receipts > 0 {
                extra.push(format!(
                    "{partial_legacy_pair_receipts} receipt(s) carry a verified resolver pair without a \
                     recorded requester pair from a pre-migration request (pair_missing_requester)"
                ));
            }
            Claim::new(Status::HubAsserted, format!("{base}; also hub-asserted: {}", extra.join("; ")))
        } else {
            Claim::new(Status::Verified, base)
        }
    };

    verdict.separation_of_duties = if withheld_default > 0 && receipts.is_empty() {
        Claim::new(Status::NotApplicable, "no approvals of this organization are in an org bundle")
    } else if approves == 0 {
        Claim::new(Status::NotApplicable, "no approve resolution in clear in this bundle")
    } else if owner_self_approves > 0 {
        let independent = approves - owner_self_approves;
        let mut msg = if independent == 0 {
            format!(
                "{approves} approve resolution(s): {owner_self_approves} dispatch_task approval(s) \
                 {OWNER_SELF_APPROVED_PHRASE}; hub-owner identity cannot be proven from the bundle alone"
            )
        } else {
            format!(
                "{approves} approve resolution(s): {independent} independent, {owner_self_approves} \
                 dispatch_task approval(s) {OWNER_SELF_APPROVED_PHRASE}; hub-owner identity cannot be \
                 proven from the bundle alone"
            )
        };
        let mut caveats: Vec<String> = Vec::new();
        if approves_bound < approves {
            caveats.push(format!("{} with a label or the policy unbound", approves - approves_bound));
        }
        if withheld_default > 0 {
            caveats.push(format!(
                "{withheld_default} pre-migration approval(s) in this window still reference the default \
                 organization's ledger ({CLASS_APPROVALS_IN_DEFAULT_LEDGER})"
            ));
        }
        caveats.extend(asserted_notes.into_iter().map(str::to_string));
        if !caveats.is_empty() {
            msg.push_str("; ");
            msg.push_str(&caveats.join("; "));
        }
        Claim::new(Status::HubAsserted, msg)
    } else if withheld_default == 0
        && approves_bound == approves
        && approves_by_pair == approves
        && label_agreed_pair_differed == 0
    {
        Claim::new(
            Status::Verified,
            format!(
                "{approves} approve resolution(s): the verified (kind, id) pairs differ (the hub invariant), both \
                 pairs recorded in hash-verified approval events, both labels bound and the policy in force bound \
                 to its agent.config.revision event; {sod_policy_governed} also named by a policy \
                 separation-of-duties rule"
            ),
        )
    } else {
        let mut missing: Vec<String> = Vec::new();
        if approves_by_pair > 0 {
            missing.push(format!("{approves_by_pair} of them compared by pair"));
        }
        if pair_missing_resolver > 0 {
            missing.push(format!("{pair_missing_resolver} without a recorded resolver pair"));
        }
        if pair_missing_requester > 0 {
            missing.push(format!("{pair_missing_requester} without a recorded requester pair"));
        }
        if approves_bound < approves {
            missing.push(format!("{} with a label or the policy unbound", approves - approves_bound));
        }
        if label_agreed_pair_differed > 0 {
            missing.push(format!(
                "{label_agreed_pair_differed} where the labels agree but the pairs name different principals; \
                 the pair decides and no violation is reported"
            ));
        }
        if withheld_default > 0 {
            missing.push(format!(
                "{withheld_default} pre-migration approval(s) in this window still reference the default \
                 organization's ledger ({CLASS_APPROVALS_IN_DEFAULT_LEDGER})"
            ));
        }
        missing.extend(asserted_notes.into_iter().map(str::to_string));
        Claim::new(
            Status::HubAsserted,
            format!(
                "{approves} approve resolution(s) show resolver != requester, not verified: {}",
                missing.join("; ")
            ),
        )
    };
    Ok(())
}

fn refuse_trace(
    verdict: &mut Verdict,
    art: &ArtifactEntry,
    reason: &str,
    field: &str,
    detail: String,
) -> Result<(), ()> {
    verdict.integrity = Claim::new(Status::Refused, format!("artifact {}: {detail}", art.id));
    verdict.set_refuse(
        reason,
        format!("artifact {} rev {}: {detail}", art.id, art.revision),
        Some(json!({ "artifact_id": art.id, "revision": art.revision, "field": field })),
    );
    Err(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_artifact_traces(
    verdict: &mut Verdict,
    class: Class,
    bundle_org_id: Option<&str>,
    events: &[Event],
    artifacts: &[ArtifactEntry],
    timeline: &PolicyTimeline,
    receipts: &BTreeMap<i64, Receipt>,
    policy_revisions: &[PolicyRevision],
    withheld: &Withheld,
    complete_from_genesis: bool,
) -> Result<(), ()> {
    let history = ApprovalHistory::build(events);
    let bound_policies = policy_ledger_bindings(verdict, events, policy_revisions)?;
    let stubs_before = stub_prefix(events);
    let mut policy_unbound = 0usize;

    let mut content_rows: HashMap<i64, Vec<String>> = HashMap::new();
    for ev in events.iter().filter(|e| {
        e.hash_verified()
            && matches!(
                e.channel.as_str(),
                "agent.deliverable.release_authorized" | "agent.deliverable.tampered"
            )
    }) {
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        if let (Some(rid), Some(sha)) =
            (p.get("revision_id").and_then(Value::as_i64), p.get("sha256").and_then(Value::as_str))
        {
            content_rows.entry(rid).or_default().push(sha.to_ascii_lowercase());
        }
    }

    struct Revised {
        identity: String,
        rev_no: i64,
        deliverable_id: Option<i64>,
        task_id: Option<i64>,
        size: Option<i64>,
        created_at: String,
    }
    let mut revised: HashMap<i64, Revised> = HashMap::new();
    for ev in events.iter().filter(|e| e.hash_verified() && e.channel == "agent.deliverable.revised") {
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        if let (Some(rid), Some(rev_no), Some(identity)) = (
            p.get("revision_id").and_then(Value::as_i64),
            p.get("rev_no").and_then(Value::as_i64),
            p.get("identity").and_then(Value::as_str),
        ) {
            revised.entry(rid).or_insert(Revised {
                identity: identity.to_ascii_lowercase(),
                rev_no,
                deliverable_id: p.get("deliverable_id").and_then(Value::as_i64),
                task_id: p.get("task_id").and_then(Value::as_i64),
                size: p.get("size_bytes").and_then(Value::as_i64),
                created_at: ev.created_at.clone(),
            });
        }
    }
    let revised_pos = revised_event_positions(events);
    let all_releases = release_events(events);
    let mut releases_by_rid: HashMap<i64, Vec<&ReleaseEvent>> = HashMap::new();
    for e in &all_releases {
        if let Some(rid) = e.revision_id {
            releases_by_rid.entry(rid).or_default().push(e);
        }
    }

    let mut seen_revisions: HashSet<i64> = HashSet::new();
    let mut local_to_hub: HashMap<i64, i64> = HashMap::new();
    let mut hub_to_local: HashMap<i64, i64> = HashMap::new();
    let by_hash: HashMap<String, usize> = events
        .iter()
        .enumerate()
        .filter_map(|(i, e)| e.entry_hash.as_deref().map(|h| (h.to_ascii_lowercase(), i)))
        .collect();
    let receipt_raw: HashMap<i64, i64> = receipts
        .values()
        .filter_map(|r| {
            let idx = by_hash.get(&r.ledger.hash.to_ascii_lowercase())?;
            history
                .payloads
                .get(idx)?
                .get("approval_id")
                .and_then(Value::as_i64)
                .map(|raw| (r.approval_id, raw))
        })
        .collect();

    let mut unbound = 0usize;
    let mut released_without_run = 0usize;
    let is_non_default_org = class == Class::Org && bundle_org_id.is_some_and(|o| o != DEFAULT_ORG);
    let legacy_deliverables =
        withheld.classes.get(CLASS_DELIVERABLES_IN_DEFAULT_LEDGER).copied().unwrap_or(0);
    let legacy_approvals = withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER).copied().unwrap_or(0);
    let allow_not_provable = is_non_default_org && (legacy_deliverables > 0 || legacy_approvals > 0);

    for art in artifacts {
        if art.task_id <= 0 {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "task_id",
                format!("invalid task_id {}", art.task_id),
            );
        }
        if !is_strict_rfc3339(&art.recorded_at) {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "recorded_at",
                "recorded_at is not RFC 3339".into(),
            );
        }
        if !seen_revisions.insert(art.revision_id) {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "revision_id",
                format!("revision_id {} appears in more than one artifact entry", art.revision_id),
            );
        }
        let pos = revised_pos.get(&art.revision_id).copied();
        let in_force = timeline.in_force_at(pos, &art.recorded_at).map(|(rev, _)| rev);
        let tied =
            pos.is_none() && timeline.same_second_candidates(&art.recorded_at).contains(&art.policy_revision);
        let citation_bound = match (art.policy_revision, pos) {
            (None, _) => complete_from_genesis,
            (Some(rev), Some(p)) => {
                timeline.in_force_at(Some(p), &art.recorded_at) == Some((rev, true))
                    && bound_policies.contains(&("policy".to_string(), rev))
                    && unbroken_citation(timeline, &stubs_before, rev, p)
            }
            (Some(_), None) => false,
        };
        if !citation_bound {
            policy_unbound += 1;
        }
        if art.policy_revision != in_force && !tied {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "policy_revision",
                format!(
                    "cites policy revision {:?}, but the revision in force at recorded_at is {in_force:?}",
                    art.policy_revision
                ),
            );
        }
        let has_run = art.run_id.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_attempt = art.attempt.is_some_and(|a| a > 0);
        if has_run != has_attempt || art.attempt.is_some_and(|a| a <= 0) {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "run_id",
                "must pair run_id with positive attempt".into(),
            );
        }

        let numeric_id = art.id.strip_prefix("deliverable:").and_then(|n| n.parse::<i64>().ok());
        let sha = art.sha256.to_ascii_lowercase();
        let rev_ev = revised.get(&art.revision_id);
        if let Some(r) = rev_ev
            && cmp_ts(&art.recorded_at, &r.created_at) != std::cmp::Ordering::Equal
        {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "recorded_at",
                format!(
                    "recorded_at {:?} is not its revised event's time {:?}",
                    art.recorded_at, r.created_at
                ),
            );
        }
        if class == Class::Org
            && let (Some(local), Some(hub)) = (numeric_id, rev_ev.and_then(|r| r.deliverable_id))
            && (*local_to_hub.entry(local).or_insert(hub) != hub
                || *hub_to_local.entry(hub).or_insert(local) != local)
        {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "revision_id",
                format!(
                    "revision_id {} belongs to a hub deliverable another artifact entry maps differently",
                    art.revision_id
                ),
            );
        }
        let bound = rev_ev.is_some_and(|r| {
            r.identity == sha
                && r.rev_no == art.revision
                && r.size.is_none_or(|sz| sz == art.size)
                && (class != Class::Hub || (r.deliverable_id == numeric_id && r.task_id == Some(art.task_id)))
        });
        if !bound {
            unbound += 1;
        }

        let matching: Vec<&ReleaseEvent> = releases_by_rid.get(&art.revision_id).cloned().unwrap_or_default();
        if let Some(bad) = matching
            .iter()
            .find(|e| e.sha256 != sha || (class == Class::Hub && e.deliverable_id != numeric_id))
        {
            return refuse_trace(
                verdict,
                art,
                "release_not_bound",
                "revision_id",
                format!(
                    "the release event for revision_id {} names sha256 {} / deliverable {:?}, not this artifact",
                    art.revision_id, bad.sha256, bad.deliverable_id
                ),
            );
        }
        if let Some(bad) = content_rows.get(&art.revision_id).and_then(|v| v.iter().find(|s| **s != sha)) {
            return refuse_trace(
                verdict,
                art,
                "release_not_bound",
                "revision_id",
                format!(
                    "an authorize or tamper row for revision_id {} names sha256 {bad}, not this artifact",
                    art.revision_id
                ),
            );
        }
        let state = release_state(&matching, &history);

        let expected_ok = match state {
            ReleaseState::Released(raw) => {
                art.release_status == RELEASE_RELEASED
                    && art.approval_id.and_then(|a| receipt_raw.get(&a)) == Some(&raw)
            }
            ReleaseState::Revoked => art.release_status == RELEASE_REVOKED,
            ReleaseState::ApprovalNotInBundle => {
                art.release_status == RELEASE_NOT_IN_BUNDLE
                    || (allow_not_provable && art.release_status == RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE)
            }
            ReleaseState::NoEvent if complete_from_genesis => art.release_status == RELEASE_UNRELEASED,
            ReleaseState::NoEvent => matches!(
                art.release_status.as_str(),
                RELEASE_UNRELEASED | RELEASE_NOT_IN_BUNDLE | RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE
            ),
        };
        if !expected_ok {
            let reason = match state {
                ReleaseState::Released(_) if art.release_status != RELEASE_RELEASED => "release_hidden",
                _ if art.release_status == RELEASE_RELEASED => "release_not_bound",
                _ => "release_status_mismatch",
            };
            return refuse_trace(
                verdict,
                art,
                reason,
                "release_status",
                format!(
                    "reports {:?}, but the bundle's hash-verified release and approval events give {state:?}",
                    art.release_status
                ),
            );
        }

        match art.release_status.as_str() {
            RELEASE_UNRELEASED
            | RELEASE_NOT_IN_BUNDLE
            | RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE
            | RELEASE_REVOKED => {
                if art.approval_id.is_some() {
                    return refuse_trace(
                        verdict,
                        art,
                        "broken_artifact_trace",
                        "release_status",
                        format!("carries approval_id but release_status is {:?}", art.release_status),
                    );
                }
                if art.release_status == RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE && !allow_not_provable {
                    return refuse_trace(
                        verdict,
                        art,
                        "broken_artifact_trace",
                        "release_status",
                        "not_provable_in_org_bundle is valid only in a non-default organization's org bundle \
                         with pre-migration default-ledger deliverable or approval events"
                            .into(),
                    );
                }
                continue;
            }
            RELEASE_RELEASED => {}
            other => {
                return refuse_trace(
                    verdict,
                    art,
                    "broken_artifact_trace",
                    "release_status",
                    format!("unknown release_status {other:?}"),
                );
            }
        }

        if !has_run {
            released_without_run += 1;
        }
        let Some(aid) = art.approval_id else {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "approval_id",
                "released artifact is missing approval_id".into(),
            );
        };
        let Some(receipt) = receipts.get(&aid) else {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "approval_id",
                format!("cites approval {aid}, absent from approvals/"),
            );
        };
        if !has_run && receipt.run_id.is_some() {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "run_id",
                format!("carries no run link, but approvals/{aid}.json names run {:?}", receipt.run_id),
            );
        }
        let covered = receipt.covers.iter().any(|c| {
            c.id == art.id && c.revision == art.revision && c.sha256.eq_ignore_ascii_case(&art.sha256)
        });
        if !covered {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "approval_id",
                format!("approvals/{aid}.json does not cover sha256 {}", art.sha256),
            );
        }
    }

    let in_scope = |ev: &Event| match class {
        Class::Hub => true,
        Class::Org => bundle_org_id.is_some_and(|o| o == ev.org_id),
    };
    let mut required: Vec<i64> = Vec::new();
    for ev in events.iter() {
        if !ev.hash_verified() || !in_scope(ev) {
            continue;
        }
        if !matches!(
            ev.channel.as_str(),
            "agent.deliverable.revised"
                | "agent.deliverable.release_authorized"
                | "agent.deliverable.released"
                | "agent.deliverable.release_cancelled"
                | "agent.deliverable.tampered"
        ) {
            continue;
        }
        if let Ok(p) = parse_strict_json(&ev.payload)
            && let Some(rid) = p.get("revision_id").and_then(Value::as_i64)
        {
            required.push(rid);
        }
    }
    required.sort_unstable();
    required.dedup();
    let dropped: Vec<i64> = required.into_iter().filter(|rid| !seen_revisions.contains(rid)).collect();
    if !dropped.is_empty() {
        verdict.artifacts = Some(Claim::new(
            Status::Refused,
            format!(
                "artifacts/index.json is incomplete: {} revision id(s) named by hash-verified \
                 deliverable rows in this bundle have no index entry",
                dropped.len()
            ),
        ));
        verdict.set_refuse(
            "artifact_index_incomplete",
            format!(
                "artifacts/index.json has no entry for revision_id(s) {dropped:?}, which \
                 hash-verified agent.deliverable.revised, .release_authorized, .released, \
                 .release_cancelled or .tampered rows in this bundle name"
            ),
            Some(json!({ "file": "artifacts/index.json" })),
        );
        return Err(());
    }

    let mut notes = String::new();
    if released_without_run > 0 {
        notes += &format!(
            "; hub-asserted: {released_without_run} released artifact(s) carry no run link (a dispatch run is not \
             visible in the bundle)"
        );
    }
    if policy_unbound > 0 {
        notes += &format!("; hub-asserted: {policy_unbound} policy citation(s) the bundle cannot prove");
    }
    verdict.artifacts = Some(if is_non_default_org && legacy_deliverables > 0 {
        Claim::new(
            Status::Unverified,
            format!(
                "not covered: {legacy_deliverables} pre-migration deliverable revision(s) of this \
                 organization sit in the default ledger ({CLASS_DELIVERABLES_IN_DEFAULT_LEDGER}), so the \
                 index's {} entr{} cannot be checked for completeness",
                artifacts.len(),
                if artifacts.len() == 1 { "y" } else { "ies" }
            ),
        )
    } else if artifacts.is_empty() {
        Claim::new(Status::NotApplicable, "no artifact in this bundle")
    } else if unbound == 0 {
        Claim::new(
            if notes.is_empty() { Status::Verified } else { Status::HubAsserted },
            format!(
                "{} artifact revision(s) bound to hash-verified agent.deliverable.revised events (revision, sha256, \
                 size{}) and release state bound to agent.deliverable.released and approval events",
                artifacts.len(),
                if class == Class::Hub { ", deliverable and task ids" } else { "" }
            ) + &notes,
        )
    } else {
        Claim::new(
            Status::HubAsserted,
            format!(
                "{unbound} of {} artifact revision(s) are not bound to an agent.deliverable.revised event in this \
                 bundle (revision, sha256, size, ids); their index entries are hub-asserted",
                artifacts.len()
            ) + &notes,
        )
    });
    Ok(())
}

pub(crate) fn verify_evidence_rows(
    verdict: &mut Verdict,
    class: Class,
    events: &[Event],
    timeline: &PolicyTimeline,
    rows: &[EvidenceRow],
) -> Result<(), ()> {
    let mut seen = BTreeSet::new();
    let mut expected = Vec::new();
    for (pos, ev) in events.iter().enumerate() {
        if ev.redacted || !is_evidence_channel(&ev.channel) || !seen.insert(ev.ulid.clone()) {
            continue;
        }
        let Ok(parsed) = parse_strict_json(&ev.payload) else { continue };
        expected.push(derive_evidence_row(pos, ev, &parsed, timeline));
    }
    let stub_by_ulid: HashMap<&str, &Event> = events
        .iter()
        .filter(|ev| ev.redacted && ev.redacted_class.as_deref() == Some(CLASS_UNLISTED_PAYLOAD))
        .map(|ev| (ev.ulid.as_str(), ev))
        .collect();
    let refuse = |verdict: &mut Verdict, idx: usize, detail: String| {
        verdict.integrity = Claim::new(Status::Refused, format!("evidence row {}: {detail}", idx + 1));
        verdict.set_refuse(
            "evidence_row_mismatch",
            format!("evidence/rows.jsonl row {}: {detail}", idx + 1),
            Some(json!({ "file": "evidence/rows.jsonl", "line": idx + 1 })),
        );
        Err(())
    };
    let mut unredacted_rows: Vec<(usize, &EvidenceRow)> = Vec::new();
    let mut seen_client_ulids: BTreeSet<&str> = BTreeSet::new();
    for (idx, row) in rows.iter().enumerate() {
        if row.kind.starts_with("sdk.") {
            if !seen_client_ulids.insert(row.id.as_str()) {
                return refuse(verdict, idx, format!("duplicate client_asserted evidence row {}", row.id));
            }
            if !is_safe_label(&row.kind) {
                return refuse(
                    verdict,
                    idx,
                    format!("client_asserted kind {:?} is not a safe label", row.kind),
                );
            }
            if row.task_id.is_some()
                || row.run_id.is_some()
                || row.attempt.is_some()
                || row.policy_revision.is_some()
                || row.approval_id.is_some()
            {
                return refuse(
                    verdict,
                    idx,
                    format!("client_asserted row {} must not carry task/run/policy/approval fields", row.id),
                );
            }
            let labels_ok = match row.labels.as_slice() {
                [a, b] => a == "client_asserted" && b == "untrusted",
                [a, b, c] => {
                    a == "client_asserted"
                        && b == "untrusted"
                        && c.strip_prefix("author:").is_some_and(is_safe_label)
                }
                _ => false,
            };
            if !labels_ok {
                return refuse(
                    verdict,
                    idx,
                    format!("client_asserted row {} has invalid labels {:?}", row.id, row.labels),
                );
            }
            let Some(stub) = stub_by_ulid.get(row.id.as_str()) else {
                return refuse(
                    verdict,
                    idx,
                    format!(
                        "client_asserted row {} does not reference a redacted unlisted_payload ledger stub",
                        row.id
                    ),
                );
            };
            if stub.org_id != row.org_id || normalize_ts_utc(&stub.created_at) != row.created_at {
                return refuse(
                    verdict,
                    idx,
                    format!("client_asserted row {} does not match ledger stub metadata", row.id),
                );
            }
        } else {
            unredacted_rows.push((idx, row));
        }
    }
    if unredacted_rows.len() != expected.len() {
        return refuse(
            verdict,
            unredacted_rows.len().min(expected.len()),
            format!(
                "{} row(s) present, {} unredacted evidence event(s) in the ledger",
                unredacted_rows.len(),
                expected.len()
            ),
        );
    }
    for ((idx, row), want) in unredacted_rows.into_iter().zip(expected.iter()) {
        let ids_ok = match class {
            Class::Hub => row.task_id == want.task_id && row.approval_id == want.approval_id,
            Class::Org => {
                let approval_ok = match want.approval_id {
                    None => row.approval_id.is_none(),
                    Some(_) => row.approval_id.is_none_or(|a| a > 0),
                };
                let task_ok = match want.task_id {
                    None => row.task_id.is_none(),
                    Some(_) => row.task_id.is_none_or(|t| t > 0),
                };
                approval_ok && task_ok
            }
        };
        let rest_ok = row.id == want.id
            && row.kind == want.kind
            && row.org_id == want.org_id
            && row.run_id == want.run_id
            && row.attempt == want.attempt
            && row.policy_revision == want.policy_revision
            && row.labels == want.labels
            && row.created_at == want.created_at;
        if !ids_ok || !rest_ok {
            return refuse(verdict, idx, format!("does not match the ledger event {}", want.id));
        }
    }
    Ok(())
}

pub(crate) fn verify_computations(
    verdict: &mut Verdict,
    manifest: &Manifest,
    file_bytes: &BTreeMap<String, Vec<u8>>,
    events: &[Event],
) -> Result<(), ()> {
    let has_computations =
        matches!(manifest.format.as_str(), BUNDLE_FORMAT_V3 | BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5);
    let is_hex_64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());

    let defs: Vec<ComputationDefinition> = if has_computations {
        let Some(expected_count) = manifest.counts.computation_definitions else {
            verdict.integrity = Claim::new(
                Status::Refused,
                format!("{} manifest missing counts.computation_definitions", manifest.format),
            );
            verdict.computations = Some(verdict.integrity.clone());
            verdict.set_refuse(
                "count_mismatch",
                format!("{} manifest is missing counts.computation_definitions", manifest.format),
                Some(json!({ "field": "counts.computation_definitions" })),
            );
            return Err(());
        };
        let bytes = match file_bytes.get(COMPUTATION_DEFINITIONS_FILE) {
            Some(b) => b,
            None => {
                verdict.integrity = Claim::new(
                    Status::Refused,
                    format!("{COMPUTATION_DEFINITIONS_FILE} missing from {} bundle", manifest.format),
                );
                verdict.computations = Some(verdict.integrity.clone());
                verdict.set_refuse(
                    "invalid_computation_definitions",
                    format!("{COMPUTATION_DEFINITIONS_FILE} missing from {} bundle", manifest.format),
                    Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE })),
                );
                return Err(());
            }
        };
        let parsed: Vec<ComputationDefinition> = match parse_strict(bytes) {
            Ok(d) => d,
            Err(e) => {
                verdict.integrity =
                    Claim::new(Status::Refused, format!("invalid {COMPUTATION_DEFINITIONS_FILE}: {e}"));
                verdict.computations = Some(verdict.integrity.clone());
                verdict.set_refuse(
                    "invalid_computation_definitions",
                    format!("invalid {COMPUTATION_DEFINITIONS_FILE}: {e}"),
                    Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE })),
                );
                return Err(());
            }
        };
        if parsed.len() as u64 != expected_count {
            verdict.integrity = Claim::new(Status::Refused, "computation_definitions count mismatch");
            verdict.computations = Some(verdict.integrity.clone());
            verdict.set_refuse(
                "count_mismatch",
                format!(
                    "manifest counts.computation_definitions ({expected_count}) disagrees with \
                     {COMPUTATION_DEFINITIONS_FILE} ({})",
                    parsed.len()
                ),
                Some(json!({ "field": "counts.computation_definitions" })),
            );
            return Err(());
        }
        let mut seen = BTreeSet::new();
        for d in &parsed {
            if d.semantic_model.trim().is_empty()
                || d.semantic_model_version.trim().is_empty()
                || d.metric.trim().is_empty()
                || !is_hex_64(&d.computation_sha256)
            {
                verdict.integrity =
                    Claim::new(Status::Refused, "malformed entry in computations/definitions.json");
                verdict.computations = Some(verdict.integrity.clone());
                verdict.set_refuse(
                    "invalid_computation_definitions",
                    format!(
                        "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} has missing field or non-hex computation_sha256",
                        d.metric
                    ),
                    Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                );
                return Err(());
            }
            if manifest.class == Class::Org
                && d.org_id.as_deref().is_some_and(|o| manifest.org_id.as_deref() != Some(o))
            {
                verdict.computations =
                    Some(Claim::new(Status::Refused, "cross-org computation definition in org bundle"));
                verdict.set_refuse(
                    "computation_definition_mismatch",
                    format!(
                        "{COMPUTATION_DEFINITIONS_FILE} carries org_id {:?} in an org bundle for {:?}",
                        d.org_id, manifest.org_id
                    ),
                    Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                );
                return Err(());
            }
            for (field, ts) in
                [("published_at", d.published_at.as_deref()), ("stale_after", d.stale_after.as_deref())]
            {
                if let Some(ts) = ts
                    && !is_strict_rfc3339(ts)
                {
                    verdict.integrity = Claim::new(
                        Status::Refused,
                        format!("{COMPUTATION_DEFINITIONS_FILE} {field} is not strict RFC 3339"),
                    );
                    verdict.computations = Some(verdict.integrity.clone());
                    verdict.set_refuse(
                        "invalid_computation_definitions",
                        format!(
                            "{COMPUTATION_DEFINITIONS_FILE} metric {:?} {field} {ts:?} is not strict RFC 3339",
                            d.metric
                        ),
                        Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric, "field": field })),
                    );
                    return Err(());
                }
            }
            let key = (
                d.org_id.as_deref(),
                d.semantic_model_version.as_str(),
                d.metric.as_str(),
                d.computation_sha256.to_ascii_lowercase(),
            );
            if !seen.insert(key) {
                verdict.integrity =
                    Claim::new(Status::Refused, "duplicate entry in computations/definitions.json");
                verdict.computations = Some(verdict.integrity.clone());
                verdict.set_refuse(
                    "invalid_computation_definitions",
                    format!(
                        "{COMPUTATION_DEFINITIONS_FILE} contains duplicate entry for metric {:?} version {:?}",
                        d.metric, d.semantic_model_version
                    ),
                    Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                );
                return Err(());
            }
            match (&d.definition_canonical_json, &d.unavailable_reason) {
                (Some(_), Some(_)) => {
                    verdict.computations = Some(Claim::new(
                        Status::Refused,
                        "computation definition carries both definition_canonical_json and unavailable_reason",
                    ));
                    verdict.set_refuse(
                        "invalid_computation_definitions",
                        format!(
                            "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} carries both definition_canonical_json and unavailable_reason",
                            d.metric
                        ),
                        Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                    );
                    return Err(());
                }
                (None, None) => {
                    verdict.computations = Some(Claim::new(
                        Status::Refused,
                        "computation definition missing definition_canonical_json and unavailable_reason",
                    ));
                    verdict.set_refuse(
                        "computation_definition_mismatch",
                        format!(
                            "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} omits definition_canonical_json without an unavailable_reason",
                            d.metric
                        ),
                        Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                    );
                    return Err(());
                }
                (None, Some(reason)) => {
                    if !DEF_UNAVAILABLE_REASONS.contains(&reason.as_str()) {
                        verdict.computations = Some(Claim::new(
                            Status::Refused,
                            "computation definition has unknown unavailable_reason",
                        ));
                        verdict.set_refuse(
                            "invalid_computation_definitions",
                            format!(
                                "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} has unknown unavailable_reason {reason:?}",
                                d.metric
                            ),
                            Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                        );
                        return Err(());
                    }
                    if d.published_by_pair.is_some() {
                        verdict.computations = Some(Claim::new(
                            Status::Refused,
                            "unavailable computation definition must omit published_by_pair",
                        ));
                        verdict.set_refuse(
                            "computation_definition_mismatch",
                            format!(
                                "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} has unavailable_reason {reason:?} and must omit published_by_pair",
                                d.metric
                            ),
                            Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                        );
                        return Err(());
                    }
                    if reason == DEF_UNAVAILABLE_OTHER_ORGANIZATION
                        && (manifest.class != Class::Hub
                            || d.org_id.as_deref().is_none_or(|o| o == DEFAULT_ORG))
                    {
                        verdict.computations = Some(Claim::new(
                            Status::Refused,
                            "invalid other_organization unavailable_reason on computation definition",
                        ));
                        verdict.set_refuse(
                            "computation_definition_mismatch",
                            format!(
                                "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} uses other_organization outside a hub bundle non-default org",
                                d.metric
                            ),
                            Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                        );
                        return Err(());
                    }
                }
                (Some(canon), None) => {
                    if parse_strict_json(canon).is_err() {
                        verdict.computations = Some(Claim::new(
                            Status::Refused,
                            "computation definition_canonical_json is not strict JSON",
                        ));
                        verdict.set_refuse(
                            "computation_definition_mismatch",
                            format!(
                                "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} definition_canonical_json is not strict JSON",
                                d.metric
                            ),
                            Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                        );
                        return Err(());
                    }
                    let actual_sha = sha256_hex(canon.as_bytes());
                    if !actual_sha.eq_ignore_ascii_case(&d.computation_sha256) {
                        verdict.computations =
                            Some(Claim::new(Status::Refused, "computation definition hash mismatch"));
                        verdict.set_refuse(
                            "computation_definition_mismatch",
                            format!(
                                "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} sha256 ({actual_sha}) disagrees with computation_sha256 ({})",
                                d.metric, d.computation_sha256
                            ),
                            Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                        );
                        return Err(());
                    }
                }
            }
        }
        parsed
    } else {
        if manifest.counts.computation_definitions.is_some() {
            verdict.integrity =
                Claim::new(Status::Refused, "v1/v2 manifest carries v3 counts.computation_definitions");
            verdict.computations = Some(verdict.integrity.clone());
            verdict.set_refuse(
                "count_mismatch",
                "manifest counts.computation_definitions is only valid in ua.evidence.bundle.v3",
                Some(json!({ "field": "counts.computation_definitions" })),
            );
            return Err(());
        }
        Vec::new()
    };

    struct ReceiptMeta {
        pos: usize,
        entry_hash: String,
        computation_id: String,
        computation_sha256: String,
        semantic_model: String,
        semantic_model_version: String,
        params_digest: String,
        compiled_sql_sha256: String,
        result_commitment: String,
        as_of: String,
        org_id: String,
    }

    let mut stub_ulids: HashSet<&str> = HashSet::new();
    let mut receipts: BTreeMap<String, ReceiptMeta> = BTreeMap::new();
    let mut latest_verdict: BTreeMap<String, (bool, Option<String>)> = BTreeMap::new();
    let mut out_of_window_verdicts: Vec<String> = Vec::new();
    let mut unavailable_defs: BTreeSet<(String, String)> = BTreeSet::new();

    for (pos, ev) in events.iter().enumerate() {
        if ev.redacted {
            stub_ulids.insert(ev.ulid.as_str());
            continue;
        }
        if ev.entry_hash.is_none() || ev.channel != "agent.computation.executed" {
            continue;
        }
        let parsed = match parse_strict_json(&ev.payload) {
            Ok(v) => v,
            Err(e) => {
                verdict.computations =
                    Some(Claim::new(Status::Refused, format!("invalid computation receipt payload: {e}")));
                verdict.set_refuse(
                    "invalid_computation_payload",
                    format!("agent.computation.executed payload is not strict JSON: {e}"),
                    Some(json!({ "ulid": ev.ulid })),
                );
                return Err(());
            }
        };
        let req_str = |k: &str| parsed.get(k).and_then(Value::as_str);
        let (
            Some(computation_id),
            Some(computation_sha256),
            Some(semantic_model),
            Some(semantic_model_version),
            Some(metric),
            Some(params_digest),
            Some(compiled_sql_sha256),
            Some(result_commitment),
            Some(as_of),
            Some(org_id),
        ) = (
            req_str("computation_id"),
            req_str("computation_sha256"),
            req_str("semantic_model"),
            req_str("semantic_model_version"),
            req_str("metric"),
            req_str("params_digest"),
            req_str("compiled_sql_sha256"),
            req_str("result_commitment"),
            req_str("as_of"),
            req_str("org_id"),
        )
        else {
            verdict.computations =
                Some(Claim::new(Status::Refused, "agent.computation.executed missing required fields"));
            verdict.set_refuse(
                "invalid_computation_payload",
                "agent.computation.executed payload is missing required fields",
                Some(json!({ "ulid": ev.ulid })),
            );
            return Err(());
        };
        if ev.org_id != org_id {
            verdict.computations = Some(Claim::new(
                Status::Refused,
                "computation receipt envelope org_id disagrees with payload org_id",
            ));
            verdict.set_refuse(
                "computation_verdict_mismatch",
                format!(
                    "agent.computation.executed {} envelope org_id {:?} disagrees with payload org_id {:?}",
                    ev.ulid, ev.org_id, org_id
                ),
                Some(json!({ "ulid": ev.ulid })),
            );
            return Err(());
        }
        if has_computations {
            let matched = defs.iter().find(|d| {
                d.semantic_model == semantic_model
                    && d.semantic_model_version == semantic_model_version
                    && d.metric == metric
                    && d.computation_sha256.eq_ignore_ascii_case(computation_sha256)
                    && (d.org_id.is_none() || d.org_id.as_deref() == Some(ev.org_id.as_str()))
            });
            let Some(def) = matched else {
                verdict.computations = Some(Claim::new(
                    Status::Refused,
                    format!("computation definition missing for receipt {computation_id}"),
                ));
                verdict.set_refuse(
                    "computation_definition_missing",
                    format!(
                        "receipt {computation_id} references ({semantic_model}, {semantic_model_version}, {metric}, {computation_sha256}) which is missing from {COMPUTATION_DEFINITIONS_FILE}"
                    ),
                    Some(json!({ "ulid": ev.ulid, "computation_id": computation_id })),
                );
                return Err(());
            };
            if let Some(ref reason) = def.unavailable_reason {
                unavailable_defs.insert((metric.to_string(), reason.clone()));
            }
        }
        receipts.insert(
            ev.ulid.clone(),
            ReceiptMeta {
                pos,
                entry_hash: ev.entry_hash.clone().unwrap_or_default(),
                computation_id: computation_id.to_string(),
                computation_sha256: computation_sha256.to_string(),
                semantic_model: semantic_model.to_string(),
                semantic_model_version: semantic_model_version.to_string(),
                params_digest: params_digest.to_string(),
                compiled_sql_sha256: compiled_sql_sha256.to_string(),
                result_commitment: result_commitment.to_string(),
                as_of: as_of.to_string(),
                org_id: org_id.to_string(),
            },
        );
    }

    for (pos, ev) in events.iter().enumerate() {
        if ev.redacted || ev.entry_hash.is_none() {
            continue;
        }
        if matches!(ev.channel.as_str(), "agent.computation.verified" | "agent.computation.failed") {
            let is_verified = ev.channel == "agent.computation.verified";
            let parsed = match parse_strict_json(&ev.payload) {
                Ok(v) => v,
                Err(e) => {
                    verdict.computations = Some(Claim::new(
                        Status::Refused,
                        format!("invalid computation verdict payload: {e}"),
                    ));
                    verdict.set_refuse(
                        "invalid_computation_payload",
                        format!("{} payload is not strict JSON: {e}", ev.channel),
                        Some(json!({ "ulid": ev.ulid })),
                    );
                    return Err(());
                }
            };
            let req_str = |k: &str| parsed.get(k).and_then(Value::as_str);
            let (
                Some(receipt_ulid),
                Some(receipt_entry_hash),
                Some(computation_id),
                Some(computation_sha256),
                Some(semantic_model),
                Some(semantic_model_version),
                Some(params_digest),
                Some(compiled_sql_sha256),
                Some(result_commitment),
                Some(as_of),
                Some(org_id),
            ) = (
                req_str("receipt_ulid"),
                req_str("receipt_entry_hash"),
                req_str("computation_id"),
                req_str("computation_sha256"),
                req_str("semantic_model"),
                req_str("semantic_model_version"),
                req_str("params_digest"),
                req_str("compiled_sql_sha256"),
                req_str("result_commitment"),
                req_str("as_of"),
                req_str("org_id"),
            )
            else {
                verdict.computations =
                    Some(Claim::new(Status::Refused, format!("{} missing required fields", ev.channel)));
                verdict.set_refuse(
                    "invalid_computation_payload",
                    format!("{} payload is missing required fields", ev.channel),
                    Some(json!({ "ulid": ev.ulid })),
                );
                return Err(());
            };
            if ev.causal_parent_id.as_deref() != Some(receipt_ulid) || ev.org_id != org_id {
                verdict.computations = Some(Claim::new(
                    Status::Refused,
                    "computation verdict envelope disagrees with payload receipt_ulid or org_id",
                ));
                verdict.set_refuse(
                    "computation_verdict_mismatch",
                    format!(
                        "{} {} envelope (causal_parent_id={:?}, org_id={:?}) disagrees with payload (receipt_ulid={:?}, org_id={:?})",
                        ev.channel, ev.ulid, ev.causal_parent_id, ev.org_id, receipt_ulid, org_id
                    ),
                    Some(json!({ "ulid": ev.ulid, "receipt_ulid": receipt_ulid })),
                );
                return Err(());
            }
            if is_verified {
                let recompiled = req_str("recompiled_sql_sha256");
                let recomputed = req_str("recomputed_result_commitment");
                if !recompiled.is_some_and(|s| s.eq_ignore_ascii_case(compiled_sql_sha256))
                    || recomputed != Some(result_commitment)
                {
                    verdict.computations = Some(Claim::new(
                        Status::Refused,
                        "agent.computation.verified claims matching digests that disagree",
                    ));
                    verdict.set_refuse(
                        "computation_verdict_inconsistent",
                        format!(
                            "agent.computation.verified {} recompiled_sql_sha256 or recomputed_result_commitment disagrees with receipt digests",
                            ev.ulid
                        ),
                        Some(json!({ "ulid": ev.ulid, "receipt_ulid": receipt_ulid })),
                    );
                    return Err(());
                }
            }
            if stub_ulids.contains(receipt_ulid) {
                verdict.computations = Some(Claim::new(
                    Status::Refused,
                    "computation verdict references a redacted receipt stub",
                ));
                verdict.set_refuse(
                    "computation_receipt_redacted",
                    format!(
                        "{} {} references receipt_ulid {receipt_ulid} which appears as a redacted stub in this bundle",
                        ev.channel, ev.ulid
                    ),
                    Some(json!({ "ulid": ev.ulid, "receipt_ulid": receipt_ulid })),
                );
                return Err(());
            }
            if let Some(r) = receipts.get(receipt_ulid) {
                if r.pos >= pos {
                    verdict.computations = Some(Claim::new(
                        Status::Refused,
                        "computation verdict precedes its receipt in ledger order",
                    ));
                    verdict.set_refuse(
                        "computation_verdict_precedes_receipt",
                        format!("{} {} precedes receipt {receipt_ulid} in ledger order", ev.channel, ev.ulid),
                        Some(json!({ "ulid": ev.ulid, "receipt_ulid": receipt_ulid })),
                    );
                    return Err(());
                }
                let fields_match = ev.org_id == r.org_id
                    && r.entry_hash.eq_ignore_ascii_case(receipt_entry_hash)
                    && computation_id == r.computation_id
                    && computation_sha256.eq_ignore_ascii_case(&r.computation_sha256)
                    && semantic_model == r.semantic_model
                    && semantic_model_version == r.semantic_model_version
                    && params_digest == r.params_digest
                    && compiled_sql_sha256.eq_ignore_ascii_case(&r.compiled_sql_sha256)
                    && result_commitment == r.result_commitment
                    && cmp_ts(as_of, &r.as_of) == std::cmp::Ordering::Equal;
                if !fields_match {
                    verdict.computations = Some(Claim::new(
                        Status::Refused,
                        "computation verdict disagrees with its bound receipt",
                    ));
                    verdict.set_refuse(
                        "computation_verdict_mismatch",
                        format!(
                            "{} {} disagrees with bound receipt {receipt_ulid} (entry_hash, digests, or metadata mismatch)",
                            ev.channel, ev.ulid
                        ),
                        Some(json!({ "ulid": ev.ulid, "receipt_ulid": receipt_ulid })),
                    );
                    return Err(());
                }
                let mismatch = if is_verified { None } else { req_str("mismatch_code").map(str::to_string) };
                latest_verdict.insert(receipt_ulid.to_string(), (is_verified, mismatch));
            } else {
                out_of_window_verdicts.push(receipt_ulid.to_string());
            }
        }
    }

    if receipts.is_empty() && out_of_window_verdicts.is_empty() {
        verdict.computations =
            Some(Claim::new(Status::NotApplicable, "no attested computation receipts in bundle"));
        verdict.computations_detail = None;
        return Ok(());
    }

    let mut report =
        ComputationsReport { receipt_count: receipts.len() as u64, ..ComputationsReport::default() };
    let mut failed_ids = Vec::new();
    let mut unattested_ids = Vec::new();

    for (ulid, r) in &receipts {
        match latest_verdict.get(ulid) {
            Some((true, _)) => report.verified_count += 1,
            Some((false, code)) => {
                report.failed_count += 1;
                let code_key = code.clone().unwrap_or_else(|| "unknown".into());
                *report.mismatch_codes.entry(code_key).or_insert(0) += 1;
                failed_ids.push(r.computation_id.clone());
            }
            None => {
                report.unattested_count += 1;
                unattested_ids.push(r.computation_id.clone());
            }
        }
    }

    if !failed_ids.is_empty() {
        verdict.warnings.push(format!(
            "authentic failed computation verdict(s) recorded in bundle: {}",
            failed_ids.join(", ")
        ));
    }
    if !unattested_ids.is_empty() {
        verdict.warnings.push(format!(
            "unattested computation receipt(s) with no verdict in bundle window: {}",
            unattested_ids.join(", ")
        ));
    }
    if !out_of_window_verdicts.is_empty() {
        verdict.warnings.push(format!(
            "computation verdict(s) reference out-of-window receipt(s) (hub-asserted): {}",
            out_of_window_verdicts.join(", ")
        ));
    }
    if !unavailable_defs.is_empty() {
        let items: Vec<String> = unavailable_defs.iter().map(|(m, r)| format!("{m} ({r})")).collect();
        verdict.warnings.push(format!(
            "computation definition canonical JSON omitted for {} metric(s): {}",
            items.len(),
            items.join(", ")
        ));
    }

    verdict.computations = Some(
        if report.failed_count > 0 || report.unattested_count > 0 || !out_of_window_verdicts.is_empty() {
            Claim::new(
                Status::Unverified,
                format!(
                    "{} receipt(s): {} verified, {} failed, {} unattested ({} out-of-window verdict(s))",
                    report.receipt_count,
                    report.verified_count,
                    report.failed_count,
                    report.unattested_count,
                    out_of_window_verdicts.len()
                ),
            )
        } else if !unavailable_defs.is_empty() {
            Claim::new(
                Status::Partial,
                format!(
                    "all {} computation receipt(s) bound to hash-verified passing verdicts; {} definition snapshot(s) omitted with closed-enum unavailable_reason",
                    report.verified_count,
                    unavailable_defs.len()
                ),
            )
        } else {
            Claim::new(
                Status::Verified,
                format!(
                    "all {} computation receipt(s) bound to hash-verified passing verdicts{}",
                    report.verified_count,
                    if has_computations { " and verified definitions" } else { "" }
                ),
            )
        },
    );
    verdict.computations_detail = Some(report);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(seq: i64, redacted: bool, hash: &str) -> Event {
        Event {
            seq: Some(seq),
            org_seq: None,
            ulid: format!("u{seq}"),
            channel: if redacted { REDACTED_CHANNEL } else { "agent.approval.requested" }.into(),
            payload: "{}".into(),
            originator: None,
            episode_id: None,
            causal_parent_id: None,
            created_at: "2026-11-20T00:00:00Z".into(),
            dedupe_key: None,
            prev_hash: None,
            entry_hash: Some(hash.into()),
            org_id: DEFAULT_ORG.into(),
            hash_v: 2,
            redacted,
            redacted_class: None,
        }
    }

    fn pair_ref(seq: i64, hash: &str) -> ReceiptPairRef {
        ReceiptPairRef { seq: Some(seq), org_seq: None, head_hash: hash.into() }
    }

    /// #2889 condition: a ref into the window names a stub the bundle holds,
    /// by that stub's hash; anything else is refused.
    #[test]
    fn a_ref_into_the_window_must_name_a_held_stub_by_its_hash() {
        let events = [event(5, false, "aa"), event(6, true, "bb"), event(8, false, "dd")];
        let hub = Class::Hub;
        assert_eq!(ledger_pair_ref_violation(hub, &events, &pair_ref(6, "BB")), None);
        assert_eq!(ledger_pair_ref_violation(hub, &events, &pair_ref(3, "zz")), None);
        let code = |r: &ReceiptPairRef| ledger_pair_ref_violation(hub, &events, r).map(|(c, _)| c);
        assert_eq!(code(&pair_ref(6, "cc")), Some("receipt_event_mismatch"));
        assert_eq!(code(&pair_ref(5, "aa")), Some("receipt_event_mismatch"));
        assert_eq!(code(&pair_ref(9, "ee")), Some("receipt_event_mismatch"));
        assert_eq!(code(&pair_ref(7, "cc")), Some(REQUESTER_PAIR_UNAVAILABLE));
    }
}
