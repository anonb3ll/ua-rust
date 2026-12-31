//! The approval queue.
//!
//! A gated call either consumes a matching one-time pass (same tool, same
//! canonical arguments, same requester, approved by a different human within
//! the pass TTL), fails with a recorded denial, or parks as `pending`. A retry
//! of an identical pending request reuses the existing row.
//!
//! Approvals are tenant data (`organization.v1.tools.approvals`,
//! `approvals.v3.org_indexes`). An approval belongs to the organization of
//! its requester (the gate caller's `org_id`), and every match, read and
//! decision is scoped to one organization: a pass granted in one
//! organization never satisfies a gate in another, even for an identical
//! tool, payload and requester label, and another organization's approval
//! answers every reader exactly as a missing one.

use rusqlite::{OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{Caller, CallerProvenance, Config, UaError, UaResult};
use ua_store::{EventInput, Procedure, SchemaPart, WriteTx, ledger};

pub use ua_store::approvals::{current_caller_provenance, with_caller_provenance};

use crate::hub::Hub;
use crate::registry::{Registry, ToolCtx, blocking, tool};

tokio::task_local! {
    /// Server-verified session anchor bound to the current request transport
    /// (`cred:<credential_id>` from a verified `uas_` session credential or
    /// `mcp:<sid>` from `McpSessionRegistry::check_access`). Never populated
    /// from caller-supplied headers such as `X-UA-Session`.
    static VERIFIED_SESSION_ANCHOR: Option<String>;
}

/// Scope a server-verified session anchor over `f` for reusable approval passes
/// (`docs/approvals.md` §2.3, `#3185` Slice 1).
pub async fn with_verified_session_anchor<F: std::future::Future>(anchor: Option<String>, f: F) -> F::Output {
    VERIFIED_SESSION_ANCHOR.scope(anchor, f).await
}

/// Read the server-verified session anchor for the current async task, if any.
pub fn current_verified_session_anchor() -> Option<String> {
    VERIFIED_SESSION_ANCHOR.try_with(Clone::clone).ok().flatten()
}

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "approvals.v1",
    sql: "
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tool TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    requested_by TEXT,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','denied','consumed','revoked','expired')),
    reason TEXT,
    resolved_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT,
    consumed_at TEXT,
    run_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_lookup ON approvals(tool, status, requested_by);
",
};

/// `approvals.resolved_transport`: which adapter the latest decision on the
/// row came through (`ui`, `http`, `mcp`, `cli`, `stdio`, `internal`,
/// `slack`), so an approval made from chat is told apart from one made in
/// the Control Center. Evidence only: no rule reads it. NULL for rows
/// resolved before this part.
///
/// `resolved_by`, `resolved_at` and `resolved_transport` always describe the
/// **latest** decision: approve or deny, then a revoke (through
/// `approval_resolve` or the relay withdrawing its draft) overwrites them.
/// The earlier decision is not lost: each `approval_resolve` decision is an
/// `agent.approval.resolved` ledger event with its own `resolved_by` and
/// `transport`, and a relay withdrawal is a `relay.cancelled` event with its
/// `transport`.
pub const SCHEMA_V2: SchemaPart = SchemaPart {
    name: "approvals.v2",
    sql: "
ALTER TABLE approvals ADD COLUMN resolved_transport TEXT;
",
};

/// `organization.v1.tools.approvals`: `org_id` on `approvals` (existing rows
/// backfilled to the default organization) and its generated
/// `approvals_org_exists` / `approvals_org_immutable` triggers. No key
/// rebuild: the table's only key is an AUTOINCREMENT id, and the gate's
/// match on `(tool, payload, requested_by)` is a query key, which filters
/// on `org_id`. Applied after `organization.v1.store`.
pub const TENANT_PART: Procedure =
    ua_store::org::tenant_part("organization.v1.tools.approvals", &["approvals"]);

/// Pre-upgrade requests under a person's historical membership label have
/// no reliable requester kind. Keep those rows for the inbox and audit,
/// but require a newly bound request before the caller can act on one.
pub const LEGACY_REQUESTER_SCHEMA: SchemaPart = SchemaPart {
    name: "approvals.v4.legacy_requester",
    sql: "
ALTER TABLE approvals ADD COLUMN legacy_requester_ambiguous INTEGER NOT NULL DEFAULT 0;
ALTER TABLE approvals ADD COLUMN requested_by_unbound_human INTEGER NOT NULL DEFAULT 0;
UPDATE approvals SET legacy_requester_ambiguous = 1
WHERE requested_by_id IS NULL AND EXISTS (
    SELECT 1 FROM principal_names AS person
    WHERE person.org_id = approvals.org_id AND person.kind = 'user'
      AND person.label = approvals.requested_by COLLATE NOCASE
      AND (person.from_at IS NULL OR julianday(person.from_at) <= julianday(approvals.created_at))
      AND (person.to_at IS NULL OR julianday(person.to_at) >= julianday(approvals.created_at))
);
",
};

/// `approvals.v5.notice_queued`: when the hub queued the notify-only chat
/// notice for this pending approval. One mark per approval row is what keeps
/// an identical retry (which reuses the pending row) and every handler path
/// that returns the same `approval_id` to one notice.
pub const NOTICE_SCHEMA: SchemaPart = SchemaPart {
    name: "approvals.v5.notice_queued",
    sql: "
ALTER TABLE approvals ADD COLUMN notice_queued_at TEXT;
",
};

/// `approvals.v3.org_indexes`: indexes led by `org_id` for the gate's match
/// and the per-organization queue (`approval_pending`). Applied after
/// [`TENANT_PART`].
pub const ORG_INDEXES: SchemaPart = SchemaPart {
    name: "approvals.v3.org_indexes",
    sql: "
CREATE INDEX IF NOT EXISTS idx_approvals_org_lookup ON approvals(org_id, tool, status, requested_by);
CREATE INDEX IF NOT EXISTS idx_approvals_org_status ON approvals(org_id, status, id);
",
};

/// Refuse an organization `orgs` does not hold or holds as suspended,
/// before anything is read or written. The `org_exists` trigger fires only on
/// insert, so a gate that would only update rows (consume or expire a pass)
/// would otherwise pass.
pub(crate) fn require_org(c: &rusqlite::Connection, org: &str) -> UaResult<()> {
    ua_store::org::require_active_org(c, org, "no approval was changed")
}

/// The `originator` of a remaining `ORG-EVENT-DEFAULT` event for organization
/// `org` (still imported by non-approval families until their own migrations
/// complete): another organization's label is replaced with
/// [`NEUTRAL_ORIGINATOR`] when written into the default ledger.
pub(crate) fn ledger_originator(org: &str, label: &str) -> String {
    if org == ua_core::DEFAULT_ORG { label.to_string() } else { NEUTRAL_ORIGINATOR.to_string() }
}

/// Write a verified `(kind, id)` pair into an approval event payload.
///
/// Approval events are written to the approval's own organization ledger
/// (`docs/org-approval-events.md`), so whenever a caller carries a verified
/// `(kind, id)` principal pair both halves are written in clear; when a caller
/// carries none (a pre-membership identity or unbound actor), both keys are
/// omitted, which verifiers read as "not recorded".
fn put_pair(event: &mut Value, side: &str, pair: (Option<&str>, Option<&str>)) {
    let (Some(kind), Some(id)) = pair else {
        return;
    };
    event[format!("{side}_kind")] = json!(kind);
    event[format!("{side}_id")] = json!(id);
}

/// The originator recorded for another organization's approval events: the
/// label the hub's own system events (Slack, agent registry) already use.
pub const NEUTRAL_ORIGINATOR: &str = "system";

/// The caller's transport as stored and ledgered (`"slack"`, `"ui"`, ...).
pub(crate) fn transport_name(caller: &Caller) -> String {
    serde_json::to_value(caller.transport)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".into())
}

/// Result of the gate check for one call.
#[derive(Debug, Clone, PartialEq)]
pub enum GateOutcome {
    Pass { approval_id: i64 },
    Pending { approval_id: i64 },
    Denied { approval_id: i64, reason: Option<String> },
}

/// Canonical text form of arguments: sorted keys at every depth, no
/// whitespace ([`ua_core::canonical`], independent of serde_json's map order).
pub fn canonical_payload(args: &Value) -> String {
    ua_core::canonical::to_string(args)
}

/// The SHA-256 (hex) of the canonical form of an approval payload: what the
/// ledger events of an approval carry (`payload_sha256`, and on a refusal
/// `approved_payload_sha256` / `presented_payload_sha256`) so an auditor can
/// tie the request, the decision, the use and any refusal to one exact
/// payload without the ledger holding the payload itself.
///
/// The relay's message text leaves its approval once the approval is
/// decided; the text stays bound through the payload's `text_sha256`. Its
/// hash is therefore taken over the payload without the text fields, so it
/// is the same before and after the decision.
pub fn payload_sha256(tool: &str, payload: &Value) -> String {
    let form = if tool == crate::families::relay::TOOL {
        crate::families::relay::without_text(payload)
    } else {
        payload.clone()
    };
    canonical_sha256(&canonical_payload(&form))
}

/// SHA-256 (hex) of a canonical text.
pub(crate) fn canonical_sha256(canon: &str) -> String {
    hex::encode(Sha256::digest(canon.as_bytes()))
}

/// The top-level fields in which two payloads differ, by name, sorted. A
/// field present in only one of them counts.
pub fn changed_fields(approved: &Value, presented: &Value) -> Vec<String> {
    let empty = serde_json::Map::new();
    let a = approved.as_object().unwrap_or(&empty);
    let b = presented.as_object().unwrap_or(&empty);
    let mut keys: Vec<String> =
        a.keys().chain(b.keys()).filter(|k| a.get(*k) != b.get(*k)).cloned().collect();
    keys.sort();
    keys.dedup();
    keys
}

/// The ledger channel of a gated call refused because of its approval state.
pub const REFUSED: &str = "agent.approval.refused";

/// Why a gated call was refused because of its approval state: the
/// `reason` of an [`REFUSED`] event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalReason {
    /// The approval that covered the call has expired.
    Expired,
    /// An approval exists for this action, but the call's arguments,
    /// revision or target differ from what it bound.
    BindingChanged,
    /// The call names an approval that does not exist or can no longer be
    /// used (spent or revoked), or it needs one that was never given.
    NoMatchingApproval,
    /// A human denied exactly this call.
    Denied,
    /// The approval binds this action but not this mode of it (a forced
    /// merge, or a merge of an unfinished task, under a policy
    /// authorization that does not allow it).
    NotCovered,
    /// The approval may not be used by this caller, or its approver no
    /// longer holds the authority (see `detail`).
    NotEligible,
}

impl RefusalReason {
    pub fn code(self) -> &'static str {
        match self {
            RefusalReason::Expired => "expired",
            RefusalReason::BindingChanged => "binding_changed",
            RefusalReason::NoMatchingApproval => "no_matching_approval",
            RefusalReason::Denied => "denied",
            RefusalReason::NotCovered => "not_covered",
            RefusalReason::NotEligible => "not_eligible",
        }
    }
}

/// One refusal as [`refused`] ledgers it. It identifies what the refusal was
/// about without carrying it: ids, payload hashes and field names, never
/// payload content.
#[derive(Debug, Clone)]
pub struct Refusal {
    pub tool: String,
    pub reason: RefusalReason,
    /// The one-time approval involved, when there is one.
    pub approval_id: Option<i64>,
    /// The policy authorization involved, when there is one.
    pub authorization_id: Option<i64>,
    pub task_id: Option<i64>,
    /// [`payload_sha256`] of what the approval bound.
    pub approved_sha256: Option<String>,
    /// [`payload_sha256`] of what the refused call presented.
    pub presented_sha256: Option<String>,
    /// For `binding_changed`: the top-level fields that differ, by name.
    pub changed_fields: Vec<String>,
    /// The approval's status when it was not usable (`consumed`, `revoked`).
    pub approval_status: Option<String>,
    /// For `expired`: when the approval expired.
    pub expired_at: Option<String>,
    /// A short code refining the reason (`self_spend`, `authorizer_not_human`,
    /// `force`, `in_flight`).
    pub detail: Option<&'static str>,
    /// The tool the call came through, when it reached `tool` through another.
    pub via: Option<String>,
    /// Policy digest bound on the approval / authorization (`#3416`, `#3397` R4).
    pub approved_policy_sha256: Option<String>,
    /// Live policy digest evaluated at consume / spend time (`#3416`, `#3397` R4).
    pub presented_policy_sha256: Option<String>,
}

impl Refusal {
    pub fn new(tool: impl Into<String>, reason: RefusalReason) -> Self {
        Refusal {
            tool: tool.into(),
            reason,
            approval_id: None,
            authorization_id: None,
            task_id: None,
            approved_sha256: None,
            presented_sha256: None,
            changed_fields: Vec::new(),
            approval_status: None,
            expired_at: None,
            detail: None,
            via: None,
            approved_policy_sha256: None,
            presented_policy_sha256: None,
        }
    }

    pub fn approval(mut self, id: i64) -> Self {
        self.approval_id = Some(id);
        self
    }

    pub fn authorization(mut self, id: i64) -> Self {
        self.authorization_id = Some(id);
        self
    }

    pub fn task(mut self, id: Option<i64>) -> Self {
        self.task_id = id;
        self
    }

    pub fn hashes(mut self, approved: Option<String>, presented: Option<String>) -> Self {
        self.approved_sha256 = approved;
        self.presented_sha256 = presented;
        self
    }

    pub fn changed(mut self, fields: Vec<String>) -> Self {
        self.changed_fields = fields;
        self
    }

    pub fn status(mut self, status: impl Into<String>) -> Self {
        self.approval_status = Some(status.into());
        self
    }

    pub fn expired_at(mut self, at: Option<String>) -> Self {
        self.expired_at = at;
        self
    }

    pub fn detail(mut self, detail: &'static str) -> Self {
        self.detail = Some(detail);
        self
    }

    pub fn via(mut self, via: Option<&str>) -> Self {
        self.via = via.map(str::to_string);
        self
    }

    pub fn policy_hashes(mut self, approved: Option<String>, presented: Option<String>) -> Self {
        self.approved_policy_sha256 = approved;
        self.presented_policy_sha256 = presented;
        self
    }

    fn payload(&self, requested_by: &str) -> Value {
        let mut out = json!({
            "tool": self.tool,
            "reason": self.reason.code(),
            "requested_by": requested_by,
        });
        let fields: [(&str, Option<Value>); 12] = [
            ("approval_id", self.approval_id.map(Value::from)),
            ("authorization_id", self.authorization_id.map(Value::from)),
            ("task_id", self.task_id.map(Value::from)),
            ("approved_payload_sha256", self.approved_sha256.clone().map(Value::from)),
            ("presented_payload_sha256", self.presented_sha256.clone().map(Value::from)),
            ("changed_fields", (!self.changed_fields.is_empty()).then(|| json!(self.changed_fields))),
            ("approval_status", self.approval_status.clone().map(Value::from)),
            ("expired_at", self.expired_at.clone().map(Value::from)),
            ("detail", self.detail.map(Value::from)),
            ("via", self.via.clone().map(Value::from)),
            ("approved_policy_sha256", self.approved_policy_sha256.clone().map(Value::from)),
            ("presented_policy_sha256", self.presented_policy_sha256.clone().map(Value::from)),
        ];
        for (k, v) in fields {
            if let Some(v) = v {
                out[k] = v;
            }
        }
        out
    }
}

/// Ledger one refusal of `requested_by`'s call as an [`REFUSED`] event. The
/// event survives the refused call: appended with
/// [`ledger::append_surviving`], it is recorded even when the call's write
/// transaction then fails and rolls back. `dedupe` makes a repeat of the
/// same refusal fact (one expiry) a no-op. `org` is the organization of the
/// approval or authorization the refusal is about (for an approval, its
/// requester's).
pub fn refused(
    tx: &mut WriteTx<'_>,
    org: &str,
    requested_by: &str,
    r: &Refusal,
    dedupe: Option<String>,
) -> UaResult<()> {
    let mut payload = r.payload(requested_by);
    ua_store::approvals::put_provenance_event_fields(&mut payload, tx.caller_provenance());
    let mut input = EventInput::new(org, REFUSED, payload).by(requested_by);
    if let Some(k) = dedupe {
        input = input.dedupe(k);
    }
    ledger::append_surviving(tx, input)?;
    Ok(())
}

/// [`refused`] in a write of its own, for a refusal decided before any
/// write transaction was opened.
pub async fn refused_now(hub: &crate::Hub, org: &str, requested_by: &str, r: Refusal) -> UaResult<()> {
    let (org, who) = (org.to_string(), requested_by.to_string());
    hub.db().write_async(move |tx| refused(tx, &org, &who, &r, None)).await
}

/// A live pass for the same action bound to other values: what
/// [`stale_pass`] finds.
#[derive(Debug, Clone, PartialEq)]
pub struct Stale {
    pub approval_id: i64,
    /// The top-level fields in which the call differs from the pass.
    pub changed: Vec<String>,
    /// [`payload_sha256`] of the pass's payload.
    pub approved_sha256: String,
}

/// Live passes [`stale_pass`] looks at, newest first.
const STALE_SCAN: i64 = 200;

/// An approval requester's kind and verified id. Only non-person callers
/// may use approval rows that predate verified requester references.
pub fn requester_pair(
    c: &rusqlite::Connection,
    caller: &Caller,
) -> UaResult<(Option<&'static str>, Option<String>)> {
    if let Some(id) = ua_org::authz::person_user_id(caller) {
        return Ok((Some("user"), Some(id.to_owned())));
    }
    if ua_org::authz::ordinary_person(caller) {
        return Err(UaError::denied(
            "approval_requester_unbound",
            "a member needs a verified user reference to request approval",
        ));
    }
    if ua_org::authz::human(caller) {
        let member = ua_store::people::membership_by_name(c, &caller.org_id, &caller.label)?;
        let tombstones = ua_store::people::tombstones(c)?;
        let id = member
            .filter(|m| {
                tombstones
                    .iter()
                    .any(|t| t.user_id == m.user_id && t.label.eq_ignore_ascii_case(&caller.label))
            })
            .map(|m| m.user_id);
        return Ok((Some("user"), id));
    }
    let (kind, id) = caller.actor_pair(&caller.label);
    Ok((kind, id.map(str::to_owned)))
}

/// The newest live (approved, unexpired, unconsumed) pass of the requester
/// `(label, agent id)` (the id when the caller is a verified agent; matched
/// as in [`gate_via`]) in organization `org` for `tool` that agrees with `presented` on every `subject` field (the
/// same task, say) but differs from it elsewhere: the human approved this
/// action for other values (an older head, another target). `None` when
/// there is none, or when `subject` is empty.
pub fn stale_pass(
    c: &rusqlite::Connection,
    cfg: &Config,
    org: &str,
    (requester, requester_kind, requester_id): (&str, Option<&str>, Option<&str>),
    tool: &str,
    presented: &Value,
    subject: &[&str],
) -> UaResult<Option<Stale>> {
    stale_pass_for_grant(
        c,
        cfg,
        org,
        (requester, requester_kind, requester_id),
        None,
        tool,
        presented,
        subject,
    )
}

/// Like [`stale_pass`], scoped to `oauth_grant_digest` (`Some(digest)` for an
/// OAuth caller; `None` matches only non-OAuth rows with `NULL` digest).
#[allow(clippy::too_many_arguments)]
pub fn stale_pass_for_grant(
    c: &rusqlite::Connection,
    cfg: &Config,
    org: &str,
    (requester, requester_kind, requester_id): (&str, Option<&str>, Option<&str>),
    oauth_grant_digest: Option<&str>,
    tool: &str,
    presented: &Value,
    subject: &[&str],
) -> UaResult<Option<Stale>> {
    if subject.is_empty() {
        return Ok(None);
    }
    let mut stmt = c.prepare(
        "SELECT id, payload, resolved_at FROM approvals WHERE org_id = ?4 AND tool = ?1 \
         AND ((requested_by_id IS NOT NULL AND requested_by_kind = COALESCE(?6, 'agent') AND requested_by_id = ?5) \
             OR (requested_by_id IS NULL AND requested_by_kind IS NULL AND legacy_requester_ambiguous = 0 AND requested_by_unbound_human = (?6 IS 'user' AND ?5 IS NULL) AND (?6 IS NOT 'user' OR ?5 IS NULL) AND requested_by = ?2)) \
         AND requested_by_oauth_grant_digest IS ?7 \
         AND status = 'approved' ORDER BY id DESC LIMIT ?3",
    )?;
    let rows: Vec<(i64, String, Option<String>)> = stmt
        .query_map(
            params![tool, requester, STALE_SCAN, org, requester_id, requester_kind, oauth_grant_digest],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?
        .collect::<Result<_, _>>()?;
    for (id, text, resolved_at) in rows {
        if pass_expired(cfg, resolved_at.as_deref()) {
            continue;
        }
        let Ok(old) = serde_json::from_str::<Value>(&text) else { continue };
        if subject.iter().any(|k| old.get(*k).is_none() || old.get(*k) != presented.get(*k)) {
            continue;
        }
        let changed = changed_fields(&old, presented);
        if !changed.is_empty() {
            return Ok(Some(Stale { approval_id: id, changed, approved_sha256: payload_sha256(tool, &old) }));
        }
    }
    Ok(None)
}

/// When a pass resolved at `resolved_at` expires under the configured TTL.
pub(crate) fn pass_expires_at(cfg: &Config, resolved_at: Option<&str>) -> Option<String> {
    let ttl_s = (cfg.approval_pass_ttl_hours * 3600.0) as i64;
    resolved_at
        .and_then(ua_core::time::parse_ts)
        .and_then(|t| t.checked_add(jiff::SignedDuration::from_secs(ttl_s)).ok())
        .map(ua_core::time::format_ts)
}

pub(crate) fn pass_expired(cfg: &Config, resolved_at: Option<&str>) -> bool {
    let Some(ts) = resolved_at.and_then(ua_core::time::parse_ts) else { return true };
    let age_s = (jiff_now_s() - ts.as_second()) as f64;
    age_s > cfg.approval_pass_ttl_hours * 3600.0
}

fn jiff_now_s() -> i64 {
    ua_core::time::now_ms() / 1000
}

/// Resolve the caller's authoritative OAuth grant digest directly from
/// [`Caller::oauth`] (`#3425` Slice 2).
///
/// Approval matching never relies on an ambient task-local: a genuinely
/// non-OAuth caller (`caller.oauth.is_none()`) yields `Ok(None)` (`IS NULL`),
/// while an OAuth caller yields `Ok(Some(digest))` or fails closed with
/// `oauth_grant_missing` when its grant id or digest is missing, blank, or
/// malformed.
pub fn require_oauth_grant_digest(caller: &Caller) -> UaResult<Option<String>> {
    caller.oauth_grant_digest().map(|opt| opt.map(str::to_owned)).map_err(|code| {
        UaError::denied(
            code,
            "OAuth-authenticated request is missing a valid OAuth grant digest; refusing fail-closed",
        )
    })
}

/// Derive the authoritative [`ua_store::ledger::OAuthCallContext`] for ledger
/// provenance stamping from [`Caller::oauth`] (`#3425` Slice 2).
///
/// Fails closed with `oauth_grant_missing` before policy/approval when an OAuth
/// caller carries a missing, blank, or malformed grant id/digest. Returns
/// `Ok(None)` for genuinely non-OAuth callers.
pub fn oauth_context_for_caller(caller: &Caller) -> UaResult<Option<ua_store::ledger::OAuthCallContext>> {
    let _digest = require_oauth_grant_digest(caller)?;
    let Some(ref oa) = caller.oauth else {
        return Ok(None);
    };
    let ctx = ua_store::ledger::OAuthCallContext::new(
        &caller.org_id,
        &caller.label,
        &oa.grant_id,
        &oa.client_id,
    )
    .ok_or_else(|| {
        UaError::denied(
            "oauth_grant_missing",
            "OAuth-authenticated request is missing required OAuth grant attribution; refusing fail-closed",
        )
    })?;
    if ctx.grant_digest != oa.grant_digest {
        return Err(UaError::denied(
            "oauth_grant_missing",
            "OAuth-authenticated caller grant digest does not match its grant id; refusing fail-closed",
        ));
    }
    Ok(Some(ctx))
}

/// Evaluate the gate for one call inside the caller's write transaction.
/// Only approvals of the caller's organization are matched, and a new
/// request is parked in it.
///
/// A call is matched to its requester's denial, pass or pending request as
/// [`is_requester`] matches it (slice I7c, ruling 2 of the I7c read; hub
/// #2888): a row that records a pair matches only the caller with that same
/// pair, so a pass follows its agent through a rename and is never spent by
/// the label's next holder after a forget, nor by a person, CLI or stdio
/// caller sharing the label; a row with no pair (written before slice I7a,
/// or parked by a caller with none) is matched by label.
pub fn gate(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    tool: &str,
    args: &Value,
) -> UaResult<GateOutcome> {
    gate_via(tx, cfg, caller, tool, args, None)
}

/// [`gate`] for a call that reached `tool` through another tool `via` (a
/// consolidated tool's action, see [`crate::routes`]). The approval binds
/// `tool` and `args` exactly as a direct call would; the ledger events of
/// the request and of the pass it consumes also name `via`.
pub fn gate_via(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    tool: &str,
    args: &Value,
    via: Option<&str>,
) -> UaResult<GateOutcome> {
    gate_via_with_options(tx, cfg, caller, tool, args, via, false, None)
}

/// [`gate_via`] with explicit reusable-pass eligibility and server-verified
/// session anchor (`docs/approvals.md` §2.3, `#3185` Slice 1).
///
/// Precedence:
/// 1. Exact-args `denied` wins.
/// 2. Exact-args live one-shot `approved` pass wins.
/// 3. Active matching `session`-scoped reusable pass (only when
///    `reusable_pass_allowed`, `cfg.approval_reusable_passes_enabled`,
///    `session_anchor.is_some()`, resolved `(requester_kind, requester_id)`,
///    tool in compiled eligible set AND org allow-list, and live session,
///    requester, and approver re-checks all pass).
/// 4. Existing identical `pending` request reuse, or park a new request
///    (recording `requested_session_anchor` when verified).
#[allow(clippy::too_many_arguments)]
pub fn gate_via_with_options(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    tool: &str,
    args: &Value,
    via: Option<&str>,
    reusable_pass_allowed: bool,
    session_anchor: Option<&str>,
) -> UaResult<GateOutcome> {
    gate_via_with_policy(tx, cfg, caller, tool, args, via, reusable_pass_allowed, session_anchor, None)
}

/// Outcome when a previously approved pass was retired because the evaluated
/// policy document changed (`#3416`, `#3397` R4) and a fresh pending approval
/// was parked under the live policy so the caller can recover without a manual
/// revoke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyChangedRefusal {
    pub stale_approval_id: i64,
    pub approval_id: i64,
    pub approved_policy_sha256: String,
    pub presented_policy_sha256: String,
}

impl PolicyChangedRefusal {
    pub fn into_error(&self) -> UaError {
        UaError::denied(
            "binding_changed",
            format!(
                "approval {} was bound to policy digest {}, but the live policy digest is {} \
                 (policy_changed); approval {} was requested for the current policy",
                self.stale_approval_id,
                self.approved_policy_sha256,
                self.presented_policy_sha256,
                self.approval_id,
            ),
        )
    }
}

/// Like [`gate_via_with_options`], recording the matched policy rule name and
/// returning any [`PolicyChangedRefusal`] after committing the retired pass and
/// newly parked approval under the live policy.
#[allow(clippy::too_many_arguments)]
pub(crate) fn gate_via_with_policy_detail(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    tool: &str,
    args: &Value,
    via: Option<&str>,
    reusable_pass_allowed: bool,
    session_anchor: Option<&str>,
    policy_rule: Option<&str>,
    expected_admission_digest: Option<&str>,
) -> UaResult<(GateOutcome, Option<PolicyChangedRefusal>)> {
    let org = caller.org_id.as_str();
    require_org(tx, org)?;
    let live_policy = crate::policy_binding::resolve_live_fresh(tx, cfg)?;
    if !crate::policy_binding::is_policy_capture_exempt(tool, args) {
        crate::policy_binding::require_captured_if_configured(cfg, &live_policy)?;
    }
    crate::policy_binding::observe_in_tx(tx, &live_policy)?;
    let canon = canonical_payload(args);
    let sha = payload_sha256(tool, args);
    let now = ua_core::time::now();
    let task_id = args.get("task_id").and_then(Value::as_i64);
    if let Some(adm_digest) = expected_admission_digest
        && !adm_digest.eq_ignore_ascii_case(&live_policy.digest)
    {
        let r = Refusal::new(tool, RefusalReason::BindingChanged)
            .task(task_id)
            .hashes(None, Some(sha))
            .policy_hashes(Some(adm_digest.to_string()), Some(live_policy.digest.clone()))
            .detail("policy_changed_during_admission")
            .via(via);
        refused(tx, org, &caller.label, &r, None)?;
        return Err(UaError::denied(
            "binding_changed",
            format!(
                "policy changed between admission ({adm_digest}) and approval gate ({}) \
                 (policy_changed_during_admission); retry under the live policy",
                live_policy.digest
            ),
        ));
    }
    let (requester_kind, requester_id) = requester_pair(tx, caller)?;
    let oauth_grant_digest = require_oauth_grant_digest(caller)?;

    // A recorded denial of this exact call wins.
    let denied: Option<(i64, Option<String>)> = tx
        .query_row(
            "SELECT id, reason FROM approvals WHERE org_id = ?4 AND tool = ?1 AND payload = ?2 \
             AND ((requested_by_id IS NOT NULL AND requested_by_kind = COALESCE(?6, 'agent') AND requested_by_id = ?5) \
             OR (requested_by_id IS NULL AND requested_by_kind IS NULL AND legacy_requester_ambiguous = 0 AND requested_by_unbound_human = (?6 IS 'user' AND ?5 IS NULL) AND (?6 IS NOT 'user' OR ?5 IS NULL) AND requested_by = ?3)) \
             AND requested_by_oauth_grant_digest IS ?7 \
             AND status = 'denied' ORDER BY id DESC LIMIT 1",
            params![tool, canon, caller.label, org, requester_id, requester_kind, oauth_grant_digest],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((approval_id, reason)) = denied {
        let r = Refusal::new(tool, RefusalReason::Denied)
            .approval(approval_id)
            .task(task_id)
            .hashes(Some(sha.clone()), Some(sha))
            .via(via);
        refused(tx, org, &caller.label, &r, None)?;
        return Ok((GateOutcome::Denied { approval_id, reason }, None));
    }

    // Consume the oldest live pass whose policy binding and OAuth grant digest
    // match the caller.
    struct ApprovedPassRow {
        id: i64,
        resolved_at: Option<String>,
        policy_digest: Option<String>,
        resolved_by: Option<String>,
        resolved_by_kind: Option<String>,
        resolved_by_id: Option<String>,
    }
    let passes: Vec<ApprovedPassRow> = {
        let mut stmt = tx.prepare(
            "SELECT id, resolved_at, policy_digest, resolved_by, resolved_by_kind, resolved_by_id \
             FROM approvals WHERE org_id = ?4 AND tool = ?1 AND payload = ?2 \
             AND ((requested_by_id IS NOT NULL AND requested_by_kind = COALESCE(?6, 'agent') AND requested_by_id = ?5) \
             OR (requested_by_id IS NULL AND requested_by_kind IS NULL AND legacy_requester_ambiguous = 0 AND requested_by_unbound_human = (?6 IS 'user' AND ?5 IS NULL) AND (?6 IS NOT 'user' OR ?5 IS NULL) AND requested_by = ?3)) \
             AND requested_by_oauth_grant_digest IS ?7 \
             AND status = 'approved' ORDER BY id ASC",
        )?;
        stmt.query_map(
            params![tool, canon, caller.label, org, requester_id, requester_kind, oauth_grant_digest],
            |r| {
                Ok(ApprovedPassRow {
                    id: r.get(0)?,
                    resolved_at: r.get(1)?,
                    policy_digest: r.get(2)?,
                    resolved_by: r.get(3)?,
                    resolved_by_kind: r.get(4)?,
                    resolved_by_id: r.get(5)?,
                })
            },
        )?
        .collect::<Result<_, _>>()?
    };
    // The newest pass found expired, or mismatched by policy digest, if no live
    // matching pass covers the call.
    let mut lapsed: Option<(i64, Option<String>)> = None;
    let mut policy_mismatch: Option<(i64, String, bool)> = None;
    let mut disabled_self_pass = false;
    for ApprovedPassRow {
        id,
        resolved_at,
        policy_digest: req_policy_digest,
        resolved_by,
        resolved_by_kind,
        resolved_by_id,
    } in passes
    {
        if ua_store::approvals::has_reusable_pass_for_approval(tx, org, id)? {
            continue;
        }
        if pass_expired(cfg, resolved_at.as_deref()) {
            tx.execute(
                "UPDATE approvals SET status = 'expired', updated_at = ?2 WHERE org_id = ?3 AND id = ?1",
                params![id, now, org],
            )?;
            lapsed = Some((id, resolved_at));
            continue;
        }
        if let Some(ref req_digest) = req_policy_digest
            && !req_digest.eq_ignore_ascii_case(&live_policy.digest)
        {
            ua_store::approvals::expire_approval_for_policy_change(tx, org, id, &now)?;
            policy_mismatch = Some((id, req_digest.clone(), false));
            continue;
        }
        // If this default-org `dispatch_task` pass was self-approved by its
        // requester, re-check the kill switch, live policy SoD rules, and
        // current hub-owner status before consuming it. Skip (rather than
        // aborting immediately) so a subsequent independently-approved pass
        // for the same payload is not wedged behind a disabled self-approved one.
        if org == ua_core::DEFAULT_ORG && tool == OWNER_DISPATCH_SELF_APPROVE_TOOL {
            let pass_self_approved = match (
                resolved_by_kind.as_deref(),
                resolved_by_id.as_deref(),
                requester_kind,
                requester_id.as_deref(),
            ) {
                (Some(rk), Some(rid), Some(qk), Some(qid)) => rk == qk && rid == qid,
                _ => {
                    resolved_by.as_deref().is_some_and(|r| r.trim().eq_ignore_ascii_case(caller.label.trim()))
                }
            };
            if pass_self_approved {
                let owner_revoked = match (resolved_by_kind.as_deref(), resolved_by_id.as_deref()) {
                    (Some("user"), Some(rid)) => !crate::people::is_hub_owner(tx, cfg, rid)?,
                    _ => false,
                };
                if !cfg.approval_owner_dispatch_self_approve_enabled
                    || owner_revoked
                    || ua_store::evidence_bundle::sod_tools_cover(
                        &crate::policy_binding::live_policy_sod_tools(cfg)?,
                        OWNER_DISPATCH_SELF_APPROVE_TOOL,
                    )
                {
                    disabled_self_pass = true;
                    continue;
                }
            }
        }
        tx.execute(
            "UPDATE approvals SET status = 'consumed', consumed_at = ?2, updated_at = ?2 WHERE org_id = ?3 AND id = ?1",
            params![id, now, org],
        )?;
        crate::policy_binding::stamp_approval_consumed(tx, org, id, &live_policy)?;
        if let Some(dig) = oauth_grant_digest.as_deref() {
            ua_store::approvals::stamp_approval_oauth_grant_consumed(tx, org, id, dig)?;
        }
        let mut event = json!({ "approval_id": id, "tool": tool, "payload_sha256": sha });
        if let Some(v) = via {
            event["via"] = json!(v);
        }
        crate::policy_binding::put_event_fields(&mut event, &live_policy);
        ua_store::approvals::put_provenance_event_fields(&mut event, tx.caller_provenance());
        ledger::append(tx, EventInput::new(org, "agent.approval.consumed", event).by(&caller.label))?;
        return Ok((GateOutcome::Pass { approval_id: id }, None));
    }
    if disabled_self_pass && policy_mismatch.is_none() {
        return Err(UaError::denied("self_approval", "owner self-approval for dispatch_task is disabled"));
    }
    if let Some((id, resolved_at)) = lapsed {
        // The call parks a new request below; the expiry that refused it is
        // ledgered once per pass, even if this transaction rolls back.
        let r = Refusal::new(tool, RefusalReason::Expired)
            .approval(id)
            .task(task_id)
            .hashes(Some(sha.clone()), Some(sha.clone()))
            .expired_at(pass_expires_at(cfg, resolved_at.as_deref()))
            .via(via);
        refused(tx, org, &caller.label, &r, Some(format!("{REFUSED}:expired:{id}")))?;
    }

    // Step 3: Scoped reusable approval pass (`session` only in Slice 1).
    if reusable_pass_allowed
        && cfg.approval_reusable_passes_enabled
        && ua_store::approvals::is_reusable_pass_eligible_tool(tool)
        && let Some(anchor) = session_anchor
        && let (Some(rk), Some(rid)) = (requester_kind, requester_id.as_deref())
    {
        let org_tools = ua_store::org::OrgRead::approval_reusable_pass_tools(
            &mut ua_store::org::SqliteOrg::new(tx),
            org,
        )?;
        if org_tools.iter().any(|t| t == tool) {
            let now_ts = ua_core::time::parse_ts(&now);
            let candidates =
                ua_store::approvals::find_matching_session_passes(tx, org, tool, rk, rid, anchor)?;
            for pass in candidates {
                let expired_by_time = match (now_ts, ua_core::time::parse_ts(&pass.expires_at)) {
                    (Some(n), Some(exp)) => exp <= n,
                    _ => true,
                };
                if expired_by_time || pass.use_count >= pass.max_uses {
                    ua_store::approvals::expire_pass(tx, org, pass.id, &now)?;
                    continue;
                }
                if !ua_store::approvals::session_anchor_is_live(tx, org, anchor, &now)? {
                    let r = Refusal::new(tool, RefusalReason::NotEligible)
                        .approval(pass.source_approval_id)
                        .task(task_id)
                        .hashes(None, Some(sha.clone()))
                        .detail("session_anchor_revoked")
                        .via(via);
                    refused(tx, org, &caller.label, &r, None)?;
                    continue;
                }
                if ua_org::authz::is_revoked_agent(cfg, &caller.label)
                    || !ua_store::approvals::requester_is_live(
                        tx,
                        org,
                        &pass.requester_kind,
                        &pass.requester_id,
                    )?
                {
                    let r = Refusal::new(tool, RefusalReason::NotEligible)
                        .approval(pass.source_approval_id)
                        .task(task_id)
                        .hashes(None, Some(sha.clone()))
                        .detail("requester_not_live")
                        .via(via);
                    refused(tx, org, &caller.label, &r, None)?;
                    continue;
                }
                if !ua_org::authz::approver_still_eligible(
                    tx,
                    cfg,
                    org,
                    &pass.approved_by,
                    pass.approved_by_kind.as_deref(),
                    pass.approved_by_id.as_deref(),
                )? {
                    let r = Refusal::new(tool, RefusalReason::NotEligible)
                        .approval(pass.source_approval_id)
                        .task(task_id)
                        .hashes(None, Some(sha.clone()))
                        .detail("approver_no_longer_eligible")
                        .via(via);
                    refused(tx, org, &caller.label, &r, None)?;
                    continue;
                }
                let (src_policy_digest, _, _) =
                    crate::policy_binding::approval_policy_fields(tx, org, pass.source_approval_id)?;
                if let Some(req_digest) = src_policy_digest
                    && !req_digest.eq_ignore_ascii_case(&live_policy.digest)
                {
                    ua_store::approvals::expire_pass(tx, org, pass.id, &now)?;
                    policy_mismatch = Some((pass.source_approval_id, req_digest, true));
                    continue;
                }
                ua_store::approvals::consume_pass(
                    tx,
                    &pass,
                    &sha,
                    via,
                    &caller.label,
                    &now,
                    &live_policy.digest,
                    live_policy.revision,
                    live_policy.mode.as_str(),
                )?;
                return Ok((GateOutcome::Pass { approval_id: pass.source_approval_id }, None));
            }
        }
    }

    // Reuse the oldest matching `pending` request bound to the same live
    // policy (or legacy NULL), and retire any stale `pending` cards bound to a
    // different policy digest by `(org_id, id)`.
    let pending_rows = matching_pending_rows(
        tx,
        org,
        (&caller.label, requester_kind, requester_id.as_deref()),
        oauth_grant_digest.as_deref(),
        tool,
        &canon,
    )?;
    let mut pending: Option<i64> = None;
    for (row_id, row_digest) in pending_rows {
        let matches_live = row_digest.as_deref().is_none_or(|d| d.eq_ignore_ascii_case(&live_policy.digest));
        if matches_live {
            if pending.is_none() {
                pending = Some(row_id);
            }
        } else {
            ua_store::approvals::expire_pending_approval_by_id(tx, org, row_id, &now)?;
        }
    }
    let approval_id = if let Some(approval_id) = pending {
        if reusable_pass_allowed && let Some(anchor) = session_anchor {
            ua_store::approvals::set_requested_session_anchor_if_empty(tx, org, approval_id, anchor)?;
        }
        approval_id
    } else {
        park(
            tx,
            caller,
            tool,
            &canon,
            &now,
            via,
            reusable_pass_allowed,
            session_anchor,
            Some(&live_policy),
            policy_rule,
        )?
    };
    if let Some((stale_id, req_digest, is_reusable)) = policy_mismatch {
        let r = Refusal::new(tool, RefusalReason::BindingChanged)
            .approval(stale_id)
            .task(task_id)
            .hashes(if is_reusable { None } else { Some(sha.clone()) }, Some(sha))
            .policy_hashes(Some(req_digest.clone()), Some(live_policy.digest.clone()))
            .detail("policy_changed")
            .via(via);
        let dedupe = format!("{REFUSED}:policy_changed:{stale_id}:{}", live_policy.digest);
        refused(tx, org, &caller.label, &r, Some(dedupe))?;
        return Ok((
            GateOutcome::Pending { approval_id },
            Some(PolicyChangedRefusal {
                stale_approval_id: stale_id,
                approval_id,
                approved_policy_sha256: req_digest,
                presented_policy_sha256: live_policy.digest,
            }),
        ));
    }
    Ok((GateOutcome::Pending { approval_id }, None))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn gate_via_with_policy(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    tool: &str,
    args: &Value,
    via: Option<&str>,
    reusable_pass_allowed: bool,
    session_anchor: Option<&str>,
    policy_rule: Option<&str>,
) -> UaResult<GateOutcome> {
    gate_via_with_policy_detail(
        tx,
        cfg,
        caller,
        tool,
        args,
        via,
        reusable_pass_allowed,
        session_anchor,
        policy_rule,
        None,
    )
    .map(|(outcome, _)| outcome)
}

/// [`payload_sha256`] of a payload already in canonical text form.
fn canonical_sha256_of(tool: &str, canon: &str) -> String {
    match serde_json::from_str::<Value>(canon) {
        Ok(v) => payload_sha256(tool, &v),
        Err(_) => canonical_sha256(canon),
    }
}

/// Insert a pending request for `canon` in the caller's organization and
/// ledger it.
#[allow(clippy::too_many_arguments)]
fn park(
    tx: &mut WriteTx<'_>,
    caller: &Caller,
    tool: &str,
    canon: &str,
    now: &str,
    via: Option<&str>,
    reusable_eligible: bool,
    session_anchor: Option<&str>,
    policy_snap: Option<&crate::policy_binding::PolicySnapshot>,
    policy_rule: Option<&str>,
) -> UaResult<i64> {
    let org = caller.org_id.as_str();
    // The requester's verified pair (condition D1): the caller's own, or a
    // `NULL` pair (not recorded) for a caller with none.
    let (kind, id) = requester_pair(tx, caller)?;
    // A trusted non-browser human adapter can lack a user reference.
    // Record its kind separately from the pair so its name cannot match
    // an agent's legacy request.
    let unbound_human = kind == Some("user") && id.is_none();
    let kind = kind.filter(|_| id.is_some());
    tx.execute(
        "INSERT INTO approvals (org_id, tool, payload, requested_by, status, created_at, updated_at, \
         requested_by_kind, requested_by_id, requested_by_unbound_human) \
         VALUES (?5, ?1, ?2, ?3, 'pending', ?4, ?4, ?6, ?7, ?8)",
        params![tool, canon, caller.label, now, org, kind, id, unbound_human],
    )?;
    let approval_id = tx.last_insert_rowid();
    if let Some(dig) = require_oauth_grant_digest(caller)? {
        ua_store::approvals::stamp_approval_oauth_grant_request(tx, org, approval_id, &dig)?;
    }
    if let Some(snap) = policy_snap {
        crate::policy_binding::stamp_approval_request(tx, org, approval_id, snap, policy_rule)?;
    }
    if reusable_eligible {
        ua_store::approvals::mark_requested_reusable(tx, org, approval_id, session_anchor)?;
    }
    if let Some(p) = tx.caller_provenance().cloned() {
        ua_store::approvals::set_caller_provenance(tx, org, approval_id, &p)?;
    }
    let mut event = json!({
        "approval_id": approval_id,
        "tool": tool,
        "requested_by": caller.label,
        "payload_sha256": canonical_sha256_of(tool, canon),
    });
    if let Some(v) = via {
        event["via"] = json!(v);
    }
    if let Some(snap) = policy_snap {
        crate::policy_binding::put_event_fields(&mut event, snap);
    }
    if let Some(rule) = policy_rule
        && ua_store::evidence_bundle::export_schema::is_safe_label(rule)
    {
        event["policy_rule"] = json!(rule);
    }
    put_pair(&mut event, "requested_by", (kind, id.as_deref()));
    ua_store::approvals::put_provenance_event_fields(&mut event, tx.caller_provenance());
    ledger::append(tx, EventInput::new(org, "agent.approval.requested", event).by(&caller.label))?;
    Ok(approval_id)
}

/// The chat text for one parked approval: the tool name and a link to its
/// page, and nothing else. `None` when there is no public URL, or the tool
/// name is not a single token. The caller then records the attempt without
/// a link.
pub fn notice_text(tool: &str, id: i64, public_url: Option<&str>) -> Option<String> {
    if tool.is_empty() || tool.chars().any(char::is_whitespace) {
        return None;
    }
    let url = public_url.map(str::trim).filter(|s| !s.is_empty())?;
    Some(format!("{tool}\n{}/ui/approvals/{id}", url.trim_end_matches('/')))
}

/// The attribution a hub-originated approval notice is sent under, like
/// `review_ready`'s.
const APPROVAL_NOTICE_AGENT: &str = "hub";

/// After the approval row has committed, try to send its notice once.
///
/// The `notice_queued_at` mark is claimed in one write transaction, so an
/// identical retry that reuses the pending row, and every handler path that
/// returns the same `approval_id`, sends nothing more. The delivery itself
/// runs in a spawned task through the ordinary notification outbox and
/// webhook: `send_event` waits up to 20 s per attempt and the caller gets
/// `ApprovalRequired` at once. A failure is recorded and swallowed: the
/// approval stays pending either way. Does nothing while `approval_notify`
/// is off, or without a public URL for the link.
pub async fn notify_pending(hub: &Hub, org: &str, tool: &str, id: i64) {
    if !hub.cfg().approval_notify {
        return;
    }
    let Some(text) = notice_text(tool, id, hub.cfg().public_url.as_deref()) else {
        return;
    };
    let (o, now) = (org.to_string(), ua_core::time::now());
    let claimed = hub.db().write_async(move |tx| ua_store::approvals::claim_notice(tx, &o, id, &now)).await;
    match claimed {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            tracing::warn!(approval_id = id, code = e.code(), "approval notice was not queued");
            return;
        }
    }
    let (hub, org) = (hub.clone(), org.to_string());
    tokio::spawn(async move {
        if let Err(e) =
            crate::families::notify::send_event(&hub, &org, "approval", APPROVAL_NOTICE_AGENT, &text).await
        {
            tracing::warn!(approval_id = id, code = e.code(), "approval notice was not delivered");
        }
    });
}

/// Where an approval for one exact call stands, without consuming a pass.
#[derive(Debug, Clone, PartialEq)]
pub enum RequestState {
    /// A live, unconsumed pass: the call would run.
    Approved {
        approval_id: i64,
    },
    Pending {
        approval_id: i64,
    },
    Denied {
        approval_id: i64,
        reason: Option<String>,
    },
}

impl RequestState {
    pub fn approval_id(&self) -> i64 {
        match self {
            RequestState::Approved { approval_id }
            | RequestState::Pending { approval_id }
            | RequestState::Denied { approval_id, .. } => *approval_id,
        }
    }

    pub fn status(&self) -> &'static str {
        match self {
            RequestState::Approved { .. } => "approved",
            RequestState::Pending { .. } => "pending",
            RequestState::Denied { .. } => "denied",
        }
    }
}

fn matching_pending_rows(
    c: &rusqlite::Connection,
    org: &str,
    (requester, requester_kind, requester_id): (&str, Option<&str>, Option<&str>),
    oauth_grant_digest: Option<&str>,
    tool: &str,
    canon: &str,
) -> UaResult<Vec<(i64, Option<String>)>> {
    let mut stmt = c.prepare(
        "SELECT id, policy_digest FROM approvals WHERE org_id = ?4 AND tool = ?1 AND payload = ?2 \
         AND ((requested_by_id IS NOT NULL AND requested_by_kind = COALESCE(?6, 'agent') AND requested_by_id = ?5) \
         OR (requested_by_id IS NULL AND requested_by_kind IS NULL AND legacy_requester_ambiguous = 0 AND requested_by_unbound_human = (?6 IS 'user' AND ?5 IS NULL) AND (?6 IS NOT 'user' OR ?5 IS NULL) AND requested_by = ?3)) \
         AND requested_by_oauth_grant_digest IS ?7 \
         AND status = 'pending' ORDER BY id ASC",
    )?;
    let rows = stmt
        .query_map(
            params![tool, canon, requester, org, requester_id, requester_kind, oauth_grant_digest],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// The state of `requester`'s approval in organization `org` for this exact
/// call (`requester_id` is its agent id when it is a verified agent; the
/// match is [`gate_via`]'s), read-only: a denial wins (as in [`gate`]), then a live pass, then a
/// pending request. `None` when nothing was asked yet in `org`.
pub fn peek(
    c: &rusqlite::Connection,
    cfg: &Config,
    org: &str,
    (requester, requester_kind, requester_id): (&str, Option<&str>, Option<&str>),
    tool: &str,
    args: &Value,
) -> UaResult<Option<RequestState>> {
    peek_for_grant(c, cfg, org, (requester, requester_kind, requester_id), None, tool, args)
}

/// Like [`peek`], carrying the caller's authoritative OAuth grant digest
/// (`Some(dig)` matches only rows bound to `dig`; `None` matches only
/// non-OAuth rows with `requested_by_oauth_grant_digest IS NULL`).
#[allow(clippy::too_many_arguments)]
pub fn peek_for_grant(
    c: &rusqlite::Connection,
    cfg: &Config,
    org: &str,
    (requester, requester_kind, requester_id): (&str, Option<&str>, Option<&str>),
    oauth_grant_digest: Option<&str>,
    tool: &str,
    args: &Value,
) -> UaResult<Option<RequestState>> {
    let canon = canonical_payload(args);
    let denied: Option<(i64, Option<String>)> = c
        .query_row(
            "SELECT id, reason FROM approvals WHERE org_id = ?4 AND tool = ?1 AND payload = ?2 \
             AND ((requested_by_id IS NOT NULL AND requested_by_kind = COALESCE(?6, 'agent') AND requested_by_id = ?5) \
             OR (requested_by_id IS NULL AND requested_by_kind IS NULL AND legacy_requester_ambiguous = 0 AND requested_by_unbound_human = (?6 IS 'user' AND ?5 IS NULL) AND (?6 IS NOT 'user' OR ?5 IS NULL) AND requested_by = ?3)) \
             AND requested_by_oauth_grant_digest IS ?7 \
             AND status = 'denied' ORDER BY id DESC LIMIT 1",
            params![tool, canon, requester, org, requester_id, requester_kind, oauth_grant_digest],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((approval_id, reason)) = denied {
        return Ok(Some(RequestState::Denied { approval_id, reason }));
    }
    let live_digest = crate::policy_binding::resolve_live_fresh(c, cfg)?.digest;
    let mut stmt = c.prepare(
        "SELECT id, resolved_at, policy_digest FROM approvals WHERE org_id = ?4 AND tool = ?1 AND payload = ?2 \
         AND ((requested_by_id IS NOT NULL AND requested_by_kind = COALESCE(?6, 'agent') AND requested_by_id = ?5) \
             OR (requested_by_id IS NULL AND requested_by_kind IS NULL AND legacy_requester_ambiguous = 0 AND requested_by_unbound_human = (?6 IS 'user' AND ?5 IS NULL) AND (?6 IS NOT 'user' OR ?5 IS NULL) AND requested_by = ?3)) \
             AND requested_by_oauth_grant_digest IS ?7 \
             AND status = 'approved' ORDER BY id ASC",
    )?;
    let passes: Vec<(i64, Option<String>, Option<String>)> = stmt
        .query_map(
            params![tool, canon, requester, org, requester_id, requester_kind, oauth_grant_digest],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?
        .collect::<Result<_, _>>()?;
    let mut live_one_shot = None;
    for (approval_id, at, req_digest) in passes {
        if ua_store::approvals::has_reusable_pass_for_approval(c, org, approval_id)? {
            continue;
        }
        if let Some(rd) = req_digest.as_deref()
            && !rd.eq_ignore_ascii_case(&live_digest)
        {
            continue;
        }
        if !pass_expired(cfg, at.as_deref()) {
            live_one_shot = Some(approval_id);
            break;
        }
    }
    if let Some(approval_id) = live_one_shot {
        return Ok(Some(RequestState::Approved { approval_id }));
    }
    let pending = matching_pending_rows(
        c,
        org,
        (requester, requester_kind, requester_id),
        oauth_grant_digest,
        tool,
        &canon,
    )?
    .into_iter()
    .find(|(_, d)| d.as_deref().is_none_or(|dig| dig.eq_ignore_ascii_case(&live_digest)))
    .map(|(id, _)| id);
    Ok(pending.map(|approval_id| RequestState::Pending { approval_id }))
}

/// Ask for an approval of this exact call without running it: report a
/// pass, denial or pending request that already exists, else park a new
/// pending request. Never consumes a pass; [`gate`] does that when the call
/// runs.
///
/// Direct callers (`harness_config`, `skill_registry`, and other handler-gated
/// one-shot flows) are always strictly one-shot and never stamp a reusable-pass
/// session anchor. Callers that have already evaluated registry/policy gates
/// (such as `/api/approvals/request` via `Registry::approval_request`) use
/// [`request_with_options`] with the exact `reusable_eligible` result.
pub fn request(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    tool: &str,
    args: &Value,
) -> UaResult<RequestState> {
    request_with_options(tx, cfg, caller, tool, args, false)
}

/// Like [`request`], stamping the caller's verified session anchor onto a
/// newly parked pending row **only** when `reusable_eligible` is `true`
/// (`approval_tools`-gated, non-policy-gated, compiled opt-in tool).
pub fn request_with_options(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    tool: &str,
    args: &Value,
    reusable_eligible: bool,
) -> UaResult<RequestState> {
    require_org(tx, &caller.org_id)?;
    let (kind, id) = requester_pair(tx, caller)?;
    let oauth_grant_digest = require_oauth_grant_digest(caller)?;
    if let Some(state) = peek_for_grant(
        tx,
        cfg,
        &caller.org_id,
        (&caller.label, kind, id.as_deref()),
        oauth_grant_digest.as_deref(),
        tool,
        args,
    )? {
        return Ok(state);
    }
    let now = ua_core::time::now();
    let live_policy = crate::policy_binding::resolve_live_fresh(tx, cfg)?;
    if !crate::policy_binding::is_policy_capture_exempt(tool, args) {
        crate::policy_binding::require_captured_if_configured(cfg, &live_policy)?;
    }
    crate::policy_binding::observe_in_tx(tx, &live_policy)?;
    let canon = canonical_payload(args);
    for (row_id, row_digest) in matching_pending_rows(
        tx,
        &caller.org_id,
        (&caller.label, kind, id.as_deref()),
        oauth_grant_digest.as_deref(),
        tool,
        &canon,
    )? {
        if row_digest.as_deref().is_some_and(|d| !d.eq_ignore_ascii_case(&live_policy.digest)) {
            ua_store::approvals::expire_pending_approval_by_id(tx, &caller.org_id, row_id, &now)?;
        }
    }
    let session_anchor = reusable_eligible.then(current_verified_session_anchor).flatten();
    let approval_id = park(
        tx,
        caller,
        tool,
        &canon,
        &now,
        None,
        reusable_eligible,
        session_anchor.as_deref(),
        Some(&live_policy),
        None,
    )?;
    Ok(RequestState::Pending { approval_id })
}

/// One approval row as returned to clients.
#[derive(Debug, Clone, Serialize)]
pub struct ApprovalRow {
    pub id: i64,
    /// The organization of the requester; every reader sees only its own.
    /// Not serialized: a reader is only ever shown its own organization's
    /// rows, and the client shape stays as it was.
    #[serde(skip_serializing)]
    pub org_id: String,
    pub tool: String,
    pub payload: Value,
    pub requested_by: Option<String>,
    /// The verified `(kind, id)` pair of [`Self::requested_by`] (slice I7a,
    /// condition D1), `None` when not recorded. Not serialized, as
    /// [`Self::resolved_by_kind`] is not; read by the requester-never-approves
    /// check ([`is_requester`], slice I7c).
    #[serde(skip_serializing)]
    pub requested_by_kind: Option<String>,
    #[serde(skip_serializing)]
    pub requested_by_id: Option<String>,
    #[serde(skip)]
    legacy_requester_ambiguous: bool,
    #[serde(skip)]
    requested_by_unbound_human: bool,
    pub status: String,
    pub reason: Option<String>,
    pub resolved_by: Option<String>,
    /// The verified `(kind, id)` pair of [`Self::resolved_by`] (slice I7a,
    /// condition D1), `None` when not recorded. Not serialized: the client
    /// shape stays as it was; a release copies it as its approver's pair.
    #[serde(skip_serializing)]
    pub resolved_by_kind: Option<String>,
    #[serde(skip_serializing)]
    pub resolved_by_id: Option<String>,
    /// The adapter the latest decision came through (`ui`, `http`, `mcp`,
    /// `cli`, `stdio`, `internal`, `slack`); `None` for a row resolved before
    /// this was recorded. See [`SCHEMA_V2`] for the latest-decision rule.
    pub resolved_transport: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub resolved_at: Option<String>,
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// What the approver is shown beside the payload (in `approval_pending`
    /// for pending requests, and in [`get`]) for a tool that keeps more than
    /// its approval binds (the full diff of a
    /// `harness_config_apply`), what the call would change now (`effect`) and
    /// what the requester says it is doing (`requester`). Never compared: the
    /// payload alone is the binding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<Value>,
    /// Client-asserted (unverified) caller provenance recorded when the
    /// approval was parked (`#3186` Slice 1); `None` when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_provenance: Option<CallerProvenance>,
    /// Canonical SHA-256 of the policy document evaluated when parked (`#3416`, `#3397` S1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    /// Captured `config_revisions` policy revision matching `policy_digest`, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<i64>,
    /// Policy binding mode (`config_revision`, `unregistered_drift`, `unregistered_builtin`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_binding_mode: Option<String>,
    /// Matched policy rule name, if a policy rule triggered the gate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_rule: Option<String>,
}

/// Display-only detail for a pending approval ([`ApprovalRow::display`]): the
/// tool's own, and for a reader that shows the row to a person (it passes
/// `cfg`) what a pending call would change and who asks. A decision reads the
/// row without `cfg`, so it never depends on that part.
fn display(c: &rusqlite::Connection, cfg: Option<&Config>, row: &ApprovalRow) -> UaResult<Option<Value>> {
    let shown = tool_display(c, cfg, row)?;
    Ok(if cfg.is_some() && row.status == "pending" {
        crate::families::approval_detail::add(c, row, shown)
    } else {
        shown
    })
}

fn tool_display(
    c: &rusqlite::Connection,
    cfg: Option<&Config>,
    row: &ApprovalRow,
) -> UaResult<Option<Value>> {
    if row.tool == crate::families::harness_config::APPLY_TOOL {
        return crate::families::harness_config::approval_display(c, &row.org_id, row.id, &row.payload);
    }
    if row.tool == crate::families::skill_registry::GATE {
        return crate::families::skill_registry::approval_display(c, &row.org_id, &row.payload);
    }
    if crate::families::profiles::is_profile_definition_write_tool(&row.tool) {
        return crate::families::profiles::approval_display(c, cfg, &row.org_id, &row.payload);
    }
    Ok(None)
}

fn row_to_approval(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalRow> {
    let payload: String = r.get("payload")?;
    Ok(ApprovalRow {
        id: r.get("id")?,
        org_id: r.get("org_id")?,
        tool: r.get("tool")?,
        payload: serde_json::from_str(&payload).unwrap_or(Value::String(payload)),
        requested_by: r.get("requested_by")?,
        requested_by_kind: r.get("requested_by_kind")?,
        requested_by_id: r.get("requested_by_id")?,
        legacy_requester_ambiguous: r.get("legacy_requester_ambiguous")?,
        requested_by_unbound_human: r.get("requested_by_unbound_human")?,
        status: r.get("status")?,
        reason: r.get("reason")?,
        resolved_by: r.get("resolved_by")?,
        resolved_by_kind: r.get("resolved_by_kind")?,
        resolved_by_id: r.get("resolved_by_id")?,
        resolved_transport: r.get("resolved_transport")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
        resolved_at: r.get("resolved_at")?,
        run_id: r.get("run_id")?,
        expires_at: None,
        display: None,
        caller_provenance: ua_store::approvals::provenance_from_row(r)?,
        policy_digest: r.get("policy_digest").unwrap_or(None),
        policy_revision: r.get("policy_revision").unwrap_or(None),
        policy_binding_mode: r.get("policy_binding_mode").unwrap_or(None),
        policy_rule: r.get("policy_rule").unwrap_or(None),
    })
}

/// One approval row of organization `org`, with its display-only detail
/// ([`ApprovalRow::display`]) whatever its status, so every reader of one
/// approval sees what the approver saw. Another organization's approval
/// answers exactly as a missing one.
pub fn get(conn: &rusqlite::Connection, org: &str, id: i64) -> UaResult<ApprovalRow> {
    get_inner(conn, None, org, id)
}

/// Like [`get`], passing the hub's live [`Config`] so default-organization
/// `profile_definition_*` approval diffs compare against `config.toml`
/// `[profile_definitions]` instead of omitting them.
pub fn get_with_cfg(conn: &rusqlite::Connection, cfg: &Config, org: &str, id: i64) -> UaResult<ApprovalRow> {
    get_inner(conn, Some(cfg), org, id)
}

fn get_inner(conn: &rusqlite::Connection, cfg: Option<&Config>, org: &str, id: i64) -> UaResult<ApprovalRow> {
    let mut row = stored(conn, org, id)?;
    row.display = display(conn, cfg, &row)?;
    Ok(row)
}

/// One approval row of `org` without its display detail.
fn stored(conn: &rusqlite::Connection, org: &str, id: i64) -> UaResult<ApprovalRow> {
    conn.query_row("SELECT * FROM approvals WHERE org_id = ?1 AND id = ?2", params![org, id], row_to_approval)
        .optional()?
        .ok_or_else(|| UaError::not_found(format!("approval {id}")))
}

/// The pending approvals of the caller's organization that `caller` may
/// approve, oldest first. For a list only: it follows the checks of
/// [`resolve`], which decides again when the person acts.
pub(crate) fn resolvable_by(
    c: &rusqlite::Connection,
    cfg: &Config,
    caller: &Caller,
    ui_fence: Option<&crate::people::UiSessionFence>,
) -> UaResult<Vec<ApprovalRow>> {
    let org = &caller.org_id;
    if approver_refusal_for_org(c, org, caller)?.is_some() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for id in ua_store::approvals::pending_ids(c, org)? {
        let row = stored(c, org, id)?;
        if row_refusal(c, cfg, &row, caller, ui_fence)?.is_none() {
            out.push(row);
        }
    }
    Ok(out)
}

/// Why `caller` may not approve pending `row`, or `None` when it may. For a
/// page only: it follows the checks of [`resolve`] for a one-shot approval,
/// which decides again when the person acts.
pub fn approve_refusal(
    c: &rusqlite::Connection,
    cfg: &Config,
    row: &ApprovalRow,
    caller: &Caller,
    ui_fence: Option<&crate::people::UiSessionFence>,
) -> UaResult<Option<UaError>> {
    match approver_refusal(c, row, caller)? {
        Some(e) => Ok(Some(e)),
        None => row_refusal(c, cfg, row, caller, ui_fence),
    }
}

/// Why the row's own rules do not let `caller`, a decider of its organization,
/// approve pending `row`: who asked, and what a release or a budget override
/// also needs.
fn row_refusal(
    c: &rusqlite::Connection,
    cfg: &Config,
    row: &ApprovalRow,
    caller: &Caller,
    ui_fence: Option<&crate::people::UiSessionFence>,
) -> UaResult<Option<UaError>> {
    let requester =
        is_requester(c, row, caller)? || row.requested_by.as_deref() == Some(caller.label.as_str());
    if requester
        && (crate::families::profiles::is_profile_definition_write_tool(&row.tool)
            || (!is_org_owner_of(c, caller, &row.org_id)?
                && !owner_dispatch_self_approve_allowed(c, cfg, row, caller, ui_fence)?))
    {
        return Ok(Some(UaError::denied("self_approval", "the approver must differ from the requester")));
    }
    if row.tool == crate::families::deliverables::RELEASE_TOOL {
        let requested_by = row.requested_by.as_deref().unwrap_or_default();
        return Ok(crate::families::deliverables::require_independent_approver(
            &row.payload,
            requested_by,
            &caller.label,
        )
        .err());
    }
    if row.tool == crate::families::cost::OVERRIDE_REQUEST_TOOL {
        let allowed = if row.org_id == ua_core::DEFAULT_ORG {
            ua_org::authz::Authz::new(cfg).holds(
                caller,
                &[ua_org::authz::Authority::Operator],
                &caller.org_id,
            )
        } else {
            ua_org::authz::holds_org_role(c, caller, ua_org::authz::OrgRole::OrgOwner, &caller.org_id)?
        };
        if !allowed {
            return Ok(Some(UaError::denied(
                "operator_authorization_required",
                "approving a budget override needs an operator, or an owner of the organization",
            )));
        }
    }
    Ok(None)
}

/// Set `expires_at` on an approved pass and report whether it is past its TTL.
/// The stored status stays `approved`; a page labels the pass expired from
/// the bool. [`row_to_approval`] leaves `expires_at` empty because the list
/// path stamps it only after splitting live passes from expired ones.
pub fn stamp_pass_expiry(cfg: &Config, row: &mut ApprovalRow) -> bool {
    if row.status != "approved" {
        return false;
    }
    let resolved = row.resolved_at.as_deref();
    row.expires_at = pass_expires_at(cfg, resolved);
    pass_expired(cfg, resolved)
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PendingArgs {
    /// Only rows for this tool.
    pub tool: Option<String>,
    /// Maximum rows per bucket, 1-500.
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Keep the newest expired passes instead of the oldest.
    #[serde(default)]
    pub newest_expired: bool,
}

/// Most approved rows `approval_pending` reads to split live from expired
/// passes.
const APPROVED_SCAN: i64 = 2000;

fn default_limit() -> i64 {
    100
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveArgs {
    /// Approval id.
    pub id: i64,
    /// `approve`, `deny` or `revoke`.
    pub decision: String,
    /// Ignored when the caller is verified; the verified identity is used.
    pub resolved_by: Option<String>,
    pub reason: Option<String>,
    /// Optional pass scope when `decision == "approve"`: `"once"` (default) or
    /// `"session"` (reusable pass bound to the requester's verified session
    /// anchor; requires `approval_reusable_passes_enabled`, tool in the compiled
    /// eligible set and org allow-list, and an independent approver). `repo`
    /// and `session_and_repo` are refused in Slice 1.
    #[serde(default)]
    pub pass_scope: Option<String>,
    /// Optional duration in seconds for a reusable pass (`1..=min(approval_pass_ttl_hours, approval_reusable_pass_max_hours, 24h)`).
    #[serde(default)]
    pub pass_duration_secs: Option<i64>,
    /// Optional maximum uses for a reusable pass (`>= 1`; defaults to
    /// `approval_reusable_pass_default_max_uses`).
    #[serde(default)]
    pub pass_max_uses: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokePassArgs {
    /// Reusable approval pass id to revoke immediately.
    pub pass_id: i64,
    /// Optional audit reason recorded on the pass and ledger event.
    #[serde(default)]
    pub reason: Option<String>,
}

fn list_pending(ctx: &ToolCtx, args: PendingArgs) -> UaResult<Value> {
    let limit = args.limit.clamp(1, 500) as usize;
    let cfg = ctx.hub.cfg().clone();
    let org = ctx.caller.org_id.clone();
    ctx.hub.db().read(|c| {
        let tool_filter = args.tool.clone();
        // Only the caller's organization. Bounded in SQL: the oldest `limit`
        // pending requests, and the newest APPROVED_SCAN approved rows (live
        // passes are recent; older ones are only counted).
        let mut stmt = c.prepare(
            "SELECT * FROM approvals WHERE org_id = ?3 AND status = 'pending' AND (?1 IS NULL OR tool = ?1) \
             ORDER BY id ASC LIMIT ?2",
        )?;
        let mut pending: Vec<ApprovalRow> = stmt
            .query_map(params![tool_filter, limit as i64, org], row_to_approval)?
            .collect::<Result<_, _>>()?;
        for a in &mut pending {
            a.display = display(c, Some(&cfg), a)?;
        }
        let mut stmt = c.prepare(
            "SELECT * FROM approvals WHERE org_id = ?3 AND status = 'approved' AND (?1 IS NULL OR tool = ?1) \
             ORDER BY id DESC LIMIT ?2",
        )?;
        let mut approved: Vec<ApprovalRow> = stmt
            .query_map(params![tool_filter, APPROVED_SCAN, org], row_to_approval)?
            .collect::<Result<_, _>>()?;
        approved.reverse();
        let approved_total: i64 = c.query_row(
            "SELECT COUNT(*) FROM approvals WHERE org_id = ?2 AND status = 'approved' AND (?1 IS NULL OR tool = ?1)",
            params![tool_filter, org],
            |r| r.get(0),
        )?;
        let mut approved_one_shot = Vec::with_capacity(approved.len());
        let mut upgraded_count = 0usize;
        for a in approved {
            if ua_store::approvals::has_reusable_pass_for_approval(c, &org, a.id)? {
                upgraded_count += 1;
            } else {
                approved_one_shot.push(a);
            }
        }
        let (mut live, mut expired): (Vec<_>, Vec<_>) =
            approved_one_shot.into_iter().partition(|a| !pass_expired(&cfg, a.resolved_at.as_deref()));
        for a in live.iter_mut().chain(expired.iter_mut()) {
            a.expires_at = pass_expires_at(&cfg, a.resolved_at.as_deref());
        }
        // Approved rows past the scan are old, so expired.
        let expired_total = usize::try_from(approved_total)
            .unwrap_or(0)
            .saturating_sub(upgraded_count)
            .saturating_sub(live.len());
        live.truncate(limit);
        if args.newest_expired && expired.len() > limit {
            expired.drain(..expired.len() - limit);
        } else {
            expired.truncate(limit);
        }
        let now = ua_core::time::now();
        let reusable_passes =
            ua_store::approvals::list_active_passes(c, &org, tool_filter.as_deref(), &now, limit as i64)?;
        let mut out = json!({
            "pending": pending,
            "approved_unconsumed": live,
            "expired_passes": expired,
            "reusable_passes": reusable_passes,
            "gated_tools": cfg.approval_tools,
            "pass_ttl_hours": cfg.approval_pass_ttl_hours,
        });
        if args.newest_expired {
            out["expired_passes_total"] = json!(expired_total);
        }
        Ok(out)
    })
}

/// Whether `caller` is the principal that requested approval `row` (slice
/// I7c; condition D1 of `docs/identity-migration.md`; hub #2888). An
/// approval that records its requester's verified `(kind, id)` pair is that
/// principal's only: it matches a caller whose own pair
/// ([`Caller::actor_pair`], the pair [`park`] records) is the same pair,
/// whatever labels either holds now, and **no other caller**, so a renamed
/// agent is still its own requester while the label's next holder after a
/// forget, and a person, stdio or CLI caller that merely shares the label,
/// are not. Only an approval with no pair (a legacy row, or one a
/// principal-less caller parked) is matched by label. The gate's match of a
/// call to its denial, pass or pending request ([`gate_via`], [`peek`],
/// [`stale_pass`]) applies the same rule in SQL.
///
/// This grants requester rights (withdrawing one's own request). The
/// self-approval refusal in [`resolve`] is the stricter check: it also
/// refuses an approver whose label is the one the request recorded.
pub(crate) fn is_requester(c: &rusqlite::Connection, row: &ApprovalRow, caller: &Caller) -> UaResult<bool> {
    let (caller_kind, caller_id) = requester_pair(c, caller)?;
    Ok(
        match (
            row.requested_by_kind.as_deref().zip(row.requested_by_id.as_deref()),
            (caller_kind, caller_id.as_deref()),
        ) {
            (Some((kind, id)), (Some(caller_kind), Some(caller_id))) => {
                kind == caller_kind && id == caller_id
            }
            (Some(_), _) => false,
            (None, _) => {
                !row.legacy_requester_ambiguous
                    && row.requested_by_unbound_human == (caller_kind == Some("user") && caller_id.is_none())
                    && (caller_kind != Some("user") || caller_id.is_none())
                    && row.requested_by.as_deref() == Some(caller.label.as_str())
            }
        },
    )
}

/// Whether the resolver of `row` is its requester, as the evidence receipt
/// decides it (`docs/evidence-export.md`, The approval receipt): by the
/// verified `(kind, id)` pairs when the request recorded one and the resolver
/// has one (kind and id both, never an id alone), else by the labels,
/// trimmed and ASCII case-insensitive. Two principals that share a label are
/// not the same resolver; a renamed agent is still its own requester.
fn resolver_is_requester(
    row: &ApprovalRow,
    resolver: &str,
    resolver_pair: (Option<&str>, Option<&str>),
) -> bool {
    match (row.requested_by_kind.as_deref().zip(row.requested_by_id.as_deref()), resolver_pair) {
        (Some((kind, id)), (Some(resolver_kind), Some(resolver_id))) => {
            kind == resolver_kind && id == resolver_id
        }
        _ => row.requested_by.as_deref().is_some_and(|req| req.trim().eq_ignore_ascii_case(resolver.trim())),
    }
}

/// The membership roles configured to decide approvals in `org`
/// (`orgs.approval_roles`, default `[org_owner]`; task #3102).
fn approval_roles_of(c: &rusqlite::Connection, org: &str) -> UaResult<Vec<String>> {
    ua_store::org::OrgRead::approval_roles(&mut ua_store::org::SqliteOrg::new(c), org)
}

/// Why `caller` may not decide an approval of `row`, or `None` when it may
/// (task #3102). In `default`: a verified human, as before. In any other
/// organization: a verified session with a user principal whose live
/// membership there is active and holds a role in that organization's
/// configured approver roles (`approval_roles`, default `[org_owner]`).
fn approver_refusal_for_org(
    c: &rusqlite::Connection,
    org_id: &str,
    caller: &Caller,
) -> UaResult<Option<UaError>> {
    if caller.org_id != org_id {
        return Ok(Some(UaError::denied(
            "org_mismatch",
            format!(
                "refusing to decide an approval of organization {org_id:?} as a caller in {:?}",
                caller.org_id
            ),
        )));
    }
    if org_id == ua_core::DEFAULT_ORG {
        if ua_org::authz::human(caller) {
            return Ok(None);
        }
        return Ok(Some(UaError::denied(
            "not_human",
            "only a verified human operator can approve (a human bearer token, or `ua call --label <human>` on the hub host)",
        )));
    }
    if !ua_org::authz::person(caller) || ua_org::authz::person_user_id(caller).is_none() {
        return Ok(Some(UaError::denied(
            "not_human",
            format!(
                "only a verified person session of the organization can decide its approvals; {:?} is not one",
                caller.label
            ),
        )));
    }
    let Some(m) = ua_org::authz::caller_membership(c, caller)? else {
        return Ok(Some(UaError::denied(
            "membership_required",
            format!(
                "{:?} holds no membership that signs in to organization {:?}",
                caller.label, caller.org_id
            ),
        )));
    };
    if !m.org_active {
        return Ok(Some(UaError::denied(
            "organization_suspended",
            format!("organization {:?} is suspended; no member may decide its approvals", caller.org_id),
        )));
    }
    let roles = approval_roles_of(c, org_id)?;
    if roles.iter().any(|r| r == m.role.as_str()) {
        return Ok(None);
    }
    Ok(Some(UaError::denied(
        "role_required",
        format!(
            "deciding this approval needs one of the organization's approver roles ({}); the membership holds {}",
            roles.join(", "),
            m.role.as_str()
        ),
    )))
}

fn approver_refusal(
    c: &rusqlite::Connection,
    row: &ApprovalRow,
    caller: &Caller,
) -> UaResult<Option<UaError>> {
    approver_refusal_for_org(c, &row.org_id, caller)
}

/// The one tool covered by the `#3467` default-organization hub-owner
/// browser-session self-approval exception.
const OWNER_DISPATCH_SELF_APPROVE_TOOL: &str = "dispatch_task";

/// Whether `caller` qualifies for the narrow `#3467` default-organization
/// hub-owner browser-session self-approval exception for one-shot
/// `dispatch_task` approvals.
///
/// Decision-side browser proof: requires all of
/// 1. `cfg.approval_owner_dispatch_self_approve_enabled == true`,
/// 2. `row.org_id == DEFAULT_ORG` and `caller.org_id == DEFAULT_ORG`,
/// 3. `row.tool == "dispatch_task"` (exact match),
/// 4. verified person caller with a `PrincipalKind::User` id matching the
///    pending row's `(requested_by_kind = "user", requested_by_id = user_id)`,
/// 5. live `UiSessionFence` bound to the direct browser request with
///    `fence.direct_owner_dispatch_self_approve == true`,
///    `fence.org_id == DEFAULT_ORG`, and `fence.user_id == user_id`,
/// 6. `is_hub_owner(c, cfg, user_id)` and `require_live_hub_owner_session(c, cfg, fence)`
///    passing inside the committing transaction,
/// 7. live policy document names no separation-of-duties rule covering
///    `dispatch_task` and matches the non-null park-time `row.policy_digest`.
fn owner_dispatch_self_approve_allowed(
    c: &rusqlite::Connection,
    cfg: &Config,
    row: &ApprovalRow,
    caller: &Caller,
    ui_fence: Option<&crate::people::UiSessionFence>,
) -> UaResult<bool> {
    if !cfg.approval_owner_dispatch_self_approve_enabled {
        return Ok(false);
    }
    if row.org_id != ua_core::DEFAULT_ORG || caller.org_id != ua_core::DEFAULT_ORG {
        return Ok(false);
    }
    if row.tool != OWNER_DISPATCH_SELF_APPROVE_TOOL {
        return Ok(false);
    }
    if !ua_org::authz::person(caller) {
        return Ok(false);
    }
    let Some(caller_uid) = ua_org::authz::person_user_id(caller) else {
        return Ok(false);
    };
    if row.requested_by_kind.as_deref() != Some("user") || row.requested_by_id.as_deref() != Some(caller_uid)
    {
        return Ok(false);
    }
    let Some(fence) = ui_fence else {
        return Ok(false);
    };
    if !fence.direct_owner_dispatch_self_approve
        || fence.org_id != ua_core::DEFAULT_ORG
        || fence.user_id != caller_uid
    {
        return Ok(false);
    }
    if !crate::people::is_hub_owner(c, cfg, caller_uid)? {
        return Ok(false);
    }
    if crate::people::require_live_hub_owner_session(c, cfg, fence).is_err() {
        return Ok(false);
    }
    let (live_digest, sod_tools) = crate::policy_binding::live_policy_digest_and_sod_tools(cfg)?;
    if ua_store::evidence_bundle::sod_tools_cover(&sod_tools, OWNER_DISPATCH_SELF_APPROVE_TOOL) {
        return Ok(false);
    }
    // Refuse self-approval when the park-time policy digest is missing or
    // disagrees with live policy: the resolved event stamps the park-time
    // `row.policy_revision`/`row.policy_digest`, so approving without a
    // matching digest would fail open or bind `self_approved: true` to a stale
    // (potentially SoD) policy revision.
    let Some(parked_digest) = row.policy_digest.as_deref() else {
        return Ok(false);
    };
    Ok(parked_digest.eq_ignore_ascii_case(&live_digest))
}

/// Whether `caller` is the verified `org_owner` of the non-default
/// organization `org`: a person session with a user principal whose active
/// membership there holds `org_owner`. The owner decision of 2026-12-16 makes
/// an `org_owner` the one role that may resolve its own request in its own
/// organization (recorded as `self_approved: true` on the event); `default`
/// keeps the verified-human rule and its self-approval refusal (apart from
/// the narrow opt-in `#3467` `dispatch_task` exception in
/// [`owner_dispatch_self_approve_allowed`]).
fn is_org_owner_of(c: &rusqlite::Connection, caller: &Caller, org: &str) -> UaResult<bool> {
    if org == ua_core::DEFAULT_ORG || caller.org_id != org {
        return Ok(false);
    }
    if !ua_org::authz::person(caller) || ua_org::authz::person_user_id(caller).is_none() {
        return Ok(false);
    }
    let Some(m) = ua_org::authz::caller_membership(c, caller)? else {
        return Ok(false);
    };
    Ok(m.org_active && m.role == ua_org::authz::OrgRole::OrgOwner)
}

fn resolve(
    ctx: &ToolCtx,
    args: ResolveArgs,
    ui_fence: Option<&crate::people::UiSessionFence>,
) -> UaResult<Value> {
    let caller = ctx.caller.clone();
    let cfg = ctx.hub.cfg().clone();
    ctx.hub.db().write(|tx| {
        require_org(tx, &caller.org_id)?;
        // Another organization's approval answers exactly as a missing one.
        let row = get(tx, &caller.org_id, args.id)?;
        // The resolver is always the caller. `resolved_by` is accepted for
        // contract compatibility but never trusted: an unverified caller
        // naming a human must not be able to approve as that human.
        let resolver = caller.label.clone();
        if let Some(claimed) = args.resolved_by.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && claimed != resolver
        {
            return Err(UaError::denied(
                "resolver_mismatch",
                format!("resolved_by {claimed:?} does not match the caller {resolver:?}"),
            ));
        }
        let want_reusable_scope: Option<&str> = match args.pass_scope.as_deref().map(str::trim) {
            None | Some("") | Some("once") => {
                if args.pass_duration_secs.is_some() || args.pass_max_uses.is_some() {
                    return Err(UaError::invalid(
                        "pass_duration_secs and pass_max_uses require pass_scope = \"session\"",
                    ));
                }
                None
            }
            Some("session") => {
                if args.decision != "approve" {
                    return Err(UaError::invalid("pass_scope is only valid when decision is \"approve\""));
                }
                Some("session")
            }
            Some("repo") | Some("session_and_repo") => {
                return Err(UaError::invalid(
                    "only pass_scope = \"session\" is supported in Slice 1 (`repo` and `session_and_repo` are not enabled)",
                ));
            }
            Some(other) => {
                return Err(UaError::invalid(format!(
                    "pass_scope must be \"once\" or \"session\", not {other:?}"
                )));
            }
        };
        let now = ua_core::time::now();
        let mut self_approved = false;
        let mut reusable_spec: Option<(String, String, String, String, i64)> = None;
        let new_status = match args.decision.as_str() {
            "approve" => {
                if row.status != "pending" {
                    return Err(UaError::conflict(format!("approval {} is {}, not pending", row.id, row.status)));
                }
                if let Some(e) = approver_refusal(tx, &row, &caller)? {
                    return Err(e);
                }
                // By pair or by the recorded label: a person who shares the
                // requesting agent's label never approves its request - except
                // the organization's own org_owner inside its organization
                // (owner decision 2026-12-16), recorded as self_approved.
                // Reusable passes NEVER permit self-grant, even for non-default
                // org_owner (`docs/approvals.md` §2.3, `#3185` Slice 1).
                let requester = is_requester(tx, &row, &caller)?
                    || row.requested_by.as_deref() == Some(caller.label.as_str());
                if requester {
                    if want_reusable_scope.is_some() {
                        return Err(UaError::denied(
                            "self_approval",
                            "a reusable approval pass cannot be self-granted; an independent approver is required",
                        ));
                    }
                    if crate::families::profiles::is_profile_definition_write_tool(&row.tool) {
                        return Err(UaError::denied(
                            "self_approval",
                            "profile definition changes require an independent approver and cannot be self-approved",
                        ));
                    }
                    if is_org_owner_of(tx, &caller, &row.org_id)?
                        || owner_dispatch_self_approve_allowed(tx, &cfg, &row, &caller, ui_fence)?
                    {
                        self_approved = true;
                    } else {
                        return Err(UaError::denied(
                            "self_approval",
                            "the approver must differ from the requester",
                        ));
                    }
                }
                if let Some(_scope) = want_reusable_scope {
                    if !cfg.approval_reusable_passes_enabled {
                        return Err(UaError::denied(
                            "reusable_passes_disabled",
                            "reusable approval passes are disabled in hub configuration (approval_reusable_passes_enabled = false)",
                        ));
                    }
                    if !ua_store::approvals::is_reusable_pass_eligible_tool(&row.tool) {
                        return Err(UaError::denied(
                            "tool_not_reusable_eligible",
                            format!("tool {:?} is not eligible for reusable approval passes", row.tool),
                        ));
                    }
                    let org_tools = ua_store::org::OrgRead::approval_reusable_pass_tools(
                        &mut ua_store::org::SqliteOrg::new(tx),
                        &row.org_id,
                    )?;
                    if !org_tools.iter().any(|t| t == &row.tool) {
                        return Err(UaError::denied(
                            "tool_not_in_org_allowlist",
                            format!(
                                "tool {:?} is not enabled in this organization's approval_reusable_pass_tools allow-list",
                                row.tool
                            ),
                        ));
                    }
                    let (Some(rk), Some(rid)) =
                        (row.requested_by_kind.clone(), row.requested_by_id.clone())
                    else {
                        return Err(UaError::denied(
                            "reusable_pass_requester_unbound",
                            "a reusable pass requires a verified requester principal (kind, id)",
                        ));
                    };
                    let Some(anchor) = ua_store::approvals::requested_session_anchor(tx, &row.org_id, row.id)?
                    else {
                        return Err(UaError::denied(
                            "reusable_pass_session_unbound",
                            "this approval request has no server-verified session anchor (`cred:` or `mcp:`); only a one-shot pass can be granted",
                        ));
                    };
                    let max_hours = cfg
                        .approval_pass_ttl_hours
                        .min(cfg.approval_reusable_pass_max_hours)
                        .min(ua_store::approvals::REUSABLE_PASS_HARD_MAX_HOURS);
                    if !max_hours.is_finite() || max_hours <= 0.0 {
                        return Err(UaError::invalid(
                            "hub reusable pass TTL ceiling is non-positive",
                        ));
                    }
                    let max_secs = (max_hours * 3600.0).floor() as i64;
                    let duration_secs = match args.pass_duration_secs {
                        Some(d) if d < 1 => {
                            return Err(UaError::invalid("pass_duration_secs must be at least 1"));
                        }
                        Some(d) if d > max_secs => {
                            return Err(UaError::invalid(format!(
                                "pass_duration_secs ({d}) exceeds the hub ceiling ({max_secs}s)"
                            )));
                        }
                        Some(d) => d,
                        None => max_secs,
                    };
                    let max_uses = match args.pass_max_uses {
                        Some(m) if m < 1 => {
                            return Err(UaError::invalid("pass_max_uses must be at least 1"));
                        }
                        Some(m) if m > ua_store::approvals::REUSABLE_PASS_HARD_MAX_USES => {
                            return Err(UaError::invalid(format!(
                                "pass_max_uses ({m}) exceeds the hard ceiling ({})",
                                ua_store::approvals::REUSABLE_PASS_HARD_MAX_USES
                            )));
                        }
                        Some(m) => m,
                        None => i64::from(cfg.approval_reusable_pass_default_max_uses.max(1))
                            .min(ua_store::approvals::REUSABLE_PASS_HARD_MAX_USES),
                    };
                    let expires_at = ua_core::time::parse_ts(&now)
                        .and_then(|t| t.checked_add(jiff::SignedDuration::from_secs(duration_secs)).ok())
                        .map(ua_core::time::format_ts)
                        .ok_or_else(|| UaError::internal("failed to compute reusable pass expiry"))?;
                    reusable_spec = Some((rk, rid, anchor, expires_at, max_uses));
                }
                if row.tool == crate::families::deliverables::RELEASE_TOOL {
                    crate::families::deliverables::require_independent_approver(
                        &row.payload, row.requested_by.as_deref().unwrap_or_default(), &resolver,
                    )?;
                }
                if row.tool == crate::families::cost::OVERRIDE_REQUEST_TOOL {
                    let allowed = if row.org_id == ua_core::DEFAULT_ORG {
                        ua_org::authz::Authz::new(&cfg)
                            .holds(&caller, &[ua_org::authz::Authority::Operator], &caller.org_id)
                    } else {
                        ua_org::authz::holds_org_role(
                            tx,
                            &caller,
                            ua_org::authz::OrgRole::OrgOwner,
                            &caller.org_id,
                        )?
                    };
                    if !allowed {
                        return Err(UaError::denied(
                            "operator_authorization_required",
                            "approving a budget override requires a human holding Authority::Operator in the \
                             default organization, or an org_owner of another organization",
                        ));
                    }
                }
                "approved"
            }
            "deny" => {
                if row.status != "pending" {
                    return Err(UaError::conflict(format!("approval {} is {}, not pending", row.id, row.status)));
                }
                "denied"
            }
            "revoke" => {
                if row.status != "approved" {
                    return Err(UaError::conflict(format!(
                        "only an unconsumed approved pass can be revoked; approval {} is {}",
                        row.id, row.status
                    )));
                }
                "revoked"
            }
            other => return Err(UaError::invalid(format!("decision must be approve, deny or revoke, not {other:?}"))),
        };
        // A requester's own deny or revoke: matched by the pair when the
        // request recorded one (so the label's next holder after a forget is
        // not the requester, and a renamed agent still is), by the label
        // otherwise. The receipt decides "the requester withdrew it" the
        // same way, by pair when both events record one (#2889), so a
        // renamed agent's withdrawal is exported as the agent's.
        let by_requester = is_requester(tx, &row, &caller)?;
        if new_status != "approved" && !by_requester {
            // Deny and revoke by someone other than the requester need a
            // decider role (a verified human in `default`; the organization's
            // approver roles elsewhere).
            if let Some(e) = approver_refusal(tx, &row, &caller)? {
                return Err(e);
            }
        }
        if new_status == "approved" || !by_requester {
            // A decision: the decider must be in the approval's organization.
            ua_org::authz::require_same_org(&caller, &row.org_id)?;
        }
        let transport = transport_name(&caller);
        // The resolver's own verified pair (condition D1: the credential that
        // resolved it, not the requester's), written with the label in the
        // same statement, so a re-resolution never leaves an earlier
        // resolver's pair beside a new label; `NULL` when not recorded.
        let (kind, id) = requester_pair(tx, &caller)?;
        let (kind, id) = if id.is_some() { (kind, id.as_deref()) } else { (None, None) };
        tx.execute(
            "UPDATE approvals SET status = ?2, reason = ?3, resolved_by = ?4, resolved_at = ?5, updated_at = ?5, \
             resolved_transport = ?6, resolved_by_kind = ?8, resolved_by_id = ?9 WHERE org_id = ?7 AND id = ?1",
            params![row.id, new_status, args.reason, resolver, now, transport, row.org_id, kind, id],
        )?;
        if new_status == "revoked" {
            for pass in ua_store::approvals::find_active_passes_for_approval(tx, &row.org_id, row.id)? {
                ua_store::approvals::revoke_pass(
                    tx,
                    &pass,
                    &resolver,
                    kind,
                    id,
                    &now,
                    args.reason.as_deref(),
                )?;
            }
        }
        if new_status == "revoked" {
            crate::families::governance::plan_starts::approval_revoked(tx, &row.org_id, row.id, &caller.label)?;
        }
        if row.tool == crate::families::relay::TOOL {
            // The relay keeps a message's text in its approval only while
            // the approval is pending, and drops a withdrawn draft's text.
            crate::families::relay::approval_decided(tx, &caller, &row, new_status)?;
        }
        let self_resolved = resolver_is_requester(&row, &resolver, (kind, id));
        let mut event = json!({
            "approval_id": row.id,
            "tool": row.tool,
            "decision": args.decision,
            "resolved_by": resolver,
            // Whether this decision was made by the requester, recorded as a
            // fact rather than inferred later from a label. Two things read it
            // and neither may lose it: a cross-organization receipt, whose
            // labels are redacted but whose facts are not, and an export taken
            // after a relay withdrawal overwrote the row's `resolved_by` with
            // the canceller (#2880). Decided as the receipt decides it
            // ([`resolver_is_requester`]).
            "resolver_is_requester": self_resolved,
            "transport": transport,
            "payload_sha256": payload_sha256(&row.tool, &row.payload),
        });
        if new_status == "approved" {
            // The expiry under the TTL configured when the human approved.
            event["expires_at"] = json!(pass_expires_at(&cfg, Some(&now)));
        }
        if self_approved {
            // An org_owner approving its own request in a non-default
            // organization (2026-12-16), or a default-org hub owner approving
            // its own one-shot `dispatch_task` from a live browser session
            // when `approval_owner_dispatch_self_approve_enabled` is on
            // (`#3467`); said explicitly, not inferred from labels.
            event["self_approved"] = json!(true);
        }
        put_pair(&mut event, "resolved_by", (kind, id));
        crate::policy_binding::put_stored_event_fields(
            &mut event,
            row.policy_digest.as_deref(),
            row.policy_revision,
            row.policy_binding_mode.as_deref(),
        );
        ledger::append(
            tx,
            EventInput::new(&row.org_id, "agent.approval.resolved", event).by(&caller.label),
        )?;
        let reusable_pass = if let Some((rk, rid, anchor, expires_at, max_uses)) = reusable_spec {
            let req_label = row.requested_by.as_deref().unwrap_or_default();
            Some(ua_store::approvals::insert_pass(
                tx,
                &ua_store::approvals::NewApprovalPass {
                    org_id: &row.org_id,
                    source_approval_id: row.id,
                    tool: &row.tool,
                    requester_kind: &rk,
                    requester_id: &rid,
                    requester_label: req_label,
                    scope_kind: "session",
                    scope_session_key: Some(&anchor),
                    scope_repo: None,
                    max_uses,
                    created_at: &now,
                    expires_at: &expires_at,
                    approved_by: &resolver,
                    approved_by_kind: kind,
                    approved_by_id: id,
                    approved_transport: &transport,
                    reason: args.reason.as_deref(),
                },
            )?)
        } else {
            None
        };
        let mut out = json!({ "ok": true, "approval": get(tx, &row.org_id, row.id)? });
        if let Some(pass) = reusable_pass {
            out["reusable_pass"] = json!(pass);
        }
        Ok(out)
    })
}

/// Write the one-shot `dispatch_task` approval behind a plan start
/// (`docs/plan-starts.md`): requested by the plan's lead, resolved by the hub
/// owner `caller`, both in this transaction. The rules of [`resolve`] hold:
/// the resolver must be able to approve in the organization and must not be
/// the requester. The requested event says `via: plan_start`: the lead filed
/// the plan, not this call.
pub(crate) fn insert_plan_start(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    n: &ua_store::plan_starts::NewPlanStart<'_>,
) -> UaResult<i64> {
    let org = n.org_id;
    require_org(tx, org)?;
    if let Some(e) = approver_refusal_for_org(tx, n.org_id, caller)? {
        return Err(e);
    }
    if n.lead.0.eq_ignore_ascii_case(n.owner.0) {
        return Err(UaError::denied("self_approval", "the approver must differ from the requester"));
    }
    let policy = crate::policy_binding::resolve_live_fresh(tx, cfg)?;
    if !policy.digest.eq_ignore_ascii_case(n.policy_digest) {
        return Err(UaError::denied("binding_changed", "the policy changed during this approval; try again"));
    }
    crate::policy_binding::observe_in_tx(tx, &policy)?;
    let id = ua_store::plan_starts::insert_approval(tx, n)?;
    crate::policy_binding::stamp_approval_request(tx, n.org_id, id, &policy, None)?;
    let mut requested = json!({
        "approval_id": id,
        "tool": OWNER_DISPATCH_SELF_APPROVE_TOOL,
        "requested_by": n.lead.0,
        "payload_sha256": n.payload_sha256,
        "via": "plan_start",
    });
    crate::policy_binding::put_event_fields(&mut requested, &policy);
    put_pair(&mut requested, "requested_by", (Some("agent"), Some(n.lead.1)));
    ledger::append(tx, EventInput::new(org, "agent.approval.requested", requested).by(&caller.label))?;
    let mut resolved = json!({
        "approval_id": id,
        "tool": OWNER_DISPATCH_SELF_APPROVE_TOOL,
        "decision": "approve",
        "resolved_by": n.owner.0,
        "resolver_is_requester": false,
        "transport": n.transport,
        "payload_sha256": n.payload_sha256,
        "expires_at": n.expires_at,
    });
    put_pair(&mut resolved, "resolved_by", (Some("user"), Some(n.owner.1)));
    crate::policy_binding::put_event_fields(&mut resolved, &policy);
    ledger::append(tx, EventInput::new(org, "agent.approval.resolved", resolved).by(&caller.label))?;
    Ok(id)
}

/// Revoke the unspent approval of plan start `s`, recorded as
/// `approval_resolve` records a revoke.
pub(crate) fn revoke_plan_start(
    tx: &mut WriteTx<'_>,
    caller: &Caller,
    s: &ua_store::plan_starts::PlanStart,
    reason: &str,
) -> UaResult<()> {
    if let Some(e) = approver_refusal_for_org(tx, &s.org_id, caller)? {
        return Err(e);
    }
    let org = s.org_id.as_str();
    let transport = transport_name(caller);
    let (kind, id) = requester_pair(tx, caller)?;
    let pair = if id.is_some() { (kind, id.as_deref()) } else { (None, None) };
    let by = ua_store::plan_starts::Revoker { label: &caller.label, pair, transport: &transport };
    if !ua_store::plan_starts::revoke_approval(tx, s, &by, reason, &ua_core::time::now())? {
        return Ok(());
    }
    let (digest, revision, mode) =
        crate::policy_binding::approval_policy_fields(tx, &s.org_id, s.approval_id)?;
    let mut event = json!({
        "approval_id": s.approval_id,
        "tool": OWNER_DISPATCH_SELF_APPROVE_TOOL,
        "decision": "revoke",
        "resolved_by": caller.label,
        "resolver_is_requester": false,
        "transport": transport,
        "payload_sha256": s.payload_sha256,
    });
    put_pair(&mut event, "resolved_by", pair);
    crate::policy_binding::put_stored_event_fields(&mut event, digest.as_deref(), revision, mode.as_deref());
    ledger::append(tx, EventInput::new(org, "agent.approval.resolved", event).by(&caller.label))?;
    Ok(())
}

fn revoke_pass_tool(ctx: &ToolCtx, args: RevokePassArgs) -> UaResult<Value> {
    let caller = ctx.caller.clone();
    ctx.hub.db().write(|tx| {
        require_org(tx, &caller.org_id)?;
        let Some(pass) = ua_store::approvals::get_pass(tx, &caller.org_id, args.pass_id)? else {
            return Err(UaError::not_found(format!("approval pass {}", args.pass_id)));
        };
        let (caller_kind, caller_id) = requester_pair(tx, &caller)?;
        let is_pass_requester = caller_kind == Some(pass.requester_kind.as_str())
            && caller_id.as_deref() == Some(pass.requester_id.as_str());
        if !is_pass_requester && let Some(err) = approver_refusal_for_org(tx, &pass.org_id, &caller)? {
            return Err(err);
        }
        let now = ua_core::time::now();
        let (by_kind, by_id) =
            if caller_id.is_some() { (caller_kind, caller_id.as_deref()) } else { (None, None) };
        let revoked = ua_store::approvals::revoke_pass(
            tx,
            &pass,
            &caller.label,
            by_kind,
            by_id,
            &now,
            args.reason.as_deref(),
        )?;
        Ok(json!({ "ok": true, "reusable_pass": revoked }))
    })
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "approval_pending",
            "List queued approval requests oldest-first, split into pending, live one-shot passes, \
             expired passes and active reusable passes.",
            |ctx: ToolCtx, a: PendingArgs| blocking(move || list_pending(&ctx, a)),
        )
        .family("approvals")
        .read_only(),
    );
    r.add(
        tool(
            "approval_resolve",
            "Approve, deny or revoke one approval. In `default` approve needs a verified human \
             approver different from the requester, except when \
             approval_owner_dispatch_self_approve_enabled is on and a verified hub owner approves \
             its own one-shot dispatch_task request from a live Control Center browser session \
             with no separation-of-duties policy rule for dispatch_task (recorded \
             self_approved: true). In another organization approve needs a verified \
             person session whose active membership role is in the organization's configured \
             approver roles (default org_owner); an org_owner may resolve its own one-shot request \
             there (recorded self_approved: true). Optional pass_scope=\"session\" (with \
             pass_duration_secs and pass_max_uses) grants a scoped reusable pass for an \
             approval_tools-gated opt-in allow-listed tool when enabled and approved by an \
             independent approver; unlike a one-shot approval, a reusable pass matches \
             (organization, tool, requester, session) and covers any arguments to that tool \
             (not bound to the original request's payload).",
            |ctx: ToolCtx, a: ResolveArgs| {
                let ui_fence = crate::people::current_ui_session();
                blocking(move || resolve(&ctx, a, ui_fence.as_ref()))
            },
        )
        .family("approvals"),
    );
    r.add(
        tool(
            "approval_pass_revoke",
            "Immediately revoke an active reusable approval pass in the caller's organization. \
             May be called by an authorized approver or by the pass's own requester. Appends an \
             agent.approval.pass_revoked ledger event.",
            |ctx: ToolCtx, a: RevokePassArgs| blocking(move || revoke_pass_tool(&ctx, a)),
        )
        .family("approvals"),
    );
}

#[cfg(test)]
mod admission_race_tests {
    use super::*;
    use ua_core::identity::Transport;
    use ua_core::{ActorKind, Profile};

    #[test]
    fn admission_vs_gate_policy_snapshot_race_fails_closed_without_spending_pass() {
        let tmp = tempfile::tempdir().unwrap();
        let policy_path = tmp.path().join("policy.yaml");
        std::fs::write(
            &policy_path,
            "version: 1\nenabled: true\nrules:\n  - name: allow_all\n    type: tool\n    tool: \"*\"\n    action: allow\n",
        )
        .unwrap();
        let mut cfg = Config::for_home(tmp.path());
        cfg.policy_file = Some(policy_path);
        cfg.human_identities = vec!["operator".into()];
        let hub = Hub::in_memory(cfg).unwrap();
        crate::people::bootstrap(&hub).unwrap();

        let mut dev = Caller::local("builder-1", Transport::Mcp);
        dev.kind = ActorKind::Agent;
        dev.profile = Profile::Developer;

        let mut op = Caller::local("operator", Transport::Http);
        op.kind = ActorKind::Human;
        op.profile = Profile::Coordinator;

        let args = json!({ "task_id": 1 });
        let cfg_clone = hub.cfg().clone();
        let dev_clone = dev.clone();
        let args_clone = args.clone();
        let approval_id = hub
            .db()
            .write(move |tx| {
                let (outcome, _) = gate_via_with_policy_detail(
                    tx,
                    &cfg_clone,
                    &dev_clone,
                    "git_merge_task",
                    &args_clone,
                    Some("merge test"),
                    false,
                    None,
                    None,
                    None,
                )?;
                Ok(match outcome {
                    GateOutcome::Pending { approval_id } => approval_id,
                    other => panic!("expected pending approval, got {other:?}"),
                })
            })
            .unwrap();

        let ctx = ToolCtx { hub: hub.clone(), caller: op, resolved_profile: None };
        resolve(
            &ctx,
            ResolveArgs {
                id: approval_id,
                decision: "approve".into(),
                resolved_by: None,
                reason: Some("ok".into()),
                pass_scope: None,
                pass_duration_secs: None,
                pass_max_uses: None,
            },
            None,
        )
        .unwrap();

        // Simulate policy drift between admission and the approval gate by passing a stale
        // admission digest that disagrees with the live policy on disk.
        let cfg_clone2 = hub.cfg().clone();
        let stale_digest = "0".repeat(64);
        let err = hub
            .db()
            .write(move |tx| {
                gate_via_with_policy_detail(
                    tx,
                    &cfg_clone2,
                    &dev,
                    "git_merge_task",
                    &args,
                    Some("merge test"),
                    false,
                    None,
                    None,
                    Some(stale_digest.as_str()),
                )
            })
            .unwrap_err();
        assert!(
            matches!(&err, UaError::Denied { reason_code, .. } if reason_code == "binding_changed"),
            "expected binding_changed on admission-vs-gate race, got: {err:?}"
        );

        let (status, refused_count): (String, i64) = hub
            .db()
            .read(move |c| {
                let status: String =
                    c.query_row("SELECT status FROM approvals WHERE id = ?1", [approval_id], |r| r.get(0))?;
                let count: i64 = c.query_row(
                    "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.approval.refused' \
                     AND json_extract(payload, '$.detail') = 'policy_changed_during_admission'",
                    [],
                    |r| r.get(0),
                )?;
                Ok((status, count))
            })
            .unwrap();
        assert_eq!(status, "approved", "pass must not be spent when admission digest drifted");
        assert_eq!(refused_count, 1, "expected exactly one admission-race refusal event");
    }
}
