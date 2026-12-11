//! The public relay: `relay_manage`.
//!
//! An agent drafts a message for a public surface (today, a comment on a
//! GitHub issue or pull request). The hub runs public-safety gates over it
//! ([`gates`]); a human approves the exact text and destination; only then is
//! it sent ([`github`]). Actions:
//!
//! * `check`: run the gates only. Needs an identity; nothing is stored, and
//!   the ledger records the verdict and categories (never the text).
//! * `draft`: run the gates and store the draft. A blocked draft is recorded
//!   without its text. `check` and `draft` together are limited to
//!   `relay_checks_per_hour` runs per caller, so the private denylist cannot
//!   be probed term by term.
//! * `request_send`: re-run the gates under the current configuration, check
//!   the destination and credential, and park a human approval bound to the
//!   draft id, channel, target and exact text. The approval record holds the
//!   text (and an escaped view of it) only while it is pending: once it is
//!   decided, only the SHA-256, sizes and link hosts remain.
//! * `send`: the requester repeats the exact text. Refused unless it matches
//!   the stored text byte for byte, the stored draft still matches what the
//!   approval bound, and the gates still pass. Consumes the one-time pass,
//!   marks the draft `sending`, posts, then records `sent`, `failed` or
//!   `uncertain`.
//! * `status`, `list`, `cancel`.
//! * `resolve`: a human who checked the thread records the outcome of an
//!   `uncertain` (or stranded `sending`) send. Never posts.
//!
//! The ledger records the destination, sizes, the text's SHA-256 and the
//! gate verdicts (categories and counts), never the text and never a
//! denylist pattern.

pub mod gates;
pub mod github;

use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{ActorKind, Caller, Config, UaError, UaResult};
use ua_store::{EventInput, SchemaPart, WriteTx, ledger};

use self::gates::{Gates, Verdict};
use self::github::{Outcome, Target};
use crate::approvals::{self, GateOutcome, Refusal, RefusalReason};
use crate::families::managed_secrets;
use crate::families::plans::parse_params;
use crate::registry::{Registry, ToolCtx, tool};

/// The tool name approvals are recorded under.
pub const TOOL: &str = "relay_manage";
/// The only channel in this build.
pub const CHANNEL: &str = "github";
/// Refuse texts larger than this many bytes before running any gate.
const MAX_INPUT_BYTES: usize = 4 * gates::MAX_CHARS_CEILING;
const ERROR_CHARS: usize = 300;

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "relay.v1",
    sql: "
CREATE TABLE IF NOT EXISTS relay_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel TEXT NOT NULL,
    target TEXT NOT NULL,
    text TEXT,
    text_sha256 TEXT NOT NULL,
    chars INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('pass','block')),
    findings TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL CHECK (status IN
        ('blocked','draft','pending_approval','sending','sent','failed','uncertain','cancelled')),
    approval_id INTEGER,
    requested_by TEXT NOT NULL,
    receipt TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    sent_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_relay_messages_status ON relay_messages(status, id);
CREATE INDEX IF NOT EXISTS idx_relay_messages_requester ON relay_messages(requested_by, id);
CREATE INDEX IF NOT EXISTS idx_relay_messages_content ON relay_messages(target, text_sha256);
",
};

/// `organization.v1.tools.relay`: `org_id` on `relay_messages` and the
/// generated `relay_messages_org_exists` / `relay_messages_org_immutable`
/// triggers. Every existing draft takes the default organization: drafting
/// and sending have served only the default organization's callers, and a
/// draft's approval was created in its requester's organization. Nothing is
/// moved or dropped. No key rebuild: a draft id is an AUTOINCREMENT id.
pub const TENANT_PART: ua_store::Procedure =
    ua_store::org::tenant_part("organization.v1.tools.relay", &["relay_messages"]);

/// `relay.v2.org_scope`: indexes led by `org_id` for the list, the
/// requester's list and the one-live-attempt check, and triggers that keep
/// a draft's approval in the draft's own organization. A draft names no
/// task.
pub const ORG_SCOPE: SchemaPart = SchemaPart {
    name: "relay.v2.org_scope",
    sql: "
CREATE INDEX IF NOT EXISTS idx_relay_messages_org_status ON relay_messages(org_id, status, id);
CREATE INDEX IF NOT EXISTS idx_relay_messages_org_requester ON relay_messages(org_id, requested_by, id);
CREATE INDEX IF NOT EXISTS idx_relay_messages_org_content ON relay_messages(org_id, target, text_sha256);
CREATE INDEX IF NOT EXISTS idx_relay_messages_org_approval ON relay_messages(org_id, approval_id)
    WHERE approval_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS relay_messages_org_approval BEFORE INSERT ON relay_messages
WHEN NEW.approval_id IS NOT NULL
 AND EXISTS (SELECT 1 FROM approvals WHERE id = NEW.approval_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'approval belongs to another organization'); END;
CREATE TRIGGER IF NOT EXISTS relay_messages_org_approval_update BEFORE UPDATE OF approval_id ON relay_messages
WHEN NEW.approval_id IS NOT NULL
 AND EXISTS (SELECT 1 FROM approvals WHERE id = NEW.approval_id AND org_id IS NOT NEW.org_id)
BEGIN SELECT RAISE(ABORT, 'approval belongs to another organization'); END;
",
};

fn sha256(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn clip(s: &str) -> String {
    s.chars().take(ERROR_CHARS).collect()
}

fn require_identity(caller: &Caller) -> UaResult<()> {
    if caller.kind == ActorKind::Anonymous {
        return Err(UaError::denied("identity_required", "the relay requires an authenticated identity"));
    }
    Ok(())
}

// --- rows ------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Row {
    id: i64,
    channel: String,
    target: String,
    text: Option<String>,
    text_sha256: String,
    chars: i64,
    bytes: i64,
    verdict: String,
    findings: Value,
    status: String,
    approval_id: Option<i64>,
    requested_by: String,
    /// The requester's verified `(kind, id)` pair (`requested_by_kind`,
    /// `requested_by_id`, writer-passed since slice I7a), `None` when not
    /// recorded. Never serialized.
    requested_by_kind: Option<String>,
    requested_by_id: Option<String>,
    receipt: Option<Value>,
    error: Option<String>,
    created_at: String,
    updated_at: String,
    sent_at: Option<String>,
}

fn row_from(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    let json_col = |s: Option<String>| s.and_then(|s| serde_json::from_str(&s).ok());
    Ok(Row {
        id: r.get("id")?,
        channel: r.get("channel")?,
        target: r.get("target")?,
        text: r.get("text")?,
        text_sha256: r.get("text_sha256")?,
        chars: r.get("chars")?,
        bytes: r.get("bytes")?,
        verdict: r.get("verdict")?,
        findings: json_col(r.get("findings")?).unwrap_or(Value::Null),
        status: r.get("status")?,
        approval_id: r.get("approval_id")?,
        requested_by: r.get("requested_by")?,
        requested_by_kind: r.get("requested_by_kind")?,
        requested_by_id: r.get("requested_by_id")?,
        receipt: json_col(r.get("receipt")?),
        error: r.get("error")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
        sent_at: r.get("sent_at")?,
    })
}

/// Draft `id` of organization `org`. Another organization's draft answers
/// exactly as a missing one.
fn load(c: &Connection, org: &str, id: i64) -> UaResult<Row> {
    c.query_row("SELECT * FROM relay_messages WHERE org_id = ?2 AND id = ?1", params![id, org], row_from)
        .optional()?
        .ok_or_else(|| UaError::not_found(format!("relay draft {id}")))
}

/// Refuse an organization that `orgs` does not hold, or holds suspended,
/// before anything is written. The `org_exists` trigger fires only on
/// insert, so a cancel or a resolve would otherwise pass.
fn require_org(c: &Connection, org: &str) -> UaResult<()> {
    let status: Option<String> =
        c.query_row("SELECT status FROM orgs WHERE id = ?1", [org], |r| r.get(0)).optional()?;
    match status.as_deref() {
        Some("active") => Ok(()),
        None => Err(UaError::denied(
            "unknown_organization",
            format!("unknown organization {org:?}; no relay draft was changed"),
        )),
        Some(_) => Err(UaError::denied(
            "organization_suspended",
            format!("organization {org:?} is suspended; no relay draft was changed"),
        )),
    }
}

impl Row {
    /// Without the text: for lists and for callers other than the requester.
    fn summary(&self) -> Value {
        json!({
            "draft_id": self.id,
            "channel": self.channel,
            "target": self.target,
            "status": self.status,
            "verdict": self.verdict,
            "categories": self.findings.get("categories").cloned().unwrap_or(json!({})),
            "chars": self.chars,
            "bytes": self.bytes,
            "text_sha256": self.text_sha256,
            "approval_id": self.approval_id,
            "requested_by": self.requested_by,
            "receipt": self.receipt,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "sent_at": self.sent_at,
        })
    }

    /// The payload a human approves. Every value that changes what is sent,
    /// or where, is in it; the gate adds the requester. It binds the exact
    /// text (by SHA-256) and target, and the credential it will post with
    /// (by name and keyed fingerprint), so a token swapped after the
    /// approval cannot post under another account. For the approver it also
    /// carries the text, the text with every non-ASCII character escaped
    /// (`\u{200B}`), and the host of every link; the two text fields are
    /// dropped from the record once the approval is decided
    /// ([`approval_decided`]).
    fn approval_payload(&self, credential: &Credential) -> Value {
        let text = self.text.as_deref().unwrap_or_default();
        json!({
            "action": "send",
            "draft_id": self.id,
            "channel": self.channel,
            "target": self.target,
            "text": self.text,
            "text_escaped": self.text.as_deref().map(gates::escaped),
            "text_sha256": self.text_sha256,
            "chars": self.chars,
            "bytes": self.bytes,
            "link_hosts": gates::link_hosts(text),
            "credential": { "name": credential.name, "fingerprint": credential.fingerprint },
        })
    }

    /// Whether `caller` requested this draft (slice I7d): a draft whose
    /// requester pair is recorded is its principal's only, whatever label
    /// either holds now, so the label's next holder after a forget does not
    /// get it; a draft with no pair (a legacy row, a principal-less
    /// requester) is matched by its label. The whole `(kind, id)` pair is
    /// compared, never the id alone: a caller whose verified id equals the
    /// recorded id under another kind is not the requester. No id is read
    /// from a label.
    fn requested_by_caller(&self, caller: &Caller) -> bool {
        match &self.requested_by_id {
            Some(id) => caller.principal().is_some_and(|(kind, own)| {
                self.requested_by_kind.as_deref() == Some(kind.as_str()) && own == id
            }),
            None => self.requested_by == caller.label,
        }
    }

    fn owned_by(&self, caller: &Caller) -> UaResult<()> {
        if self.requested_by_caller(caller) {
            Ok(())
        } else {
            Err(UaError::denied(
                "not_requester",
                format!(
                    "relay draft {} belongs to {}; only its requester can do that",
                    self.id, self.requested_by
                ),
            ))
        }
    }
}

/// The fields of an approval payload that hold the text itself.
const TEXT_FIELDS: [&str; 2] = ["text", "text_escaped"];

/// `payload` with the text fields set to null: what an approval record keeps
/// once it is decided.
pub(crate) fn without_text(payload: &Value) -> Value {
    let mut p = payload.clone();
    if let Some(m) = p.as_object_mut() {
        for k in TEXT_FIELDS {
            if m.contains_key(k) {
                m.insert(k.into(), Value::Null);
            }
        }
    }
    p
}

fn drop_approval_text(tx: &WriteTx<'_>, org: &str, approval_id: i64, payload: &Value) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals SET payload = ?2 WHERE org_id = ?3 AND id = ?1",
        params![approval_id, approvals::canonical_payload(&without_text(payload)), org],
    )?;
    Ok(())
}

/// Cancel a draft whose approval was denied or withdrawn, dropping its text.
fn cancel_withdrawn(
    tx: &mut WriteTx<'_>,
    caller: &Caller,
    org: &str,
    row: &Row,
    approval_id: i64,
    approval_status: &str,
) -> UaResult<()> {
    tx.execute(
        "UPDATE relay_messages SET status = 'cancelled', text = NULL, error = ?2, updated_at = ?3 \
         WHERE org_id = ?4 AND id = ?1",
        params![row.id, format!("approval {approval_id} was {approval_status}"), ua_core::time::now(), org],
    )?;
    emit(
        tx,
        caller,
        "relay.cancelled",
        json!({
            "draft_id": row.id, "approval_id": approval_id, "approval_status": approval_status,
            "target": row.target, "previous_status": row.status,
            "transport": approvals::transport_name(caller),
        }),
    )
}

/// Called by `approval_resolve` once a relay approval is decided. The
/// approval record keeps the text only while it is pending, so the text
/// fields are dropped from it now; a denial or revocation also cancels the
/// draft and drops its stored text, since that text will never be sent.
pub fn approval_decided(
    tx: &mut WriteTx<'_>,
    caller: &Caller,
    approval: &approvals::ApprovalRow,
    status: &str,
) -> UaResult<()> {
    drop_approval_text(tx, &approval.org_id, approval.id, &approval.payload)?;
    if matches!(status, "denied" | "revoked") {
        let row = tx
            .query_row(
                "SELECT * FROM relay_messages WHERE org_id = ?2 AND approval_id = ?1 \
                 AND status = 'pending_approval'",
                params![approval.id, approval.org_id],
                row_from,
            )
            .optional()?;
        if let Some(row) = row {
            cancel_withdrawn(tx, caller, &approval.org_id, &row, approval.id, status)?;
        }
    }
    Ok(())
}

/// At most `relay_checks_per_hour` gate runs (`check` and `draft`) per
/// caller in the last hour, counted from the ledger.
fn throttle(c: &Connection, cfg: &Config, caller: &Caller) -> UaResult<()> {
    let limit = i64::from(cfg.relay_checks_per_hour);
    let since = jiff::Timestamp::from_millisecond(ua_core::time::now_ms() - 3_600_000)
        .map(ua_core::time::format_ts)
        .map_err(|e| UaError::internal(e.to_string()))?;
    let runs: i64 = c.query_row(
        "SELECT COUNT(*) FROM event_log WHERE created_at >= ?1 AND channel IN ('relay.check', 'relay.drafted') \
         AND originator = ?2",
        params![since, caller.label],
        |r| r.get(0),
    )?;
    if runs >= limit {
        return Err(UaError::denied(
            "rate_limited",
            format!(
                "the relay's gates run at most {limit} times an hour per caller (check and draft); try later"
            ),
        ));
    }
    Ok(())
}

/// Append a relay event about a draft of the caller's organization.
///
/// ORG-EVENT-DEFAULT: the event is written to the default organization's
/// ledger, so another organization's event names no target and carries no
/// reason or error text (`plans::ledger_text`), and its originator is the
/// neutral `system`. Only status, list, cancel and resolve serve another
/// organization, and it has no drafts to act on (see `require_hub_org`).
fn emit(tx: &mut WriteTx<'_>, caller: &Caller, channel: &str, mut payload: Value) -> UaResult<()> {
    let org = caller.org_id.as_str();
    if org != ua_core::DEFAULT_ORG {
        for k in ["target", "reason", "error"] {
            if let Some(t) = payload.get(k).and_then(Value::as_str).map(str::to_string) {
                payload[k] = crate::families::plans::ledger_text(org, &t);
            }
        }
    }
    let by = approvals::ledger_originator(org, &caller.label);
    ledger::append(tx, EventInput::new(ua_core::DEFAULT_ORG, channel, payload).by(by))?;
    Ok(())
}

// --- arguments ------------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageArgs {
    /// One of check, draft, request_send, send, status, list, cancel, resolve.
    pub action: String,
    /// The action's arguments. check/draft: `{target, text, channel?}` with
    /// target `owner/repo#123` and channel `github` (the default).
    /// request_send: `{draft_id}`. send: `{draft_id, text}` where text is the
    /// exact approved text. status: `{draft_id}` or `{approval_id}`. list:
    /// `{status?, limit?}`. cancel: `{draft_id, reason?}`. resolve (a human):
    /// `{draft_id, outcome: delivered|not_delivered, reason?}`.
    pub params: Option<Value>,
}

fn default_channel() -> String {
    CHANNEL.into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftParams {
    #[serde(default = "default_channel")]
    channel: String,
    #[serde(alias = "destination")]
    target: String,
    text: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdParams {
    draft_id: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SendParams {
    draft_id: i64,
    text: String,
    #[serde(default, alias = "destination")]
    target: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusParams {
    draft_id: Option<i64>,
    approval_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    status: Option<String>,
    #[serde(default = "default_limit")]
    limit: i64,
}

fn default_limit() -> i64 {
    50
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelParams {
    draft_id: i64,
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveParams {
    draft_id: i64,
    /// `delivered` or `not_delivered`.
    outcome: String,
    reason: Option<String>,
}

/// A `sending` draft older than this is presumed stranded (the request
/// timeout is 20 seconds), so a human may record its outcome.
const SENDING_STALE_SECS: i64 = 120;

// --- check and draft --------------------------------------------------------------------------

/// A validated draft: the destination and the gates' verdict on the text.
struct Prepared {
    target: Target,
    text: String,
    verdict: Verdict,
}

fn prepare(cfg: &Config, p: DraftParams) -> UaResult<Prepared> {
    if p.channel.trim() != CHANNEL {
        return Err(UaError::invalid(format!(
            "unknown relay channel {:?}; this hub relays to: {CHANNEL}",
            p.channel
        )));
    }
    let target = github::parse_target(&p.target)?;
    github::require_allowed(cfg, &target)?;
    if p.text.trim().is_empty() {
        return Err(UaError::invalid("text must be a non-empty string"));
    }
    if p.text.len() > MAX_INPUT_BYTES {
        return Err(UaError::invalid(format!("text is over {MAX_INPUT_BYTES} bytes")));
    }
    let verdict = Gates::from_config(cfg)?.check(&p.text);
    Ok(Prepared { target, text: p.text, verdict })
}

async fn check(ctx: ToolCtx, p: DraftParams) -> UaResult<Value> {
    require_identity(&ctx.caller)?;
    require_hub_org(&ctx.caller, "check")?;
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let d = crate::registry::blocking(move || prepare(hub.cfg(), p)).await?;
    let (hub, caller2) = (ctx.hub.clone(), caller.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            throttle(tx, hub.cfg(), &caller2)?;
            // Verdict and categories only: never the text, its hash or a pattern.
            emit(
                tx,
                &caller2,
                "relay.check",
                json!({
                    "channel": CHANNEL, "target": d.target.canonical(), "verdict": d.verdict.label(),
                    "categories": d.verdict.categories(),
                }),
            )?;
            let mut out = d.verdict.to_json();
            out["channel"] = json!(CHANNEL);
            out["target"] = json!(d.target.canonical());
            out["chars"] = json!(d.text.chars().count());
            out["bytes"] = json!(d.text.len());
            out["text_sha256"] = json!(sha256(&d.text));
            out["stored"] = json!(false);
            Ok(out)
        })
        .await
}

async fn draft(ctx: ToolCtx, p: DraftParams) -> UaResult<Value> {
    require_identity(&ctx.caller)?;
    require_hub_org(&ctx.caller, "draft")?;
    let d = prepare(ctx.hub.cfg(), p)?;
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            throttle(tx, hub.cfg(), &caller)?;
            let passed = d.verdict.passed();
            let report = d.verdict.to_json();
            let (sha, chars, bytes) = (sha256(&d.text), d.text.chars().count() as i64, d.text.len() as i64);
            let status = if passed { "draft" } else { "blocked" };
            let now = ua_core::time::now();
            // A blocked draft is kept without its text: it may hold the very
            // secret or personal data the gates caught.
            let stored_text = passed.then_some(d.text.as_str());
            let (kind, id) = caller.actor_pair(&caller.label);
            tx.execute(
                "INSERT INTO relay_messages (org_id, channel, target, text, text_sha256, chars, bytes, verdict, \
                 findings, status, requested_by, created_at, updated_at, requested_by_kind, requested_by_id) \
                 VALUES (?12, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, ?13, ?14)",
                params![
                    CHANNEL,
                    d.target.canonical(),
                    stored_text,
                    sha,
                    chars,
                    bytes,
                    d.verdict.label(),
                    report.to_string(),
                    status,
                    caller.label,
                    now,
                    caller.org_id,
                    kind,
                    id
                ],
            )?;
            let id = tx.last_insert_rowid();
            emit(
                tx,
                &caller,
                "relay.drafted",
                json!({
                    "draft_id": id, "channel": CHANNEL, "target": d.target.canonical(), "chars": chars,
                    "bytes": bytes, "text_sha256": sha, "verdict": d.verdict.label(),
                    "categories": d.verdict.categories(),
                }),
            )?;
            let mut out = report;
            out["draft_id"] = json!(id);
            out["status"] = json!(status);
            out["channel"] = json!(CHANNEL);
            out["target"] = json!(d.target.canonical());
            out["chars"] = json!(chars);
            out["text_sha256"] = json!(sha);
            out["hint"] = json!(if passed {
                "call relay_manage request_send {draft_id} to ask a human to approve this exact text"
            } else {
                "nothing can be sent: fix every finding and draft again"
            });
            Ok(out)
        })
        .await
}

// --- request_send ---------------------------------------------------------------------------

/// The draft's text, re-checked under the current configuration: the
/// destination is still allowed, the gates still pass, and the adapter has a
/// usable credential. Run before a human is asked and again before sending.
fn recheck(c: &Connection, cfg: &Config, row: &Row) -> UaResult<(Target, String)> {
    let text =
        row.text.clone().ok_or_else(|| UaError::conflict(format!("relay draft {} has no text", row.id)))?;
    if sha256(&text) != row.text_sha256 {
        return Err(UaError::denied(
            "approval_mismatch",
            format!("relay draft {} changed after it was drafted; nothing was sent", row.id),
        ));
    }
    let target = github::parse_target(&row.target)?;
    github::require_allowed(cfg, &target)?;
    let verdict = Gates::from_config(cfg)?.check(&text);
    if !verdict.passed() {
        return Err(UaError::denied(
            "relay_blocked",
            format!(
                "relay draft {} no longer passes the public-safety gates ({}); nothing was sent. Draft again.",
                row.id,
                serde_json::to_string(&verdict.categories()).unwrap_or_default()
            ),
        ));
    }
    github::api_base(cfg)?;
    let name = github::secret_name(cfg)?;
    if !managed_secrets::bound_to(c, ua_core::DEFAULT_ORG, name, github::CONSUMER)? {
        return Err(UaError::denied(
            "relay_unavailable",
            format!("managed secret {name:?} is not set or not bound to consumer {:?}", github::CONSUMER),
        ));
    }
    Ok((target, text))
}

/// The relay's GitHub credential: its managed-secret name, the token and the
/// token's keyed fingerprint.
struct Credential {
    name: String,
    token: secrecy::SecretBox<str>,
    fingerprint: String,
}

fn credential(tx: &rusqlite::Connection, cfg: &ua_core::Config) -> UaResult<Credential> {
    let name = github::secret_name(cfg)?.to_string();
    let (token, fingerprint) =
        managed_secrets::load_for_consumer(tx, cfg, ua_core::DEFAULT_ORG, &name, github::CONSUMER).map_err(
            |e| {
                UaError::denied(
                    "relay_unavailable",
                    format!(
                        "the relay's GitHub credential is not usable: {}",
                        e.reason_code().unwrap_or(e.code())
                    ),
                )
            },
        )?;
    if token.expose_secret().trim().is_empty() || token.expose_secret().contains(['\r', '\n', '\0']) {
        return Err(UaError::denied(
            "relay_unavailable",
            "the relay's GitHub credential is not a single-line token",
        ));
    }
    Ok(Credential { name, token, fingerprint })
}

/// The relay posts with the hub's GitHub credential, a managed secret of the
/// default organization, to the hub's repository allowlist under the hub's
/// gate configuration: another organization's caller is refused before
/// anything is read, so it never sends under that credential. Checking and
/// drafting are refused too: a draft could never be sent, and their events
/// would name another organization's target and requester in the default
/// organization's ledger. Its status, list, cancel and resolve read only its
/// own organization's drafts, of which there are none.
fn require_hub_org(caller: &Caller, action: &str) -> UaResult<()> {
    if caller.org_id != ua_core::DEFAULT_ORG {
        return Err(UaError::denied(
            "org_unsupported",
            format!(
                "relay {action} posts with the hub's GitHub credential and serves the default organization only; \
                 nothing was read or sent"
            ),
        ));
    }
    Ok(())
}

async fn request_send(ctx: ToolCtx, p: IdParams) -> UaResult<Value> {
    require_identity(&ctx.caller)?;
    require_hub_org(&ctx.caller, "request_send")?;
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            let row = load(tx, &caller.org_id, p.draft_id)?;
            row.owned_by(&caller)?;
            match row.status.as_str() {
                "draft" => {}
                "pending_approval" => {
                    let approval = row.approval_id.map(|a| approvals::get(tx, &caller.org_id, a)).transpose()?;
                    return Ok(json!({
                        "draft_id": row.id, "status": row.status, "approval_id": row.approval_id,
                        "approval_status": approval.map(|a| a.status), "already_requested": true,
                    }));
                }
                other => {
                    return Err(UaError::conflict(format!(
                        "relay draft {} is {other}; only a draft that passed the gates can be sent for approval",
                        row.id
                    )));
                }
            }
            let (target, text) = recheck(tx, hub.cfg(), &row)?;
            let credential = credential(tx, hub.cfg())?;
            let payload = row.approval_payload(&credential);
            let approval_id = match approvals::gate(tx, hub.cfg(), &caller, TOOL, &payload)? {
                GateOutcome::Pending { approval_id } => approval_id,
                // A fresh draft id has never been requested, so no decision
                // can exist for it yet; refuse rather than spend one.
                other => {
                    return Err(UaError::internal(format!(
                        "unexpected approval state for relay draft {}: {other:?}",
                        row.id
                    )));
                }
            };
            tx.execute(
                "UPDATE relay_messages SET status = 'pending_approval', approval_id = ?2, updated_at = ?3 \
                 WHERE org_id = ?4 AND id = ?1",
                params![row.id, approval_id, ua_core::time::now(), caller.org_id],
            )?;
            emit(
                tx,
                &caller,
                "relay.send_requested",
                json!({
                    "draft_id": row.id, "approval_id": approval_id, "channel": row.channel,
                    "target": target.canonical(), "chars": row.chars, "bytes": row.bytes,
                    "text_sha256": row.text_sha256,
                }),
            )?;
            Ok(json!({
                "draft_id": row.id,
                "status": "pending_approval",
                "approval_id": approval_id,
                "channel": row.channel,
                "target": target.canonical(),
                "text": text,
                "hint": "a human approves with approval_resolve(id, 'approve'); then call relay_manage send \
                         {draft_id, text} with exactly this text",
            }))
        })
        .await
}

// --- send ------------------------------------------------------------------------------------

/// Everything the network step needs, resolved under the write lock.
struct Ready {
    row: Row,
    target: Target,
    text: String,
    approval_id: i64,
    token: SecretString,
}

/// Ledger the refusal of a send that no longer matches its draft's
/// approval: `presented` builds what the call presented from the approved
/// payload.
fn refuse_send(
    tx: &mut WriteTx<'_>,
    caller: &Caller,
    row: &Row,
    reason: RefusalReason,
    presented: impl Fn(&Value) -> Value,
) -> UaResult<()> {
    let mut r = Refusal::new(TOOL, reason);
    if let Some(id) = row.approval_id {
        let approved = approvals::get(tx, &caller.org_id, id)?.payload;
        let shown = presented(&approved);
        r = r
            .approval(id)
            .hashes(
                Some(approvals::payload_sha256(TOOL, &approved)),
                Some(approvals::payload_sha256(TOOL, &shown)),
            )
            .changed(approvals::changed_fields(&without_text(&approved), &shown));
    }
    approvals::refused(tx, &caller.org_id, &caller.label, &r, None)
}

fn first_difference(a: &str, b: &str) -> usize {
    a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count()
}

/// Phase one, in one write transaction: verify everything, consume the pass
/// and mark the draft `sending`. `Ok(Err(..))` commits (a re-parked
/// approval) and still refuses.
fn begin_send(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    caller: &Caller,
    p: &SendParams,
) -> UaResult<Result<Ready, UaError>> {
    let row = load(tx, &caller.org_id, p.draft_id)?;
    row.owned_by(caller)?;
    match row.status.as_str() {
        "pending_approval" => {}
        "draft" => {
            return Err(UaError::conflict(format!(
                "relay draft {} has no approval request; call request_send first",
                row.id
            )));
        }
        "sent" => return Err(UaError::conflict(format!("relay draft {} was already sent", row.id))),
        other => {
            return Err(UaError::conflict(format!("relay draft {} is {other}; it cannot be sent", row.id)));
        }
    }
    let stored = row.text.clone().unwrap_or_default();
    if p.text != stored {
        let presented = |a: &Value| {
            let mut v = without_text(a);
            v["text_sha256"] = json!(sha256(&p.text));
            v["chars"] = json!(p.text.chars().count());
            v["bytes"] = json!(p.text.len());
            v
        };
        refuse_send(tx, caller, &row, RefusalReason::BindingChanged, presented)?;
        return Err(UaError::denied(
            "text_mismatch",
            format!(
                "the text differs from the approved text of relay draft {} (first difference at character {}); \
                 nothing was sent. Draft again for a new approval.",
                row.id,
                first_difference(&p.text, &stored)
            ),
        ));
    }
    if let Some(t) = p.target.as_deref()
        && github::parse_target(t).map(|t| t.canonical()).ok().as_deref() != Some(row.target.as_str())
    {
        let presented = |a: &Value| {
            let mut v = without_text(a);
            v["target"] =
                json!(github::parse_target(t).map(|t| t.canonical()).unwrap_or_else(|_| t.to_string()));
            v
        };
        refuse_send(tx, caller, &row, RefusalReason::BindingChanged, presented)?;
        return Err(UaError::denied(
            "target_mismatch",
            format!("relay draft {} was approved for another target; nothing was sent", row.id),
        ));
    }
    let (target, text) = recheck(tx, cfg, &row)?;
    // One live attempt per text and target: an earlier send with no known
    // outcome may already be public.
    let open: Option<i64> = tx
        .query_row(
            "SELECT id FROM relay_messages WHERE org_id = ?4 AND target = ?1 AND text_sha256 = ?2 AND id != ?3 \
             AND status IN ('sending','uncertain') LIMIT 1",
            params![row.target, row.text_sha256, row.id, caller.org_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(other) = open {
        return Err(UaError::conflict_code(
            "relay_duplicate",
            format!(
                "relay draft {other} sent this exact text to {} with no confirmed outcome; it may already be \
                 public, so this one is not sent",
                row.target
            ),
        ));
    }
    let credential = credential(tx, cfg)?;
    let payload = row.approval_payload(&credential);
    let id = row.approval_id.ok_or_else(|| {
        UaError::conflict(format!("relay draft {} has no approval; call request_send", row.id))
    })?;
    let approval = approvals::get(tx, &caller.org_id, id)?;
    // The record drops the text once decided; the SHA-256 still binds it.
    let stored_text = approval.payload.get("text").filter(|t| !t.is_null());
    let same_requester = match approval.requested_by_id.as_deref() {
        Some(id) => caller.principal().is_some_and(|(kind, own)| {
            approval.requested_by_kind.as_deref() == Some(kind.as_str()) && own == id
        }),
        None => approval.requested_by.as_deref() == Some(caller.label.as_str()),
    };
    let bound = approval.tool == TOOL
        && same_requester
        && without_text(&approval.payload) == without_text(&payload)
        && stored_text.is_none_or(|t| Some(t) == payload.get("text"));
    if !bound {
        let mut changed =
            approvals::changed_fields(&without_text(&approval.payload), &without_text(&payload));
        if !same_requester {
            changed.push("requester".into());
        }
        if changed.is_empty() {
            changed.push("text".into());
        }
        let r = Refusal::new(TOOL, RefusalReason::BindingChanged)
            .approval(id)
            .hashes(
                Some(approvals::payload_sha256(TOOL, &approval.payload)),
                Some(approvals::payload_sha256(TOOL, &payload)),
            )
            .changed(changed);
        approvals::refused(tx, &caller.org_id, &caller.label, &r, None)?;
        return Err(UaError::denied(
            "approval_mismatch",
            format!(
                "relay draft {} no longer matches what approval {id} bound (text, target, channel or credential \
                 changed); nothing was sent",
                row.id
            ),
        ));
    }
    let approval_id = match approval.status.as_str() {
        "pending" => return Ok(Err(UaError::ApprovalRequired { tool: TOOL.into(), approval_id: id })),
        "approved" if !approvals::pass_expired(cfg, approval.resolved_at.as_deref()) => {
            let now = ua_core::time::now();
            tx.execute(
                "UPDATE approvals SET status = 'consumed', consumed_at = ?2, updated_at = ?2, payload = ?3 \
                 WHERE org_id = ?4 AND id = ?1 AND status = 'approved'",
                params![
                    id,
                    now,
                    approvals::canonical_payload(&without_text(&approval.payload)),
                    approval.org_id
                ],
            )?;
            ledger::append(
                tx,
                EventInput::new(
                    ua_core::DEFAULT_ORG,
                    "agent.approval.consumed",
                    json!({
                        "approval_id": id,
                        "tool": TOOL,
                        "payload_sha256": approvals::payload_sha256(TOOL, &approval.payload),
                    }),
                )
                // ORG-EVENT-DEFAULT: another organization's label is not the
                // originator in the default ledger.
                .by(approvals::ledger_originator(&approval.org_id, &caller.label)),
            )?;
            id
        }
        "approved" => {
            // The pass expired unspent: ask a human again.
            tx.execute(
                "UPDATE approvals SET status = 'expired', updated_at = ?2 WHERE org_id = ?3 AND id = ?1",
                params![id, ua_core::time::now(), approval.org_id],
            )?;
            let sha = approvals::payload_sha256(TOOL, &approval.payload);
            let r = Refusal::new(TOOL, RefusalReason::Expired)
                .approval(id)
                .hashes(Some(sha.clone()), Some(sha))
                .expired_at(approvals::pass_expires_at(cfg, approval.resolved_at.as_deref()));
            approvals::refused(
                tx,
                &approval.org_id,
                &caller.label,
                &r,
                Some(format!("{}:expired:{id}", approvals::REFUSED)),
            )?;
            drop_approval_text(tx, &approval.org_id, id, &approval.payload)?;
            let GateOutcome::Pending { approval_id } = approvals::gate(tx, cfg, caller, TOOL, &payload)?
            else {
                return Err(UaError::internal(format!(
                    "unexpected approval state for relay draft {}",
                    row.id
                )));
            };
            tx.execute(
                "UPDATE relay_messages SET approval_id = ?2, updated_at = ?3 WHERE org_id = ?4 AND id = ?1",
                params![row.id, approval_id, ua_core::time::now(), caller.org_id],
            )?;
            return Ok(Err(UaError::ApprovalRequired { tool: TOOL.into(), approval_id }));
        }
        status @ ("denied" | "revoked") => {
            let sha = approvals::payload_sha256(TOOL, &approval.payload);
            let r = Refusal::new(TOOL, RefusalReason::Denied)
                .approval(id)
                .hashes(Some(sha.clone()), Some(sha))
                .status(status);
            approvals::refused(tx, &approval.org_id, &caller.label, &r, None)?;
            drop_approval_text(tx, &approval.org_id, id, &approval.payload)?;
            cancel_withdrawn(tx, caller, &caller.org_id, &row, id, status)?;
            return Ok(Err(UaError::denied(
                "approval_denied",
                format!(
                    "approval {id} was {status}: {}; relay draft {} is cancelled and its text dropped",
                    approval.reason.unwrap_or_default(),
                    row.id
                ),
            )));
        }
        other => {
            return Err(UaError::conflict(format!(
                "approval {id} is {other}; draft again for a new human decision"
            )));
        }
    };
    tx.execute(
        "UPDATE relay_messages SET status = 'sending', approval_id = ?2, updated_at = ?3 \
         WHERE org_id = ?4 AND id = ?1",
        params![row.id, approval_id, ua_core::time::now(), caller.org_id],
    )?;
    emit(
        tx,
        caller,
        "relay.sending",
        json!({
            "draft_id": row.id, "approval_id": approval_id, "channel": row.channel, "target": row.target,
            "chars": row.chars, "bytes": row.bytes, "text_sha256": row.text_sha256,
        }),
    )?;
    Ok(Ok(Ready { row, target, text, approval_id, token: credential.token }))
}

async fn send(ctx: ToolCtx, p: SendParams) -> UaResult<Value> {
    require_identity(&ctx.caller)?;
    require_hub_org(&ctx.caller, "send")?;
    let (hub, caller) = (ctx.hub.clone(), ctx.caller.clone());
    let ready = ctx.hub.db().write_async(move |tx| begin_send(tx, hub.cfg(), &caller, &p)).await??;
    let outcome = github::post_comment(ctx.hub.cfg(), &ready.token, &ready.target, &ready.text).await;
    let Ready { row, approval_id, .. } = ready;
    let (status, channel, receipt, http_status, error) = match &outcome {
        Outcome::Sent(r) => ("sent", "relay.sent", Some(r.clone()), r.get("http_status").cloned(), None),
        Outcome::Failed { http_status, error } => {
            ("failed", "relay.send_failed", None, http_status.map(|s| json!(s)), Some(clip(error)))
        }
        Outcome::Uncertain { http_status, error } => {
            ("uncertain", "relay.send_uncertain", None, http_status.map(|s| json!(s)), Some(clip(error)))
        }
    };
    let caller = ctx.caller.clone();
    let (rec, err) = (receipt.clone(), error.clone());
    let row2 = row.clone();
    let recorded = ctx
        .hub
        .db()
        .write_async(move |tx| {
            let now = ua_core::time::now();
            tx.execute(
                "UPDATE relay_messages SET status = ?2, receipt = ?3, error = ?4, updated_at = ?5, \
                 sent_at = CASE WHEN ?2 = 'sent' THEN ?5 ELSE sent_at END WHERE org_id = ?6 AND id = ?1",
                params![row2.id, status, rec.as_ref().map(Value::to_string), err, now, caller.org_id],
            )?;
            emit(
                tx,
                &caller,
                channel,
                json!({
                    "draft_id": row2.id, "approval_id": approval_id, "channel": row2.channel,
                    "target": row2.target, "chars": row2.chars, "bytes": row2.bytes,
                    "text_sha256": row2.text_sha256, "http_status": http_status,
                    "comment_id": rec.as_ref().and_then(|r| r.get("comment_id").cloned()),
                    "error": err,
                }),
            )
        })
        .await;
    if let Err(e) = &recorded {
        tracing::warn!(draft_id = row.id, error = %e, "relay outcome not recorded");
    }
    match outcome {
        Outcome::Sent(receipt) => Ok(json!({
            "draft_id": row.id,
            "status": "sent",
            "approval_id": approval_id,
            "channel": row.channel,
            "target": row.target,
            "receipt": receipt,
            "recording_gap": recorded.is_err(),
        })),
        Outcome::Failed { error, http_status } => Err(UaError::invalid(format!(
            "relay send of draft {} was rejected by GitHub or never reached it{}: {}. Nothing was posted. The \
             approval was consumed; draft again for a new human decision.",
            row.id,
            http_status.map(|s| format!(" (HTTP {s})")).unwrap_or_default(),
            clip(&error)
        ))),
        Outcome::Uncertain { error, .. } => Err(UaError::conflict_code(
            "relay_uncertain",
            format!(
                "relay send of draft {} has an unknown outcome: {}. The comment may be public, so it is not \
                 retried; check the thread before drafting again.",
                row.id,
                clip(&error)
            ),
        )),
    }
}

// --- status, list, cancel ----------------------------------------------------------------------

fn can_see_text(caller: &Caller, row: &Row) -> bool {
    ua_org::authz::human(caller) || row.requested_by_caller(caller)
}

async fn status(ctx: ToolCtx, p: StatusParams) -> UaResult<Value> {
    let caller = ctx.caller.clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            // Another organization's draft, by id or by its approval,
            // answers exactly as a missing one.
            let row = match (p.draft_id, p.approval_id) {
                (Some(id), None) => load(c, &caller.org_id, id)?,
                (None, Some(a)) => c
                    .query_row(
                        "SELECT * FROM relay_messages WHERE org_id = ?2 AND approval_id = ?1",
                        params![a, caller.org_id],
                        row_from,
                    )
                    .optional()?
                    .ok_or_else(|| UaError::not_found(format!("no relay draft with approval {a}")))?,
                _ => return Err(UaError::invalid("give exactly one of draft_id or approval_id")),
            };
            if !ua_org::authz::human(&caller) && !row.requested_by_caller(&caller) {
                return Err(UaError::not_found(format!("relay draft {}", row.id)));
            }
            // A draft and its approval are in one organization
            // (`relay_messages_org_approval`), the reader's. An approval
            // that is nonetheless missing reports as none rather than
            // failing the call.
            let approval = match row.approval_id.map(|a| approvals::get(c, &caller.org_id, a)) {
                Some(Ok(a)) => Some(a),
                Some(Err(UaError::NotFound(_))) | None => None,
                Some(Err(e)) => return Err(e),
            };
            let mut out = row.summary();
            out["findings"] = row.findings.get("findings").cloned().unwrap_or(json!([]));
            out["approval_status"] = json!(approval.as_ref().map(|a| a.status.clone()));
            out["resolved_by"] = json!(approval.and_then(|a| a.resolved_by));
            if can_see_text(&caller, &row) {
                out["text"] = json!(row.text);
            }
            Ok(out)
        })
        .await
}

const STATUSES: [&str; 8] =
    ["blocked", "draft", "pending_approval", "sending", "sent", "failed", "uncertain", "cancelled"];

async fn list(ctx: ToolCtx, p: ListParams) -> UaResult<Value> {
    if let Some(s) = p.status.as_deref()
        && !STATUSES.contains(&s)
    {
        return Err(UaError::invalid(format!("status must be one of {STATUSES:?}")));
    }
    let limit = p.limit.clamp(1, 200);
    // Humans see every draft of their organization; an agent sees its own:
    // by its verified `(kind, id)` pair where the draft recorded one, by
    // label where it did not (slice I7d; the pair, never the id alone, as
    // `Row::requested_by_caller` compares it).
    let who = (!ua_org::authz::human(&ctx.caller)).then(|| ctx.caller.label.clone());
    let who_pair = who.as_ref().and_then(|_| ctx.caller.principal());
    let who_kind = who_pair.map(|(kind, _)| kind.as_str());
    let who_id = who_pair.map(|(_, id)| id.to_string());
    let org = ctx.caller.org_id.clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            let mut stmt = c.prepare(
                "SELECT * FROM relay_messages WHERE org_id = ?4 AND (?1 IS NULL OR status = ?1) \
                 AND (?2 IS NULL OR (requested_by_kind = ?6 AND requested_by_id = ?5) \
                      OR (requested_by_id IS NULL AND requested_by = ?2)) \
                 ORDER BY id DESC LIMIT ?3",
            )?;
            let rows: Vec<Value> = stmt
                .query_map(params![p.status, who, limit, org, who_id, who_kind], row_from)?
                .map(|r| r.map(|r| r.summary()))
                .collect::<Result<_, _>>()?;
            Ok(json!({ "drafts": rows, "count": rows.len() }))
        })
        .await
}

async fn cancel(ctx: ToolCtx, p: CancelParams) -> UaResult<Value> {
    require_identity(&ctx.caller)?;
    let caller = ctx.caller.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &caller.org_id)?;
            let row = load(tx, &caller.org_id, p.draft_id)?;
            if !ua_org::authz::human(&caller) {
                row.owned_by(&caller)?;
            }
            if !matches!(row.status.as_str(), "draft" | "blocked" | "pending_approval") {
                return Err(UaError::conflict(format!(
                    "relay draft {} is {}; it cannot be cancelled",
                    row.id, row.status
                )));
            }
            let now = ua_core::time::now();
            let reason = p.reason.as_deref().map(clip).unwrap_or_else(|| "relay draft cancelled".into());
            // Withdraw the human decision too, so it can never be spent. The
            // row records the latest decision (this withdrawal: who, when,
            // through what), as approval_resolve's revoke does; the earlier
            // approval stays in the ledger (`agent.approval.resolved`).
            let mut approval_status = None;
            if let Some(a) = row.approval_id {
                // Unlike `status`, a missing approval fails the cancel: the
                // draft must not be marked cancelled while a decision that
                // can still be spent stays live where this caller cannot
                // withdraw it. Fail closed. (A draft's approval is in its own
                // organization, `relay_messages_org_approval`.)
                let approval = approvals::get(tx, &caller.org_id, a)?;
                let new = match approval.status.as_str() {
                    "pending" => Some("denied"),
                    "approved" => Some("revoked"),
                    _ => None,
                };
                if let Some(new) = new {
                    let (kind, id) = caller.actor_pair(&caller.label);
                    tx.execute(
                        "UPDATE approvals SET status = ?2, reason = ?3, resolved_by = ?4, resolved_at = ?5, \
                         updated_at = ?5, resolved_transport = ?6, resolved_by_kind = ?8, resolved_by_id = ?9 \
                         WHERE org_id = ?7 AND id = ?1",
                        params![
                            a,
                            new,
                            reason,
                            caller.label,
                            now,
                            approvals::transport_name(&caller),
                            approval.org_id,
                            kind,
                            id
                        ],
                    )?;
                    approval_status = Some(new);
                }
                // Neither record keeps text that will never be sent.
                drop_approval_text(tx, &approval.org_id, a, &approval.payload)?;
            }
            // The text never went out; do not keep it.
            tx.execute(
                "UPDATE relay_messages SET status = 'cancelled', text = NULL, error = ?2, updated_at = ?3 \
                 WHERE org_id = ?4 AND id = ?1",
                params![row.id, reason, now, caller.org_id],
            )?;
            emit(
                tx,
                &caller,
                "relay.cancelled",
                json!({
                    "draft_id": row.id, "approval_id": row.approval_id, "approval_status": approval_status,
                    "target": row.target, "previous_status": row.status,
                    "transport": approvals::transport_name(&caller),
                }),
            )?;
            Ok(json!({
                "draft_id": row.id, "status": "cancelled", "approval_id": row.approval_id,
                "approval_status": approval_status,
            }))
        })
        .await
}

/// A human records the outcome of a send that has none: `uncertain`, or
/// `sending` long after its request must have ended. Never posts anything.
async fn resolve(ctx: ToolCtx, p: ResolveParams) -> UaResult<Value> {
    if !ua_org::authz::human(&ctx.caller) {
        return Err(UaError::denied(
            "not_human",
            "recording a relay send's outcome needs a verified human who checked the thread",
        ));
    }
    let status = match p.outcome.as_str() {
        "delivered" => "sent",
        "not_delivered" => "failed",
        other => {
            return Err(UaError::invalid(format!(
                "outcome must be delivered or not_delivered, not {other:?}"
            )));
        }
    };
    let caller = ctx.caller.clone();
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &caller.org_id)?;
            let row = load(tx, &caller.org_id, p.draft_id)?;
            let stale = ua_core::time::parse_ts(&row.updated_at)
                .is_some_and(|t| ua_core::time::now_ms() / 1000 - t.as_second() > SENDING_STALE_SECS);
            match row.status.as_str() {
                "uncertain" => {}
                "sending" if stale => {}
                "sending" => {
                    return Err(UaError::conflict(format!(
                        "relay draft {} is still being sent; record its outcome once the request has ended",
                        row.id
                    )));
                }
                other => {
                    return Err(UaError::conflict(format!(
                        "relay draft {} is {other}; only an uncertain or stranded send can be resolved",
                        row.id
                    )));
                }
            }
            let now = ua_core::time::now();
            let reason = p.reason.as_deref().map(clip);
            let receipt = json!({ "manual": true, "delivered": status == "sent", "resolved_by": caller.label });
            tx.execute(
                "UPDATE relay_messages SET status = ?2, receipt = ?3, error = COALESCE(?4, error), updated_at = ?5, \
                 sent_at = CASE WHEN ?2 = 'sent' THEN ?5 ELSE sent_at END WHERE org_id = ?6 AND id = ?1",
                params![row.id, status, receipt.to_string(), reason, now, caller.org_id],
            )?;
            emit(
                tx,
                &caller,
                "relay.resolved",
                json!({
                    "draft_id": row.id, "approval_id": row.approval_id, "target": row.target,
                    "previous_status": row.status, "outcome": p.outcome, "reason": reason,
                }),
            )?;
            Ok(json!({ "draft_id": row.id, "status": status, "previous_status": row.status, "reposted": false }))
        })
        .await
}

// --- registration ------------------------------------------------------------------------------

async fn relay_manage(ctx: ToolCtx, a: ManageArgs) -> UaResult<Value> {
    let action = crate::routes::action_of(TOOL, Some(&a.action))?;
    let f = "relay";
    match action {
        "check" => check(ctx, parse_params(f, action, a.params)?).await,
        "draft" => draft(ctx, parse_params(f, action, a.params)?).await,
        "request_send" => request_send(ctx, parse_params(f, action, a.params)?).await,
        "send" => send(ctx, parse_params(f, action, a.params)?).await,
        "status" => status(ctx, parse_params(f, action, a.params)?).await,
        "list" => list(ctx, parse_params(f, action, a.params)?).await,
        "cancel" => cancel(ctx, parse_params(f, action, a.params)?).await,
        "resolve" => resolve(ctx, parse_params(f, action, a.params)?).await,
        other => Err(crate::routes::unhandled(TOOL, other)),
    }
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            TOOL,
            "Public relay: post an agent's message to a public surface (a comment on an issue or pull request in a \
             repository listed in relay_github_repos) only after public-safety gates pass and a human approves the \
             exact text. Actions: check (gates only), draft, request_send (parks the approval), send (repeat the \
             exact approved text), status, list, cancel, resolve (a human records an uncertain send's outcome). \
             Gates refuse secrets (also encoded or split), invisible or non-ASCII whitespace characters, raw HTML \
             and character references, mismatched link text, link shorteners, unlisted @-mentions and \
             cross-references, private addresses and internal host names, home paths, e-mail addresses and other \
             personal data, over-long text and the operator's private denylist, over the text as written and \
             decoded; they never rewrite the text. check and draft need an identity and are rate-limited.",
            relay_manage,
        )
        .gates_in_handler()
        .family("relay"),
    );
}
