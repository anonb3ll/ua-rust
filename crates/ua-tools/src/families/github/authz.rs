//! Policy authorizations: a human's record that a standing policy covers
//! merging one exact head.
//!
//! An approval is a human deciding one call. A policy authorization is a
//! human saying "the policy `<policy_ref>` covers merging head X of task T in
//! repository R, until <expiry>". It is its own kind of approval, kept in
//! `policy_authorizations`, never in the approvals queue:
//!
//! - `policy_authorization_record` is for a verified human only. The task
//!   must be unfinished and its project bound to `repo`; the head is a full
//!   40-character SHA; the human may not be the task's claimant or next
//!   owner (separation of duties). It expires after `expires_in_hours`
//!   (default 24, at most 720).
//! - `policy_authorization_list` reads them, each with `valid` (active and
//!   unexpired).
//! - `policy_authorization_revoke` (verified humans only) withdraws an
//!   active one before it is spent.
//! - `git_merge_task(policy_authorization_id=...)` accepts one in place of a
//!   one-time approval when it is valid, for that task, for the task
//!   project's bound repository and for exactly the head being merged, the
//!   caller is not the authorizer, and the authorizer is still a configured
//!   human identity at spend time. On that path `force` is refused, and
//!   `allow_in_flight` only when the authorization was recorded with
//!   `allow_in_flight=true`. The merge reserves the authorization (fenced on
//!   the head) just before `git merge` and puts it back to active when the
//!   merge fails, so a failed merge does not burn it; a dry run only reports
//!   that it would cover the merge.
//!
//! Every write appends an `agent.github.policy_authorization.*` event. The
//! `recorded` and `consumed` events carry `payload_sha256`, the SHA-256 of
//! the canonical form of what the authorization binds ([`binding`]: task,
//! repository and head). A merge it refuses appends an
//! `agent.approval.refused` event naming the authorization, the reason, the
//! bound and the presented hashes and the fields that differ; the event is
//! kept even though the refused call's transaction rolls back.

use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use ua_core::{Config, UaError, UaResult};
use ua_store::{EventInput, WriteTx, ledger};

use super::client::{BoundRepo, full_sha};
use crate::approvals::{self, Refusal, RefusalReason};
use crate::families::continuity::same_label;
use crate::families::governance::{bound_repo, normalize_repo};
use crate::families::tasks::{is_terminal, require_org, require_task, row_object, str_field};
use crate::registry::{Registry, ToolCtx, tool};

const DEFAULT_HOURS: u32 = 24;
const MAX_HOURS: u32 = 720;
const POLICY_REF_MAX: usize = 200;
/// Rows a list scans before filtering.
const SCAN_MAX: i64 = 2000;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordArgs {
    /// `owner/name`: the repository the task's project is bound to.
    pub repo: String,
    /// The pull request number, when the head belongs to one (recorded, not matched).
    pub pr: Option<u64>,
    /// The exact head the policy covers: the full 40-character commit SHA.
    pub head_sha: String,
    /// The hub task the merge belongs to.
    pub task_id: i64,
    /// A short reference to the standing policy (1-200 characters, no
    /// whitespace), e.g. `release-policy-2026-10` or `decision:42`. Never the
    /// text of a conversation.
    pub policy_ref: String,
    /// Hours until it expires: default 24, 1-720.
    pub expires_in_hours: Option<u32>,
    /// Also cover a merge of the task while it is still `doing` or `blocked`
    /// (`git_merge_task(allow_in_flight=true)`). Default false: the task must
    /// be `done`.
    #[serde(default)]
    pub allow_in_flight: bool,
    /// Optional dispatch run id producing `head_sha` (verified under R5 and
    /// cross-checked against any deliverable revision attempt binding).
    pub run_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeArgs {
    /// The authorization to withdraw.
    pub id: i64,
    /// Why, at most 500 characters.
    pub reason: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    /// Only this repository (`owner/name`).
    pub repo: Option<String>,
    /// Only this pull request number.
    pub pr: Option<u64>,
    /// Only this task.
    pub task_id: Option<i64>,
    /// Only this exact head (40 hex).
    pub head_sha: Option<String>,
    /// Include consumed, revoked and expired rows (default: only valid ones).
    #[serde(default)]
    pub include_inactive: bool,
    /// Rows to return, newest first (default 50, at most 500).
    pub limit: Option<i64>,
}

fn policy_ref(raw: &str) -> UaResult<String> {
    let r = raw.trim();
    let ok = (1..=POLICY_REF_MAX).contains(&r.chars().count())
        && r.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:/#@".contains(c));
    if ok {
        Ok(r.to_string())
    } else {
        Err(UaError::invalid(format!(
            "policy_ref must be 1-{POLICY_REF_MAX} characters of letters, digits and -_.:/#@ (a reference, not text)"
        )))
    }
}

fn after_hours(hours: u32) -> String {
    let now = jiff::Timestamp::now();
    ua_core::time::format_ts(now.checked_add(jiff::SignedDuration::from_hours(hours as i64)).unwrap_or(now))
}

fn expired(expires_at: &str) -> bool {
    ua_core::time::parse_ts(expires_at).is_none_or(|t| t <= jiff::Timestamp::now())
}

fn public(mut row: Map<String, Value>) -> Value {
    let status = str_field(&row, "status").unwrap_or_default().to_string();
    let lapsed = str_field(&row, "expires_at").is_none_or(expired);
    let state = if status == "active" && lapsed { "expired".to_string() } else { status.clone() };
    row.insert("state".into(), json!(state));
    row.insert("valid".into(), json!(status == "active" && !lapsed));
    Value::Object(row)
}

/// An authorization row as a reply: the row without its `org_id` (replies
/// keep their shape).
fn reply_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Map<String, Value>> {
    let mut m = row_object(r)?;
    m.remove("org_id");
    Ok(m)
}

/// Authorization `id` of organization `org`; another organization's answers
/// exactly as a missing one.
fn get(conn: &Connection, org: &str, id: i64) -> UaResult<Option<Map<String, Value>>> {
    Ok(conn
        .query_row(
            "SELECT * FROM policy_authorizations WHERE org_id = ?1 AND id = ?2",
            params![org, id],
            reply_row,
        )
        .optional()?)
}

/// One authorization row of organization `org`, if it exists.
pub(crate) fn row(conn: &Connection, org: &str, id: i64) -> UaResult<Option<Map<String, Value>>> {
    get(conn, org, id)
}

/// The tool a policy authorization stands in for.
const MERGE_TOOL: &str = "git_merge_task";

/// What a policy authorization binds, in the form its events hash: the
/// task, the repository (lower case; `null` when unbound) and the exact head.
pub(crate) fn binding(task_id: i64, repo: Option<&str>, head: &str) -> Value {
    json!({
        "task_id": task_id,
        "repo": repo.map(str::to_ascii_lowercase),
        "head_sha": full_sha(head).unwrap_or_else(|| head.to_string()),
    })
}

/// [`binding`] of a stored authorization row.
fn row_binding(row: &Map<String, Value>) -> Value {
    binding(
        row.get("task_id").and_then(Value::as_i64).unwrap_or_default(),
        str_field(row, "repo"),
        str_field(row, "head_sha").unwrap_or_default(),
    )
}

/// SHA-256 of the canonical form of a [`binding`].
pub(crate) fn binding_sha256(b: &Value) -> String {
    approvals::payload_sha256(MERGE_TOOL, b)
}

/// Ledger `r` as a refusal by `caller` in organization `org` (the
/// authorization's, which is the caller's: another organization's
/// authorization answers as a missing one) and return the refusal error.
/// When the refusal cannot be ledgered, that error is returned instead: the
/// call is refused either way.
fn refuse(tx: &mut WriteTx<'_>, org: &str, caller: &str, r: Refusal, err: UaError) -> UaError {
    match approvals::refused(tx, org, caller, &r, None) {
        Ok(()) => err,
        Err(e) => e,
    }
}

/// `policy_authorization_record`.
async fn record(ctx: ToolCtx, a: RecordArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    {
        let (org_pre, cfg_pre, caller_pre) = (org.clone(), ctx.hub.cfg().clone(), ctx.caller.clone());
        ctx.hub
            .db()
            .read_async(move |c| {
                require_org(c, &org_pre)?;
                if !ua_org::authz::holds_org_operator(c, &cfg_pre, &caller_pre, &org_pre)? {
                    return Err(UaError::denied(
                        "not_human",
                        "only a verified human operator (or the organization's owner) records a policy \
                         authorization; an agent asks for an approval instead",
                    ));
                }
                Ok(())
            })
            .await?;
    }
    let who = ctx.caller.label.clone();
    let repo = normalize_repo(&a.repo)?;
    let head = full_sha(&a.head_sha).ok_or_else(|| {
        UaError::invalid("head_sha must be the full 40-character commit SHA (exact-head binding)")
    })?;
    let policy = policy_ref(&a.policy_ref)?;
    let hours = a.expires_in_hours.unwrap_or(DEFAULT_HOURS);
    if !(1..=MAX_HOURS).contains(&hours) {
        return Err(UaError::invalid(format!("expires_in_hours must be 1-{MAX_HOURS}")));
    }
    let (id, pr, in_flight, explicit_run_id) = (a.task_id, a.pr, a.allow_in_flight, a.run_id);
    let active_grant = crate::grant::current();
    let (cfg, caller) = (ctx.hub.cfg().clone(), ctx.caller.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            if !ua_org::authz::holds_org_operator(tx, &cfg, &caller, &org)? {
                return Err(UaError::denied(
                    "not_human",
                    "only a verified human operator (or the organization's owner) records a policy authorization; \
                     an agent asks for an approval instead",
                ));
            }
            // The task's organization's bindings decide: the task is looked
            // up in the caller's organization, so that is the task row's.
            BoundRepo::check(tx, &org, &repo)?;
            let task = require_task(tx, &org, id)?;
            if is_terminal(str_field(&task, "status").unwrap_or("open")) {
                return Err(UaError::conflict(format!(
                    "task {id} is closed; a policy authorization is a pre-merge step"
                )));
            }
            let project = str_field(&task, "project").unwrap_or("default");
            match bound_repo(tx, &org, project)? {
                Some(b) if b.eq_ignore_ascii_case(&repo) => {}
                other => {
                    return Err(UaError::denied(
                        "repo_mismatch",
                        format!(
                            "task {id}'s project {project:?} is bound to {:?}, not {repo:?}",
                            other.unwrap_or_default()
                        ),
                    ));
                }
            }
            let claimant = str_field(&task, "claimed_by").map(str::to_string);
            for holder in [claimant.as_deref(), str_field(&task, "next_owner")].into_iter().flatten() {
                if same_label(Some(holder), &who) {
                    return Err(UaError::denied(
                        "self_authorization",
                        format!("{who:?} holds task {id} and may not authorize merging its own work"),
                    ));
                }
            }
            let now = ua_core::time::now();
            let expires = after_hours(hours);
            let snap = crate::policy_binding::resolve_live_fresh(tx, &cfg)?;
            crate::policy_binding::require_captured_if_configured(&cfg, &snap)?;
            crate::policy_binding::observe_in_tx(tx, &snap)?;
            let rev_attempt = ua_store::attempt_binding::commit_revision_attempt(tx, &org, id, &head)?;
            let caller_attempt = crate::attempt_binding::resolve_for_write(
                tx,
                &cfg,
                &caller,
                active_grant.as_deref(),
                id,
                explicit_run_id.as_deref(),
            )?;
            let bound_attempt =
                crate::attempt_binding::reconcile_bindings(caller_attempt, None, &[rev_attempt])?;
            tx.execute(
                "INSERT INTO policy_authorizations (org_id, repo, pr, head_sha, task_id, policy_ref, authorized_by, \
                 task_claimant, status, created_at, expires_at, allow_in_flight, \
                 policy_revision, policy_document_sha256, policy_binding_mode) \
                 VALUES (?11, ?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8, ?9, ?10, ?12, ?13, ?14)",
                params![
                    repo,
                    pr.map(|p| p as i64),
                    head,
                    id,
                    policy,
                    who,
                    claimant,
                    now,
                    expires,
                    in_flight,
                    org,
                    snap.revision,
                    snap.digest,
                    snap.mode.as_str(),
                ],
            )?;
            let auth_id = tx.last_insert_rowid();
            if let Some(ref att) = bound_attempt {
                ua_store::attempt_binding::stamp_policy_authorization_attempt(tx, &org, auth_id, att)?;
            }
            let sha = binding_sha256(&binding(id, Some(&repo), &head));
            let mut rec_event = json!({
                "authorization_id": auth_id, "repo": repo, "pr": pr, "head_sha": head,
                "task_id": id,
                "policy_ref": policy, "expires_at": expires, "allow_in_flight": in_flight,
                "payload_sha256": sha,
            });
            crate::policy_binding::put_event_fields(&mut rec_event, &snap);
            if let Some(ref att) = bound_attempt {
                ua_store::attempt_binding::put_event_fields(&mut rec_event, att);
            }
            ledger::append(
                tx,
                EventInput::new(&org, "agent.github.policy_authorization.recorded", rec_event)
                    .by(who.clone()),
            )?;
            let row = get(tx, &org, auth_id)?.unwrap_or_default();
            Ok(json!({ "status": "recorded", "authorization": public(row) }))
        })
        .await
}

/// `policy_authorization_list`.
async fn list(ctx: ToolCtx, a: ListArgs) -> UaResult<Value> {
    let repo = a.repo.as_deref().map(normalize_repo).transpose()?;
    let head = a
        .head_sha
        .as_deref()
        .map(|h| full_sha(h).ok_or_else(|| UaError::invalid("head_sha must be 40 hex")))
        .transpose()?;
    let limit = a.limit.unwrap_or(50).clamp(1, 500);
    let org = ctx.caller.org_id.clone();
    ctx.hub
        .db()
        .read_async(move |c| {
            let mut stmt = c.prepare(
                "SELECT * FROM policy_authorizations WHERE org_id = ?6 AND (?1 IS NULL OR repo = ?1) \
                 AND (?2 IS NULL OR task_id = ?2) AND (?3 IS NULL OR head_sha = ?3) \
                 AND (?5 IS NULL OR pr = ?5) ORDER BY id DESC LIMIT ?4",
            )?;
            let rows: Vec<Map<String, Value>> = stmt
                .query_map(params![repo, a.task_id, head, SCAN_MAX, a.pr.map(|p| p as i64), org], reply_row)?
                .collect::<Result<_, _>>()?;
            let mut out: Vec<Value> =
                rows.into_iter().map(public).filter(|r| a.include_inactive || r["valid"] == true).collect();
            out.truncate(limit as usize);
            Ok(json!({ "count": out.len(), "authorizations": out }))
        })
        .await
}

/// `policy_authorization_revoke`.
async fn revoke(ctx: ToolCtx, a: RevokeArgs) -> UaResult<Value> {
    let org = ctx.caller.org_id.clone();
    {
        let (org_pre, cfg_pre, caller_pre) = (org.clone(), ctx.hub.cfg().clone(), ctx.caller.clone());
        ctx.hub
            .db()
            .read_async(move |c| {
                require_org(c, &org_pre)?;
                if !ua_org::authz::holds_org_operator(c, &cfg_pre, &caller_pre, &org_pre)? {
                    return Err(UaError::denied(
                        "not_human",
                        "only a verified human operator (or the organization's owner) revokes a policy \
                         authorization",
                    ));
                }
                Ok(())
            })
            .await?;
    }
    let who = ctx.caller.label.clone();
    let reason =
        a.reason.as_deref().map(|r| crate::families::continuity::bounded(r, "reason", 500)).transpose()?;
    let id = a.id;
    let (cfg, caller) = (ctx.hub.cfg().clone(), ctx.caller.clone());
    ctx.hub
        .db()
        .write_async(move |tx| {
            require_org(tx, &org)?;
            if !ua_org::authz::holds_org_operator(tx, &cfg, &caller, &org)? {
                return Err(UaError::denied(
                    "not_human",
                    "only a verified human operator (or the organization's owner) revokes a policy authorization",
                ));
            }
            let row =
                get(tx, &org, id)?.ok_or_else(|| UaError::not_found(format!("policy authorization {id}")))?;
            if str_field(&row, "status") != Some("active") {
                return Err(UaError::conflict(format!(
                    "policy authorization {id} is {}; only an active one can be revoked",
                    str_field(&row, "status").unwrap_or("?")
                )));
            }
            let now = ua_core::time::now();
            let n = tx.execute(
                "UPDATE policy_authorizations SET status = 'revoked', revoked_at = ?2, revoked_by = ?3, \
                 revoke_reason = ?4 WHERE org_id = ?5 AND id = ?1 AND status = 'active'",
                params![id, now, who, reason, org],
            )?;
            if n != 1 {
                return Err(UaError::conflict(format!("policy authorization {id} changed meanwhile")));
            }
            ledger::append(
                tx,
                EventInput::new(
                    &org,
                    "agent.github.policy_authorization.revoked",
                    json!({ "authorization_id": id, "task_id": row.get("task_id"), "reason": reason }),
                )
                .by(who.clone()),
            )?;
            let row = get(tx, &org, id)?.unwrap_or_default();
            Ok(json!({ "status": "revoked", "authorization": public(row) }))
        })
        .await
}

/// Check that authorization `auth_id` covers merging `head` of task
/// `task_id` in `repo` for `caller`. Returns the row. A refusal is ledgered
/// (`agent.approval.refused`, kept even when the caller's transaction then
/// rolls back) before its error is returned.
/// Find the active, unexpired, matching authorization `auth_id` for a merge of
/// `head` on `task_id` in `repo`, returning the row alongside the exact live
/// [`PolicySnapshot`] verified against it so [`consume`] stamps the verified
/// policy without re-reading disk.
#[allow(clippy::too_many_arguments)]
pub(crate) fn covering(
    tx: &mut WriteTx<'_>,
    cfg: &Config,
    org: &str,
    auth_id: i64,
    task_id: i64,
    repo: Option<&str>,
    head: &str,
    caller: &str,
) -> UaResult<(Map<String, Value>, crate::policy_binding::PolicySnapshot)> {
    let mismatch = |why: String| UaError::denied("policy_authorization_mismatch", why);
    let presented = binding(task_id, repo, head);
    let presented_sha = binding_sha256(&presented);
    let base = |reason| {
        Refusal::new(MERGE_TOOL, reason)
            .authorization(auth_id)
            .task(Some(task_id))
            .hashes(None, Some(presented_sha.clone()))
    };
    let Some(row) = get(tx, org, auth_id)? else {
        let r = base(RefusalReason::NoMatchingApproval);
        return Err(refuse(
            tx,
            org,
            caller,
            r,
            UaError::not_found(format!("policy authorization {auth_id}")),
        ));
    };
    let approved = row_binding(&row);
    let approved_sha = Some(binding_sha256(&approved));
    let base = |reason| base(reason).hashes(approved_sha.clone(), Some(presented_sha.clone()));
    let status = str_field(&row, "status").unwrap_or("?").to_string();
    if status != "active" {
        let r = base(RefusalReason::NoMatchingApproval).status(status.clone());
        return Err(refuse(
            tx,
            org,
            caller,
            r,
            mismatch(format!("policy authorization {auth_id} is {status}")),
        ));
    }
    if str_field(&row, "expires_at").is_none_or(expired) {
        let r = base(RefusalReason::Expired).expired_at(str_field(&row, "expires_at").map(str::to_string));
        return Err(refuse(
            tx,
            org,
            caller,
            r,
            mismatch(format!("policy authorization {auth_id} has expired")),
        ));
    }
    let changed = approvals::changed_fields(&approved, &presented);
    let why = if row.get("task_id").and_then(Value::as_i64) != Some(task_id) {
        Some(format!("policy authorization {auth_id} is for another task"))
    } else if repo.is_none() {
        Some(format!("task {task_id}'s project is not bound to a repository"))
    } else if !str_field(&row, "repo").is_some_and(|r| repo.is_some_and(|b| r.eq_ignore_ascii_case(b))) {
        Some(format!("policy authorization {auth_id} is for another repository"))
    } else if str_field(&row, "head_sha") != full_sha(head).as_deref() {
        Some(format!(
            "policy authorization {auth_id} covers head {}, not {head}: a new commit needs a new authorization",
            str_field(&row, "head_sha").unwrap_or_default()
        ))
    } else {
        None
    };
    if let Some(why) = why {
        let r = base(RefusalReason::BindingChanged).changed(changed);
        return Err(refuse(tx, org, caller, r, mismatch(why)));
    }
    if same_label(str_field(&row, "authorized_by"), caller) {
        let r = base(RefusalReason::NotEligible).detail("self_spend");
        return Err(refuse(
            tx,
            org,
            caller,
            r,
            mismatch("the authorizer may not spend its own authorization".into()),
        ));
    }
    // The authority is the operator's: in DEFAULT_ORG an active hub owner
    // (still listed in config, not suspended; slice M2b); in another
    // organization an active `org_owner` membership in an active organization.
    let by = str_field(&row, "authorized_by").unwrap_or_default().to_string();
    if !ua_org::people::org_operator_label(tx, cfg, org, &by)? {
        let r = base(RefusalReason::NotEligible).detail("authorizer_not_human");
        let err = UaError::denied(
            "authorizer_not_human",
            format!(
                "policy authorization {auth_id} was recorded by {by:?}, who no longer holds operator authority"
            ),
        );
        return Err(refuse(tx, org, caller, r, err));
    }
    let live_policy = crate::policy_binding::resolve_live_fresh(tx, cfg)?;
    crate::policy_binding::require_captured_if_configured(cfg, &live_policy)?;
    crate::policy_binding::observe_in_tx(tx, &live_policy)?;
    if let Some(recorded_sha) = str_field(&row, "policy_document_sha256")
        && !recorded_sha.eq_ignore_ascii_case(&live_policy.digest)
    {
        let r = base(RefusalReason::BindingChanged)
            .detail("policy_changed")
            .policy_hashes(Some(recorded_sha.to_string()), Some(live_policy.digest.clone()));
        let err = UaError::denied(
            "binding_changed",
            format!(
                "policy authorization {auth_id} was recorded under policy digest {recorded_sha}, \
                 but the live policy digest is {} (policy_changed); record a new authorization",
                live_policy.digest
            ),
        );
        return Err(refuse(tx, org, caller, r, err));
    }
    Ok((row, live_policy))
}

/// Ledger the refusal of a merge under authorization `auth_id` that the
/// authorization binds but does not cover in this mode (`detail`: `force`,
/// `in_flight`), and return `err`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn refuse_mode(
    tx: &mut WriteTx<'_>,
    org: &str,
    caller: &str,
    auth_id: i64,
    task_id: i64,
    row: Option<&Map<String, Value>>,
    detail: &'static str,
    err: UaError,
) -> UaError {
    let sha = row.map(|r| binding_sha256(&row_binding(r)));
    let r = Refusal::new(MERGE_TOOL, RefusalReason::NotCovered)
        .authorization(auth_id)
        .task(Some(task_id))
        .hashes(sha, None)
        .detail(detail);
    refuse(tx, org, caller, r, err)
}

/// Whether authorization row `row` also covers an in-flight task.
pub(crate) fn allows_in_flight(row: &Map<String, Value>) -> bool {
    row.get("allow_in_flight").and_then(Value::as_i64).unwrap_or(0) != 0
}

/// Spend authorization `auth_id` for a merge of exactly `head` (inside the
/// caller's write), stamping the `live_policy` snapshot already verified by
/// [`covering`] without re-reading the policy file from disk. Returns
/// `(consumed_at, merge_policy_metadata)` where `consumed_at` is the stamp
/// [`restore`] fences on.
#[allow(clippy::too_many_arguments)]
pub(crate) fn consume(
    tx: &mut WriteTx<'_>,
    org: &str,
    auth: &Map<String, Value>,
    live_policy: &crate::policy_binding::PolicySnapshot,
    auth_id: i64,
    task_id: i64,
    head: &str,
    caller: &str,
) -> UaResult<(
    String,
    Option<crate::policy_binding::PolicySnapshot>,
    Option<ua_store::attempt_binding::AttemptBinding>,
)> {
    let now = crate::families::continuity::now_micros();
    let recorded_sha = str_field(auth, "policy_document_sha256").map(str::to_string);
    let auth_attempt = ua_store::attempt_binding::policy_authorization_attempt(tx, org, auth_id)?;
    let n = tx.execute(
        "UPDATE policy_authorizations SET status = 'consumed', consumed_at = ?2, consumed_by = ?3, \
         consumed_policy_document_sha256 = ?7, consumed_policy_revision = ?8, \
         consumed_policy_binding_mode = ?9 \
         WHERE org_id = ?6 AND id = ?1 AND status = 'active' AND head_sha = ?4 AND task_id = ?5",
        params![
            auth_id,
            now,
            caller,
            head,
            task_id,
            org,
            live_policy.digest,
            live_policy.revision,
            live_policy.mode.as_str(),
        ],
    )?;
    if n != 1 {
        return Err(UaError::conflict(format!("policy authorization {auth_id} was spent meanwhile")));
    }
    let mut ev = json!({
        "authorization_id": auth_id, "task_id": task_id, "head_sha": head, "tool": MERGE_TOOL,
        "payload_sha256": binding_sha256(&row_binding(auth)),
    });
    let spent_snap = if recorded_sha.is_some() {
        crate::policy_binding::put_event_fields(&mut ev, live_policy);
        Some(live_policy.clone())
    } else {
        // Historical row recorded before policy_binding.v1 (only free-text policy_ref).
        ev["policy_binding_mode"] = json!(crate::policy_binding::PolicyBindingMode::LegacyLabelOnly.as_str());
        None
    };
    if let Some(ref att) = auth_attempt {
        ua_store::attempt_binding::put_event_fields(&mut ev, att);
    }
    ledger::append(
        tx,
        EventInput::new(org, "agent.github.policy_authorization.consumed", ev).by(caller.to_string()),
    )?;
    Ok((now, spent_snap, auth_attempt))
}

/// Put an authorization this merge consumed back to active after the merge
/// failed. Fenced on the consumer, the stamp and the head, so it never
/// revives one spent or revoked by anyone else.
pub(crate) fn restore(
    tx: &mut WriteTx<'_>,
    org: &str,
    auth_id: i64,
    head: &str,
    caller: &str,
    consumed_at: &str,
    why: &str,
) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE policy_authorizations SET status = 'active', consumed_at = NULL, consumed_by = NULL \
         WHERE org_id = ?5 AND id = ?1 AND status = 'consumed' AND consumed_by = ?2 AND consumed_at = ?3 \
         AND head_sha = ?4",
        params![auth_id, caller, consumed_at, head, org],
    )?;
    if n == 1 {
        let why: String = why.chars().take(300).collect();
        ledger::append(
            tx,
            EventInput::new(
                org,
                "agent.github.policy_authorization.restored",
                json!({ "authorization_id": auth_id, "head_sha": head, "reason": why }),
            )
            .by(caller.to_string()),
        )?;
    }
    Ok(n == 1)
}

pub fn register(r: &mut Registry) {
    r.add(
        tool(
            "policy_authorization_record",
            "Record that a standing policy covers merging one exact head (verified humans only): repo (the task \
             project's bound owner/name), pr, head_sha (full 40 hex), task_id, policy_ref (a short reference), \
             expires_in_hours (default 24, max 720), allow_in_flight (default false: the task must be done). The \
             task's claimant or next owner may not authorize its own work. git_merge_task(policy_authorization_id) \
             then accepts it in place of a one-time approval for exactly that task, repository and head.",
            record,
        )
        .family("approvals"),
    );
    r.add(
        tool(
            "policy_authorization_revoke",
            "Revoke an active policy authorization before it is spent (verified humans only): id, reason.",
            revoke,
        )
        .family("approvals"),
    );
    r.add(
        tool(
            "policy_authorization_list",
            "List policy authorizations newest first, each with state (active, expired, consumed, revoked) and \
             valid. Filters: repo, pr, task_id, head_sha; include_inactive=true adds spent and expired rows.",
            list,
        )
        .family("approvals")
        .read_only(),
    );
}

#[cfg(test)]
mod consume_snapshot_tests {
    use super::*;

    #[test]
    fn consume_uses_checked_snapshot_even_if_policy_file_changes_after_covering() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        let policy_a = "rules:\n  - {name: allow_a, type: tool, tool: \"*\", action: allow}\n";
        let policy_b = "rules:\n  - {name: allow_b, type: tool, tool: \"*\", action: allow}\n";
        std::fs::write(&policy_path, policy_a).unwrap();
        let sha_a = crate::policy_binding::policy_text_sha256(policy_a).unwrap();
        let sha_b = crate::policy_binding::policy_text_sha256(policy_b).unwrap();
        assert_ne!(sha_a, sha_b);

        let mut cfg = Config::for_home(dir.path().join("home"));
        cfg.policy_file = Some(policy_path.clone());
        cfg.human_identities = vec!["operator".into()];
        let hub = crate::Hub::in_memory(cfg.clone()).unwrap();
        crate::people::bootstrap(&hub).unwrap();

        let head = "1111111111111111111111111111111111111111";
        let (task_id, auth_id): (i64, i64) = hub
            .db()
            .write(|tx| {
                let now = ua_core::time::now();
                tx.execute(
                    "INSERT INTO config_revisions (kind, revision, action, actor, document, document_sha256, \
                     raw, raw_sha256, diff, created_at) \
                     VALUES ('policy', 1, 'capture', 'operator', '{}', ?1, '', ?1, '', ?2)",
                    params![&sha_a, &now],
                )?;
                tx.execute(
                    "INSERT INTO tasks (org_id, title, status, priority, project, created_at, updated_at) \
                     VALUES ('default', 'snap-test', 'done', 'med', 'default', ?1, ?1)",
                    params![&now],
                )?;
                let tid = tx.last_insert_rowid();
                tx.execute(
                    "INSERT INTO policy_authorizations (org_id, repo, head_sha, task_id, policy_ref, \
                     authorized_by, status, created_at, expires_at, allow_in_flight, \
                     policy_revision, policy_document_sha256, policy_binding_mode) \
                     VALUES ('default', 'acme/widget', ?1, ?2, 'rel-a', 'operator', 'active', ?3, \
                     '2099-01-01T00:00:00+00:00', 0, 1, ?4, 'config_revision')",
                    params![head, tid, &now, &sha_a],
                )?;
                Ok((tid, tx.last_insert_rowid()))
            })
            .unwrap();

        let spent = hub
            .db()
            .write(|tx| {
                let (auth_row, checked_snap) =
                    covering(tx, &cfg, "default", auth_id, task_id, Some("acme/widget"), head, "reviewer-1")?;
                assert_eq!(checked_snap.digest, sha_a);
                assert_eq!(checked_snap.revision, Some(1));
                assert_eq!(checked_snap.mode, crate::policy_binding::PolicyBindingMode::ConfigRevision);

                // Edit the policy file on disk between covering() and consume().
                std::fs::write(&policy_path, policy_b).unwrap();
                crate::policy::invalidate(&policy_path);

                let (_, spent_snap, _) =
                    consume(tx, "default", &auth_row, &checked_snap, auth_id, task_id, head, "reviewer-1")?;
                Ok(spent_snap)
            })
            .unwrap()
            .expect("spent policy snapshot");

        assert_eq!(spent.digest, sha_a, "consume must return checked snapshot A, not newly edited B");
        assert_eq!(spent.revision, Some(1));
        assert_eq!(spent.mode, crate::policy_binding::PolicyBindingMode::ConfigRevision);

        let (col_sha, col_rev, col_mode, ev_payload): (
            Option<String>,
            Option<i64>,
            Option<String>,
            String,
        ) = hub
            .db()
            .read(|c| {
                let cols: (Option<String>, Option<i64>, Option<String>) = c.query_row(
                    "SELECT consumed_policy_document_sha256, consumed_policy_revision, \
                     consumed_policy_binding_mode FROM policy_authorizations WHERE id = ?1",
                    [auth_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                let payload: String = c.query_row(
                    "SELECT payload FROM event_log WHERE channel = 'agent.github.policy_authorization.consumed' \
                     ORDER BY seq DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )?;
                Ok((cols.0, cols.1, cols.2, payload))
            })
            .unwrap();
        assert_eq!(col_sha.as_deref(), Some(sha_a.as_str()));
        assert_eq!(col_rev, Some(1));
        assert_eq!(col_mode.as_deref(), Some("config_revision"));
        let ev: Value = serde_json::from_str(&ev_payload).unwrap();
        assert_eq!(ev["policy_document_sha256"].as_str(), Some(sha_a.as_str()));
        assert_eq!(ev["policy_revision"].as_i64(), Some(1));
        assert_eq!(ev["policy_binding_mode"].as_str(), Some("config_revision"));
    }
}
