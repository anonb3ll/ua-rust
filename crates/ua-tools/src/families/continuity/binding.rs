//! Release-to-handoff bindings and detached `ua.handoff.v1` receipts
//! (`docs/artifact-handoff.md`, task #3103).
//!
//! The link is made by the people who act, never inferred later:
//!
//! 1. the builder names the exact handoff message and deliverable revision
//!    when sealing its note ([`bind_in_tx`]);
//! 2. the message's recipient cites the returned binding id when recording
//!    the `review` check ([`cite_in_tx`]);
//! 3. the merge freezes the one binding its passing review cites, if the seal
//!    is still valid ([`freeze_in_tx`]). Nothing after that changes it.
//!
//! A missing or refused link never blocks a merge. It leaves the release
//! without a binding, so no receipt can be issued for it.
//!
//! An organization owner or admin then grants one auditor the receipt of one
//! release. The hub states the claim, the operator signs it offline, and
//! `handoff_receipt` hands the named auditor the signed claim and nothing
//! else. Every refusal of that read is the same `not_found`.

use rand::TryRngCore;
use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_org::authz::{OrgRole, holds_org_role, person_user_id, require_org_operator};
use ua_store::evidence::{ALGORITHM_ED25519, EvidenceKey, key_get, verify_ed25519};
use ua_store::evidence_bundle::canonical::{sha256_hex, to_canonical_bytes};
use ua_store::handoff_bindings::{self as store, Binding, Grant, NewGrant};
use ua_store::{WriteTx, people};

use super::same_label;
use super::workflow::{capsule_head, is_full_sha, task_repo};
use crate::families::agents::verified;
use crate::families::tasks::{require_org, require_task};
use crate::registry::ToolCtx;

const RECEIPT_FORMAT: &str = "ua.handoff.v1";
/// A forge-merged release: the statement says the hub relied on the forge's
/// report of the merge, and verifies only against `agent.github.pr_merged`.
const RECEIPT_FORMAT_V2: &str = "ua.handoff.v2";
const DEFAULT_GRANT_DAYS: i64 = 30;
const MAX_GRANT_DAYS: i64 = 90;

/// The verifier's wording for the same limit (`crates/ua-verify/src/handoff.rs`).
const TRUST_LIMIT: &str = "Only the hub attests to the sealed handoff. No outside signature or independent \
                           check of its private contents.";
/// The trust limit for a forge-merged release (`ua.handoff.v2`,
/// `merge_evidence: "forge"`); same wording as `ua-verify`.
const FORGE_TRUST_LIMIT: &str = "Only the hub attests to the sealed handoff. The hub relied on GitHub's \
    report that the reviewed head merged as this merge commit; it did not observe the git merge.";

/// A sealed note in one of these states still stands. `superseded` covers a
/// newer seal and a session rotation.
const VALID_SEALS: [&str; 3] = ["sealed", "assigned", "delivered"];

fn opaque_id() -> UaResult<String> {
    let mut raw = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut raw)
        .map_err(|e| UaError::internal(format!("no randomness for a handoff id: {e}")))?;
    Ok(hex::encode(raw))
}

fn lower_hex(value: &str, len: usize, field: &str) -> UaResult<String> {
    let v = value.trim().to_ascii_lowercase();
    if v.len() != len || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UaError::invalid(format!("{field} must be {len} hex characters")));
    }
    Ok(v)
}

fn mismatch(what: &str) -> UaError {
    UaError::denied("handoff_binding_mismatch", format!("the handoff cannot be bound: {what}"))
}

// --- bind at seal -------------------------------------------------------------------

/// What a seal binds: both ids, or an ordinary unbound seal.
pub(super) struct SealLink {
    message_id: String,
    revision_id: i64,
}

impl SealLink {
    pub(super) fn from_args(message_id: Option<&str>, revision_id: Option<i64>) -> UaResult<Option<Self>> {
        let message_id = message_id.map(str::trim).filter(|s| !s.is_empty());
        match (message_id, revision_id) {
            (None, None) => Ok(None),
            (Some(m), Some(r)) if r > 0 => Ok(Some(Self { message_id: m.to_string(), revision_id: r })),
            _ => Err(UaError::invalid(
                "a bound seal needs both message_id and revision_id (the message you sent and the deliverable \
                 revision it hands over)",
            )),
        }
    }
}

/// The binding an already sealed note carries, when `link` repeats the call
/// that made it. Another message or revision is refused.
pub(super) fn repeated(
    conn: &Connection,
    org: &str,
    note_id: i64,
    link: &SealLink,
) -> UaResult<Option<String>> {
    let Some(b) = store::binding_of_note(conn, org, note_id)? else { return Ok(None) };
    if b.message_id != link.message_id || b.revision_id != link.revision_id {
        return Err(UaError::conflict_code(
            "handoff_binding_conflict",
            format!("handoff note {note_id} is already bound to another message or revision"),
        ));
    }
    Ok(Some(b.binding_id))
}

/// Bind `note` (owned by the verified `agent`, sealed in this transaction) to
/// the message and revision of `link`, or refuse the whole seal.
pub(super) fn bind_in_tx(
    tx: &mut WriteTx<'_>,
    ctx: &ToolCtx,
    note: &Value,
    agent: &str,
    link: &SealLink,
) -> UaResult<String> {
    let org = ctx.caller.org_id.as_str();
    if verified(&ctx.caller) != Some(agent) {
        return Err(UaError::denied("verified_identity_required", "only a verified agent binds a handoff"));
    }
    let note_id = note["id"].as_i64().ok_or_else(|| UaError::internal("handoff note missing id"))?;
    let task_id = note["task_id"].as_i64().ok_or_else(|| mismatch("the note names no task"))?;

    // Another agent's message reads as a missing one.
    let missing = || UaError::not_found(format!("handoff message {} not found", link.message_id));
    let msg = store::message_facts(tx, org, &link.message_id)?
        .filter(|m| same_label(Some(&m.sender), agent))
        .ok_or_else(missing)?;
    if let (Some(sent), Some((_, me))) = (msg.sender_id.as_deref(), ctx.caller.principal())
        && sent != me
    {
        return Err(missing());
    }
    let payload: Value =
        msg.payload.as_deref().and_then(|p| serde_json::from_str(p).ok()).unwrap_or(Value::Null);
    if msg.act != "handoff" || payload["sender_verified"] != json!(true) || payload["handoff"].is_null() {
        return Err(mismatch("the message is not a typed handoff from a verified sender"));
    }
    if same_label(Some(&msg.recipient), agent) {
        return Err(mismatch("the message is addressed to its own sender"));
    }

    let rev = store::revision_facts(tx, org, link.revision_id)?
        .ok_or_else(|| UaError::not_found(format!("deliverable revision {} not found", link.revision_id)))?;
    if msg.task_id != Some(task_id) || rev.task_id != task_id {
        return Err(mismatch("the note, the message and the revision name different tasks"));
    }
    if rev.kind != "commit" || !is_full_sha(&rev.identity) {
        return Err(mismatch("the revision is not a commit"));
    }
    if payload["handoff"]["reviewed_head_sha"].as_str() != Some(rev.identity.as_str()) {
        return Err(mismatch("the message's reviewed_head_sha is not the revision's full commit id"));
    }
    if capsule_head(tx, org, task_id)?.as_deref() != Some(rev.identity.as_str()) {
        return Err(mismatch("the task's workflow head_sha is not the revision's full commit id"));
    }
    let task = require_task(tx, org, task_id)?;
    let repo = task_repo(tx, org, &task)?.ok_or_else(|| mismatch("the task's project has no repository"))?;
    let named = payload["handoff"]["repo"].as_str();
    if !same_label(rev.repo.as_deref(), &repo) || named.is_some_and(|r| !r.eq_ignore_ascii_case(&repo)) {
        return Err(mismatch("the message or the revision names another repository"));
    }

    let binding = Binding {
        binding_id: opaque_id()?,
        note_id,
        message_id: link.message_id.clone(),
        task_id,
        deliverable_id: rev.deliverable_id,
        revision_id: link.revision_id,
        rev_no: rev.rev_no,
        repo,
        head_sha: rev.identity,
        merge_commit: None,
        merge_evidence: None,
        released_at: None,
    };
    store::insert_binding(tx, org, &binding, &ua_core::time::now())?;
    if let Some(att) = ua_store::attempt_binding::revision_attempt_by_id(tx, org, link.revision_id)? {
        ua_store::attempt_binding::stamp_handoff_binding_attempt(tx, org, &binding.binding_id, &att)?;
    }
    record(tx, org, agent, "handoff_binding", "bound", &binding.binding_id)?;
    Ok(binding.binding_id)
}

fn record(
    tx: &mut WriteTx<'_>,
    org: &str,
    by: &str,
    kind: &str,
    state: &str,
    binding_id: &str,
) -> UaResult<()> {
    store::record(tx, org, by, json!({ "kind": kind, "state": state, "binding_id": binding_id }))
}

// --- read on the bound message ------------------------------------------------------

/// The current valid (unreleased, non-superseded) handoff binding id for
/// `message_id`, if and only if the verified `reader` is the exact recipient
/// allowed to cite it (matching [`cite_in_tx`]'s recipient, session,
/// non-sender, non-producer, and organization checks; task #3222). Returns
/// `Ok(None)` for every other caller or state so non-recipients see no
/// difference before and after a seal.
pub(crate) fn visible_for_message_reader(
    conn: &Connection,
    org: &str,
    reader: &str,
    reader_principal_id: Option<&str>,
    reader_session: Option<&str>,
    message_id: &str,
) -> UaResult<Option<String>> {
    let Some((binding_id, revision_id)) = store::valid_binding_for_message(conn, org, message_id)? else {
        return Ok(None);
    };
    let Some(msg) = store::message_facts(conn, org, message_id)? else {
        return Ok(None);
    };
    if msg.act != "handoff"
        || !same_label(Some(&msg.recipient), reader)
        || same_label(Some(&msg.sender), reader)
    {
        return Ok(None);
    }
    if let (Some(rec_id), Some(me_id)) = (msg.recipient_id.as_deref(), reader_principal_id)
        && rec_id != me_id
    {
        return Ok(None);
    }
    if let Some(target_session) = msg.target_session.as_deref() {
        // When the message names a specific session, only a read through that
        // exact session (still owned by `reader`) may see the binding.
        if reader_session != Some(target_session) {
            return Ok(None);
        }
        if !same_label(store::session_agent(conn, org, target_session)?.as_deref(), reader) {
            return Ok(None);
        }
    }
    if store::revision_facts(conn, org, revision_id)?.is_none_or(|r| same_label(Some(&r.producer), reader)) {
        return Ok(None);
    }
    Ok(Some(binding_id))
}

// --- cite at review -----------------------------------------------------------------

/// Tie the `review` check just stored for `task_id` at `head` to a binding.
/// Only the handoff message's recipient may, for the exact revision it was
/// handed, while the seal stands. Everything a non-recipient could probe
/// answers `not_found`.
pub(super) fn cite_in_tx(
    tx: &mut WriteTx<'_>,
    ctx: &ToolCtx,
    binding_id: &str,
    task_id: i64,
    head: &str,
    who: &str,
) -> UaResult<()> {
    let org = ctx.caller.org_id.as_str();
    let missing = || UaError::not_found("handoff binding not found");
    if verified(&ctx.caller) != Some(who) {
        return Err(missing());
    }
    let b = store::binding(tx, org, binding_id)?.ok_or_else(missing)?;
    let msg = store::message_facts(tx, org, &b.message_id)?
        .filter(|m| same_label(Some(&m.recipient), who) && !same_label(Some(&m.sender), who))
        .ok_or_else(missing)?;
    if let Some(session) = msg.target_session.as_deref()
        && !same_label(store::session_agent(tx, org, session)?.as_deref(), who)
    {
        return Err(missing());
    }
    if b.task_id != task_id || b.head_sha != head {
        return Err(mismatch("the review is for another task or revision"));
    }
    if store::revision_facts(tx, org, b.revision_id)?.is_none_or(|r| same_label(Some(&r.producer), who)) {
        return Err(UaError::denied(
            "self_review_refused",
            "a revision's producer cannot review its handoff",
        ));
    }
    if !store::note_state(tx, org, b.note_id)?.is_some_and(|s| VALID_SEALS.contains(&s.as_str())) {
        return Err(UaError::conflict_code(
            "handoff_seal_superseded",
            "the handoff's seal was superseded (a newer note, or a rotated session); ask for a new binding",
        ));
    }
    store::cite_review(tx, org, binding_id)?;
    record(tx, org, who, "handoff_binding", "cited", binding_id)
}

// --- freeze at merge ----------------------------------------------------------------

/// Freeze the binding the merged head's review cites, in the merge event's
/// transaction, and return whether the release is linked. No valid citation
/// leaves it unlinked. So does a failure: the Git merge has already happened,
/// so only the freeze is rolled back and the merge event stays.
pub(crate) fn freeze_in_tx(
    tx: &mut WriteTx<'_>,
    org: &str,
    task_id: i64,
    head: &str,
    repo: Option<&str>,
    merge_commit: &str,
) -> bool {
    let Some(repo) = repo else { return false };
    if !is_full_sha(merge_commit) {
        return false;
    }
    let now = ua_core::time::now();
    let frozen = tx.savepoint(|tx| {
        let Some(id) = store::freeze_release(tx, org, task_id, head, repo, merge_commit, &now, "git")? else {
            return Ok(false);
        };
        // By the hub, not the merger: a row's writer can read it back, and
        // merging alone gives no view of the handoff.
        record(tx, org, "system", "handoff_binding", "released", &id)?;
        Ok(true)
    });
    frozen.unwrap_or_else(|e| {
        tracing::warn!(task_id, error = %e, "could not link a merged release to its handoff");
        false
    })
}

/// What `git_merge_task` tells the merger about an unlinked release. One text
/// for every cause, so it says nothing about a handoff the merger cannot read.
pub(crate) const UNLINKED_WARNING: &str = "no sealed handoff is linked to this release, so no handoff receipt \
    can be granted for it; a merge links one only when the review at the merged head cites a valid handoff_binding";

/// What `handoff_receipt_grant` tells the issuer when an older task deletion
/// after release (or a stored checkpoint snapshot divergence) may have shifted
/// the released task's bundle ordinal (`#3223`).
pub(crate) const ORDINAL_SHIFT_WARNING: &str = "an older task in this organization was deleted after this \
    release (or a stored checkpoint snapshot recorded a different task ordinal), so this grant's task_id \
    ordinal may not match a bundle exported before the deletion; if your bundle predates the deletion, \
    export a fresh organization evidence bundle before granting a receipt, otherwise ua-verify will fail closed";

/// Whether a merge of `head` now would link a handoff.
pub(crate) fn would_link(
    conn: &Connection,
    org: &str,
    task_id: i64,
    head: &str,
    repo: Option<&str>,
) -> UaResult<bool> {
    let Some(repo) = repo else { return Ok(false) };
    Ok(store::releasable(conn, org, task_id, head, repo)?.is_some())
}

// --- grants -------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReceiptGrantArgs {
    /// The released task.
    pub task_id: i64,
    /// The full 40-character merge commit of the release.
    pub merge_commit: String,
    /// The auditor: the member's name in this organization.
    pub auditor: String,
    /// `manifest_digest` of the signed organization evidence bundle the
    /// receipt is for (64 hex).
    pub manifest_digest: String,
    /// The evidence key that will sign the receipt offline.
    pub key_id: String,
    /// Days until the grant ends: 1-90, default 30.
    pub valid_days: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReceiptSignArgs {
    /// The grant.
    pub grant_id: String,
    /// The offline Ed25519 signature over the grant's `digest` (128 hex).
    pub signature: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReceiptRevokeArgs {
    /// The grant.
    pub grant_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReceiptArgs {
    /// The full 40-character merge commit of the release you audit.
    pub merge_commit: String,
    /// The recomputed manifest digest of the evidence bundle (64 hex).
    pub manifest_digest: String,
}

/// The claim to sign. A locally merged release keeps `ua.handoff.v1`; a
/// forge-merged one (`merge_evidence = Some("forge")`) is `ua.handoff.v2`
/// and names the evidence class in the signed statement.
fn statement(target_sha256: &str, merge_evidence: Option<&str>) -> Value {
    if merge_evidence == Some("forge") {
        return json!({
            "format": RECEIPT_FORMAT_V2,
            "target_sha256": target_sha256,
            "sealed": true,
            "reviewed": true,
            "merge_evidence": "forge",
        });
    }
    json!({ "format": RECEIPT_FORMAT, "target_sha256": target_sha256, "sealed": true, "reviewed": true })
}

fn statement_digest(target_sha256: &str, merge_evidence: Option<&str>) -> UaResult<String> {
    Ok(sha256_hex(&to_canonical_bytes(&statement(target_sha256, merge_evidence))?))
}

/// A key that may sign now: known, Ed25519, neither retired nor revoked.
fn signing_key(conn: &Connection, key_id: &str) -> UaResult<EvidenceKey> {
    key_get(conn, key_id)?
        .filter(|k| k.algorithm == ALGORITHM_ED25519 && k.retired_at.is_none() && k.revoked_at.is_none())
        .ok_or_else(|| UaError::invalid(format!("evidence key {key_id:?} is unknown, retired or revoked")))
}

fn require_issuer(conn: &Connection, ctx: &ToolCtx) -> UaResult<()> {
    let org = ctx.caller.org_id.as_str();
    require_org(conn, org)?;
    require_org_operator(conn, ctx.hub.cfg(), &ctx.caller, OrgRole::OrgAdmin, org)
}

fn open_grant(conn: &Connection, org: &str, grant_id: &str) -> UaResult<Grant> {
    let g = store::grant(conn, org, grant_id)?
        .ok_or_else(|| UaError::not_found(format!("receipt grant {grant_id:?} not found")))?;
    if g.revoked_at.is_some() {
        return Err(UaError::conflict(format!("receipt grant {grant_id:?} is revoked")));
    }
    Ok(g)
}

/// `coordination_manage(action="handoff_receipt_grant")`: an organization
/// owner or admin lets one auditor read one release's receipt, and gets the
/// claim to sign offline.
pub(crate) async fn handoff_receipt_grant(ctx: ToolCtx, a: ReceiptGrantArgs) -> UaResult<Value> {
    let merge_commit = lower_hex(&a.merge_commit, 40, "merge_commit")?;
    let manifest_digest = lower_hex(&a.manifest_digest, 64, "manifest_digest")?;
    let days = a.valid_days.unwrap_or(DEFAULT_GRANT_DAYS);
    if !(1..=MAX_GRANT_DAYS).contains(&days) {
        return Err(UaError::invalid(format!("valid_days must be 1-{MAX_GRANT_DAYS}")));
    }
    let hub = ctx.hub.clone();
    hub.db()
        .write_async(move |tx| {
            require_issuer(tx, &ctx)?;
            let org = ctx.caller.org_id.as_str();
            let key = signing_key(tx, a.key_id.trim())?;
            let auditor = people::membership_by_name(tx, org, a.auditor.trim())?
                .filter(|m| m.user_active && OrgRole::parse(&m.role) == Some(OrgRole::Auditor))
                .ok_or_else(|| {
                    UaError::invalid("auditor must name an active auditor of this organization")
                })?;
            let b = store::released_binding(tx, org, a.task_id, &merge_commit)?.ok_or_else(|| {
                UaError::not_found(format!("no handoff was bound to task {}'s release", a.task_id))
            })?;
            let ord = store::check_bundle_ordinals(tx, org, &b)?;
            if !ord.task_exists {
                return Err(UaError::conflict_code(
                    "handoff_task_deleted",
                    "released task no longer exists in this organization; a valid handoff receipt cannot be \
                     granted because no exported bundle ordinal can match it",
                ));
            }
            let target = json!({
                "key_id": key.key_id,
                "org_id": org,
                "repository": b.repo,
                "task_id": ord.task_ordinal,
                "deliverable_id": ord.deliverable_ordinal,
                "revision": b.rev_no,
                "revision_id": b.revision_id,
                "reviewed_head": b.head_sha,
                "merge_commit": merge_commit,
                "binding_id": b.binding_id,
                "manifest_digest": manifest_digest,
            });
            let target_sha256 = sha256_hex(&to_canonical_bytes(&target)?);
            let now = jiff::Timestamp::now();
            let ends = now
                .checked_add(jiff::SignedDuration::from_hours(24 * days))
                .map_err(|e| UaError::internal(format!("grant window: {e}")))?;
            let (grant_id, expires_at) = (opaque_id()?, ua_core::time::format_ts(ends));
            store::insert_grant(
                tx,
                org,
                &NewGrant {
                    grant_id: &grant_id,
                    binding_id: &b.binding_id,
                    grantee_user_id: &auditor.user_id,
                    manifest_digest: &manifest_digest,
                    key_id: &key.key_id,
                    target_sha256: &target_sha256,
                    created_at: &ua_core::time::format_ts(now),
                    expires_at: &expires_at,
                },
            )?;
            record(tx, org, &ctx.caller.label, "handoff_receipt", "granted", &b.binding_id)?;
            let mut reply = json!({
                "grant_id": grant_id,
                "expires_at": expires_at,
                "target": target,
                "statement": statement(&target_sha256, b.merge_evidence.as_deref()),
                "digest": statement_digest(&target_sha256, b.merge_evidence.as_deref())?,
            });
            if ord.older_task_ordinal_shifted {
                reply["ordinal_warning"] = json!(ORDINAL_SHIFT_WARNING);
            }
            Ok(reply)
        })
        .await
}

/// `coordination_manage(action="handoff_receipt_sign")`: store the offline
/// signature. The hub checks it against the public key it holds.
pub(crate) async fn handoff_receipt_sign(ctx: ToolCtx, a: ReceiptSignArgs) -> UaResult<Value> {
    let grant_id = lower_hex(&a.grant_id, 32, "grant_id")?;
    let signature = lower_hex(&a.signature, 128, "signature")?;
    let hub = ctx.hub.clone();
    hub.db()
        .write_async(move |tx| {
            require_issuer(tx, &ctx)?;
            let org = ctx.caller.org_id.as_str();
            let g = open_grant(tx, org, &grant_id)?;
            if g.signature.as_deref() != Some(signature.as_str()) {
                if g.signature.is_some() {
                    return Err(UaError::conflict(format!("receipt grant {grant_id:?} is already signed")));
                }
                let key = signing_key(tx, &g.key_id)?;
                verify_ed25519(
                    &key.public_key,
                    &statement_digest(&g.target_sha256, g.merge_evidence.as_deref())?,
                    &signature,
                )?;
                store::set_grant_signature(tx, org, &grant_id, &signature)?;
                store::record(
                    tx,
                    org,
                    &ctx.caller.label,
                    json!({ "kind": "handoff_receipt", "state": "signed", "grant_id": grant_id }),
                )?;
            }
            Ok(json!({ "grant_id": grant_id, "signed": true, "expires_at": g.expires_at }))
        })
        .await
}

/// `coordination_manage(action="handoff_receipt_revoke")`: end a grant now.
pub(crate) async fn handoff_receipt_revoke(ctx: ToolCtx, a: ReceiptRevokeArgs) -> UaResult<Value> {
    let grant_id = lower_hex(&a.grant_id, 32, "grant_id")?;
    let hub = ctx.hub.clone();
    hub.db()
        .write_async(move |tx| {
            require_issuer(tx, &ctx)?;
            let org = ctx.caller.org_id.as_str();
            open_grant(tx, org, &grant_id)?;
            store::revoke_grant(tx, org, &grant_id, &ua_core::time::now())?;
            store::record(
                tx,
                org,
                &ctx.caller.label,
                json!({ "kind": "handoff_receipt", "state": "revoked", "grant_id": grant_id }),
            )?;
            Ok(json!({ "grant_id": grant_id, "revoked": true }))
        })
        .await
}

// --- the auditor's read -------------------------------------------------------------

/// The receipt `ctx`'s person may read now, or `None` for every reason there
/// is none.
fn readable(conn: &Connection, ctx: &ToolCtx, merge_commit: &str, manifest: &str) -> UaResult<Option<Grant>> {
    let org = ctx.caller.org_id.as_str();
    let Some(user) = person_user_id(&ctx.caller) else { return Ok(None) };
    if !holds_org_role(conn, &ctx.caller, OrgRole::Auditor, org)? {
        return Ok(None);
    }
    let now = jiff::Timestamp::now();
    for g in store::grants_for(conn, org, user, merge_commit, manifest)? {
        let time = |s: &str| ua_core::time::parse_ts(s);
        let open =
            time(&g.created_at).is_some_and(|t| t <= now) && time(&g.expires_at).is_some_and(|t| now < t);
        if open && key_get(conn, &g.key_id)?.is_some_and(|k| k.revoked_at.is_none()) {
            return Ok(Some(g));
        }
    }
    Ok(None)
}

/// The `handoff_receipt` tool.
pub(crate) async fn handoff_receipt(ctx: ToolCtx, a: ReceiptArgs) -> UaResult<Value> {
    let merge_commit = lower_hex(&a.merge_commit, 40, "merge_commit")?;
    let manifest = lower_hex(&a.manifest_digest, 64, "manifest_digest")?;
    let hub = ctx.hub.clone();
    hub.db()
        .read_async(move |c| {
            let g = readable(c, &ctx, &merge_commit, &manifest)?
                .ok_or_else(|| UaError::not_found("no handoff receipt is available for this release"))?;
            let forge = g.merge_evidence.as_deref() == Some("forge");
            Ok(json!({
                "receipt": { "statement": statement(&g.target_sha256, g.merge_evidence.as_deref()), "signature": g.signature },
                "hub_attestation": "the hub asserts that this release had a sealed and reviewed handoff",
                "independently_verified": false,
                "merge_evidence": if forge { "forge" } else { "git" },
                "trust_limit": if forge { FORGE_TRUST_LIMIT } else { TRUST_LIMIT },
            }))
        })
        .await
}
