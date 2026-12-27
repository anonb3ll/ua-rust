//! The run credential: a session credential (`uas_…`) the hub mints for a
//! local dispatch run whose harness sets `pass_agent_token`, and hands the
//! child as `UA_AGENT_BEARER_TOKEN`. The agent's static bearer is never
//! passed.
//!
//! It is a row of `session_credentials` of kind `dispatch`
//! (`node_queue::credentials::KIND_PART`), so it shares the node session
//! credential's namespace, storage (SHA-256 only), per-request verification
//! ([`credentials::verify`]), events and grant: the `acp-session` tool list
//! narrowed by the agent's own profile, with `task_comment` and the task
//! reads confined to the run's task ([`crate::grant`]). It also holds
//! `dispatch_report_self` while the agent's effective profile (a policy
//! overlay that names it, else its configured profile) allows it, confined to
//! the run's own id and fence; a node credential never does.
//!
//! - **Binding**, from hub-owned rows only: the run's organization, agent
//!   (label and agent id), task, run id and the fence it is launched at.
//! - **Expiry**: the harness's wall-clock limit (`timeout_s`) from launch,
//!   plus [`GRACE_S`]. There is no idle window: nothing the harness does
//!   renews anything, and the per-request run check already ends access
//!   when the supervisor stops renewing the run's lease.
//! - **Revocation** ([`revoke_for_run`]): every outcome the run records
//!   (`finished`, `failed`, `blocked`, `retryable`, including a hub shutdown
//!   and the reaper's lease expiry), a cancellation as soon as it is
//!   requested, and a newer mint for the run (`superseded`). Agent
//!   retirement and an operator revoke by credential id reach it as they
//!   reach a node credential. A run left behind by a crashed hub is ended by
//!   the startup sweep, and until then its credential is refused once the
//!   lease lapses (`run_lease_lapsed`).
//! - **Refusal to mint** (switch off, agent retired, revoked, a person,
//!   renamed, task closed): the run launches without a credential, the run
//!   log and the `launched` transition say why, and a `.refused` event
//!   (`check = mint:<code>`) records it.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use rand::RngCore;
use secrecy::SecretString;
use serde_json::{Value, json};
use ua_core::UaResult;
use ua_core::time::format_ts;
use ua_store::WriteTx;
use ua_store::session_credentials::{
    NewDispatchCredential, active_dispatch_credentials, insert_dispatch_credential,
    revoke_dispatch_credential,
};

use super::{load_run, states};
use crate::families::node_queue::credentials::{
    self, CHANNEL_MINTED, CHANNEL_REFUSED, CHANNEL_REVOKED, PREFIX, digest, label_refused, plus,
    run_ceiling_on_conn,
};
use crate::families::plans::ledger_text;
use crate::families::{agents, governance};
use crate::hub::Hub;

/// Seconds a run credential outlives the harness's wall-clock limit: the
/// supervisor kills the group at the limit, and the run's outcome (which
/// revokes the credential) is written right after.
pub const GRACE_S: i64 = 60;

/// A credential minted for a launch. The value is held as a secret and
/// reaches nothing but the child's environment.
pub(crate) struct Minted {
    pub value: SecretString,
    pub credential_id: String,
    pub expires_at: String,
}

/// What a launch got: a credential, or the reason it got none.
pub(crate) enum MintOutcome {
    Minted(Minted),
    Refused(&'static str),
}

/// Mint the run credential of run `run_id` of organization `org`, launched
/// at `fence` with a wall-clock limit of `timeout_s`, in the launch's own
/// transaction (right after its `claimed -> launched` write). Records the
/// `.minted` event, or the `.refused` event of a refusal. Never fails the
/// launch for a refusal: the caller launches without a credential.
pub(crate) fn mint_for_run(
    tx: &mut WriteTx<'_>,
    hub: &Hub,
    org: &str,
    run_id: &str,
    fence: i64,
    timeout_s: u64,
    actor: &str,
) -> UaResult<MintOutcome> {
    let out = mint_tx(tx, hub, org, run_id, fence, timeout_s, actor)?;
    if let MintOutcome::Refused(code) = &out {
        agents::emit(
            tx,
            org,
            CHANNEL_REFUSED,
            json!({ "check": format!("mint:{code}"), "kind": "dispatch", "run_id": run_id, "fence": fence }),
            actor,
            None,
        )?;
    }
    Ok(out)
}

fn mint_tx(
    tx: &mut WriteTx<'_>,
    hub: &Hub,
    org: &str,
    run_id: &str,
    fence: i64,
    timeout_s: u64,
    actor: &str,
) -> UaResult<MintOutcome> {
    use MintOutcome::Refused;
    if !hub.cfg().session_credentials_enabled {
        return Ok(Refused("disabled"));
    }
    let Some(run) = load_run(tx, org, run_id)?
        .filter(|r| r.fence == fence && states::is_live(&r.state) && r.termination_outcome.is_none())
    else {
        return Ok(Refused("run_not_live"));
    };
    let task = crate::families::tasks::task_object(tx, org, run.task_id)?;
    let open = task.as_ref().and_then(|t| t.get("status")).and_then(Value::as_str);
    if open.is_none_or(|s| matches!(s, "done" | "cancelled")) {
        return Ok(Refused("task_closed"));
    }
    // The subject is the run's agent, never the caller that launched it.
    let subject = run.agent_label.clone();
    if governance::is_retired(tx, &subject)? {
        return Ok(Refused("agent_retired"));
    }
    // A revoked label, or a person's (never given an agent credential).
    if label_refused(hub, tx, org, &subject) {
        return Ok(Refused("label_refused"));
    }
    let reserved = agents::Reserved::of(hub.cfg());
    if agents::label_org(tx, &reserved, &subject)?.is_some_and(|held| held != org)
        || ua_store::principal_ids::agent_label_held_elsewhere(tx, org, &subject)?
    {
        return Ok(Refused("org_mismatch"));
    }
    // The label must still name the run's agent: a credential is bound to
    // the id the run recorded, and the identity triggers require the row's
    // id to be the one its label resolves to.
    if let Some(id) = run.agent_id.as_deref() {
        if agents::holder_id(tx, org, &subject)?.as_deref() != Some(id) {
            return Ok(Refused("agent_rebound"));
        }
        if ua_store::principal_ids::agent_retired_by_id(tx, id)? {
            return Ok(Refused("agent_retired"));
        }
    }
    let tools: Vec<String> = run_ceiling_on_conn(tx, hub, org, &subject)?.into_iter().collect();

    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    let value = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
    let mut idb = [0u8; 8];
    rand::rng().fill_bytes(&mut idb);
    let credential_id = hex::encode(idb);
    if !credentials::well_formed(&value) {
        return Err(ua_core::UaError::internal("credential generation failed"));
    }

    // At most one active credential per run: an earlier fence's is revoked.
    let superseded = revoke_for_run(tx, org, run_id, "superseded", Some(actor))?;
    let now = Timestamp::now();
    let secs = i64::try_from(timeout_s.max(1)).unwrap_or(i64::MAX / 2).saturating_add(GRACE_S);
    let expires = format_ts(plus(now, secs));
    let tools_json = json!(tools).to_string();
    insert_dispatch_credential(
        tx,
        &NewDispatchCredential {
            org_id: org,
            credential_id: &credential_id,
            token_sha256: &digest(&value),
            agent_label: &subject,
            agent_id: run.agent_id.as_deref(),
            task_id: run.task_id,
            run_id,
            fence,
            tools_json: &tools_json,
            issued_by: actor,
            issued_at: &format_ts(now),
            expires_at: &expires,
        },
    )?;
    agents::emit(
        tx,
        org,
        CHANNEL_MINTED,
        json!({
            "credential_id": credential_id,
            "kind": "dispatch",
            "run_id": run_id,
            "fence": fence,
            "task_id": run.task_id,
            "agent_label": ledger_text(org, &subject),
            "tools": tools,
            "expires_at": expires,
            "superseded": superseded,
        }),
        actor,
        None,
    )?;
    Ok(MintOutcome::Minted(Minted { value: SecretString::from(value), credential_id, expires_at: expires }))
}

/// Revoke every active run credential of run `run_id` of organization `org`
/// for `reason`, with one `.revoked` event each. Returns the ids. Runs in the
/// caller's transaction, beside the state change that ends the run's access.
pub(crate) fn revoke_for_run(
    tx: &mut WriteTx<'_>,
    org: &str,
    run_id: &str,
    reason: &str,
    actor: Option<&str>,
) -> UaResult<Vec<String>> {
    let ts = ua_core::time::now();
    let mut ids = Vec::new();
    for (id, _) in active_dispatch_credentials(tx, org, run_id)? {
        if !revoke_dispatch_credential(tx, org, &id, &ts, reason)? {
            continue;
        }
        agents::emit(
            tx,
            org,
            CHANNEL_REVOKED,
            json!({ "credential_id": id, "kind": "dispatch", "reason": reason }),
            actor.unwrap_or("system"),
            None,
        )?;
        ids.push(id);
    }
    Ok(ids)
}

/// The revocation reason of a run outcome recorded by `source` in `state`.
pub(crate) fn outcome_reason(state: &str, source: &str) -> &'static str {
    match (source, state) {
        ("hub_shutdown", _) => "hub_shutdown",
        ("reaper", _) => "lease_expired",
        (_, "finished") => "run_finished",
        (_, "failed") => "run_failed",
        (_, "blocked") => "run_blocked",
        (_, "retryable") => "run_retryable",
        (_, "cancelled") => "cancelled",
        _ => "run_ended",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_outcome_has_a_reason() {
        assert_eq!(outcome_reason("retryable", "hub_shutdown"), "hub_shutdown");
        assert_eq!(outcome_reason("failed", "reaper"), "lease_expired");
        assert_eq!(outcome_reason("finished", "supervisor"), "run_finished");
        assert_eq!(outcome_reason("blocked", "self_report"), "run_blocked");
        assert_eq!(outcome_reason("cancelled", "cancel"), "cancelled");
        assert_eq!(outcome_reason("failed", "launcher"), "run_failed");
    }
}
