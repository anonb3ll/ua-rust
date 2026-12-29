//! Offline `policy_trace` verification (`#3397` S1, `docs/artifact-policy-attempt-binding.md`).
//!
//! Produces a closed four-state [`TraceResult`]:
//! - `proven-match`: independently corroborated from hash-verified ledger rows,
//!   signed bundle integrity, `policy/revisions.json` clear document recomputation,
//!   and `PolicyTimeline` continuity (`independently_verified: true`).
//! - `hub-assertion`: authenticated hub claim where clear policy bytes, direct
//!   hub merge observation, or corroborating pre-window/redacted rows are
//!   unavailable (`org_bundle_policy_withheld`, `unregistered_drift`,
//!   `unregistered_builtin`, `forge_merge_assertion`, `outside_bundle_window`,
//!   `redacted_corroborating_event`).
//! - `mismatch`: authenticated records disagree, digest fails to recompute,
//!   required corroborating ledger event was dropped inside a full-range
//!   unredacted bundle, or cross-org/head splice detected (always refuses with
//!   exit `1`).
//! - `missing-legacy`: required recorded policy binding is absent (historical
//!   `legacy_label_only` rows, `v1`–`v4` time-inferred bundles, or no released
//!   artifact in the bundle).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{parse_strict_json, sha256_hex, to_hub_canonical_string};
use crate::dsse::{BUNDLE_FORMAT_V5, is_strict_lower_sha256_hex};
use crate::extended::PolicyTimeline;
use crate::model::{ArtifactEntry, Class, Event, Manifest, PolicyRevision};

/// Closed four-state offline trace verdict (`docs/artifact-policy-attempt-binding.md` §2 R8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TraceResult {
    #[serde(rename = "proven-match")]
    ProvenMatch,
    #[serde(rename = "hub-assertion")]
    HubAssertion,
    #[serde(rename = "mismatch")]
    Mismatch,
    #[serde(rename = "missing-legacy")]
    MissingLegacy,
}

impl TraceResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProvenMatch => "proven-match",
            Self::HubAssertion => "hub-assertion",
            Self::Mismatch => "mismatch",
            Self::MissingLegacy => "missing-legacy",
        }
    }

    pub(crate) fn severity_rank(self) -> u8 {
        match self {
            Self::ProvenMatch => 0,
            Self::HubAssertion => 1,
            Self::MissingLegacy => 2,
            Self::Mismatch => 3,
        }
    }
}

/// Offline policy provenance trace summary (`docs/artifact-policy-attempt-binding.md` §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyTraceReport {
    pub result: TraceResult,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_document_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_binding_mode: Option<String>,
    pub independently_verified: bool,
}

impl PolicyTraceReport {
    fn new(
        result: TraceResult,
        reason: &'static str,
        policy_revision: Option<i64>,
        policy_document_sha256: Option<String>,
        policy_binding_mode: Option<String>,
    ) -> Self {
        Self {
            independently_verified: result == TraceResult::ProvenMatch,
            result,
            reason: reason.to_string(),
            policy_revision,
            policy_document_sha256,
            policy_binding_mode,
        }
    }
}

fn event_payload(ev: &Event) -> Option<Value> {
    if !ev.hash_verified() {
        return None;
    }
    parse_strict_json(&ev.payload).ok()
}

fn str_field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn i64_field(v: &Value, k: &str) -> Option<i64> {
    v.get(k).and_then(Value::as_i64)
}

fn cannot_prove_or_mismatch(
    starts_at_genesis: bool,
    has_redacted: bool,
    mismatch_reason: &'static str,
    policy_revision: Option<i64>,
    policy_document_sha256: Option<String>,
    policy_binding_mode: Option<String>,
) -> PolicyTraceReport {
    if !starts_at_genesis {
        PolicyTraceReport::new(
            TraceResult::HubAssertion,
            "outside_bundle_window",
            policy_revision,
            policy_document_sha256,
            policy_binding_mode,
        )
    } else if has_redacted {
        PolicyTraceReport::new(
            TraceResult::HubAssertion,
            "redacted_corroborating_event",
            policy_revision,
            policy_document_sha256,
            policy_binding_mode,
        )
    } else {
        PolicyTraceReport::new(
            TraceResult::Mismatch,
            mismatch_reason,
            policy_revision,
            policy_document_sha256,
            policy_binding_mode,
        )
    }
}

/// Evaluate offline `policy_trace` for `manifest` and its verified ledger/policy
/// files.
///
/// For `v1`–`v4` bundles, returns the single pinned answer `missing-legacy`
/// (`reason: "inferred_pre_v5_bundle"`) because pre-`v5` `policy_revision`
/// fields are time-inferred at export time rather than recorded facts.
pub fn evaluate_policy_trace(
    manifest: &Manifest,
    events: &[Event],
    revisions: &[PolicyRevision],
    artifacts: &[ArtifactEntry],
) -> PolicyTraceReport {
    if manifest.format != BUNDLE_FORMAT_V5 {
        return PolicyTraceReport::new(
            TraceResult::MissingLegacy,
            "inferred_pre_v5_bundle",
            None,
            None,
            None,
        );
    }

    let starts_at_genesis = match manifest.class {
        Class::Hub => {
            events.first().and_then(|e| e.seq) == Some(1) && manifest.counts.unhashed_legacy_prefix == 0
        }
        Class::Org => events.first().and_then(|e| e.org_seq) == Some(1),
    };

    let timeline = PolicyTimeline::build(events, revisions);
    let mut config_events: BTreeMap<i64, (usize, String)> = BTreeMap::new();
    for (pos, ev) in events.iter().enumerate() {
        if ev.channel != "agent.config.revision" {
            continue;
        }
        let Some(p) = event_payload(ev) else { continue };
        if str_field(&p, "kind") == Some("policy")
            && let (Some(rev), Some(sha)) = (i64_field(&p, "revision"), str_field(&p, "document_sha256"))
        {
            config_events.insert(rev, (pos, sha.to_string()));
        }
    }
    let policy_rev_map: BTreeMap<i64, &PolicyRevision> =
        revisions.iter().filter(|r| r.kind == "policy").map(|r| (r.revision, r)).collect();

    // Index authorization and approval lifecycle events by id.
    let mut auth_recorded: BTreeMap<i64, (usize, &Event, Value)> = BTreeMap::new();
    let mut auth_consumed: BTreeMap<i64, (usize, &Event, Value)> = BTreeMap::new();
    let mut appr_requested: BTreeMap<i64, (usize, &Event, Value)> = BTreeMap::new();
    let mut appr_resolved: BTreeMap<i64, (usize, &Event, Value)> = BTreeMap::new();
    let mut appr_consumed: BTreeMap<i64, (usize, &Event, Value)> = BTreeMap::new();

    let mut hub_merges: Vec<(usize, &Event, Value)> = Vec::new();
    let mut forge_merges: Vec<(usize, &Event, Value)> = Vec::new();

    for (pos, ev) in events.iter().enumerate() {
        let Some(p) = event_payload(ev) else { continue };
        match ev.channel.as_str() {
            "agent.github.policy_authorization.recorded" => {
                if let Some(id) = i64_field(&p, "authorization_id") {
                    auth_recorded.insert(id, (pos, ev, p));
                }
            }
            "agent.github.policy_authorization.consumed" => {
                if let Some(id) = i64_field(&p, "authorization_id") {
                    auth_consumed.insert(id, (pos, ev, p));
                }
            }
            "agent.approval.requested" => {
                if let Some(id) = i64_field(&p, "approval_id") {
                    appr_requested.insert(id, (pos, ev, p));
                }
            }
            "agent.approval.resolved" => {
                if str_field(&p, "decision") == Some("approve")
                    && let Some(id) = i64_field(&p, "approval_id")
                {
                    appr_resolved.insert(id, (pos, ev, p));
                }
            }
            "agent.approval.consumed" => {
                if let Some(id) = i64_field(&p, "approval_id") {
                    appr_consumed.insert(id, (pos, ev, p));
                }
            }
            "agent.git.merged" => hub_merges.push((pos, ev, p)),
            "agent.github.pr_merged" => forge_merges.push((pos, ev, p)),
            _ => {}
        }
    }

    // Verify any recorded_policy_* fields on `artifacts/index.json` agree with
    // the corresponding clear `agent.git.merged` ledger event.
    for art in artifacts {
        if !art.has_v5_recorded_fields() {
            continue;
        }
        let matching_merge = hub_merges.iter().find(|(_, _, p)| {
            let task_matches = manifest.class != Class::Hub || i64_field(p, "task_id") == Some(art.task_id);
            task_matches && str_field(p, "head").is_some_and(|h| h.eq_ignore_ascii_case(&art.sha256))
        });
        let Some((_, _, mp)) = matching_merge else {
            return PolicyTraceReport::new(
                TraceResult::Mismatch,
                "artifact_policy_binding_mismatch",
                art.recorded_policy_revision,
                art.recorded_policy_document_sha256.clone(),
                art.recorded_policy_binding_mode.clone(),
            );
        };
        let auth_id_matches =
            if manifest.class == Class::Hub || art.recorded_policy_authorization_id.is_some() {
                art.recorded_policy_authorization_id == i64_field(mp, "policy_authorization_id")
            } else {
                true
            };
        let approval_id_matches = if manifest.class == Class::Hub || art.recorded_approval_id.is_some() {
            art.recorded_approval_id == i64_field(mp, "approval_id")
        } else {
            true
        };
        if art.recorded_policy_revision != i64_field(mp, "policy_revision")
            || art.recorded_policy_document_sha256.as_deref() != str_field(mp, "policy_document_sha256")
            || art.recorded_policy_binding_mode.as_deref() != str_field(mp, "policy_binding_mode")
            || !auth_id_matches
            || !approval_id_matches
        {
            return PolicyTraceReport::new(
                TraceResult::Mismatch,
                "artifact_policy_binding_mismatch",
                art.recorded_policy_revision,
                art.recorded_policy_document_sha256.clone(),
                art.recorded_policy_binding_mode.clone(),
            );
        }
    }

    if hub_merges.is_empty() && forge_merges.is_empty() {
        return PolicyTraceReport::new(TraceResult::MissingLegacy, "no_released_artifact", None, None, None);
    }

    let mut worst: Option<PolicyTraceReport> = None;
    let mut record_report = |candidate: PolicyTraceReport| {
        let take = match &worst {
            None => true,
            Some(cur) => candidate.result.severity_rank() > cur.result.severity_rank(),
        };
        if take {
            worst = Some(candidate);
        }
    };

    for (merge_pos, merge_ev, mp) in &hub_merges {
        let has_redacted_before = events[..*merge_pos].iter().any(|e| e.redacted);
        let rep = eval_hub_merge(
            manifest,
            starts_at_genesis,
            has_redacted_before,
            *merge_pos,
            merge_ev,
            mp,
            &timeline,
            &config_events,
            &policy_rev_map,
            &auth_recorded,
            &auth_consumed,
            &appr_requested,
            &appr_resolved,
            &appr_consumed,
        );
        record_report(rep);
    }

    for (_, _, fp) in &forge_merges {
        let covered_by_hub = hub_merges.iter().any(|(_, _, mp)| {
            i64_field(mp, "task_id") == i64_field(fp, "task_id")
                && str_field(mp, "head") == str_field(fp, "head")
        });
        if !covered_by_hub {
            record_report(PolicyTraceReport::new(
                TraceResult::HubAssertion,
                "forge_merge_assertion",
                None,
                None,
                None,
            ));
        }
    }

    worst.unwrap_or_else(|| {
        PolicyTraceReport::new(TraceResult::MissingLegacy, "no_released_artifact", None, None, None)
    })
}

/// Check a single `PolicyRevision` record and its optional `agent.config.revision`
/// event against the target canonical digest `sha`.
///
/// Returns:
/// - `Err("policy_digest_mismatch")` if the stored digest, clear document
///   recomputation, or config event digest disagrees with `sha` (real tamper).
/// - `Ok(true)` if the revision is present in `policy/revisions.json` with a
///   clear document recomputing to `sha` AND has a hash-verified
///   `agent.config.revision` event at `pos <= bound_pos`.
/// - `Ok(false)` otherwise (e.g. org bundle with withheld document, or missing
///   config event).
fn verify_revision_against_digest(
    rev: i64,
    sha: &str,
    bound_pos: Option<usize>,
    policy_rev_map: &BTreeMap<i64, &PolicyRevision>,
    config_events: &BTreeMap<i64, (usize, String)>,
) -> Result<bool, &'static str> {
    if let Some((_, ev_sha)) = config_events.get(&rev)
        && !ev_sha.eq_ignore_ascii_case(sha)
    {
        return Err("policy_digest_mismatch");
    }
    let Some(rev_rec) = policy_rev_map.get(&rev) else {
        return Ok(false);
    };
    if !rev_rec.document_sha256.eq_ignore_ascii_case(sha) {
        return Err("policy_digest_mismatch");
    }
    let Some(doc_str) = rev_rec.document.as_deref() else {
        return Ok(false);
    };
    let Ok(parsed_doc) = serde_json::from_str::<Value>(doc_str) else {
        return Err("policy_digest_mismatch");
    };
    let recomputed = sha256_hex(to_hub_canonical_string(&parsed_doc).as_bytes());
    if !recomputed.eq_ignore_ascii_case(sha) {
        return Err("policy_digest_mismatch");
    }
    let Some((cfg_pos, _)) = config_events.get(&rev) else {
        return Ok(false);
    };
    if let Some(limit) = bound_pos
        && *cfg_pos > limit
    {
        return Ok(false);
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn eval_hub_merge(
    manifest: &Manifest,
    starts_at_genesis: bool,
    has_redacted_before: bool,
    merge_pos: usize,
    merge_ev: &Event,
    mp: &Value,
    timeline: &PolicyTimeline,
    config_events: &BTreeMap<i64, (usize, String)>,
    policy_rev_map: &BTreeMap<i64, &PolicyRevision>,
    auth_recorded: &BTreeMap<i64, (usize, &Event, Value)>,
    auth_consumed: &BTreeMap<i64, (usize, &Event, Value)>,
    appr_requested: &BTreeMap<i64, (usize, &Event, Value)>,
    appr_resolved: &BTreeMap<i64, (usize, &Event, Value)>,
    appr_consumed: &BTreeMap<i64, (usize, &Event, Value)>,
) -> PolicyTraceReport {
    let merge_rev = i64_field(mp, "policy_revision");
    let merge_sha = str_field(mp, "policy_document_sha256").map(str::to_string);
    let merge_mode = str_field(mp, "policy_binding_mode").map(str::to_string);
    let merge_task = i64_field(mp, "task_id");
    let merge_head = str_field(mp, "head");

    if merge_mode.as_deref() == Some("legacy_label_only") {
        return PolicyTraceReport::new(
            TraceResult::MissingLegacy,
            "legacy_label_only",
            merge_rev,
            merge_sha,
            merge_mode,
        );
    }
    let Some(ref sha) = merge_sha else {
        return PolicyTraceReport::new(
            TraceResult::MissingLegacy,
            "missing_policy_binding",
            merge_rev,
            None,
            merge_mode,
        );
    };
    if !is_strict_lower_sha256_hex(sha) {
        return PolicyTraceReport::new(
            TraceResult::Mismatch,
            "invalid_policy_digest",
            merge_rev,
            merge_sha,
            merge_mode,
        );
    }

    // Corroborate the authorization or one-time approval chain in the ledger.
    // The canonical digest is the identity; revision numbers may differ across
    // lifecycle steps when the canonical policy document is identical (e.g.
    // capture after request or comment-only edit + capture).
    let (decision_pos, decision_ts, decision_rev, decision_mode, spend_pos, spend_ts, spend_rev, spend_mode) =
        if let Some(auth_id) = i64_field(mp, "policy_authorization_id") {
            let (Some((rec_pos, rec_ev, rec_p)), Some((con_pos, con_ev, con_p))) =
                (auth_recorded.get(&auth_id), auth_consumed.get(&auth_id))
            else {
                return cannot_prove_or_mismatch(
                    starts_at_genesis,
                    has_redacted_before,
                    "missing_authorization_event",
                    merge_rev,
                    merge_sha,
                    merge_mode,
                );
            };
            if rec_ev.org_id != merge_ev.org_id
                || con_ev.org_id != merge_ev.org_id
                || i64_field(rec_p, "task_id") != merge_task
                || i64_field(con_p, "task_id") != merge_task
                || str_field(rec_p, "head_sha") != merge_head
                || str_field(con_p, "head_sha") != merge_head
            {
                return PolicyTraceReport::new(
                    TraceResult::Mismatch,
                    "policy_authorization_binding_mismatch",
                    merge_rev,
                    merge_sha,
                    merge_mode,
                );
            }
            if !str_field(rec_p, "policy_document_sha256").is_some_and(|s| s.eq_ignore_ascii_case(sha))
                || !str_field(con_p, "policy_document_sha256").is_some_and(|s| s.eq_ignore_ascii_case(sha))
            {
                return PolicyTraceReport::new(
                    TraceResult::Mismatch,
                    "policy_digest_mismatch",
                    merge_rev,
                    merge_sha,
                    merge_mode,
                );
            }
            (
                *rec_pos,
                rec_ev.created_at.as_str(),
                i64_field(rec_p, "policy_revision"),
                str_field(rec_p, "policy_binding_mode"),
                *con_pos,
                con_ev.created_at.as_str(),
                i64_field(con_p, "policy_revision"),
                str_field(con_p, "policy_binding_mode"),
            )
        } else if let Some(aid) = i64_field(mp, "approval_id") {
            let (Some((req_pos, req_ev, req_p)), Some((_, res_ev, res_p)), Some((con_pos, con_ev, con_p))) =
                (appr_requested.get(&aid), appr_resolved.get(&aid), appr_consumed.get(&aid))
            else {
                return cannot_prove_or_mismatch(
                    starts_at_genesis,
                    has_redacted_before,
                    "missing_approval_event",
                    merge_rev,
                    merge_sha,
                    merge_mode,
                );
            };
            if req_ev.org_id != merge_ev.org_id
                || res_ev.org_id != merge_ev.org_id
                || con_ev.org_id != merge_ev.org_id
            {
                return PolicyTraceReport::new(
                    TraceResult::Mismatch,
                    "policy_authorization_binding_mismatch",
                    merge_rev,
                    merge_sha,
                    merge_mode,
                );
            }
            let res_sha_ok = match str_field(res_p, "policy_document_sha256") {
                Some(s) => s.eq_ignore_ascii_case(sha),
                None => false,
            };
            if !str_field(req_p, "policy_document_sha256").is_some_and(|s| s.eq_ignore_ascii_case(sha))
                || !res_sha_ok
                || !str_field(con_p, "policy_document_sha256").is_some_and(|s| s.eq_ignore_ascii_case(sha))
            {
                return PolicyTraceReport::new(
                    TraceResult::Mismatch,
                    "policy_digest_mismatch",
                    merge_rev,
                    merge_sha,
                    merge_mode,
                );
            }
            (
                *req_pos,
                req_ev.created_at.as_str(),
                i64_field(req_p, "policy_revision"),
                str_field(req_p, "policy_binding_mode"),
                *con_pos,
                con_ev.created_at.as_str(),
                i64_field(con_p, "policy_revision"),
                str_field(con_p, "policy_binding_mode"),
            )
        } else {
            return PolicyTraceReport::new(
                TraceResult::Mismatch,
                "missing_authorization_reference",
                merge_rev,
                merge_sha,
                merge_mode,
            );
        };

    // Any revision explicitly named on the merge, decision, or spend events
    // must never contradict `sha` (catches tampered policy documents even if
    // another event was unregistered).
    for named_rev in [merge_rev, decision_rev, spend_rev].into_iter().flatten() {
        if let Err(reason) =
            verify_revision_against_digest(named_rev, sha, None, policy_rev_map, config_events)
        {
            return PolicyTraceReport::new(
                TraceResult::Mismatch,
                reason,
                Some(named_rev),
                merge_sha,
                merge_mode,
            );
        }
    }

    let any_unregistered_drift =
        [merge_mode.as_deref(), decision_mode, spend_mode].contains(&Some("unregistered_drift"));
    let any_unregistered_builtin =
        [merge_mode.as_deref(), decision_mode, spend_mode].contains(&Some("unregistered_builtin"));

    if any_unregistered_drift {
        return PolicyTraceReport::new(
            TraceResult::HubAssertion,
            "unregistered_drift",
            spend_rev.or(merge_rev).or(decision_rev),
            merge_sha,
            Some("unregistered_drift".into()),
        );
    }
    if any_unregistered_builtin {
        return PolicyTraceReport::new(
            TraceResult::HubAssertion,
            "unregistered_builtin",
            spend_rev.or(merge_rev).or(decision_rev),
            merge_sha,
            Some("unregistered_builtin".into()),
        );
    }

    let effective_rev = spend_rev.or(merge_rev).or(decision_rev);
    let Some(rev) = effective_rev else {
        return PolicyTraceReport::new(
            TraceResult::Mismatch,
            "policy_revision_missing",
            None,
            merge_sha,
            merge_mode,
        );
    };

    // Org bundles intentionally withhold `PolicyRevisionRecord.document`
    // (and hub-global `agent.config.revision` events in non-default orgs):
    // verify the stored digest matches and cap at `hub-assertion` per R2.
    if manifest.class == Class::Org || policy_rev_map.get(&rev).is_some_and(|r| r.document.is_none()) {
        if !policy_rev_map.contains_key(&rev) {
            return cannot_prove_or_mismatch(
                starts_at_genesis,
                has_redacted_before,
                "policy_revision_missing",
                Some(rev),
                merge_sha,
                merge_mode,
            );
        }
        return PolicyTraceReport::new(
            TraceResult::HubAssertion,
            "org_bundle_policy_withheld",
            Some(rev),
            merge_sha,
            merge_mode,
        );
    }

    if decision_pos > spend_pos || spend_pos > merge_pos {
        return PolicyTraceReport::new(
            TraceResult::Mismatch,
            "policy_revision_not_in_force",
            Some(rev),
            merge_sha,
            merge_mode,
        );
    }

    // Hub bundle: verify that BOTH `decision_pos` and `spend_pos` had an
    // in-force captured policy revision whose canonical SHA-256 equals `sha`
    // (accepting a different revision number at spend when its document digest
    // is identical, e.g. comment-only capture or rollback to an earlier doc).
    let in_force_dec = timeline.in_force_at(Some(decision_pos), decision_ts).map(|(r, _)| r);
    let in_force_spend = timeline.in_force_at(Some(spend_pos), spend_ts).map(|(r, _)| r);

    let (Some(dec_r), Some(spend_r)) = (in_force_dec, in_force_spend) else {
        return cannot_prove_or_mismatch(
            starts_at_genesis,
            has_redacted_before,
            "policy_revision_unbound",
            Some(rev),
            merge_sha,
            merge_mode,
        );
    };

    let dec_proven =
        match verify_revision_against_digest(dec_r, sha, Some(decision_pos), policy_rev_map, config_events) {
            Ok(b) => b,
            Err(reason) => {
                return PolicyTraceReport::new(
                    TraceResult::Mismatch,
                    reason,
                    Some(dec_r),
                    merge_sha,
                    merge_mode,
                );
            }
        };
    let spend_proven =
        match verify_revision_against_digest(spend_r, sha, Some(spend_pos), policy_rev_map, config_events) {
            Ok(b) => b,
            Err(reason) => {
                return PolicyTraceReport::new(
                    TraceResult::Mismatch,
                    reason,
                    Some(spend_r),
                    merge_sha,
                    merge_mode,
                );
            }
        };

    if !dec_proven || !spend_proven {
        return cannot_prove_or_mismatch(
            starts_at_genesis,
            has_redacted_before,
            "policy_revision_unbound",
            Some(spend_r),
            merge_sha,
            merge_mode,
        );
    }

    PolicyTraceReport::new(TraceResult::ProvenMatch, "verified", Some(spend_r), merge_sha, merge_mode)
}

/// Closed set of `reason` strings `evaluate_policy_trace` can return with
/// [`TraceResult::Mismatch`]. Any new mismatch reason must be explicitly added
/// here (and documented in `spec/evidence/SPEC.md` §15).
pub const POLICY_TRACE_MISMATCH_REASONS: &[&str] = &[
    "artifact_policy_binding_mismatch",
    "invalid_policy_digest",
    "missing_approval_event",
    "missing_authorization_event",
    "missing_authorization_reference",
    "policy_authorization_binding_mismatch",
    "policy_digest_mismatch",
    "policy_revision_missing",
    "policy_revision_not_in_force",
    "policy_revision_unbound",
];

#[cfg(test)]
mod mismatch_reason_tests {
    use std::collections::BTreeSet;

    use super::POLICY_TRACE_MISMATCH_REASONS;

    #[test]
    fn mismatch_reason_vocabulary_is_closed_and_pinned() {
        let src = include_str!("policy_trace.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        let mut found: BTreeSet<String> = BTreeSet::new();

        // Collect every literal reason passed to `TraceResult::Mismatch`,
        // `cannot_prove_or_mismatch`, or `Err("...")` inside `verify_revision_against_digest`.
        let lines: Vec<&str> = prod.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("TraceResult::Mismatch") {
                let window = lines[i..(i + 3).min(lines.len())].join(" ");
                if let Some(after) = window.split("TraceResult::Mismatch,").nth(1) {
                    let arg = after.trim();
                    if let Some(rest) = arg.strip_prefix('"')
                        && let Some(end) = rest.find('"')
                    {
                        found.insert(rest[..end].to_string());
                    }
                }
            }
            if trimmed.contains("cannot_prove_or_mismatch(") {
                let window = lines[i..(i + 6).min(lines.len())].join(" ");
                if let Some(after) = window.split("cannot_prove_or_mismatch(").nth(1) {
                    for part in after.split('"').skip(1).step_by(2) {
                        if part.chars().all(|c| c.is_ascii_lowercase() || c == '_') && !part.is_empty() {
                            found.insert(part.to_string());
                            break;
                        }
                    }
                }
            }
            if let Some(after) = trimmed.strip_prefix("return Err(\"")
                && let Some(end) = after.find('"')
            {
                found.insert(after[..end].to_string());
            }
        }

        let pinned: BTreeSet<String> =
            POLICY_TRACE_MISMATCH_REASONS.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(
            found, pinned,
            "policy_trace.rs mismatch reasons changed; update POLICY_TRACE_MISMATCH_REASONS and SPEC.md §15"
        );
    }
}
