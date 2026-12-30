//! Offline `attempt_trace` verification (`#3397` S2,
//! `docs/artifact-policy-attempt-binding.md` §4 & §5).
//!
//! Produces the closed four-state [`TraceResult`]:
//! - `proven-match`: independently corroborated from hash-verified
//!   `agent.git.merged`, `agent.deliverable.revised`,
//!   `agent.dispatch.transition`, and any referenced
//!   `agent.github.policy_authorization.*` ledger rows in the same
//!   organization (`independently_verified: true`). Holds for both `hub` and
//!   `org` `v5` bundles when all corroborating events are present in clear and
//!   bundle authorship is verified.
//! - `hub-assertion`: authenticated hub claim where independent proof is
//!   unavailable (`operator_cited_attempt`, `forge_merge_assertion`,
//!   `outside_bundle_window`, `redacted_corroborating_event`,
//!   `bundle_authorship_unverified`). Always `independently_verified: false`.
//! - `mismatch`: authenticated records disagree, wrong attempt/fence/task/org,
//!   fenced-out attempt cited after a higher fence already ran, tampered
//!   `artifacts/index.json` `recorded_run_*` fields, or dropped corroborating
//!   ledger row inside a full-range unredacted bundle (always exits `1`).
//! - `missing-legacy`: historical release without recorded attempt metadata,
//!   unbound non-dispatch artifact, no released artifact, or any `v1`–`v4`
//!   time-inferred bundle (`inferred_pre_v5_bundle`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::parse_strict_json;
use crate::dsse::BUNDLE_FORMAT_V5;
use crate::model::{ArtifactEntry, Class, Event, Manifest};
use crate::policy_trace::TraceResult;

/// Closed list of mismatch reason codes [`evaluate_attempt_trace`] may emit.
pub const ATTEMPT_TRACE_MISMATCH_REASONS: &[&str] = &[
    "artifact_attempt_binding_mismatch",
    "artifact_attempt_contradiction",
    "artifact_mismatch",
    "attempt_fence_mismatch",
    "attempt_org_mismatch",
    "attempt_task_mismatch",
    "missing_dispatch_transition",
    "missing_revision_event",
    "run_attempt_mismatch",
];

const VALID_ORIGINS: &[&str] = &["run_credential", "live_run", "carried_from_revision", "operator_cited"];

/// Offline run-attempt provenance trace summary (`docs/artifact-policy-attempt-binding.md` §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptTraceReport {
    pub result: TraceResult,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fence: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_origin: Option<String>,
    pub independently_verified: bool,
}

impl AttemptTraceReport {
    fn new(
        result: TraceResult,
        reason: &'static str,
        run_id: Option<String>,
        attempt: Option<i64>,
        fence: Option<i64>,
        binding_origin: Option<String>,
    ) -> Self {
        Self {
            independently_verified: result == TraceResult::ProvenMatch,
            result,
            reason: reason.to_string(),
            run_id,
            attempt,
            fence,
            binding_origin,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AttemptTuple {
    run_id: String,
    attempt: i64,
    fence: i64,
    binding_origin: String,
}

enum ParsedTuple {
    Absent,
    Valid(AttemptTuple),
    Malformed,
}

fn event_payload(ev: &Event) -> Option<Value> {
    if !ev.hash_verified() {
        return None;
    }
    parse_strict_json(&ev.payload).ok()
}

fn str_field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty())
}

fn i64_field(v: &Value, k: &str) -> Option<i64> {
    v.get(k).and_then(Value::as_i64)
}

fn parse_tuple(v: &Value) -> ParsedTuple {
    let run_id = str_field(v, "run_id");
    let attempt = i64_field(v, "attempt");
    let fence = i64_field(v, "fence");
    let origin = str_field(v, "binding_origin");
    if run_id.is_none() && attempt.is_none() && fence.is_none() && origin.is_none() {
        return ParsedTuple::Absent;
    }
    let (Some(rid), Some(att), Some(f), Some(orig)) = (run_id, attempt, fence, origin) else {
        return ParsedTuple::Malformed;
    };
    if att < 1 || f < 1 || !VALID_ORIGINS.contains(&orig) {
        return ParsedTuple::Malformed;
    }
    ParsedTuple::Valid(AttemptTuple {
        run_id: rid.to_string(),
        attempt: att,
        fence: f,
        binding_origin: orig.to_string(),
    })
}

fn cannot_prove_or_mismatch(
    starts_at_genesis: bool,
    has_redacted: bool,
    mismatch_reason: &'static str,
    t: &AttemptTuple,
) -> AttemptTraceReport {
    if !starts_at_genesis {
        AttemptTraceReport::new(
            TraceResult::HubAssertion,
            "outside_bundle_window",
            Some(t.run_id.clone()),
            Some(t.attempt),
            Some(t.fence),
            Some(t.binding_origin.clone()),
        )
    } else if has_redacted {
        AttemptTraceReport::new(
            TraceResult::HubAssertion,
            "redacted_corroborating_event",
            Some(t.run_id.clone()),
            Some(t.attempt),
            Some(t.fence),
            Some(t.binding_origin.clone()),
        )
    } else {
        AttemptTraceReport::new(
            TraceResult::Mismatch,
            mismatch_reason,
            Some(t.run_id.clone()),
            Some(t.attempt),
            Some(t.fence),
            Some(t.binding_origin.clone()),
        )
    }
}

#[derive(Debug, Clone)]
struct DispatchTransition {
    idx: usize,
    org_id: String,
    run_id: String,
    task_id: i64,
    attempt: i64,
    fence: i64,
}

#[derive(Debug, Clone)]
struct RevisedEvent {
    idx: usize,
    org_id: String,
    task_id: i64,
    identity: String,
    tuple: Option<AttemptTuple>,
    malformed: bool,
}

#[derive(Debug, Clone)]
struct AuthzAttemptEvent {
    org_id: String,
    task_id: i64,
    head_sha: String,
    tuple: Option<AttemptTuple>,
    malformed: bool,
}

#[derive(Debug, Clone)]
struct MergeRecord {
    idx: usize,
    is_forge: bool,
    org_id: String,
    task_id: i64,
    head: String,
    policy_authorization_id: Option<i64>,
    tuple: Option<AttemptTuple>,
    malformed: bool,
}

/// Evaluate offline `attempt_trace` for `manifest` and its verified ledger and
/// artifact files.
///
/// For `v1`–`v4` bundles, returns the single pinned answer `missing-legacy`
/// (`reason: "inferred_pre_v5_bundle"`) because pre-`v5` `run_id`/`attempt`
/// fields are time-inferred at export time rather than recorded facts.
pub fn evaluate_attempt_trace(
    manifest: &Manifest,
    events: &[Event],
    artifacts: &[ArtifactEntry],
) -> AttemptTraceReport {
    if manifest.format != BUNDLE_FORMAT_V5 {
        return AttemptTraceReport::new(
            TraceResult::MissingLegacy,
            "inferred_pre_v5_bundle",
            None,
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
    let mut redacted_positions: Vec<usize> = Vec::new();
    let mut transitions: Vec<DispatchTransition> = Vec::new();
    struct RevisedAttempt {
        run_id: Option<String>,
        attempt: Option<i64>,
    }
    let mut revised_by_key: BTreeMap<(String, i64, String), Vec<RevisedEvent>> = BTreeMap::new();
    let mut revised_by_id: BTreeMap<i64, Vec<RevisedAttempt>> = BTreeMap::new();
    let mut authz_recorded: BTreeMap<(String, i64), AuthzAttemptEvent> = BTreeMap::new();
    let mut authz_consumed: BTreeMap<(String, i64), AuthzAttemptEvent> = BTreeMap::new();
    let mut merges: Vec<MergeRecord> = Vec::new();
    let mut merge_by_head: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (idx, ev) in events.iter().enumerate() {
        if ev.redacted {
            redacted_positions.push(idx);
            continue;
        }
        let Some(p) = event_payload(ev) else { continue };
        match ev.channel.as_str() {
            "agent.dispatch.transition" => {
                if let (Some(rid), Some(tid), Some(att), Some(fence)) = (
                    str_field(&p, "run_id"),
                    i64_field(&p, "task_id"),
                    i64_field(&p, "attempt"),
                    i64_field(&p, "fence"),
                ) {
                    transitions.push(DispatchTransition {
                        idx,
                        org_id: ev.org_id.clone(),
                        run_id: rid.to_string(),
                        task_id: tid,
                        attempt: att,
                        fence,
                    });
                }
            }
            "agent.deliverable.revised" => {
                if ev.hash_verified()
                    && let Some(rid) = i64_field(&p, "revision_id")
                {
                    let org_ok = match manifest.class {
                        Class::Hub => true,
                        Class::Org => manifest
                            .org_id
                            .as_deref()
                            .is_some_and(|o| ev.org_id == o || (o != "default" && ev.org_id == "default")),
                    };
                    if org_ok {
                        let run_id = str_field(&p, "run_id")
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let attempt = i64_field(&p, "attempt");
                        revised_by_id.entry(rid).or_default().push(RevisedAttempt { run_id, attempt });
                    }
                }
                if let (Some(tid), Some(identity)) = (i64_field(&p, "task_id"), str_field(&p, "identity")) {
                    let (tuple, malformed) = match parse_tuple(&p) {
                        ParsedTuple::Absent => (None, false),
                        ParsedTuple::Valid(t) => (Some(t), false),
                        ParsedTuple::Malformed => (None, true),
                    };
                    let key = (ev.org_id.clone(), tid, identity.to_ascii_lowercase());
                    revised_by_key.entry(key).or_default().push(RevisedEvent {
                        idx,
                        org_id: ev.org_id.clone(),
                        task_id: tid,
                        identity: identity.to_ascii_lowercase(),
                        tuple,
                        malformed,
                    });
                }
            }
            "agent.github.policy_authorization.recorded" => {
                if let (Some(aid), Some(tid), Some(head)) =
                    (i64_field(&p, "authorization_id"), i64_field(&p, "task_id"), str_field(&p, "head_sha"))
                {
                    let (tuple, malformed) = match parse_tuple(&p) {
                        ParsedTuple::Absent => (None, false),
                        ParsedTuple::Valid(t) => (Some(t), false),
                        ParsedTuple::Malformed => (None, true),
                    };
                    authz_recorded.insert(
                        (ev.org_id.clone(), aid),
                        AuthzAttemptEvent {
                            org_id: ev.org_id.clone(),
                            task_id: tid,
                            head_sha: head.to_ascii_lowercase(),
                            tuple,
                            malformed,
                        },
                    );
                }
            }
            "agent.github.policy_authorization.consumed" => {
                if let (Some(aid), Some(tid), Some(head)) =
                    (i64_field(&p, "authorization_id"), i64_field(&p, "task_id"), str_field(&p, "head_sha"))
                {
                    let (tuple, malformed) = match parse_tuple(&p) {
                        ParsedTuple::Absent => (None, false),
                        ParsedTuple::Valid(t) => (Some(t), false),
                        ParsedTuple::Malformed => (None, true),
                    };
                    authz_consumed.insert(
                        (ev.org_id.clone(), aid),
                        AuthzAttemptEvent {
                            org_id: ev.org_id.clone(),
                            task_id: tid,
                            head_sha: head.to_ascii_lowercase(),
                            tuple,
                            malformed,
                        },
                    );
                }
            }
            "agent.git.merged" => {
                if let (Some(tid), Some(head)) = (i64_field(&p, "task_id"), str_field(&p, "head")) {
                    let (tuple, malformed) = match parse_tuple(&p) {
                        ParsedTuple::Absent => (None, false),
                        ParsedTuple::Valid(t) => (Some(t), false),
                        ParsedTuple::Malformed => (None, true),
                    };
                    let head_lower = head.to_ascii_lowercase();
                    let m_idx = merges.len();
                    merges.push(MergeRecord {
                        idx,
                        is_forge: false,
                        org_id: ev.org_id.clone(),
                        task_id: tid,
                        head: head_lower.clone(),
                        policy_authorization_id: i64_field(&p, "policy_authorization_id"),
                        tuple,
                        malformed,
                    });
                    merge_by_head.entry(head_lower).or_default().push(m_idx);
                }
            }
            "agent.github.pr_merged" => {
                if let (Some(tid), Some(head)) = (i64_field(&p, "task_id"), str_field(&p, "head")) {
                    let (tuple, malformed) = match parse_tuple(&p) {
                        ParsedTuple::Absent => (None, false),
                        ParsedTuple::Valid(t) => (Some(t), false),
                        ParsedTuple::Malformed => (None, true),
                    };
                    let head_lower = head.to_ascii_lowercase();
                    let m_idx = merges.len();
                    merges.push(MergeRecord {
                        idx,
                        is_forge: true,
                        org_id: ev.org_id.clone(),
                        task_id: tid,
                        head: head_lower.clone(),
                        policy_authorization_id: None,
                        tuple,
                        malformed,
                    });
                    merge_by_head.entry(head_lower).or_default().push(m_idx);
                }
            }
            _ => {}
        }
    }

    let mut worst: Option<AttemptTraceReport> = None;
    let mut record_report = |rep: AttemptTraceReport| {
        let replace = match &worst {
            None => true,
            Some(prev) => rep.result.severity_rank() > prev.result.severity_rank(),
        };
        if replace {
            worst = Some(rep);
        }
    };

    // Cross-check every `artifacts/index.json` entry against its hash-verified
    // `agent.deliverable.revised` event (`#3475`) and (for v5 `recorded_run_*`
    // fields) against clear merge rows in the same bundle.
    for art in artifacts {
        if let Some(revs) = revised_by_id.get(&art.revision_id) {
            let art_run = art.run_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let mut contradicted = false;
            for rev in revs {
                let run_mismatch = matches!((art_run, rev.run_id.as_deref()), (Some(a), Some(e)) if a != e);
                let att_mismatch = matches!((art.attempt, rev.attempt), (Some(a), Some(e)) if a != e);
                if run_mismatch || att_mismatch {
                    contradicted = true;
                    break;
                }
            }
            if contradicted {
                record_report(AttemptTraceReport::new(
                    TraceResult::Mismatch,
                    "artifact_attempt_contradiction",
                    art.run_id.clone(),
                    art.attempt,
                    art.recorded_fence,
                    art.recorded_binding_origin.clone(),
                ));
            }
        }
        if !art.has_v5_recorded_attempt_fields() {
            continue;
        }
        let sha_lower = art.sha256.to_ascii_lowercase();
        let agrees =
            merge_by_head.get(&sha_lower).into_iter().flatten().filter_map(|&i| merges.get(i)).any(|m| {
                // In `hub` bundles `art.task_id` is the raw task id; in `org`
                // bundles `art.task_id` is the dense org ordinal, so accept
                // when any clear merge in this org with the exact commit SHA
                // agrees with the artifact's recorded attempt tuple.
                let task_matches = manifest.class == Class::Org || m.task_id == art.task_id;
                if !task_matches {
                    return false;
                }
                match &m.tuple {
                    Some(t) => {
                        art.recorded_run_id.as_deref() == Some(t.run_id.as_str())
                            && art.recorded_attempt == Some(t.attempt)
                            && art.recorded_fence == Some(t.fence)
                            && art.recorded_binding_origin.as_deref() == Some(t.binding_origin.as_str())
                    }
                    None => false,
                }
            });
        if !agrees {
            record_report(AttemptTraceReport::new(
                TraceResult::Mismatch,
                "artifact_attempt_binding_mismatch",
                art.recorded_run_id.clone(),
                art.recorded_attempt,
                art.recorded_fence,
                art.recorded_binding_origin.clone(),
            ));
        }
    }

    if merges.is_empty() {
        if let Some(w) = worst {
            return w;
        }
        // Check if any artifacts exist without a dispatch run binding (R6).
        let reason =
            if artifacts.is_empty() { "missing_attempt_binding" } else { "unbound_non_dispatch_artifact" };
        return AttemptTraceReport::new(TraceResult::MissingLegacy, reason, None, None, None, None);
    }

    // Pre-index transitions by `run_id` across all orgs to distinguish cross-org
    // splice (`attempt_org_mismatch`) from missing transitions.
    let mut orgs_by_run_id: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for tr in &transitions {
        orgs_by_run_id.entry(tr.run_id.as_str()).or_default().insert(tr.org_id.as_str());
    }

    for m in &merges {
        let has_redacted_before = redacted_positions.iter().any(|&p| p < m.idx);
        let rep = eval_merge(
            m,
            starts_at_genesis,
            has_redacted_before,
            &transitions,
            &orgs_by_run_id,
            &revised_by_key,
            &authz_recorded,
            &authz_consumed,
        );
        record_report(rep);
    }

    worst.unwrap_or_else(|| {
        AttemptTraceReport::new(TraceResult::MissingLegacy, "missing_attempt_binding", None, None, None, None)
    })
}

#[allow(clippy::too_many_arguments)]
fn eval_merge(
    m: &MergeRecord,
    starts_at_genesis: bool,
    has_redacted_before: bool,
    transitions: &[DispatchTransition],
    orgs_by_run_id: &BTreeMap<&str, BTreeSet<&str>>,
    revised_by_key: &BTreeMap<(String, i64, String), Vec<RevisedEvent>>,
    authz_recorded: &BTreeMap<(String, i64), AuthzAttemptEvent>,
    authz_consumed: &BTreeMap<(String, i64), AuthzAttemptEvent>,
) -> AttemptTraceReport {
    if m.malformed {
        return AttemptTraceReport::new(
            TraceResult::Mismatch,
            "run_attempt_mismatch",
            None,
            None,
            None,
            None,
        );
    }
    let rev_key = (m.org_id.clone(), m.task_id, m.head.clone());
    // Only deliverable revisions recorded strictly BEFORE this merge can
    // corroborate or contradict it; a later revision never invalidates an
    // earlier historical merge.
    let rev = revised_by_key.get(&rev_key).and_then(|list| list.iter().rev().find(|r| r.idx < m.idx));

    let Some(ref t) = m.tuple else {
        // Merge carries no attempt binding: if a deliverable revision recorded
        // before this merge for `(org, task, head)` DOES carry one, records
        // disagree -> mismatch.
        if let Some(r) = rev
            && (r.malformed || r.tuple.is_some())
        {
            return AttemptTraceReport::new(
                TraceResult::Mismatch,
                "run_attempt_mismatch",
                r.tuple.as_ref().map(|x| x.run_id.clone()),
                r.tuple.as_ref().map(|x| x.attempt),
                r.tuple.as_ref().map(|x| x.fence),
                r.tuple.as_ref().map(|x| x.binding_origin.clone()),
            );
        }
        return AttemptTraceReport::new(
            TraceResult::MissingLegacy,
            "missing_attempt_binding",
            None,
            None,
            None,
            None,
        );
    };

    let mut operator_cited = t.binding_origin == "operator_cited";
    let mut revision_uncorroborated = false;
    let mut soft_cap: Option<AttemptTraceReport> = None;

    // 1. Corroborate `agent.deliverable.revised` for `(org_id, task_id, head)`
    //    recorded strictly before the merge. `bound_rev_idx` is recorded only
    //    when that revision actually carries an attempt tuple; an unbound or
    //    absent revision provides no ordering anchor and caps at `hub-assertion`.
    let bound_rev_idx = match rev {
        Some(r) => {
            if r.malformed {
                return AttemptTraceReport::new(
                    TraceResult::Mismatch,
                    "run_attempt_mismatch",
                    Some(t.run_id.clone()),
                    Some(t.attempt),
                    Some(t.fence),
                    Some(t.binding_origin.clone()),
                );
            }
            if r.org_id != m.org_id || r.task_id != m.task_id || r.identity != m.head {
                return AttemptTraceReport::new(
                    TraceResult::Mismatch,
                    "artifact_mismatch",
                    Some(t.run_id.clone()),
                    Some(t.attempt),
                    Some(t.fence),
                    Some(t.binding_origin.clone()),
                );
            }
            match &r.tuple {
                Some(rt) => {
                    if rt.run_id != t.run_id || rt.attempt != t.attempt || rt.fence != t.fence {
                        return AttemptTraceReport::new(
                            TraceResult::Mismatch,
                            "run_attempt_mismatch",
                            Some(t.run_id.clone()),
                            Some(t.attempt),
                            Some(t.fence),
                            Some(t.binding_origin.clone()),
                        );
                    }
                    if rt.binding_origin == "operator_cited" {
                        operator_cited = true;
                    }
                    Some(r.idx)
                }
                None => {
                    // A merge claiming `carried_from_revision` contradicts an
                    // unbound revision; a direct `live_run` / `run_credential`
                    // or `operator_cited` binding is valid but cannot be
                    // independently corroborated from the revision, so it caps
                    // at `hub-assertion`.
                    if t.binding_origin == "carried_from_revision" {
                        return AttemptTraceReport::new(
                            TraceResult::Mismatch,
                            "run_attempt_mismatch",
                            Some(t.run_id.clone()),
                            Some(t.attempt),
                            Some(t.fence),
                            Some(t.binding_origin.clone()),
                        );
                    }
                    revision_uncorroborated = true;
                    None
                }
            }
        }
        None => {
            if t.binding_origin == "carried_from_revision" {
                let cap = cannot_prove_or_mismatch(
                    starts_at_genesis,
                    has_redacted_before,
                    "missing_revision_event",
                    t,
                );
                soft_cap = Some(cap);
            } else {
                // Direct `live_run`, `run_credential`, or `operator_cited`
                // citation on a merge with no prior deliverable revision:
                // continue checking dispatch transitions and authorizations
                // for contradictions, then cap at `hub-assertion`.
                revision_uncorroborated = true;
            }
            None
        }
    };

    // Whenever no bound pre-merge revision exists for this head (whether absent
    // or present without a tuple), still refuse cross-org splices and
    // cross-head contradictions where another head of the same task/org already
    // carries a pre-merge revision bound to the cited `(run_id, attempt, fence)`.
    if bound_rev_idx.is_none() {
        let wrong_org =
            orgs_by_run_id.get(t.run_id.as_str()).is_some_and(|orgs| orgs.iter().any(|o| *o != m.org_id))
                || revised_by_key.values().flatten().any(|r| {
                    r.idx < m.idx
                        && r.org_id != m.org_id
                        && r.tuple.as_ref().is_some_and(|rt| rt.run_id == t.run_id)
                });
        if wrong_org {
            return AttemptTraceReport::new(
                TraceResult::Mismatch,
                "attempt_org_mismatch",
                Some(t.run_id.clone()),
                Some(t.attempt),
                Some(t.fence),
                Some(t.binding_origin.clone()),
            );
        }
        let wrong_head = revised_by_key.values().flatten().any(|r| {
            r.idx < m.idx
                && r.org_id == m.org_id
                && r.task_id == m.task_id
                && r.identity != m.head
                && r.tuple
                    .as_ref()
                    .is_some_and(|rt| rt.run_id == t.run_id && rt.attempt == t.attempt && rt.fence == t.fence)
        });
        if wrong_head {
            return AttemptTraceReport::new(
                TraceResult::Mismatch,
                "artifact_mismatch",
                Some(t.run_id.clone()),
                Some(t.attempt),
                Some(t.fence),
                Some(t.binding_origin.clone()),
            );
        }
    }
    if let Some(ref cap) = soft_cap
        && cap.result == TraceResult::Mismatch
    {
        return cap.clone();
    }

    // 2. Corroborate `agent.dispatch.transition` in the SAME org.
    //    When a bound pre-merge revision exists, anchor ordering at that
    //    revision (`bound_rev_idx`) so a later transition cannot retroactively
    //    prove it and a higher fence before that revision is refused. When no
    //    bound revision exists (unbound or absent revision, already capped at
    //    `hub-assertion`), anchor at the merge position (`m.idx`) and skip the
    //    prior-higher-fence check while still refusing `conflicting_pair`,
    //    wrong task, and wrong organization everywhere.
    let bound_idx = bound_rev_idx.unwrap_or(m.idx);
    let same_org_run: Vec<&DispatchTransition> =
        transitions.iter().filter(|tr| tr.org_id == m.org_id && tr.run_id == t.run_id).collect();
    if same_org_run.is_empty() {
        // Distinguish cross-org run splice (`attempt_org_mismatch`) from missing row.
        if orgs_by_run_id
            .get(t.run_id.as_str())
            .is_some_and(|orgs| orgs.iter().any(|o| *o != m.org_id.as_str()))
        {
            return AttemptTraceReport::new(
                TraceResult::Mismatch,
                "attempt_org_mismatch",
                Some(t.run_id.clone()),
                Some(t.attempt),
                Some(t.fence),
                Some(t.binding_origin.clone()),
            );
        }
        let cap = cannot_prove_or_mismatch(
            starts_at_genesis,
            has_redacted_before,
            "missing_dispatch_transition",
            t,
        );
        if cap.result == TraceResult::Mismatch {
            return cap;
        }
        if soft_cap.is_none() {
            soft_cap = Some(cap);
        }
    } else {
        let same_task: Vec<&DispatchTransition> =
            same_org_run.iter().copied().filter(|tr| tr.task_id == m.task_id).collect();
        if same_task.is_empty() {
            return AttemptTraceReport::new(
                TraceResult::Mismatch,
                "attempt_task_mismatch",
                Some(t.run_id.clone()),
                Some(t.attempt),
                Some(t.fence),
                Some(t.binding_origin.clone()),
            );
        }

        // Positive contradictions (always `mismatch`, even in windowed or
        // redacted bundles):
        // (a) When a bound pre-merge revision exists, a strictly higher fence
        //     for the same run that already ran BEFORE that revision proves
        //     the cited attempt was fenced out prior to producing it.
        let fenced_before_bound = bound_rev_idx
            .is_some_and(|r_idx| same_task.iter().any(|tr| tr.fence > t.fence && tr.idx < r_idx));
        // (b) Visible transition pairs the same attempt with a different fence
        //     or the same fence with a different attempt.
        let conflicting_pair = same_task.iter().any(|tr| {
            (tr.attempt == t.attempt && tr.fence != t.fence)
                || (tr.fence == t.fence && tr.attempt != t.attempt)
        });
        if fenced_before_bound || conflicting_pair {
            return AttemptTraceReport::new(
                TraceResult::Mismatch,
                "attempt_fence_mismatch",
                Some(t.run_id.clone()),
                Some(t.attempt),
                Some(t.fence),
                Some(t.binding_origin.clone()),
            );
        }

        // A qualifying transition matching `(attempt, fence)` must appear
        // strictly BEFORE `bound_idx` (revision or merge). If absent, a full-
        // range unredacted bundle refuses with `attempt_fence_mismatch`, while
        // a windowed or redacted bundle with no positive contradiction caps at
        // `hub-assertion`.
        let has_matching_before =
            same_task.iter().any(|tr| tr.attempt == t.attempt && tr.fence == t.fence && tr.idx < bound_idx);
        if !has_matching_before {
            let cap =
                cannot_prove_or_mismatch(starts_at_genesis, has_redacted_before, "attempt_fence_mismatch", t);
            if cap.result == TraceResult::Mismatch {
                return cap;
            }
            if soft_cap.is_none() {
                soft_cap = Some(cap);
            }
        }
    }

    // 3. Corroborate referenced `policy_authorization` events if present.
    if let Some(auth_id) = m.policy_authorization_id {
        let a_key = (m.org_id.clone(), auth_id);
        for ae in [authz_recorded.get(&a_key), authz_consumed.get(&a_key)].into_iter().flatten() {
            if ae.malformed {
                return AttemptTraceReport::new(
                    TraceResult::Mismatch,
                    "run_attempt_mismatch",
                    Some(t.run_id.clone()),
                    Some(t.attempt),
                    Some(t.fence),
                    Some(t.binding_origin.clone()),
                );
            }
            if ae.org_id != m.org_id || ae.task_id != m.task_id || ae.head_sha != m.head {
                return AttemptTraceReport::new(
                    TraceResult::Mismatch,
                    "artifact_mismatch",
                    Some(t.run_id.clone()),
                    Some(t.attempt),
                    Some(t.fence),
                    Some(t.binding_origin.clone()),
                );
            }
            if let Some(ref at) = ae.tuple {
                if at.run_id != t.run_id || at.attempt != t.attempt || at.fence != t.fence {
                    return AttemptTraceReport::new(
                        TraceResult::Mismatch,
                        "run_attempt_mismatch",
                        Some(t.run_id.clone()),
                        Some(t.attempt),
                        Some(t.fence),
                        Some(t.binding_origin.clone()),
                    );
                }
                if at.binding_origin == "operator_cited" {
                    operator_cited = true;
                }
            }
        }
    }

    // 4. Cap non-independent merge / provenance classes at `hub-assertion`.
    if m.is_forge {
        return AttemptTraceReport::new(
            TraceResult::HubAssertion,
            "forge_merge_assertion",
            Some(t.run_id.clone()),
            Some(t.attempt),
            Some(t.fence),
            Some(t.binding_origin.clone()),
        );
    }
    if operator_cited {
        return AttemptTraceReport::new(
            TraceResult::HubAssertion,
            "operator_cited_attempt",
            Some(t.run_id.clone()),
            Some(t.attempt),
            Some(t.fence),
            Some("operator_cited".to_string()),
        );
    }
    if revision_uncorroborated {
        return AttemptTraceReport::new(
            TraceResult::HubAssertion,
            "uncorroborated_revision_attempt",
            Some(t.run_id.clone()),
            Some(t.attempt),
            Some(t.fence),
            Some(t.binding_origin.clone()),
        );
    }
    if let Some(cap) = soft_cap {
        return cap;
    }

    AttemptTraceReport::new(
        TraceResult::ProvenMatch,
        "verified",
        Some(t.run_id.clone()),
        Some(t.attempt),
        Some(t.fence),
        Some(t.binding_origin.clone()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempt_trace_mismatch_reason_list_is_pinned() {
        let mut expected = vec![
            "artifact_attempt_binding_mismatch",
            "artifact_attempt_contradiction",
            "artifact_mismatch",
            "attempt_fence_mismatch",
            "attempt_org_mismatch",
            "attempt_task_mismatch",
            "missing_dispatch_transition",
            "missing_revision_event",
            "run_attempt_mismatch",
        ];
        expected.sort();
        let mut actual: Vec<&str> = ATTEMPT_TRACE_MISMATCH_REASONS.to_vec();
        actual.sort();
        assert_eq!(actual, expected);
    }
}
