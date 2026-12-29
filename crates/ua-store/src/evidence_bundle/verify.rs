//! Thin `ua-store` adapter over the single unified offline verifier in
//! `crates/ua-verify` (`docs/evidence-v4-design.md` §5, Slice S1).
//!
//! All offline verification logic (Core Checks 1–8b + Extended Checks 9, 10b,
//! 11, 12, `PolicyTimeline`, artifact trace, evidence rows, `hub_cross_check`,
//! `org_pinned_checkpoint`, and `git_commit_ssh` anchor verification) lives in
//! `crates/ua-verify`. This module injects [`StoreEgressPolicy`] (Check 10:
//! hub channel allow-list + secret/private backstop scanner) and adapts
//! `ua-store`'s public types (`BundleVerifyTrust`, `BundleVerdict`,
//! `HubCrossCheck`).
//!
//! Live SQLite comparisons (`verify_checkpoint_with` in `evidence.rs` and
//! `verify_anchors` in `ledger_anchor.rs`) remain strictly in `ua-store`.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use ua_core::UaResult;
use ua_verify::model::{Class, Event};
use ua_verify::{
    EgressPolicy, EgressRefusal, PinnedHub, PinnedMerkleHead, PinnedOrg, Trust, TrustKey, Verdict,
    VerifyOptions, load_verified_hub_cross_check as uv_load_hub_cross_check,
    verify_bundle_with_options as uv_verify_bundle_with_options,
};

use crate::evidence::{CheckpointClass, TrustAnchor};

use super::egress::{WithheldReport, find_forbidden_in_text, find_forbidden_in_value, ledger_row_stub_class};
use super::export_schema::{CLASS_FREE_TEXT_PAYLOAD, CLASS_UNLISTED_PAYLOAD};
use super::{BundleLedgerEvent, ProducerInfo};

/// Default maximum size of any single file read from a bundle (64 MiB).
pub const MAX_BUNDLE_FILE_BYTES: u64 = ua_verify::MAX_FILE_BYTES;
/// Default maximum cumulative bytes read across an entire bundle (256 MiB).
pub const MAX_BUNDLE_TOTAL_BYTES: u64 = ua_verify::MAX_TOTAL_BYTES;

pub use ua_verify::{
    AnchorDetail as AnchorReport, AttemptTraceReport, Claim as ClaimReport, ComputationsReport,
    LegacyPrefixReport, PolicyTraceReport, RedactedEventsReport, Status as ClaimStatus, TraceResult,
};

/// Pinned prior `hub` checkpoint head held out of band by the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedHubHead {
    pub seq: i64,
    pub hash: String,
}

/// Pinned prior `org` checkpoint head held out of band by the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedOrgHead {
    pub org_id: String,
    pub global_head_hash: String,
    pub org_row_count: i64,
    pub org_chain_hash: String,
}

/// Out-of-band hub chain rows used to cross-check an `org` bundle's
/// `global_from_hash` and `global_head_hash` (check 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubCrossCheck {
    pub events: Vec<BundleLedgerEvent>,
}

/// Out-of-band verifier trust inputs for [`verify_bundle_dir`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleVerifyTrust {
    /// One explicitly pinned key (`--anchor-key` + `--anchor-key-id`).
    pub anchor: Option<TrustAnchor>,
    /// Pinned keys from `--trust-file`, used when `anchor` is `None`.
    pub trust_keys: Vec<TrustAnchor>,
    /// Authoritative verifier-side list of revoked key ids.
    pub revoked_key_ids: Vec<String>,
    /// Optional out-of-band pinned `hub` checkpoint head.
    pub pinned_hub: Option<PinnedHubHead>,
    /// Optional out-of-band pinned `org` checkpoint head.
    pub pinned_org: Option<PinnedOrgHead>,
    /// Optional verified global hub events for cross-checking an `org` bundle.
    pub hub_cross_check: Option<HubCrossCheck>,
    /// Pinned git anchor keys (S6), OpenSSH `ssh-ed25519 AAAA...` lines
    /// (`--git-anchor-key`, or `git_anchor_keys` in `--trust-file`).
    pub git_anchor_keys: Vec<String>,
    /// Optional verifier-pinned prior RFC 6962 Merkle tree heads (`v4` bundles).
    pub pinned_merkle_heads: Vec<PinnedMerkleHead>,
}

impl BundleVerifyTrust {
    pub fn from_anchor(anchor: TrustAnchor) -> Self {
        Self { anchor: Some(anchor), ..Self::default() }
    }
}

/// Complete machine-readable verdict from [`verify_bundle_dir`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerdict {
    pub ok: bool,
    pub exit_code: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offending: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<CheckpointClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_digest: Option<String>,
    pub integrity: ClaimReport,
    pub authorship: ClaimReport,
    pub completeness: ClaimReport,
    pub separation_of_duties: ClaimReport,
    #[serde(default = "unchecked_claim")]
    pub approvals: ClaimReport,
    #[serde(default = "unchecked_claim")]
    pub artifacts: ClaimReport,
    #[serde(default = "unchecked_claim")]
    pub anchor: ClaimReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_detail: Option<AnchorReport>,
    #[serde(default = "unchecked_claim")]
    pub computations: ClaimReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computations_detail: Option<ComputationsReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_trace: Option<PolicyTraceReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_trace: Option<AttemptTraceReport>,
    pub unhashed_legacy_prefix: LegacyPrefixReport,
    #[serde(default)]
    pub redacted_events: RedactedEventsReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<WithheldReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<ProducerInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_checked: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn unchecked_claim() -> ClaimReport {
    ClaimReport { status: ClaimStatus::Unverified, basis: "not checked".into() }
}

/// Fail-closed hub channel allow-list and secret/private content backstop
/// policy (`export_schema.rs` + `egress.rs`) injected into `ua-verify`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StoreEgressPolicy;

impl EgressPolicy for StoreEgressPolicy {
    fn check_ledger_row(&self, class: Class, event: &Event) -> Result<(), EgressRefusal> {
        let cp_class = to_checkpoint_class(class);
        let envelope = [
            event.originator.as_deref(),
            event.episode_id.as_deref(),
            event.causal_parent_id.as_deref(),
            event.dedupe_key.as_deref(),
        ];
        let found = if event.redacted {
            find_forbidden_in_text(&event.ulid).map(|v| (v.class, v.detail))
        } else {
            ledger_row_stub_class(cp_class, &event.channel, &event.payload, &envelope)
                .or_else(|| find_forbidden_in_text(&event.ulid).map(|v| (v.class, v.detail)))
        };
        if let Some((vclass, detail)) = found {
            let reason = if vclass == CLASS_UNLISTED_PAYLOAD || vclass == CLASS_FREE_TEXT_PAYLOAD {
                "unlisted_payload_in_clear"
            } else {
                "forbidden_private_content"
            };
            return Err(EgressRefusal { reason, class: vclass, detail });
        }
        Ok(())
    }

    fn scan_json_value(&self, _file: &str, value: &Value) -> Result<(), EgressRefusal> {
        if let Some(v) = find_forbidden_in_value(value) {
            return Err(EgressRefusal {
                reason: "forbidden_private_content",
                class: v.class,
                detail: v.detail,
            });
        }
        Ok(())
    }

    fn scan_text(&self, _file: &str, text: &str) -> Result<(), EgressRefusal> {
        if let Some(v) = find_forbidden_in_text(text) {
            return Err(EgressRefusal {
                reason: "forbidden_private_content",
                class: v.class,
                detail: v.detail,
            });
        }
        Ok(())
    }
}

fn to_checkpoint_class(class: Class) -> CheckpointClass {
    match class {
        Class::Hub => CheckpointClass::Hub,
        Class::Org => CheckpointClass::Org,
    }
}

fn event_to_uv(ev: &BundleLedgerEvent) -> Event {
    Event {
        seq: ev.seq,
        org_seq: ev.org_seq,
        ulid: ev.ulid.clone(),
        channel: ev.channel.clone(),
        payload: ev.payload.clone(),
        originator: ev.originator.clone(),
        episode_id: ev.episode_id.clone(),
        causal_parent_id: ev.causal_parent_id.clone(),
        created_at: ev.created_at.clone(),
        dedupe_key: ev.dedupe_key.clone(),
        prev_hash: ev.prev_hash.clone(),
        entry_hash: ev.entry_hash.clone(),
        org_id: ev.org_id.clone(),
        hash_v: ev.hash_v,
        redacted: ev.redacted,
        redacted_class: ev.redacted_class.clone(),
    }
}

fn event_from_uv(ev: Event) -> BundleLedgerEvent {
    BundleLedgerEvent {
        seq: ev.seq,
        org_seq: ev.org_seq,
        ulid: ev.ulid,
        channel: ev.channel,
        payload: ev.payload,
        originator: ev.originator,
        episode_id: ev.episode_id,
        causal_parent_id: ev.causal_parent_id,
        created_at: ev.created_at,
        dedupe_key: ev.dedupe_key,
        prev_hash: ev.prev_hash,
        entry_hash: ev.entry_hash,
        org_id: ev.org_id,
        hash_v: ev.hash_v,
        redacted: ev.redacted,
        redacted_class: ev.redacted_class,
    }
}

fn trust_to_uv(trust: &BundleVerifyTrust) -> Trust {
    Trust {
        anchor: trust
            .anchor
            .as_ref()
            .map(|a| TrustKey { key_id: a.key_id.clone(), public_key: a.public_key.clone() }),
        keys: trust
            .trust_keys
            .iter()
            .map(|k| TrustKey { key_id: k.key_id.clone(), public_key: k.public_key.clone() })
            .collect(),
        revoked_key_ids: trust.revoked_key_ids.clone(),
        pinned_hub: trust.pinned_hub.as_ref().map(|p| PinnedHub { seq: p.seq, hash: p.hash.clone() }),
        pinned_org: trust.pinned_org.as_ref().map(|p| PinnedOrg {
            org_id: p.org_id.clone(),
            global_head_hash: p.global_head_hash.clone(),
            org_row_count: p.org_row_count,
            org_chain_hash: p.org_chain_hash.clone(),
        }),
        hub_cross_check: trust
            .hub_cross_check
            .as_ref()
            .map(|cc| ua_verify::HubCrossCheck { events: cc.events.iter().map(event_to_uv).collect() }),
        git_anchor_keys: trust.git_anchor_keys.clone(),
        pinned_merkle_heads: trust.pinned_merkle_heads.clone(),
    }
}

fn verdict_from_uv(v: Verdict) -> BundleVerdict {
    let detail = match v.reason.as_deref() {
        Some("unanchored") => {
            Some("no --anchor-key/--anchor-key-id or --trust-file supplied; cannot verify authorship".into())
        }
        Some("missing_pinned_checkpoint") => {
            if let Some(first_seq) =
                v.offending.as_ref().and_then(|o| o.get("first_seq")).and_then(Value::as_i64)
            {
                Some(format!(
                    "incremental hub bundle starts at seq {first_seq}; pass --prev-checkpoint for seq {}",
                    first_seq - 1
                ))
            } else {
                v.detail
            }
        }
        _ => v.detail,
    };
    BundleVerdict {
        ok: v.ok,
        exit_code: v.exit_code,
        reason: v.reason,
        detail,
        offending: v.offending,
        class: v.class.map(to_checkpoint_class),
        org_id: v.org_id,
        bundle_digest: v.bundle_digest,
        integrity: v.integrity,
        authorship: v.authorship,
        completeness: v.completeness,
        separation_of_duties: v.separation_of_duties,
        approvals: v.receipts,
        artifacts: v.artifacts.unwrap_or_else(unchecked_claim),
        anchor: v.anchor,
        anchor_detail: v.anchor_detail,
        computations: v.computations.unwrap_or_else(unchecked_claim),
        computations_detail: v.computations_detail,
        policy_trace: v.policy_trace,
        attempt_trace: v.attempt_trace,
        unhashed_legacy_prefix: v.unhashed_legacy_prefix_detail,
        redacted_events: v.redacted_events_detail,
        withheld: v.withheld.map(|w| WithheldReport { classes: w.classes, total: w.total }),
        producer: v.producer.map(|p| ProducerInfo {
            exported_at: p.exported_at,
            host: p.host,
            tool_version: p.tool_version,
        }),
        not_checked: v.not_checked,
        warnings: v.warnings,
    }
}

/// Verify a `hub` bundle against `trust` and load its `ledger/events.jsonl`
/// for use as [`HubCrossCheck`] when verifying an `org` bundle.
pub fn load_verified_hub_cross_check(
    hub_bundle_dir: &Path,
    trust: &BundleVerifyTrust,
) -> UaResult<Result<HubCrossCheck, BundleVerdict>> {
    let uv_trust = trust_to_uv(trust);
    let opts = VerifyOptions::extended(Some(&StoreEgressPolicy));
    match uv_load_hub_cross_check(hub_bundle_dir, &uv_trust, &opts) {
        Ok(cc) => Ok(Ok(HubCrossCheck { events: cc.events.into_iter().map(event_from_uv).collect() })),
        Err(v) => Ok(Err(verdict_from_uv(*v))),
    }
}

/// Verify an exported evidence bundle directory offline against `trust`.
///
/// Delegates all offline verification to `crates/ua-verify` under the
/// `Extended` profile with [`StoreEgressPolicy`] (Check 10). Never opens or
/// creates any hub database.
pub fn verify_bundle_dir(bundle_dir: &Path, trust: &BundleVerifyTrust) -> UaResult<BundleVerdict> {
    verify_bundle_dir_with_limits(bundle_dir, trust, MAX_BUNDLE_FILE_BYTES, MAX_BUNDLE_TOTAL_BYTES)
}

/// Like [`verify_bundle_dir`], with caller-specified per-file and total byte
/// limits.
pub fn verify_bundle_dir_with_limits(
    bundle_dir: &Path,
    trust: &BundleVerifyTrust,
    max_file_bytes: u64,
    max_total_bytes: u64,
) -> UaResult<BundleVerdict> {
    verify_bundle_dir_with_options(bundle_dir, trust, max_file_bytes, max_total_bytes, false)
}

/// Like [`verify_bundle_dir_with_limits`], with optional strict
/// `--require-proven-match` enforcement (`#3397`).
pub fn verify_bundle_dir_with_options(
    bundle_dir: &Path,
    trust: &BundleVerifyTrust,
    max_file_bytes: u64,
    max_total_bytes: u64,
    require_proven_match: bool,
) -> UaResult<BundleVerdict> {
    let uv_trust = trust_to_uv(trust);
    let opts = VerifyOptions::extended(Some(&StoreEgressPolicy))
        .with_limits(max_file_bytes, max_total_bytes)
        .with_require_proven_match(require_proven_match);
    let verdict = uv_verify_bundle_with_options(bundle_dir, &uv_trust, &opts);
    Ok(verdict_from_uv(verdict))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::evidence_bundle::export_schema::{CHANNEL_RULES, Disposition};
    use crate::evidence_bundle::{
        OWNER_LABEL_KEYS, OwnedEntity, OwnerFacts, RowOwner, has_ownership_arm, neutral_originator_family,
        row_owner,
    };

    struct ConstFacts(Option<bool>);

    impl OwnerFacts for ConstFacts {
        fn entity(&self, _: OwnedEntity, _: &str) -> Option<bool> {
            self.0
        }
    }

    impl ua_verify::extended::OwnerFacts for ConstFacts {
        fn entity(&self, _: ua_verify::extended::OwnedEntity, _: &str) -> Option<bool> {
            self.0
        }
    }

    fn owner_eq(a: RowOwner, b: ua_verify::extended::RowOwner) -> bool {
        matches!(
            (a, b),
            (RowOwner::Default, ua_verify::extended::RowOwner::Default)
                | (RowOwner::Foreign, ua_verify::extended::RowOwner::Foreign)
                | (RowOwner::Unknown, ua_verify::extended::RowOwner::Unknown)
        )
    }

    /// Pin that `ua-store` and `ua-verify` stay in exact step on ownership
    /// classification for every rule in `CHANNEL_RULES` (and unknown channels),
    /// so adding an ownership arm in one crate cannot silently drift from the
    /// other.
    #[test]
    fn store_and_verifier_ownership_rules_stay_in_step() {
        assert_eq!(ua_verify::extended::OWNER_LABEL_KEYS, OWNER_LABEL_KEYS);

        let mut channels: Vec<String> = CHANNEL_RULES.iter().map(|r| r.channel.to_string()).collect();
        for rule in CHANNEL_RULES.iter().filter(|r| r.prefix) {
            channels.push(format!("{}.sample", rule.channel));
        }
        channels.extend(
            ["agent.future.channel", "agent.memory.saved", "sdk.call", "agent.log.info"]
                .into_iter()
                .map(str::to_string),
        );

        let payloads = [
            json!({}),
            json!({ "org_id": "default" }),
            json!({ "org_id": "org-b" }),
            json!({ "org_id": null }),
            json!({ "class": "hub", "checkpoint_id": "cp-1" }),
            json!({ "class": "org", "checkpoint_id": "cp-1" }),
            json!({
                "approval_id": 7,
                "deliverable_id": 8,
                "task_id": 9,
                "token_id": 10,
                "new_token_id": 11,
                "token_ids": [10, 11],
                "credential_id": "cred-1",
                "session_ids": ["sess-1"],
                "checkpoint_id": "cp-1",
            }),
            json!({ "agent": "builder-1", "task_id": 9 }),
            json!({ "resolved_by": "reviewer-1", "approval_id": 7 }),
        ];
        let originators = [None, Some("system"), Some("builder-1")];
        let facts_cases = [ConstFacts(Some(true)), ConstFacts(Some(false)), ConstFacts(None)];

        for ch in &channels {
            assert_eq!(
                ua_verify::extended::has_ownership_arm(ch),
                has_ownership_arm(ch),
                "has_ownership_arm mismatch on {ch}"
            );
            assert_eq!(
                ua_verify::extended::neutral_originator_family(ch),
                neutral_originator_family(ch),
                "neutral_originator_family mismatch on {ch}"
            );
            for payload in &payloads {
                for originator in originators {
                    for facts in &facts_cases {
                        let store_owner = row_owner(ch, payload, originator, facts);
                        let uv_owner = ua_verify::extended::row_owner(ch, payload, originator, facts);
                        assert!(
                            owner_eq(store_owner, uv_owner),
                            "row_owner mismatch on {ch} payload={payload} originator={originator:?} facts={:?}: store={store_owner:?} uv={uv_owner:?}",
                            facts.0
                        );
                    }
                }
            }
        }

        // Also assert every Export rule has an ownership arm in `ua-verify`.
        for rule in CHANNEL_RULES {
            if let Disposition::Export(_) = rule.disposition {
                assert!(
                    ua_verify::extended::has_ownership_arm(rule.channel),
                    "ua-verify missing ownership arm for exported channel {}",
                    rule.channel
                );
            }
        }
    }

    fn sample_verdict(reason: &str, detail: &str, offending: Option<Value>) -> Verdict {
        let claim = ClaimReport { status: ClaimStatus::Unverified, basis: "test".into() };
        Verdict {
            ok: false,
            exit_code: 2,
            reason: Some(reason.into()),
            detail: Some(detail.into()),
            offending,
            conformance: "extended".into(),
            class: Some(Class::Hub),
            org_id: None,
            bundle_digest: None,
            integrity: claim.clone(),
            authorship: claim.clone(),
            completeness: claim.clone(),
            receipts: claim.clone(),
            separation_of_duties: claim.clone(),
            artifacts: None,
            anchor: claim,
            anchor_detail: None,
            computations: None,
            computations_detail: None,
            policy_trace: None,
            attempt_trace: None,
            unhashed_legacy_prefix: 0,
            redacted_events: 0,
            unhashed_legacy_prefix_detail: LegacyPrefixReport::default(),
            redacted_events_detail: RedactedEventsReport::default(),
            withheld: None,
            producer: None,
            not_checked: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn store_adapter_restores_cli_option_hints() {
        let unanchored = sample_verdict("unanchored", "no pinned key or trust file: integrity only", None);
        let bv = verdict_from_uv(unanchored);
        assert_eq!(
            bv.detail.as_deref(),
            Some("no --anchor-key/--anchor-key-id or --trust-file supplied; cannot verify authorship")
        );

        let missing_cp = sample_verdict(
            "missing_pinned_checkpoint",
            "pin the checkpoint at seq 4 to verify an incremental hub bundle",
            Some(json!({ "first_seq": 5 })),
        );
        let bv = verdict_from_uv(missing_cp);
        assert_eq!(
            bv.detail.as_deref(),
            Some("incremental hub bundle starts at seq 5; pass --prev-checkpoint for seq 4")
        );
    }
}
