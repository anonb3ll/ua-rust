//! Detached handoff proof, separate from the core bundle verdict.
//! See spec/evidence/HANDOFF.md. No output string comes from the input.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{parse_strict, sha256_hex, to_canonical_bytes};
use crate::dsse::BUNDLE_FORMAT_V5;
use crate::model::{BUNDLE_FORMAT_V2, BUNDLE_FORMAT_V3, BUNDLE_FORMAT_V4, Class};
use crate::verify::{CheckedBundle, checked_bundle};
use crate::{MAX_FILE_BYTES, MAX_TOTAL_BYTES, Status, Trust, verify_ed25519};

/// Maximum bytes in each detached input.
pub const MAX_BYTES: usize = 16 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Target {
    key_id: String,
    org_id: String,
    repository: String,
    task_id: i64,
    deliverable_id: i64,
    revision: i64,
    revision_id: i64,
    reviewed_head: String,
    merge_commit: String,
    binding_id: String,
    manifest_digest: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    format: String,
    target_sha256: String,
    sealed: bool,
    reviewed: bool,
    /// `ua.handoff.v2` only: `"git"` when the hub ran the merge, `"forge"`
    /// when it relied on GitHub's report of the merge. Omitted in v1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    merge_evidence: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    statement: Statement,
    signature: String,
}

/// The trust limit for a merge the hub performed itself (`ua.handoff.v1`, or
/// `ua.handoff.v2` with `merge_evidence: "git"`).
const TRUST_LIMIT: &str = "Only the hub attests to the sealed handoff. No outside signature or independent check of its private contents.";
/// The trust limit for a merge reported by the forge (`ua.handoff.v2`,
/// `merge_evidence: "forge"`): the hub did not observe the git merge.
const FORGE_TRUST_LIMIT: &str = "Only the hub attests to the sealed handoff. The hub relied on GitHub's report that the reviewed head merged as this merge commit; it did not observe the git merge.";

/// A successful signature authenticates a hub claim, never the hidden events.
#[derive(Debug, Serialize)]
pub struct HandoffVerdict {
    pub exit_code: u8,
    pub reason: &'static str,
    pub hub_attestation: Status,
    pub independently_verified: bool,
    pub artifact_index: Status,
    pub merge_record: Status,
    /// How the merge was observed: `"git"` (the hub merged it) or `"forge"`
    /// (the hub relied on the forge's report).
    pub merge_evidence: &'static str,
    pub trust_limit: &'static str,
}

impl HandoffVerdict {
    fn result(exit_code: u8, reason: &'static str) -> Self {
        Self {
            exit_code,
            reason,
            hub_attestation: Status::Unverified,
            independently_verified: false,
            artifact_index: Status::Unverified,
            merge_record: Status::Unverified,
            merge_evidence: "git",
            trust_limit: TRUST_LIMIT,
        }
    }
}

fn hex_id(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && s.bytes().any(|b| b != b'0')
}

impl Target {
    fn valid(&self) -> bool {
        let name = |s: &str| !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control);
        name(&self.key_id)
            && name(&self.org_id)
            && name(&self.repository)
            && self.task_id > 0
            && self.deliverable_id > 0
            && self.revision > 0
            && self.revision_id > 0
            && hex_id(&self.reviewed_head, 40)
            && hex_id(&self.merge_commit, 40)
            && hex_id(&self.manifest_digest, 64)
            && hex_id(&self.binding_id, 32)
    }
}

/// The target and trust must come from outside the receipt and bundle.
/// Missing supporting evidence never turns a hub assertion into a full trace.
pub fn verify_handoff(target: &[u8], receipt: &[u8], dir: Option<&Path>, trust: &Trust) -> HandoffVerdict {
    let result = HandoffVerdict::result;
    if target.len() > MAX_BYTES || receipt.len() > MAX_BYTES {
        return result(1, "input_too_large");
    }
    let Ok(expected) = parse_strict::<Target>(target) else { return result(2, "invalid_target") };
    if !expected.valid() {
        return result(2, "invalid_target");
    }
    if receipt.is_empty() {
        return result(2, "missing_receipt");
    }
    let Ok(r) = parse_strict::<Receipt>(receipt) else { return result(1, "invalid_receipt") };
    let s = &r.statement;
    let evidence: &'static str = match (s.format.as_str(), s.merge_evidence.as_deref()) {
        ("ua.handoff.v1", None) | ("ua.handoff.v2", Some("git")) => "git",
        ("ua.handoff.v2", Some("forge")) => "forge",
        ("ua.handoff.v1" | "ua.handoff.v2", _) => return result(1, "invalid_receipt"),
        _ => return result(2, "unsupported_receipt"),
    };
    let Ok(target_bytes) = to_canonical_bytes(&expected) else { return result(2, "invalid_target") };
    if s.target_sha256 != sha256_hex(&target_bytes) || !s.sealed || !s.reviewed {
        return result(1, "handoff_mismatch");
    }
    if trust.is_revoked(&expected.key_id) {
        return result(1, "revoked_key");
    }
    if trust.anchor.is_none() && trust.keys.iter().filter(|k| k.key_id.trim() == expected.key_id).count() > 1
    {
        return result(2, "ambiguous_key");
    }
    let Some(key) = trust.checkpoint_key(&expected.key_id) else { return result(2, "unknown_key") };
    let Ok(bytes) = to_canonical_bytes(s) else { return result(1, "invalid_receipt") };
    if !hex_id(&r.signature, 128)
        || verify_ed25519(&hex::encode(key), &sha256_hex(&bytes), &r.signature).is_err()
    {
        return result(1, "invalid_signature");
    }
    let mut v = result(2, "missing_bundle");
    v.hub_attestation = Status::Verified;
    v.merge_evidence = evidence;
    if evidence == "forge" {
        v.trust_limit = FORGE_TRUST_LIMIT;
    }
    let Some(dir) = dir else { return v };
    let (core, bundle) = checked_bundle(dir, trust, MAX_FILE_BYTES, MAX_TOTAL_BYTES);
    let Some(bundle) = bundle else {
        v.exit_code = core.exit_code;
        v.reason = if core.exit_code == 1 { "bundle_refused" } else { "bundle_unverified" };
        return v;
    };
    (v.exit_code, v.reason) = corroborate(&expected, &bundle, &mut v);
    v
}

/// The pinned organization's clear, hash-verified events on `channel`.
fn clear_events<'a>(
    t: &'a Target,
    bundle: &'a CheckedBundle,
    channel: &'a str,
) -> impl Iterator<Item = &'a crate::model::Event> {
    bundle
        .events
        .iter()
        .filter(move |e| e.hash_verified() && e.hash_v == 2 && e.org_id == t.org_id && e.channel == channel)
}

fn corroborate(t: &Target, bundle: &CheckedBundle, v: &mut HandoffVerdict) -> (u8, &'static str) {
    let m = &bundle.manifest;
    if m.class != Class::Org || m.org_id.as_ref() != Some(&t.org_id) || m.digest != t.manifest_digest {
        return (1, "bundle_mismatch");
    }
    if !matches!(m.format.as_str(), BUNDLE_FORMAT_V2 | BUNDLE_FORMAT_V3 | BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5)
    {
        return (2, "legacy_bundle");
    }
    let id = format!("deliverable:{}", t.deliverable_id);
    let mut matches = bundle
        .artifacts
        .iter()
        .filter(|a| a.revision_id == t.revision_id || (a.id == id && a.revision == t.revision));
    let Some(a) = matches.next() else { return (2, "missing_artifact") };
    if matches.next().is_some()
        || a.id != id
        || a.task_id != t.task_id
        || a.revision != t.revision
        || a.revision_id != t.revision_id
        // The v2 index uses its sha256 field for the revision identity.
        // A commit carries the full Git object name, never a file digest.
        || a.media_type != "application/vnd.ua.git-commit"
        || a.sha256 != t.reviewed_head
    {
        v.artifact_index = Status::Refused;
        return (1, "artifact_mismatch");
    }
    v.artifact_index = Status::Verified;
    // The index carries organization-local ordinals, event payloads the hub's
    // own ids. The revision's one hash-verified event names both the pinned
    // revision and the raw task, so it says which task the merge must name.
    let mut raw_task = None;
    for e in clear_events(t, bundle, "agent.deliverable.revised") {
        let Ok(p) = parse_strict::<Value>(e.payload.as_bytes()) else { return (1, "invalid_revision") };
        if p["revision_id"] != t.revision_id {
            continue;
        }
        let task = p["task_id"].as_i64();
        if p["identity"] != t.reviewed_head
            || p["rev_no"] != t.revision
            || task.is_none()
            || raw_task.is_some()
        {
            v.artifact_index = Status::Refused;
            return (1, "artifact_mismatch");
        }
        raw_task = task;
    }
    let task_id = raw_task.unwrap_or(t.task_id);
    // A locally observed merge is proved by `agent.git.merged`; a merge the
    // hub learned from the forge is proved only by `agent.github.pr_merged`.
    let (channel, commit_key) = if v.merge_evidence == "forge" {
        ("agent.github.pr_merged", "merge_commit")
    } else {
        ("agent.git.merged", "commit_hash")
    };
    let mut found = false;
    for e in clear_events(t, bundle, channel) {
        let Ok(p) = parse_strict::<Value>(e.payload.as_bytes()) else { return (1, "invalid_merge") };
        if p[commit_key] != t.merge_commit {
            continue;
        }
        if p["head"] != t.reviewed_head || p["task_id"] != task_id || found {
            v.merge_record = Status::Refused;
            return (1, "merge_mismatch");
        }
        found = true;
    }
    if !found {
        return (2, "missing_merge");
    }
    v.merge_record = Status::Verified;
    (0, "hub_attested")
}
