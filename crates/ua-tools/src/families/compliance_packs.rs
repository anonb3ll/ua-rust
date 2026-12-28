//! Offline compliance evidence mapping packs and bundle report generator
//! (`#2998`).
//!
//! Each pack is a strict YAML document (`packs/compliance/*.yaml`) mapping
//! control areas (SOC 2 CC6/CC7/CC8, EU AI Act Article 12, ISO/IEC 42001 AIMS
//! domains) to clear-exported hub ledger channels (`export_schema::rule_for`),
//! bundle artifacts, offline verifier claims (`BundleVerdict`), and explicit
//! known gaps.
//!
//! Governed runtime invocation is exposed through the read-only operator tool
//! `compliance_pack_report` registered in [`crate::families::evidence`].
//!
//! All reports carry a non-legal-advice disclaimer and use honest coverage
//! classifications (`evidenced`, `evidenced_partial`, `no_matching_events`,
//! `bundle_refused`) — never claiming legal or regulatory compliance.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use ua_core::{UaError, UaResult};
use ua_store::evidence::{TrustAnchor, TrustFile};
use ua_store::evidence_bundle::export_schema::{Disposition, rule_for};
use ua_store::evidence_bundle::verify::{
    BundleVerdict, BundleVerifyTrust, ClaimStatus, MAX_BUNDLE_FILE_BYTES, verify_bundle_dir,
};
use ua_store::evidence_bundle::{
    BundleLedgerEvent, BundleManifest, parse_ssh_ed25519_public_key, sha256_hex,
};

const SOC2_YAML: &str = include_str!("../../../../packs/compliance/soc2-cc6-cc7-cc8.yaml");
const EU_AI_ACT_YAML: &str = include_str!("../../../../packs/compliance/eu-ai-act-art12.yaml");
const ISO_42001_YAML: &str = include_str!("../../../../packs/compliance/iso-42001.yaml");

/// Maximum pack YAML size accepted from disk (256 KiB).
pub const MAX_PACK_BYTES: usize = 256 * 1024;

/// Maximum trust JSON file size accepted from disk (256 KiB).
pub const MAX_TRUST_FILE_BYTES: usize = 256 * 1024;

/// Maximum sample event citations retained per control row in reports.
pub const MAX_SAMPLE_CITATIONS: usize = 10;

/// Built-in pack identifiers.
pub const BUILTIN_PACK_IDS: &[&str] = &["soc2-cc6-cc7-cc8", "eu-ai-act-art12", "iso-42001"];

const VALID_CLAIMS: &[&str] = &[
    "integrity",
    "authorship",
    "completeness",
    "separation_of_duties",
    "approvals",
    "artifacts",
    "anchor",
    "computations",
];

static BUILTIN_PACKS_CACHE: OnceLock<Vec<CompliancePack>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompliancePack {
    pub schema_version: u32,
    pub id: String,
    pub title: String,
    pub framework: PackFramework,
    pub disclaimer: String,
    pub controls: Vec<ControlMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackFramework {
    pub name: String,
    pub version: String,
    pub reference_date: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ControlMapping {
    pub id: String,
    pub title: String,
    pub description: String,
    pub status_note: String,
    pub evidence_events: Vec<EventEvidenceSpec>,
    pub bundle_artifacts: Vec<String>,
    pub verdict_claims: Vec<String>,
    pub query_hint: String,
    pub known_gaps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EventEvidenceSpec {
    pub channel: String,
    pub fields: Vec<String>,
    pub role: String,
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlCoverage {
    /// Bundle verified, >= 1 matching clear event found, every `required: true`
    /// channel on the control matched at least once, zero redacted events, and
    /// all linked verifier claims are `verified` or `not-applicable`.
    Evidenced,
    /// Bundle verified with >= 1 matching clear event, but at least one
    /// `required: true` channel had zero matches, redacted events exist, or a
    /// linked verifier claim is `partial` / `hub-asserted` / `unverified`.
    EvidencedPartial,
    /// Bundle verified, but zero clear events in the bundle window matched
    /// this control's cited channels.
    NoMatchingEvents,
    /// Underlying evidence bundle failed offline cryptographic verification
    /// (or its hashed files changed between verification and read).
    BundleRefused,
}

impl ControlCoverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Evidenced => "evidenced",
            Self::EvidencedPartial => "evidenced_partial",
            Self::NoMatchingEvents => "no_matching_events",
            Self::BundleRefused => "bundle_refused",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventCitation {
    pub seq: Option<i64>,
    pub org_seq: Option<i64>,
    pub ulid: String,
    pub channel: String,
    pub created_at: String,
    pub present_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimSummary {
    pub claim: String,
    pub status: ClaimStatus,
    pub basis: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlReportRow {
    pub control_id: String,
    pub title: String,
    pub status_note: String,
    pub coverage: ControlCoverage,
    pub cited_channels: Vec<String>,
    pub missing_required_channels: Vec<String>,
    pub matched_events_total: usize,
    pub matched_by_channel: BTreeMap<String, usize>,
    pub sample_citations: Vec<EventCitation>,
    pub present_artifacts: Vec<String>,
    pub missing_artifacts: Vec<String>,
    pub linked_claims: Vec<ClaimSummary>,
    pub query_hint: String,
    pub known_gaps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceReport {
    pub pack_id: String,
    pub pack_title: String,
    pub framework: PackFramework,
    pub disclaimer: String,
    pub bundle_verified: bool,
    pub bundle_digest: Option<String>,
    pub bundle_format: Option<String>,
    pub bundle_window_start: Option<String>,
    pub bundle_window_end: Option<String>,
    pub redacted_event_count: u64,
    pub verdict: BundleVerdict,
    pub controls: Vec<ControlReportRow>,
}

fn cached_builtin_packs() -> UaResult<&'static [CompliancePack]> {
    if let Some(packs) = BUILTIN_PACKS_CACHE.get() {
        return Ok(packs.as_slice());
    }
    let parsed = vec![
        parse_and_validate_pack(SOC2_YAML)?,
        parse_and_validate_pack(EU_AI_ACT_YAML)?,
        parse_and_validate_pack(ISO_42001_YAML)?,
    ];
    Ok(BUILTIN_PACKS_CACHE.get_or_init(|| parsed).as_slice())
}

/// Load a built-in compliance mapping pack by id (or short alias).
///
/// Built-in packs are parsed and validated once per process and cached in a
/// `OnceLock`.
pub fn builtin_pack(id: &str) -> UaResult<CompliancePack> {
    let idx = match id {
        "soc2" | "soc2-cc6-cc7-cc8" => 0,
        "eu-ai-act" | "eu-ai-act-art12" => 1,
        "iso-42001" | "iso42001" => 2,
        other => {
            return Err(UaError::invalid(format!(
                "unknown built-in compliance pack {other:?}; choose one of {}",
                BUILTIN_PACK_IDS.join(", ")
            )));
        }
    };
    Ok(cached_builtin_packs()?[idx].clone())
}

/// Load all built-in compliance mapping packs in deterministic order.
pub fn builtin_packs() -> UaResult<Vec<CompliancePack>> {
    Ok(cached_builtin_packs()?.to_vec())
}

/// Refuse `path` when its own directory entry is a symlink.
pub fn reject_if_symlink(
    path: &Path,
    reason_code: &'static str,
    kind_label: &str,
) -> UaResult<std::fs::Metadata> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| UaError::invalid(format!("cannot inspect {kind_label} {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(UaError::denied(reason_code, format!("refusing to read {kind_label} through a symlink")));
    }
    Ok(meta)
}

/// Load and validate a compliance mapping pack from a YAML file on disk.
pub fn load_pack_file(path: &Path) -> UaResult<CompliancePack> {
    let meta = reject_if_symlink(path, "pack_symlink", "compliance pack")?;
    if !meta.file_type().is_file() {
        return Err(UaError::invalid(format!("compliance pack {} is not a regular file", path.display())));
    }
    if meta.len() as usize > MAX_PACK_BYTES {
        return Err(UaError::invalid(format!(
            "compliance pack exceeds {MAX_PACK_BYTES} byte limit ({} bytes)",
            meta.len()
        )));
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| UaError::invalid(format!("cannot read compliance pack {}: {e}", path.display())))?;
    parse_and_validate_pack(&raw)
}

/// Load a verifier [`TrustFile`] from disk (symlinks refused, 256 KiB cap) and
/// build a [`BundleVerifyTrust`] for [`evaluate_bundle`].
pub fn load_trust_file(path: &Path) -> UaResult<BundleVerifyTrust> {
    let meta = reject_if_symlink(path, "trust_file_symlink", "trust file")?;
    if !meta.file_type().is_file() {
        return Err(UaError::invalid(format!("trust file {} is not a regular file", path.display())));
    }
    if meta.len() as usize > MAX_TRUST_FILE_BYTES {
        return Err(UaError::invalid(format!(
            "trust file exceeds {MAX_TRUST_FILE_BYTES} byte limit ({} bytes)",
            meta.len()
        )));
    }
    let bytes = std::fs::read(path)
        .map_err(|e| UaError::invalid(format!("cannot read trust file {}: {e}", path.display())))?;
    let parsed: TrustFile = serde_json::from_slice(&bytes).map_err(|e| {
        UaError::invalid(format!("invalid trust file JSON (line {}, column {})", e.line(), e.column()))
    })?;

    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut trust_keys = Vec::with_capacity(parsed.keys.len());
    for k in parsed.keys {
        let id = k.key_id.trim().to_string();
        if id.is_empty() {
            return Err(UaError::invalid(format!(
                "trust file {} contains a key with empty key_id",
                path.display()
            )));
        }
        let pk = k.public_key.trim().to_ascii_lowercase();
        if pk.len() != 64 || !pk.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(UaError::invalid(format!(
                "trust file key {id:?} must be a 64-character hex Ed25519 public key"
            )));
        }
        if let Some(prev_pk) = seen.insert(id.clone(), pk.clone())
            && prev_pk != pk
        {
            return Err(UaError::invalid(format!(
                "trust file {} defines conflicting public keys for key_id {id:?}",
                path.display()
            )));
        }
        trust_keys.push(TrustAnchor { key_id: id, public_key: pk });
    }

    let revoked_key_ids: Vec<String> =
        parsed.revoked_key_ids.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();

    let mut git_anchor_keys = Vec::with_capacity(parsed.git_anchor_keys.len());
    for k in parsed.git_anchor_keys {
        let trimmed = k.trim().to_string();
        parse_ssh_ed25519_public_key(&trimmed)
            .map_err(|e| UaError::invalid(format!("invalid git anchor key in trust file: {e}")))?;
        git_anchor_keys.push(trimmed);
    }

    let mut merkle_pins: BTreeMap<u64, String> = BTreeMap::new();
    for h in parsed.pinned_merkle_heads {
        match merkle_pins.get(&h.tree_size) {
            Some(existing) if existing != &h.root_hash => {
                return Err(UaError::invalid(format!(
                    "trust file {} defines conflicting pinned_merkle_heads at tree_size {}",
                    path.display(),
                    h.tree_size
                )));
            }
            Some(_) => {}
            None => {
                merkle_pins.insert(h.tree_size, h.root_hash);
            }
        }
    }
    let pinned_merkle = merkle_pins
        .into_iter()
        .next_back()
        .map(|(tree_size, root_hash)| ua_store::evidence::PinnedMerkleHead { tree_size, root_hash });

    Ok(BundleVerifyTrust {
        trust_keys,
        revoked_key_ids,
        git_anchor_keys,
        pinned_merkle,
        ..BundleVerifyTrust::default()
    })
}

/// Parse a YAML compliance pack and validate every cited channel, field, and
/// verifier claim against `ua_store::evidence_bundle::export_schema::rule_for`.
///
/// YAML snippet rendering is disabled and parse errors are mapped to
/// line/column coordinates only so arbitrary file contents can never leak
/// through parse error messages.
pub fn parse_and_validate_pack(raw: &str) -> UaResult<CompliancePack> {
    let mut opts = serde_saphyr::Options::default();
    opts.with_snippet = false;
    let pack: CompliancePack = serde_saphyr::from_str_with_options(raw, opts).map_err(|e| {
        if let Some(loc) = e.location() {
            UaError::invalid(format!(
                "invalid compliance pack YAML (line {}, column {})",
                loc.line(),
                loc.column()
            ))
        } else {
            UaError::invalid("invalid compliance pack YAML")
        }
    })?;
    validate_pack(&pack)?;
    Ok(pack)
}

/// Validate that a parsed pack is structurally sound and every cited
/// `(channel, field)` is declared in a `Disposition::Export` allow-list rule.
pub fn validate_pack(pack: &CompliancePack) -> UaResult<()> {
    if pack.schema_version != 1 {
        return Err(UaError::invalid(format!(
            "unsupported compliance pack schema_version {} (expected 1)",
            pack.schema_version
        )));
    }
    if pack.id.trim().is_empty() || pack.title.trim().is_empty() || pack.disclaimer.trim().is_empty() {
        return Err(UaError::invalid("compliance pack must set non-empty id, title, and disclaimer"));
    }
    if pack.controls.is_empty() {
        return Err(UaError::invalid(format!(
            "compliance pack {:?} must define at least one control",
            pack.id
        )));
    }
    let mut seen_controls = BTreeSet::new();
    for ctrl in &pack.controls {
        if ctrl.id.trim().is_empty() || !seen_controls.insert(ctrl.id.as_str()) {
            return Err(UaError::invalid(format!(
                "compliance pack {:?} has empty or duplicate control id {:?}",
                pack.id, ctrl.id
            )));
        }
        if ctrl.evidence_events.is_empty() {
            return Err(UaError::invalid(format!(
                "control {:?} in pack {:?} must cite at least one exported ledger channel",
                ctrl.id, pack.id
            )));
        }
        if !ctrl.evidence_events.iter().any(|ev| ev.required) {
            return Err(UaError::invalid(format!(
                "control {:?} in pack {:?} must mark at least one evidence_events channel as required: true",
                ctrl.id, pack.id
            )));
        }
        for ev in &ctrl.evidence_events {
            let Some(rule) = rule_for(&ev.channel) else {
                return Err(UaError::invalid(format!(
                    "control {:?} cites unknown ledger channel {:?} (not in export_schema)",
                    ctrl.id, ev.channel
                )));
            };
            let Disposition::Export(allowed_fields) = rule.disposition else {
                return Err(UaError::invalid(format!(
                    "control {:?} cites stubbed ledger channel {:?} (cannot be exported in clear)",
                    ctrl.id, ev.channel
                )));
            };
            for field in &ev.fields {
                if !allowed_fields.iter().any(|(name, _)| name == field) {
                    return Err(UaError::invalid(format!(
                        "control {:?} cites undeclared field {:?} on channel {:?}",
                        ctrl.id, field, ev.channel
                    )));
                }
            }
        }
        for claim in &ctrl.verdict_claims {
            if !VALID_CLAIMS.contains(&claim.as_str()) {
                return Err(UaError::invalid(format!(
                    "control {:?} references unknown verifier claim {:?}",
                    ctrl.id, claim
                )));
            }
        }
    }
    Ok(())
}

/// Evaluate a compliance mapping pack offline against an exported evidence
/// bundle directory. Always verifies the bundle first via `verify_bundle_dir`,
/// then binds subsequent reads of `manifest.json` and `ledger/events.jsonl` to
/// the verified bundle digest so post-verify mutations are refused.
pub fn evaluate_bundle(
    pack: &CompliancePack,
    bundle_dir: &Path,
    trust: &BundleVerifyTrust,
) -> UaResult<ComplianceReport> {
    evaluate_bundle_for_org(pack, bundle_dir, trust, None)
}

/// Evaluate a compliance mapping pack offline against an exported evidence
/// bundle directory, optionally requiring the bundle to belong to
/// `expected_org_id`.
///
/// When `expected_org_id` is `Some(expected)`:
/// - An org-class bundle (`manifest.org_id == Some(actual)`) is refused with
///   `org_mismatch` unless `actual == expected`.
/// - A hub-class bundle (`manifest.org_id == None`) is permitted only when
///   `expected == ua_core::DEFAULT_ORG` and refused with `org_mismatch` for
///   other organizations.
pub fn evaluate_bundle_for_org(
    pack: &CompliancePack,
    bundle_dir: &Path,
    trust: &BundleVerifyTrust,
    expected_org_id: Option<&str>,
) -> UaResult<ComplianceReport> {
    validate_pack(pack)?;
    let mut verdict = verify_bundle_dir(bundle_dir, trust)?;

    let (manifest, events) = if verdict.ok {
        match read_verified_manifest_and_events(bundle_dir, verdict.bundle_digest.as_deref()) {
            Ok((m, evs)) => (Some(m), evs),
            Err(reason) => {
                verdict.ok = false;
                verdict.exit_code = 1;
                verdict.reason = Some("bundle_modified_after_verify".to_string());
                verdict.detail = Some(reason);
                (None, Vec::new())
            }
        }
    } else {
        (read_manifest_best_effort(bundle_dir), Vec::new())
    };

    if let Some(expected_org) = expected_org_id {
        let bundle_org = manifest.as_ref().and_then(|m| m.org_id.as_deref()).or(verdict.org_id.as_deref());
        match bundle_org {
            Some(actual_org) if actual_org != expected_org => {
                return Err(UaError::denied(
                    "org_mismatch",
                    format!("bundle belongs to organization {actual_org:?}, expected {expected_org:?}"),
                ));
            }
            None if expected_org != ua_core::DEFAULT_ORG => {
                return Err(UaError::denied(
                    "org_mismatch",
                    format!(
                        "hub-class bundle has no org_id and cannot be evaluated for organization {expected_org:?}"
                    ),
                ));
            }
            _ => {}
        }
    }
    let mut controls = Vec::with_capacity(pack.controls.len());

    for ctrl in &pack.controls {
        let cited_channels: Vec<String> = ctrl.evidence_events.iter().map(|e| e.channel.clone()).collect();
        let field_map: BTreeMap<&str, &[String]> =
            ctrl.evidence_events.iter().map(|e| (e.channel.as_str(), e.fields.as_slice())).collect();

        let mut matched_by_channel: BTreeMap<String, usize> =
            cited_channels.iter().map(|ch| (ch.clone(), 0usize)).collect();
        let mut matched_events_total = 0usize;
        let mut sample_citations = Vec::new();

        if verdict.ok {
            for ev in &events {
                if ev.redacted {
                    continue;
                }
                let Some(wanted_fields) = field_map.get(ev.channel.as_str()) else {
                    continue;
                };
                matched_events_total += 1;
                *matched_by_channel.entry(ev.channel.clone()).or_insert(0) += 1;
                if sample_citations.len() < MAX_SAMPLE_CITATIONS {
                    let present_fields = serde_json::from_str::<serde_json::Value>(&ev.payload)
                        .ok()
                        .and_then(|v| {
                            let obj = v.as_object()?;
                            Some(
                                wanted_fields
                                    .iter()
                                    .filter(|f| obj.get(f.as_str()).is_some_and(|val| !val.is_null()))
                                    .cloned()
                                    .collect::<Vec<_>>(),
                            )
                        })
                        .unwrap_or_default();
                    sample_citations.push(EventCitation {
                        seq: ev.seq,
                        org_seq: ev.org_seq,
                        ulid: ev.ulid.clone(),
                        channel: ev.channel.clone(),
                        created_at: ev.created_at.clone(),
                        present_fields,
                    });
                }
            }
        }

        let mut seen_missing = BTreeSet::new();
        let missing_required_channels: Vec<String> = ctrl
            .evidence_events
            .iter()
            .filter(|e| e.required && matched_by_channel.get(&e.channel).copied().unwrap_or(0) == 0)
            .filter(|e| seen_missing.insert(e.channel.as_str()))
            .map(|e| e.channel.clone())
            .collect();

        let (present_artifacts, missing_artifacts) =
            check_bundle_artifacts(bundle_dir, &ctrl.bundle_artifacts);
        let linked_claims: Vec<ClaimSummary> =
            ctrl.verdict_claims.iter().filter_map(|c| claim_from_verdict(&verdict, c)).collect();

        let coverage = if !verdict.ok {
            ControlCoverage::BundleRefused
        } else if matched_events_total == 0 {
            ControlCoverage::NoMatchingEvents
        } else {
            let claims_clean = linked_claims
                .iter()
                .all(|c| matches!(c.status, ClaimStatus::Verified | ClaimStatus::NotApplicable));
            if claims_clean && verdict.redacted_events.count == 0 && missing_required_channels.is_empty() {
                ControlCoverage::Evidenced
            } else {
                ControlCoverage::EvidencedPartial
            }
        };

        controls.push(ControlReportRow {
            control_id: ctrl.id.clone(),
            title: ctrl.title.clone(),
            status_note: ctrl.status_note.clone(),
            coverage,
            cited_channels,
            missing_required_channels,
            matched_events_total,
            matched_by_channel,
            sample_citations,
            present_artifacts,
            missing_artifacts,
            linked_claims,
            query_hint: ctrl.query_hint.clone(),
            known_gaps: ctrl.known_gaps.clone(),
        });
    }

    Ok(ComplianceReport {
        pack_id: pack.id.clone(),
        pack_title: pack.title.clone(),
        framework: pack.framework.clone(),
        disclaimer: pack.disclaimer.clone(),
        bundle_verified: verdict.ok,
        bundle_digest: verdict.bundle_digest.clone(),
        bundle_format: manifest.as_ref().map(|m| m.format.clone()),
        bundle_window_start: manifest.as_ref().map(|m| m.window.start.clone()),
        bundle_window_end: manifest.as_ref().map(|m| m.window.end.clone()),
        redacted_event_count: verdict.redacted_events.count,
        verdict,
        controls,
    })
}

/// Render a compliance mapping report as readable Markdown with the mandatory
/// non-legal-advice notice, verifier status, control rows, and known gaps.
pub fn render_markdown(report: &ComplianceReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {}\n", report.pack_title);
    let _ = writeln!(out, "> **Disclaimer (mapping only, not legal advice):** {}\n", report.disclaimer);
    let _ = writeln!(out, "- **Pack ID:** `{}`", report.pack_id);
    let _ = writeln!(out, "- **Framework:** {} ({})", report.framework.name, report.framework.version);
    let _ = writeln!(out, "- **Bundle Verified:** `{}`", report.bundle_verified);
    if let Some(d) = &report.bundle_digest {
        let _ = writeln!(out, "- **Bundle Digest:** `{d}`");
    }
    if let Some(fmt) = &report.bundle_format {
        let _ = writeln!(out, "- **Bundle Format:** `{fmt}`");
    }
    let _ = writeln!(out, "- **Redacted Events:** `{}`\n", report.redacted_event_count);

    let _ = writeln!(out, "## Control Mappings\n");
    let _ = writeln!(out, "| Control | Coverage | Matched Events | Cited Channels |");
    let _ = writeln!(out, "|---|---|---|---|");
    for row in &report.controls {
        let channels = row.cited_channels.iter().map(|c| format!("`{c}`")).collect::<Vec<_>>().join(", ");
        let _ = writeln!(
            out,
            "| `{}` — {} | `{}` | {} | {} |",
            row.control_id,
            row.title,
            row.coverage.as_str(),
            row.matched_events_total,
            channels
        );
    }

    for row in &report.controls {
        let _ = writeln!(out, "\n### `{}` — {}\n", row.control_id, row.title);
        let _ = writeln!(
            out,
            "- **Coverage:** `{}` ({} clear events matched)",
            row.coverage.as_str(),
            row.matched_events_total
        );
        let _ = writeln!(out, "- **Scope Note:** {}", row.status_note);
        let _ = writeln!(out, "- **Query:** `{}`", row.query_hint);
        if !row.missing_required_channels.is_empty() {
            let missing =
                row.missing_required_channels.iter().map(|c| format!("`{c}`")).collect::<Vec<_>>().join(", ");
            let _ = writeln!(out, "- **Missing Required Channels:** {missing}");
        }
        if !row.missing_artifacts.is_empty() {
            let missing =
                row.missing_artifacts.iter().map(|a| format!("`{a}`")).collect::<Vec<_>>().join(", ");
            let _ = writeln!(out, "- **Missing Artifacts:** {missing}");
        }
        if !row.linked_claims.is_empty() {
            let claims = row
                .linked_claims
                .iter()
                .map(|c| format!("`{}`={:?}", c.claim, c.status))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "- **Verifier Claims:** {claims}");
        }
        if !row.sample_citations.is_empty() {
            let _ = writeln!(
                out,
                "- **Sample Citations (up to {MAX_SAMPLE_CITATIONS} per control, not exhaustive):**"
            );
            for c in &row.sample_citations {
                let seq_label = c
                    .seq
                    .map(|s| format!("seq={s}"))
                    .or_else(|| c.org_seq.map(|s| format!("org_seq={s}")))
                    .unwrap_or_else(|| "seq=-".into());
                let _ = writeln!(
                    out,
                    "  - `{}` (`{seq_label}`, ulid=`{}`, at `{}`)",
                    c.channel, c.ulid, c.created_at
                );
            }
        }
        if !row.known_gaps.is_empty() {
            let _ = writeln!(out, "- **Known Gaps:**");
            for g in &row.known_gaps {
                let _ = writeln!(out, "  - {g}");
            }
        }
    }
    out
}

fn read_bundle_file_no_symlink(bundle_dir: &Path, rel: &str) -> Result<Vec<u8>, String> {
    let mut cur = bundle_dir.to_path_buf();
    for seg in rel.split('/') {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur)
            .map_err(|e| format!("cannot inspect bundle entry {rel:?}: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink at bundle entry {rel:?}"));
        }
    }
    let meta =
        std::fs::symlink_metadata(&cur).map_err(|e| format!("cannot inspect bundle file {rel:?}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("bundle entry {rel:?} is not a regular file"));
    }
    if meta.len() > MAX_BUNDLE_FILE_BYTES {
        return Err(format!(
            "bundle file {rel:?} exceeds {MAX_BUNDLE_FILE_BYTES} byte limit ({} bytes)",
            meta.len()
        ));
    }
    std::fs::read(&cur).map_err(|e| format!("cannot read bundle file {rel:?}: {e}"))
}

fn read_verified_manifest_and_events(
    bundle_dir: &Path,
    expected_bundle_digest: Option<&str>,
) -> Result<(BundleManifest, Vec<BundleLedgerEvent>), String> {
    let expected_digest = expected_bundle_digest
        .ok_or_else(|| "verified bundle verdict is missing bundle_digest".to_string())?;

    let manifest_bytes = read_bundle_file_no_symlink(bundle_dir, "manifest.json")?;
    let manifest: BundleManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("invalid manifest.json after verify: {e}"))?;
    let recomputed = manifest
        .recompute_digest()
        .map_err(|e| format!("cannot recompute manifest digest after verify: {e}"))?;
    if recomputed != expected_digest || manifest.digest != expected_digest {
        return Err(format!(
            "manifest.json digest changed after verification (expected {expected_digest}, got {recomputed})"
        ));
    }

    let expected_events_sha = manifest
        .files
        .get("ledger/events.jsonl")
        .ok_or_else(|| "manifest.json is missing ledger/events.jsonl hash".to_string())?;
    let events_bytes = read_bundle_file_no_symlink(bundle_dir, "ledger/events.jsonl")?;
    let actual_events_sha = sha256_hex(&events_bytes);
    if actual_events_sha != *expected_events_sha {
        return Err(format!(
            "ledger/events.jsonl digest changed after verification (expected {expected_events_sha}, got {actual_events_sha})"
        ));
    }

    let events_text = std::str::from_utf8(&events_bytes)
        .map_err(|e| format!("ledger/events.jsonl is not valid UTF-8: {e}"))?;
    let mut events = Vec::new();
    for (idx, line) in events_text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: BundleLedgerEvent =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid event on line {}: {e}", idx + 1))?;
        events.push(ev);
    }
    Ok((manifest, events))
}

fn read_manifest_best_effort(bundle_dir: &Path) -> Option<BundleManifest> {
    let bytes = read_bundle_file_no_symlink(bundle_dir, "manifest.json").ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn check_bundle_artifacts(bundle_dir: &Path, specs: &[String]) -> (Vec<String>, Vec<String>) {
    let mut present = Vec::new();
    let mut missing = Vec::new();
    for spec in specs {
        let exists = if let Some(prefix) = spec.strip_suffix("/*.json") {
            let dir = bundle_dir.join(prefix);
            std::fs::read_dir(dir)
                .ok()
                .map(|rd| {
                    rd.filter_map(Result::ok)
                        .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
                })
                .unwrap_or(false)
        } else {
            bundle_dir.join(spec).is_file()
        };
        if exists {
            present.push(spec.clone());
        } else {
            missing.push(spec.clone());
        }
    }
    (present, missing)
}

fn claim_from_verdict(v: &BundleVerdict, name: &str) -> Option<ClaimSummary> {
    let report = match name {
        "integrity" => &v.integrity,
        "authorship" => &v.authorship,
        "completeness" => &v.completeness,
        "separation_of_duties" => &v.separation_of_duties,
        "approvals" => &v.approvals,
        "artifacts" => &v.artifacts,
        "anchor" => &v.anchor,
        "computations" => &v.computations,
        _ => return None,
    };
    Some(ClaimSummary { claim: name.to_string(), status: report.status, basis: report.basis.clone() })
}
