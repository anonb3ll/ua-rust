//! Offline compliance evidence mapping packs and bundle report generator
//! (`#2998`).
//!
//! Each pack is a strict YAML document (`packs/compliance/*.yaml`) mapping
//! control areas (SOC 2 CC6/CC7/CC8, EU AI Act Article 12, ISO/IEC 42001 AIMS
//! domains) to clear-exported hub ledger channels (`export_schema::rule_for`),
//! bundle artifacts, offline verifier claims (`BundleVerdict`), and explicit
//! known gaps.
//!
//! All reports carry a non-legal-advice disclaimer and use honest coverage
//! classifications (`evidenced`, `evidenced_partial`, `no_matching_events`,
//! `bundle_refused`) — never claiming legal or regulatory compliance.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use ua_core::{UaError, UaResult};
use ua_store::evidence_bundle::export_schema::{Disposition, rule_for};
use ua_store::evidence_bundle::verify::{BundleVerdict, BundleVerifyTrust, ClaimStatus, verify_bundle_dir};
use ua_store::evidence_bundle::{BundleLedgerEvent, BundleManifest};

const SOC2_YAML: &str = include_str!("../../../../packs/compliance/soc2-cc6-cc7-cc8.yaml");
const EU_AI_ACT_YAML: &str = include_str!("../../../../packs/compliance/eu-ai-act-art12.yaml");
const ISO_42001_YAML: &str = include_str!("../../../../packs/compliance/iso-42001.yaml");

/// Maximum pack YAML size accepted from disk (256 KiB).
pub const MAX_PACK_BYTES: usize = 256 * 1024;

/// Maximum sample event citations retained per control row in reports.
const MAX_SAMPLE_CITATIONS: usize = 10;

/// Built-in pack identifiers.
pub const BUILTIN_PACK_IDS: &[&str] = &["soc2-cc6-cc7-cc8", "eu-ai-act-art12", "iso-42001"];

const VALID_CLAIMS: &[&str] =
    &["integrity", "authorship", "completeness", "separation_of_duties", "approvals", "artifacts", "anchor"];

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
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlCoverage {
    /// Bundle verified, >= 1 matching clear event found, zero redacted events,
    /// and all linked verifier claims are `verified` or `not-applicable`.
    Evidenced,
    /// Bundle verified with >= 1 matching clear event, but redacted events
    /// exist or a linked verifier claim is `partial` / `hub-asserted` /
    /// `unverified`.
    EvidencedPartial,
    /// Bundle verified, but zero clear events in the bundle window matched
    /// this control's cited channels.
    NoMatchingEvents,
    /// Underlying evidence bundle failed offline cryptographic verification.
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

/// Load a built-in compliance mapping pack by id (or short alias).
pub fn builtin_pack(id: &str) -> UaResult<CompliancePack> {
    let raw = match id {
        "soc2" | "soc2-cc6-cc7-cc8" => SOC2_YAML,
        "eu-ai-act" | "eu-ai-act-art12" => EU_AI_ACT_YAML,
        "iso-42001" | "iso42001" => ISO_42001_YAML,
        other => {
            return Err(UaError::invalid(format!(
                "unknown built-in compliance pack {other:?}; choose one of {}",
                BUILTIN_PACK_IDS.join(", ")
            )));
        }
    };
    parse_and_validate_pack(raw)
}

/// Load all built-in compliance mapping packs in deterministic order.
pub fn builtin_packs() -> UaResult<Vec<CompliancePack>> {
    BUILTIN_PACK_IDS.iter().map(|id| builtin_pack(id)).collect()
}

/// Load and validate a compliance mapping pack from a YAML file on disk.
pub fn load_pack_file(path: &Path) -> UaResult<CompliancePack> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| UaError::invalid(format!("cannot inspect compliance pack {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(UaError::denied("pack_symlink", "refusing to read compliance pack through a symlink"));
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

/// Parse a YAML compliance pack and validate every cited channel, field, and
/// verifier claim against `ua_store::evidence_bundle::export_schema::rule_for`.
pub fn parse_and_validate_pack(raw: &str) -> UaResult<CompliancePack> {
    let pack: CompliancePack = serde_saphyr::from_str(raw)
        .map_err(|e| UaError::invalid(format!("invalid compliance pack YAML: {e}")))?;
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
/// bundle directory. Always verifies the bundle first via `verify_bundle_dir`.
pub fn evaluate_bundle(
    pack: &CompliancePack,
    bundle_dir: &Path,
    trust: &BundleVerifyTrust,
) -> UaResult<ComplianceReport> {
    validate_pack(pack)?;
    let verdict = verify_bundle_dir(bundle_dir, trust)?;

    let manifest = read_manifest(bundle_dir);
    let events = if verdict.ok { read_events(bundle_dir)? } else { Vec::new() };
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
            if claims_clean && verdict.redacted_events.count == 0 {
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
            let _ = writeln!(out, "- **Sample Citations:**");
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

fn read_manifest(bundle_dir: &Path) -> Option<BundleManifest> {
    let raw = std::fs::read_to_string(bundle_dir.join("manifest.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn read_events(bundle_dir: &Path) -> UaResult<Vec<BundleLedgerEvent>> {
    let path = bundle_dir.join("ledger/events.jsonl");
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| UaError::invalid(format!("cannot read {}: {e}", path.display())))?;
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: BundleLedgerEvent = serde_json::from_str(trimmed)
            .map_err(|e| UaError::invalid(format!("invalid event on line {}: {e}", idx + 1)))?;
        out.push(ev);
    }
    Ok(out)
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
        _ => return None,
    };
    Some(ClaimSummary { claim: name.to_string(), status: report.status, basis: report.basis.clone() })
}
