//! Gateway policy identity and approval/merge policy binding (`#3416`, `#3397` S1).
//!
//! Every governed tool call, approval request/consume, and standing policy
//! authorization records the immutable canonical SHA-256 of the policy document
//! actually evaluated (`config_revisions::doc_sha`), paired with the latest
//! captured `config_revisions` (`kind = 'policy'`) revision when equal, or an
//! explicit unregistered binding mode (`unregistered_drift` /
//! `unregistered_builtin`).
//!
//! - Drift does not fail closed by default; opt-in `require_captured_policy = true`
//!   refuses uncaptured drift at admission and authorization record/spend.
//! - One `agent.policy.observed` ledger event is appended per newly observed
//!   unregistered digest (deduped atomically via `event_log.dedupe_key`).
//! - Approval and policy-authorization consumption re-evaluates the live policy
//!   fresh from disk inside the write transaction and refuses with
//!   `binding_changed` (`detail: "policy_changed"`) if the evaluated digest
//!   differs from the request/record-time digest.

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use ua_core::{Config, UaError, UaResult};
use ua_store::{EventInput, SchemaPart, WriteTx, ledger};

use crate::config_revisions;
use crate::policy;

/// Additive schema part (`policy_binding.v1`, tasks `#3416` & `#3397` S1).
///
/// Adds nullable, CHECK-constrained policy binding columns to `tool_calls`,
/// `approvals`, and `policy_authorizations` without altering existing rows or
/// existing schema parts.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "policy_binding.v1",
    sql: "
ALTER TABLE tool_calls ADD COLUMN policy_digest TEXT
    CHECK (policy_digest IS NULL OR (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE tool_calls ADD COLUMN policy_revision INTEGER;
ALTER TABLE tool_calls ADD COLUMN policy_binding_mode TEXT
    CHECK (policy_binding_mode IS NULL OR policy_binding_mode IN ('config_revision','unregistered_drift','unregistered_builtin'));
ALTER TABLE tool_calls ADD COLUMN policy_rule TEXT;

ALTER TABLE approvals ADD COLUMN policy_digest TEXT
    CHECK (policy_digest IS NULL OR (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE approvals ADD COLUMN policy_revision INTEGER;
ALTER TABLE approvals ADD COLUMN policy_binding_mode TEXT
    CHECK (policy_binding_mode IS NULL OR policy_binding_mode IN ('config_revision','unregistered_drift','unregistered_builtin','legacy_label_only'));
ALTER TABLE approvals ADD COLUMN policy_rule TEXT;
ALTER TABLE approvals ADD COLUMN consumed_policy_digest TEXT
    CHECK (consumed_policy_digest IS NULL OR (length(consumed_policy_digest) = 64 AND consumed_policy_digest NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE approvals ADD COLUMN consumed_policy_revision INTEGER;
ALTER TABLE approvals ADD COLUMN consumed_policy_binding_mode TEXT
    CHECK (consumed_policy_binding_mode IS NULL OR consumed_policy_binding_mode IN ('config_revision','unregistered_drift','unregistered_builtin','legacy_label_only'));

ALTER TABLE policy_authorizations ADD COLUMN policy_revision INTEGER;
ALTER TABLE policy_authorizations ADD COLUMN policy_document_sha256 TEXT
    CHECK (policy_document_sha256 IS NULL OR (length(policy_document_sha256) = 64 AND policy_document_sha256 NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE policy_authorizations ADD COLUMN policy_binding_mode TEXT
    CHECK (policy_binding_mode IS NULL OR policy_binding_mode IN ('config_revision','unregistered_drift','unregistered_builtin','legacy_label_only'));
ALTER TABLE policy_authorizations ADD COLUMN consumed_policy_document_sha256 TEXT
    CHECK (consumed_policy_document_sha256 IS NULL OR (length(consumed_policy_document_sha256) = 64 AND consumed_policy_document_sha256 NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE policy_authorizations ADD COLUMN consumed_policy_revision INTEGER;
ALTER TABLE policy_authorizations ADD COLUMN consumed_policy_binding_mode TEXT
    CHECK (consumed_policy_binding_mode IS NULL OR consumed_policy_binding_mode IN ('config_revision','unregistered_drift','unregistered_builtin','legacy_label_only'));
",
};

/// Closed ledger channel emitted once per newly observed unregistered live
/// policy digest (`#3416`, `#3397` R3).
pub const OBSERVED_CHANNEL: &str = "agent.policy.observed";

/// How an evaluated live policy relates to `config_revisions` (`kind = 'policy'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyBindingMode {
    /// Live canonical digest matches the latest captured `config_revisions` policy row.
    ConfigRevision,
    /// `policy_file` is configured, but its live digest differs from the latest captured
    /// policy revision (or no policy revision has been captured yet).
    UnregisteredDrift,
    /// No `policy_file` is configured; built-in default allow policy evaluated.
    UnregisteredBuiltin,
    /// Historical record with only a free-text `policy_ref` and no recorded digest.
    LegacyLabelOnly,
}

impl PolicyBindingMode {
    pub const ALL: &'static [&'static str] =
        &["config_revision", "unregistered_drift", "unregistered_builtin", "legacy_label_only"];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfigRevision => "config_revision",
            Self::UnregisteredDrift => "unregistered_drift",
            Self::UnregisteredBuiltin => "unregistered_builtin",
            Self::LegacyLabelOnly => "legacy_label_only",
        }
    }
}

/// Resolved identity of the live policy evaluated for a call, approval, or
/// policy authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySnapshot {
    /// Canonical SHA-256 (64 lowercase hex) of the evaluated policy document.
    pub digest: String,
    /// Matching `config_revisions.revision` (`kind = 'policy'`) when
    /// `mode == PolicyBindingMode::ConfigRevision`; `None` otherwise.
    pub revision: Option<i64>,
    pub mode: PolicyBindingMode,
    /// Latest captured `config_revisions` (`kind = 'policy'`) revision, if any,
    /// even when the live file has drifted from it.
    pub latest_captured_revision: Option<i64>,
}

/// Canonical SHA-256 of the built-in default allow policy used when
/// `policy_file` is unset. Matches `config_revisions::default_policy_document`.
pub fn builtin_default_sha256() -> String {
    let doc = json!({ "version": 1, "enabled": true, "default_action": "allow", "rules": [] });
    config_revisions::doc_sha(&doc)
}

/// Compute the canonical `config_revisions::doc_sha` directly from raw YAML
/// policy file text (matching `config_revisions::read_policy` byte-for-byte).
pub fn policy_text_sha256(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Ok(config_revisions::doc_sha(&Value::Object(Map::new())));
    }
    let data = policy::yaml_to_value(raw)?;
    let map = match data {
        Value::Null => Map::new(),
        Value::Object(o) => o,
        _ => return Err("the policy file must be a YAML mapping".into()),
    };
    Ok(config_revisions::doc_sha(&Value::Object(map)))
}

/// Latest captured `(revision, document_sha256)` row in `config_revisions` for
/// `kind = 'policy'`, if any.
pub fn latest_captured_policy(conn: &Connection) -> UaResult<Option<(i64, String)>> {
    let has_table: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'config_revisions'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !has_table {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT revision, document_sha256 FROM config_revisions WHERE kind = 'policy' \
             ORDER BY revision DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// Resolve the [`PolicySnapshot`] for a policy digest already loaded by
/// `policy::load` (when `policy_file` is configured), or for the built-in
/// default when `loaded_digest` is `None`.
pub fn resolve_for_loaded(
    conn: &Connection,
    cfg: &Config,
    loaded_digest: Option<&str>,
) -> UaResult<PolicySnapshot> {
    let latest = latest_captured_policy(conn)?;
    let latest_captured_revision = latest.as_ref().map(|(rev, _)| *rev);
    if cfg.policy_file.is_none() {
        return Ok(PolicySnapshot {
            digest: builtin_default_sha256(),
            revision: None,
            mode: PolicyBindingMode::UnregisteredBuiltin,
            latest_captured_revision,
        });
    }
    let digest = match loaded_digest {
        Some(d) => d.to_string(),
        None => read_live_file_digest(cfg)?,
    };
    match latest {
        Some((rev, sha)) if sha.eq_ignore_ascii_case(&digest) => Ok(PolicySnapshot {
            digest,
            revision: Some(rev),
            mode: PolicyBindingMode::ConfigRevision,
            latest_captured_revision: Some(rev),
        }),
        _ => Ok(PolicySnapshot {
            digest,
            revision: None,
            mode: PolicyBindingMode::UnregisteredDrift,
            latest_captured_revision,
        }),
    }
}

/// Read and validate `cfg.policy_file` fresh from disk (bypassing the mtime
/// cache) and return its canonical `doc_sha`. Fails closed with
/// `policy_unavailable` if a configured policy file is missing, unreadable, or
/// invalid.
fn read_live_file_digest(cfg: &Config) -> UaResult<String> {
    let Some(path) = cfg.policy_file.as_deref() else {
        return Ok(builtin_default_sha256());
    };
    let text = std::fs::read_to_string(path).map_err(|e| {
        let msg = if e.kind() == std::io::ErrorKind::NotFound {
            "policy file does not exist".to_string()
        } else {
            format!("cannot read the policy file: {e}")
        };
        UaError::denied("policy_unavailable", format!("policy gate failed closed: {msg}"))
    })?;
    let parsed = policy::parse_policy(&text).map_err(|e| {
        UaError::denied("policy_unavailable", format!("policy gate failed closed: invalid policy file: {e}"))
    })?;
    Ok(parsed.document_sha256)
}

/// Resolve the live [`PolicySnapshot`] by re-reading `cfg.policy_file` fresh
/// from disk (immune to mtime granularity during request-vs-consume checks).
pub fn resolve_live_fresh(conn: &Connection, cfg: &Config) -> UaResult<PolicySnapshot> {
    let latest = latest_captured_policy(conn)?;
    let latest_captured_revision = latest.as_ref().map(|(rev, _)| *rev);
    if cfg.policy_file.is_none() {
        return Ok(PolicySnapshot {
            digest: builtin_default_sha256(),
            revision: None,
            mode: PolicyBindingMode::UnregisteredBuiltin,
            latest_captured_revision,
        });
    }
    let digest = read_live_file_digest(cfg)?;
    match latest {
        Some((rev, sha)) if sha.eq_ignore_ascii_case(&digest) => Ok(PolicySnapshot {
            digest,
            revision: Some(rev),
            mode: PolicyBindingMode::ConfigRevision,
            latest_captured_revision: Some(rev),
        }),
        _ => Ok(PolicySnapshot {
            digest,
            revision: None,
            mode: PolicyBindingMode::UnregisteredDrift,
            latest_captured_revision,
        }),
    }
}

/// Enforce opt-in `require_captured_policy = true` (default `false`, CTO
/// ruling Q1 on `#3397`).
pub fn require_captured_if_configured(cfg: &Config, snap: &PolicySnapshot) -> UaResult<()> {
    if cfg.require_captured_policy && snap.mode != PolicyBindingMode::ConfigRevision {
        return Err(UaError::denied(
            "uncaptured_policy_drift",
            format!(
                "require_captured_policy is enabled, but the live policy ({}, digest {}) does not match \
                 the latest captured config_revisions policy row (latest captured: {:?}); run \
                 config_revision_manage(action=\"capture\", kind=\"policy\") first",
                snap.mode.as_str(),
                &snap.digest[..12],
                snap.latest_captured_revision
            ),
        ));
    }
    Ok(())
}

/// Append one `agent.policy.observed` ledger event per newly observed
/// unregistered live digest (`unregistered_drift` or `unregistered_builtin`).
/// Captured revisions already emit `agent.config.revision` and emit nothing here.
pub fn observe_in_tx(tx: &mut WriteTx<'_>, snap: &PolicySnapshot) -> UaResult<()> {
    if snap.mode == PolicyBindingMode::ConfigRevision {
        return Ok(());
    }
    let mut payload = json!({
        "policy_digest": snap.digest,
        "policy_binding_mode": snap.mode.as_str(),
    });
    if let Some(rev) = snap.latest_captured_revision {
        payload["latest_captured_revision"] = json!(rev);
    }
    let dedupe = format!("policy.observed:{}:{}", snap.mode.as_str(), snap.digest);
    ledger::append(
        tx,
        EventInput::new(ua_core::DEFAULT_ORG, OBSERVED_CHANNEL, payload).by("hub").dedupe(dedupe),
    )?;
    Ok(())
}

/// Stamp request-time evaluated policy identity onto a newly parked approval row.
pub fn stamp_approval_request(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    snap: &PolicySnapshot,
    rule: Option<&str>,
) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals SET policy_digest = ?3, policy_revision = ?4, policy_binding_mode = ?5, \
         policy_rule = ?6 WHERE org_id = ?1 AND id = ?2",
        params![org, approval_id, snap.digest, snap.revision, snap.mode.as_str(), rule],
    )?;
    Ok(())
}

/// Stamp consume-time evaluated policy identity onto an approval row without
/// overwriting its request-time `policy_digest`.
pub fn stamp_approval_consumed(
    tx: &mut WriteTx<'_>,
    org: &str,
    approval_id: i64,
    snap: &PolicySnapshot,
) -> UaResult<()> {
    tx.execute(
        "UPDATE approvals SET consumed_policy_digest = ?3, consumed_policy_revision = ?4, \
         consumed_policy_binding_mode = ?5 WHERE org_id = ?1 AND id = ?2",
        params![org, approval_id, snap.digest, snap.revision, snap.mode.as_str()],
    )?;
    Ok(())
}

/// Read the request-time `(policy_digest, policy_revision, policy_binding_mode)`
/// recorded on an approval row.
pub fn approval_policy_fields(
    conn: &Connection,
    org: &str,
    approval_id: i64,
) -> UaResult<(Option<String>, Option<i64>, Option<String>)> {
    Ok(conn
        .query_row(
            "SELECT policy_digest, policy_revision, policy_binding_mode FROM approvals \
             WHERE org_id = ?1 AND id = ?2",
            params![org, approval_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .unwrap_or((None, None, None)))
}

/// Populate `policy_document_sha256`, `policy_revision` (when `Some`), and
/// `policy_binding_mode` on a structured ledger event payload.
pub fn put_event_fields(event: &mut Value, snap: &PolicySnapshot) {
    event["policy_document_sha256"] = json!(snap.digest);
    event["policy_binding_mode"] = json!(snap.mode.as_str());
    if let Some(rev) = snap.revision {
        event["policy_revision"] = json!(rev);
    }
}

/// Populate stored nullable policy fields (for `agent.approval.resolved` or
/// legacy rows where digest may be `None`).
pub fn put_stored_event_fields(
    event: &mut Value,
    digest: Option<&str>,
    revision: Option<i64>,
    mode: Option<&str>,
) {
    if let Some(d) = digest {
        event["policy_document_sha256"] = json!(d);
    }
    if let Some(r) = revision {
        event["policy_revision"] = json!(r);
    }
    if let Some(m) = mode {
        event["policy_binding_mode"] = json!(m);
    }
}

/// Diagnostic result for `ua doctor` and `system_doctor` policy drift checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDriftStatus {
    /// Live policy file matches the latest captured `config_revisions` row.
    Captured { revision: i64, digest: String },
    /// Live policy file does not match the latest captured `config_revisions`
    /// row (or no policy revision has been captured yet).
    UncapturedDrift { digest: String, latest_captured_revision: Option<i64> },
    /// No `policy_file` configured (built-in default allow).
    Builtin { digest: String },
    /// Database not yet initialized / not available to check drift.
    NoDatabase,
}

/// Inspect whether the live configured policy has uncaptured drift against
/// `config_revisions` (`kind = 'policy'`).
pub fn inspect_policy_drift(conn: Option<&Connection>, cfg: &Config) -> UaResult<PolicyDriftStatus> {
    if cfg.policy_file.is_none() {
        return Ok(PolicyDriftStatus::Builtin { digest: builtin_default_sha256() });
    }
    let Some(c) = conn else {
        return Ok(PolicyDriftStatus::NoDatabase);
    };
    let snap = resolve_live_fresh(c, cfg)?;
    match snap.mode {
        PolicyBindingMode::ConfigRevision => {
            Ok(PolicyDriftStatus::Captured { revision: snap.revision.unwrap_or(0), digest: snap.digest })
        }
        PolicyBindingMode::UnregisteredDrift => Ok(PolicyDriftStatus::UncapturedDrift {
            digest: snap.digest,
            latest_captured_revision: snap.latest_captured_revision,
        }),
        PolicyBindingMode::UnregisteredBuiltin | PolicyBindingMode::LegacyLabelOnly => {
            Ok(PolicyDriftStatus::Builtin { digest: snap.digest })
        }
    }
}
