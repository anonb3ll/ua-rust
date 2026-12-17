//! Reusable transactional sync fail-safe guard (task #3119).
//!
//! Protects any bulk source-replacement operation (symbol re-indexing today,
//! and future bulk vault ingest, skill source sync, project import, or
//! cross-node replica replacement) from wiping most of a source's items on a
//! bad root, connector failure, or empty scan.
//!
//! Rule: inside the same SQLite write transaction that would replace a
//! source's prior items, compare the number of live items that would be
//! removed (`removed_count`) against the source's current live item count
//! (`current_count`). If BOTH:
//! - `removed_count > thresholds.min_removed` (default `10`), AND
//! - `(removed_count as f64) / (current_count as f64) > thresholds.max_share`
//!   (default `0.75`),
//!
//! refuse the replacement with `sync_failsafe_refused` before any delete or
//! write runs (leaving no partial state). When an explicit `force: true`
//! override is supplied, record the override (`who`, `when`, `source`,
//! `current_count`, `removed_count`, `removed_share`, thresholds) in the
//! source's organization ledger (`agent.sync.failsafe_overridden`) inside the
//! same transaction so the override and replacement commit or roll back
//! atomically.

use serde_json::json;
use ua_core::{SyncGuardConfig, UaError, UaResult};

use crate::{EventInput, WriteTx, ledger};

/// Ledger channel written when a tripped sync fail-safe is explicitly forced.
pub const CHANNEL_FAILSAFE_OVERRIDDEN: &str = "agent.sync.failsafe_overridden";

/// Error reason code returned when a bulk source replacement is refused.
pub const REASON_FAILSAFE_REFUSED: &str = "sync_failsafe_refused";

/// Inputs for a transactional sync fail-safe check.
#[derive(Debug, Clone)]
pub struct SyncReplaceCheck<'a> {
    /// Organization owning the replaced source rows; the override event lands
    /// on this organization's ledger.
    pub org_id: &'a str,
    /// Kind of source being replaced (e.g. `"code_symbols"`, `"vault"`, `"skill_source"`).
    pub source_kind: &'a str,
    /// Stable source identifier (e.g. workspace + relative prefix, vault subdir).
    pub source: &'a str,
    /// Number of currently live items belonging to this source before replacement.
    pub current_count: usize,
    /// Number of currently live items that would be removed by this replacement.
    pub removed_count: usize,
    /// Number of incoming items in the replacement batch.
    pub incoming_count: usize,
    /// Explicit admin/caller override allowing replacement past both thresholds.
    pub force: bool,
    /// Actor label executing the sync/replacement.
    pub actor: &'a str,
    /// Timestamp (RFC3339) recorded in the override ledger payload.
    pub recorded_at: &'a str,
    /// Effective thresholds from hub config overlaid with active policy.
    pub thresholds: SyncGuardConfig,
}

/// Outcome of [`enforce_in_tx`].
#[derive(Debug, Clone, PartialEq)]
pub enum SyncGuardDecision {
    /// Replacement did not exceed both thresholds; no override event written.
    Allowed { current_count: usize, removed_count: usize, removed_share: f64 },
    /// Replacement exceeded both thresholds and was explicitly forced; an
    /// `agent.sync.failsafe_overridden` event was appended in the same tx.
    Forced { current_count: usize, removed_count: usize, removed_share: f64, event_ulid: String },
}

impl SyncGuardDecision {
    /// Whether this replacement tripped the guard and proceeded via `force`.
    pub fn was_forced(&self) -> bool {
        matches!(self, Self::Forced { .. })
    }

    /// Ledger event ULID when forced, `None` otherwise.
    pub fn override_event_ulid(&self) -> Option<&str> {
        match self {
            Self::Allowed { .. } => None,
            Self::Forced { event_ulid, .. } => Some(event_ulid.as_str()),
        }
    }
}

/// Pure threshold evaluation: returns `(tripped, removed_share)`.
///
/// Validates `thresholds.max_share` fail-closed. When `current_count == 0`,
/// `removed_share` is `0.0` and the guard never trips.
pub fn evaluate(
    current_count: usize,
    removed_count: usize,
    thresholds: SyncGuardConfig,
) -> UaResult<(bool, f64)> {
    if !thresholds.max_share.is_finite() || !(0.0..=1.0).contains(&thresholds.max_share) {
        return Err(UaError::invalid(format!(
            "invalid sync_guard.max_share {:?}: must be a finite number in 0.0..=1.0",
            thresholds.max_share
        )));
    }
    if current_count == 0 {
        return Ok((false, 0.0));
    }
    let effective_removed = removed_count.min(current_count);
    let share = (effective_removed as f64) / (current_count as f64);
    let tripped = effective_removed > thresholds.min_removed && share > thresholds.max_share;
    Ok((tripped, share))
}

/// Enforce the sync fail-safe inside the active write transaction `tx`.
///
/// Call this BEFORE deleting or replacing any source rows in `tx`:
/// - Below either threshold → `Ok(SyncGuardDecision::Allowed { .. })`.
/// - Above both thresholds with `force == false` → `Err(UaError::conflict_code("sync_failsafe_refused", ..))`
///   without mutating any table or writing any ledger event.
/// - Above both thresholds with `force == true` → appends
///   `agent.sync.failsafe_overridden` to `check.org_id`'s ledger inside `tx`
///   and returns `Ok(SyncGuardDecision::Forced { .. })`.
pub fn enforce_in_tx(tx: &mut WriteTx<'_>, check: &SyncReplaceCheck<'_>) -> UaResult<SyncGuardDecision> {
    let (tripped, share) = evaluate(check.current_count, check.removed_count, check.thresholds)?;
    let effective_removed = check.removed_count.min(check.current_count);
    if !tripped {
        return Ok(SyncGuardDecision::Allowed {
            current_count: check.current_count,
            removed_count: effective_removed,
            removed_share: share,
        });
    }
    if !check.force {
        return Err(UaError::conflict_code(
            REASON_FAILSAFE_REFUSED,
            format!(
                "sync fail-safe refused replacing {} {:?}: would remove {}/{} live items ({:.1}%), \
                 exceeding both thresholds (> {} items and > {:.1}%); nothing was modified. \
                 Verify the source and rerun with force=true to override.",
                check.source_kind,
                check.source,
                effective_removed,
                check.current_count,
                share * 100.0,
                check.thresholds.min_removed,
                check.thresholds.max_share * 100.0,
            ),
        ));
    }
    let org = check.org_id;
    let ev = ledger::append(
        tx,
        EventInput::new(
            org,
            CHANNEL_FAILSAFE_OVERRIDDEN,
            json!({
                "source_kind": check.source_kind,
                "source": check.source,
                "actor_label": check.actor,
                "recorded_at": check.recorded_at,
                "current_count": check.current_count,
                "removed_count": effective_removed,
                "incoming_count": check.incoming_count,
                "removed_share": share,
                "min_removed": check.thresholds.min_removed,
                "max_share": check.thresholds.max_share,
            }),
        )
        .by(check.actor),
    )?;
    Ok(SyncGuardDecision::Forced {
        current_count: check.current_count,
        removed_count: effective_removed,
        removed_share: share,
        event_ulid: ev.map(|e| e.ulid).unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Db, Part};
    use ua_core::DEFAULT_ORG;

    fn test_db() -> Db {
        Db::open_in_memory(&[
            Part::from(ledger::SCHEMA),
            Part::from(ledger::META_SCHEMA),
            Part::from(crate::org::STORE_PART),
        ])
        .unwrap()
    }

    fn base_check<'a>(current: usize, removed: usize, force: bool) -> SyncReplaceCheck<'a> {
        SyncReplaceCheck {
            org_id: DEFAULT_ORG,
            source_kind: "code_symbols",
            source: "ws:.",
            current_count: current,
            removed_count: removed,
            incoming_count: current.saturating_sub(removed),
            force,
            actor: "builder-1",
            recorded_at: "2026-06-01T12:00:00+00:00",
            thresholds: SyncGuardConfig::default(),
        }
    }

    #[test]
    fn evaluate_respects_strict_and_boundaries() {
        let cfg = SyncGuardConfig::default(); // >10 and >0.75
        // Empty source never trips.
        assert_eq!(evaluate(0, 0, cfg).unwrap(), (false, 0.0));
        // Below both thresholds.
        assert!(!evaluate(20, 5, cfg).unwrap().0);
        // Above share only (10/10 = 100%, but removed == 10 is NOT > 10).
        assert!(!evaluate(10, 10, cfg).unwrap().0);
        // Above count only (12/16 = 75.0%, NOT > 75%).
        assert!(!evaluate(16, 12, cfg).unwrap().0);
        // Above count only (15/25 = 60%).
        assert!(!evaluate(25, 15, cfg).unwrap().0);
        // Above both (11/14 = 78.6% > 75% and 11 > 10).
        assert!(evaluate(14, 11, cfg).unwrap().0);
        // Invalid max_share fails closed.
        assert!(evaluate(20, 1, SyncGuardConfig { min_removed: 10, max_share: f64::NAN }).is_err());
        assert!(evaluate(20, 1, SyncGuardConfig { min_removed: 10, max_share: 1.5 }).is_err());
    }

    #[test]
    fn enforce_in_tx_refuses_without_ledger_write_and_force_records_event() {
        let db = test_db();

        // Refusal leaves zero ledger rows.
        let err = db
            .write(|tx| {
                let c = base_check(20, 16, false);
                enforce_in_tx(tx, &c)?;
                Ok(())
            })
            .unwrap_err();
        assert_eq!(err.reason_code(), Some(REASON_FAILSAFE_REFUSED));
        let count: i64 = db
            .read(|c| {
                c.query_row(
                    "SELECT COUNT(*) FROM event_log WHERE channel = ?1",
                    [CHANNEL_FAILSAFE_OVERRIDDEN],
                    |r| r.get(0),
                )
                .map_err(Into::into)
            })
            .unwrap();
        assert_eq!(count, 0);

        // Forced succeeds and writes the audit event inside the same transaction.
        let dec = db
            .write(|tx| {
                let c = base_check(20, 16, true);
                enforce_in_tx(tx, &c)
            })
            .unwrap();
        assert!(dec.was_forced());
        let ulid = dec.override_event_ulid().unwrap().to_string();
        let (org_id, payload): (String, String) = db
            .read(|c| {
                c.query_row("SELECT org_id, payload FROM event_log WHERE ulid = ?1", [&ulid], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .map_err(Into::into)
            })
            .unwrap();
        assert_eq!(org_id, DEFAULT_ORG);
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(parsed["actor_label"], "builder-1");
        assert_eq!(parsed["recorded_at"], "2026-06-01T12:00:00+00:00");
        assert_eq!(parsed["current_count"], 20);
        assert_eq!(parsed["removed_count"], 16);
        assert_eq!(parsed["min_removed"], 10);
        assert_eq!(parsed["max_share"], 0.75);
    }

    #[test]
    fn forced_event_rolls_back_if_later_tx_step_fails() {
        let db = test_db();
        let err: UaResult<()> = db.write(|tx| {
            let c = base_check(20, 16, true);
            enforce_in_tx(tx, &c)?;
            Err(UaError::internal("simulated write failure after guard"))
        });
        assert!(err.is_err());
        let count: i64 = db
            .read(|c| {
                c.query_row(
                    "SELECT COUNT(*) FROM event_log WHERE channel = ?1",
                    [CHANNEL_FAILSAFE_OVERRIDDEN],
                    |r| r.get(0),
                )
                .map_err(Into::into)
            })
            .unwrap();
        assert_eq!(count, 0, "forced override event must roll back with the transaction");
    }
}
