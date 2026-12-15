//! Recording one spend event (`docs/cost-ledger.md` §4.3): the row and its
//! `agent.cost.recorded` ledger event in one write transaction, keyed by an
//! idempotency key unique per organization.
//!
//! - A replay of a key with the identical payload returns the original ids
//!   with `duplicate: true` and writes nothing.
//! - A replay with a different payload is refused with
//!   `idempotency_conflict` and writes nothing.
//! - A `task_id` must name a task of the row's organization; another
//!   organization's task is refused exactly like a missing one.
//! - **The run fence.** A `run_id` belongs to the principal that first
//!   recorded under it in the organization. Under [`RunFence::Enforced`] a
//!   report attributed to a different principal is refused with `run_fenced`
//!   and writes nothing; the refusal does not say which principal holds the
//!   run. The check reads inside the same write transaction as the insert,
//!   so two writers cannot both pass it. [`RunFence::Waived`] is for a
//!   caller with operator authority.
//!
//! Who the spend is attributed to (the principal), and whether the fence is
//! waived, is decided by the caller of [`record`] (the `cost_record` tool),
//! from the verified caller.

use serde_json::{Value, json};
use ua_core::{UaError, UaResult};
use ua_store::cost_events::{self, CostEventRow};
use ua_store::{EventInput, WriteTx, ledger};

use crate::class::{Billing, Source, event_complete};

/// The ledger channel of a recorded spend event (§5).
pub const CHANNEL_RECORDED: &str = "agent.cost.recorded";

/// The longest accepted idempotency key, label, run id or session id.
const MAX_KEY_CHARS: usize = 256;
const MAX_ID_CHARS: usize = 128;
const MAX_LABEL_CHARS: usize = 200;
/// The largest accepted `attempt`.
const MAX_ATTEMPT: i64 = 1_000_000;

/// Token counts of one event; each must be `>= 0`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tokens {
    pub input: i64,
    pub output: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub reasoning: i64,
}

/// The principal a spend event is attributed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// `agent`, `node`, `user` or `system`.
    pub kind: String,
    /// The stable id (survives renames).
    pub id: String,
    /// The label at record time (informational).
    pub label: String,
}

/// One spend report, validated by [`NewEvent::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEvent {
    pub org_id: String,
    pub principal: Principal,
    pub run_id: Option<String>,
    pub task_id: Option<i64>,
    pub session_id: Option<String>,
    pub attempt: i64,
    pub idempotency_key: String,
    pub source: Source,
    pub billing: Billing,
    pub provider: String,
    pub model: String,
    pub tokens: Tokens,
    /// Integer micro-USD, `None` when the spend is unknown.
    pub cost_microusd: Option<i64>,
    /// As reported. Stored as [`event_complete`]: a report with no dollars on
    /// `api` or `unknown` billing is incomplete.
    pub cost_complete: bool,
}

/// Whether [`record`] enforces the run fence (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunFence {
    /// Refuse a `run_id` that already has a row of another principal in the
    /// organization (`run_fenced`).
    Enforced,
    /// Write whatever principal holds the run: the caller holds operator
    /// authority. Rollups key a run by principal and `run_id`, so such a row
    /// never merges two principals' runs.
    Waived,
}

/// What [`record`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub cost_event_id: String,
    pub ledger_ulid: String,
    /// The key was already recorded with this payload; nothing was written.
    pub duplicate: bool,
}

/// An opaque identifier as the evidence export types it
/// (`[A-Za-z0-9._:-]`, 1..=128 characters), so the run and session ids the
/// ledger event carries export in clear.
fn is_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_CHARS
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// A safe label as the evidence export types it (`[A-Za-z0-9._:@/+-]`,
/// 1..=128 characters here), so a provider or model name exports in clear.
fn is_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_CHARS
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'+' | b'-'))
}

fn printable(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

impl NewEvent {
    /// Refuse a report that cannot be stored or exported as typed.
    pub fn validate(&self) -> UaResult<()> {
        if !printable(&self.idempotency_key, MAX_KEY_CHARS) {
            return Err(UaError::invalid(format!(
                "idempotency_key must be 1..={MAX_KEY_CHARS} printable characters"
            )));
        }
        if !matches!(self.principal.kind.as_str(), "agent" | "node" | "user" | "system") {
            return Err(UaError::invalid("principal_kind must be agent, node, user or system"));
        }
        if !printable(&self.principal.id, MAX_LABEL_CHARS)
            || !printable(&self.principal.label, MAX_LABEL_CHARS)
        {
            return Err(UaError::invalid(format!(
                "principal_id and agent_label must be 1..={MAX_LABEL_CHARS} printable characters"
            )));
        }
        for (name, v) in [("run_id", &self.run_id), ("session_id", &self.session_id)] {
            if let Some(v) = v
                && !is_id(v)
            {
                return Err(UaError::invalid(format!(
                    "{name} must be 1..={MAX_ID_CHARS} characters of letters, digits and . _ : -"
                )));
            }
        }
        if let Some(t) = self.task_id
            && t <= 0
        {
            return Err(UaError::invalid("task_id must be a positive task id"));
        }
        if !(1..=MAX_ATTEMPT).contains(&self.attempt) {
            return Err(UaError::invalid(format!("attempt must be in 1..={MAX_ATTEMPT}")));
        }
        for (name, v) in [("provider", &self.provider), ("model", &self.model)] {
            if !v.is_empty() && !is_label(v) {
                return Err(UaError::invalid(format!(
                    "{name} must be empty or 1..={MAX_ID_CHARS} characters of letters, digits and . _ : @ / + -"
                )));
            }
        }
        let t = self.tokens;
        for (name, v) in [
            ("input_tokens", t.input),
            ("output_tokens", t.output),
            ("cache_read_tokens", t.cache_read),
            ("cache_write_tokens", t.cache_write),
            ("reasoning_tokens", t.reasoning),
        ] {
            if v < 0 {
                return Err(UaError::invalid(format!("{name} must not be negative")));
            }
        }
        if let Some(c) = self.cost_microusd
            && c < 0
        {
            return Err(UaError::invalid("cost must not be negative"));
        }
        Ok(())
    }

    /// The completeness flag as stored ([`event_complete`]).
    pub fn stored_complete(&self) -> bool {
        event_complete(self.billing, self.cost_microusd.is_some(), self.cost_complete)
    }

    /// Whether `row` records this report: every stored field but the row's
    /// own id, time, ledger pairing and informational label.
    fn same_as(&self, row: &CostEventRow) -> bool {
        row.org_id == self.org_id
            && row.principal_kind == self.principal.kind
            && row.principal_id == self.principal.id
            && row.run_id == self.run_id
            && row.task_id == self.task_id
            && row.session_id == self.session_id
            && row.attempt == self.attempt
            && row.idempotency_key == self.idempotency_key
            && row.source == self.source.as_str()
            && row.billing == self.billing.as_str()
            && row.provider == self.provider
            && row.model == self.model
            && row.input_tokens == self.tokens.input
            && row.output_tokens == self.tokens.output
            && row.cache_read_tokens == self.tokens.cache_read
            && row.cache_write_tokens == self.tokens.cache_write
            && row.reasoning_tokens == self.tokens.reasoning
            && row.cost_microusd == self.cost_microusd
            && row.cost_complete == self.stored_complete()
    }

    /// The `agent.cost.recorded` payload: the export allow-list's fields
    /// only (no idempotency key, label or other caller text). An empty
    /// provider or model is `null`; the ledger stamps `actor`.
    fn payload(&self, cost_event_id: &str) -> Value {
        let text = |s: &str| if s.is_empty() { Value::Null } else { Value::from(s) };
        json!({
            "org_id": self.org_id,
            "cost_event_id": cost_event_id,
            "run_id": self.run_id,
            "task_id": self.task_id,
            "session_id": self.session_id,
            "attempt": self.attempt,
            "source": self.source.as_str(),
            "billing": self.billing.as_str(),
            "provider": text(&self.provider),
            "model": text(&self.model),
            "input_tokens": self.tokens.input,
            "output_tokens": self.tokens.output,
            "cache_read_tokens": self.tokens.cache_read,
            "cache_write_tokens": self.tokens.cache_write,
            "reasoning_tokens": self.tokens.reasoning,
            "cost_microusd": self.cost_microusd,
            "cost_complete": self.stored_complete(),
        })
    }
}

/// Record `ev` inside `tx`, attributing the ledger event to `originator`
/// (the calling label; the ledger stamps its verified principal). The run
/// fence is judged against `ev.principal`, the principal the row is
/// attributed to. See the module docs for replay and refusal rules.
pub fn record(tx: &mut WriteTx<'_>, ev: &NewEvent, originator: &str, fence: RunFence) -> UaResult<Recorded> {
    ev.validate()?;
    let org = ev.org_id.as_str();
    if let Some(row) = cost_events::by_idempotency_key(tx, org, &ev.idempotency_key)? {
        if ev.same_as(&row) {
            return Ok(Recorded { cost_event_id: row.id, ledger_ulid: row.ledger_ulid, duplicate: true });
        }
        return Err(UaError::conflict_code(
            "idempotency_conflict",
            "idempotency_key was already recorded in this organization with a different payload; \
             nothing was written (namespace keys by principal and run, e.g. <principal>:<run>:<attempt>)",
        ));
    }
    if fence == RunFence::Enforced
        && let Some(run_id) = ev.run_id.as_deref()
        && cost_events::run_held_by_other(tx, org, run_id, &ev.principal.kind, &ev.principal.id)?
    {
        return Err(UaError::conflict_code(
            "run_fenced",
            "run_id is already in use by another principal in this organization; nothing was written \
             (choose a run id of your own, e.g. prefixed with your principal id)",
        ));
    }
    if let Some(task_id) = ev.task_id
        && !cost_events::task_exists(tx, org, task_id)?
    {
        return Err(UaError::not_found("task_id does not name a task in this organization"));
    }
    let id = cost_events::new_id();
    let event = ledger::append(tx, EventInput::new(org, CHANNEL_RECORDED, ev.payload(&id)).by(originator))?
        .ok_or_else(|| UaError::internal("agent.cost.recorded was not appended"))?;
    let row = CostEventRow {
        id: id.clone(),
        org_id: ev.org_id.clone(),
        principal_kind: ev.principal.kind.clone(),
        principal_id: ev.principal.id.clone(),
        agent_label: ev.principal.label.clone(),
        run_id: ev.run_id.clone(),
        task_id: ev.task_id,
        session_id: ev.session_id.clone(),
        attempt: ev.attempt,
        idempotency_key: ev.idempotency_key.clone(),
        source: ev.source.as_str().to_string(),
        billing: ev.billing.as_str().to_string(),
        provider: ev.provider.clone(),
        model: ev.model.clone(),
        input_tokens: ev.tokens.input,
        output_tokens: ev.tokens.output,
        cache_read_tokens: ev.tokens.cache_read,
        cache_write_tokens: ev.tokens.cache_write,
        reasoning_tokens: ev.tokens.reasoning,
        cost_microusd: ev.cost_microusd,
        cost_complete: ev.stored_complete(),
        recorded_at: ua_core::time::now(),
        ledger_ulid: event.ulid.clone(),
    };
    cost_events::insert(tx, &row)?;
    Ok(Recorded { cost_event_id: id, ledger_ulid: event.ulid, duplicate: false })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev() -> NewEvent {
        NewEvent {
            org_id: "default".into(),
            principal: Principal { kind: "agent".into(), id: "agent-1".into(), label: "builder-1".into() },
            run_id: Some("run-1".into()),
            task_id: None,
            session_id: None,
            attempt: 1,
            idempotency_key: "agent-1:run-1:1".into(),
            source: Source::HarnessReported,
            billing: Billing::Api,
            provider: "anthropic".into(),
            model: "model-a".into(),
            tokens: Tokens::default(),
            cost_microusd: Some(10),
            cost_complete: true,
        }
    }

    #[test]
    fn validation_refuses_what_cannot_be_stored_or_exported() {
        assert!(ev().validate().is_ok());
        type Edit = Box<dyn Fn(&mut NewEvent)>;
        let bad: Vec<Edit> = vec![
            Box::new(|e| e.idempotency_key = " ".into()),
            Box::new(|e| e.idempotency_key = "a\nb".into()),
            Box::new(|e| e.idempotency_key = "k".repeat(257)),
            Box::new(|e| e.principal.kind = "robot".into()),
            Box::new(|e| e.principal.id = String::new()),
            Box::new(|e| e.run_id = Some("has space".into())),
            Box::new(|e| e.session_id = Some(String::new())),
            Box::new(|e| e.task_id = Some(0)),
            Box::new(|e| e.attempt = 0),
            Box::new(|e| e.model = "model with spaces".into()),
            Box::new(|e| e.tokens.output = -1),
            Box::new(|e| e.cost_microusd = Some(-1)),
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut e = ev();
            f(&mut e);
            assert!(e.validate().is_err(), "case {i}");
        }
    }

    #[test]
    fn unpriced_api_reports_are_stored_incomplete() {
        let mut e = ev();
        e.cost_microusd = None;
        assert!(!e.stored_complete());
        e.billing = Billing::Subscription;
        assert!(e.stored_complete());
        assert_eq!(e.payload("01J0000000000000000000000")["cost_complete"], json!(true));
        e.provider = String::new();
        assert_eq!(e.payload("x")["provider"], Value::Null);
    }
}
