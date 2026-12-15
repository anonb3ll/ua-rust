//! Usage sources, billing kinds and cost classes (`docs/cost-ledger.md`
//! §3.2, §3.3), and the per-run state that makes two of them sticky.
//!
//! A run's class is decided over **every** event recorded for it, not the
//! last one:
//!
//! - **Sticky incompleteness.** Once any event of a run reports no dollar
//!   figure, or reports `cost_complete: false`, the run stays incomplete
//!   (`unknown_cost`) whatever later events say. Missing telemetry never
//!   becomes `$0`.
//! - **Sticky `api` billing.** Once any event of a run is billed `api`, the
//!   run is an `api` run: a later `subscription` or `local` report cannot
//!   exempt the spend already recorded, and its own reported dollars count.
//!
//! The effective billing of a run is the most chargeable billing any of its
//! events reported: `api`, then `unknown`, then `subscription`, then `local`.

use ua_core::{UaError, UaResult};

/// Where a usage report came from (§3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// Parsed by the hub or a node executor from harness output.
    ExecutorParsed,
    /// Reported by an interactive harness session or hook.
    HarnessReported,
    /// Emitted by a governed gateway metering calls directly.
    GatewayReported,
    /// An operator-entered adjustment (operator only).
    ManualReconcile,
}

impl Source {
    pub const ALL: [Source; 4] =
        [Source::ExecutorParsed, Source::HarnessReported, Source::GatewayReported, Source::ManualReconcile];

    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Source::ExecutorParsed => "executor_parsed",
            Source::HarnessReported => "harness_reported",
            Source::GatewayReported => "gateway_reported",
            Source::ManualReconcile => "manual_reconcile",
        }
    }

    /// The source a stored value names.
    pub fn parse(s: &str) -> UaResult<Self> {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == s)
            .ok_or_else(|| UaError::invalid(format!("unknown cost source {s:?}")))
    }
}

/// How the spend is billed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Billing {
    /// Metered API usage: dollars are charged.
    Api,
    /// A seat or subscription login: `$0` charged, tokens tracked.
    Subscription,
    /// Local model inference: `$0` by definition.
    Local,
    /// Not known: treated as possibly metered (never `$0`).
    Unknown,
}

impl Billing {
    pub const ALL: [Billing; 4] = [Billing::Api, Billing::Subscription, Billing::Local, Billing::Unknown];

    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Billing::Api => "api",
            Billing::Subscription => "subscription",
            Billing::Local => "local",
            Billing::Unknown => "unknown",
        }
    }

    /// The billing a stored value names.
    pub fn parse(s: &str) -> UaResult<Self> {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == s)
            .ok_or_else(|| UaError::invalid(format!("unknown billing {s:?}")))
    }

    /// Whether a dollar figure is owed for this billing: `api` and
    /// `unknown`. A `subscription` or `local` event is complete without one.
    pub fn needs_dollars(self) -> bool {
        matches!(self, Billing::Api | Billing::Unknown)
    }
}

/// The mutually exclusive class of a run (§3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CostClass {
    /// `api` billing, every event priced and complete: charged exactly.
    Priced,
    /// `api` with any unpriced or incomplete event, or `unknown` billing.
    UnknownCost,
    /// `subscription` billing: `$0`, tokens tracked.
    Subscription,
    /// `local` billing: `$0`.
    Local,
}

impl CostClass {
    pub const ALL: [CostClass; 4] =
        [CostClass::Priced, CostClass::UnknownCost, CostClass::Subscription, CostClass::Local];

    /// The reported spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            CostClass::Priced => "priced",
            CostClass::UnknownCost => "unknown_cost",
            CostClass::Subscription => "subscription",
            CostClass::Local => "local",
        }
    }
}

/// Whether an event's dollar figure is complete, as stored: the reporter
/// said so **and** a figure is present where one is owed
/// ([`Billing::needs_dollars`]). `cost_record` stores this, so a report
/// with no dollars on `api` billing is recorded as incomplete.
pub fn event_complete(billing: Billing, has_cost: bool, reported_complete: bool) -> bool {
    reported_complete && (has_cost || !billing.needs_dollars())
}

/// The class-deciding state of one run, folded over all of its events in
/// any order ([`RunState::observe`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunState {
    api: bool,
    unknown: bool,
    subscription: bool,
    /// Every event so far reported a dollar figure and called it complete.
    fully_priced: bool,
    /// Every event so far was recorded complete (`cost_complete = 1`),
    /// whatever its billing.
    all_complete: bool,
}

impl Default for RunState {
    fn default() -> Self {
        Self { api: false, unknown: false, subscription: false, fully_priced: true, all_complete: true }
    }
}

impl RunState {
    /// Fold one event in. Order does not matter: both sticky properties are
    /// monotone (an `or` of billings, an `and` of completeness).
    pub fn observe(&mut self, billing: Billing, has_cost: bool, cost_complete: bool) {
        match billing {
            Billing::Api => self.api = true,
            Billing::Unknown => self.unknown = true,
            Billing::Subscription => self.subscription = true,
            Billing::Local => {}
        }
        self.fully_priced &= has_cost && cost_complete;
        self.all_complete &= cost_complete;
    }

    /// The run's effective billing: the most chargeable one observed.
    pub fn billing(&self) -> Billing {
        if self.api {
            Billing::Api
        } else if self.unknown {
            Billing::Unknown
        } else if self.subscription {
            Billing::Subscription
        } else {
            Billing::Local
        }
    }

    /// The run's class. An `api` run is priced only when every event was
    /// priced and complete; this includes events first reported under
    /// another billing, whose spend is now owed.
    pub fn class(&self) -> CostClass {
        match self.billing() {
            Billing::Api if self.fully_priced => CostClass::Priced,
            Billing::Api | Billing::Unknown => CostClass::UnknownCost,
            Billing::Subscription => CostClass::Subscription,
            Billing::Local => CostClass::Local,
        }
    }

    /// Whether the run's spend is fully known: not `unknown_cost`, and no
    /// event of the run was recorded incomplete. The second half is sticky
    /// whatever the billing (§3.2, invariant 1): a `subscription` or `local`
    /// run with an event recorded `cost_complete = 0` stays incomplete,
    /// though it still charges `$0`.
    pub fn cost_complete(&self) -> bool {
        self.all_complete && self.class() != CostClass::UnknownCost
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(events: &[(Billing, bool, bool)]) -> RunState {
        let mut s = RunState::default();
        for &(b, has, complete) in events {
            s.observe(b, has, complete);
        }
        s
    }

    #[test]
    fn spellings_round_trip() {
        for s in Source::ALL {
            assert_eq!(Source::parse(s.as_str()).unwrap(), s);
        }
        for b in Billing::ALL {
            assert_eq!(Billing::parse(b.as_str()).unwrap(), b);
        }
        assert!(Billing::parse("API").is_err());
        assert!(Source::parse("manual").is_err());
    }

    #[test]
    fn single_events_take_their_class() {
        use Billing::*;
        assert_eq!(run(&[(Api, true, true)]).class(), CostClass::Priced);
        assert_eq!(run(&[(Api, false, false)]).class(), CostClass::UnknownCost);
        assert_eq!(run(&[(Api, true, false)]).class(), CostClass::UnknownCost);
        assert_eq!(run(&[(Unknown, true, true)]).class(), CostClass::UnknownCost);
        assert_eq!(run(&[(Subscription, false, true)]).class(), CostClass::Subscription);
        assert_eq!(run(&[(Local, false, true)]).class(), CostClass::Local);
    }

    #[test]
    fn incompleteness_is_sticky_in_any_order() {
        use Billing::*;
        let a = (Api, true, true);
        let gap = (Api, true, false);
        for events in [[a, gap, a], [gap, a, a], [a, a, gap]] {
            let s = run(&events);
            assert_eq!(s.class(), CostClass::UnknownCost, "{events:?}");
            assert!(!s.cost_complete());
        }
        assert!(run(&[a, a, a]).cost_complete());
    }

    #[test]
    fn api_billing_is_sticky_against_later_subscription_or_local_reports() {
        use Billing::*;
        for later in [Subscription, Local] {
            let s = run(&[(Api, true, true), (later, true, true)]);
            assert_eq!(s.billing(), Api, "{later:?}");
            assert_eq!(s.class(), CostClass::Priced);
            // A later report with no dollars leaves the api run unpriced.
            let s = run(&[(Api, true, true), (later, false, true)]);
            assert_eq!(s.class(), CostClass::UnknownCost, "{later:?}");
            // And an earlier one too: order does not matter.
            let s = run(&[(later, false, true), (Api, true, true)]);
            assert_eq!(s.billing(), Api);
            assert_eq!(s.class(), CostClass::UnknownCost);
        }
        assert_eq!(run(&[(Subscription, false, true), (Local, false, true)]).billing(), Subscription);
    }

    #[test]
    fn an_explicitly_incomplete_subscription_or_local_run_stays_incomplete() {
        use Billing::*;
        for b in [Subscription, Local] {
            let s = run(&[(b, false, true), (b, false, false), (b, false, true)]);
            assert_eq!(s.class(), if b == Subscription { CostClass::Subscription } else { CostClass::Local });
            assert!(!s.cost_complete(), "{b:?}");
            assert!(run(&[(b, false, true)]).cost_complete(), "{b:?}");
        }
        assert_eq!(run(&[(Subscription, false, true), (Unknown, true, true)]).billing(), Unknown);
    }

    #[test]
    fn stored_completeness_needs_dollars_where_they_are_owed() {
        use Billing::*;
        assert!(!event_complete(Api, false, true));
        assert!(!event_complete(Unknown, false, true));
        assert!(event_complete(Api, true, true));
        assert!(!event_complete(Api, true, false));
        assert!(event_complete(Subscription, false, true));
        assert!(event_complete(Local, false, true));
        assert!(!event_complete(Local, false, false));
    }
}
