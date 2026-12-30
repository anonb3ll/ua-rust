//! In-memory request, write and in-flight budgets for one organization
//! (`docs/organization-limits.md`, step 1; task #3452).
//!
//! This module is the accounting only. Nothing constructs a [`Controller`]
//! unless limits are explicitly enabled, so a hub without them holds no
//! permit, counter or bucket. A [`Permit`] grants no authority: profile,
//! policy and approval checks run unchanged for an admitted call.
//!
//! One controller serves one process. Counters are not shared between
//! processes, so the caller that enables limits must hold the exclusive
//! serving lock on the database first.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ua_core::{Caller, PrincipalKind, UaError};

/// The reason code of every capacity refusal.
pub const ORGANIZATION_LIMITED: &str = "organization_limited";

/// The reason code of a call refused because limits are configured and the
/// hub cannot enforce them.
pub const ORGANIZATION_LIMITS_UNAVAILABLE: &str = "organization_limits_unavailable";

/// One token, counted in billionths: a rate of one per second is one unit per
/// nanosecond, so a refill is exact whatever the time between two calls.
const TOKEN: u64 = 1_000_000_000;

/// The largest rate, burst or slot count a ceiling may name.
pub const MAX_CEILING: u32 = 1_000_000;

/// The most organizations one controller tracks. An organization past it is
/// refused rather than admitted without a budget.
pub const MAX_ORGANIZATIONS: usize = 100_000;

/// The budgets of one organization. Every field is at least 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ceilings {
    /// Requests refilled each second.
    pub requests_per_second: u32,
    /// The most requests that can be spent at once.
    pub request_burst: u32,
    /// Writes refilled each second. A write spends a request as well.
    pub writes_per_second: u32,
    /// The most writes that can be spent at once.
    pub write_burst: u32,
    /// Calls that may be running at once, writes included.
    pub in_flight: u32,
    /// Writes that may be running at once.
    pub writes_in_flight: u32,
}

impl Ceilings {
    /// Refuse a ceiling that could never admit a call or that lets writes
    /// exceed the budget they are part of.
    pub fn validate(&self) -> Result<(), UaError> {
        let all = [
            ("requests_per_second", self.requests_per_second),
            ("request_burst", self.request_burst),
            ("writes_per_second", self.writes_per_second),
            ("write_burst", self.write_burst),
            ("in_flight", self.in_flight),
            ("writes_in_flight", self.writes_in_flight),
        ];
        for (name, value) in all {
            if value == 0 || value > MAX_CEILING {
                return Err(UaError::invalid(format!(
                    "organization limit {name} must be between 1 and {MAX_CEILING}"
                )));
            }
        }
        let within = [
            ("writes_per_second", self.writes_per_second, "requests_per_second", self.requests_per_second),
            ("write_burst", self.write_burst, "request_burst", self.request_burst),
            ("writes_in_flight", self.writes_in_flight, "in_flight", self.in_flight),
        ];
        for (name, value, outer_name, outer) in within {
            if value > outer {
                return Err(UaError::invalid(format!(
                    "organization limit {name} cannot exceed {outer_name}"
                )));
            }
        }
        Ok(())
    }

    /// The tightest of two ceilings in every dimension. An organization's
    /// own setting can lower the operator's ceiling and never raise it.
    #[must_use]
    pub fn tightest(self, other: Self) -> Self {
        Self {
            requests_per_second: self.requests_per_second.min(other.requests_per_second),
            request_burst: self.request_burst.min(other.request_burst),
            writes_per_second: self.writes_per_second.min(other.writes_per_second),
            write_burst: self.write_burst.min(other.write_burst),
            in_flight: self.in_flight.min(other.in_flight),
            writes_in_flight: self.writes_in_flight.min(other.writes_in_flight),
        }
    }
}

/// The operator's ceiling and each organization's tighter setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Applies to every organization.
    pub ceiling: Ceilings,
    /// Tighter settings by organization id. Each is combined with
    /// [`Self::ceiling`] through [`Ceilings::tightest`].
    pub organizations: BTreeMap<String, Ceilings>,
}

impl Settings {
    fn validate(&self) -> Result<(), UaError> {
        self.ceiling.validate()?;
        self.organizations.values().try_for_each(Ceilings::validate)
    }

    fn effective(&self, org_id: &str) -> Ceilings {
        match self.organizations.get(org_id) {
            Some(own) => self.ceiling.tightest(*own),
            None => self.ceiling,
        }
    }
}

/// The budget a refusal names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resource {
    /// The request token bucket.
    Requests,
    /// The write token bucket.
    Writes,
    /// Calls running at once.
    InFlight,
    /// Writes running at once.
    WritesInFlight,
    /// The controller already tracks [`MAX_ORGANIZATIONS`].
    Organizations,
}

impl Resource {
    /// The spelling in a refusal body and in counters.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requests => "requests",
            Self::Writes => "writes",
            Self::InFlight => "in_flight",
            Self::WritesInFlight => "writes_in_flight",
            Self::Organizations => "organizations",
        }
    }
}

/// Whether a call can change stored state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    /// Spends a request and holds a call slot.
    Read,
    /// Also spends a write and holds a write slot.
    Write,
}

/// A capacity refusal. Nothing was debited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The first exhausted budget.
    pub resource: Resource,
    /// Whole seconds before a retry can succeed, at least 1. For a slot it
    /// is a hint: the slot frees when a running call ends.
    pub retry_after_seconds: u64,
}

impl Refusal {
    /// The fields every transport returns for this refusal.
    pub fn details(&self) -> Value {
        json!({
            "resource": self.resource.as_str(),
            "retry_after_seconds": self.retry_after_seconds,
        })
    }

    /// The structured tool error. It names no other organization.
    pub fn to_error(&self) -> UaError {
        UaError::denied_with_details(
            ORGANIZATION_LIMITED,
            format!(
                "the organization's {} budget is used up; retry in {} s",
                self.resource.as_str(),
                self.retry_after_seconds
            ),
            self.details(),
        )
    }
}

/// A monotonic time source, so tests can move time themselves.
pub trait Clock: Send + Sync {
    /// Time since an arbitrary fixed origin. Never goes backwards.
    fn now(&self) -> Duration;
}

struct SystemClock(Instant);

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

#[derive(Default)]
struct Bucket {
    /// Requests and writes left, in units of 1/[`TOKEN`].
    requests: u64,
    write_tokens: u64,
    refilled_at: Duration,
    calls: u32,
    writes: u32,
    refused: BTreeMap<Resource, u64>,
}

impl Bucket {
    /// Add what accrued since the last refill, up to the bursts. Also
    /// clamps to a burst that a reload lowered.
    fn refill(&mut self, now: Duration, c: &Ceilings) {
        let elapsed = now.saturating_sub(self.refilled_at);
        // Never back: time already credited must not be credited again.
        self.refilled_at = self.refilled_at.max(now);
        let ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let add = |have: u64, per_second: u32, burst: u32| {
            // TOKEN units per token and as many nanoseconds per second cancel out.
            have.saturating_add(ns.saturating_mul(u64::from(per_second))).min(u64::from(burst) * TOKEN)
        };
        self.requests = add(self.requests, c.requests_per_second, c.request_burst);
        self.write_tokens = add(self.write_tokens, c.writes_per_second, c.write_burst);
    }
}

/// Whole seconds until one token is available, rounded up, at least 1. No
/// rate is below one a second, so this is 1 for every budget, and a call that
/// is short of two waits no longer than for one.
fn seconds_until_token(have: u64, per_second: u32) -> u64 {
    let short = TOKEN.saturating_sub(have);
    short.div_ceil(u64::from(per_second) * TOKEN).max(1)
}

struct State {
    settings: Settings,
    revision: u64,
    buckets: BTreeMap<String, Bucket>,
}

struct Inner {
    clock: Arc<dyn Clock>,
    /// When the controller was built. A bucket first used later has
    /// accrued from here, so no organization starts with a full burst.
    started: Duration,
    state: Mutex<State>,
}

impl Inner {
    /// A panic while the lock is held cannot corrupt the counters: every
    /// update is completed before anything that can panic runs.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The per-organization budgets of one serving process.
#[derive(Clone)]
pub struct Controller {
    inner: Arc<Inner>,
}

/// What a permit was issued for. The operation does not decide what it
/// covers: one request holds one permit, and the calls its caller makes inside
/// it ride on that permit whatever they are named (see [`Permit::covers`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Binding {
    org_id: String,
    label: String,
    principal: Option<(PrincipalKind, String)>,
    operation: String,
    work: Work,
}

/// A held request and call slot. It is never built from request data and is
/// neither `Clone` nor serializable; share it behind an [`Arc`] with work
/// that can outlive the client. Dropping it returns the slot exactly once.
/// The request token it spent is never refunded.
pub struct Permit {
    inner: Arc<Inner>,
    binding: Binding,
    /// The slot is back, by [`Permit::release`] or by the drop.
    released: AtomicBool,
}

impl std::fmt::Debug for Permit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Permit").field("binding", &self.binding).finish_non_exhaustive()
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.release();
    }
}

impl Permit {
    /// Return the slot now, whoever still shares the permit, which covers
    /// nothing from here on: for work that is done and only waits.
    pub(crate) fn release(&self) {
        if self.released.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut state = self.inner.lock();
        if let Some(bucket) = state.buckets.get_mut(&self.binding.org_id) {
            bucket.calls = bucket.calls.saturating_sub(1);
            if self.binding.work == Work::Write {
                bucket.writes = bucket.writes.saturating_sub(1);
            }
        }
    }

    /// Whether this permit was issued for `operation`, and not for a request
    /// that `operation` is a part of.
    pub(crate) fn is_for(&self, operation: &str) -> bool {
        self.binding.operation == operation
    }

    /// Whether a call by `caller` inside the work this permit was taken for
    /// needs no permit of its own: `controller` issued it, to the same
    /// organization, label and verified principal, it holds at least as much
    /// and its slot is not released. A read permit never covers a write.
    pub fn covers(&self, controller: &Controller, caller: &Caller, work: Work) -> bool {
        Arc::ptr_eq(&self.inner, &controller.inner)
            && !self.released.load(Ordering::SeqCst)
            && self.binding.org_id == caller.org_id
            && self.binding.label == caller.label
            && self.binding.principal == principal_of(caller)
            && (self.binding.work == Work::Write || work == Work::Read)
    }

    /// The organization that pays for this permit.
    pub fn org_id(&self) -> &str {
        &self.binding.org_id
    }
}

fn principal_of(caller: &Caller) -> Option<(PrincipalKind, String)> {
    Some((caller.principal_kind?, caller.principal_id.clone()?))
}

/// One organization's refusal counts, for its own doctor and metrics view.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Usage {
    /// The configuration revision the counts were read under.
    pub revision: u64,
    /// Calls running now.
    pub in_flight: u32,
    /// Writes running now.
    pub writes_in_flight: u32,
    /// Refusals since the process started, by budget.
    pub refused: BTreeMap<&'static str, u64>,
}

impl Controller {
    /// Build a controller on the system's monotonic clock. Every bucket
    /// starts empty and fills at its configured rate.
    pub fn new(settings: Settings) -> Result<Self, UaError> {
        Self::with_clock(settings, Arc::new(SystemClock(Instant::now())))
    }

    /// Build a controller on a given clock.
    pub fn with_clock(settings: Settings, clock: Arc<dyn Clock>) -> Result<Self, UaError> {
        settings.validate()?;
        let state = State { settings, revision: 1, buckets: BTreeMap::new() };
        let started = clock.now();
        Ok(Self { inner: Arc::new(Inner { clock, started, state: Mutex::new(state) }) })
    }

    /// Replace the settings. An invalid replacement is refused and the last
    /// valid settings stay in force. Held permits are kept; tokens above a
    /// lowered burst are dropped at the next acquisition and calls above a
    /// lowered slot count drain as they end. No bucket is refilled.
    pub fn reload(&self, settings: Settings) -> Result<u64, UaError> {
        settings.validate()?;
        let mut state = self.inner.lock();
        if state.settings != settings {
            state.settings = settings;
            state.revision += 1;
        }
        Ok(state.revision)
    }

    /// Take one request (and one write, for [`Work::Write`]) together with
    /// the matching slots, or refuse without debiting anything. Never
    /// waits. The organization comes from the verified caller only.
    pub fn try_acquire(&self, caller: &Caller, operation: &str, work: Work) -> Result<Permit, Refusal> {
        let mut guard = self.inner.lock();
        // Read under the lock, so refills see time in the order they run.
        let now = self.inner.clock.now();
        let state = &mut *guard;
        let ceilings = state.settings.effective(&caller.org_id);
        if !state.buckets.contains_key(&caller.org_id) {
            if state.buckets.len() >= MAX_ORGANIZATIONS {
                return Err(Refusal { resource: Resource::Organizations, retry_after_seconds: 60 });
            }
            let empty = Bucket { refilled_at: self.inner.started, ..Bucket::default() };
            state.buckets.insert(caller.org_id.clone(), empty);
        }
        let Some(bucket) = state.buckets.get_mut(&caller.org_id) else {
            return Err(Refusal { resource: Resource::Organizations, retry_after_seconds: 60 });
        };
        bucket.refill(now, &ceilings);
        let write = work == Work::Write;
        let refusal = if bucket.requests < TOKEN {
            Some((Resource::Requests, seconds_until_token(bucket.requests, ceilings.requests_per_second)))
        } else if write && bucket.write_tokens < TOKEN {
            Some((Resource::Writes, seconds_until_token(bucket.write_tokens, ceilings.writes_per_second)))
        } else if bucket.calls >= ceilings.in_flight {
            Some((Resource::InFlight, 1))
        } else if write && bucket.writes >= ceilings.writes_in_flight {
            Some((Resource::WritesInFlight, 1))
        } else {
            None
        };
        if let Some((resource, retry_after_seconds)) = refusal {
            let count = bucket.refused.entry(resource).or_default();
            *count = count.saturating_add(1);
            return Err(Refusal { resource, retry_after_seconds });
        }
        bucket.requests -= TOKEN;
        bucket.calls += 1;
        if write {
            bucket.write_tokens -= TOKEN;
            bucket.writes += 1;
        }
        Ok(Permit {
            inner: self.inner.clone(),
            binding: Binding {
                org_id: caller.org_id.clone(),
                label: caller.label.clone(),
                principal: principal_of(caller),
                operation: operation.to_string(),
                work,
            },
            released: AtomicBool::new(false),
        })
    }

    /// The caller's own organization's counts. There is no way to read
    /// another organization's.
    pub fn usage(&self, caller: &Caller) -> Usage {
        let state = self.inner.lock();
        let bucket = state.buckets.get(&caller.org_id);
        Usage {
            revision: state.revision,
            in_flight: bucket.map_or(0, |b| b.calls),
            writes_in_flight: bucket.map_or(0, |b| b.writes),
            refused: bucket
                .map(|b| b.refused.iter().map(|(r, n)| (r.as_str(), *n)).collect())
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::sync::{OnceLock, Weak};
    use ua_core::ActorKind;
    use ua_core::identity::Transport;

    /// Microseconds, moved only by a test.
    #[derive(Default)]
    struct FakeClock(AtomicU64);

    impl FakeClock {
        fn advance_ms(&self, ms: u64) {
            self.advance_us(ms * 1_000);
        }

        fn advance_us(&self, us: u64) {
            self.0.fetch_add(us, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            Duration::from_micros(self.0.load(Ordering::SeqCst))
        }
    }

    // The first experiment in docs/organization-limits.md.
    const TRIAL: Ceilings = Ceilings {
        requests_per_second: 4,
        request_burst: 8,
        writes_per_second: 3,
        write_burst: 4,
        in_flight: 4,
        writes_in_flight: 2,
    };

    fn caller(org: &str, label: &str) -> Caller {
        Caller {
            kind: ActorKind::Agent,
            enforce_profile: true,
            org_id: org.into(),
            principal_kind: Some(PrincipalKind::Agent),
            principal_id: Some(format!("{org}-{label}-id")),
            ..Caller::local(label, Transport::Http)
        }
    }

    fn controller(settings: Settings) -> (Controller, Arc<FakeClock>) {
        // A clock far from its origin: a bucket must still start empty.
        let clock = Arc::new(FakeClock(AtomicU64::new(86_400_000_000)));
        (Controller::with_clock(settings, clock.clone()).unwrap(), clock)
    }

    fn trial() -> (Controller, Arc<FakeClock>) {
        controller(Settings { ceiling: TRIAL, organizations: BTreeMap::new() })
    }

    fn refused(c: &Controller, who: &Caller, work: Work) -> Refusal {
        c.try_acquire(who, "task_list", work).unwrap_err()
    }

    #[test]
    fn buckets_start_empty_and_fill_to_the_burst() {
        let (c, clock) = trial();
        let a = caller("org-a", "builder");
        assert_eq!(
            refused(&c, &a, Work::Read),
            Refusal { resource: Resource::Requests, retry_after_seconds: 1 }
        );
        clock.advance_ms(250);
        drop(c.try_acquire(&a, "task_list", Work::Read).unwrap());
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::Requests);
        // An hour idle fills to the burst of eight and no further.
        clock.advance_ms(3_600_000);
        for _ in 0..8 {
            drop(c.try_acquire(&a, "task_list", Work::Read).unwrap());
        }
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::Requests);
    }

    #[test]
    fn a_write_needs_both_budgets_and_a_refusal_debits_neither() {
        let (c, clock) = trial();
        let a = caller("org-a", "builder");
        clock.advance_ms(10_000);
        for _ in 0..4 {
            drop(c.try_acquire(&a, "task_add", Work::Write).unwrap());
        }
        // Four requests are left, and no write.
        for _ in 0..3 {
            assert_eq!(
                refused(&c, &a, Work::Write),
                Refusal { resource: Resource::Writes, retry_after_seconds: 1 }
            );
        }
        for _ in 0..4 {
            drop(c.try_acquire(&a, "task_list", Work::Read).unwrap());
        }
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::Requests);
        assert_eq!(c.usage(&a).refused, BTreeMap::from([("requests", 1), ("writes", 3)]));
    }

    #[test]
    fn slots_are_held_until_drop_and_writes_have_fewer() {
        let (c, clock) = trial();
        let a = caller("org-a", "builder");
        clock.advance_ms(10_000);
        let w1 = c.try_acquire(&a, "task_add", Work::Write).unwrap();
        let _w2 = c.try_acquire(&a, "task_add", Work::Write).unwrap();
        assert_eq!(
            refused(&c, &a, Work::Write),
            Refusal { resource: Resource::WritesInFlight, retry_after_seconds: 1 }
        );
        let _r1 = c.try_acquire(&a, "task_list", Work::Read).unwrap();
        let r2 = Arc::new(c.try_acquire(&a, "task_list", Work::Read).unwrap());
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::InFlight);
        assert_eq!((c.usage(&a).in_flight, c.usage(&a).writes_in_flight), (4, 2));
        // Work that outlives its client keeps the slot through a shared guard.
        let detached = r2.clone();
        drop(r2);
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::InFlight);
        drop(detached);
        drop(c.try_acquire(&a, "task_list", Work::Read).unwrap());
        drop(w1);
        drop(c.try_acquire(&a, "task_add", Work::Write).unwrap());
        assert_eq!((c.usage(&a).in_flight, c.usage(&a).writes_in_flight), (2, 1));
    }

    #[test]
    fn a_slot_is_returned_when_the_holder_panics() {
        let (c, clock) = trial();
        let a = caller("org-a", "builder");
        clock.advance_ms(10_000);
        let permit = c.try_acquire(&a, "task_add", Work::Write).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = permit;
            panic!("worker failed");
        }));
        assert!(result.is_err());
        assert_eq!((c.usage(&a).in_flight, c.usage(&a).writes_in_flight), (0, 0));
    }

    #[test]
    fn organizations_do_not_share_budgets_or_counts() {
        let (c, clock) = trial();
        let (a, a2, b) =
            (caller("org-a", "builder"), caller("org-a", "reviewer"), caller("org-b", "builder"));
        clock.advance_ms(10_000);
        // Two credentials of one organization draw on one budget.
        let held: Vec<_> = (0..4)
            .map(|i| c.try_acquire(if i % 2 == 0 { &a } else { &a2 }, "task_list", Work::Read).unwrap())
            .collect();
        assert_eq!(refused(&c, &a2, Work::Read).resource, Resource::InFlight);
        let b_held: Vec<_> = (0..4).map(|_| c.try_acquire(&b, "task_list", Work::Read).unwrap()).collect();
        assert_eq!(c.usage(&b).refused, BTreeMap::new());
        assert_eq!(c.usage(&a).refused, BTreeMap::from([("in_flight", 1)]));
        drop((held, b_held));
    }

    #[test]
    fn last_slot_goes_to_exactly_one_of_many_threads() {
        let (c, clock) = trial();
        clock.advance_ms(10_000);
        let _three: Vec<_> = (0..3)
            .map(|_| c.try_acquire(&caller("org-a", "builder"), "task_list", Work::Read).unwrap())
            .collect();
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (c, barrier) = (c.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    c.try_acquire(&caller("org-a", "builder"), "task_list", Work::Read)
                })
            })
            .collect();
        let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    }

    #[test]
    fn an_organization_can_tighten_the_ceiling_and_never_raise_it() {
        let own = Ceilings { in_flight: 1, writes_in_flight: 1, request_burst: 100, ..TRIAL };
        let (c, clock) =
            controller(Settings { ceiling: TRIAL, organizations: BTreeMap::from([("org-a".into(), own)]) });
        let a = caller("org-a", "builder");
        clock.advance_ms(3_600_000);
        let held = c.try_acquire(&a, "task_list", Work::Read).unwrap();
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::InFlight);
        drop(held);
        // The operator's burst of eight still applies: one is spent already.
        for _ in 0..7 {
            drop(c.try_acquire(&a, "task_list", Work::Read).unwrap());
        }
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::Requests);
    }

    #[test]
    fn reload_clamps_tokens_keeps_permits_and_survives_a_bad_setting() {
        let (c, clock) = trial();
        let a = caller("org-a", "builder");
        clock.advance_ms(10_000);
        let held: Vec<_> = (0..3).map(|_| c.try_acquire(&a, "task_list", Work::Read).unwrap()).collect();
        let bad = Ceilings { writes_in_flight: 9, ..TRIAL };
        assert!(c.reload(Settings { ceiling: bad, organizations: BTreeMap::new() }).is_err());
        assert_eq!(c.usage(&a).revision, 1);
        let tight = Ceilings { request_burst: 2, write_burst: 2, in_flight: 2, ..TRIAL };
        assert_eq!(c.reload(Settings { ceiling: tight, organizations: BTreeMap::new() }).unwrap(), 2);
        // Three calls run above the new cap of two: nothing is evicted and
        // nothing new is admitted until they drain.
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::InFlight);
        drop(held);
        // Five tokens were left; the new burst keeps two.
        for _ in 0..2 {
            drop(c.try_acquire(&a, "task_list", Work::Read).unwrap());
        }
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::Requests);
        // The same settings again are not a new revision.
        assert_eq!(c.reload(Settings { ceiling: tight, organizations: BTreeMap::new() }).unwrap(), 2);
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        let slow = Ceilings {
            requests_per_second: 1,
            request_burst: 1,
            writes_per_second: 1,
            write_burst: 1,
            ..TRIAL
        };
        let (c, clock) = controller(Settings { ceiling: slow, organizations: BTreeMap::new() });
        let a = caller("org-a", "builder");
        assert_eq!(refused(&c, &a, Work::Read).retry_after_seconds, 1);
        clock.advance_ms(999);
        assert_eq!(refused(&c, &a, Work::Read).retry_after_seconds, 1);
        assert_eq!(seconds_until_token(0, 1), 1);
        assert_eq!(seconds_until_token(TOKEN - 1, 4), 1);
    }

    #[test]
    fn a_write_short_of_both_budgets_succeeds_after_the_stated_wait() {
        let own = Ceilings { writes_per_second: 1, ..TRIAL };
        let (c, clock) =
            controller(Settings { ceiling: TRIAL, organizations: BTreeMap::from([("org-a".into(), own)]) });
        let a = caller("org-a", "builder");
        clock.advance_ms(10_000);
        for work in [Work::Write, Work::Read] {
            for _ in 0..4 {
                drop(c.try_acquire(&a, "task_add", work).unwrap());
            }
        }
        let refusal = refused(&c, &a, Work::Write);
        assert_eq!(refusal.resource, Resource::Requests);
        clock.advance_ms(refusal.retry_after_seconds * 1_000);
        drop(c.try_acquire(&a, "task_add", Work::Write).unwrap());
    }

    #[test]
    fn steps_shorter_than_a_millisecond_deliver_the_whole_rate() {
        for (work, per_second) in [(Work::Read, 4), (Work::Write, 3)] {
            let (c, clock) = trial();
            let a = caller("org-a", "builder");
            let (mut elapsed_us, mut admitted) = (0, 0_u64);
            while elapsed_us < 10_000_000 {
                clock.advance_us(300);
                elapsed_us += 300;
                admitted += u64::from(c.try_acquire(&a, "task_list", work).is_ok());
            }
            let want = per_second * 10;
            assert!(admitted.abs_diff(want) <= 1, "{work:?}: {admitted} admitted, {want} accrued");
        }
    }

    #[test]
    fn a_clock_that_steps_back_credits_nothing_twice() {
        let (c, clock) = trial();
        let a = caller("org-a", "builder");
        clock.advance_ms(250);
        drop(c.try_acquire(&a, "task_list", Work::Read).unwrap());
        let mark = || c.inner.lock().buckets["org-a"].refilled_at;
        let (at, latest) = (clock.0.load(Ordering::SeqCst), mark());
        clock.0.store(at - 250_000, Ordering::SeqCst);
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::Requests);
        assert_eq!(mark(), latest, "the mark moved back");
        // The same quarter second again is not new time.
        clock.0.store(at, Ordering::SeqCst);
        assert_eq!(refused(&c, &a, Work::Read).resource, Resource::Requests);
        clock.advance_ms(250);
        drop(c.try_acquire(&a, "task_list", Work::Read).unwrap());
    }

    /// A clock that knows whether the controller was locked when it was read.
    #[derive(Default)]
    struct Watching {
        inner: OnceLock<Weak<Inner>>,
        unlocked_reads: AtomicU64,
    }

    impl Clock for Watching {
        fn now(&self) -> Duration {
            if let Some(inner) = self.inner.get().and_then(Weak::upgrade)
                && inner.state.try_lock().is_ok()
            {
                self.unlocked_reads.fetch_add(1, Ordering::SeqCst);
            }
            Duration::from_secs(1)
        }
    }

    #[test]
    fn the_clock_is_read_under_the_lock() {
        let clock = Arc::new(Watching::default());
        let settings = Settings { ceiling: TRIAL, organizations: BTreeMap::new() };
        let c = Controller::with_clock(settings, clock.clone()).unwrap();
        clock.inner.set(Arc::downgrade(&c.inner)).unwrap();
        let _ = refused(&c, &caller("org-a", "builder"), Work::Read);
        assert_eq!(clock.unlocked_reads.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_released_permit_returns_its_slot_once_and_covers_nothing() {
        let (c, clock) = trial();
        let a = caller("org-a", "builder");
        clock.advance_ms(10_000);
        let _other = c.try_acquire(&a, "task_add", Work::Write).unwrap();
        let permit = Arc::new(c.try_acquire(&a, "node_claim", Work::Write).unwrap());
        assert!(permit.is_for("node_claim") && !permit.is_for("workflow_run"));
        let shared = permit.clone();
        permit.release();
        assert!(!shared.covers(&c, &a, Work::Read));
        shared.release();
        drop((permit, shared));
        assert_eq!((c.usage(&a).in_flight, c.usage(&a).writes_in_flight), (1, 1));
    }

    #[test]
    fn a_permit_covers_its_own_caller_and_controller_up_to_its_work() {
        let (c, clock) = trial();
        let (other, _) = trial();
        let a = caller("org-a", "builder");
        clock.advance_ms(10_000);
        let read = c.try_acquire(&a, "task_list", Work::Read).unwrap();
        assert!(read.covers(&c, &a, Work::Read));
        assert!(!read.covers(&c, &a, Work::Write));
        assert!(!read.covers(&other, &a, Work::Read));
        assert!(!read.covers(&c, &caller("org-b", "builder"), Work::Read));
        assert!(!read.covers(&c, &caller("org-a", "reviewer"), Work::Read));
        for principal_id in [Some("another-id".to_string()), None] {
            assert!(!read.covers(&c, &Caller { principal_id, ..a.clone() }, Work::Read));
        }
        let plain = Caller { principal_kind: None, principal_id: None, ..a.clone() };
        let unbound = c.try_acquire(&plain, "task_list", Work::Read).unwrap();
        assert!(unbound.covers(&c, &plain, Work::Read), "no principal equals no principal");
        assert!(!unbound.covers(&c, &a, Work::Read));
        let write = c.try_acquire(&a, "task_add", Work::Write).unwrap();
        assert!(write.covers(&c, &a, Work::Read) && write.covers(&c, &a, Work::Write));
        assert!(format!("{write:?}").contains("task_add"));
        assert_eq!(write.org_id(), "org-a");
    }

    #[test]
    fn an_organization_past_the_bound_is_refused_and_not_tracked() {
        let (c, clock) = trial();
        clock.advance_ms(10_000);
        let known = caller("org-0", "builder");
        {
            let mut state = c.inner.lock();
            for n in 0..MAX_ORGANIZATIONS {
                state.buckets.insert(format!("org-{n}"), Bucket::default());
            }
        }
        let late = caller("org-late", "builder");
        for work in [Work::Read, Work::Write] {
            assert_eq!(refused(&c, &late, work).resource, Resource::Organizations);
        }
        assert_eq!(c.inner.lock().buckets.len(), MAX_ORGANIZATIONS);
        assert!(!c.inner.lock().buckets.contains_key("org-late"));
        assert_eq!(
            c.usage(&late),
            Usage { revision: 1, in_flight: 0, writes_in_flight: 0, refused: BTreeMap::new() }
        );
        // One it already tracks is served as before.
        assert_eq!(c.usage(&known).in_flight, 0);
        drop(c.try_acquire(&known, "task_list", Work::Read).unwrap());
    }

    #[test]
    fn the_refusal_error_names_only_the_resource_and_the_wait() {
        let refusal = Refusal { resource: Resource::Requests, retry_after_seconds: 2 };
        let error = refusal.to_error();
        assert_eq!(error.reason_code(), Some(ORGANIZATION_LIMITED));
        assert_eq!(error.details(), Some(&json!({"resource": "requests", "retry_after_seconds": 2})));
    }

    #[test]
    fn invalid_ceilings_are_refused_at_construction() {
        for bad in [
            Ceilings { requests_per_second: 0, ..TRIAL },
            Ceilings { write_burst: 9, ..TRIAL },
            Ceilings { writes_per_second: 5, ..TRIAL },
            Ceilings { in_flight: MAX_CEILING + 1, ..TRIAL },
        ] {
            assert!(Controller::new(Settings { ceiling: bad, organizations: BTreeMap::new() }).is_err());
            let own = BTreeMap::from([("org-a".to_string(), bad)]);
            assert!(Controller::new(Settings { ceiling: TRIAL, organizations: own }).is_err());
        }
    }
}
