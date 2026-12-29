//! Shared hub state handed to every tool.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use ua_core::Config;
use ua_store::Db;

use crate::admission::{self, Gate, Limits};
use crate::ci::{CiVerifier, GitHubCiVerifier};
use crate::families::github::credentials::{self, SharedWebhookRoutes};
use crate::org_limits::{Clock, Permit, Usage, Work};

/// Configuration, the database and the pluggable outside lookups. Cheap to clone.
#[derive(Clone)]
pub struct Hub {
    inner: Arc<HubInner>,
}

type OrgProfileCacheEntry = ((i64, String), Arc<ua_core::ProfileCatalog>);

struct HubInner {
    cfg: Config,
    db: Db,
    profiles: Arc<ua_core::ProfileCatalog>,
    org_profiles_cache: Arc<RwLock<BTreeMap<String, OrgProfileCacheEntry>>>,
    ci: Arc<dyn CiVerifier>,
    webhook_scan: Arc<WebhookScan>,
    ledger_status: Arc<RwLock<Option<LedgerStatus>>>,
    /// Organization limits: only on the single serving process of a
    /// database, and only when `organization_limits_file` is set.
    limits: Option<Arc<Gate>>,
}

/// The outcome of the last full ledger verify in this process
/// ([`Hub::record_ledger_verify`]).
#[derive(Clone, Copy)]
struct LedgerStatus {
    at: Instant,
    ok: bool,
}

/// The GitHub webhook secret sharing check
/// ([`credentials::scan_shared_webhook_secrets`]) and its outcome.
struct WebhookScan {
    cfg: Config,
    db: Db,
    /// The routes refused because their secret is shared; `None` when the
    /// check has not run in this process (a hub that does not serve) or the
    /// last one failed, which refuses every route (fail closed).
    state: RwLock<Option<SharedWebhookRoutes>>,
    /// Whether this hub serves deliveries: only a serving hub checks at
    /// open and retries a failed check.
    serving: AtomicBool,
    /// Held across a check and the store of its outcome, so a check that
    /// started earlier never overwrites a later one's result.
    run: tokio::sync::Mutex<()>,
    /// Whether a retry task is running (at most one).
    retrying: AtomicBool,
    /// The retry's first delay and its cap, in milliseconds.
    retry_first_ms: AtomicU64,
    retry_cap_ms: AtomicU64,
}

/// A failed sharing check is retried after this long, doubling up to
/// [`WEBHOOK_SCAN_RETRY_CAP`], while the outcome is still a failure.
const WEBHOOK_SCAN_RETRY_FIRST: Duration = Duration::from_secs(1);
const WEBHOOK_SCAN_RETRY_CAP: Duration = Duration::from_secs(60);

impl WebhookScan {
    fn new(cfg: Config, db: Db) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            db,
            state: RwLock::new(None),
            serving: AtomicBool::new(false),
            run: tokio::sync::Mutex::new(()),
            retrying: AtomicBool::new(false),
            retry_first_ms: AtomicU64::new(WEBHOOK_SCAN_RETRY_FIRST.as_millis() as u64),
            retry_cap_ms: AtomicU64::new(WEBHOOK_SCAN_RETRY_CAP.as_millis() as u64),
        })
    }

    fn get(&self) -> Option<SharedWebhookRoutes> {
        self.state.read().map(|g| g.clone()).unwrap_or(None)
    }

    fn failed(&self) -> bool {
        self.state.read().map(|g| g.is_none()).unwrap_or(true)
    }

    fn store(&self, scan: Option<SharedWebhookRoutes>) {
        credentials::log_shared_webhook_secrets(scan.as_ref());
        if let Ok(mut g) = self.state.write() {
            *g = scan;
        }
    }

    /// The first check of a serving hub, at open (nothing else runs yet).
    fn start_serving(self: &Arc<Self>) {
        self.serving.store(true, Ordering::SeqCst);
        let cfg = self.cfg.clone();
        let scan = self.db.read(move |c| credentials::scan_shared_webhook_secrets(c, &cfg)).ok();
        self.store(scan);
        self.retry_if_failed();
    }

    /// Check, store the outcome and log it; `true` when the check failed.
    /// With `only_if_failed`, skip the check (`false`) when the outcome
    /// held once this check's turn comes is not a failure.
    async fn check(&self, only_if_failed: bool) -> bool {
        let _run = self.run.lock().await;
        if only_if_failed && !self.failed() {
            return false;
        }
        let cfg = self.cfg.clone();
        let scan = self.db.read_async(move |c| credentials::scan_shared_webhook_secrets(c, &cfg)).await.ok();
        let failed = scan.is_none();
        self.store(scan);
        failed
    }

    /// On a serving hub whose last check failed, start the retry task
    /// unless one runs. It checks again after a delay that doubles up to
    /// the cap, and ends as soon as the outcome is not a failure (its own
    /// check or another one), or when the hub is gone. Outside a Tokio
    /// runtime nothing retries (only a test builds a hub there).
    fn retry_if_failed(self: &Arc<Self>) {
        if !self.serving.load(Ordering::SeqCst) || !self.failed() {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        if self.retrying.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(self);
        let mut delay = Duration::from_millis(self.retry_first_ms.load(Ordering::SeqCst));
        let cap = Duration::from_millis(self.retry_cap_ms.load(Ordering::SeqCst));
        rt.spawn(async move {
            loop {
                tokio::time::sleep(delay).await;
                let Some(scan) = weak.upgrade() else { return };
                if scan.check(true).await {
                    delay = (delay * 2).min(cap);
                    continue;
                }
                scan.retrying.store(false, Ordering::SeqCst);
                // A check that failed after ours succeeded saw this task
                // running and started none: keep going for it.
                if scan.failed() && !scan.retrying.swap(true, Ordering::SeqCst) {
                    continue;
                }
                return;
            }
        });
    }
}

/// The environment variable that, set to `1`, opens a database written by a
/// newer build anyway (`--allow-newer-schema` on the command line).
pub const ALLOW_NEWER_SCHEMA_ENV: &str = "UA_ALLOW_NEWER_SCHEMA";

/// Open a hub database with the unknown-part fence: refuse a database that
/// records a part this build does not know ([`crate::known_schema_part_names`]),
/// unless `allow_newer`, which opens it and logs a warning naming the parts.
///
/// It also runs the migration guard ([`ua_store::Fence`]): an open that would
/// apply a part the database does not record yet is refused while another
/// process holds the database's serve lock. `serving` is the only way to skip
/// that: the caller's own held [`ua_store::ServeLock`] for this database.
pub fn open_db(
    path: &std::path::Path,
    parts: &[ua_store::Part],
    allow_newer: bool,
    serving: Option<&ua_store::ServeLock>,
) -> anyhow::Result<Db> {
    let known = crate::known_schema_part_names();
    let db = Db::open_with(path, parts, ua_store::Fence { also_known: &known, allow_newer, serving })?;
    let ignored = db.ignored_newer_parts();
    if !ignored.is_empty() {
        tracing::warn!(
            db = %path.display(),
            unknown_parts = %ignored.join(", "),
            "OPENING A DATABASE WRITTEN BY A NEWER BUILD (--allow-newer-schema / {ALLOW_NEWER_SCHEMA_ENV}): this \
             build ignores what those parts changed. For the inbound-delivery table that reopens a replay window: \
             copies of GitHub and Slack deliveries the newer build handled are accepted again (up to 30 days for \
             GitHub, about a day for Slack). Use it to recover, not to serve; run the newer build or restore a \
             backup taken before the upgrade"
        );
    } else if allow_newer {
        tracing::warn!(
            db = %path.display(),
            "--allow-newer-schema / {ALLOW_NEWER_SCHEMA_ENV} is set, but this database records no part this build \
             does not know; unset it"
        );
    }
    Ok(db)
}

/// Why `serving` does not prove this process is the only one serving the
/// database at `path`; `None` when it does.
fn unproven_serving(path: &std::path::Path, serving: &ua_store::ServeLock) -> Option<String> {
    if !cfg!(unix) {
        return Some(
            "organization limits need the exclusive serve lock, which this platform does not have".into(),
        );
    }
    match ua_store::lock::canonical_db_path(path) {
        Ok(db) if db == serving.database() => None,
        Ok(_) => Some("the serve lock this process holds is for another database".into()),
        Err(e) => Some(format!("cannot tell which database the serve lock is for: {e}")),
    }
}

impl Hub {
    /// Open the hub database described by `cfg`, applying every schema part.
    /// A database written by a newer build is refused ([`open_db`]), and so is
    /// a migration (an open that would apply a part the database does not
    /// record yet) while another process holds the database's serve lock: a
    /// running `ua serve`. Every caller but the serving process uses this (or
    /// [`Hub::open_with`]); an open with nothing to apply is never refused by
    /// the guard.
    pub fn open(cfg: Config) -> anyhow::Result<Self> {
        Self::open_with(cfg, false)
    }

    /// [`Hub::open`], opening a database written by a newer build anyway when
    /// `allow_newer` (recovery only; logged). The migration guard still runs.
    /// An identity-migration rehearsal copy is always refused, before any part
    /// is applied: no hub command runs on one (`docs/identity-migration.md`,
    /// slice I3). `ua org rehearsal-check` migrates a copy through [`open_db`]
    /// directly, the one audited bypass.
    pub fn open_with(cfg: Config, allow_newer: bool) -> anyhow::Result<Self> {
        ua_store::identity::refuse_opening_rehearsal(&cfg.db_path())?;
        let profiles = Self::compile_profiles(&cfg)?;
        let db = open_db(&cfg.db_path(), &crate::schema_parts(), allow_newer, None)?;
        Ok(Self::from_parts(cfg, db, profiles))
    }

    /// The open for the process that serves the database (`ua serve`, or a
    /// program that embeds the server): `serving` is its held serve lock for
    /// this database, taken before the open, and is the only way to migrate
    /// without the migration guard's probe (which would see that same lock).
    /// A lock held for another database is no proof; the guard then runs as
    /// in [`Hub::open`]. A database written by a newer build is always refused,
    /// and so is an identity-migration rehearsal copy.
    ///
    /// Only this open checks the GitHub webhook secrets for sharing
    /// ([`Hub::shared_webhook_routes`]), and retries a failed check in the
    /// background (from a Tokio runtime) until one succeeds.
    pub fn open_serving(cfg: Config, serving: &ua_store::ServeLock) -> anyhow::Result<Self> {
        // An identity-migration rehearsal copy is never served
        // (`docs/identity-migration.md`, section 5). Checked read-only, before
        // any part is applied.
        ua_store::identity::refuse_serving_rehearsal(&cfg.db_path())?;
        let profiles = Self::compile_profiles(&cfg)?;
        let db = open_db(&cfg.db_path(), &crate::schema_parts(), false, Some(serving))?;
        let unproven = unproven_serving(&cfg.db_path(), serving);
        Ok(Self::from_parts(cfg, db, profiles).with_limits(unproven).serving())
    }

    /// Process-wide serialized template of the full hub schema for
    /// [`Hub::in_memory`], built once per process so repeated in-memory opens
    /// copy the template instead of re-applying every schema migration.
    fn open_in_memory_db() -> anyhow::Result<Db> {
        static IN_MEMORY_TEMPLATE: OnceLock<Vec<u8>> = OnceLock::new();
        if let Some(bytes) = IN_MEMORY_TEMPLATE.get() {
            return Db::open_in_memory_template(bytes);
        }
        let bytes = Db::serialize_in_memory(&crate::schema_parts())?;
        let stored = IN_MEMORY_TEMPLATE.get_or_init(|| bytes);
        Db::open_in_memory_template(stored)
    }

    /// An in-memory hub for tests. It stands for a serving hub: it checks
    /// the webhook secrets for sharing, as [`Hub::open_serving`] does.
    pub fn in_memory(cfg: Config) -> anyhow::Result<Self> {
        let profiles = Self::compile_profiles(&cfg)?;
        let db = Self::open_in_memory_db()?;
        // No other process can open this database, so it needs no lock.
        Ok(Self::from_parts(cfg, db, profiles).with_limits(None).serving())
    }

    fn compile_profiles(cfg: &Config) -> anyhow::Result<Arc<ua_core::ProfileCatalog>> {
        cfg.check_profiles()?;
        let universe = crate::tool_universe(crate::builtin_registry_shared());
        let catalog = ua_core::ProfileCatalog::compile(&cfg.profile_definitions, universe)
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(Arc::new(catalog))
    }

    fn from_parts(cfg: Config, db: Db, profiles: Arc<ua_core::ProfileCatalog>) -> Self {
        crate::families::memory::remote::install_http_embedder_factory();
        let ci = Arc::new(GitHubCiVerifier::new(cfg.clone(), db.clone()));
        let webhook_scan = WebhookScan::new(cfg.clone(), db.clone());
        let ledger_status = Arc::new(RwLock::new(None));
        let org_profiles_cache = Arc::new(RwLock::new(BTreeMap::new()));
        Self {
            inner: Arc::new(HubInner {
                cfg,
                db,
                profiles,
                org_profiles_cache,
                ci,
                webhook_scan,
                ledger_status,
                limits: None,
            }),
        }
    }

    /// Enforce the configured organization limits on this hub, which serves
    /// its database alone unless `unproven` says why that is not known. Must
    /// run before the hub is cloned.
    pub(crate) fn with_limits(mut self, unproven: Option<String>) -> Self {
        if let Some(path) = self.inner.cfg.organization_limits_file.clone() {
            // Skipping a shared hub would leave it silently unlimited.
            let inner = Arc::get_mut(&mut self.inner).expect("a hub takes its limits before it is cloned");
            inner.limits = Some(Arc::new(Gate::new(path, unproven)));
        }
        self
    }

    /// The organization limits in force on this hub now.
    pub(crate) fn org_limits(&self) -> Limits {
        self.inner.limits.as_ref().map_or(Limits::Off, |g| g.limits())
    }

    /// Take the budget of one request of `caller`'s organization, for work
    /// that is not a single tool call (a tool call uses
    /// [`crate::Registry::org_permit`], which also knows the exempt
    /// controls). Keep the permit until the work ends: scope it with
    /// [`ua_store::hold::scope`], and the calls made inside ride on it.
    ///
    /// `Ok(None)` when limits are off or the hub itself is the caller. A
    /// covering permit already in scope is returned instead of a second one.
    /// Refuses with [`crate::org_limits::ORGANIZATION_LIMITED`] or
    /// [`crate::org_limits::ORGANIZATION_LIMITS_UNAVAILABLE`], with nothing written.
    /// `caller` must be an authenticated one: its organization gets a bucket.
    pub fn org_permit(
        &self,
        caller: &ua_core::Caller,
        operation: &str,
        work: Work,
    ) -> ua_core::UaResult<Option<Arc<Permit>>> {
        admission::acquire(&self.org_limits(), caller, operation, work)
    }

    /// The caller's own organization's use of its limits; `None` while they
    /// are not enforced.
    pub fn org_limits_usage(&self, caller: &ua_core::Caller) -> Option<Usage> {
        match self.org_limits() {
            Limits::On(c) => Some(c.usage(caller)),
            Limits::Off | Limits::Faulted => None,
        }
    }

    /// Why the configured limits file is not in force, for the operator. What
    /// the last valid file said, limits or none, holds meanwhile.
    pub fn org_limits_fault(&self) -> Option<String> {
        self.inner.limits.as_ref()?.fault()
    }

    /// Run the organization limits on `clock` (tests). Call it before the
    /// first governed call.
    #[doc(hidden)]
    pub fn set_org_limits_clock(&self, clock: Arc<dyn Clock>) {
        if let Some(g) = &self.inner.limits {
            g.set_clock(clock);
        }
    }

    /// A hub over `db`. It does not serve GitHub deliveries: its webhook
    /// sharing check has not run, so every webhook route is refused
    /// ([`Hub::webhook_route_shared`]).
    pub fn new(cfg: Config, db: Db) -> Self {
        let profiles = Self::compile_profiles(&cfg).expect("invalid profile configuration");
        Self::from_parts(cfg, db, profiles)
    }

    /// Base hub profile catalog (11 built-ins + `[profile_definitions.<name>]`).
    pub fn profile_catalog(&self) -> &ua_core::ProfileCatalog {
        &self.inner.profiles
    }

    /// Live organization-scoped profile catalog overlaying `org_profiles` rows
    /// for `org_id` using an already-open SQLite connection `conn` (avoiding
    /// nested pool borrows / in-memory mutex deadlocks).
    ///
    /// Fails closed on any SQLite read error (logs and returns `Err`, never
    /// falling back to the un-overlaid base catalog).
    pub fn org_profile_catalog_on_conn(
        &self,
        conn: &rusqlite::Connection,
        org_id: &str,
    ) -> ua_core::UaResult<Arc<ua_core::ProfileCatalog>> {
        let version_key = ua_store::profiles::org_profile_cache_version(conn, org_id).inspect_err(|err| {
            tracing::error!(org_id = org_id, error = %err, "failed to read org profile cache version; failing closed");
        })?;
        if let Ok(cache) = self.inner.org_profiles_cache.read()
            && let Some((cached_key, cached_cat)) = cache.get(org_id)
            && *cached_key == version_key
        {
            return Ok(Arc::clone(cached_cat));
        }
        let loaded = ua_store::profiles::load_org_defs(conn, org_id).inspect_err(|err| {
            tracing::error!(org_id = org_id, error = %err, "failed to load org_profiles; failing closed");
        })?;
        let allowed: Vec<String> = serde_json::from_str(&version_key.1).unwrap_or_default();
        let (overlay, joint_err) =
            self.inner.profiles.with_org_overlay_checked(org_id, &loaded.defs, &loaded.corrupt, &allowed);
        if let Some(err) = joint_err {
            tracing::error!(
                org_id = org_id,
                error = %err,
                "joint org_profiles overlay validation failed; failed closed for all org_profiles entries"
            );
        }
        let compiled = Arc::new(overlay);
        if let Ok(mut cache) = self.inner.org_profiles_cache.write() {
            cache.insert(org_id.to_string(), (version_key, Arc::clone(&compiled)));
        }
        Ok(compiled)
    }

    /// Live organization-scoped profile catalog overlaying `org_profiles` rows
    /// for `org_id` (`org_profiles` > `config.toml` [`default` only] >
    /// `profiles.json`), cached by `(max_revision_id, allowed_profiles_json)`.
    ///
    /// Never call inside an active `db.read` / `db.write` closure; use
    /// [`Self::org_profile_catalog_on_conn`] instead.
    pub fn org_profile_catalog(&self, org_id: &str) -> ua_core::UaResult<Arc<ua_core::ProfileCatalog>> {
        self.inner.db.read(|c| self.org_profile_catalog_on_conn(c, org_id)).inspect_err(|err| {
            tracing::error!(org_id = org_id, error = %err, "failed to read org_profile_catalog; failing closed");
        })
    }

    /// Async counterpart of [`Self::org_profile_catalog`] that runs the SQLite
    /// read on the blocking pool rather than a Tokio async worker thread.
    pub async fn org_profile_catalog_async(
        &self,
        org_id: &str,
    ) -> ua_core::UaResult<Arc<ua_core::ProfileCatalog>> {
        let hub = self.clone();
        let org = org_id.to_string();
        self.inner
            .db
            .read_async(move |c| hub.org_profile_catalog_on_conn(c, &org))
            .await
            .inspect_err(|err| {
                tracing::error!(org_id = org_id, error = %err, "failed to read org_profile_catalog_async; failing closed");
            })
    }

    /// Evict the cached compiled profile catalog for `org_id`.
    pub fn invalidate_org_profile_cache(&self, org_id: &str) {
        if let Ok(mut cache) = self.inner.org_profiles_cache.write() {
            cache.remove(org_id);
        }
    }

    /// Resolve one profile id in the default organization's compiled catalog.
    pub fn resolve_profile(&self, id: &ua_core::Profile) -> Option<ua_core::ResolvedProfile> {
        self.resolve_profile_for_org(ua_core::DEFAULT_ORG, id)
    }

    /// Resolve one profile id for organization `org_id` through its live
    /// organization-scoped catalog (fails closed to `None` on DB error).
    pub fn resolve_profile_for_org(
        &self,
        org_id: &str,
        id: &ua_core::Profile,
    ) -> Option<ua_core::ResolvedProfile> {
        self.org_profile_catalog(org_id).ok()?.resolve_for_org(org_id, id).cloned()
    }

    /// Resolve one profile id for organization `org_id` using an already-open
    /// SQLite connection `conn`.
    pub fn resolve_profile_for_org_on_conn(
        &self,
        conn: &rusqlite::Connection,
        org_id: &str,
        id: &ua_core::Profile,
    ) -> ua_core::UaResult<Option<ua_core::ResolvedProfile>> {
        Ok(self.org_profile_catalog_on_conn(conn, org_id)?.resolve_for_org(org_id, id).cloned())
    }

    /// Whether `caller`'s effective profile (after org scoping, policy overlay,
    /// and any incomparable-subset intersection) allows `tool` (fail closed if
    /// unknown or policy unavailable).
    pub fn allows_tool(&self, caller: &ua_core::Caller, tool: &str) -> bool {
        if !caller.enforce_profile {
            return true;
        }
        match crate::registry::resolve_effective(self, caller) {
            crate::registry::EffectiveProfile::Resolved { resolved, .. } => resolved.allows_tool(tool),
            crate::registry::EffectiveProfile::PolicyUnavailable(_)
            | crate::registry::EffectiveProfile::UnknownProfile(_) => false,
        }
    }

    /// Whether `caller`'s effective profile allows `action` on consolidated
    /// `tool` (fail closed if unknown or policy unavailable).
    pub fn allows_action(&self, caller: &ua_core::Caller, tool: &str, action: &str) -> bool {
        if !caller.enforce_profile {
            return true;
        }
        match crate::registry::resolve_effective(self, caller) {
            crate::registry::EffectiveProfile::Resolved { resolved, .. } => {
                resolved.allows_action(tool, action, self.inner.profiles.universe())
            }
            crate::registry::EffectiveProfile::PolicyUnavailable(_)
            | crate::registry::EffectiveProfile::UnknownProfile(_) => false,
        }
    }

    /// Whether `caller`'s effective profile may reach `standalone` directly or
    /// via an allowed consolidated manager action (fail closed if unknown or
    /// policy unavailable).
    pub fn allows_routed(&self, caller: &ua_core::Caller, standalone: &str) -> bool {
        if !caller.enforce_profile {
            return true;
        }
        match crate::registry::resolve_effective(self, caller) {
            crate::registry::EffectiveProfile::Resolved { resolved, .. } => {
                resolved.allows_routed(standalone)
            }
            crate::registry::EffectiveProfile::PolicyUnavailable(_)
            | crate::registry::EffectiveProfile::UnknownProfile(_) => false,
        }
    }

    /// Mark this hub as the one serving deliveries: check the webhook
    /// secrets for sharing now and retry a failed check.
    fn serving(self) -> Self {
        self.inner.webhook_scan.start_serving();
        self
    }

    /// The same hub with another CI verifier (tests, or a forge client).
    pub fn with_ci_verifier(self, ci: Arc<dyn CiVerifier>) -> Self {
        let (cfg, db) = (self.inner.cfg.clone(), self.inner.db.clone());
        let webhook_scan = self.inner.webhook_scan.clone();
        let ledger_status = self.inner.ledger_status.clone();
        let profiles = self.inner.profiles.clone();
        let org_profiles_cache = self.inner.org_profiles_cache.clone();
        let limits = self.inner.limits.clone();
        Self {
            inner: Arc::new(HubInner {
                cfg,
                db,
                ci,
                webhook_scan,
                ledger_status,
                profiles,
                org_profiles_cache,
                limits,
            }),
        }
    }

    /// Keep the outcome of a full ledger verify (`ua_store::ledger::verify`)
    /// that just ran, for [`Hub::ledger_verified_within`].
    pub(crate) fn record_ledger_verify(&self, ok: bool) {
        if let Ok(mut g) = self.inner.ledger_status.write() {
            *g = Some(LedgerStatus { at: Instant::now(), ok });
        }
    }

    /// Whether the hub's ledger verified, from a full verify kept by
    /// [`Hub::record_ledger_verify`] no older than `max_age`; `None` when
    /// none was kept in this process or the kept one is older.
    pub(crate) fn ledger_verified_within(&self, max_age: Duration) -> Option<bool> {
        let g = self.inner.ledger_status.read().ok()?;
        g.filter(|s| s.at.elapsed() <= max_age).map(|s| s.ok)
    }

    /// The GitHub webhook routes refused because another route shares
    /// their secret, by organization id (the default organization's stands
    /// for the bare route); `None` when the check has not run in this
    /// process (a hub that does not serve) or the last one failed, and then
    /// every route is refused.
    pub fn shared_webhook_routes(&self) -> Option<SharedWebhookRoutes> {
        self.inner.webhook_scan.get()
    }

    /// [`Hub::shared_webhook_routes`] for a report: a hub that does not
    /// serve (a `ua call` from the command line) checks now instead, without
    /// keeping or logging the outcome. `None` when that check fails.
    pub async fn shared_webhook_routes_for_report(&self) -> Option<SharedWebhookRoutes> {
        let scan = &self.inner.webhook_scan;
        if scan.serving.load(Ordering::SeqCst) {
            return scan.get();
        }
        let cfg = self.inner.cfg.clone();
        self.db().read_async(move |c| credentials::scan_shared_webhook_secrets(c, &cfg)).await.ok()
    }

    /// Whether organization `org`'s webhook route is refused for a shared
    /// secret (or because the check has not succeeded).
    pub fn webhook_route_shared(&self, org: &str) -> bool {
        match self.inner.webhook_scan.state.read() {
            Ok(g) => g.as_ref().is_none_or(|shared| shared.contains(org)),
            Err(_) => true,
        }
    }

    /// Check the GitHub webhook secrets for sharing again (after one is set
    /// or cleared, or by a test), log the outcome and keep it. Checks run
    /// one at a time, so an earlier one never overwrites a later one's
    /// outcome. A failure on a serving hub starts the background retry.
    pub async fn rescan_shared_webhook_secrets(&self) {
        let scan = &self.inner.webhook_scan;
        if scan.check(false).await {
            scan.retry_if_failed();
        }
    }

    /// Shorten the background retry of a failed sharing check (tests).
    #[cfg(test)]
    pub(crate) fn set_webhook_scan_retry(&self, first: Duration, cap: Duration) {
        let scan = &self.inner.webhook_scan;
        scan.retry_first_ms.store(first.as_millis() as u64, Ordering::SeqCst);
        scan.retry_cap_ms.store(cap.as_millis() as u64, Ordering::SeqCst);
    }

    /// Whether the background retry of a failed sharing check runs (tests).
    #[cfg(test)]
    pub(crate) fn webhook_scan_retrying(&self) -> bool {
        self.inner.webhook_scan.retrying.load(Ordering::SeqCst)
    }

    /// The CI verifier task checks are graded with.
    pub fn ci(&self) -> &dyn CiVerifier {
        self.inner.ci.as_ref()
    }

    pub fn cfg(&self) -> &Config {
        &self.inner.cfg
    }

    pub fn db(&self) -> &Db {
        &self.inner.db
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_template_produces_isolated_full_schema_hubs() {
        let reference = Db::open_in_memory(&crate::schema_parts()).unwrap();
        let hub_a = Hub::in_memory(Config::default()).unwrap();
        let hub_b = Hub::in_memory(Config::default()).unwrap();
        assert_ne!(hub_a.db().instance_id(), hub_b.db().instance_id());

        let snapshot = |db: &Db| -> (i64, i64, i64, Vec<(String, String)>) {
            db.read(|c| {
                let fk: i64 = c.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
                let parts: i64 = c.query_row("SELECT COUNT(*) FROM schema_parts", [], |r| r.get(0))?;
                let procs: i64 = c.query_row("SELECT COUNT(*) FROM schema_procedures", [], |r| r.get(0))?;
                let mut stmt = c.prepare(
                    "SELECT type, name FROM sqlite_master \
                     WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
                )?;
                let objects: Vec<(String, String)> =
                    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
                Ok((fk, parts, procs, objects))
            })
            .unwrap()
        };
        let want = snapshot(&reference);
        assert_eq!(want.0, 1);
        assert_eq!(snapshot(hub_a.db()), want);
        assert_eq!(snapshot(hub_b.db()), want);

        // Triggers must stay live on restored template hubs.
        assert!(
            hub_a
                .db()
                .write(|tx| {
                    let now = ua_core::time::now();
                    tx.execute(
                        "INSERT INTO memory (id, org_id, content, tags, visibility, created_at, updated_at) \
                         VALUES ('mem-bad', 'default', 'no owner', '[]', 'private', ?1, ?1)",
                        [&now],
                    )?;
                    Ok(())
                })
                .is_err()
        );

        // Write into hub_a (including memory FTS5 and tasks) and verify hub_b stays clean.
        hub_a
            .db()
            .write(|tx| {
                let now = ua_core::time::now();
                tx.execute(
                    "INSERT INTO tasks (org_id, title, status, priority, created_at, updated_at) \
                     VALUES ('default', 'template isolation task', 'open', 'med', ?1, ?1)",
                    [&now],
                )?;
                tx.execute(
                    "INSERT INTO memory (id, org_id, content, tags, visibility, created_at, updated_at) \
                     VALUES ('mem-1', 'default', 'template fts isolation check', '[]', 'org', ?1, ?1)",
                    [&now],
                )?;
                Ok(())
            })
            .unwrap();

        let (tasks_a, fts_a): (i64, i64) = hub_a
            .db()
            .read(|c| {
                let t: i64 = c.query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0))?;
                let f: i64 = c.query_row(
                    "SELECT COUNT(*) FROM memory_fts WHERE memory_fts MATCH 'isolation'",
                    [],
                    |r| r.get(0),
                )?;
                Ok((t, f))
            })
            .unwrap();
        assert_eq!((tasks_a, fts_a), (1, 1));

        let (tasks_b, mem_b): (i64, i64) = hub_b
            .db()
            .read(|c| {
                let t: i64 = c.query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0))?;
                let m: i64 = c.query_row("SELECT COUNT(*) FROM memory", [], |r| r.get(0))?;
                Ok((t, m))
            })
            .unwrap();
        assert_eq!((tasks_b, mem_b), (0, 0));
    }
}
