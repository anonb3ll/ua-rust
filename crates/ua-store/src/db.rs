//! Connection management: one writer, a pool of readers.
//!
//! A file database keeps [`READERS`] read-only connections. A read takes one
//! through an RAII guard ([`ReaderGuard`]), so a panicking closure still
//! returns it. When every pooled reader is busy, a read opens a short-lived
//! extra reader (at most [`OVERFLOW_READERS`] at once) and, past that or when
//! that open fails, waits for one to come back (up to [`READER_WAIT`]). A
//! pooled reader that has to be replaced and cannot be reopened leaves a
//! vacancy that later reads try to fill again, so the pool never shrinks for
//! good. A read never falls back to the writer connection: reads must not
//! queue behind, or hold up, writes.
//! An in-memory database (tests) has no readers and reads on the writer.

use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use tokio::sync::broadcast;
use ua_core::{UaError, UaResult};

use crate::ledger::{Event, EventInput};
use crate::lock::{self, ServeLock};
use crate::schema::{self, Part};

/// Pooled read-only connections of a file database.
pub const READERS: usize = 4;
/// Extra read-only connections opened while every pooled reader is busy;
/// each is closed when its read ends.
pub const OVERFLOW_READERS: usize = 4;
/// How long a read waits for a reader once the pool and the overflow are
/// both in use, before it fails.
pub const READER_WAIT: Duration = Duration::from_secs(30);
/// Default SQLite busy timeout on the writer connection.
pub const WRITER_BUSY_TIMEOUT: Duration = Duration::from_secs(10);
/// WAL size threshold that triggers a bounded `PRAGMA wal_checkpoint(RESTART)`
/// from the writer when overlapping readers prevent passive checkpoints from
/// resetting the log. Kept above [`WAL_JOURNAL_SIZE_LIMIT_BYTES`] (32 MiB) so
/// normal trimmed WAL files never trigger it, and well below the 64 MiB doctor
/// warning threshold.
pub const WAL_RESTART_TRIGGER_BYTES: u64 = 36 * 1024 * 1024;
/// Maximum time the writer pauses new in-process reader checkouts while
/// waiting for active readers to drain at [`WAL_RESTART_TRIGGER_BYTES`]. Keeps
/// short-reader workloads snappy and nested `read -> write` / `read -> read`
/// closures deadlock-free.
pub const WAL_RESTART_DRAIN_TIMEOUT: Duration = Duration::from_millis(50);
/// Higher WAL size threshold that escalates the reader-drain timeout to
/// [`WAL_RESTART_HARD_DRAIN_TIMEOUT`] when moderately slow concurrent reads
/// (for example 200-350 ms FTS searches under CPU saturation) outlast the soft
/// 50 ms drain. Kept below the 64 MiB doctor warning threshold so WAL resets
/// before crossing 64 MiB.
pub const WAL_RESTART_HARD_TRIGGER_BYTES: u64 = 48 * 1024 * 1024;
/// Escalated reader-drain timeout used once `-wal` reaches
/// [`WAL_RESTART_HARD_TRIGGER_BYTES`]. Together with
/// [`WAL_RESTART_BUSY_TIMEOUT`] (25 ms), stays well below `/readyz`'s 500 ms
/// store probe timeout while letting in-flight 200-350 ms reads drain cleanly.
pub const WAL_RESTART_HARD_DRAIN_TIMEOUT: Duration = Duration::from_millis(350);
/// Short SQLite busy timeout used for `PRAGMA wal_checkpoint(RESTART)` once
/// in-process readers have drained (handles any external reader process).
pub const WAL_RESTART_BUSY_TIMEOUT: Duration = Duration::from_millis(25);
/// Initial backoff after a busy `RESTART` attempt before trying again (both tiers).
pub const WAL_RESTART_BACKOFF_MIN: Duration = Duration::from_millis(500);
/// Upper bound on exponential backoff in the soft tier (`36..48 MiB`).
pub const WAL_RESTART_BACKOFF_MAX: Duration = Duration::from_secs(2);
/// Upper bound on exponential backoff in the hard tier (`>= 48 MiB`) so a
/// multi-minute reader (backup/export) cannot force frequent 350 ms read pauses.
pub const WAL_RESTART_HARD_BACKOFF_MAX: Duration = Duration::from_secs(10);

/// Shared handle to the database. Cheap to clone.
#[derive(Clone)]
pub struct Db {
    inner: Arc<Inner>,
}

static NEXT_DB_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy)]
struct WalRestartConfig {
    trigger_bytes: u64,
    drain_timeout: Duration,
    hard_trigger_bytes: u64,
    hard_drain_timeout: Duration,
    busy_timeout: Duration,
    backoff_min: Duration,
    backoff_max: Duration,
    hard_backoff_max: Duration,
}

impl Default for WalRestartConfig {
    fn default() -> Self {
        Self {
            trigger_bytes: WAL_RESTART_TRIGGER_BYTES,
            drain_timeout: WAL_RESTART_DRAIN_TIMEOUT,
            hard_trigger_bytes: WAL_RESTART_HARD_TRIGGER_BYTES,
            hard_drain_timeout: WAL_RESTART_HARD_DRAIN_TIMEOUT,
            busy_timeout: WAL_RESTART_BUSY_TIMEOUT,
            backoff_min: WAL_RESTART_BACKOFF_MIN,
            backoff_max: WAL_RESTART_BACKOFF_MAX,
            hard_backoff_max: WAL_RESTART_HARD_BACKOFF_MAX,
        }
    }
}

#[derive(Debug, Default)]
struct WalCheckpointState {
    backoff: Duration,
    next_attempt_at: Option<Instant>,
    hard_tier_tried: bool,
    soft_attempts: u64,
    soft_ok: u64,
    hard_attempts: u64,
    hard_ok: u64,
    restart_ok: u64,
    restart_busy: u64,
    last_pause: Duration,
    max_pause: Duration,
    total_pause: Duration,
    passive_runs: u64,
    total_passive: Duration,
    max_passive: Duration,
}

/// Summary of bounded WAL restart checkpoints run by this [`Db`] since open.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalRestartStats {
    /// Soft-tier (`36..48 MiB`) `RESTART` attempts.
    pub soft_attempts: u64,
    /// Soft-tier `RESTART` runs that completed cleanly (`busy == false`).
    pub soft_ok: u64,
    /// Hard-tier (`>= 48 MiB`) `RESTART` attempts.
    pub hard_attempts: u64,
    /// Hard-tier `RESTART` runs that completed cleanly (`busy == false`).
    pub hard_ok: u64,
    /// Total `PRAGMA wal_checkpoint(RESTART)` runs that completed cleanly.
    pub ok: u64,
    /// Total `PRAGMA wal_checkpoint(RESTART)` runs that returned `busy`.
    pub busy: u64,
    /// Longest observed reader-drain + `RESTART` pause since open.
    pub max_pause: Duration,
    /// Cumulative reader-drain + `RESTART` pause time since open.
    pub total_pause: Duration,
    /// Number of `PRAGMA wal_checkpoint(PASSIVE)` preloads run under the writer lock.
    pub passive_runs: u64,
    /// Cumulative time spent in `PRAGMA wal_checkpoint(PASSIVE)` preloads (before `pause_start`).
    pub total_passive: Duration,
    /// Longest single `PRAGMA wal_checkpoint(PASSIVE)` preload.
    pub max_passive: Duration,
}

struct Inner {
    id: u64,
    path: Option<PathBuf>,
    wal_path: Option<PathBuf>,
    page_size: u64,
    writer: Mutex<Connection>,
    /// Optional nanosecond deadline (since process-local epoch; `0` = disabled)
    /// checked by the writer connection's SQLite progress handler.
    writer_deadline: Arc<AtomicU64>,
    /// Why the writer may not be used again, once that is so
    /// ([`Db::writer_health`]). Set once and never cleared.
    writer_unusable: OnceLock<String>,
    /// Panics under the writer lock after which the writer was restored.
    writer_recoveries: AtomicU64,
    /// Makes the next restore report a failure.
    #[cfg(test)]
    fail_restore: std::sync::atomic::AtomicBool,
    readers: Mutex<Pool>,
    reader_free: Condvar,
    checkpoint_drained: Condvar,
    /// How long a read waits for a reader ([`READER_WAIT`]; tests shorten it).
    reader_wait: Duration,
    /// Peak observed `-wal` file size in bytes since this [`Db`] was opened.
    wal_peak_bytes: AtomicU64,
    wal_restart: WalRestartConfig,
    wal_checkpoint: Mutex<WalCheckpointState>,
    events: broadcast::Sender<Event>,
    /// Recorded parts this build does not know, opened anyway because the
    /// caller allowed it ([`Fence::allow_newer`]). Empty otherwise.
    ignored_newer: Vec<String>,
}

static DEADLINE_EPOCH: OnceLock<Instant> = OnceLock::new();

pub(crate) fn now_deadline_nanos() -> u64 {
    let epoch = *DEADLINE_EPOCH.get_or_init(Instant::now);
    Instant::now().saturating_duration_since(epoch).as_nanos().min(u64::MAX as u128).max(1) as u64
}

pub(crate) fn instant_to_deadline_nanos(deadline: Instant) -> u64 {
    let epoch = *DEADLINE_EPOCH.get_or_init(Instant::now);
    deadline.saturating_duration_since(epoch).as_nanos().min(u64::MAX as u128).max(1) as u64
}

fn install_writer_progress_handler(conn: &mut Connection, slot: &Arc<AtomicU64>) -> rusqlite::Result<()> {
    let slot = Arc::clone(slot);
    conn.progress_handler(
        2_000,
        Some(move || {
            let d = slot.load(Ordering::Relaxed);
            d != 0 && now_deadline_nanos() >= d
        }),
    )
}

/// Bring the writer back to the state every write starts from, after a panic
/// under its lock: no deadline, no open transaction, the session settings a
/// schema procedure may have changed set back, the progress handler
/// installed, and a connection that reads its database. `Err` says what
/// could not be shown, and the writer must then not be used again.
fn restore_writer(conn: &mut Connection, slot: &Arc<AtomicU64>) -> Result<(), String> {
    slot.store(0, Ordering::Relaxed);
    if !conn.is_autocommit() {
        conn.execute_batch("ROLLBACK").map_err(|e| format!("its open transaction did not roll back: {e}"))?;
    }
    if !conn.is_autocommit() {
        return Err("a transaction is still open after the rollback".into());
    }
    // A rebuild turns these off for its own transaction and sets them back
    // when it returns, which a panic skips.
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA legacy_alter_table = OFF;")
        .map_err(|e| format!("its session settings could not be set back: {e}"))?;
    let enforced: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .map_err(|e| format!("its session settings could not be read: {e}"))?;
    if enforced != 1 {
        return Err("foreign keys are not enforced".into());
    }
    install_writer_progress_handler(conn, slot)
        .map_err(|e| format!("its progress handler could not be installed: {e}"))?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .map(drop)
        .map_err(|e| format!("it does not read its database: {e}"))
}

/// What [`Db::writer_health`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterHealth {
    /// Panics under the writer lock after which the writer was restored and
    /// went on serving.
    pub recovered_panics: u64,
    /// Why every write is refused, when the writer could not be shown to be
    /// in order after a panic. It stays so until the process restarts.
    pub unusable: Option<String>,
}

/// The log marker of a writer restored after a panic.
pub const WRITER_RECOVERED_MARKER: &str = "store_writer_recovered";
/// The log marker of a writer that refuses every write from now on.
pub const WRITER_UNUSABLE_MARKER: &str = "store_writer_unusable";

/// What [`Db::open_with`] does about parts recorded in the database that this
/// build does not know: parts a newer build applied.
///
/// "Known" is every part passed to the open plus [`Fence::also_known`]: the
/// parts this build recognizes by name but does not apply on this open
/// (optional parts, and any part whose Cargo feature is compiled out of this
/// build). A recorded part outside both refuses the open, before any part is
/// applied, unless [`Fence::allow_newer`] is set.
///
/// Every open of a database file also runs the migration guard: when the open
/// would apply at least one part the database does not record yet (a real
/// migration, not a no-op open), it refuses while another process holds the
/// database's serve lock (a running `ua serve`,
/// [`crate::lock::refuse_if_served`]). The only way to skip it is
/// [`Fence::serving`]: the held [`ServeLock`] of that same database.
#[derive(Debug, Clone, Copy, Default)]
pub struct Fence<'a> {
    pub also_known: &'a [&'a str],
    /// Open anyway, ignoring the unknown parts (the behaviour before the
    /// fence). For recovery only; [`Db::ignored_newer_parts`] names them so the
    /// caller can log it.
    pub allow_newer: bool,
    /// Proof that the caller is the process serving this database: its held
    /// [`ServeLock`]. With it the migration guard does not probe (the caller
    /// would only see its own lock). A lock held for another database is no
    /// proof, and the guard runs as usual. [`Fence::allow_newer`] never lifts
    /// the guard.
    pub serving: Option<&'a ServeLock>,
}

/// The idle pooled readers, the count of overflow readers open now, and the
/// pooled readers lost (closed and not yet reopened).
struct Pool {
    idle: Vec<Connection>,
    overflow: usize,
    vacant: usize,
    checkpoint_draining: bool,
}

impl Pool {
    /// In-flight readers, including slots reserved while `open_reader` runs
    /// outside the pool lock. Derived from pool counts so it cannot drift.
    fn active_readers(&self) -> usize {
        debug_assert!(self.idle.len() + self.vacant <= READERS);
        READERS.saturating_sub(self.idle.len() + self.vacant) + self.overflow
    }
}

/// Clears `Pool::checkpoint_draining` and wakes every waiting reader on every
/// exit path (including panics) so no reader wake-up can be lost.
struct DrainGuard<'a>(&'a Inner);

impl Drop for DrainGuard<'_> {
    fn drop(&mut self) {
        let mut pool = lock_pool(self.0);
        pool.checkpoint_draining = false;
        drop(pool);
        self.0.reader_free.notify_all();
    }
}

/// Restores [`WRITER_BUSY_TIMEOUT`] on the writer connection on every exit
/// path, including panics.
struct BusyTimeoutGuard<'a>(&'a Connection);

impl Drop for BusyTimeoutGuard<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.0.busy_timeout(WRITER_BUSY_TIMEOUT) {
            tracing::warn!(error = %e, "could not restore writer busy_timeout after WAL checkpoint");
        }
    }
}

/// Where a read connection came from, so it goes back to the right place.
enum Lease {
    Pooled(Connection),
    Overflow(Connection),
}

/// A read connection on loan from the pool. Dropping it (also during a
/// panic unwind) returns a pooled reader to the pool, or closes an overflow
/// reader and frees its slot, and wakes one waiting read.
pub struct ReaderGuard<'a> {
    inner: &'a Inner,
    lease: Option<Lease>,
}

impl Deref for ReaderGuard<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self.lease.as_ref() {
            Some(Lease::Pooled(c) | Lease::Overflow(c)) => c,
            None => unreachable!("a reader guard holds its connection until dropped"),
        }
    }
}

impl DerefMut for ReaderGuard<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        match self.lease.as_mut() {
            Some(Lease::Pooled(c) | Lease::Overflow(c)) => c,
            None => unreachable!("a reader guard holds its connection until dropped"),
        }
    }
}

impl Drop for ReaderGuard<'_> {
    fn drop(&mut self) {
        let Some(lease) = self.lease.take() else { return };
        let mut pool = lock_pool(self.inner);
        match lease {
            Lease::Pooled(conn) => {
                // A closure that left a read transaction open (or panicked
                // inside one) must not hand a pinned snapshot to the next read.
                if conn.is_autocommit() || conn.execute_batch("ROLLBACK").is_ok() {
                    pool.idle.push(conn);
                } else if let Some(fresh) = self.inner.path.as_deref().and_then(|p| open_reader(p).ok()) {
                    pool.idle.push(fresh);
                } else {
                    // A later read reopens it ([`Db::reader`]).
                    pool.vacant += 1;
                }
            }
            Lease::Overflow(conn) => {
                pool.overflow = pool.overflow.saturating_sub(1);
                drop(conn);
            }
        }
        let draining = pool.checkpoint_draining;
        let notify_drained = draining && pool.active_readers() == 0;
        drop(pool);
        if notify_drained {
            self.inner.checkpoint_drained.notify_one();
        } else if !draining {
            self.inner.reader_free.notify_one();
        }
    }
}

/// The pool lock. A poisoned lock is recovered: the pool holds no invariant
/// a panic elsewhere could break (connections are moved in and out whole).
fn lock_pool(inner: &Inner) -> MutexGuard<'_, Pool> {
    inner.readers.lock().unwrap_or_else(|e| e.into_inner())
}

/// Ensure a relative path starting with `file:` is opened as a literal
/// filesystem path rather than interpreted as a SQLite URI (bundled SQLite
/// compiles with `SQLITE_USE_URI=1`).
fn literal_sqlite_path(path: &Path) -> std::borrow::Cow<'_, Path> {
    if path.is_relative() && path.to_string_lossy().starts_with("file:") {
        std::borrow::Cow::Owned(Path::new(".").join(path))
    } else {
        std::borrow::Cow::Borrowed(path)
    }
}

fn open_reader(path: &Path) -> rusqlite::Result<Connection> {
    let literal = literal_sqlite_path(path);
    let r = Connection::open_with_flags(
        literal.as_ref(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    r.busy_timeout(std::time::Duration::from_secs(10))?;
    r.execute_batch("PRAGMA temp_store = MEMORY;")?;
    Ok(r)
}

/// The unknown-part fence, run inside the first migration transaction before
/// any part is applied: refuses (or, with `allow_newer`, returns) the recorded
/// parts outside `parts` and `fence.also_known`.
fn check_fence<P: Into<Part> + Copy>(
    conn: &Connection,
    parts: &[P],
    fence: Fence<'_>,
    db: &Path,
) -> anyhow::Result<Vec<String>> {
    let names: Vec<&str> = parts.iter().map(|p| (*p).into().name).collect();
    let mut known = names.clone();
    known.extend_from_slice(fence.also_known);
    let unknown = schema::unknown_parts(conn, &known)?;
    if !unknown.is_empty() && !fence.allow_newer {
        return Err(schema::NewerSchema { db: db.display().to_string(), unknown }.into());
    }
    let pending = schema::unrecorded_parts(conn, parts)?;
    if !pending.is_empty() {
        let serving_this =
            fence.serving.is_some_and(|l| lock::canonical_db_path(db).is_ok_and(|p| p == l.database()));
        if !serving_this {
            lock::refuse_if_served(db, &pending)?;
        }
    }
    Ok(unknown)
}

/// Upper bound in bytes SQLite trims a reset WAL file back down to on the
/// writer connection (`PRAGMA journal_size_limit`). Twice the ~16 MiB
/// `wal_autocheckpoint` target and half the 64 MiB doctor threshold so normal
/// checkpoint cycles do not repeatedly truncate while a one-off long reader
/// spike cannot leave the `-wal` file permanently oversized.
pub const WAL_JOURNAL_SIZE_LIMIT_BYTES: i64 = 32 * 1024 * 1024;

/// Outcome of a non-blocking `PRAGMA wal_checkpoint(PASSIVE)` probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalCheckpointInfo {
    /// True when a reader or writer kept some WAL frames from being checkpointed.
    pub busy: bool,
    /// Total frames currently in the WAL file.
    pub log_frames: i64,
    /// Frames copied back into the main database file.
    pub checkpointed_frames: i64,
}

impl WalCheckpointInfo {
    /// Frames in the WAL not yet checkpointed into the main database file.
    pub fn uncheckpointed_frames(self) -> i64 {
        (self.log_frames - self.checkpointed_frames).max(0)
    }
}

fn configure(conn: &Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(WRITER_BUSY_TIMEOUT)?;
    // Writer-only page cache budget: 16 MiB on the single writer connection
    // (readers keep SQLite's 2 MiB default; no mmap), a 16 MiB WAL
    // autocheckpoint threshold (4,000 x 4 KiB pages) so multi-index batched
    // writes do not thrash the cache or checkpoint mid-burst, and a 32 MiB
    // journal_size_limit so a WAL reset truncates away any past reader-pinned
    // high-water mark.
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -16384;
         PRAGMA wal_autocheckpoint = 4000;",
    )?;
    conn.pragma_update(None, "journal_size_limit", WAL_JOURNAL_SIZE_LIMIT_BYTES)
}

impl Db {
    /// Open (creating if needed) the database at `path` and apply `parts`.
    /// Refuses a database that records a part not in `parts` (see [`Fence`]).
    pub fn open<P: Into<Part> + Copy>(path: &Path, parts: &[P]) -> anyhow::Result<Self> {
        Self::open_with(path, parts, Fence::default())
    }

    /// [`Db::open`] with an explicit [`Fence`].
    pub fn open_with<P: Into<Part> + Copy>(
        path: &Path,
        parts: &[P],
        fence: Fence<'_>,
    ) -> anyhow::Result<Self> {
        // A new database is owner-only from its first byte: its directory is
        // created 0700 and the file 0600 before SQLite opens it, and SQLite
        // gives the -wal and -shm files the database file's mode.
        if let Some(dir) = path.parent() {
            crate::private_fs::create_private_dir_all(dir)?;
        }
        let literal = literal_sqlite_path(path);
        if literal.as_os_str() != ":memory:" {
            crate::private_fs::precreate_private_file(literal.as_ref())?;
        }
        let mut writer = Connection::open(literal.as_ref())?;
        configure(&writer)?;
        let mut ignored = Vec::new();
        schema::apply_checked(&mut writer, parts, &mut |c| {
            ignored = check_fence(c, parts, fence, path)?;
            Ok(())
        })?;
        crate::ledger::check_hash_form(&writer)?;
        let mut readers = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            readers.push(open_reader(path)?);
        }
        Ok(Self::from_parts(Some(path.to_path_buf()), writer, readers, ignored))
    }

    /// An in-memory database (tests). Reads share the writer connection.
    pub fn open_in_memory<P: Into<Part> + Copy>(parts: &[P]) -> anyhow::Result<Self> {
        let mut writer = Connection::open_in_memory()?;
        writer.execute_batch("PRAGMA foreign_keys = ON;")?;
        schema::apply(&mut writer, parts)?;
        crate::ledger::check_hash_form(&writer)?;
        Ok(Self::from_parts(None, writer, Vec::new(), Vec::new()))
    }

    /// Build an in-memory database with `parts` applied and return its
    /// serialized SQLite image for fast, lock-free cloning via
    /// [`Db::open_in_memory_template`] (tests).
    pub fn serialize_in_memory<P: Into<Part> + Copy>(parts: &[P]) -> anyhow::Result<Vec<u8>> {
        let mut writer = Connection::open_in_memory()?;
        writer.execute_batch("PRAGMA foreign_keys = ON;")?;
        schema::apply(&mut writer, parts)?;
        crate::ledger::check_hash_form(&writer)?;
        let data = writer.serialize(rusqlite::MAIN_DB)?;
        Ok(data.to_vec())
    }

    /// Open a fresh writable in-memory [`Db`] initialized from serialized
    /// template bytes produced by [`Db::serialize_in_memory`] (tests).
    pub fn open_in_memory_template(bytes: &[u8]) -> anyhow::Result<Self> {
        let mut writer = Connection::open_in_memory()?;
        writer.deserialize_read_exact(rusqlite::MAIN_DB, bytes, bytes.len(), false)?;
        writer.execute_batch("PRAGMA foreign_keys = ON;")?;
        Ok(Self::from_parts(None, writer, Vec::new(), Vec::new()))
    }

    /// The recorded parts this build does not know that the open ignored
    /// because [`Fence::allow_newer`] was set. Empty for a fenced open.
    pub fn ignored_newer_parts(&self) -> &[String] {
        &self.inner.ignored_newer
    }

    fn from_parts(
        path: Option<PathBuf>,
        mut writer: Connection,
        readers: Vec<Connection>,
        ignored_newer: Vec<String>,
    ) -> Self {
        let writer_deadline = Arc::new(AtomicU64::new(0));
        let _ = install_writer_progress_handler(&mut writer, &writer_deadline);
        let wal_path = path.as_deref().map(crate::backup::wal_sidecar_path);
        let initial_wal =
            wal_path.as_deref().and_then(|p| std::fs::metadata(p).ok()).map(|m| m.len()).unwrap_or(0);
        let page_size = writer
            .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
            .ok()
            .filter(|&v| v > 0)
            .map_or(4096, |v| v as u64);
        let (events, _) = broadcast::channel(1024);
        Self {
            inner: Arc::new(Inner {
                id: NEXT_DB_ID.fetch_add(1, Ordering::Relaxed),
                path,
                wal_path,
                page_size,
                writer: Mutex::new(writer),
                writer_deadline,
                writer_unusable: OnceLock::new(),
                writer_recoveries: AtomicU64::new(0),
                #[cfg(test)]
                fail_restore: std::sync::atomic::AtomicBool::new(false),
                readers: Mutex::new(Pool {
                    idle: readers,
                    overflow: 0,
                    vacant: 0,
                    checkpoint_draining: false,
                }),
                reader_free: Condvar::new(),
                checkpoint_drained: Condvar::new(),
                reader_wait: READER_WAIT,
                wal_peak_bytes: AtomicU64::new(initial_wal),
                wal_restart: WalRestartConfig::default(),
                wal_checkpoint: Mutex::new(WalCheckpointState::default()),
                events,
                ignored_newer,
            }),
        }
    }

    /// Process-unique identifier for this opened database handle (distinguishes
    /// separate in-memory databases as well as distinct opens).
    pub fn instance_id(&self) -> u64 {
        self.inner.id
    }

    pub fn path(&self) -> Option<&Path> {
        self.inner.path.as_deref()
    }

    /// Subscribe to events committed from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.inner.events.subscribe()
    }

    /// Run `f` in a `BEGIN IMMEDIATE` transaction on the writer. Commits when
    /// `f` returns `Ok`, rolls back otherwise. Ledger events appended inside
    /// are broadcast to subscribers only after the commit succeeds.
    ///
    /// Events appended with [`crate::ledger::append_surviving`] (a refusal
    /// recorded by the call it refuses) outlive a rollback: when `f` fails,
    /// or the commit does, they are appended again in a separate small
    /// transaction on the same writer, still under the writer lock, and the
    /// original error is returned.
    ///
    /// The transaction carries the [`crate::ledger::LedgerActor`] scoped over
    /// the calling task, if any ([`crate::ledger::scope_actor`]).
    pub fn write<T>(&self, f: impl FnOnce(&mut WriteTx<'_>) -> UaResult<T>) -> UaResult<T> {
        self.write_as(
            crate::ledger::current_actor(),
            crate::approvals::current_caller_provenance(),
            crate::ledger::current_oauth_context(),
            f,
        )
    }

    /// The writer connection. Refused once the writer is unusable. A
    /// poisoned lock means a panic under it that [`Db::guarded`] did not
    /// see, so nothing about the connection is known: the writer becomes
    /// unusable instead of being used as it was left.
    fn writer(&self) -> UaResult<MutexGuard<'_, Connection>> {
        if let Some(why) = self.inner.writer_unusable.get() {
            return Err(writer_unusable(why));
        }
        match self.inner.writer.lock() {
            Ok(conn) => match self.inner.writer_unusable.get() {
                // Given up while this call waited for the lock: the flag is
                // set under the lock, so it is seen here.
                Some(why) => Err(writer_unusable(why)),
                None => Ok(conn),
            },
            Err(_) => Err(self.give_up_writer(POISONED)),
        }
    }

    /// Mark the writer unusable for `why`, once, and return the error every
    /// write gets from now on.
    fn give_up_writer(&self, why: &str) -> UaError {
        let mut first = false;
        let why = self.inner.writer_unusable.get_or_init(|| {
            first = true;
            why.to_string()
        });
        if first {
            tracing::error!(
                marker = WRITER_UNUSABLE_MARKER,
                reason = %why,
                "the database writer refuses every write until the process restarts"
            );
        }
        writer_unusable(why)
    }

    /// Run `f` on the writer connection `conn`, and if it panics restore the
    /// writer before the panic goes on to the caller. The lock is released
    /// first, so the panic does not poison it.
    fn guarded<T>(&self, mut conn: MutexGuard<'_, Connection>, f: impl FnOnce(&mut Connection) -> T) -> T {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut conn))) {
            Ok(out) => out,
            Err(panic) => {
                let restored = restore_writer(&mut conn, &self.inner.writer_deadline);
                #[cfg(test)]
                let restored = match self.inner.fail_restore.load(Ordering::Relaxed) {
                    true => Err("a test made the restore fail".to_string()),
                    false => restored,
                };
                match restored {
                    Ok(()) => {
                        let n = self.inner.writer_recoveries.fetch_add(1, Ordering::Relaxed) + 1;
                        tracing::error!(
                            marker = WRITER_RECOVERED_MARKER,
                            recovered_panics = n,
                            "a panic under the database writer: any open transaction was rolled back and \
                             the writer goes on"
                        );
                    }
                    Err(why) => {
                        self.give_up_writer(&format!(
                            "the writer could not be restored after a panic: {why}"
                        ));
                    }
                }
                drop(conn);
                std::panic::resume_unwind(panic)
            }
        }
    }

    /// Whether the writer recovered from panics, and whether it gave up.
    pub fn writer_health(&self) -> WriterHealth {
        WriterHealth {
            recovered_panics: self.inner.writer_recoveries.load(Ordering::Relaxed),
            unusable: self.inner.writer_unusable.get().cloned(),
        }
    }

    /// [`Db::write`] with an explicit actor, optional client-asserted caller
    /// provenance, and optional authoritative OAuth grant context: the ones
    /// [`Db::write_async`] captured on the calling task before moving to a
    /// blocking thread.
    fn write_as<T>(
        &self,
        actor: Option<crate::ledger::LedgerActor>,
        provenance: Option<ua_core::CallerProvenance>,
        oauth: Option<crate::ledger::OAuthCallContext>,
        f: impl FnOnce(&mut WriteTx<'_>) -> UaResult<T>,
    ) -> UaResult<T> {
        let mut body = Body::new(f);
        self.write_erased(actor, provenance, oauth, &mut |wtx: &mut WriteTx<'_>| body.run(|f| f(wtx)))?;
        body.value()
    }

    /// [`Db::write_as`] for a body that returns nothing. Every [`Db::write`]
    /// and [`Db::write_async`] runs through this one function: what is
    /// compiled for each caller is only its own body.
    fn write_erased(
        &self,
        actor: Option<crate::ledger::LedgerActor>,
        provenance: Option<ua_core::CallerProvenance>,
        oauth: Option<crate::ledger::OAuthCallContext>,
        f: &mut dyn FnMut(&mut WriteTx<'_>) -> UaResult<()>,
    ) -> UaResult<()> {
        let conn = self.writer()?;
        self.guarded(conn, |conn| {
            let (out, pending) =
                run_write(conn, Some(&self.inner.writer_deadline), actor, provenance, oauth, f);
            // Broadcast committed events before any bounded WAL checkpoint runs so
            // stream subscribers never wait on checkpoint maintenance.
            for ev in pending {
                let _ = self.inner.events.send(ev);
            }
            // Keep WAL maintenance under the same writer lock (a later try_lock
            // would starve under heavy concurrent writers). A committed write never
            // fails because of checkpoint maintenance.
            if out.is_ok() {
                self.maybe_bound_wal_locked(conn);
            }
            out
        })
    }

    fn record_wal_bytes(&self, bytes: u64) -> u64 {
        self.inner.wal_peak_bytes.fetch_max(bytes, Ordering::Relaxed).max(bytes)
    }

    fn sample_wal_bytes(&self) -> Option<u64> {
        let wal_path = self.inner.wal_path.as_deref()?;
        let bytes = std::fs::metadata(wal_path).map(|m| m.len()).unwrap_or(0);
        self.record_wal_bytes(bytes);
        Some(bytes)
    }

    /// Peak observed `-wal` file size in bytes since this [`Db`] was opened
    /// (also samples the current file size so the peak is never below current).
    /// Returns `None` for in-memory databases.
    pub fn wal_peak_bytes(&self) -> Option<u64> {
        self.sample_wal_bytes()?;
        Some(self.inner.wal_peak_bytes.load(Ordering::Relaxed))
    }

    /// Counts and pause/passive durations of bounded `RESTART` checkpoints run
    /// by this [`Db`] since open.
    pub fn wal_restart_stats(&self) -> WalRestartStats {
        let st = self.inner.wal_checkpoint.lock().unwrap_or_else(|e| e.into_inner());
        WalRestartStats {
            soft_attempts: st.soft_attempts,
            soft_ok: st.soft_ok,
            hard_attempts: st.hard_attempts,
            hard_ok: st.hard_ok,
            ok: st.restart_ok,
            busy: st.restart_busy,
            max_pause: st.max_pause,
            total_pause: st.total_pause,
            passive_runs: st.passive_runs,
            total_passive: st.total_passive,
            max_passive: st.max_passive,
        }
    }

    /// Bound WAL growth under overlapping readers: when `-wal` exceeds the
    /// trigger threshold, copy frames passively with readers running, briefly
    /// drain in-process readers up to `drain_timeout`, and run
    /// `PRAGMA wal_checkpoint(RESTART)` with a short busy timeout and
    /// exponential backoff. Errors are logged only; never fails the write.
    fn maybe_bound_wal_locked(&self, conn: &Connection) {
        let Some(wal_bytes) = self.sample_wal_bytes() else {
            return;
        };
        let cfg = self.inner.wal_restart;
        if wal_bytes < cfg.trigger_bytes {
            let mut st = self.inner.wal_checkpoint.lock().unwrap_or_else(|e| e.into_inner());
            st.backoff = Duration::ZERO;
            st.next_attempt_at = None;
            st.hard_tier_tried = false;
            return;
        }
        let in_hard_tier = wal_bytes >= cfg.hard_trigger_bytes;
        let now = Instant::now();
        {
            let mut st = self.inner.wal_checkpoint.lock().unwrap_or_else(|e| e.into_inner());
            if in_hard_tier && !st.hard_tier_tried {
                // Crossing into the hard tier gets one immediate attempt with a
                // fresh backoff schedule instead of waiting out a stale
                // soft-tier backoff.
                st.hard_tier_tried = true;
                st.backoff = Duration::ZERO;
                st.next_attempt_at = None;
            } else if !in_hard_tier {
                st.hard_tier_tried = false;
                if st.next_attempt_at.is_some_and(|next| now < next) {
                    return;
                }
            } else if st.next_attempt_at.is_some_and(|next| now < next) {
                return;
            }
        }

        // Step 1: copy frames passively while readers keep running at full speed.
        // Timed separately from reader pause because the writer lock is held
        // here while readers are not yet paused.
        let passive_start = Instant::now();
        let passive: rusqlite::Result<(i64, i64, i64)> =
            conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)));
        let passive_elapsed = passive_start.elapsed();
        {
            let mut st = self.inner.wal_checkpoint.lock().unwrap_or_else(|e| e.into_inner());
            st.passive_runs = st.passive_runs.saturating_add(1);
            st.total_passive = st.total_passive.saturating_add(passive_elapsed);
            if passive_elapsed > st.max_passive {
                st.max_passive = passive_elapsed;
            }
        }
        let log_frames = match passive {
            Ok((_busy, log_frames, _ckpt)) => log_frames,
            Err(e) => {
                tracing::warn!(error = %e, wal_bytes, "passive WAL checkpoint probe failed");
                let mut st = self.inner.wal_checkpoint.lock().unwrap_or_else(|e| e.into_inner());
                advance_wal_backoff(&mut st, cfg, in_hard_tier);
                return;
            }
        };
        if log_frames <= 0 || (log_frames as u64).saturating_mul(self.inner.page_size) < cfg.trigger_bytes / 2
        {
            return;
        }

        // Step 2: pause new reader checkouts and wait up to `drain_timeout`
        // (escalated to `hard_drain_timeout` once `-wal` reaches
        // `hard_trigger_bytes`) for in-process active readers to finish.
        let drain_timeout = if in_hard_tier { cfg.hard_drain_timeout } else { cfg.drain_timeout };
        let pause_start = Instant::now();
        let drain_deadline = pause_start + drain_timeout;
        let outcome = {
            let drain_guard = {
                let mut pool = lock_pool(&self.inner);
                pool.checkpoint_draining = true;
                drop(pool);
                DrainGuard(&self.inner)
            };
            let mut pool = lock_pool(&self.inner);
            while pool.active_readers() > 0 {
                let left = drain_deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                pool = self
                    .inner
                    .checkpoint_drained
                    .wait_timeout(pool, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            let all_drained = pool.active_readers() == 0;
            drop(pool);

            if all_drained {
                // Step 3a: in-process readers are drained; keep `drain_guard`
                // held across `RESTART` so no new in-process reader takes a
                // WAL read-mark before the log resets.
                let res = run_restart_checkpoint(conn, cfg.busy_timeout);
                drop(drain_guard);
                res
            } else {
                // Step 3b: a slow reader outlived `drain_timeout`. Wake waiting
                // readers first, then try a non-blocking `RESTART` (0 ms wait)
                // in case that reader is not inside a SQLite read transaction.
                drop(drain_guard);
                run_restart_checkpoint(conn, Duration::ZERO)
            }
        };
        let pause_elapsed = pause_start.elapsed();

        let _ = self.sample_wal_bytes();
        let mut st = self.inner.wal_checkpoint.lock().unwrap_or_else(|e| e.into_inner());
        if in_hard_tier {
            st.hard_attempts = st.hard_attempts.saturating_add(1);
        } else {
            st.soft_attempts = st.soft_attempts.saturating_add(1);
        }
        st.last_pause = pause_elapsed;
        st.total_pause = st.total_pause.saturating_add(pause_elapsed);
        if pause_elapsed > st.max_pause {
            st.max_pause = pause_elapsed;
        }
        match outcome {
            Ok((false, _log, _ckpt)) => {
                st.restart_ok = st.restart_ok.saturating_add(1);
                if in_hard_tier {
                    st.hard_ok = st.hard_ok.saturating_add(1);
                } else {
                    st.soft_ok = st.soft_ok.saturating_add(1);
                }
                st.backoff = Duration::ZERO;
                st.next_attempt_at = None;
                st.hard_tier_tried = false;
            }
            Ok((true, _log, _ckpt)) => {
                st.restart_busy = st.restart_busy.saturating_add(1);
                advance_wal_backoff(&mut st, cfg, in_hard_tier);
            }
            Err(e) => {
                tracing::warn!(error = %e, wal_bytes, "bounded WAL RESTART checkpoint failed");
                advance_wal_backoff(&mut st, cfg, in_hard_tier);
            }
        }
    }

    /// Apply additional schema parts on the writer connection (for example,
    /// running `identity.v1.backfill` after `ua import python-hub` copies
    /// legacy rows into a freshly opened database).
    pub fn apply_parts<P: Into<Part> + Copy>(&self, parts: &[P]) -> anyhow::Result<Vec<&'static str>> {
        let conn = self.writer().map_err(|e| anyhow::anyhow!("{e}"))?;
        self.guarded(conn, |conn| crate::schema::apply(conn, parts))
    }

    /// Run `f` on a read connection. Blocking: from async code use
    /// [`Db::read_async`].
    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> UaResult<T>) -> UaResult<T> {
        let mut body = Body::new(f);
        self.read_erased(&mut |conn: &Connection| body.run(|f| f(conn)))?;
        body.value()
    }

    /// [`Db::read`] for a body that returns nothing, compiled once.
    fn read_erased(&self, f: &mut dyn FnMut(&Connection) -> UaResult<()>) -> UaResult<()> {
        // An in-memory database has one connection: read on the writer.
        if self.inner.path.is_none() {
            let conn = self.writer()?;
            return self.guarded(conn, |conn| f(conn));
        }
        let guard = self.reader()?;
        f(&guard)
    }

    /// Run `f` with exclusive `&mut Connection` access to a read connection
    /// (for example to install a temporary SQLite `progress_handler` deadline).
    /// Blocking: from async code use [`Db::read_mut_async`].
    pub fn read_mut<T>(&self, f: impl FnOnce(&mut Connection) -> UaResult<T>) -> UaResult<T> {
        let mut body = Body::new(f);
        self.read_mut_erased(&mut |conn: &mut Connection| body.run(|f| f(conn)))?;
        body.value()
    }

    /// [`Db::read_mut`] for a body that returns nothing, compiled once.
    fn read_mut_erased(&self, f: &mut dyn FnMut(&mut Connection) -> UaResult<()>) -> UaResult<()> {
        if self.inner.path.is_none() {
            let conn = self.writer()?;
            return self.guarded(conn, |conn| {
                let out = f(conn);
                // The body may have installed a handler of its own.
                let _ = install_writer_progress_handler(conn, &self.inner.writer_deadline);
                out
            });
        }
        let mut guard = self.reader()?;
        f(&mut guard)
    }

    /// Take a read connection of a file database: an idle pooled reader;
    /// else reopen a vacant pooled slot; else a new overflow reader while
    /// fewer than [`OVERFLOW_READERS`] are open; else (or when those opens
    /// fail) wait up to the reader wait for a reader to come back.
    fn reader(&self) -> UaResult<ReaderGuard<'_>> {
        self.reader_with_wait(self.inner.reader_wait)
    }

    fn reader_with_wait(&self, wait: Duration) -> UaResult<ReaderGuard<'_>> {
        let inner = &*self.inner;
        let path = inner.path.as_deref().ok_or_else(|| UaError::internal("no reader pool in memory"))?;
        let deadline = std::time::Instant::now() + wait;
        // Opening failed once in this call: wait for a reader instead.
        let mut open_failed: Option<rusqlite::Error> = None;
        let mut pool = lock_pool(inner);
        loop {
            if pool.checkpoint_draining {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return Err(UaError::internal(format!(
                        "no database reader came free within {wait:?} (waiting for WAL checkpoint drain)"
                    )));
                }
                pool = inner.reader_free.wait_timeout(pool, left).unwrap_or_else(|e| e.into_inner()).0;
                continue;
            }
            if let Some(conn) = pool.idle.pop() {
                return Ok(ReaderGuard { inner, lease: Some(Lease::Pooled(conn)) });
            }
            if open_failed.is_none() && (pool.vacant > 0 || pool.overflow < OVERFLOW_READERS) {
                // Reserve the slot before opening, outside the lock.
                let refill = pool.vacant > 0;
                if refill {
                    pool.vacant -= 1;
                } else {
                    pool.overflow += 1;
                }
                drop(pool);
                let opened = open_reader(path);
                pool = lock_pool(inner);
                match opened {
                    Ok(conn) if pool.checkpoint_draining => {
                        if refill {
                            pool.idle.push(conn);
                        } else {
                            pool.overflow = pool.overflow.saturating_sub(1);
                            drop(conn);
                        }
                        if pool.active_readers() == 0 {
                            inner.checkpoint_drained.notify_one();
                        }
                        continue;
                    }
                    Ok(conn) if refill => return Ok(ReaderGuard { inner, lease: Some(Lease::Pooled(conn)) }),
                    Ok(conn) => return Ok(ReaderGuard { inner, lease: Some(Lease::Overflow(conn)) }),
                    Err(e) => {
                        if refill {
                            pool.vacant += 1;
                        } else {
                            pool.overflow = pool.overflow.saturating_sub(1);
                        }
                        if pool.checkpoint_draining && pool.active_readers() == 0 {
                            inner.checkpoint_drained.notify_one();
                        }
                        open_failed = Some(e);
                        continue;
                    }
                }
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                let why = open_failed.map(|e| format!(" (opening another failed: {e})")).unwrap_or_default();
                return Err(UaError::internal(format!("no database reader came free within {wait:?}{why}")));
            }
            pool = inner.reader_free.wait_timeout(pool, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Lightweight read probe (`SELECT 1`) used by readiness checks. For a
    /// file-backed database, waits at most `wait` for a pooled or overflow
    /// reader so readiness probes fail fast when the store is wedged.
    pub fn ping_with_timeout(&self, wait: Duration) -> UaResult<()> {
        if let Some(why) = self.inner.writer_unusable.get() {
            return Err(writer_unusable(why));
        }
        if self.inner.writer.is_poisoned() {
            return Err(self.give_up_writer(POISONED));
        }
        if self.inner.path.is_none() {
            let conn = self.writer()?;
            let _: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
            return Ok(());
        }
        let guard = self.reader_with_wait(wait)?;
        let _: i64 = guard.query_row("SELECT 1", [], |r| r.get(0))?;
        Ok(())
    }

    /// Lightweight read probe (`SELECT 1`) using the default reader wait.
    pub fn ping(&self) -> UaResult<()> {
        self.ping_with_timeout(self.inner.reader_wait)
    }

    /// Async wrapper around [`Db::ping_with_timeout`].
    pub async fn ping_async(&self, wait: Duration) -> UaResult<()> {
        let db = self.clone();
        tokio::task::spawn_blocking(move || db.ping_with_timeout(wait))
            .await
            .map_err(|e| UaError::internal(format!("blocking task failed: {e}")))?
    }

    /// Checkpoint the WAL into the main database file and truncate it
    /// (`PRAGMA wal_checkpoint(TRUNCATE)`), as a clean shutdown does. Returns
    /// `(busy, wal_frames, checkpointed_frames)`; `busy` is true when a
    /// reader kept the checkpoint from completing. A no-op in memory.
    pub fn checkpoint_truncate(&self) -> UaResult<(bool, i64, i64)> {
        if self.inner.path.is_none() {
            return Ok((false, 0, 0));
        }
        let conn = self.writer()?;
        let (busy, log, done): (i64, i64, i64) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok((busy != 0, log, done))
    }

    /// Run a non-blocking passive WAL checkpoint (`PRAGMA wal_checkpoint(PASSIVE)`)
    /// on the writer connection to report WAL log vs checkpointed frame counts.
    /// Never blocks readers or waits for another writer; returns `None` for
    /// in-memory databases, non-WAL mode, or when the writer lock is currently
    /// busy.
    pub fn wal_checkpoint_passive_try(&self) -> Option<WalCheckpointInfo> {
        self.inner.path.as_ref()?;
        let conn = self.inner.writer.try_lock().ok()?;
        if self.inner.writer_unusable.get().is_some() {
            return None;
        }
        let (busy, log, done): (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .ok()?;
        if log < 0 || done < 0 {
            return None;
        }
        Some(WalCheckpointInfo { busy: busy != 0, log_frames: log, checkpointed_frames: done })
    }

    /// Async wrapper around [`Db::wal_checkpoint_passive_try`].
    pub async fn wal_checkpoint_passive_try_async(&self) -> Option<WalCheckpointInfo> {
        let db = self.clone();
        tokio::task::spawn_blocking(move || db.wal_checkpoint_passive_try()).await.ok().flatten()
    }

    /// Async wrapper around [`Db::write`] for use from tokio tasks.
    pub async fn write_async<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut WriteTx<'_>) -> UaResult<T> + Send + 'static,
    ) -> UaResult<T> {
        let db = self.clone();
        let actor = crate::ledger::current_actor();
        let provenance = crate::approvals::current_caller_provenance();
        let oauth = crate::ledger::current_oauth_context();
        crate::hold::run(move || db.write_as(actor, provenance, oauth, f)).await
    }

    /// Async wrapper around [`Db::read`].
    pub async fn read_async<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> UaResult<T> + Send + 'static,
    ) -> UaResult<T> {
        let db = self.clone();
        crate::hold::run(move || db.read(f)).await
    }

    /// Async wrapper around [`Db::read_mut`].
    pub async fn read_mut_async<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> UaResult<T> + Send + 'static,
    ) -> UaResult<T> {
        let db = self.clone();
        crate::hold::run(move || db.read_mut(f)).await
    }
}

/// A write transaction plus the ledger events it will publish on commit.
pub struct WriteTx<'c> {
    tx: Transaction<'c>,
    deadline: Option<Arc<AtomicU64>>,
    pub(crate) pending: Vec<Event>,
    /// Copies of the events appended with
    /// [`crate::ledger::append_surviving`], recorded again if this
    /// transaction rolls back.
    pub(crate) surviving: Vec<EventInput>,
    /// The verified principal of the tool call this transaction runs in,
    /// stamped by [`crate::ledger::append`] on the events it attributes to
    /// that caller (slice I7e).
    pub(crate) actor: Option<crate::ledger::LedgerActor>,
    /// Client-asserted, strictly non-authoritative caller provenance captured
    /// from the calling task (`#3186` Slice 1) for recording on parked
    /// approvals and approval ledger events only.
    pub(crate) provenance: Option<ua_core::CallerProvenance>,
    /// Authoritative OAuth grant context captured from the calling task
    /// (`#3425` Slice 2) for one-shot approval grant binding and ledger
    /// provenance stamping.
    pub(crate) oauth_ctx: Option<crate::ledger::OAuthCallContext>,
    /// The stamping boundary once this transaction has looked it up or
    /// written it (`crate::ledger`, `ACTOR_MARKER_CHANNEL`), so later
    /// appends in the same transaction skip the lookup.
    pub(crate) actor_marker: Option<i64>,
    /// Nesting depth for [`WriteTx::savepoint`] so nested savepoints get
    /// distinct SQLite savepoint names.
    savepoint_depth: u32,
    /// Set if a savepoint release or rollback fails so `run_write` refuses to
    /// commit the enclosing transaction even if the caller swallows the error.
    poisoned: Option<String>,
}

impl WriteTx<'_> {
    pub(crate) fn deadline_slot(&self) -> Option<Arc<AtomicU64>> {
        self.deadline.as_ref().map(Arc::clone)
    }

    /// Client-asserted caller provenance scoped on the task that opened this
    /// write transaction (`#3186` Slice 1). Restricted by static guard to
    /// approval park/consume/refuse recording sites only.
    pub fn caller_provenance(&self) -> Option<&ua_core::CallerProvenance> {
        self.provenance.as_ref()
    }

    /// Authoritative OAuth grant context scoped on the task that opened this
    /// write transaction (`#3425` Slice 2).
    pub fn oauth_context(&self) -> Option<&crate::ledger::OAuthCallContext> {
        self.oauth_ctx.as_ref()
    }

    /// Domain-separated `ua-oauth-grant-v1` digest when this write transaction
    /// runs under an authoritative OAuth grant matching `(org_id, label)`.
    pub fn oauth_grant_digest_for(&self, org_id: &str, label: &str) -> Option<&str> {
        self.oauth_ctx
            .as_ref()
            .filter(|ctx| ctx.matches_caller(org_id, label))
            .map(|ctx| ctx.grant_digest.as_str())
    }

    /// Run `f` inside a named SQLite savepoint of this transaction (task #3094).
    ///
    /// On `Ok`, the savepoint is released into the enclosing transaction. On
    /// `Err`, both SQLite writes and in-memory `pending`/`surviving` ledger
    /// queues plus the cached `actor_marker` written inside `f` are rolled back
    /// so a best-effort sub-operation that fails never leaves orphan rows,
    /// orphan ledger events, or ghost broadcast events when the outer
    /// transaction commits. If SQLite fails to release or roll back the
    /// savepoint, the transaction is poisoned so `run_write` aborts and rolls
    /// back the entire outer transaction even if the caller ignores the error.
    pub fn savepoint<T>(&mut self, f: impl FnOnce(&mut WriteTx<'_>) -> UaResult<T>) -> UaResult<T> {
        if let Some(reason) = &self.poisoned {
            return Err(UaError::internal(reason.clone()));
        }
        let depth = self.savepoint_depth;
        let name = format!("ua_tx_sp_{depth}");
        let pending_len = self.pending.len();
        let surviving_len = self.surviving.len();
        let saved_actor_marker = self.actor_marker;
        self.tx.execute_batch(&format!("SAVEPOINT {name}"))?;
        self.savepoint_depth = depth.saturating_add(1);
        let outcome = f(self);
        self.savepoint_depth = depth;
        match outcome {
            Ok(v) => {
                if let Err(e) = self.tx.execute_batch(&format!("RELEASE SAVEPOINT {name}")) {
                    let msg = format!("savepoint {name} release failed: {e}");
                    self.poisoned.get_or_insert_with(|| msg.clone());
                    return Err(UaError::internal(msg));
                }
                Ok(v)
            }
            Err(e) => {
                self.pending.truncate(pending_len);
                self.surviving.truncate(surviving_len);
                self.actor_marker = saved_actor_marker;
                // SQLite requires releasing after `ROLLBACK TO` so the
                // savepoint does not remain active on the stack.
                if let Err(rb_err) =
                    self.tx.execute_batch(&format!("ROLLBACK TO SAVEPOINT {name}; RELEASE SAVEPOINT {name}"))
                {
                    self.poisoned
                        .get_or_insert_with(|| format!("savepoint {name} rollback failed: {rb_err}"));
                }
                Err(e)
            }
        }
    }
}

/// Run `f` inside a `BEGIN IMMEDIATE` transaction on an already-opened writer
/// connection so `ua-store` recovery paths can append hash-chained ledger
/// events atomically without bypassing `ledger::append`.
pub(crate) fn write_on_connection<T>(
    conn: &mut Connection,
    f: impl FnOnce(&mut WriteTx<'_>) -> UaResult<T>,
) -> UaResult<T> {
    let mut body = Body::new(f);
    run_write(conn, None, None, None, None, &mut |wtx: &mut WriteTx<'_>| body.run(|f| f(wtx))).0?;
    body.value()
}

/// Why a writer whose lock was poisoned is given up.
const POISONED: &str = "a panic while the writer was in use left it in an unknown state";

/// What every write is refused with once the writer is unusable.
fn writer_unusable(why: &str) -> UaError {
    UaError::internal(format!("writer_unusable: {why}"))
}

/// A caller's body and the value it returned, for a core that is compiled
/// once and so cannot know the value's type: the core runs the body through
/// a closure that returns nothing, and the caller takes the value afterwards.
struct Body<F, T> {
    f: Option<F>,
    value: Option<T>,
}

impl<F, T> Body<F, T> {
    fn new(f: F) -> Self {
        Self { f: Some(f), value: None }
    }

    /// Run the body, once, as `call` applies it. A second run is refused:
    /// a core that asked twice would otherwise repeat a caller's writes.
    fn run(&mut self, call: impl FnOnce(F) -> UaResult<T>) -> UaResult<()> {
        let f = self.f.take().ok_or_else(|| UaError::internal("a database body was run twice"))?;
        self.value = Some(call(f)?);
        Ok(())
    }

    /// What the body returned. Only asked after the core reported success,
    /// which it does only after it ran the body.
    fn value(self) -> UaResult<T> {
        self.value.ok_or_else(|| UaError::internal("a database body was never run"))
    }
}

fn advance_wal_backoff(st: &mut WalCheckpointState, cfg: WalRestartConfig, in_hard_tier: bool) {
    let cap = if in_hard_tier { cfg.hard_backoff_max } else { cfg.backoff_max };
    let next =
        if st.backoff.is_zero() { cfg.backoff_min.min(cap) } else { st.backoff.saturating_mul(2).min(cap) };
    st.backoff = next;
    st.next_attempt_at = Some(Instant::now() + next);
}

fn run_restart_checkpoint(conn: &Connection, timeout: Duration) -> rusqlite::Result<(bool, i64, i64)> {
    let _restore = BusyTimeoutGuard(conn);
    conn.busy_timeout(timeout)?;
    let (busy, log, done): (i64, i64, i64) =
        conn.query_row("PRAGMA wal_checkpoint(RESTART)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok((busy != 0, log, done))
}

/// One write transaction on `conn`: the result of `f` (or of the commit)
/// and the events to broadcast. When the transaction does not commit, the
/// surviving events are recorded in a transaction of their own.
fn run_write(
    conn: &mut Connection,
    deadline: Option<&Arc<AtomicU64>>,
    actor: Option<crate::ledger::LedgerActor>,
    provenance: Option<ua_core::CallerProvenance>,
    oauth: Option<crate::ledger::OAuthCallContext>,
    f: &mut dyn FnMut(&mut WriteTx<'_>) -> UaResult<()>,
) -> (UaResult<()>, Vec<Event>) {
    let (failure, surviving) = {
        let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
            Ok(tx) => tx,
            Err(e) => return (Err(e.into()), Vec::new()),
        };
        let mut wtx = WriteTx {
            tx,
            deadline: deadline.map(Arc::clone),
            pending: Vec::new(),
            surviving: Vec::new(),
            actor: actor.clone(),
            provenance,
            oauth_ctx: oauth.clone(),
            actor_marker: None,
            savepoint_depth: 0,
            poisoned: None,
        };
        let out = f(&mut wtx);
        let WriteTx { tx, pending, surviving, poisoned, .. } = wtx;
        if let Some(reason) = poisoned {
            // Dropping the transaction rolls back the entire outer write even
            // if the caller swallowed the savepoint error and returned Ok.
            (UaError::internal(reason), surviving)
        } else {
            match out {
                Ok(()) => match tx.commit() {
                    Ok(()) => return (Ok(()), pending),
                    Err(e) => (UaError::from(e), surviving),
                },
                // Dropping the transaction rolls it back.
                Err(e) => (e, surviving),
            }
        }
    };
    if surviving.is_empty() {
        return (Err(failure), Vec::new());
    }
    (Err(failure), record_surviving(conn, actor, oauth, surviving))
}

/// Append `events` in a transaction of their own, after the transaction
/// that first appended them rolled back. A failure here is logged, never
/// returned: the caller reports the original error.
fn record_surviving(
    conn: &mut Connection,
    actor: Option<crate::ledger::LedgerActor>,
    oauth: Option<crate::ledger::OAuthCallContext>,
    events: Vec<EventInput>,
) -> Vec<Event> {
    let n = events.len();
    let recorded = (|| -> UaResult<Vec<Event>> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // The same actor and OAuth context as the transaction that first
        // appended them, so a surviving event is stamped identically.
        let mut wtx = WriteTx {
            tx,
            deadline: None,
            pending: Vec::new(),
            surviving: Vec::new(),
            actor,
            provenance: None,
            oauth_ctx: oauth,
            actor_marker: None,
            savepoint_depth: 0,
            poisoned: None,
        };
        for ev in events {
            crate::ledger::append(&mut wtx, ev)?;
        }
        let WriteTx { tx, pending, .. } = wtx;
        tx.commit()?;
        Ok(pending)
    })();
    recorded.unwrap_or_else(|e| {
        tracing::error!(error = %e, events = n, "could not record the events a rolled-back write kept");
        Vec::new()
    })
}

impl<'c> Deref for WriteTx<'c> {
    type Target = Transaction<'c>;
    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl DerefMut for WriteTx<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.tx
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::time::Instant;

    use super::*;
    use crate::schema::SchemaPart;

    const PART: SchemaPart = SchemaPart {
        name: "pool_test.v1",
        sql: "CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, v TEXT);",
    };

    fn file_db() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db"), &[PART]).unwrap();
        (dir, db)
    }

    /// A file database whose reads wait at most `wait` for a reader.
    fn file_db_waiting(wait: Duration) -> (tempfile::TempDir, Db) {
        let (dir, db) = file_db();
        let inner = Arc::try_unwrap(db.inner).ok().expect("only handle");
        let db = Db { inner: Arc::new(Inner { reader_wait: wait, ..inner }) };
        (dir, db)
    }

    /// Lend out every pooled and overflow reader on threads that hold them
    /// until `release` is dropped. Returns once all are lent.
    fn hold_all(db: &Db) -> (std::sync::mpsc::Sender<()>, Vec<std::thread::JoinHandle<()>>) {
        let n = READERS + OVERFLOW_READERS;
        let started = Arc::new(Barrier::new(n + 1));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(Mutex::new(rx));
        let threads = (0..n)
            .map(|_| {
                let (db, started, rx) = (db.clone(), started.clone(), rx.clone());
                std::thread::spawn(move || {
                    db.read(|_| {
                        started.wait();
                        // Wait for the release (the sender dropped).
                        let _ = rx.lock().unwrap().recv();
                        Ok(())
                    })
                    .unwrap()
                })
            })
            .collect();
        started.wait();
        (tx, threads)
    }

    fn idle(db: &Db) -> usize {
        lock_pool(&db.inner).idle.len()
    }

    fn overflow(db: &Db) -> usize {
        lock_pool(&db.inner).overflow
    }

    const NEWER: SchemaPart =
        SchemaPart { name: "newer.v1", sql: "CREATE TABLE IF NOT EXISTS n (id INTEGER);" };
    const LATER: SchemaPart =
        SchemaPart { name: "later.v1", sql: "CREATE TABLE IF NOT EXISTS l (id INTEGER);" };

    fn part_names(db: &Db) -> Vec<String> {
        db.read(|c| {
            let mut stmt = c.prepare("SELECT name FROM schema_parts ORDER BY name")?;
            Ok(stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
        })
        .unwrap()
    }

    #[test]
    fn a_database_with_a_part_this_build_does_not_know_is_refused_before_anything_applies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hub.db");
        drop(Db::open(&path, &[PART, NEWER]).unwrap());
        // The older build: it knows PART, has a part of its own still pending
        // (LATER), and does not know NEWER.
        let err = Db::open(&path, &[PART, LATER]).err().expect("refused").to_string();
        assert!(err.contains("written by a newer build"), "{err}");
        assert!(err.contains("[newer.v1]"), "names the unknown part: {err}");
        assert!(err.contains(&path.display().to_string()), "{err}");
        assert!(err.contains("UA_ALLOW_NEWER_SCHEMA=1"), "{err}");
        // Refused before applying: LATER was not recorded.
        let db = Db::open(&path, &[PART, NEWER]).unwrap();
        assert_eq!(part_names(&db), ["newer.v1", "pool_test.v1"]);
        assert!(db.ignored_newer_parts().is_empty());
    }

    #[test]
    fn the_override_opens_and_names_what_it_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hub.db");
        drop(Db::open(&path, &[PART, NEWER]).unwrap());
        let db = Db::open_with(&path, &[PART], Fence { allow_newer: true, ..Fence::default() }).unwrap();
        assert_eq!(db.ignored_newer_parts(), ["newer.v1"]);
    }

    #[test]
    fn a_part_known_by_name_but_not_applied_here_is_not_from_a_newer_build() {
        // A lean build (a feature compiled out) or an optional part: the
        // build knows the name and does not apply it on this open.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hub.db");
        drop(Db::open(&path, &[PART, NEWER]).unwrap());
        let db =
            Db::open_with(&path, &[PART], Fence { also_known: &["newer.v1"], ..Fence::default() }).unwrap();
        assert!(db.ignored_newer_parts().is_empty());
        // And a new file has nothing recorded yet.
        Db::open(&dir.path().join("fresh.db"), &[PART]).unwrap();
    }

    /// `flock` locks belong to the open file, so a `ServeLock` taken here
    /// stands for another process holding it.
    #[cfg(unix)]
    #[test]
    fn the_default_open_refuses_to_migrate_while_another_holder_has_the_serve_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hub.db");
        // No serve: a new database migrates.
        drop(Db::open(&path, &[PART]).unwrap());
        let serve = ServeLock::acquire(&path).unwrap();
        // A no-op open beside the serve works.
        drop(Db::open(&path, &[PART]).unwrap());
        // A migration is refused before it applies anything, override or not.
        for fence in [Fence::default(), Fence { allow_newer: true, ..Fence::default() }] {
            let err = Db::open_with(&path, &[PART, LATER], fence).err().expect("refused").to_string();
            assert!(err.contains("a running `ua serve` holds the database"), "{err}");
            assert!(err.contains("[later.v1]"), "{err}");
        }
        assert_eq!(part_names(&Db::open(&path, &[PART]).unwrap()), ["pool_test.v1"]);
        // A lock held for another database is no proof.
        let other = ServeLock::acquire(&dir.path().join("other.db")).unwrap();
        let wrong = Fence { serving: Some(&other), ..Fence::default() };
        assert!(Db::open_with(&path, &[PART, LATER], wrong).is_err());
        // The serving process, with its own lock as proof, migrates.
        let mine = Fence { serving: Some(&serve), ..Fence::default() };
        let db = Db::open_with(&path, &[PART, LATER], mine).unwrap();
        assert_eq!(part_names(&db), ["later.v1", "pool_test.v1"]);
        drop((db, serve));
        // With the serve gone, a plain open migrates again.
        assert_eq!(
            part_names(&Db::open(&path, &[PART, LATER, NEWER]).unwrap()),
            ["later.v1", "newer.v1", "pool_test.v1"]
        );
    }

    #[test]
    fn a_panicking_read_returns_its_reader() {
        let (_dir, db) = file_db();
        for _ in 0..(READERS * 3) {
            let d = db.clone();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                d.read::<()>(|_| panic!("boom")).unwrap();
            }));
            assert!(r.is_err());
        }
        assert_eq!(idle(&db), READERS, "every pooled reader came back");
        assert_eq!(overflow(&db), 0);
        // The pool still serves reads.
        let n: i64 = db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?)).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn a_read_left_in_a_transaction_does_not_pin_the_next_reads_snapshot() {
        let (_dir, db) = file_db();
        // Hold every reader inside an open read transaction, then release.
        let barrier = Arc::new(Barrier::new(READERS + 1));
        let threads: Vec<_> = (0..READERS)
            .map(|_| {
                let (db, b) = (db.clone(), barrier.clone());
                std::thread::spawn(move || {
                    db.read(|c| {
                        c.execute_batch("BEGIN; SELECT COUNT(*) FROM t;")?;
                        b.wait();
                        Ok(())
                    })
                    .unwrap()
                })
            })
            .collect();
        barrier.wait();
        threads.into_iter().for_each(|t| t.join().unwrap());
        db.write(|tx| {
            tx.execute("INSERT INTO t (v) VALUES ('x')", [])?;
            Ok(())
        })
        .unwrap();
        for _ in 0..READERS {
            let n: i64 = db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?)).unwrap();
            assert_eq!(n, 1, "a reader returned in a transaction would still see 0 rows");
        }
    }

    /// More concurrent reads than pooled readers: none of them takes the
    /// writer, so a write commits while every read is still in flight, and
    /// the reads beyond pool plus overflow wait instead of failing.
    #[test]
    fn concurrent_reads_beyond_the_pool_never_block_the_writer() {
        let (_dir, db) = file_db();
        let readers = READERS + OVERFLOW_READERS + 4;
        let hold = Duration::from_millis(400);
        let started = Arc::new(Barrier::new(READERS + OVERFLOW_READERS + 1));
        let threads: Vec<_> = (0..readers)
            .map(|i| {
                let (db, started) = (db.clone(), started.clone());
                std::thread::spawn(move || {
                    db.read(|c| {
                        let n: i64 = c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?;
                        if i < READERS + OVERFLOW_READERS {
                            started.wait();
                        }
                        std::thread::sleep(hold);
                        Ok(n)
                    })
                })
            })
            .collect();
        // Wait until pool and overflow are all lent out.
        started.wait();
        assert_eq!(idle(&db), 0);
        assert_eq!(overflow(&db), OVERFLOW_READERS);
        let t0 = Instant::now();
        db.write(|tx| {
            tx.execute("INSERT INTO t (v) VALUES ('w')", [])?;
            Ok(())
        })
        .unwrap();
        let write_took = t0.elapsed();
        assert!(write_took < hold / 2, "the write waited {write_took:?} behind reads");
        for t in threads {
            t.join().unwrap().unwrap();
        }
        assert_eq!(idle(&db), READERS);
        assert_eq!(overflow(&db), 0, "overflow readers are closed after use");
    }

    #[test]
    fn checkpoint_truncate_empties_the_wal() {
        let (dir, db) = file_db();
        for i in 0..50 {
            db.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [i.to_string()])?;
                Ok(())
            })
            .unwrap();
        }
        let wal = dir.path().join("hub.db-wal");
        assert!(std::fs::metadata(&wal).unwrap().len() > 0);
        let (busy, _, _) = db.checkpoint_truncate().unwrap();
        assert!(!busy);
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
        // In memory there is nothing to checkpoint.
        let mem = Db::open_in_memory(&[PART]).unwrap();
        assert_eq!(mem.checkpoint_truncate().unwrap(), (false, 0, 0));
    }

    #[test]
    fn journal_size_limit_is_configured_and_truncates_wal_after_reader_releases() {
        let (dir, db) = file_db();
        let configured_limit: i64 = {
            let conn = db.inner.writer.lock().unwrap();
            conn.query_row("PRAGMA journal_size_limit", [], |r| r.get(0)).unwrap()
        };
        assert_eq!(configured_limit, WAL_JOURNAL_SIZE_LIMIT_BYTES);

        // Lower the limit and autocheckpoint threshold on the writer so the
        // grow-past-limit -> release-reader -> shrink-on-reset cycle stays fast.
        const TEST_LIMIT: u64 = 64 * 1024;
        {
            let conn = db.inner.writer.lock().unwrap();
            conn.pragma_update(None, "journal_size_limit", TEST_LIMIT as i64).unwrap();
            conn.pragma_update(None, "wal_autocheckpoint", 8i64).unwrap();
        }
        let wal = dir.path().join("hub.db-wal");
        let payload = "x".repeat(3000);

        // Seed one row so the reader's snapshot pins a non-empty WAL.
        db.write(|tx| {
            tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
            Ok(())
        })
        .unwrap();

        // Hold a read transaction open on a reader connection so autocheckpoint
        // cannot reset the WAL while writes push it past TEST_LIMIT.
        let (reader_ready_tx, reader_ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let reader_db = db.clone();
        let reader = std::thread::spawn(move || {
            reader_db
                .read(|c| {
                    c.execute_batch("BEGIN DEFERRED;")?;
                    let _: i64 = c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?;
                    reader_ready_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    c.execute_batch("COMMIT;")?;
                    Ok(())
                })
                .unwrap();
        });
        reader_ready_rx.recv().unwrap();

        for _ in 0..80 {
            db.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                Ok(())
            })
            .unwrap();
        }
        let peak_len = std::fs::metadata(&wal).unwrap().len();
        assert!(peak_len > TEST_LIMIT, "expected WAL to exceed test limit {TEST_LIMIT}, got {peak_len}");

        // Release the read transaction and write again so SQLite checkpoints
        // and resets the WAL, truncating the file back under TEST_LIMIT.
        release_tx.send(()).unwrap();
        reader.join().unwrap();

        for _ in 0..20 {
            db.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                Ok(())
            })
            .unwrap();
        }
        let shrunk_len = std::fs::metadata(&wal).unwrap().len();
        assert!(
            shrunk_len <= TEST_LIMIT,
            "expected WAL to truncate back to <= {TEST_LIMIT} after reader release, got {shrunk_len} (peak {peak_len})"
        );

        // Passive checkpoint probe works on file DBs and returns None in memory.
        assert!(db.wal_checkpoint_passive_try().is_some());
        let mem = Db::open_in_memory(&[PART]).unwrap();
        assert!(mem.wal_checkpoint_passive_try().is_none());
    }

    #[test]
    fn a_read_fails_after_the_reader_wait_when_none_comes_free() {
        let (_dir, db) = file_db_waiting(Duration::from_millis(300));
        let (release, threads) = hold_all(&db);
        let t0 = Instant::now();
        let err = db.read(|_| Ok(())).unwrap_err();
        let waited = t0.elapsed();
        assert!(err.to_string().contains("no database reader came free"), "{err}");
        assert!(waited >= Duration::from_millis(300) && waited < Duration::from_secs(5), "{waited:?}");
        drop(release);
        threads.into_iter().for_each(|t| t.join().unwrap());
        assert_eq!(idle(&db), READERS);
    }

    /// An overflow reader that cannot be opened (here: the database file is
    /// gone) makes the read wait for a pooled reader instead of failing.
    #[test]
    fn a_failed_overflow_open_waits_for_a_pooled_reader() {
        let (dir, db) = file_db_waiting(Duration::from_secs(10));
        // Take the four pooled readers only.
        let started = Arc::new(Barrier::new(READERS + 1));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(Mutex::new(rx));
        let holders: Vec<_> = (0..READERS)
            .map(|_| {
                let (db, started, rx) = (db.clone(), started.clone(), rx.clone());
                std::thread::spawn(move || {
                    db.read(|_| {
                        started.wait();
                        let _ = rx.lock().unwrap().recv();
                        Ok(())
                    })
                    .unwrap()
                })
            })
            .collect();
        started.wait();
        // A new read-only open of a missing file fails. Move the file away
        // while the read tries, and back before a pooled reader is released.
        let (here, away) = (dir.path().join("hub.db"), dir.path().join("hub.db.away"));
        std::fs::rename(&here, &away).unwrap();
        let reader = {
            let db = db.clone();
            std::thread::spawn(move || db.read(|c| Ok(c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))?)))
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(!reader.is_finished(), "the read waits instead of failing on the overflow open");
        std::fs::rename(&away, &here).unwrap();
        drop(tx);
        holders.into_iter().for_each(|t| t.join().unwrap());
        assert_eq!(reader.join().unwrap().unwrap(), 1);
        assert_eq!(overflow(&db), 0);
    }

    /// A pooled reader that could not be replaced leaves a vacancy, and the
    /// next read that finds no idle reader opens it again.
    #[test]
    fn a_lost_pooled_reader_is_reopened_later() {
        let (_dir, db) = file_db();
        {
            let mut pool = lock_pool(&db.inner);
            pool.idle.clear();
            pool.vacant = READERS;
        }
        for _ in 0..3 {
            db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get::<_, i64>(0))?)).unwrap();
        }
        let pool = lock_pool(&db.inner);
        assert_eq!((pool.idle.len(), pool.vacant, pool.overflow), (1, READERS - 1, 0));
        drop(pool);
        // Concurrent reads refill the rest.
        let barrier = Arc::new(Barrier::new(READERS));
        let threads: Vec<_> = (0..READERS)
            .map(|_| {
                let (db, b) = (db.clone(), barrier.clone());
                std::thread::spawn(move || {
                    db.read(|_| {
                        b.wait();
                        Ok(())
                    })
                    .unwrap()
                })
            })
            .collect();
        threads.into_iter().for_each(|t| t.join().unwrap());
        let pool = lock_pool(&db.inner);
        assert_eq!((pool.idle.len(), pool.vacant), (READERS, 0));
        // Readers keep temporary tables in memory.
        drop(pool);
        let temp: i64 = db.read(|c| Ok(c.query_row("PRAGMA temp_store", [], |r| r.get(0))?)).unwrap();
        assert_eq!(temp, 2, "temp_store = MEMORY");
    }

    #[test]
    fn open_reader_does_not_interpret_file_uri_syntax() {
        // Without SQLITE_OPEN_URI, a literal `file:...` path is treated as an
        // ordinary filename (matching the writer's Connection::open) rather than
        // opening an in-memory database via `?mode=memory`.
        let err = open_reader(Path::new("file:ua_store_nonexistent_test?mode=memory"))
            .expect_err("open_reader must not parse SQLite URI syntax");
        assert!(
            matches!(
                err,
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error { code: rusqlite::ErrorCode::CannotOpen, .. },
                    _
                )
            ),
            "expected CannotOpen, got {err:?}"
        );
    }

    #[test]
    fn ping_succeeds_and_ping_with_timeout_fails_fast_when_readers_exhausted() {
        let mem = Db::open_in_memory(&[PART]).unwrap();
        mem.ping().unwrap();
        mem.ping_with_timeout(Duration::from_millis(50)).unwrap();

        let (_dir, db) = file_db();
        db.ping().unwrap();
        let (release, threads) = hold_all(&db);
        let t0 = Instant::now();
        let err = db.ping_with_timeout(Duration::from_millis(100)).unwrap_err();
        let elapsed = t0.elapsed();
        assert!(err.to_string().contains("no database reader came free"), "{err}");
        assert!(elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(2), "{elapsed:?}");
        drop(release);
        threads.into_iter().for_each(|t| t.join().unwrap());
        db.ping_with_timeout(Duration::from_millis(200)).unwrap();
    }

    #[test]
    fn write_tx_savepoint_rolls_back_rows_and_pending_events_without_aborting_outer_tx() {
        let db = Db::open_in_memory(&[crate::ledger::SCHEMA, PART]).unwrap();
        let mut rx = db.subscribe();
        db.write(|tx| {
            tx.execute("INSERT INTO t (v) VALUES (1)", [])?;
            let outer_ev = crate::ledger::append(
                tx,
                EventInput::new("default", "agent.task.updated", serde_json::json!({ "ok": true }))
                    .by("tester"),
            )?;
            assert!(outer_ev.is_some());

            let err = tx
                .savepoint(|sp| {
                    sp.execute("INSERT INTO t (v) VALUES (2)", [])?;
                    let inner_ev = crate::ledger::append(
                        sp,
                        EventInput::new("default", "agent.cost.recorded", serde_json::json!({ "ok": false }))
                            .by("tester"),
                    )?;
                    assert!(inner_ev.is_some());
                    Err::<(), _>(UaError::internal("simulated inner failure"))
                })
                .unwrap_err();
            assert!(err.to_string().contains("simulated inner failure"));

            tx.execute("INSERT INTO t (v) VALUES (3)", [])?;
            Ok(())
        })
        .unwrap();

        db.read(|c| {
            let mut stmt = c.prepare("SELECT v FROM t ORDER BY v")?;
            let vals: Vec<String> = stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
            assert_eq!(vals, vec!["1", "3"], "rolled-back savepoint row must not persist");
            let inner_count: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.cost.recorded'",
                [],
                |r| r.get(0),
            )?;
            let outer_count: i64 = c.query_row(
                "SELECT COUNT(*) FROM event_log WHERE channel = 'agent.task.updated'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(inner_count, 0, "rolled-back savepoint ledger event must not persist");
            assert_eq!(outer_count, 1, "outer ledger event must persist");
            Ok(())
        })
        .unwrap();

        let mut channels = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            channels.push(ev.channel);
        }
        assert!(
            channels.iter().any(|c| c == "agent.task.updated"),
            "outer event must broadcast: {channels:?}"
        );
        assert!(
            !channels.iter().any(|c| c == "agent.cost.recorded"),
            "rolled-back savepoint event must not broadcast: {channels:?}"
        );
    }

    #[test]
    fn write_tx_poisoned_by_failed_savepoint_rollback_aborts_outer_tx() {
        let db = Db::open_in_memory(&[crate::ledger::SCHEMA, PART]).unwrap();
        let err = db
            .write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES ('outer')", [])?;
                let _ = tx.savepoint(|sp| {
                    sp.execute("INSERT INTO t (v) VALUES ('inner')", [])?;
                    // Prematurely release the savepoint so `ROLLBACK TO` fails.
                    sp.execute_batch("RELEASE SAVEPOINT ua_tx_sp_0")?;
                    Err::<(), _>(UaError::internal("inner failed after release"))
                });
                // Caller swallows the savepoint error and returns Ok(()).
                Ok(())
            })
            .unwrap_err();
        assert!(err.to_string().contains("savepoint ua_tx_sp_0 rollback failed"), "{err}");
        let count: i64 = db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?)).unwrap();
        assert_eq!(count, 0, "poisoned outer tx must roll back completely");
    }

    #[test]
    fn open_in_memory_template_clones_isolated_writable_dbs_with_foreign_keys() {
        const TEMPLATE_PART: SchemaPart = SchemaPart {
            name: "test.template.v1",
            sql: "
                CREATE TABLE parents (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
                CREATE TABLE children (
                    id INTEGER PRIMARY KEY,
                    parent_id INTEGER NOT NULL REFERENCES parents(id)
                );
                CREATE VIRTUAL TABLE docs_fts USING fts5(body);
            ",
        };
        let bytes = Db::serialize_in_memory(&[crate::ledger::SCHEMA, TEMPLATE_PART]).unwrap();
        assert!(!bytes.is_empty());

        let db_a = Db::open_in_memory_template(&bytes).unwrap();
        let db_b = Db::open_in_memory_template(&bytes).unwrap();
        assert_ne!(db_a.instance_id(), db_b.instance_id());

        // Foreign keys must be enforced on restored template connections.
        for db in [&db_a, &db_b] {
            let fk: i64 = db.read(|c| Ok(c.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?)).unwrap();
            assert_eq!(fk, 1);
        }
        assert!(
            db_a.write(|tx| Ok(tx.execute("INSERT INTO children (parent_id) VALUES (999)", [])?)).is_err()
        );

        // Writes (including FTS5 virtual tables) in copy A stay isolated from copy B.
        db_a.write(|tx| {
            tx.execute("INSERT INTO parents (id, name) VALUES (1, 'alpha')", [])?;
            tx.execute("INSERT INTO children (parent_id) VALUES (1)", [])?;
            tx.execute("INSERT INTO docs_fts (body) VALUES ('template isolation test')", [])?;
            Ok(())
        })
        .unwrap();

        let fts_a: i64 = db_a
            .read(|c| {
                Ok(c.query_row("SELECT COUNT(*) FROM docs_fts WHERE docs_fts MATCH 'isolation'", [], |r| {
                    r.get(0)
                })?)
            })
            .unwrap();
        assert_eq!(fts_a, 1);

        let parents_b: i64 =
            db_b.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM parents", [], |r| r.get(0))?)).unwrap();
        let fts_b: i64 = db_b
            .read(|c| {
                Ok(c.query_row("SELECT COUNT(*) FROM docs_fts WHERE docs_fts MATCH 'isolation'", [], |r| {
                    r.get(0)
                })?)
            })
            .unwrap();
        assert_eq!(parents_b, 0);
        assert_eq!(fts_b, 0);
    }

    #[test]
    fn repro_and_bound_overlapping_short_readers_wal_growth() {
        use std::sync::atomic::AtomicBool;

        // Keep test fast: 32-frame (~128 KiB) passive autocheckpoint, 256 KiB
        // journal_size_limit, and 320 KiB restart trigger (> limit).
        const AUTO_CKPT_FRAMES: i64 = 32;
        const LIMIT_BYTES: i64 = 256 * 1024;
        const TRIGGER_BYTES: u64 = 320 * 1024;

        fn pct(sorted: &[u128], p: usize) -> u128 {
            if sorted.is_empty() {
                return 0;
            }
            sorted[(sorted.len().saturating_sub(1) * p) / 100]
        }

        fn run_workload(
            restart_cfg: WalRestartConfig,
        ) -> (u64, u64, i64, Option<WalCheckpointInfo>, WalRestartStats, Vec<u128>, Vec<u128>) {
            let (dir, db) = file_db();
            let inner = Arc::try_unwrap(db.inner).ok().expect("only handle");
            let db = Db { inner: Arc::new(Inner { wal_restart: restart_cfg, ..inner }) };
            {
                let conn = db.inner.writer.lock().unwrap();
                conn.pragma_update(None, "wal_autocheckpoint", AUTO_CKPT_FRAMES).unwrap();
                conn.pragma_update(None, "journal_size_limit", LIMIT_BYTES).unwrap();
            }
            let wal = dir.path().join("hub.db-wal");
            let payload = "p".repeat(3500);

            for _ in 0..10 {
                db.write(|tx| {
                    tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                    Ok(())
                })
                .unwrap();
            }

            let stop = Arc::new(AtomicBool::new(false));
            let read_samples: Arc<Mutex<Vec<u128>>> = Arc::new(Mutex::new(Vec::new()));
            let mut readers = Vec::new();
            for idx in 0..3 {
                let db = db.clone();
                let stop = Arc::clone(&stop);
                let samples = Arc::clone(&read_samples);
                readers.push(std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(idx * 4));
                    let mut local = Vec::new();
                    while !stop.load(Ordering::Relaxed) {
                        let t0 = Instant::now();
                        let _ = db.read(|c| {
                            c.execute_batch("BEGIN DEFERRED;")?;
                            let _: i64 = c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?;
                            std::thread::sleep(Duration::from_millis(12));
                            c.execute_batch("COMMIT;")?;
                            Ok(())
                        });
                        local.push(t0.elapsed().as_micros());
                    }
                    samples.lock().unwrap().extend(local);
                }));
            }
            std::thread::sleep(Duration::from_millis(20));

            let mut max_log_frames = 0i64;
            let mut max_wal_bytes = 0u64;
            let mut last_probe = None;
            let mut write_us = Vec::with_capacity(300);

            for i in 0..300 {
                let t0 = Instant::now();
                db.write(|tx| {
                    tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                    Ok(())
                })
                .unwrap();
                write_us.push(t0.elapsed().as_micros());
                if i % 30 == 29 {
                    let sz = std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
                    max_wal_bytes = max_wal_bytes.max(sz);
                    if let Some(info) = db.wal_checkpoint_passive_try() {
                        max_log_frames = max_log_frames.max(info.log_frames);
                        last_probe = Some(info);
                    }
                }
                std::thread::sleep(Duration::from_millis(1));
            }

            let peak_before_stop = std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
            max_wal_bytes = max_wal_bytes.max(peak_before_stop);
            let tracked_peak = db.wal_peak_bytes().unwrap();
            let stats = db.wal_restart_stats();

            stop.store(true, Ordering::Relaxed);
            for r in readers {
                r.join().unwrap();
            }
            write_us.sort_unstable();
            let mut read_us = read_samples.lock().unwrap().clone();
            read_us.sort_unstable();
            (max_wal_bytes, tracked_peak, max_log_frames, last_probe, stats, write_us, read_us)
        }

        // 1. Baseline (bounded RESTART disabled): PASSIVE cannot reset WAL under
        //    overlapping 12 ms readers; WAL grows linearly past 3x the limit.
        let (base_wal, base_peak, base_log, base_probe, base_stats, base_w, base_r) =
            run_workload(WalRestartConfig { trigger_bytes: u64::MAX, ..WalRestartConfig::default() });
        assert!(pct(&base_w, 50) > 0 && pct(&base_r, 50) > 0);
        assert!(
            base_wal > (LIMIT_BYTES as u64) * 3,
            "expected unbounded WAL growth > 3x limit without restart bound, got {base_wal}"
        );
        assert!(base_peak >= base_wal, "tracked peak {base_peak} must be >= observed {base_wal}");
        let lp = base_probe.expect("passive probe ran");
        assert!(lp.checkpointed_frames < lp.log_frames, "expected uncheckpointed tail: {lp:?}");
        assert!(base_log > AUTO_CKPT_FRAMES * 6, "expected monotonic log_frames, got {base_log}");
        assert_eq!(base_stats.ok, 0);

        // 2. Bounded Option A (PASSIVE preload + bounded reader drain + RESTART):
        //    WAL stays bounded near trigger_bytes with deterministic resets.
        let (fix_wal, fix_peak, _fix_log, _fix_probe, fix_stats, fix_w, fix_r) =
            run_workload(WalRestartConfig { trigger_bytes: TRIGGER_BYTES, ..WalRestartConfig::default() });
        assert!(pct(&fix_w, 50) > 0 && pct(&fix_r, 50) > 0);
        assert!(
            fix_peak <= TRIGGER_BYTES * 3,
            "expected bounded peak WAL <= 3x trigger ({}), got {fix_peak} (sampled {fix_wal})",
            TRIGGER_BYTES * 3
        );
        assert!(fix_peak < base_wal / 2, "bounded peak {fix_peak} must be well below baseline {base_wal}");
        assert!(fix_peak >= fix_wal, "tracked peak {fix_peak} must be >= sampled {fix_wal}");
        assert!(fix_stats.ok >= 3, "expected multiple successful RESTART resets, got {fix_stats:?}");
        assert!(
            fix_stats.busy <= fix_stats.ok,
            "bounded drain should succeed more often than it backs off: {fix_stats:?}"
        );
    }

    #[test]
    fn wal_restart_drain_wakes_all_waiting_readers_promptly() {
        let (_dir, db) = file_db();
        // Enter drain mode manually while 10 reader threads queue behind it.
        let drain_guard = {
            let mut pool = lock_pool(&db.inner);
            pool.checkpoint_draining = true;
            drop(pool);
            DrainGuard(&db.inner)
        };

        const WAITERS: usize = 10;
        let ready = Arc::new(Barrier::new(WAITERS + 1));
        let mut handles = Vec::with_capacity(WAITERS);
        for _ in 0..WAITERS {
            let db = db.clone();
            let ready = Arc::clone(&ready);
            handles.push(std::thread::spawn(move || {
                ready.wait();
                let t0 = Instant::now();
                let n: i64 =
                    db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?)).unwrap();
                (n, t0.elapsed())
            }));
        }
        ready.wait();
        // Let all 10 threads enter `reader_with_wait` and block on `checkpoint_draining`.
        std::thread::sleep(Duration::from_millis(30));

        let release_at = Instant::now();
        drop(drain_guard);

        for h in handles {
            let (n, _elapsed) = h.join().unwrap();
            assert_eq!(n, 0);
        }
        let after_release = release_at.elapsed();
        assert!(
            after_release < Duration::from_millis(500),
            "all {WAITERS} waiting readers should finish promptly after drain ends, took {after_release:?}"
        );
        assert_eq!(lock_pool(&db.inner).active_readers(), 0);
    }

    #[test]
    fn wal_restart_drain_is_bounded_for_nested_read_calling_write_and_nested_read() {
        // Readiness probe sanity: /readyz waits 500 ms, which must exceed even
        // the escalated hard-tier drain + RESTART busy-timeout budget so
        // /readyz does not flap.
        const {
            assert!(WAL_RESTART_TRIGGER_BYTES < WAL_RESTART_HARD_TRIGGER_BYTES);
            assert!(WAL_RESTART_HARD_DRAIN_TIMEOUT.as_millis() + WAL_RESTART_BUSY_TIMEOUT.as_millis() < 500);
            assert!(WAL_RESTART_DRAIN_TIMEOUT.as_millis() < WAL_RESTART_HARD_DRAIN_TIMEOUT.as_millis());
            assert!(WAL_RESTART_BACKOFF_MIN.as_millis() == 500);
            assert!(WAL_RESTART_HARD_BACKOFF_MAX.as_secs() >= 10);
        }

        let (_dir, db) = file_db();
        let inner = Arc::try_unwrap(db.inner).ok().expect("only handle");
        let db = Db {
            inner: Arc::new(Inner {
                wal_restart: WalRestartConfig {
                    trigger_bytes: 32 * 1024,
                    drain_timeout: Duration::from_millis(40),
                    hard_trigger_bytes: 64 * 1024 * 1024,
                    hard_drain_timeout: Duration::from_millis(40),
                    busy_timeout: Duration::from_millis(20),
                    backoff_min: Duration::from_millis(80),
                    backoff_max: Duration::from_millis(200),
                    hard_backoff_max: Duration::from_millis(400),
                },
                ..inner
            }),
        };
        {
            let conn = db.inner.writer.lock().unwrap();
            conn.pragma_update(None, "wal_autocheckpoint", 10_000i64).unwrap();
        }
        let payload = "n".repeat(4000);
        // Push WAL over the 32 KiB test trigger without a reader first? No,
        // hold a reader while pushing WAL past trigger so RESTART cannot reset
        // early, then trigger nested read->write and read->read.
        let nested_rw_start = Instant::now();
        db.read(|c| {
            let _: i64 = c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?;
            // Nested write inside read closure triggers drain while this
            // ReaderGuard is active; drain_timeout bounds the wait instead of
            // deadlocking.
            for _ in 0..12 {
                db.write(|tx| {
                    tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                    Ok(())
                })?;
            }
            Ok(())
        })
        .unwrap();
        assert!(
            nested_rw_start.elapsed() < Duration::from_secs(2),
            "nested read->write should complete without deadlock: {:?}",
            nested_rw_start.elapsed()
        );

        // Nested read inside a read closure while another thread triggers drain:
        // must not deadlock and must complete promptly after drain_timeout.
        let nested_rr_start = Instant::now();
        let drain_started = Arc::new(Barrier::new(2));
        let db_w = db.clone();
        let b_w = Arc::clone(&drain_started);
        let writer_thread = std::thread::spawn(move || {
            b_w.wait();
            // Clear backoff so the next commit definitely attempts a drain.
            {
                let mut st = db_w.inner.wal_checkpoint.lock().unwrap();
                st.next_attempt_at = None;
                st.backoff = Duration::ZERO;
            }
            db_w.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                Ok(())
            })
            .unwrap();
        });
        db.read(|c| {
            let _: i64 = c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?;
            drain_started.wait();
            // Brief yield so writer enters checkpoint_draining before nested read.
            std::thread::sleep(Duration::from_millis(10));
            let inner_count: i64 =
                db.read(|c2| Ok(c2.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?))?;
            assert!(inner_count >= 12);
            Ok(())
        })
        .unwrap();
        writer_thread.join().unwrap();
        assert!(
            nested_rr_start.elapsed() < Duration::from_secs(2),
            "nested read->read during drain should not deadlock: {:?}",
            nested_rr_start.elapsed()
        );
        assert_eq!(lock_pool(&db.inner).active_readers(), 0);
    }

    #[test]
    fn wal_restart_long_reader_keeps_snapshot_and_wal_bounds_after_release() {
        let (dir, db) = file_db();
        const LIMIT_BYTES: i64 = 128 * 1024;
        const TRIGGER_BYTES: u64 = 160 * 1024;
        let inner = Arc::try_unwrap(db.inner).ok().expect("only handle");
        let db = Db {
            inner: Arc::new(Inner {
                wal_restart: WalRestartConfig {
                    trigger_bytes: TRIGGER_BYTES,
                    drain_timeout: Duration::from_millis(30),
                    hard_trigger_bytes: 64 * 1024 * 1024,
                    hard_drain_timeout: Duration::from_millis(30),
                    busy_timeout: Duration::from_millis(20),
                    backoff_min: Duration::from_millis(60),
                    backoff_max: Duration::from_millis(200),
                    hard_backoff_max: Duration::from_millis(400),
                },
                ..inner
            }),
        };
        {
            let conn = db.inner.writer.lock().unwrap();
            conn.pragma_update(None, "wal_autocheckpoint", 16i64).unwrap();
            conn.pragma_update(None, "journal_size_limit", LIMIT_BYTES).unwrap();
        }
        let wal = dir.path().join("hub.db-wal");
        let payload = "l".repeat(3500);
        for _ in 0..5 {
            db.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                Ok(())
            })
            .unwrap();
        }

        // Start a long-running reader that pins a snapshot at 5 rows.
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let reader_db = db.clone();
        let long_reader = std::thread::spawn(move || {
            reader_db
                .read(|c| {
                    c.execute_batch("BEGIN DEFERRED;")?;
                    let before: i64 = c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?;
                    ready_tx.send(before).unwrap();
                    release_rx.recv().unwrap();
                    // Snapshot isolation must remain completely intact after retries.
                    let after: i64 = c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?;
                    c.execute_batch("COMMIT;")?;
                    Ok((before, after))
                })
                .unwrap()
        });
        let seen_before = ready_rx.recv().unwrap();
        assert_eq!(seen_before, 5);

        // Push writes well past TRIGGER_BYTES while the long reader holds its snapshot.
        let write_start = Instant::now();
        for _ in 0..80 {
            db.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                Ok(())
            })
            .unwrap();
        }
        assert!(
            write_start.elapsed() < Duration::from_secs(2),
            "writes must stay responsive during long reader backoff: {:?}",
            write_start.elapsed()
        );
        let peak_during_long_read = db.wal_peak_bytes().unwrap();
        assert!(
            peak_during_long_read > TRIGGER_BYTES,
            "expected WAL to grow past trigger while pinned, got {peak_during_long_read}"
        );
        assert!(db.wal_restart_stats().busy >= 1, "expected at least one busy RESTART backoff");

        // Release the long reader and verify it kept its exact snapshot.
        release_tx.send(()).unwrap();
        let (before, after) = long_reader.join().unwrap();
        assert_eq!((before, after), (5, 5), "long reader must keep its snapshot");

        // Wait past backoff_min and write a few rows: RESTART must reset and
        // the next commit must trim -wal back to <= LIMIT_BYTES.
        std::thread::sleep(Duration::from_millis(220));
        for _ in 0..5 {
            db.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                Ok(())
            })
            .unwrap();
        }
        let after_wal = std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
        assert!(
            after_wal <= LIMIT_BYTES as u64,
            "expected WAL to shrink back to <= {LIMIT_BYTES} after long reader ends, got {after_wal}"
        );
        assert!(db.wal_restart_stats().ok >= 1, "expected RESTART to succeed after reader release");

        // Peak since start preserves the earlier high-water mark even after shrink.
        let peak_after_shrink = db.wal_peak_bytes().unwrap();
        assert!(
            peak_after_shrink >= peak_during_long_read && peak_after_shrink > after_wal,
            "wal_peak_bytes ({peak_after_shrink}) must remember high-water mark ({peak_during_long_read}) after shrink ({after_wal})"
        );

        // In-memory DB returns None for wal_peak_bytes.
        let mem = Db::open_in_memory(&[PART]).unwrap();
        assert_eq!(mem.wal_peak_bytes(), None);
    }

    #[test]
    fn wal_restart_escalates_drain_timeout_at_hard_trigger() {
        use std::sync::atomic::AtomicBool;

        let (_dir, db) = file_db();
        const LIMIT_BYTES: i64 = 128 * 1024;
        const SOFT_TRIGGER: u64 = 160 * 1024;
        const HARD_TRIGGER: u64 = 256 * 1024;
        let inner = Arc::try_unwrap(db.inner).ok().expect("only handle");
        let db = Db {
            inner: Arc::new(Inner {
                wal_restart: WalRestartConfig {
                    trigger_bytes: SOFT_TRIGGER,
                    drain_timeout: Duration::from_millis(15),
                    hard_trigger_bytes: HARD_TRIGGER,
                    hard_drain_timeout: Duration::from_millis(180),
                    busy_timeout: Duration::from_millis(25),
                    backoff_min: Duration::from_millis(50),
                    backoff_max: Duration::from_millis(200),
                    hard_backoff_max: Duration::from_millis(400),
                },
                ..inner
            }),
        };
        {
            let conn = db.inner.writer.lock().unwrap();
            conn.pragma_update(None, "wal_autocheckpoint", 16i64).unwrap();
            conn.pragma_update(None, "journal_size_limit", LIMIT_BYTES).unwrap();
        }
        let payload = "h".repeat(3500);
        for _ in 0..5 {
            db.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                Ok(())
            })
            .unwrap();
        }

        // Two staggered 70 ms readers always outlast the 15 ms soft drain but
        // finish comfortably inside the 180 ms hard drain.
        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for idx in 0..2 {
            let db = db.clone();
            let stop = Arc::clone(&stop);
            readers.push(std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(idx * 35));
                while !stop.load(Ordering::Relaxed) {
                    let _ = db.read(|c| {
                        c.execute_batch("BEGIN DEFERRED;")?;
                        let _: i64 = c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?;
                        std::thread::sleep(Duration::from_millis(70));
                        c.execute_batch("COMMIT;")?;
                        Ok(())
                    });
                }
            }));
        }
        std::thread::sleep(Duration::from_millis(50));

        for _ in 0..160 {
            db.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                Ok(())
            })
            .unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }

        let peak = db.wal_peak_bytes().unwrap();
        let stats = db.wal_restart_stats();
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().unwrap();
        }

        assert!(stats.hard_ok >= 2, "hard-tier drain must reset WAL despite 70 ms readers: {stats:?}");
        assert!(stats.passive_runs >= stats.hard_attempts, "passive preloads are counted: {stats:?}");
        assert!(
            peak <= HARD_TRIGGER * 3,
            "hard-tier escalation must keep WAL bounded near {HARD_TRIGGER}, got {peak} ({stats:?})"
        );
    }

    #[test]
    fn wal_restart_long_reader_in_hard_tier_bounds_pauses_and_lets_other_reads_finish() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        let (_dir, db) = file_db();
        const LIMIT_BYTES: i64 = 128 * 1024;
        const SOFT_TRIGGER: u64 = 160 * 1024;
        const HARD_TRIGGER: u64 = 224 * 1024;
        let inner = Arc::try_unwrap(db.inner).ok().expect("only handle");
        let db = Db {
            inner: Arc::new(Inner {
                wal_restart: WalRestartConfig {
                    trigger_bytes: SOFT_TRIGGER,
                    drain_timeout: Duration::from_millis(15),
                    hard_trigger_bytes: HARD_TRIGGER,
                    hard_drain_timeout: Duration::from_millis(35),
                    busy_timeout: Duration::from_millis(15),
                    backoff_min: Duration::from_millis(150),
                    backoff_max: Duration::from_millis(300),
                    hard_backoff_max: Duration::from_millis(900),
                },
                ..inner
            }),
        };
        {
            let conn = db.inner.writer.lock().unwrap();
            conn.pragma_update(None, "wal_autocheckpoint", 16i64).unwrap();
            conn.pragma_update(None, "journal_size_limit", LIMIT_BYTES).unwrap();
        }
        let payload = "b".repeat(3500);
        for _ in 0..5 {
            db.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                Ok(())
            })
            .unwrap();
        }

        // Hold one long reader across ~1.6 s while writes push well past HARD_TRIGGER.
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let long_db = db.clone();
        let long_reader = std::thread::spawn(move || {
            long_db
                .read(|c| {
                    c.execute_batch("BEGIN DEFERRED;")?;
                    let n: i64 = c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?;
                    ready_tx.send(n).unwrap();
                    release_rx.recv().unwrap();
                    c.execute_batch("COMMIT;")?;
                    Ok(())
                })
                .unwrap();
        });
        assert_eq!(ready_rx.recv().unwrap(), 5);

        // Concurrent normal readers must keep completing between backed-off pauses.
        let stop = Arc::new(AtomicBool::new(false));
        let reads_done = Arc::new(AtomicUsize::new(0));
        let read_db = db.clone();
        let stop_r = Arc::clone(&stop);
        let reads_done_r = Arc::clone(&reads_done);
        let other_reader = std::thread::spawn(move || {
            while !stop_r.load(Ordering::Relaxed) {
                let n: i64 =
                    read_db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?)).unwrap();
                assert!(n >= 5);
                reads_done_r.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(15));
            }
        });

        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(1500) {
            db.write(|tx| {
                tx.execute("INSERT INTO t (v) VALUES (?1)", [&payload])?;
                Ok(())
            })
            .unwrap();
            std::thread::sleep(Duration::from_millis(10));
        }

        let stats = db.wal_restart_stats();
        let completed_between = reads_done.load(Ordering::Relaxed);
        stop.store(true, Ordering::Relaxed);
        release_tx.send(()).unwrap();
        other_reader.join().unwrap();
        long_reader.join().unwrap();

        // With backoff 150 -> 300 -> 600 -> 900 ms over ~1.5 s, hard-tier attempts
        // must stay tightly bounded (<= 5), and other reads must run freely between pauses.
        assert!(
            stats.hard_attempts >= 1 && stats.hard_attempts <= 6,
            "hard-tier pauses must be bounded by exponential backoff over 1.5 s: {stats:?}"
        );
        assert!(
            completed_between >= 20,
            "other reads must keep completing between backed-off pauses, got {completed_between} ({stats:?})"
        );
    }

    fn rows(db: &Db) -> i64 {
        db.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))?)).unwrap()
    }

    fn insert(tx: &WriteTx<'_>) -> UaResult<()> {
        tx.execute("INSERT INTO t (v) VALUES ('x')", [])?;
        Ok(())
    }

    /// Another connection can start a write: the database's own writer has
    /// no transaction open.
    fn no_write_is_open(db: &Db) {
        let other = Connection::open(db.path().unwrap()).unwrap();
        other.busy_timeout(Duration::from_millis(200)).unwrap();
        other.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").expect("a write transaction was left open");
    }

    /// Each helper runs the body it is given exactly once and hands back
    /// what the body returned, whether that is a value or an error.
    #[tokio::test]
    async fn every_helper_runs_its_body_once_and_returns_its_result() {
        use std::sync::atomic::AtomicUsize;
        let (_dir, db) = file_db();
        let runs = Arc::new(AtomicUsize::new(0));
        let ran = |runs: &Arc<AtomicUsize>| {
            let runs = runs.clone();
            move || runs.fetch_add(1, Ordering::SeqCst)
        };
        let refused = || UaError::denied("refused", "no");

        let (a, b, c) = (ran(&runs), ran(&runs), ran(&runs));
        assert_eq!(db.write(|_| Ok((a(), "w"))).unwrap().1, "w");
        assert_eq!(db.read(|_| Ok((b(), "r"))).unwrap().1, "r");
        assert_eq!(db.read_mut(|_| Ok((c(), "m"))).unwrap().1, "m");
        assert_eq!(runs.load(Ordering::SeqCst), 3);

        let (a, b, c) = (ran(&runs), ran(&runs), ran(&runs));
        assert_eq!(db.write_async(move |_| Ok((a(), "w"))).await.unwrap().1, "w");
        assert_eq!(db.read_async(move |_| Ok((b(), "r"))).await.unwrap().1, "r");
        assert_eq!(db.read_mut_async(move |_| Ok((c(), "m"))).await.unwrap().1, "m");
        assert_eq!(runs.load(Ordering::SeqCst), 6);

        let (a, b, c) = (ran(&runs), ran(&runs), ran(&runs));
        for e in [
            db.write(|_| -> UaResult<()> { Err((a(), refused()).1) }).unwrap_err(),
            db.read(|_| -> UaResult<()> { Err((b(), refused()).1) }).unwrap_err(),
            db.read_mut(|_| -> UaResult<()> { Err((c(), refused()).1) }).unwrap_err(),
        ] {
            assert_eq!(e.reason_code(), Some("refused"), "{e:?}");
        }
        let (a, b, c) = (ran(&runs), ran(&runs), ran(&runs));
        for e in [
            db.write_async(move |_| -> UaResult<()> { Err((a(), refused()).1) }).await.unwrap_err(),
            db.read_async(move |_| -> UaResult<()> { Err((b(), refused()).1) }).await.unwrap_err(),
            db.read_mut_async(move |_| -> UaResult<()> { Err((c(), refused()).1) }).await.unwrap_err(),
        ] {
            assert_eq!(e.reason_code(), Some("refused"), "{e:?}");
        }
        assert_eq!(runs.load(Ordering::SeqCst), 12);
    }

    /// The slot a compiled-once core runs a body through never runs it twice.
    #[test]
    fn a_body_is_refused_a_second_run() {
        let mut calls = 0;
        let mut body = Body::new(|n: i64| -> UaResult<i64> {
            calls += 1;
            Ok(n + 1)
        });
        body.run(|mut f| f(1)).unwrap();
        let e = body.run(|mut f| f(5)).unwrap_err();
        assert_eq!(e.code(), "internal", "{e:?}");
        assert_eq!(body.value().unwrap(), 2);
        assert_eq!(calls, 1);
        let never: Body<fn() -> UaResult<()>, ()> = Body::new(|| Ok(()));
        assert_eq!(never.value().unwrap_err().code(), "internal");
    }

    /// A write commits what its body wrote when the body succeeds and
    /// nothing when it fails, through either helper.
    #[tokio::test]
    async fn a_write_commits_on_success_and_rolls_back_on_error() {
        let (_dir, db) = file_db();
        db.write(|tx| insert(tx)).unwrap();
        db.write_async(|tx| insert(tx)).await.unwrap();
        assert_eq!(rows(&db), 2);
        let failed = |tx: &mut WriteTx<'_>| -> UaResult<()> {
            insert(tx)?;
            Err(UaError::denied("refused", "no"))
        };
        assert_eq!(db.write(failed).unwrap_err().reason_code(), Some("refused"));
        assert_eq!(db.write_async(failed).await.unwrap_err().reason_code(), Some("refused"));
        assert_eq!(rows(&db), 2, "a failed write left rows");
    }

    /// A body that panics on a worker rolls its transaction back, the caller
    /// gets an internal error that names the failed task, and the writer goes
    /// on serving.
    #[tokio::test]
    async fn a_panic_in_an_async_write_rolls_back_and_the_writer_goes_on() {
        let (_dir, db) = file_db();
        let e = db
            .write_async(|tx| -> UaResult<()> {
                insert(tx)?;
                panic!("boom")
            })
            .await
            .unwrap_err();
        assert_eq!(e.code(), "internal", "{e:?}");
        assert!(e.to_string().contains("blocking task failed"), "{e}");
        assert!(e.to_string().contains("boom"), "{e}");
        assert_eq!(rows(&db), 0, "the panicked write left rows");
        no_write_is_open(&db);
        let e = db.read_async(|_| -> UaResult<()> { panic!("boom") }).await.unwrap_err();
        assert!(e.to_string().contains("blocking task failed"), "{e}");
        assert_eq!(rows(&db), 0);
        // The writer was restored once: a panicking read never touches it.
        assert_eq!(db.writer_health(), WriterHealth { recovered_panics: 1, unusable: None });
        db.write_async(|tx| insert(tx)).await.unwrap();
        assert_eq!(rows(&db), 1);
        db.ping().unwrap();
    }

    /// A panic in a write body reaches the caller as the same panic, rolls
    /// the transaction back and leaves a writer that takes the next write.
    #[test]
    fn a_panic_in_a_write_rolls_back_and_the_writer_goes_on() {
        let (_dir, db) = file_db();
        for n in 1..=2 {
            let d = db.clone();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = d.write(|tx| -> UaResult<()> {
                    insert(tx)?;
                    panic!("boom")
                });
            }));
            let payload = r.unwrap_err();
            assert_eq!(payload.downcast_ref::<&str>(), Some(&"boom"), "another panic reached the caller");
            assert_eq!(rows(&db), 0, "the panicked write left rows");
            no_write_is_open(&db);
            assert_eq!(db.writer_health(), WriterHealth { recovered_panics: n, unusable: None });
        }
        db.write(|tx| insert(tx)).unwrap();
        assert_eq!(rows(&db), 1);
    }

    /// A read of an in-memory database runs on the writer. One that opened a
    /// transaction and panicked leaves it open; the restore rolls it back.
    #[test]
    fn a_panic_that_leaves_a_transaction_open_is_rolled_back() {
        let db = Db::open_in_memory(&[PART]).unwrap();
        let d = db.clone();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = d.read(|c| -> UaResult<()> {
                c.execute_batch("BEGIN IMMEDIATE; INSERT INTO t (v) VALUES ('y');")?;
                panic!("boom")
            });
        }));
        assert!(r.is_err());
        assert_eq!(db.writer_health(), WriterHealth { recovered_panics: 1, unusable: None });
        assert_eq!(rows(&db), 0, "the open transaction was not rolled back");
        db.write(|tx| insert(tx)).unwrap();
        assert_eq!(rows(&db), 1);
    }

    /// A restore that cannot show the writer to be in order gives it up: the
    /// caller still gets its own panic, a write that was already waiting for
    /// the lock is refused, and so is everything after it.
    #[test]
    fn a_failed_restore_gives_the_writer_up_also_for_a_write_already_waiting() {
        let (_dir, db) = file_db();
        db.inner.fail_restore.store(true, Ordering::Relaxed);
        let (inside_tx, inside_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let d = db.clone();
        let panicking = std::thread::spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = d.write(|tx| -> UaResult<()> {
                    insert(tx)?;
                    inside_tx.send(()).unwrap();
                    go_rx.recv().unwrap();
                    panic!("boom")
                });
            }))
        });
        inside_rx.recv().unwrap();
        // Queue a write behind the one that holds the lock.
        let d = db.clone();
        let waiting = std::thread::spawn(move || d.write(|tx| insert(tx)));
        std::thread::sleep(Duration::from_millis(100));
        go_tx.send(()).unwrap();

        let payload = panicking.join().unwrap().unwrap_err();
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"boom"), "another panic reached the caller");
        let e = waiting.join().unwrap().unwrap_err();
        assert!(e.to_string().contains("writer_unusable: "), "{e}");
        let health = db.writer_health();
        assert_eq!(health.recovered_panics, 0);
        assert!(health.unusable.is_some_and(|why| why.contains("could not be restored after a panic")));
        assert!(db.write(|tx| insert(tx)).unwrap_err().to_string().contains("writer_unusable: "));
        assert!(db.ping().is_err());
        assert!(db.wal_checkpoint_passive_try().is_none(), "the abandoned connection was used");
        assert_eq!(rows(&db), 0);
    }

    /// A panic in a schema procedure that had turned foreign keys off: the
    /// restore turns them on again before the writer is used.
    #[test]
    fn restoring_a_writer_sets_its_session_settings_back() {
        let (_dir, db) = file_db();
        let mut conn = db.inner.writer.lock().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON;").unwrap();
        restore_writer(&mut conn, &db.inner.writer_deadline).unwrap();
        let setting =
            |name: &str| -> i64 { conn.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0)).unwrap() };
        assert_eq!((setting("foreign_keys"), setting("legacy_alter_table")), (1, 0));
    }

    /// An in-memory database reads on its writer: a panicking read or write
    /// there is restored the same way.
    #[test]
    fn an_in_memory_database_goes_on_after_a_panic_in_a_read_or_a_write() {
        let db = Db::open_in_memory(&[PART]).unwrap();
        let panics =
            |f: &dyn Fn()| assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err());
        panics(&|| drop(db.read(|_| -> UaResult<()> { panic!("boom") })));
        panics(&|| drop(db.read_mut(|_| -> UaResult<()> { panic!("boom") })));
        panics(&|| {
            drop(db.write(|tx| -> UaResult<()> {
                insert(tx)?;
                panic!("boom")
            }))
        });
        assert_eq!(db.writer_health(), WriterHealth { recovered_panics: 3, unusable: None });
        db.write(|tx| insert(tx)).unwrap();
        assert_eq!(rows(&db), 1);
        db.ping().unwrap();
    }

    /// A panic under the writer lock that the helpers did not see leaves a
    /// connection in an unknown state: the writer refuses every write from
    /// then on, with an error of its own, and the readiness probe fails.
    #[test]
    fn a_writer_poisoned_outside_a_body_refuses_writes_and_fails_the_probe() {
        let (_dir, db) = file_db();
        db.write(|tx| insert(tx)).unwrap();
        let d = db.clone();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = d.inner.writer.lock().unwrap();
            panic!("boom")
        }));
        assert!(r.is_err());
        assert_eq!(db.writer_health().unusable, None, "nothing has asked for the writer yet");
        // The probe notices without a write.
        assert!(db.ping().unwrap_err().to_string().contains("writer_unusable: "));
        for _ in 0..2 {
            let e = db.write(|tx| insert(tx)).unwrap_err();
            assert_eq!(e.code(), "internal", "{e:?}");
            assert!(e.to_string().contains("writer_unusable: "), "{e}");
        }
        let health = db.writer_health();
        assert_eq!(health.recovered_panics, 0);
        assert!(health.unusable.is_some_and(|why| why.contains("unknown state")));
        assert!(db.ping().unwrap_err().to_string().contains("writer_unusable: "));
        assert!(db.checkpoint_truncate().unwrap_err().to_string().contains("writer_unusable: "));
        // Reads of a file database do not need the writer.
        assert_eq!(rows(&db), 1);
    }

    /// The restore itself: an open transaction is rolled back, the deadline
    /// is cleared and the connection is left answering.
    #[test]
    fn restoring_a_writer_rolls_back_and_clears_the_deadline() {
        let (_dir, db) = file_db();
        let mut conn = db.inner.writer.lock().unwrap();
        conn.execute_batch("BEGIN IMMEDIATE; INSERT INTO t (v) VALUES ('x');").unwrap();
        db.inner.writer_deadline.store(1, Ordering::Relaxed);
        restore_writer(&mut conn, &db.inner.writer_deadline).unwrap();
        assert!(conn.is_autocommit());
        assert_eq!(db.inner.writer_deadline.load(Ordering::Relaxed), 0);
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
    }
}
