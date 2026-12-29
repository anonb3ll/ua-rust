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

/// Shared handle to the database. Cheap to clone.
#[derive(Clone)]
pub struct Db {
    inner: Arc<Inner>,
}

static NEXT_DB_ID: AtomicU64 = AtomicU64::new(1);

struct Inner {
    id: u64,
    path: Option<PathBuf>,
    writer: Mutex<Connection>,
    /// Optional nanosecond deadline (since process-local epoch; `0` = disabled)
    /// checked by the writer connection's SQLite progress handler.
    writer_deadline: Arc<AtomicU64>,
    readers: Mutex<Pool>,
    reader_free: Condvar,
    /// How long a read waits for a reader ([`READER_WAIT`]; tests shorten it).
    reader_wait: Duration,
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
        drop(pool);
        self.inner.reader_free.notify_one();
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
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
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
        let (events, _) = broadcast::channel(1024);
        Self {
            inner: Arc::new(Inner {
                id: NEXT_DB_ID.fetch_add(1, Ordering::Relaxed),
                path,
                writer: Mutex::new(writer),
                writer_deadline,
                readers: Mutex::new(Pool { idle: readers, overflow: 0, vacant: 0 }),
                reader_free: Condvar::new(),
                reader_wait: READER_WAIT,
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
        let (out, pending) = {
            let mut conn = self.inner.writer.lock().map_err(|_| UaError::internal("writer lock poisoned"))?;
            run_write(&mut conn, Some(&self.inner.writer_deadline), actor, provenance, oauth, f)
        };
        for ev in pending {
            let _ = self.inner.events.send(ev);
        }
        out
    }

    /// Apply additional schema parts on the writer connection (for example,
    /// running `identity.v1.backfill` after `ua import python-hub` copies
    /// legacy rows into a freshly opened database).
    pub fn apply_parts<P: Into<Part> + Copy>(&self, parts: &[P]) -> anyhow::Result<Vec<&'static str>> {
        let mut conn = self.inner.writer.lock().map_err(|_| anyhow::anyhow!("writer lock poisoned"))?;
        crate::schema::apply(&mut conn, parts)
    }

    /// Run `f` on a read connection. Blocking: from async code use
    /// [`Db::read_async`].
    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> UaResult<T>) -> UaResult<T> {
        // An in-memory database has one connection: read on the writer.
        if self.inner.path.is_none() {
            let conn = self.inner.writer.lock().map_err(|_| UaError::internal("writer lock poisoned"))?;
            return f(&conn);
        }
        let guard = self.reader()?;
        f(&guard)
    }

    /// Run `f` with exclusive `&mut Connection` access to a read connection
    /// (for example to install a temporary SQLite `progress_handler` deadline).
    /// Blocking: from async code use [`Db::read_mut_async`].
    pub fn read_mut<T>(&self, f: impl FnOnce(&mut Connection) -> UaResult<T>) -> UaResult<T> {
        if self.inner.path.is_none() {
            let mut conn = self.inner.writer.lock().map_err(|_| UaError::internal("writer lock poisoned"))?;
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut conn)));
            let _ = install_writer_progress_handler(&mut conn, &self.inner.writer_deadline);
            return match res {
                Ok(r) => r,
                Err(payload) => std::panic::resume_unwind(payload),
            };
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
                    Ok(conn) if refill => return Ok(ReaderGuard { inner, lease: Some(Lease::Pooled(conn)) }),
                    Ok(conn) => return Ok(ReaderGuard { inner, lease: Some(Lease::Overflow(conn)) }),
                    Err(e) => {
                        if refill {
                            pool.vacant += 1;
                        } else {
                            pool.overflow -= 1;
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
        if self.inner.path.is_none() {
            let conn = self.inner.writer.lock().map_err(|_| UaError::internal("writer lock poisoned"))?;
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
        let conn = self.inner.writer.lock().map_err(|_| UaError::internal("writer lock poisoned"))?;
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
        tokio::task::spawn_blocking(move || db.write_as(actor, provenance, oauth, f))
            .await
            .map_err(|e| UaError::internal(format!("blocking task failed: {e}")))?
    }

    /// Async wrapper around [`Db::read`].
    pub async fn read_async<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> UaResult<T> + Send + 'static,
    ) -> UaResult<T> {
        let db = self.clone();
        tokio::task::spawn_blocking(move || db.read(f))
            .await
            .map_err(|e| UaError::internal(format!("blocking task failed: {e}")))?
    }

    /// Async wrapper around [`Db::read_mut`].
    pub async fn read_mut_async<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> UaResult<T> + Send + 'static,
    ) -> UaResult<T> {
        let db = self.clone();
        tokio::task::spawn_blocking(move || db.read_mut(f))
            .await
            .map_err(|e| UaError::internal(format!("blocking task failed: {e}")))?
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
    run_write(conn, None, None, None, None, f).0
}

/// One write transaction on `conn`: the result of `f` (or of the commit)
/// and the events to broadcast. When the transaction does not commit, the
/// surviving events are recorded in a transaction of their own.
fn run_write<T>(
    conn: &mut Connection,
    deadline: Option<&Arc<AtomicU64>>,
    actor: Option<crate::ledger::LedgerActor>,
    provenance: Option<ua_core::CallerProvenance>,
    oauth: Option<crate::ledger::OAuthCallContext>,
    f: impl FnOnce(&mut WriteTx<'_>) -> UaResult<T>,
) -> (UaResult<T>, Vec<Event>) {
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
                Ok(v) => match tx.commit() {
                    Ok(()) => return (Ok(v), pending),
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
}
