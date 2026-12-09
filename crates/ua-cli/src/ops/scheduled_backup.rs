//! `ua backup --dir`: the scheduled backup a timer runs.
//!
//! One run takes a verified snapshot into a private directory under a
//! timestamped name, writes its SHA-256 manifest, re-verifies the snapshot
//! with a dry-run restore pinned to that digest, applies generational
//! retention, and optionally copies the snapshot and manifest to Google Cloud
//! Storage. See docs/operations.md, "Scheduled backups".

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use jiff::civil::DateTime;
use serde::Serialize;
use ua_core::Config;
use ua_store::backup::{BackupReport, RestoreOptions, backup_database, check_dir_owner, restore_database};

use super::backup::{BackupArgs, manifest_path_for, write_manifest};
use super::ensure_dir_private;

/// Default number of distinct days to keep.
pub const DEFAULT_KEEP_DAILY: u32 = 7;
/// Default number of distinct ISO weeks to keep beyond the daily set.
pub const DEFAULT_KEEP_WEEKLY: u32 = 4;
/// Default limit for one offsite copy command.
pub const DEFAULT_OFFSITE_TIMEOUT_SECS: u64 = 600;
/// Environment fallback for `--gcs-uri`, read only in `--dir` mode.
pub const GCS_URI_ENV: &str = "UA_BACKUP_GCS_URI";
/// Environment fallback for `--age-recipient`, read only in `--dir` mode.
pub const AGE_RECIPIENT_ENV: &str = "UA_BACKUP_AGE_RECIPIENT";
/// Suffix of the encrypted offsite copy of a snapshot.
const AGE_SUFFIX: &str = ".age";

const SNAPSHOT_PREFIX: &str = "ua-";
const SNAPSHOT_SUFFIX: &str = ".db";
const STAMP_FORMAT: &str = "%Y%m%dT%H%M%SZ";
/// A snapshot being taken is named `.ua-<stamp>.db.partial` until verified.
const PARTIAL_PREFIX: &str = ".";
const PARTIAL_SUFFIX: &str = ".partial";
/// Held (flock, exclusive) for the whole of one `--dir` run.
const LOCK_NAME: &str = ".ua-backup.lock";
/// Suffix `manifest_path_for` appends to a snapshot name.
const MANIFEST_SUFFIX: &str = ".sha256.json";
/// Well-known Google Cloud SDK install locations, searched after `PATH`
/// (a launchd or systemd job often runs with a minimal `PATH`).
const SDK_BIN_DIRS: &[&str] = &[
    "/usr/lib/google-cloud-sdk/bin",
    "/opt/homebrew/share/google-cloud-sdk/bin",
    "/usr/local/share/google-cloud-sdk/bin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
];
const STDERR_CAP: u64 = 8 << 10;

#[derive(Debug, Serialize)]
struct Summary {
    path: String,
    manifest: String,
    backup: BackupReport,
    verified: Verified,
    retention: Retention,
    offsite: Offsite,
}

#[derive(Debug, Serialize)]
struct Verified {
    sha256: String,
    quick_check: String,
    ledger_ok: bool,
}

#[derive(Debug, Serialize)]
struct Retention {
    keep_daily: u32,
    keep_weekly: u32,
    kept: usize,
    removed: Vec<String>,
    /// Snapshots whose manifest does not match them (size or digest): never
    /// counted, never removed, left for an operator to inspect.
    mismatched: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Offsite {
    Skipped { reason: String },
    Ok { tool: String, objects: Vec<String>, encrypted: bool },
    Failed { error: String, objects: Vec<String> },
}

/// Run one scheduled backup into `dir`. Exits with an error (non-zero) when
/// the snapshot, its verification, or a configured offsite copy fails; the
/// summary is printed first in the offsite case, and the local snapshot kept.
pub fn run(cfg: &Config, dir: &Path, args: &BackupArgs) -> anyhow::Result<()> {
    check_dir_owner(&cfg.home)?;
    let keep_daily = args.keep_daily.unwrap_or(DEFAULT_KEEP_DAILY);
    let keep_weekly = args.keep_weekly.unwrap_or(DEFAULT_KEEP_WEEKLY);
    if keep_daily == 0 {
        bail!("--keep-daily must be at least 1, or the new snapshot would be pruned");
    }
    let gcs_uri = match &args.gcs_uri {
        Some(u) => Some(u.clone()),
        None => std::env::var(GCS_URI_ENV).ok().filter(|v| !v.trim().is_empty()),
    };
    let gcs_uri = gcs_uri.map(|u| validate_gcs_uri(&u)).transpose()?;
    let age_recipient = match &args.age_recipient {
        Some(r) => Some(r.clone()),
        None => std::env::var(AGE_RECIPIENT_ENV).ok().filter(|v| !v.trim().is_empty()),
    };
    let age_recipient = age_recipient.map(|r| validate_age_recipient(&r)).transpose()?;

    ensure_dir_private(dir)?;
    check_private_dir(dir)?;
    // One run at a time per directory: snapshot, verification, retention and
    // the offsite copy all happen under this lock, so retention never sees
    // another run's half-written generation.
    let _dir_lock = lock_dir(dir)?;

    let stamp = jiff::Timestamp::now().strftime(STAMP_FORMAT).to_string();
    let name = format!("{SNAPSHOT_PREFIX}{stamp}{SNAPSHOT_SUFFIX}");
    let dest = dir.join(&name);
    let manifest = manifest_path_for(&dest);
    let partial = dir.join(format!("{PARTIAL_PREFIX}{name}{PARTIAL_SUFFIX}"));
    for p in [&dest, &manifest, &partial] {
        if fs::symlink_metadata(p).is_ok() {
            bail!("a backup for this second already exists: {}", p.display());
        }
    }

    // The snapshot is taken under a hidden name and gets its final
    // `ua-<stamp>.db` name only once it is verified and its manifest is
    // written. Retention counts only such completed pairs.
    let db_path = cfg.db_path();
    let mut report = {
        // Shared, like `ua serve`: a live hub keeps serving while this runs.
        let _lock = ua_import::HubLock::acquire_shared(&db_path, "backup")?;
        backup_database(&db_path, &partial, false)?
    };

    // Re-read the file as a restore would, pinned to the digest just taken.
    let verified = restore_database(
        &partial,
        &dir.join("ua.db"),
        RestoreOptions {
            dry_run: true,
            expected_sha256: Some(report.sha256.clone()),
            expected_schema: Some((ua_tools::schema_parts(), ua_tools::optional_schema_parts())),
            ..Default::default()
        },
    )
    .map(|r| Verified { sha256: r.sha256, quick_check: r.quick_check, ledger_ok: r.ledger.ok })
    .and_then(|v| write_manifest(&manifest, &report, false).map(|()| v))
    .and_then(|v| {
        fs::rename(&partial, &dest)
            .with_context(|| format!("installing {} as {}", partial.display(), dest.display()))?;
        Ok(v)
    });
    let verified = match verified {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&partial);
            let _ = fs::remove_file(&manifest);
            return Err(e.context(format!("backup {} was not completed; snapshot removed", dest.display())));
        }
    };
    report.destination = std::path::absolute(&dest).unwrap_or_else(|_| dest.clone()).display().to_string();

    let (kept, removed, mismatched) = prune(dir, keep_daily, keep_weekly, &dest)?;
    for p in &mismatched {
        eprintln!("warning: {} does not match its manifest; it is not counted or removed", p.display());
    }

    let offsite = match &gcs_uri {
        None => Offsite::Skipped { reason: format!("no --gcs-uri or {GCS_URI_ENV}") },
        Some(uri) => offsite_copy(
            &dest,
            &manifest,
            uri,
            age_recipient.as_deref(),
            Duration::from_secs(args.offsite_timeout_secs),
        ),
    };
    let offsite_error = match &offsite {
        Offsite::Failed { error, .. } => Some(error.clone()),
        _ => None,
    };

    let summary = Summary {
        path: dest.display().to_string(),
        manifest: manifest.display().to_string(),
        backup: report,
        verified,
        retention: Retention {
            keep_daily,
            keep_weekly,
            kept,
            removed: removed.iter().map(|p| p.display().to_string()).collect(),
            mismatched: mismatched.iter().map(|p| p.display().to_string()).collect(),
        },
        offsite,
    };
    println!("{}", serde_json::to_string_pretty(&summary)?);
    if let Some(e) = offsite_error {
        bail!("offsite copy failed (local snapshot kept at {}): {e}", summary.path);
    }
    Ok(())
}

/// Refuse a directory another local user could redirect or write: it must be
/// a real directory (not a symlink), owned by the current user, and carry no
/// group or other write bit.
fn check_private_dir(dir: &Path) -> anyhow::Result<()> {
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("inspecting backup directory {}", dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!("backup directory {} is a symbolic link", dir.display());
    }
    if !meta.is_dir() {
        bail!("backup directory {} is not a directory", dir.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid()` has no preconditions and always succeeds.
        let euid = unsafe { libc::geteuid() } as u32;
        if meta.uid() != euid {
            bail!("backup directory {} is not owned by the current user", dir.display());
        }
        if meta.mode() & 0o022 != 0 {
            bail!("backup directory {} is writable by group or others (chmod 700 it)", dir.display());
        }
    }
    Ok(())
}

/// Take the per-directory run lock without waiting: a second run while one is
/// in progress fails instead of queueing behind it. The lock file stays in
/// place; only the `flock` matters, and it is released when the process exits.
#[cfg(unix)]
fn lock_dir(dir: &Path) -> anyhow::Result<fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join(LOCK_NAME);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("opening backup lock {}", path.display()))?;
    // SAFETY: `flock` on a descriptor this function owns for its lifetime.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            bail!("another `ua backup --dir` run is in progress in {}", dir.display());
        }
        return Err(err).with_context(|| format!("locking {}", path.display()));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn lock_dir(dir: &Path) -> anyhow::Result<fs::File> {
    bail!("`ua backup --dir` needs a Unix host (directory lock for {})", dir.display())
}

/// The timestamp in a `ua-YYYYMMDDTHHMMSSZ.db` name, or `None` for any other name.
fn snapshot_stamp(name: &str) -> Option<DateTime> {
    let stamp = name.strip_prefix(SNAPSHOT_PREFIX)?.strip_suffix(SNAPSHOT_SUFFIX)?;
    if stamp.len() != 16 {
        return None;
    }
    DateTime::strptime(STAMP_FORMAT, stamp).ok()
}

/// Which snapshots to keep: newest first, the newest of each of the last
/// `keep_daily` distinct days, then the newest of each of the next
/// `keep_weekly` distinct ISO weeks (ignoring days already kept). Returns
/// the indexes (into `stamps`, sorted newest first) to keep.
fn plan_retention(stamps: &[DateTime], keep_daily: u32, keep_weekly: u32) -> BTreeSet<usize> {
    let mut keep = BTreeSet::new();
    let mut days = BTreeSet::new();
    let mut weeks = BTreeSet::new();
    for (i, ts) in stamps.iter().enumerate() {
        let day = ts.date();
        let iso = day.iso_week_date();
        let week = (iso.year(), iso.week());
        if days.len() < keep_daily as usize && !days.contains(&day) {
            keep.insert(i);
            days.insert(day);
        } else if !days.contains(&day) && weeks.len() < keep_weekly as usize && !weeks.contains(&week) {
            keep.insert(i);
            weeks.insert(week);
        }
    }
    keep
}

/// Apply retention in `dir`. The caller holds the directory lock, so no other
/// run is writing here.
///
/// Only a completed generation counts toward the daily and weekly slots: a
/// regular `ua-<timestamp>.db` with a regular `.sha256.json` manifest beside
/// it (a run writes the manifest after verifying the snapshot, then gives the
/// snapshot its final name) whose recorded size and SHA-256 match the
/// snapshot. A pair that does not match is neither counted nor removed: it is
/// returned for the operator, since this tool never writes one. Everything
/// else this tool could have left
/// behind is removed and never counted: a snapshot with no manifest, a
/// manifest with no snapshot, a `.ua-<timestamp>.db.partial` from an
/// interrupted run, stray `-wal`/`-shm` sidecars and leftover `.age` copies.
/// Other names are never touched, nor is `newest`. Returns (kept, removed,
/// mismatched).
fn prune(
    dir: &Path,
    keep_daily: u32,
    keep_weekly: u32,
    newest: &Path,
) -> anyhow::Result<(usize, Vec<PathBuf>, Vec<PathBuf>)> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(dir).with_context(|| format!("listing {}", dir.display()))? {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && let Some(name) = entry.file_name().to_str()
        {
            names.insert(name.to_owned());
        }
    }

    let mut removed = Vec::new();
    let mut remove = |name: &str, what: &str| -> anyhow::Result<()> {
        let path = dir.join(name);
        fs::remove_file(&path).with_context(|| format!("removing {what} {}", path.display()))?;
        removed.push(path);
        Ok(())
    };

    let mut complete: Vec<(DateTime, String)> = Vec::new();
    let mut mismatched = Vec::new();
    for name in &names {
        if dir.join(name) == newest {
            complete.push((
                snapshot_stamp(name).context("this run's snapshot has an unexpected name")?,
                name.clone(),
            ));
            continue;
        }
        if let Some(ts) = snapshot_stamp(name) {
            if !names.contains(&format!("{name}{MANIFEST_SUFFIX}")) {
                remove(name, "unverified snapshot")?;
            } else if manifest_matches(dir, name) {
                complete.push((ts, name.clone()));
            } else {
                mismatched.push(dir.join(name));
            }
            continue;
        }
        if let Some(base) = name.strip_suffix(MANIFEST_SUFFIX)
            && snapshot_stamp(base).is_some()
        {
            if !names.contains(base) {
                remove(name, "orphaned manifest")?;
            }
            continue;
        }
        // A sidecar is never a valid snapshot (backups are standalone files),
        // an encrypted copy left by a run killed mid-upload is never current
        // (prune runs before this run's offsite copy is made), and a partial
        // file belongs to a run that no longer holds the lock.
        let leftover = name
            .strip_suffix("-wal")
            .or_else(|| name.strip_suffix("-shm"))
            .or_else(|| name.strip_suffix(AGE_SUFFIX))
            .or_else(|| name.strip_prefix(PARTIAL_PREFIX).and_then(|n| n.strip_suffix(PARTIAL_SUFFIX)));
        if leftover.is_some_and(|base| snapshot_stamp(base).is_some()) {
            remove(name, "leftover")?;
        }
    }

    complete.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let stamps: Vec<DateTime> = complete.iter().map(|s| s.0).collect();
    let keep = plan_retention(&stamps, keep_daily, keep_weekly);
    let mut kept = 0;
    for (i, (_, name)) in complete.iter().enumerate() {
        if keep.contains(&i) || dir.join(name) == newest {
            kept += 1;
            continue;
        }
        remove(name, "old snapshot")?;
        let manifest = format!("{name}{MANIFEST_SUFFIX}");
        if names.contains(&manifest) {
            remove(&manifest, "old manifest")?;
        }
    }
    Ok((kept, removed, mismatched))
}

/// Largest manifest read: a real one is well under a kilobyte.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

/// Whether the manifest beside snapshot `name` in `dir` records exactly that
/// file: its `bytes` and `sha256`. A manifest that cannot be read or parsed
/// does not match.
fn manifest_matches(dir: &Path, name: &str) -> bool {
    use sha2::{Digest, Sha256};
    let check = || -> anyhow::Result<bool> {
        let manifest = dir.join(format!("{name}{MANIFEST_SUFFIX}"));
        let meta = fs::symlink_metadata(&manifest)?;
        if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
            return Ok(false);
        }
        let m: serde_json::Value = serde_json::from_slice(&fs::read(&manifest)?)?;
        let (Some(want_sha), Some(want_bytes)) = (m["sha256"].as_str(), m["bytes"].as_u64()) else {
            return Ok(false);
        };
        let snapshot = dir.join(name);
        if !fs::symlink_metadata(&snapshot)?.is_file() {
            return Ok(false);
        }
        let mut file = fs::File::open(&snapshot)?;
        if file.metadata()?.len() != want_bytes {
            return Ok(false);
        }
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex::encode(hasher.finalize()).eq_ignore_ascii_case(want_sha))
    };
    check().unwrap_or(false)
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// `gs://bucket[/prefix]` with no trailing slash.
fn validate_gcs_uri(uri: &str) -> anyhow::Result<String> {
    let uri = uri.trim();
    let Some(rest) = uri.strip_prefix("gs://") else {
        bail!("--gcs-uri / {GCS_URI_ENV} must start with gs:// (got {uri:?})");
    };
    let bucket = rest.split('/').next().unwrap_or_default();
    if bucket.is_empty() || uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("--gcs-uri / {GCS_URI_ENV} must name a bucket with no whitespace (got {uri:?})");
    }
    Ok(uri.trim_end_matches('/').to_string())
}

fn is_executable(p: &Path) -> bool {
    let Ok(meta) = fs::metadata(p) else { return false };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    true
}

/// `name` on `PATH` (absolute entries only), else in a known SDK directory.
fn resolve_tool(name: &str) -> Option<PathBuf> {
    let path_dirs: Vec<PathBuf> =
        std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    let home_sdk = std::env::var_os("HOME").map(|h| PathBuf::from(h).join("google-cloud-sdk/bin"));
    path_dirs
        .into_iter()
        .filter(|d| d.is_absolute())
        .chain(home_sdk)
        .chain(SDK_BIN_DIRS.iter().map(PathBuf::from))
        .map(|d| d.join(name))
        .find(|p| is_executable(p))
}

/// An age recipient (`age1...` or an SSH public key), passed to `age -r`
/// as one argument.
fn validate_age_recipient(r: &str) -> anyhow::Result<String> {
    let r = r.trim();
    if r.is_empty() || r.starts_with('-') || r.chars().any(char::is_control) {
        bail!("--age-recipient / {AGE_RECIPIENT_ENV} must be an age or SSH public key recipient");
    }
    Ok(r.to_string())
}

/// The offsite copy: the snapshot (encrypted to `recipient` with `age` when
/// one is set, uploaded as `<name>.age`), then its manifest. The manifest
/// stays plaintext: it holds the digest of the plaintext snapshot (checked
/// after decrypting) and table counts, no row data. The encrypted file is a
/// temporary in the private backup directory, removed after the upload.
fn offsite_copy(
    snapshot: &Path,
    manifest: &Path,
    uri: &str,
    recipient: Option<&str>,
    timeout: Duration,
) -> Offsite {
    let Some(recipient) = recipient else {
        return copy_to_gcs(&[snapshot, manifest], uri, timeout, false);
    };
    let encrypted = snapshot.with_file_name(format!("{}{AGE_SUFFIX}", file_name(snapshot)));
    let objects = vec![format!("{uri}/{}", file_name(&encrypted)), format!("{uri}/{}", file_name(manifest))];
    let Some(age) = resolve_tool("age") else {
        return Offsite::Failed {
            error: "--age-recipient is set but `age` was not found on PATH".into(),
            objects,
        };
    };
    let argv: Vec<OsString> = vec![
        "-r".into(),
        recipient.into(),
        "-o".into(),
        encrypted.as_os_str().to_owned(),
        snapshot.as_os_str().to_owned(),
    ];
    let result = match run_bounded(&age, &argv, timeout) {
        Ok(()) => copy_to_gcs(&[&encrypted, manifest], uri, timeout, true),
        Err(e) => Offsite::Failed { error: format!("age: {e}"), objects },
    };
    let _ = fs::remove_file(&encrypted);
    result
}

/// Copy each file to `<uri>/<file name>`, the snapshot first and its
/// manifest last, so a manifest offsite always has its snapshot beside it.
/// Tries `gcloud storage cp`, then `gsutil cp` (in maintenance mode); the
/// first tool that copies every file wins.
fn copy_to_gcs(files: &[&Path], uri: &str, timeout: Duration, encrypted: bool) -> Offsite {
    let objects: Vec<String> = files.iter().map(|f| format!("{uri}/{}", file_name(f))).collect();
    let candidates: Vec<(String, PathBuf, Vec<&str>)> =
        [("gcloud", vec!["storage", "cp"]), ("gsutil", vec!["cp"])]
            .into_iter()
            .filter_map(|(name, sub)| resolve_tool(name).map(|bin| (name.to_string(), bin, sub)))
            .collect();
    if candidates.is_empty() {
        return Offsite::Failed {
            error: "neither gcloud nor gsutil was found on PATH or in a Google Cloud SDK directory".into(),
            objects,
        };
    }
    let mut errors = Vec::new();
    'tools: for (name, bin, sub) in &candidates {
        for (file, object) in files.iter().zip(&objects) {
            let mut argv: Vec<OsString> = sub.iter().map(OsString::from).collect();
            argv.push(file.as_os_str().to_owned());
            argv.push(OsString::from(object));
            if let Err(e) = run_bounded(bin, &argv, timeout) {
                errors.push(format!("{name}: {e}"));
                continue 'tools;
            }
        }
        return Offsite::Ok { tool: name.clone(), objects, encrypted };
    }
    Offsite::Failed { error: errors.join("; "), objects }
}

/// Run `bin argv` with no stdin, the caller's environment (gcloud reads its
/// credentials from it), stdout discarded and stderr kept for the error,
/// killed after `timeout`.
fn run_bounded(bin: &Path, argv: &[OsString], timeout: Duration) -> Result<(), String> {
    let mut child = Command::new(bin)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("starting {}: {e}", bin.display()))?;
    let (tx, rx) = std::sync::mpsc::channel();
    let stderr = child.stderr.take();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stderr {
            let _ = (&mut p).take(STDERR_CAP).read_to_end(&mut buf);
            // Keep draining so a chatty tool never blocks on a full pipe.
            let _ = std::io::copy(&mut p, &mut std::io::sink());
        }
        let _ = tx.send(buf);
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("waiting for {}: {e}", bin.display())),
        }
    };
    let Some(status) = status else {
        return Err(format!("timed out after {}s", timeout.as_secs()));
    };
    if status.success() {
        return Ok(());
    }
    let err = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    let tail = String::from_utf8_lossy(&err).trim().lines().last().unwrap_or_default().to_string();
    Err(format!("exited with {status}{}", if tail.is_empty() { String::new() } else { format!(": {tail}") }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(s: &str) -> DateTime {
        snapshot_stamp(&format!("ua-{s}.db")).unwrap()
    }

    #[test]
    fn snapshot_names_parse_strictly() {
        assert!(snapshot_stamp("ua-20261209T031500Z.db").is_some());
        assert!(snapshot_stamp("ua-20261209T031500Z.db.sha256.json").is_none());
        assert!(snapshot_stamp("ua-20261209T031500.db").is_none());
        assert!(snapshot_stamp("memory-20261209T031500Z.db").is_none());
        assert!(snapshot_stamp("ua-20261309T031500Z.db").is_none());
        assert!(snapshot_stamp("ua.db").is_none());
    }

    #[test]
    fn retention_keeps_newest_per_day_then_per_week() {
        // Newest first: two on Dec 9, one a day back to Nov 1.
        let mut stamps = vec![dt("20261209T120000Z"), dt("20261209T030000Z")];
        let mut day = jiff::civil::date(2026, 12, 8);
        while day >= jiff::civil::date(2026, 11, 1) {
            stamps.push(day.at(3, 0, 0, 0));
            day = day.yesterday().unwrap();
        }
        let keep = plan_retention(&stamps, 7, 4);
        let kept: Vec<DateTime> = keep.iter().map(|&i| stamps[i]).collect();
        // 7 days: Dec 9 (the 12:00 one) and Dec 8..Dec 3.
        assert_eq!(kept[0], dt("20261209T120000Z"));
        assert!(!keep.contains(&1), "the older Dec 9 snapshot is not a new day");
        assert_eq!(kept[6], dt("20261203T030000Z"));
        // Then the newest of 4 distinct ISO weeks among older days (as the
        // Python runner does, weekly slots are counted apart from daily
        // ones): W49 (Dec 2, Wed), W48 (Nov 29, Sun), W47, W46.
        let weekly: Vec<String> = kept[7..].iter().map(|d| d.date().to_string()).collect();
        assert_eq!(weekly, ["2026-12-02", "2026-11-29", "2026-11-22", "2026-11-15"]);
        assert_eq!(keep.len(), 11);
    }

    #[test]
    fn retention_never_drops_the_only_snapshot() {
        let stamps = vec![dt("20261209T120000Z")];
        assert_eq!(plan_retention(&stamps, 1, 0).len(), 1);
    }

    #[test]
    fn age_recipient_validation() {
        assert_eq!(validate_age_recipient(" age1abc ").unwrap(), "age1abc");
        assert_eq!(validate_age_recipient("ssh-ed25519 AAAAC3 me").unwrap(), "ssh-ed25519 AAAAC3 me");
        assert!(validate_age_recipient("").is_err());
        assert!(validate_age_recipient("-R").is_err());
        assert!(validate_age_recipient("age1\nx").is_err());
    }

    #[test]
    fn gcs_uri_validation() {
        assert_eq!(validate_gcs_uri("gs://bucket/ua-rust/").unwrap(), "gs://bucket/ua-rust");
        assert_eq!(validate_gcs_uri("gs://bucket").unwrap(), "gs://bucket");
        assert!(validate_gcs_uri("s3://bucket").is_err());
        assert!(validate_gcs_uri("gs://").is_err());
        assert!(validate_gcs_uri("gs:///x").is_err());
        assert!(validate_gcs_uri("gs://b/x y").is_err());
    }

    /// A directory holding `files` (each an empty regular file).
    fn dir_with(files: &[&str]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for f in files {
            fs::write(d.path().join(f), b"").unwrap();
        }
        d
    }

    /// Write snapshot `name` holding `body`, and a manifest recording `recorded`
    /// (its size and digest): pass `body` for a matching pair.
    fn pair(dir: &Path, name: &str, body: &[u8], recorded: &[u8]) {
        use sha2::{Digest, Sha256};
        fs::write(dir.join(name), body).unwrap();
        let manifest = serde_json::json!({
            "sha256": hex::encode(Sha256::digest(recorded)),
            "bytes": recorded.len(),
        });
        fs::write(dir.join(format!("{name}{MANIFEST_SUFFIX}")), manifest.to_string()).unwrap();
    }

    fn listing(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn manifest_suffix_matches_manifest_path_for() {
        let p = Path::new("/x/ua-20261209T031500Z.db");
        assert_eq!(file_name(&manifest_path_for(p)), format!("ua-20261209T031500Z.db{MANIFEST_SUFFIX}"));
    }

    /// The CTO witness on #265: with two daily slots, an incomplete snapshot
    /// later on yesterday must not take yesterday's slot and push out
    /// yesterday's verified pair.
    #[test]
    fn an_unverified_orphan_never_takes_a_retention_slot() {
        let d = dir_with(&[
            "ua-20261209T031500Z.db",
            "ua-20261209T031500Z.db.sha256.json",
            "ua-20261208T230000Z.db",
        ]);
        pair(d.path(), "ua-20261208T031500Z.db", b"yesterday", b"yesterday");
        let newest = d.path().join("ua-20261209T031500Z.db");
        let (kept, removed, mismatched) = prune(d.path(), 2, 0, &newest).unwrap();
        assert_eq!(kept, 2);
        assert_eq!(removed, vec![d.path().join("ua-20261208T230000Z.db")]);
        assert!(mismatched.is_empty());
        assert_eq!(
            listing(d.path()),
            [
                "ua-20261208T031500Z.db",
                "ua-20261208T031500Z.db.sha256.json",
                "ua-20261209T031500Z.db",
                "ua-20261209T031500Z.db.sha256.json",
            ]
        );
    }

    #[test]
    fn prune_clears_leftovers_and_leaves_foreign_files() {
        let d = dir_with(&[
            "ua-20261209T031500Z.db",
            "ua-20261209T031500Z.db.sha256.json",
            ".ua-20261208T031500Z.db.partial",
            "ua-20261207T031500Z.db.sha256.json",
            "ua-20261206T031500Z.db-wal",
            "ua-20261206T031500Z.db.age",
            LOCK_NAME,
            "notes.txt",
            ".ua-notes.partial",
        ]);
        let newest = d.path().join("ua-20261209T031500Z.db");
        let (kept, removed, mismatched) = prune(d.path(), 7, 4, &newest).unwrap();
        assert_eq!(kept, 1);
        assert!(mismatched.is_empty());
        assert_eq!(removed.len(), 4, "{removed:?}");
        assert_eq!(
            listing(d.path()),
            [
                ".ua-backup.lock",
                ".ua-notes.partial",
                "notes.txt",
                "ua-20261209T031500Z.db",
                "ua-20261209T031500Z.db.sha256.json"
            ]
        );
    }

    /// The CTO witness on #265 at fd647a42: a later snapshot on yesterday
    /// with a well-formed manifest of the right size but the wrong digest must
    /// not take yesterday's slot from the verified pair. Neither it nor a pair
    /// with an unreadable manifest is counted or removed.
    #[test]
    fn a_pair_whose_digest_does_not_match_never_takes_a_slot() {
        let d = dir_with(&["ua-20261209T031500Z.db", "ua-20261209T031500Z.db.sha256.json"]);
        pair(d.path(), "ua-20261208T031500Z.db", b"good", b"good");
        pair(d.path(), "ua-20261208T230000Z.db", b"evil", b"good");
        pair(d.path(), "ua-20261208T231000Z.db", b"good", b"good");
        fs::write(d.path().join("ua-20261208T231000Z.db.sha256.json"), b"not json").unwrap();
        pair(d.path(), "ua-20261208T232000Z.db", b"long", b"longer");
        let before = listing(d.path());
        let newest = d.path().join("ua-20261209T031500Z.db");
        let (kept, removed, mismatched) = prune(d.path(), 2, 0, &newest).unwrap();
        assert_eq!(kept, 2);
        assert!(removed.is_empty(), "{removed:?}");
        assert_eq!(
            mismatched,
            ["ua-20261208T230000Z.db", "ua-20261208T231000Z.db", "ua-20261208T232000Z.db"]
                .map(|n| d.path().join(n))
        );
        assert_eq!(listing(d.path()), before);
    }

    #[cfg(unix)]
    #[test]
    fn a_second_run_on_the_same_directory_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let held = lock_dir(d.path()).unwrap();
        let err = lock_dir(d.path()).unwrap_err().to_string();
        assert!(err.contains("in progress"), "{err}");
        drop(held);
        lock_dir(d.path()).unwrap();
    }
}
