//! `ua org`: hub-host identity-migration commands (`docs/identity-migration.md`,
//! slice I3 and section 5). They are operations, like `ua backup`: they open
//! database files directly and run no tool code.
//!
//! - `identity-preflight` reads a store (read-only) and reports what the
//!   identity migration would refuse or could not resolve.
//! - `rehearsal-create` restores a backup into a fresh home and marks the copy
//!   with the rehearsal marker, which `ua serve` refuses.
//! - `rehearsal-check` applies this build's pending schema parts to a marked
//!   copy and checks what must not change.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::{Args, Subcommand};
use serde::Serialize;
use ua_core::Config;
use ua_store::backup::{RestoreOptions, check_database, check_dir_owner, restore_database};
use ua_store::identity::{self, TableCensus};
use ua_store::lock::{canonical_db_path, is_served};

use super::{ensure_dir_private, expand_tilde, set_owner_only_file};

#[derive(Debug, Clone, Args)]
pub struct OrgArgs {
    #[command(subcommand)]
    pub cmd: OrgCmd,
}

#[derive(Debug, Clone, Subcommand)]
pub enum OrgCmd {
    /// Report identity-migration readiness of a store, read-only: case-variant
    /// name collisions, names outside the charset, references that resolve to
    /// no principal or to several, and forgotten labels registered again.
    /// Prints counts only unless `--names` is given.
    IdentityPreflight {
        /// The database file, or a home directory holding `ua.db`.
        #[arg(long)]
        db: PathBuf,
        /// Also list the names behind each count (terminal only; never paste
        /// this output into evidence).
        #[arg(long)]
        names: bool,
    },
    /// Restore a backup into a fresh home and mark the copy as a rehearsal
    /// store, which `ua serve` refuses. Refuses the configured hub database and
    /// any database a running `ua serve` holds.
    RehearsalCreate {
        /// A backup taken with `ua backup`.
        #[arg(long = "from")]
        from: PathBuf,
        /// The rehearsal home to create (its `ua.db` must not exist yet).
        #[arg(long)]
        to: PathBuf,
        /// Require the backup's SHA-256 digest to match this 64-character hex value.
        #[arg(long)]
        expected_sha256: Option<String>,
    },
    /// Apply this build's pending schema parts to a rehearsal store and check
    /// that row counts and organization distributions are unchanged, SQLite
    /// integrity and foreign keys hold, and the ledger verifies. Refuses a
    /// store without the rehearsal marker. Prints counts only.
    RehearsalCheck {
        /// The rehearsal database file, or its home directory.
        #[arg(long)]
        db: PathBuf,
    },
}

/// A database path from `--db`: a directory means its `ua.db`.
fn db_file(p: &Path) -> PathBuf {
    let p = expand_tilde(p);
    if p.is_dir() { p.join("ua.db") } else { p }
}

pub fn run(args: OrgArgs, explicit_config: Option<&Path>) -> anyhow::Result<ExitCode> {
    match args.cmd {
        OrgCmd::IdentityPreflight { db, names } => {
            let report = identity::identity_preflight_at(&db_file(&db), names)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(ExitCode::SUCCESS)
        }
        OrgCmd::RehearsalCreate { from, to, expected_sha256 } => {
            let cfg = crate::load_config(explicit_config)?;
            rehearsal_create(&cfg, &expand_tilde(&from), &expand_tilde(&to), expected_sha256)?;
            Ok(ExitCode::SUCCESS)
        }
        OrgCmd::RehearsalCheck { db } => rehearsal_check(&db_file(&db)),
    }
}

#[derive(Debug, Serialize)]
struct CreateReport {
    home: String,
    database: String,
    rehearsal_marker: bool,
    backup_sha256: String,
    bytes: u64,
    quick_check: String,
    ledger: ua_store::ledger::VerifyReport,
}

/// The name of the staged copy inside the rehearsal home. It becomes `ua.db`
/// only once marked, so no unmarked copy ever sits where a hub would look.
const STAGING_NAME: &str = ".rehearsal-staging.db";

fn rehearsal_create(
    cfg: &Config,
    from: &Path,
    to: &Path,
    expected_sha256: Option<String>,
) -> anyhow::Result<()> {
    let target = Config::for_home(to).db_path();
    let canon_target = canonical_db_path(&target)?;
    if canon_target == canonical_db_path(&cfg.db_path())? {
        bail!(
            "refusing to create a rehearsal store at {}: it is the configured hub database, the store `ua serve` \
             serves. Pass --to a new directory outside the hub home",
            canon_target.display()
        );
    }
    if canonical_db_path(to)? == canonical_db_path(&cfg.home)? {
        bail!("refusing to create a rehearsal store in the configured hub home {}", cfg.home.display());
    }
    if is_served(&target)? {
        bail!(
            "refusing to create a rehearsal store at {}: a running `ua serve` holds it",
            canon_target.display()
        );
    }
    if std::fs::symlink_metadata(&target).is_ok() {
        bail!("{} already exists; a rehearsal store is created only in a fresh home", target.display());
    }
    ensure_dir_private(to)?;
    check_dir_owner(to)?;
    // Held while the copy is staged and installed: no hub can open the target.
    let _lock = ua_import::HubLock::acquire(&target, "rehearsal-create")?;
    let staging = to.join(STAGING_NAME);
    if std::fs::symlink_metadata(&staging).is_ok() {
        bail!(
            "{} exists, left by an interrupted rehearsal-create; remove it (it is an unmarked copy) and retry",
            staging.display()
        );
    }
    let restored = restore_database(
        from,
        &staging,
        RestoreOptions {
            dry_run: false,
            force: false,
            allow_unpinned: expected_sha256.is_none(),
            expected_sha256,
            allow_newer: false,
            keep_safety_backup: false,
            // The copy is never served, so its credentials cannot be used
            // against it; keeping them keeps it a faithful copy.
            revoke_sessions: false,
            expected_schema: Some((ua_tools::schema_parts(), ua_tools::optional_schema_parts())),
        },
    )?;
    let installed = (|| -> anyhow::Result<()> {
        {
            let conn = rusqlite::Connection::open(&staging)
                .with_context(|| format!("opening staged copy {}", staging.display()))?;
            identity::mark_rehearsal(&conn)?;
            if !identity::is_rehearsal(&conn)? {
                bail!("the rehearsal marker did not persist on {}", staging.display());
            }
        }
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut side = staging.clone().into_os_string();
            side.push(suffix);
            if std::fs::symlink_metadata(PathBuf::from(&side)).is_ok_and(|m| m.len() > 0) {
                bail!("the staged copy still has a {suffix} sidecar after closing; refusing to install it");
            }
            let _ = std::fs::remove_file(PathBuf::from(side));
        }
        std::fs::rename(&staging, &target)
            .with_context(|| format!("installing {} as {}", staging.display(), target.display()))?;
        set_owner_only_file(&target)?;
        Ok(())
    })();
    if let Err(e) = installed {
        let _ = std::fs::remove_file(&staging);
        return Err(e);
    }
    let report = CreateReport {
        home: to.display().to_string(),
        database: target.display().to_string(),
        rehearsal_marker: identity::rehearsal_marker_at(&target)?,
        backup_sha256: restored.sha256,
        bytes: restored.bytes,
        quick_check: restored.quick_check,
        ledger: restored.ledger,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[derive(Debug, Serialize)]
struct Check {
    name: &'static str,
    pass: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct CheckReport {
    pass: bool,
    applied_parts: Vec<String>,
    migrate_ms: u128,
    tables: usize,
    checks: Vec<Check>,
}

/// Tables a migration is expected to grow: the schema bookkeeping and the
/// ledger (a part may record its own application).
const MIGRATION_BOOKKEEPING: &[&str] = &["schema_parts", "schema_procedures", "event_log"];

fn rehearsal_check(db: &Path) -> anyhow::Result<ExitCode> {
    if !identity::rehearsal_marker_at(db)? {
        bail!(
            "rehearsal-check refuses {}: it carries no rehearsal marker. It migrates the store it checks, so it \
             runs only on a copy made by `ua org rehearsal-create`",
            db.display()
        );
    }
    let names: Vec<&str> = ua_tools::schema_parts().iter().map(|p| p.name).collect();
    let pending = {
        let conn = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("opening {} read-only", db.display()))?;
        ua_store::schema::unrecorded_parts(&conn, &names)?
    };
    let before = identity::census_at(db)?;
    let started = std::time::Instant::now();
    drop(ua_tools::hub::open_db(db, &ua_tools::schema_parts(), false, None)?);
    let migrate_ms = started.elapsed().as_millis();
    let after = identity::census_at(db)?;
    let health = check_database(db)?;

    let mut checks = Vec::new();
    let changed = |f: fn(&TableCensus) -> Option<String>| -> BTreeMap<&str, serde_json::Value> {
        before
            .iter()
            .filter(|(t, _)| !MIGRATION_BOOKKEEPING.contains(&t.as_str()))
            .filter_map(|(t, b)| {
                let a = after.get(t).and_then(f);
                let b = f(b);
                (a != b).then(|| (t.as_str(), serde_json::json!({ "before": b, "after": a })))
            })
            .collect()
    };
    let rows = changed(|c| Some(c.rows.to_string()));
    checks.push(Check {
        name: "row_counts_unchanged",
        pass: rows.is_empty(),
        detail: (!rows.is_empty()).then(|| serde_json::json!(rows)),
    });
    let orgs = changed(|c| c.org_distribution.clone());
    // The distribution is a digest: a change names only the table.
    let org_tables: Vec<&str> = orgs.keys().copied().collect();
    checks.push(Check {
        name: "org_distribution_unchanged",
        pass: org_tables.is_empty(),
        detail: (!org_tables.is_empty()).then(|| serde_json::json!(org_tables)),
    });
    let dropped: Vec<&str> = before.keys().filter(|t| !after.contains_key(*t)).map(String::as_str).collect();
    checks.push(Check {
        name: "no_table_dropped",
        pass: dropped.is_empty(),
        detail: (!dropped.is_empty()).then(|| serde_json::json!(dropped)),
    });
    let quick = health.quick_check.clone().unwrap_or_default();
    checks.push(Check { name: "quick_check", pass: quick == "ok", detail: None });
    let fk = health.foreign_key_violations.unwrap_or(0);
    checks.push(Check {
        name: "foreign_key_check",
        pass: fk == 0,
        detail: (fk != 0).then(|| serde_json::json!({ "violations": fk })),
    });
    let ledger_ok = health.ledger.as_ref().is_some_and(|l| l.ok);
    checks.push(Check {
        name: "ledger_verifies",
        pass: ledger_ok,
        detail: health.ledger.as_ref().map(|l| serde_json::json!({ "checked": l.checked })),
    });
    checks.push(Check {
        name: "rehearsal_marker_kept",
        pass: identity::rehearsal_marker_at(db)?,
        detail: None,
    });

    let report = CheckReport {
        pass: checks.iter().all(|c| c.pass),
        applied_parts: pending,
        migrate_ms,
        tables: after.len(),
        checks,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(if report.pass { ExitCode::SUCCESS } else { ExitCode::from(1) })
}
