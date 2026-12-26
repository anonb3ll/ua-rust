//! `ua org`: hub-host identity-migration commands (`docs/identity-migration.md`,
//! slice I3 and section 5). They are operations, like `ua backup`: they open
//! database files directly and run no tool code (`rehearsal-check` applies
//! schema parts, through the same open as every command).
//!
//! - `identity-preflight` reads a store (read-only) and reports what the
//!   identity migration would refuse or could not resolve.
//! - `rehearsal-create` restores a backup into a fresh home and marks the copy
//!   with the rehearsal marker, which `ua serve` refuses.
//! - `rehearsal-check` applies this build's pending schema parts to a marked
//!   copy and checks what must not change. It is the one audited bypass of the
//!   marker refusal in `Hub::open_with`.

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
    /// name collisions, names outside the charset, references that are a
    /// configured human without a membership yet, that resolve to no
    /// principal, or that resolve to several, and forgotten labels registered
    /// again. Prints counts only unless `--names` is given.
    IdentityPreflight {
        /// The database file, or a home directory holding `ua.db`.
        #[arg(long)]
        db: PathBuf,
        /// Also list the names behind each count (terminal only; never paste
        /// this output into evidence).
        #[arg(long)]
        names: bool,
    },
    /// Restore a backup into a fresh, private home, revoke its sessions and
    /// OAuth grants, and mark the copy as a rehearsal store, which `ua serve`
    /// and every hub command refuse. Refuses the configured hub database, any
    /// database a running `ua serve` holds, and an existing directory that is
    /// not private (mode 0700).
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
    /// integrity and foreign keys hold, the ledger verifies, and the
    /// unknown-part fence accepts the result. Refuses a store without the
    /// rehearsal marker. Prints counts only.
    RehearsalCheck {
        /// The rehearsal database file, or its home directory.
        #[arg(long)]
        db: PathBuf,
        /// Migrate nothing: report only whether this build's unknown-part
        /// fence refuses the store (gate 4 step 5, run with the old build).
        /// Passes when the fence refuses.
        #[arg(long)]
        fence_only: bool,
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
            // The configured labels, through ua_org::authz. A reference that
            // names no agent is forgiven as a person without a membership yet
            // (#2791) only when it is a configured person, or a configured
            // authority label the org registry grants a role; anything else
            // is dangling.
            let cfg = crate::load_config(explicit_config)?;
            let labels = identity::ConfiguredLabels {
                people: ua_tools::configured_person_labels(&cfg),
                authority: ua_tools::configured_authority_labels(&cfg),
            };
            let report = identity::identity_preflight_at(&db_file(&db), &labels, names)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(ExitCode::SUCCESS)
        }
        OrgCmd::RehearsalCreate { from, to, expected_sha256 } => {
            let cfg = crate::load_config(explicit_config)?;
            rehearsal_create(&cfg, &expand_tilde(&from), &expand_tilde(&to), expected_sha256)?;
            Ok(ExitCode::SUCCESS)
        }
        OrgCmd::RehearsalCheck { db, fence_only } => {
            let db = db_file(&db);
            let cfg = crate::load_config(explicit_config)?;
            if canonical_db_path(&db)? == canonical_db_path(&cfg.db_path())? {
                bail!(
                    "rehearsal-check refuses {}: it is the configured hub database. It runs only on a copy made \
                     by `ua org rehearsal-create`",
                    db.display()
                );
            }
            if fence_only { fence_check(&db) } else { rehearsal_check(&db) }
        }
    }
}

#[derive(Debug, Serialize)]
struct CreateReport {
    /// The canonical absolute path of the rehearsal home and its database.
    home: String,
    database: String,
    rehearsal_marker: bool,
    backup_sha256: String,
    bytes: u64,
    quick_check: String,
    ledger: ua_store::ledger::VerifyReport,
    /// Rows revoked per table (UI sessions, login links, OAuth, node session
    /// credentials).
    revoked_sessions: BTreeMap<String, u64>,
    warning: &'static str,
}

/// Said with every copy: agent tokens are not revoked.
const LIVE_TOKENS: &str = "agent tokens in this copy are LIVE against the serving hub: treat the copy as a \
    backup (same handling and lifetime) and delete it after the rehearsal";

/// Refuse an existing rehearsal home that others can read or enter.
fn require_private_dir(dir: &Path) -> anyhow::Result<()> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", dir.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("{} exists and is not a directory", dir.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "refusing to create a rehearsal store in {}: the directory is mode {mode:o}, readable by others. \
                 The copy holds live credentials; run `chmod 700` on it, or pass a new directory",
                dir.display()
            );
        }
    }
    Ok(())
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
    let fresh = |target: &Path| -> anyhow::Result<()> {
        if std::fs::symlink_metadata(target).is_ok() {
            bail!("{} already exists; a rehearsal store is created only in a fresh home", target.display());
        }
        Ok(())
    };
    fresh(&target)?;
    require_private_dir(to)?;
    ensure_dir_private(to)?;
    check_dir_owner(to)?;
    // Held while the copy is staged and installed: no hub can open the target.
    let _lock = ua_import::HubLock::acquire(&target, "rehearsal-create")?;
    // Again under the lock: a file created since the first check is refused.
    fresh(&target)?;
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
            // The marker is honoured only by builds that know it, so a copy
            // carries no usable UI session, login link, OAuth grant or node
            // session credential. Revocation is limited to transient session
            // tables (`revoke_sessions_only: true`) so `agent_tokens`,
            // `passkeys`, and `approvals` keep the source store's row counts
            // for identity-migration preflight parity (see LIVE_TOKENS).
            revoke_sessions: true,
            revoke_sessions_only: true,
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
        set_owner_only_file(&staging)?;
        // A hard link never replaces an existing file, unlike a rename.
        std::fs::hard_link(&staging, &target)
            .with_context(|| format!("installing {} as {}", staging.display(), target.display()))?;
        std::fs::remove_file(&staging).with_context(|| format!("removing {}", staging.display()))?;
        Ok(())
    })();
    if let Err(e) = installed {
        let _ = std::fs::remove_file(&staging);
        return Err(e);
    }
    let report = CreateReport {
        home: canonical_db_path(to)?.display().to_string(),
        database: canonical_db_path(&target)?.display().to_string(),
        rehearsal_marker: identity::rehearsal_marker_at(&target)?,
        backup_sha256: restored.sha256,
        bytes: restored.bytes,
        quick_check: restored.quick_check,
        ledger: restored.ledger,
        revoked_sessions: restored.revoked_sessions,
        warning: LIVE_TOKENS,
    };
    eprintln!("warning: {LIVE_TOKENS}");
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
    /// Always `true`: this command is the one audited bypass of the marker
    /// refusal, and its report says it opened (and migrated) a marked store.
    opened_marked_store: bool,
    applied_parts: Vec<String>,
    migrate_ms: u128,
    tables: usize,
    /// Derived tables a newer part replaced; not counted as dropped.
    replaced_derived_tables: Vec<&'static str>,
    checks: Vec<Check>,
    /// This build's unknown-part fence on the migrated store, from a
    /// non-serve open (the marker plays no part in it).
    fence: identity::FenceReport,
}

fn require_marker(db: &Path, what: &str) -> anyhow::Result<()> {
    if !identity::rehearsal_marker_at(db)? {
        bail!(
            "{what} refuses {}: it carries no rehearsal marker. It runs only on a copy made by \
             `ua org rehearsal-create`",
            db.display()
        );
    }
    Ok(())
}

/// `rehearsal-check --fence-only`: whether this build's fence refuses the
/// store, read-only. Gate 4 step 5 runs it with the old build `B0` on the
/// migrated copy and needs a refusal, so the step never rests on the marker
/// (which makes `ua serve` refuse first).
fn fence_check(db: &Path) -> anyhow::Result<ExitCode> {
    require_marker(db, "rehearsal-check --fence-only")?;
    let fence = identity::fence_at(db, &ua_tools::known_schema_part_names())?;
    let pass = fence.refuses;
    println!(
        "{}",
        serde_json::to_string_pretty(
            &serde_json::json!({ "pass": pass, "opened_marked_store": true, "fence": fence })
        )?
    );
    Ok(if pass { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// Tables a migration is expected to grow: the schema bookkeeping, the
/// ledger (a part may record its own application) and the principal name
/// timeline, where the backfill (slice I6) opens each existing principal's
/// interval.
const MIGRATION_BOOKKEEPING: &[&str] = &["schema_parts", "schema_procedures", "event_log", "principal_names"];

fn rehearsal_check(db: &Path) -> anyhow::Result<ExitCode> {
    require_marker(db, "rehearsal-check (it migrates the store it checks)")?;
    // Exclusive for the whole check: nothing else opens the copy meanwhile.
    let _lock = ua_import::HubLock::acquire(db, "rehearsal-check")?;
    let parts = ua_tools::schema_parts();
    let pending = {
        let conn = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("opening {} read-only", db.display()))?;
        ua_store::schema::unrecorded_parts(&conn, &parts)?
    };
    let mut before = identity::census_at(db)?;
    // What the identity parts will refuse (slice I4), read before migrating:
    // counts only here; the refusal itself, which names rows by
    // organization and rowid, goes to stderr.
    let collisions = ua_store::principals::case_collisions_at(db)?;
    let started = std::time::Instant::now();
    let migrated = ua_tools::hub::open_db(db, &parts, false, None).map(drop);
    let migrate_ms = started.elapsed().as_millis();
    let after = identity::census_at(db)?;
    // The code index is rebuilt from source, so its older tables may go.
    // Named in the report, and nothing else may be dropped.
    let replaced_derived_tables: Vec<&str> = ua_store::code_views::REPLACED_TABLES
        .into_iter()
        .filter(|t| !after.contains_key(*t) && before.remove(*t).is_some())
        .collect();
    let health = check_database(db)?;

    let mut checks = Vec::new();
    let count = |table: &str| collisions.iter().filter(|c| c.table == table).count();
    let refused = migrated.as_ref().err().map(|e| {
        eprintln!("rehearsal-check: the migration was refused: {e:#}");
        serde_json::json!({
            "refused": true,
            "case_collisions": { "agents": count("agents"), "nodes": count("nodes") },
        })
    });
    checks.push(Check { name: "migrate", pass: migrated.is_ok(), detail: refused });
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
    // A table that gains `org_id` with every row in `'default'` is
    // unchanged (`TableCensus::implied_distribution`).
    let orgs = changed(|c| Some(c.implied_distribution()));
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
    let fence = identity::fence_at(db, &ua_tools::known_schema_part_names())?;
    checks.push(Check { name: "fence_accepts_migrated_store", pass: !fence.refuses, detail: None });
    // Gate 4 step 4 (slice I6): every principal has an id and one open
    // interval, every NULL reference id is what `identity_backfill_unresolved`
    // counts, and every unknown start names its forget event. Counts and
    // schema names only.
    if migrated.is_ok() {
        let backfill = ua_store::principal_backfill::check_backfill_at(db)?;
        checks.push(Check {
            name: "identity_backfill",
            pass: backfill.pass(),
            detail: (!backfill.pass()).then(|| serde_json::json!(backfill)),
        });
    }

    let report = CheckReport {
        pass: checks.iter().all(|c| c.pass),
        opened_marked_store: true,
        // What is recorded now that was not before. A refused shared
        // transaction applies nothing; a standalone part (the backfill, I6)
        // that fails after it leaves the parts before it applied.
        applied_parts: {
            let conn = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .with_context(|| format!("opening {} read-only", db.display()))?;
            let still = ua_store::schema::unrecorded_parts(&conn, &parts)?;
            pending.into_iter().filter(|p| !still.contains(p)).collect()
        },
        migrate_ms,
        tables: after.len(),
        replaced_derived_tables,
        checks,
        fence,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(if report.pass { ExitCode::SUCCESS } else { ExitCode::from(1) })
}
