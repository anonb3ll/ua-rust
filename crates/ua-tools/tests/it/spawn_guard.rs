//! The process-spawn ratchet (`docs/execution-isolation.md` §3.5, `#3418`):
//! untrusted subprocess execution belongs behind a single isolated launcher,
//! and every non-test spawn site in the workspace is pinned per file with a
//! written category and justification.
//!
//! The guard scans every non-test source file across all workspace crates
//! (`crates/*/src/**/*.rs`, masking comments, string/char literals, and
//! `#[cfg(test)]` items) and checks:
//!
//! 1. **Per-file `Command::new(` baseline:** each file's exact count must
//!    match [`BASELINE`]. A file above its baseline (or unlisted) added a new
//!    spawn site; a file below its baseline migrated or removed a site without
//!    lowering the ratchet in the same change. Moving a spawn from one file to
//!    another fails both sides.
//! 2. **Bypass-resistance check:**
//!    - In **every** non-test file (baselined or unlisted), refuse aliased
//!      `Command as ` imports and raw exec calls (`libc::exec`,
//!      `libc::posix_spawn`, `nix::unistd::exec`) so neither grouped imports
//!      (`use std::process::{Command as Cmd, Stdio};`) nor raw execs inside a
//!      baselined file can evade the ratchet.
//!    - In **unlisted** non-test files, also refuse `std::process::Command`,
//!      `tokio::process::Command`, `process::Command`, and `CommandExt`.
//! 3. **Written justification:** every [`BASELINE`] entry must carry a
//!    non-empty `reason` and unique `file` path.
//!
//! Pure source scan — runs identically with or without optional Cargo features.

#[path = "../../../ua-core/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use support::{find_all, item_end, line_of, sources, without_tests};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpawnCategory {
    /// Untrusted spawn site awaiting cutover to the isolated launcher (`#3396` S3).
    /// Ratchets strictly down to `0`.
    UntrustedPendingIsolation,
    /// Untrusted/staged spawn explicitly allowlisted during Phase 1 (RR5) and
    /// reported in `ua doctor`, tracked for Phase 2 isolation.
    UntrustedPhase1Allowlisted,
    /// Trusted hub-internal, diagnostic, or operator-only CLI spawn with an
    /// explicit written justification.
    TrustedAllowlisted,
}

#[derive(Debug, Clone, Copy)]
struct BaselineEntry {
    file: &'static str,
    count: usize,
    category: SpawnCategory,
    reason: &'static str,
}

/// Checked-in per-file non-test `Command::new(` baseline across `crates/*/src/`.
///
/// Every untrusted site in `UntrustedPendingIsolation` must drop to `0` once
/// the isolated launcher (`#3396` S3) lands; moving a site requires updating
/// both the removed and added entries in the same change.
const BASELINE: &[BaselineEntry] = &[
    // --- Untrusted sites awaiting isolated launcher cutover (#3396 S3) ---
    BaselineEntry {
        file: "ua-tools/src/families/dispatch/executor.rs",
        count: 1,
        category: SpawnCategory::UntrustedPendingIsolation,
        reason: "dispatch_task harness CLI spawn; moves to isolated ua-run@ unit via ua-node in #3396 S3",
    },
    BaselineEntry {
        file: "ua-tools/src/families/workspace/mod.rs",
        count: 1,
        category: SpawnCategory::UntrustedPendingIsolation,
        reason: "workspace run_cmd/git/build/lint spawn; moves to isolated ua-run@ unit (no hub grant) in #3396 S3",
    },
    BaselineEntry {
        file: "ua-tools/src/families/mcp/gateway.rs",
        count: 1,
        category: SpawnCategory::UntrustedPendingIsolation,
        reason: "downstream stdio MCP server spawn; moves to isolated ua-mcp@ DynamicUser unit in #3396 S3",
    },
    // --- Phase 1 explicitly allowlisted staged spawn (RR5, reported in ua doctor) ---
    BaselineEntry {
        file: "ua-tools/src/families/skill_sources/fetch.rs",
        count: 1,
        category: SpawnCategory::UntrustedPhase1Allowlisted,
        reason: "hardened git fetch into hub staging (core.hooksPath=/dev/null, protocol allowlist, disk watchdog); Phase 1 residual risk RR5, tracked for Phase 2 ua-fetch@ unit",
    },
    // --- Trusted hub-internal, diagnostic, and operator-only CLI spawns ---
    BaselineEntry {
        file: "ua-cli/src/ops/doctor.rs",
        count: 1,
        category: SpawnCategory::TrustedAllowlisted,
        reason: "read-only CLI diagnostic probe invoked by ua doctor; never executes agent-controlled paths",
    },
    BaselineEntry {
        file: "ua-cli/src/ops/posture.rs",
        count: 1,
        category: SpawnCategory::TrustedAllowlisted,
        reason: "read-only tailscale status/prefs probe invoked by ua doctor posture checks",
    },
    BaselineEntry {
        file: "ua-cli/src/ops/scheduled_backup.rs",
        count: 1,
        category: SpawnCategory::TrustedAllowlisted,
        reason: "trusted hub backup runner invoking the operator-configured backup binary",
    },
    BaselineEntry {
        file: "ua-cli/src/ops/evidence.rs",
        count: 1,
        category: SpawnCategory::TrustedAllowlisted,
        reason: "operator-invoked `ua evidence export --git-anchor-repo` git anchor command",
    },
    BaselineEntry {
        file: "ua-memory/src/bench.rs",
        count: 1,
        category: SpawnCategory::TrustedAllowlisted,
        reason: "pub mod bench dataset curl fetch compiled into ua-memory library; reached only by an operator running the memory-bench binary (never by ua serve or agent tools)",
    },
];

/// Patterns forbidden in EVERY non-test file (baselined or unlisted):
/// prevents aliasing `Command` (including grouped imports like
/// `use std::process::{Command as Cmd, Stdio};`) or invoking raw `exec*` even
/// inside a baselined file.
const GLOBAL_FORBIDDEN_PATTERNS: &[&str] =
    &["Command as ", "libc::exec", "libc::posix_spawn", "nix::unistd::exec"];

/// Additional patterns forbidden in any non-test file outside [`BASELINE`].
const UNLISTED_ONLY_PATTERNS: &[&str] =
    &["std::process::Command", "tokio::process::Command", "process::Command", "CommandExt"];

fn rel_path(path: &Path) -> String {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    path.strip_prefix(crates).unwrap().to_string_lossy().replace('\\', "/")
}

fn scan_command_new(masked_non_test: &str) -> Vec<usize> {
    find_all(masked_non_test, "Command::new(").map(|at| line_of(masked_non_test, at)).collect()
}

fn scan_patterns(masked_non_test: &str, patterns: &[&'static str]) -> Vec<(&'static str, usize)> {
    let mut hits = Vec::new();
    for &pat in patterns {
        for at in find_all(masked_non_test, pat) {
            hits.push((pat, line_of(masked_non_test, at)));
        }
    }
    hits.sort_by_key(|&(_, line)| line);
    hits
}

/// Strip both `#[cfg(test)]` (via `support::without_tests`) and compound
/// `#[cfg(all(test, ...))]` test modules (such as `#[cfg(all(test, unix))]`
/// in `workspace/beneath.rs`), keeping line offsets intact.
fn without_all_tests(src: &str) -> String {
    let mut m = without_tests(src);
    while let Some(at) = m.find("#[cfg(all(test,") {
        let Some(close_attr) = m[at..].find(")]") else { break };
        let after_attr = at + close_attr + 2;
        let end = item_end(&m, after_attr);
        let blank: String = m[at..end]
            .chars()
            .map(|c| if c == '\n' { "\n".to_string() } else { " ".repeat(c.len_utf8()) })
            .collect();
        m.replace_range(at..end, &blank);
    }
    m
}

fn check_sources(files: &[(String, String)], baseline: &[BaselineEntry]) -> Vec<String> {
    let expected: BTreeMap<&str, &BaselineEntry> = baseline.iter().map(|e| (e.file, e)).collect();
    let mut observed: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut errors = Vec::new();

    for (rel, src) in files {
        let masked = without_all_tests(src);
        let lines = scan_command_new(&masked);
        if !lines.is_empty() {
            observed.insert(rel.as_str(), lines.clone());
        }

        let global_escapes = scan_patterns(&masked, GLOBAL_FORBIDDEN_PATTERNS);
        if !global_escapes.is_empty() {
            errors.push(format!(
                "{rel}: forbidden process-spawn alias or raw exec reference(s) {global_escapes:?}; do not alias `Command` or invoke raw `exec*` in non-test code"
            ));
        }

        if let Some(entry) = expected.get(rel.as_str()) {
            if lines.len() != entry.count {
                errors.push(format!(
                    "{rel}: found {} `Command::new(` site(s) at lines {lines:?}, baseline expects {} ({:?}: {})",
                    lines.len(),
                    entry.count,
                    entry.category,
                    entry.reason
                ));
            }
        } else {
            if !lines.is_empty() {
                errors.push(format!(
                    "{rel}: unlisted `Command::new(` site(s) at lines {lines:?}; route untrusted spawns through the isolated launcher or add a justified allowlist entry"
                ));
            }
            let escapes = scan_patterns(&masked, UNLISTED_ONLY_PATTERNS);
            if !escapes.is_empty() {
                errors.push(format!(
                    "{rel}: unlisted process-spawn reference(s) {escapes:?}; do not reference `process::Command` or `CommandExt` outside baselined files"
                ));
            }
        }
    }

    for entry in baseline {
        if !observed.contains_key(entry.file) {
            errors.push(format!(
                "{}: baseline expects {} `Command::new(` site(s), found 0 (lower or remove this baseline entry in the same PR that migrated it)",
                entry.file, entry.count
            ));
        }
    }

    errors
}

#[test]
fn every_baseline_entry_has_a_non_empty_reason_and_no_duplicates() {
    let mut seen = BTreeSet::new();
    for entry in BASELINE {
        assert!(seen.insert(entry.file), "duplicate spawn_guard baseline entry: {}", entry.file);
        assert!(entry.count > 0, "baseline entry {} must have count > 0", entry.file);
        assert!(
            !entry.reason.trim().is_empty(),
            "baseline entry {} must have a written justification",
            entry.file
        );
    }
}

#[test]
fn every_spawn_site_matches_its_per_file_baseline() {
    let files: Vec<(String, String)> = sources().into_iter().map(|(p, s)| (rel_path(&p), s)).collect();
    let errors = check_sources(&files, BASELINE);
    assert!(
        errors.is_empty(),
        "spawn_guard ratchet failed (`docs/execution-isolation.md` §3.5, #3418):\n{}",
        errors.join("\n")
    );
}

#[test]
fn the_guard_catches_unlisted_spawns_aliases_raw_exec_and_moved_sites() {
    let baseline = &[BaselineEntry {
        file: "ua-tools/src/legit.rs",
        count: 1,
        category: SpawnCategory::TrustedAllowlisted,
        reason: "synthetic baselined file",
    }];

    // 1. Clean match (including comments, strings, and `#[cfg(test)]` spawns) passes.
    let clean = vec![
        (
            "ua-tools/src/legit.rs".to_string(),
            r#"
            use std::process::Command;
            pub fn run() { let _ = Command::new("true"); }
            "#
            .to_string(),
        ),
        (
            "ua-tools/src/other.rs".to_string(),
            r#"
            // Command::new("commented-out")
            pub const DOC: &str = "std::process::Command::new(\"in-string\")";
            #[cfg(test)]
            mod tests {
                #[test]
                fn ok() { let _ = std::process::Command::new("echo"); }
            }
            #[cfg(all(test, unix))]
            mod unix_tests {
                #[test]
                fn ok() { let _ = std::process::Command::new("mkfifo"); }
            }
            "#
            .to_string(),
        ),
    ];
    assert!(check_sources(&clean, baseline).is_empty());

    // 2. Unlisted `tokio::process::Command::new(` fails naming the file.
    let mut added = clean.clone();
    added.push((
        "ua-tools/src/sneaky.rs".to_string(),
        "pub fn f() { let _ = tokio::process::Command::new(\"sh\"); }".to_string(),
    ));
    let errs = check_sources(&added, baseline);
    assert!(
        errs.iter().any(|e| e.contains("ua-tools/src/sneaky.rs") && e.contains("Command::new(")),
        "{errs:?}"
    );

    // 3. Aliased `use std::process::Command as ProcCmd;` fails even without literal `Command::new(`.
    let mut aliased = clean.clone();
    aliased.push((
        "ua-tools/src/aliased.rs".to_string(),
        "use std::process::Command as ProcCmd;\npub fn f() { let _ = ProcCmd::new(\"sh\"); }".to_string(),
    ));
    let errs = check_sources(&aliased, baseline);
    assert!(
        errs.iter().any(|e| e.contains("ua-tools/src/aliased.rs") && e.contains("std::process::Command")),
        "{errs:?}"
    );

    // 3b. Grouped import alias `use std::process::{Command as Cmd, Stdio};` in an
    //     unlisted file MUST be caught even without `std::process::Command`.
    let mut grouped_alias = clean.clone();
    grouped_alias.push((
        "ua-tools/src/grouped_alias.rs".to_string(),
        "use std::process::{Command as Cmd, Stdio};\npub fn f() { let _ = Cmd::new(\"sh\").stdout(Stdio::null()); }"
            .to_string(),
    ));
    let errs = check_sources(&grouped_alias, baseline);
    assert!(
        errs.iter().any(|e| e.contains("ua-tools/src/grouped_alias.rs") && e.contains("Command as ")),
        "expected grouped alias to be caught: {errs:?}"
    );

    // 3c. Alias (or raw exec) inside a BASELINED file MUST also be caught.
    let baselined_alias = vec![(
        "ua-tools/src/legit.rs".to_string(),
        r#"
        use std::process::{Command, Command as Cmd};
        pub fn run() {
            let _ = Command::new("true");
            let _ = Cmd::new("sh");
        }
        "#
        .to_string(),
    )];
    let errs = check_sources(&baselined_alias, baseline);
    assert!(
        errs.iter().any(|e| e.contains("ua-tools/src/legit.rs") && e.contains("Command as ")),
        "expected alias in baselined file to be caught: {errs:?}"
    );

    // 4. Raw `libc::execvp` fails.
    let mut raw_exec = clean.clone();
    raw_exec.push((
        "ua-tools/src/raw.rs".to_string(),
        "pub unsafe fn f() { libc::execvp(std::ptr::null(), std::ptr::null()); }".to_string(),
    ));
    let errs = check_sources(&raw_exec, baseline);
    assert!(errs.iter().any(|e| e.contains("ua-tools/src/raw.rs") && e.contains("libc::exec")), "{errs:?}");

    // 5. Moving a spawn from `legit.rs` to `moved.rs` fails BOTH sides (missing old + unlisted new).
    let moved = vec![
        ("ua-tools/src/legit.rs".to_string(), "pub fn run() {}".to_string()),
        (
            "ua-tools/src/moved.rs".to_string(),
            "pub fn run() { let _ = std::process::Command::new(\"true\"); }".to_string(),
        ),
    ];
    let errs = check_sources(&moved, baseline);
    assert!(errs.iter().any(|e| e.contains("ua-tools/src/legit.rs")), "{errs:?}");
    assert!(errs.iter().any(|e| e.contains("ua-tools/src/moved.rs")), "{errs:?}");
}
