//! Process hardening for the long-lived hub processes (`ua serve`, `ua mcp`).
//!
//! These processes hold the managed-secret key and bearer tokens in memory
//! and in their environment, and every child they start (`run_cmd`,
//! dispatched harnesses, stdio MCP servers, skill fetches) runs as the same
//! OS user. On Linux a same-user process can read `/proc/<pid>/environ` and
//! `/proc/<pid>/mem` of a dumpable process, so the hub marks itself
//! non-dumpable (`PR_SET_DUMPABLE` 0): those files become root-owned and
//! `ptrace` attach is refused. Core dumps are off too.
//!
//! A child gets dumpable = 1 again when it calls `execve`, so harnesses and
//! tools are unaffected; the switch protects the hub's own memory only.
//! Other platforms have no equivalent here (macOS is not covered).
//!
//! This file depends only on `std`, `libc` and `tracing`, so the integration
//! test can include it as a module.

/// Whether [`make_undumpable`] does anything on this platform.
pub const UNDUMPABLE_SUPPORTED: bool = cfg!(target_os = "linux");

/// Mark this process non-dumpable. `Ok(true)` when set, `Ok(false)` on a
/// platform without the switch, `Err` when the call failed.
#[cfg(target_os = "linux")]
pub fn make_undumpable() -> std::io::Result<bool> {
    // SAFETY: PR_SET_DUMPABLE takes one integer argument and touches no
    // memory of ours; the unused arguments are passed as zero.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0, 0) };
    if rc == 0 { Ok(true) } else { Err(std::io::Error::last_os_error()) }
}

/// Mark this process non-dumpable. `Ok(true)` when set, `Ok(false)` on a
/// platform without the switch, `Err` when the call failed.
#[cfg(not(target_os = "linux"))]
pub fn make_undumpable() -> std::io::Result<bool> {
    Ok(false)
}

/// Apply [`make_undumpable`] at startup. A failure is logged as a warning
/// and never stops the process.
pub fn harden_process() {
    match make_undumpable() {
        Ok(true) => tracing::debug!("process marked non-dumpable"),
        Ok(false) => {}
        Err(e) => tracing::warn!(
            error = %e,
            "could not mark the process non-dumpable; same-user child processes can read its environment and memory"
        ),
    }
}
