//! `ua serve` and `ua mcp` mark themselves non-dumpable on Linux, so a
//! same-user child cannot read their `/proc/<pid>/environ` or memory.
//!
//! Its own test binary: the switch applies to the whole process.

#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "../../src/harden.rs"]
mod harden;

fn dumpable() -> libc::c_int {
    // SAFETY: PR_GET_DUMPABLE takes no arguments and returns the flag.
    unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0, 0) }
}

#[test]
fn the_hardening_helper_makes_the_process_non_dumpable() {
    assert!(harden::make_undumpable().unwrap(), "Linux has the switch");
    assert_eq!(dumpable(), 0);
    // Logging-only wrapper: a second call is harmless and never panics.
    harden::harden_process();
    assert_eq!(dumpable(), 0);
}
