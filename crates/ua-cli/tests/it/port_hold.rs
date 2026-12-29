//! `ua doctor`'s `hub_port_hold` check against a stand-in `systemctl` on
//! `PATH`, so the result never depends on the host's real units.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::Value;

/// A directory holding only a `systemctl` stand-in that answers `is-enabled`
/// and `is-active` for the system scope and reports the user scope as not
/// installed.
fn stub_systemctl(root: &Path, enabled: &str, active: &str) -> PathBuf {
    let bin = root.join(format!("bin-{enabled}-{active}"));
    fs::create_dir_all(&bin).unwrap();
    let script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = --user ]; then echo not-found; exit 1; fi\n\
         case \"$1\" in\n\
           is-enabled) echo {enabled}; [ {enabled} = enabled ] ;;\n\
           is-active) echo {active}; [ {active} = active ] ;;\n\
           *) exit 2 ;;\n\
         esac\n"
    );
    let path = bin.join("systemctl");
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

/// A loopback port nothing listens on, so the connect probes are hermetic.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// `hub_port_hold` from `ua doctor --json` with `path` as the whole `PATH`.
fn port_hold(home: &Path, path: &Path, port: u16) -> Value {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ua"))
        .env_clear()
        .env("PATH", path)
        .env("HOME", home)
        .env("UA_HOME", home)
        .env("UA_BIND", format!("127.0.0.1:{port}"))
        .env("NO_COLOR", "1")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)));
    report["checks"].as_array().unwrap().iter().find(|c| c["name"] == "hub_port_hold").cloned().unwrap()
}

#[test]
fn a_socket_unit_that_is_not_listening_fails_and_an_active_one_passes() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let port = free_port();

    let failed = port_hold(&home, &stub_systemctl(root.path(), "enabled", "failed"), port);
    assert_eq!(failed["status"], "fail", "{failed}");
    let detail = failed["detail"].as_str().unwrap();
    assert!(detail.contains("ua-hub.socket (system unit) is enabled but failed"), "{detail}");

    let disabled = port_hold(&home, &stub_systemctl(root.path(), "disabled", "inactive"), port);
    assert_eq!(disabled["status"], "fail", "installed but not active: {disabled}");

    let active = port_hold(&home, &stub_systemctl(root.path(), "enabled", "active"), port);
    assert_eq!(active["status"], "pass", "{active}");
    assert!(active["detail"].as_str().unwrap().contains("ua-hub.socket is active"), "{active}");

    // No systemctl at all: the query is skipped, not failed.
    let empty = root.path().join("empty-bin");
    fs::create_dir_all(&empty).unwrap();
    let none = port_hold(&home, &empty, port);
    assert_eq!(none["status"], "pass", "{none}");
}
