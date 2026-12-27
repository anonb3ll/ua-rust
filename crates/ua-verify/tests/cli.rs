//! The command line a downloaded `ua-verify` is used through: its version, and
//! the exit code for the two bundles `scripts/package-verifier.sh` packs as
//! samples.

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors");
    Command::new(env!("CARGO_BIN_EXE_ua-verify")).current_dir(vectors).args(args).output().unwrap()
}

#[test]
fn version_names_the_binary_and_the_crate_version() {
    for flag in ["--version", "-V"] {
        let out = run(&[flag]);
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("ua-verify {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn the_packed_samples_verify_refuse_and_need_a_trusted_key() {
    let trust = "trust/trust.json";
    assert_eq!(run(&["bundles/valid-hub", "--trust-file", trust]).status.code(), Some(0));
    assert_eq!(run(&["bundles/row-hash", "--trust-file", trust]).status.code(), Some(1));
    assert_eq!(run(&["bundles/valid-hub"]).status.code(), Some(2));
}
