//! The boundary rule (spec/evidence/SPEC.md, §11): `ua-verify` depends on no
//! workspace crate (so not on ua-store, ua-tools or ua-server), no database,
//! and no network stack, so it ships and verifies alone; `ua-store` delegates
//! offline verification to `ua-verify` so there is only one offline verifier.

use std::collections::BTreeSet;
use std::process::Command;

use serde_json::Value;

/// Every crate `ua-verify` may name, and the dependency kind it may use it as.
const ALLOWED_NORMAL: &[&str] =
    &["base64", "ed25519-dalek", "hex", "jiff", "serde", "serde_json", "sha1", "sha2"];
const ALLOWED_DEV: &[&str] = &["tempfile"];

/// Workspace crates permitted to depend on `ua-verify` (directional leaf
/// boundary, Option A): `ua-store` adapts and re-exports the unified offline
/// verifier for `ua-cli` and `ua-tools`.
const ALLOWED_WORKSPACE_DEPENDENTS: &[&str] = &["ua-store"];

fn metadata() -> Value {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
    let out = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--no-deps", "--manifest-path", manifest])
        .output()
        .expect("run cargo metadata");
    assert!(out.status.success(), "cargo metadata failed: {}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).expect("cargo metadata emits JSON")
}

fn packages(meta: &Value) -> &Vec<Value> {
    meta["packages"].as_array().expect("packages")
}

#[test]
fn ua_verify_depends_on_no_workspace_crate() {
    let meta = metadata();
    let members: BTreeSet<&str> = packages(&meta).iter().filter_map(|p| p["name"].as_str()).collect();
    assert!(members.contains("ua-store"), "workspace metadata looks wrong: {members:?}");
    let me = packages(&meta).iter().find(|p| p["name"] == "ua-verify").expect("ua-verify in workspace");
    for dep in me["dependencies"].as_array().unwrap() {
        let name = dep["name"].as_str().unwrap();
        assert!(!members.contains(name), "ua-verify must not depend on workspace crate {name}");
        assert!(dep["path"].is_null(), "ua-verify must not take a path dependency ({name})");
        let allowed = match dep["kind"].as_str() {
            None => ALLOWED_NORMAL,
            Some("dev") => ALLOWED_DEV,
            Some(other) => panic!("ua-verify has a {other} dependency on {name}; it needs none"),
        };
        assert!(allowed.contains(&name), "ua-verify dependency {name} is not on the allow-list");
    }
}

#[test]
fn only_allowed_workspace_crates_depend_on_ua_verify() {
    let meta = metadata();
    let mut dependents = BTreeSet::new();
    for p in packages(&meta) {
        let pkg_name = p["name"].as_str().expect("package name");
        for dep in p["dependencies"].as_array().unwrap() {
            if dep["name"] == "ua-verify" {
                assert!(
                    ALLOWED_WORKSPACE_DEPENDENTS.contains(&pkg_name),
                    "{pkg_name} depends on ua-verify; only {ALLOWED_WORKSPACE_DEPENDENTS:?} may depend on \
                     the standalone verifier"
                );
                dependents.insert(pkg_name);
            }
        }
    }
    assert!(
        dependents.contains("ua-store"),
        "expected ua-store to delegate offline verification to ua-verify"
    );
}
