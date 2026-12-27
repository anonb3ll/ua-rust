//! Rules the vectors cannot carry as checked-in directories: a missing
//! bundle, a symlink inside one, and the read limits.

use std::path::Path;

use ua_verify::{Trust, verify_bundle, verify_bundle_with_limits};

fn vector(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors/bundles").join(name)
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for e in std::fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dst.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), dst.join(e.file_name())).unwrap();
        }
    }
}

#[test]
fn missing_bundle_directory_cannot_be_verified() {
    let tmp = tempfile::tempdir().unwrap();
    let v = verify_bundle(&tmp.path().join("absent"), &Trust::default());
    assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("missing_bundle_dir")));
}

#[test]
fn missing_manifest_cannot_be_verified() {
    let tmp = tempfile::tempdir().unwrap();
    let v = verify_bundle(tmp.path(), &Trust::default());
    assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("missing_manifest")));
}

#[cfg(unix)]
#[test]
fn a_symlink_inside_the_bundle_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("b");
    copy_dir(&vector("valid-hub"), &dir);
    std::os::unix::fs::symlink("/etc/hostname", dir.join("extra")).unwrap();
    let v = verify_bundle(&dir, &Trust::default());
    assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("symlink_not_allowed")));
}

#[test]
fn a_file_over_the_limit_is_refused() {
    let v = verify_bundle_with_limits(&vector("valid-hub"), &Trust::default(), 512, 1 << 20);
    assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("file_too_large")));
}

#[test]
fn unmanifested_files_are_warned_about_not_counted() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("b");
    copy_dir(&vector("valid-hub"), &dir);
    std::fs::write(dir.join("README.txt"), b"hello\n").unwrap();
    let v = verify_bundle(&dir, &Trust::default());
    // No trust: integrity holds, authorship cannot be established.
    assert_eq!((v.exit_code, v.reason.as_deref()), (2, Some("unanchored")));
    assert!(v.warnings.iter().any(|w| w.contains("README.txt")), "{:?}", v.warnings);
}

#[test]
fn an_explicit_key_with_another_id_is_refused() {
    // A trust file cannot express a single explicitly pinned key, so this
    // §4.3 rule (`key_mismatch`) is exercised here rather than as a vector.
    let trust = Trust {
        anchor: Some(ua_verify::TrustKey { key_id: "k-other".into(), public_key: "00".repeat(32) }),
        ..Trust::default()
    };
    let v = verify_bundle(&vector("valid-hub"), &trust);
    assert_eq!((v.exit_code, v.reason.as_deref()), (1, Some("key_mismatch")));
}

#[test]
fn not_checked_is_never_empty_across_core_and_extended_profiles() {
    use std::process::Command;
    use ua_verify::{
        EgressPolicy, EgressRefusal, INHERENT_NOT_CHECKED, NOT_CHECKED, TrustFile, VerifyOptions,
        load_verified_hub_cross_check, verify_bundle_with_options,
    };

    struct AllowAllEgress;
    impl EgressPolicy for AllowAllEgress {
        fn check_ledger_row(
            &self,
            _class: ua_verify::model::Class,
            _event: &ua_verify::model::Event,
        ) -> Result<(), EgressRefusal> {
            Ok(())
        }
        fn scan_json_value(&self, _file: &str, _value: &serde_json::Value) -> Result<(), EgressRefusal> {
            Ok(())
        }
        fn scan_text(&self, _file: &str, _text: &str) -> Result<(), EgressRefusal> {
            Ok(())
        }
    }

    let vectors_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/evidence/vectors");
    let tf: TrustFile =
        ua_verify::canonical::parse_strict(&std::fs::read(vectors_root.join("trust/trust.json")).unwrap())
            .unwrap();
    let trust = Trust::from_file(tf).unwrap();

    // 1. Core profile: all 9 extended checks + all 4 inherent limits.
    let core = verify_bundle(&vector("valid-hub"), &trust);
    assert!(core.ok, "{core:?}");
    assert_eq!(core.conformance, "core");
    assert!(!core.not_checked.is_empty());
    for entry in NOT_CHECKED.iter().chain(INHERENT_NOT_CHECKED.iter()) {
        assert!(core.not_checked.iter().any(|x| x == entry), "core missing {entry}: {:?}", core.not_checked);
    }

    // 2. Extended without EgressPolicy: egress_allow_list + inherent limits remain.
    let ext_no_egress =
        verify_bundle_with_options(&vector("valid-hub"), &trust, &VerifyOptions::extended(None));
    assert!(ext_no_egress.ok, "{ext_no_egress:?}");
    assert_eq!(ext_no_egress.conformance, "extended");
    assert!(!ext_no_egress.not_checked.is_empty());
    assert!(
        ext_no_egress.not_checked.iter().any(|x| x == "egress_allow_list"),
        "{:?}",
        ext_no_egress.not_checked
    );
    assert!(
        !ext_no_egress.not_checked.iter().any(|x| x == "policy_revisions"),
        "{:?}",
        ext_no_egress.not_checked
    );
    assert!(
        !ext_no_egress.not_checked.iter().any(|x| x == "computations"),
        "{:?}",
        ext_no_egress.not_checked
    );
    for entry in INHERENT_NOT_CHECKED {
        assert!(
            ext_no_egress.not_checked.iter().any(|x| x == entry),
            "extended-no-egress missing {entry}: {:?}",
            ext_no_egress.not_checked
        );
    }

    // 3. Extended WITH EgressPolicy: egress_allow_list removed, inherent limits still non-empty.
    let ext_with_egress = verify_bundle_with_options(
        &vector("valid-hub"),
        &trust,
        &VerifyOptions::extended(Some(&AllowAllEgress)),
    );
    assert!(ext_with_egress.ok, "{ext_with_egress:?}");
    assert!(!ext_with_egress.not_checked.is_empty());
    assert!(
        !ext_with_egress.not_checked.iter().any(|x| x == "egress_allow_list"),
        "{:?}",
        ext_with_egress.not_checked
    );
    for entry in INHERENT_NOT_CHECKED {
        assert!(
            ext_with_egress.not_checked.iter().any(|x| x == entry),
            "extended-with-egress missing {entry}: {:?}",
            ext_with_egress.not_checked
        );
    }

    // 4. Org bundle without hub cross-check lists hub_cross_check + org_pinned_checkpoint + inherent limits.
    let org_ext = verify_bundle_with_options(
        &vector("valid-org"),
        &trust,
        &VerifyOptions::extended(Some(&AllowAllEgress)),
    );
    assert!(org_ext.ok, "{org_ext:?}");
    assert!(org_ext.not_checked.iter().any(|x| x == "hub_cross_check"), "{:?}", org_ext.not_checked);
    assert!(org_ext.not_checked.iter().any(|x| x == "org_pinned_checkpoint"), "{:?}", org_ext.not_checked);
    for entry in INHERENT_NOT_CHECKED {
        assert!(org_ext.not_checked.iter().any(|x| x == entry), "{:?}", org_ext.not_checked);
    }

    // 5. CLI `--extended --json` keeps egress_allow_list + inherent limits in not_checked.
    let out = Command::new(env!("CARGO_BIN_EXE_ua-verify"))
        .args([
            vector("valid-hub").to_str().unwrap(),
            "--extended",
            "--trust-file",
            vectors_root.join("trust/trust.json").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let cli_v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cli_v["conformance"], "extended");
    let nc: Vec<&str> = cli_v["not_checked"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert!(nc.contains(&"egress_allow_list"), "{nc:?}");
    for entry in INHERENT_NOT_CHECKED {
        assert!(nc.contains(entry), "{nc:?}");
    }

    // Also verify load_verified_hub_cross_check works cleanly on valid-hub.
    let cc = load_verified_hub_cross_check(
        &vector("valid-hub"),
        &trust,
        &VerifyOptions::extended(Some(&AllowAllEgress)),
    )
    .expect("valid-hub loads as hub cross-check");
    assert!(!cc.events.is_empty());
}
