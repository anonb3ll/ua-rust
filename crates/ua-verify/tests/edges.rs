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
