//! Unix-domain socket peers, end to end: a real socket pair, the kernel's
//! record of the peer, and the accept policy applied to it (docs/executor.md,
//! slice S1). The unit tests in `src/uds.rs` cover the pure checks; this file
//! proves the kernel really reports this process on a Unix stream.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;

use ua_server::uds::{Accept, check_dir, check_peer, own_uid, peer_cred};

fn socket_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("ua-uds-test-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[tokio::test]
async fn the_kernel_reports_this_process_as_the_peer() {
    let dir = socket_dir("peer");
    let path = dir.join("s");
    check_dir(&dir, own_uid()).expect("0700 and ours");

    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let accepted = tokio::spawn(async move {
        let (stream, _addr) = listener.accept().await.unwrap();
        peer_cred(&stream).unwrap()
    });
    let client = tokio::net::UnixStream::connect(&path).await.unwrap();
    let cred = accepted.await.unwrap();

    assert_eq!(cred.uid, own_uid(), "the peer is this uid: {cred:?}");
    assert_eq!(cred.gid, unsafe { libc::getgid() }, "{cred:?}");
    assert!(cred.pid.is_some(), "a local stream reports the peer pid here: {cred:?}");
    check_peer(Accept::OwnerOnly, own_uid(), cred).expect("this uid is accepted by owner-only");
    drop(client);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_socket_directory_others_can_reach_is_refused_before_and_after_bind() {
    let dir = socket_dir("mode");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = check_dir(&dir, own_uid()).expect_err("0777 must be refused");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");

    // The same check re-run after the bind refuses the same way: a re-check is
    // not weaker than the start-up check.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    check_dir(&dir, own_uid()).unwrap();
    let _listener = tokio::net::UnixListener::bind(dir.join("s")).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(check_dir(&dir, own_uid()).is_err(), "a later 0750 is caught on re-check");
    let _ = std::fs::remove_dir_all(dir);
}
