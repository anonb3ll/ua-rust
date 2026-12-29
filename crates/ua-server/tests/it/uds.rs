//! Unix-domain socket peers, end to end: a real socket pair, the kernel's
//! record of the peer, the accept policy applied to it, and a guarded listener
//! serving the router (docs/executor.md, slice S1). The unit tests in
//! `src/uds.rs` cover the pure checks; this file proves the kernel really
//! reports this process on a Unix stream and that a refused peer gets no HTTP.

#![cfg(unix)]

use crate::common;

use std::os::unix::fs::PermissionsExt;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ua_server::uds::{
    Guarded, ListenerName, PeerCred, Policy, UdsPeer, bind_socket, check_listener_dir, check_policy,
    check_socket_root, groups_of, own_uid, peer_cred, primary_gid_of,
};

fn socket_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("ua-uds-test-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn mode(dir: &std::path::Path, mode: u32) {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test]
async fn the_kernel_reports_this_process_as_the_peer() {
    let dir = socket_dir("peer");
    let path = dir.join("s");
    check_listener_dir(&dir, own_uid(), None).expect("0700 and ours");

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
    check_policy(Policy::Uid(own_uid()), cred).expect("this uid is accepted by owner-only");
    drop(client);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_socket_directory_others_can_reach_is_refused_before_and_after_bind() {
    let dir = socket_dir("mode");
    mode(&dir, 0o777);
    let err = check_listener_dir(&dir, own_uid(), None).expect_err("0777 must be refused");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");

    // The same check re-run after the bind refuses the same way: a re-check is
    // not weaker than the start-up check.
    mode(&dir, 0o700);
    check_listener_dir(&dir, own_uid(), None).unwrap();
    let _listener = tokio::net::UnixListener::bind(dir.join("s")).unwrap();
    mode(&dir, 0o750);
    assert!(check_listener_dir(&dir, own_uid(), None).is_err(), "a later 0750 is caught on re-check");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn policies_refuse_what_they_do_not_accept() {
    let me = PeerCred { uid: own_uid(), gid: unsafe { libc::getgid() }, pid: None };
    assert!(check_policy(Policy::Uid(own_uid()), me).is_ok());
    let not_me = PeerCred { uid: own_uid().wrapping_add(1), ..me };
    let refusal = check_policy(Policy::Uid(own_uid()), not_me).expect_err("another uid");
    assert!(refusal.contains("not the uid"), "{refusal}");

    let primary = primary_gid_of(own_uid()).expect("this process has a passwd entry");
    let groups = groups_of(own_uid()).expect("groups resolve for this uid");
    assert!(groups.contains(&primary), "the primary group is in the list: {groups:?}");
    assert!(check_policy(Policy::Group(primary), me).is_ok());
    assert!(check_policy(Policy::Group(primary), not_me).is_err(), "a stranger is refused");

    let refusal = check_policy(Policy::Refuse("no cgroup check"), me).expect_err("refused");
    assert!(refusal.contains("fail closed"), "{refusal}");
    assert!(check_policy(Policy::Any, not_me).is_ok());
}

#[test]
fn a_shared_socket_dir_needs_setgid_and_the_right_group() {
    let dir = socket_dir("dirgroup");
    let primary = primary_gid_of(own_uid()).unwrap();

    // Group-reachable without setgid: refused.
    mode(&dir, 0o750);
    let err = check_listener_dir(&dir, own_uid(), Some(primary)).expect_err("no setgid");
    assert!(err.to_string().contains("setgid"), "{err}");

    // Other users reachable: refused whatever the group policy.
    mode(&dir, 0o2777);
    assert!(check_listener_dir(&dir, own_uid(), Some(primary)).is_err());

    // Group-reachable with setgid, but the directory belongs to another group.
    mode(&dir, 0o2750);
    let other = primary.wrapping_add(1);
    let err = check_listener_dir(&dir, own_uid(), Some(other)).expect_err("wrong group");
    assert!(err.to_string().contains("group is"), "{err}");

    // Setgid and group access are both required for a group listener; a
    // directory that gives the group nothing cannot serve it.
    mode(&dir, 0o2700);
    assert!(check_listener_dir(&dir, own_uid(), Some(primary)).is_err());
    mode(&dir, 0o2750);
    check_listener_dir(&dir, own_uid(), Some(primary)).expect("2750 with the listener's group");

    // A private 0700 directory needs no group.
    mode(&dir, 0o700);
    check_listener_dir(&dir, own_uid(), None).unwrap();

    // Not ours.
    assert!(check_listener_dir(&dir, own_uid().wrapping_add(1), None).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_stale_socket_this_uid_owns_is_replaced_and_another_file_is_not() {
    let dir = socket_dir("stale");
    let path = dir.join("node.sock");
    let first = bind_socket(&path).expect("first bind");
    drop(first);
    // The file stays after the listener is dropped; a restart replaces it.
    let second = bind_socket(&path).expect("stale socket owned by this uid is replaced");
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o660, "the socket is group-rw, not wider");
    drop(second);

    let other = dir.join("not-a-socket");
    std::fs::write(&other, b"x").unwrap();
    assert_eq!(bind_socket(&other).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
    let _ = std::fs::remove_dir_all(dir);
}

async fn spawn_guarded_router(
    dir: &std::path::Path,
    name: ListenerName,
    policy: Policy,
    app: axum::Router,
) -> std::path::PathBuf {
    spawn_guarded_with_group(dir, name, policy, None, app).await
}

async fn spawn_guarded_with_group(
    dir: &std::path::Path,
    name: ListenerName,
    policy: Policy,
    group: Option<u32>,
    app: axum::Router,
) -> std::path::PathBuf {
    let path = dir.join(name.socket_file());
    let listener = bind_socket(&path).unwrap();
    let guarded = Guarded::new(listener, name, policy, dir.to_path_buf(), own_uid(), group);
    let svc = app.into_make_service_with_connect_info::<UdsPeer>();
    tokio::spawn(axum::serve(guarded, svc).into_future());
    path
}

async fn spawn_guarded(dir: &std::path::Path, name: ListenerName, policy: Policy) -> std::path::PathBuf {
    let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
    spawn_guarded_router(dir, name, policy, app).await
}

fn set_group(path: &std::path::Path, gid: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` is a valid NUL-terminated path; the uid is left unchanged.
    let rc = unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) };
    assert_eq!(rc, 0, "chgrp {} on {}", gid, path.display());
}

#[tokio::test]
async fn a_group_listener_admits_a_member_and_refuses_a_non_member() {
    let dir = socket_dir("group");
    let primary = primary_gid_of(own_uid()).expect("this uid has a passwd entry");
    mode(&dir, 0o2750);
    set_group(&dir, primary);
    let path = spawn_guarded_with_group(
        &dir,
        ListenerName::Runs,
        Policy::Group(primary),
        Some(primary),
        ok_router(),
    )
    .await;
    assert!(get(&path).await.starts_with("HTTP/1.1 200"), "a peer in the listener's group is admitted");

    let mine = groups_of(own_uid()).unwrap();
    let foreign =
        (1..2048u32).find(|g| *g != primary && !mine.contains(g)).expect("some gid this uid is not in");
    let own_only = socket_dir("group-refused");
    let path =
        spawn_guarded_with_group(&own_only, ListenerName::Runs, Policy::Group(foreign), None, ok_router())
            .await;
    let body = get(&path).await;
    assert!(body.is_empty(), "a peer outside the group is refused: {body:?}");
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(own_only);
}

fn ok_router() -> axum::Router {
    axum::Router::new().route("/", axum::routing::get(|| async { "ok" }))
}

async fn get(path: &std::path::Path) -> String {
    let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut body = String::new();
    let _ = stream.read_to_string(&mut body).await;
    body
}

#[tokio::test]
async fn a_guarded_listener_serves_an_allowed_uid_and_closes_another() {
    let dir = socket_dir("guarded");
    let allowed = spawn_guarded(&dir, ListenerName::Client, Policy::Uid(own_uid())).await;
    let refused = spawn_guarded(&dir, ListenerName::Operator, Policy::Uid(own_uid().wrapping_add(1))).await;

    let body = get(&allowed).await;
    assert!(body.starts_with("HTTP/1.1 200"), "served over the socket: {body:?}");
    assert!(body.ends_with("ok"), "{body:?}");

    let body = get(&refused).await;
    assert!(body.is_empty(), "a refused peer gets no HTTP response: {body:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_directory_made_reachable_later_stops_new_connections() {
    let dir = socket_dir("recheck");
    let path = spawn_guarded(&dir, ListenerName::Node, Policy::Uid(own_uid())).await;
    assert!(get(&path).await.starts_with("HTTP/1.1 200"));

    // The listener re-checks its directory on every accept (R6).
    mode(&dir, 0o777);
    let body = get(&path).await;
    assert!(body.is_empty(), "a directory others can reach closes new connections: {body:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_group_writable_or_setuid_listener_dir_is_refused() {
    let dir = socket_dir("grpwrite");
    let primary = primary_gid_of(own_uid()).unwrap();
    mode(&dir, 0o2770);
    let err = check_listener_dir(&dir, own_uid(), Some(primary)).expect_err("2770");
    assert!(err.to_string().contains("group-writable"), "{err}");
    mode(&dir, 0o6700);
    let err = check_listener_dir(&dir, own_uid(), None).expect_err("setuid");
    assert!(err.to_string().contains("setuid"), "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_symlinked_directory_or_socket_is_refused_not_followed() {
    let real = socket_dir("real");
    let link = std::env::temp_dir().join(format!("ua-uds-link-{}", std::process::id()));
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let err = check_listener_dir(&link, own_uid(), None).expect_err("a symlink is not a listener dir");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    let _ = std::fs::remove_file(&link);

    let target = real.join("target");
    std::fs::write(&target, b"x").unwrap();
    let socket_link = real.join("node.sock");
    std::os::unix::fs::symlink(&target, &socket_link).unwrap();
    let err = bind_socket(&socket_link).expect_err("a symlink at the socket path");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
    assert!(target.exists(), "the symlink target is untouched");
    let _ = std::fs::remove_dir_all(real);
}

#[test]
fn the_socket_root_must_be_traversable_but_not_writable_by_the_groups() {
    let root = socket_dir("root");
    mode(&root, 0o755);
    check_socket_root(&root, own_uid()).expect("0755, ours");
    mode(&root, 0o775);
    assert!(check_socket_root(&root, own_uid()).is_err(), "group-writable root");
    mode(&root, 0o757);
    assert!(check_socket_root(&root, own_uid()).is_err(), "world-writable root");
    mode(&root, 0o700);
    assert!(check_socket_root(&root, own_uid()).is_err(), "not traversable by a group");
    let _ = std::fs::remove_dir_all(root);
}

async fn report_peer(axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<UdsPeer>) -> String {
    format!("{}:{}", peer.listener.as_str(), peer.peer.uid)
}

#[tokio::test]
async fn the_kernel_peer_record_reaches_the_handler_as_connect_info() {
    let dir = socket_dir("peerinfo");
    let app = axum::Router::new().route("/", axum::routing::get(report_peer));
    let path = spawn_guarded_router(&dir, ListenerName::Client, Policy::Uid(own_uid()), app).await;
    let body = get(&path).await;
    assert!(body.starts_with("HTTP/1.1 200"), "{body:?}");
    let want = format!("client:{}", own_uid());
    assert!(body.ends_with(&want), "the handler sees the listener and peer: {body:?}");

    // The same record is what `auth::authenticate` turns into the identity's
    // transport: UDS with the listener and peer off a socket, plain TCP when
    // there is none.
    let peer =
        UdsPeer { listener: ListenerName::Client, peer: PeerCred { uid: own_uid(), gid: 0, pid: None } };
    assert_eq!(ua_server::auth::transport_of(Some(peer)), ua_server::uds::Transport::Uds(peer));
    assert_eq!(ua_server::auth::transport_of(None), ua_server::uds::Transport::Tcp);
    let _ = std::fs::remove_dir_all(dir);
}

/// Send one raw HTTP/1.1 request over the socket at `path` and read the whole
/// response (the request asks the server to close the connection).
async fn exchange(path: &std::path::Path, request: &str) -> String {
    let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response).await;
    response
}

/// The production router (`ua_server::router`, the one `ua serve` puts behind
/// every listener) served over a guarded Unix socket this process may use.
async fn spawn_production_router(tag: &str) -> (common::TestHub, std::path::PathBuf, std::path::PathBuf) {
    let dir = socket_dir(tag);
    let hub = common::TestHub::new(common::config());
    let path =
        spawn_guarded_router(&dir, ListenerName::Client, Policy::Uid(own_uid()), hub.app.clone()).await;
    (hub, dir, path)
}

#[tokio::test]
async fn the_production_router_over_a_socket_answers_401_without_a_bearer() {
    let (_hub, dir, path) = spawn_production_router("401").await;
    // An admitted peer is not an authenticated caller: the client listener
    // still needs a bearer on every request.
    let response =
        exchange(&path, "GET /api/tools HTTP/1.1\r\nHost: hub.example.com\r\nConnection: close\r\n\r\n")
            .await;
    assert!(response.starts_with("HTTP/1.1 401"), "no bearer over a socket is refused: {response:?}");
    assert!(response.to_ascii_lowercase().contains("www-authenticate: bearer"), "{response:?}");
    assert!(response.contains("\"unauthenticated\""), "{response:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn dynamic_client_registration_over_a_socket_answers_403() {
    let (hub, dir, path) = spawn_production_router("dcr").await;
    let body = r#"{"client_name":"Socket client","redirect_uris":["https://client.example.com/callback"]}"#;
    // The same registration with no socket peer is accepted, so the refusal
    // below is the socket's.
    let off_socket =
        hub.send(common::post_json("/oauth/register", &serde_json::from_str(body).unwrap(), &[])).await;
    assert_eq!(off_socket.status(), axum::http::StatusCode::CREATED);
    let request = format!(
        "POST /oauth/register HTTP/1.1\r\nHost: hub.example.com\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let response = exchange(&path, &request).await;
    assert!(response.starts_with("HTTP/1.1 403"), "DCR is refused over a socket: {response:?}");
    assert!(response.contains("not accepted over a local socket"), "{response:?}");
    let _ = std::fs::remove_dir_all(dir);
}
