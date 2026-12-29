//! Readiness probe (`GET /readyz`) integration tests (task #3022, slice S1).

use crate::common;

use std::path::PathBuf;
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{TestHub, get, json_body, text_body};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use ua_core::Config;
use ua_server::AppState;
use ua_tools::{Hub, builtin_registry};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", ulid::Ulid::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn readyz_returns_200_unauthenticated_and_ignores_pod_ip_host() {
    let hub = TestHub::new(common::config());
    let body = wait_for_ready_200(|| async {
        let req =
            Request::get("/readyz").header(header::HOST, "10.244.0.17:8765").body(Body::empty()).unwrap();
        hub.send(req).await
    })
    .await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["ready"], true);
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn readyz_flips_to_503_draining_on_shutdown_while_healthz_stays_200() {
    let hub = Hub::in_memory(common::config()).unwrap();
    ua_tools::people::bootstrap(&hub).unwrap();
    let state = AppState::new(hub, Arc::new(builtin_registry()));
    let ct = CancellationToken::new();
    let app = ua_server::router(state, ct.clone());

    let ready_before = wait_for_ready_200(|| {
        let app = app.clone();
        async move { app.oneshot(get("/readyz", None, None)).await.unwrap() }
    })
    .await;
    assert_eq!(ready_before["ready"], true);

    ct.cancel();

    let ready_after = app.clone().oneshot(get("/readyz", None, None)).await.unwrap();
    assert_eq!(ready_after.status(), StatusCode::SERVICE_UNAVAILABLE);
    let ready_body = json_body(ready_after).await;
    assert_eq!(ready_body, json!({ "ok": false, "ready": false, "reason": "draining" }));

    let health_after = app.clone().oneshot(get("/healthz", None, None)).await.unwrap();
    assert_eq!(health_after.status(), StatusCode::OK);
    let health_body = json_body(health_after).await;
    assert_eq!(health_body["ok"], true);
}

#[tokio::test]
async fn readyz_returns_503_store_unavailable_when_readers_exhausted_without_leaking_details() {
    let dir = TempDir::new("ua-readyz-store");
    let mut cfg = Config::for_home(dir.0.clone());
    cfg.enforce_auth = true;
    let hub = Hub::open(cfg).unwrap();
    let db = hub.db().clone();
    let state = AppState::new(hub, Arc::new(builtin_registry()));
    let app = ua_server::router(state, CancellationToken::new());

    // Exhaust every pooled and overflow reader so the readiness probe cannot
    // complete its bounded SQLite read.
    let total = ua_store::db::READERS + ua_store::db::OVERFLOW_READERS;
    let started = Arc::new(Barrier::new(total + 1));
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let mut holders = Vec::with_capacity(total);
    for _ in 0..total {
        let (db, started, rx) = (db.clone(), started.clone(), release_rx.clone());
        holders.push(std::thread::spawn(move || {
            db.read(|_| {
                started.wait();
                let _ = rx.lock().unwrap().recv();
                Ok(())
            })
            .unwrap();
        }));
    }
    started.wait();

    let t0 = Instant::now();
    let resp = app.clone().oneshot(get("/readyz", None, None)).await.unwrap();
    let elapsed = t0.elapsed();
    let status = resp.status();
    let raw = text_body(resp).await;

    drop(release_tx);
    for h in holders {
        h.join().unwrap();
    }

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "body={raw}");
    assert!(elapsed < Duration::from_secs(3), "readyz probe took too long: {elapsed:?}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body, json!({ "ok": false, "ready": false, "reason": "store_unavailable" }));
    assert!(!raw.contains(&dir.0.display().to_string()), "must not leak paths: {raw}");
    assert!(!raw.to_ascii_lowercase().contains("reader"), "must not leak internal errors: {raw}");

    assert_ready_again(&app).await;
}

#[tokio::test]
async fn readyz_rejects_overlapping_probes_after_the_first_request_times_out() {
    let hub = Hub::in_memory(common::config()).unwrap();
    let db = hub.db().clone();
    let app = ua_server::router(AppState::new(hub, Arc::new(builtin_registry())), CancellationToken::new());
    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        db.write(|_| {
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv();
            Ok(())
        })
        .unwrap();
    });
    locked_rx.await.unwrap();

    // The in-memory probe waits on the writer lock until it is released.
    let first = app.clone().oneshot(get("/readyz", None, None)).await.unwrap();
    assert_eq!(first.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json_body(first).await, json!({ "ok": false, "ready": false, "reason": "store_unavailable" }));

    let requests = (0..16).map(|_| app.clone().oneshot(get("/readyz", None, None)));
    let burst = tokio::time::timeout(Duration::from_millis(250), futures::future::join_all(requests)).await;

    drop(release_tx);
    holder.join().unwrap();

    for response in burst.expect("overlapping probes must fail before the store timeout") {
        let response = response.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            json_body(response).await,
            json!({ "ok": false, "ready": false, "reason": "store_unavailable" })
        );
    }
    assert_ready_again(&app).await;
}

/// Poll `GET /readyz` within a bounded window until it answers `200 OK`, so a
/// single slow blocking-thread hop on a loaded CI runner (past the product's
/// 500 ms `READYZ_STORE_TIMEOUT`) does not flake a healthy-hub check.
/// Only transient `503 store_unavailable` responses are retried; any other
/// non-200 status (e.g. `401`, `403`, or `503 draining`) fails immediately.
async fn wait_for_ready_200<F, Fut>(mut send: F) -> serde_json::Value
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = axum::response::Response>,
{
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let resp = send().await;
        let status = resp.status();
        let body = json_body(resp).await;
        if status == StatusCode::OK {
            return body;
        }
        let transient_store_timeout =
            status == StatusCode::SERVICE_UNAVAILABLE && body["reason"] == "store_unavailable";
        assert!(
            transient_store_timeout && Instant::now() < deadline,
            "expected readyz 200 OK, got status={status} body={body}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn assert_ready_again(app: &Router) {
    // The first HTTP request may have timed out just before its probe exited.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let response = app.clone().oneshot(get("/readyz", None, None)).await.unwrap();
            if response.status() == StatusCode::OK {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("readiness should recover after the store is released");
}
