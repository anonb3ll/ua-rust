//! The React Control Center at `/ui/app`: one HTML page whose router owns
//! every path below it. It is built from `web/` into `static/app`, which is
//! committed, so building the hub needs no Node. The page holds no data; it
//! reads and writes through `/api`, where every call is governed as usual.

use axum::http::header;
use axum::response::{Html, IntoResponse, Response};

const INDEX: &str = include_str!("../../static/app/index.html");

/// The page names its script and stylesheet by content hash, so a cached copy
/// would ask an upgraded hub for files it no longer has.
pub async fn page() -> Response {
    ([(header::CACHE_CONTROL, "no-cache")], Html(INDEX)).into_response()
}
