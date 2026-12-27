use axum::{Router, routing::get};

pub const HEALTH: &str = "/healthz";

pub fn app(shop: Shop) -> Router {
    Router::new().route(HEALTH, get(health)).nest("/api/stock", stock()).with_state(shop)
}

fn stock() -> Router<Shop> {
    Router::new()
        .route("/", get(list).post(add))
        .route("/low", get(low))
        .route("/{sku}", get(one))
        .route("/{sku}/count", get(count).put(recount))
}

pub fn port() -> u16 {
    std::env::var("SHOP_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8080)
}
