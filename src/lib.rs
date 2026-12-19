use actix_web::{HttpResponse, Responder};
use once_cell::sync::Lazy;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};

pub mod api;
pub mod apps;
pub mod audit;
pub mod auth;
pub mod cluster;
pub mod dns;
pub mod drivers;
pub mod jobs;
pub mod korgan;
pub mod middleware;
pub mod plugins;
pub mod proxy;
pub mod sites;
pub mod ssl;

static BUILD_ID: Lazy<String> = Lazy::new(|| {
    let mut hasher = Sha256::new();
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    if let Some(index) = proxy::Asset::get("index.html") {
        hasher.update(&index.data);
    }
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
});

static AUTH_CACHE_EPOCH: AtomicU64 = AtomicU64::new(1);

/// Returns a deterministic identifier for the current embedded UI + binary build.
pub fn current_build_id() -> &'static str {
    BUILD_ID.as_str()
}

/// Returns the monotonic epoch bumped whenever Korgan or User Management state changes.
pub fn current_auth_epoch() -> u64 {
    AUTH_CACHE_EPOCH.load(Ordering::Relaxed)
}

/// Bumps the auth/user cache epoch so clients flush all caches on the next health sync.
pub fn bump_auth_cache_epoch() -> u64 {
    AUTH_CACHE_EPOCH.fetch_add(1, Ordering::Relaxed) + 1
}

pub async fn health_check() -> impl Responder {
    HttpResponse::Ok()
        .insert_header((
            "Cache-Control",
            "no-store, no-cache, must-revalidate, max-age=0",
        ))
        .insert_header(("Pragma", "no-cache"))
        .json(serde_json::json!({
            "status": "ok",
            "build_id": current_build_id(),
            "auth_epoch": current_auth_epoch(),
        }))
}

#[cfg(test)]
mod characterization_tests;
