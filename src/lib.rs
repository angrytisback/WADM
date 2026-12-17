use actix_web::{HttpResponse, Responder};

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

pub async fn health_check() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({"status": "ok"}))
}

#[cfg(test)]
mod characterization_tests;
