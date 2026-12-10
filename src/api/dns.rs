//! Admin-only DNS provider connection and zone/record browsing.

use crate::audit::AuditLogger;
use crate::auth::RequireAdmin;
use crate::dns::service::{DnsService, CLOUDFLARE};
use crate::dns::DnsError;
use actix_web::{web, HttpResponse};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

/// Deliberately has no `Debug` impl so the token cannot be logged by accident.
#[derive(Deserialize)]
pub struct ConnectRequest {
    token: String,
}

/// Maps a [`DnsError`] to a status code and an `{error, fix}` body. The text never
/// contains credentials.
pub fn error_response(err: &DnsError) -> HttpResponse {
    let (mut builder, fix) = match err {
        DnsError::Unauthorized => (
            HttpResponse::BadRequest(),
            "Create a new API token in Cloudflare (My Profile \u{2192} API Tokens) and paste it again."
                .to_string(),
        ),
        DnsError::MissingPermission(p) => (
            HttpResponse::BadRequest(),
            format!("Edit the token in Cloudflare and add the permission: {p}."),
        ),
        DnsError::NotFound(_) => (
            HttpResponse::NotFound(),
            "Check that the domain is on the connected Cloudflare account.".to_string(),
        ),
        DnsError::RateLimited => (
            HttpResponse::TooManyRequests(),
            "Cloudflare is rate limiting requests; wait a minute and try again.".to_string(),
        ),
        DnsError::Upstream(_) => (
            HttpResponse::BadGateway(),
            "Cloudflare did not answer as expected; try again shortly.".to_string(),
        ),
        DnsError::Invalid(_) => (
            HttpResponse::BadRequest(),
            "Check the value you entered and try again.".to_string(),
        ),
    };
    builder.json(json!({ "error": err.to_string(), "fix": fix }))
}

fn not_connected() -> HttpResponse {
    HttpResponse::Conflict().json(json!({
        "error": "No DNS provider is connected",
        "fix": "Connect Cloudflare on the DNS page first.",
    }))
}

pub async fn list_providers(_admin: RequireAdmin, dns: web::Data<Arc<DnsService>>) -> HttpResponse {
    HttpResponse::Ok().json(json!([{ "provider": CLOUDFLARE, "connected": dns.is_connected() }]))
}

pub async fn connect_cloudflare(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    audit: web::Data<Arc<AuditLogger>>,
    body: web::Json<ConnectRequest>,
) -> HttpResponse {
    let user = &admin.0;
    match dns.connect(&body.token).await {
        Ok(zones) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "DNS_PROVIDER_CONNECT",
                Some(CLOUDFLARE),
                &user.client_ip,
                "SUCCESS",
                Some(&format!("Connected with access to {} zone(s)", zones.len())),
            );
            HttpResponse::Ok().json(json!({ "zones": zones }))
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "DNS_PROVIDER_CONNECT",
                Some(CLOUDFLARE),
                &user.client_ip,
                "FAILURE",
                Some(&e.to_string()),
            );
            error_response(&e)
        }
    }
}

pub async fn disconnect_cloudflare(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    audit: web::Data<Arc<AuditLogger>>,
) -> HttpResponse {
    let user = &admin.0;
    match dns.disconnect() {
        Ok(()) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "DNS_PROVIDER_DISCONNECT",
                Some(CLOUDFLARE),
                &user.client_ip,
                "SUCCESS",
                None,
            );
            HttpResponse::Ok().json(json!({ "status": "disconnected" }))
        }
        Err(e) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "DNS_PROVIDER_DISCONNECT",
                Some(CLOUDFLARE),
                &user.client_ip,
                "FAILURE",
                Some(&e.to_string()),
            );
            error_response(&e)
        }
    }
}

pub async fn list_zones(_admin: RequireAdmin, dns: web::Data<Arc<DnsService>>) -> HttpResponse {
    if !dns.is_connected() {
        return not_connected();
    }
    let result = match dns.provider().await {
        Ok(provider) => provider.list_zones().await,
        Err(e) => Err(e),
    };
    match result {
        Ok(zones) => HttpResponse::Ok().json(zones),
        Err(e) => error_response(&e),
    }
}

pub async fn list_records(
    _admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    zone_id: web::Path<String>,
) -> HttpResponse {
    if !dns.is_connected() {
        return not_connected();
    }
    let result = match dns.provider().await {
        Ok(provider) => provider.list_records(&zone_id).await,
        Err(e) => Err(e),
    };
    match result {
        Ok(records) => HttpResponse::Ok().json(records),
        Err(e) => error_response(&e),
    }
}
