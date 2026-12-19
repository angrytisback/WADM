//! Admin-only DNS provider connection and zone/record browsing.

use crate::audit::AuditLogger;
use crate::auth::RequireAdmin;
use crate::dns::service::{DnsService, PlanRequest, CLOUDFLARE, HETZNER, SUPPORTED_PROVIDERS};
use crate::dns::DnsError;
use crate::jobs::{DnsOp, JobManager, JobTaskPayload};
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
            "Create a new API token in your DNS provider dashboard and paste it again.".to_string(),
        ),
        DnsError::MissingPermission(p) => (
            HttpResponse::BadRequest(),
            format!("Edit the token in your DNS provider and add the permission: {p}."),
        ),
        DnsError::NotFound(_) => (
            HttpResponse::NotFound(),
            "Check that the domain is on the connected DNS provider account.".to_string(),
        ),
        DnsError::RateLimited => (
            HttpResponse::TooManyRequests(),
            "The DNS provider is rate limiting requests; wait a minute and try again.".to_string(),
        ),
        DnsError::Upstream(_) => (
            HttpResponse::BadGateway(),
            "The DNS provider did not answer as expected; try again shortly.".to_string(),
        ),
        DnsError::Invalid(_) => (
            HttpResponse::BadRequest(),
            "Check the value you entered and try again.".to_string(),
        ),
        DnsError::NotReady { fix, .. } => (HttpResponse::Conflict(), fix.clone()),
        DnsError::Conflict(_) => (
            HttpResponse::Conflict(),
            "Wait for the running operation to finish, then try again.".to_string(),
        ),
    };
    builder.json(json!({ "error": err.to_string(), "fix": fix }))
}

fn not_connected() -> HttpResponse {
    HttpResponse::Conflict().json(json!({
        "error": "No DNS provider is connected",
        "fix": "Connect Cloudflare or Hetzner DNS on the DNS page first.",
    }))
}

fn unknown_provider(provider: &str) -> HttpResponse {
    HttpResponse::NotFound().json(json!({
        "error": format!("Unknown DNS provider '{provider}'"),
        "fix": "Use 'cloudflare' or 'hetzner'.",
    }))
}

pub async fn list_providers(_admin: RequireAdmin, dns: web::Data<Arc<DnsService>>) -> HttpResponse {
    HttpResponse::Ok().json(json!([
        { "provider": CLOUDFLARE, "connected": dns.is_provider_connected(CLOUDFLARE) },
        { "provider": HETZNER, "connected": dns.is_provider_connected(HETZNER) },
    ]))
}

async fn do_connect(
    admin: &RequireAdmin,
    dns: &web::Data<Arc<DnsService>>,
    audit: &web::Data<Arc<AuditLogger>>,
    provider: &str,
    token: &str,
) -> HttpResponse {
    let user = &admin.0;
    match dns.connect_provider(provider, token).await {
        Ok(zones) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "DNS_PROVIDER_CONNECT",
                Some(provider),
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
                Some(provider),
                &user.client_ip,
                "FAILURE",
                Some(&e.to_string()),
            );
            error_response(&e)
        }
    }
}

fn do_disconnect(
    admin: &RequireAdmin,
    dns: &web::Data<Arc<DnsService>>,
    audit: &web::Data<Arc<AuditLogger>>,
    provider: &str,
) -> HttpResponse {
    let user = &admin.0;
    match dns.disconnect_provider(provider) {
        Ok(()) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                "DNS_PROVIDER_DISCONNECT",
                Some(provider),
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
                Some(provider),
                &user.client_ip,
                "FAILURE",
                Some(&e.to_string()),
            );
            error_response(&e)
        }
    }
}

pub async fn connect_provider(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    audit: web::Data<Arc<AuditLogger>>,
    path: web::Path<String>,
    body: web::Json<ConnectRequest>,
) -> HttpResponse {
    let provider = path.into_inner();
    if !SUPPORTED_PROVIDERS.contains(&provider.as_str()) {
        return unknown_provider(&provider);
    }
    do_connect(&admin, &dns, &audit, &provider, &body.token).await
}

pub async fn disconnect_provider(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    audit: web::Data<Arc<AuditLogger>>,
    path: web::Path<String>,
) -> HttpResponse {
    let provider = path.into_inner();
    if !SUPPORTED_PROVIDERS.contains(&provider.as_str()) {
        return unknown_provider(&provider);
    }
    do_disconnect(&admin, &dns, &audit, &provider)
}

pub async fn connect_cloudflare(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    audit: web::Data<Arc<AuditLogger>>,
    body: web::Json<ConnectRequest>,
) -> HttpResponse {
    do_connect(&admin, &dns, &audit, CLOUDFLARE, &body.token).await
}

pub async fn disconnect_cloudflare(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    audit: web::Data<Arc<AuditLogger>>,
) -> HttpResponse {
    do_disconnect(&admin, &dns, &audit, CLOUDFLARE)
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

pub async fn create_plan(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    body: web::Json<PlanRequest>,
) -> HttpResponse {
    if !dns.is_connected() {
        return not_connected();
    }
    match dns.create_plan(&admin.0.username, &body).await {
        Ok(plan) => HttpResponse::Ok().json(plan),
        Err(e) => error_response(&e),
    }
}

pub async fn get_plan(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    id: web::Path<String>,
) -> HttpResponse {
    match dns.get_plan(&admin.0.username, &id) {
        Ok(plan) => HttpResponse::Ok().json(plan),
        Err(e) => error_response(&e),
    }
}

#[derive(Deserialize, Default)]
pub struct ApplyRequest {
    #[serde(default)]
    overwrite: Vec<u32>,
}

async fn enqueue_plan_op(
    admin: &RequireAdmin,
    dns: &web::Data<Arc<DnsService>>,
    jobs: &web::Data<Arc<JobManager>>,
    audit: &web::Data<Arc<AuditLogger>>,
    plan_id: &str,
    op: DnsOp,
    overwrite: Vec<u32>,
) -> HttpResponse {
    let user = &admin.0;
    let (begin, job_type, action) = match op {
        DnsOp::Apply => (
            dns.begin_apply(&user.username, plan_id),
            "dns_apply_plan",
            "DNS_PLAN_APPLY",
        ),
        DnsOp::Revert => (
            dns.begin_revert(&user.username, plan_id),
            "dns_revert_plan",
            "DNS_PLAN_REVERT",
        ),
    };
    let prior = match begin {
        Ok(prior) => prior,
        Err(e) => return error_response(&e),
    };
    let payload = JobTaskPayload::DnsPlanOp {
        dns: dns.get_ref().clone(),
        plan_id: plan_id.to_string(),
        op,
        overwrite,
    };
    match jobs.enqueue_job(job_type, payload).await {
        Ok(job_id) => {
            audit.log(
                &user.username,
                user.role.as_str(),
                action,
                Some(plan_id),
                &user.client_ip,
                "SUCCESS",
                Some(&format!("Queued job {job_id}")),
            );
            HttpResponse::Ok().json(json!({ "job_id": job_id }))
        }
        Err(e) => {
            dns.abort_operation(plan_id, prior);
            audit.log(
                &user.username,
                user.role.as_str(),
                action,
                Some(plan_id),
                &user.client_ip,
                "FAILURE",
                Some(&e),
            );
            HttpResponse::InternalServerError().json(
                json!({ "error": "Could not queue the job", "fix": "Try again in a moment." }),
            )
        }
    }
}

pub async fn apply_plan(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    jobs: web::Data<Arc<JobManager>>,
    audit: web::Data<Arc<AuditLogger>>,
    id: web::Path<String>,
    body: Option<web::Json<ApplyRequest>>,
) -> HttpResponse {
    let overwrite = body.map(|b| b.into_inner().overwrite).unwrap_or_default();
    enqueue_plan_op(&admin, &dns, &jobs, &audit, &id, DnsOp::Apply, overwrite).await
}

pub async fn revert_plan(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    jobs: web::Data<Arc<JobManager>>,
    audit: web::Data<Arc<AuditLogger>>,
    id: web::Path<String>,
) -> HttpResponse {
    enqueue_plan_op(&admin, &dns, &jobs, &audit, &id, DnsOp::Revert, Vec::new()).await
}

pub async fn verify_plan(
    admin: RequireAdmin,
    dns: web::Data<Arc<DnsService>>,
    id: web::Path<String>,
) -> HttpResponse {
    match dns.verify_plan(&admin.0.username, &id).await {
        Ok(checks) => HttpResponse::Ok().json(json!({ "checks": checks })),
        Err(e) => error_response(&e),
    }
}
