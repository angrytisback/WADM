//! WADM-integrated admin and operational endpoints under `/api/korgan/*`.

use std::fmt;

use actix_web::{web, HttpRequest, HttpResponse, ResponseError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::models::RequireAdmin;
use crate::korgan::config::BackendMode;
use crate::korgan::lifecycle::KorganContext;

#[derive(Debug)]
pub enum AdminApiError {
    BadRequest { code: &'static str, detail: String },
    NotFound { code: &'static str, detail: String },
    Conflict { code: &'static str, detail: String },
    UnprocessableEntity { code: &'static str, detail: String },
    InternalServerError { code: &'static str, detail: String },
    ServiceUnavailable { code: &'static str, detail: String },
}

impl AdminApiError {
    fn status(&self) -> actix_web::http::StatusCode {
        match self {
            Self::BadRequest { .. } => actix_web::http::StatusCode::BAD_REQUEST,
            Self::NotFound { .. } => actix_web::http::StatusCode::NOT_FOUND,
            Self::Conflict { .. } => actix_web::http::StatusCode::CONFLICT,
            Self::UnprocessableEntity { .. } => actix_web::http::StatusCode::UNPROCESSABLE_ENTITY,
            Self::InternalServerError { .. } => actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::ServiceUnavailable { .. } => actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    fn parts(&self) -> (&'static str, &'static str, &str) {
        match self {
            Self::BadRequest { code, detail } => ("bad_request", code, detail),
            Self::NotFound { code, detail } => ("not_found", code, detail),
            Self::Conflict { code, detail } => ("conflict", code, detail),
            Self::UnprocessableEntity { code, detail } => ("unprocessable_entity", code, detail),
            Self::InternalServerError { code, detail } => ("internal_server_error", code, detail),
            Self::ServiceUnavailable { code, detail } => ("service_unavailable", code, detail),
        }
    }
}

impl fmt::Display for AdminApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (error, code, detail) = self.parts();
        write!(f, "{error}: {code}: {detail}")
    }
}

#[derive(Serialize)]
struct AdminApiErrorBody<'a> {
    error: &'a str,
    code: &'a str,
    detail: &'a str,
}

impl ResponseError for AdminApiError {
    fn status_code(&self) -> actix_web::http::StatusCode {
        self.status()
    }

    fn error_response(&self) -> HttpResponse {
        let (error, code, detail) = self.parts();
        HttpResponse::build(self.status()).json(AdminApiErrorBody {
            error,
            code,
            detail,
        })
    }
}

fn extract_context(req: &HttpRequest) -> Result<web::Data<KorganContext>, AdminApiError> {
    req.app_data::<web::Data<KorganContext>>()
        .cloned()
        .ok_or_else(|| AdminApiError::ServiceUnavailable {
            code: "SERVICE_UNAVAILABLE",
            detail: "Korgan runtime is not initialized".to_owned(),
        })
}

fn internal_error(code: &'static str, detail: impl Into<String>) -> AdminApiError {
    AdminApiError::InternalServerError {
        code,
        detail: detail.into(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct JwksSummary {
    pub key_count: usize,
    pub algorithms: Vec<String>,
    pub kids: Vec<String>,
    pub keys: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KorganStatusResponse {
    pub backend_mode: &'static str,
    pub storage: &'static str,
    pub ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readiness_error: Option<String>,
    pub environment: String,
    pub bootstrapped: bool,
    pub has_admin_user: bool,
    pub user_count: u64,
    pub audit_log_count: u64,
    pub jwks: JwksSummary,
}

/// Builds a [`KorganStatusResponse`] from the active Korgan runtime context.
///
/// # Errors
///
/// Returns an error description if repository or JWKS queries fail.
pub async fn collect_korgan_status(
    state: &::korgan::adapters::inbound::http::AppState,
    backend_mode: &BackendMode,
) -> Result<KorganStatusResponse, String> {
    let (backend_str, storage_str) = match backend_mode {
        BackendMode::SqliteMemory { .. } => ("sqlite", "sqlite+memory"),
        BackendMode::PostgresRedis => ("postgres_redis", "postgres+redis"),
    };

    let (ready, readiness_error) = match state.check_readiness().await {
        Ok(()) => (true, None),
        Err(err) => (false, Some(err.to_string())),
    };

    let (has_admin_user, user_count, audit_log_count) = tokio::try_join!(
        state.user_repo().has_admin_user(),
        state.user_repo().count_all(),
        state.audit_repo().count_all(),
    )
    .map_err(|e| format!("failed to query Korgan status: {e}"))?;

    let jwks_value = state
        .token_signer()
        .public_key_jwks()
        .map_err(|e| format!("failed to read JWKS: {e}"))?;

    let environment = match state.settings().server.environment {
        ::korgan::config::AppEnvironment::Development => "development".to_owned(),
        ::korgan::config::AppEnvironment::Production => "production".to_owned(),
    };

    Ok(KorganStatusResponse {
        backend_mode: backend_str,
        storage: storage_str,
        ready,
        readiness_error,
        environment,
        bootstrapped: has_admin_user,
        has_admin_user,
        user_count,
        audit_log_count,
        jwks: summarize_jwks(jwks_value),
    })
}

fn summarize_jwks(value: serde_json::Value) -> JwksSummary {
    let keys = value
        .get("keys")
        .and_then(|k| k.as_array())
        .cloned()
        .unwrap_or_default();

    let mut algorithms = Vec::new();
    let mut kids = Vec::new();

    for key in &keys {
        if let Some(alg) = key.get("alg").and_then(|a| a.as_str()) {
            if !algorithms.iter().any(|existing| existing == alg) {
                algorithms.push(alg.to_owned());
            }
        }
        if let Some(kid) = key.get("kid").and_then(|k| k.as_str()) {
            if !kids.iter().any(|existing| existing == kid) {
                kids.push(kid.to_owned());
            }
        }
    }

    JwksSummary {
        key_count: keys.len(),
        algorithms,
        kids,
        keys,
    }
}

pub async fn get_status(
    _admin: RequireAdmin,
    req: HttpRequest,
) -> Result<HttpResponse, AdminApiError> {
    let ctx = extract_context(&req)?;
    let status = collect_korgan_status(&ctx.state, &ctx.backend_mode)
        .await
        .map_err(|detail| internal_error("STATUS_QUERY_FAILED", detail))?;

    Ok(HttpResponse::Ok().json(status))
}

#[derive(Deserialize)]
pub struct BootstrapRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Serialize)]
pub struct BootstrapResponse {
    pub id: String,
    pub email: String,
    pub username: Option<String>,
    pub role: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

pub async fn bootstrap_superadmin(
    _admin: RequireAdmin,
    req: HttpRequest,
    body: web::Json<BootstrapRequest>,
) -> Result<HttpResponse, AdminApiError> {
    let ctx = extract_context(&req)?;

    let user = ctx
        .state
        .bootstrap_use_case
        .execute_with_username(&body.email, &body.password, body.username.as_deref())
        .await
        .map_err(map_bootstrap_error)?;

    Ok(HttpResponse::Created().json(BootstrapResponse {
        id: user.id.to_string(),
        email: user.email.as_str().to_owned(),
        username: user.username.map(|u| u.as_str().to_owned()),
        role: user.role.to_string(),
        status: user.status.to_string(),
        created_at: user.created_at,
    }))
}

fn map_bootstrap_error(err: ::korgan::application::error::AppError) -> AdminApiError {
    use ::korgan::application::error::AppError;
    match err {
        AppError::Forbidden => AdminApiError::Conflict {
            code: "RESOURCE_CONFLICT",
            detail: "An administrator account already exists".to_owned(),
        },
        AppError::Conflict => AdminApiError::Conflict {
            code: "RESOURCE_CONFLICT",
            detail: err.to_string(),
        },
        AppError::Validation(violations) => {
            let detail = if violations.is_empty() {
                "validation failed".to_owned()
            } else {
                violations
                    .into_iter()
                    .map(|v| format!("{}: {}", v.field, v.reason))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            AdminApiError::UnprocessableEntity {
                code: "VALIDATION_FAILED",
                detail,
            }
        }
        AppError::ServiceUnavailable => AdminApiError::ServiceUnavailable {
            code: "SERVICE_UNAVAILABLE",
            detail: err.to_string(),
        },
        other => internal_error("BOOTSTRAP_FAILED", other.to_string()),
    }
}

#[derive(Serialize)]
pub struct BrokenAuditLinkResponse {
    pub record_index: usize,
    pub log_id: String,
    pub reason: String,
}

#[derive(Serialize)]
pub struct AuditVerifyResponse {
    pub valid: bool,
    pub verified_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broken_link: Option<BrokenAuditLinkResponse>,
}

pub async fn verify_audit_chain(
    _admin: RequireAdmin,
    req: HttpRequest,
) -> Result<HttpResponse, AdminApiError> {
    let ctx = extract_context(&req)?;

    let result = ctx
        .state
        .verify_audit_chain_use_case
        .execute()
        .await
        .map_err(|e| {
            internal_error(
                "AUDIT_VERIFY_FAILED",
                format!("audit verification failed: {e}"),
            )
        })?;

    let body = match result {
        ::korgan::application::use_cases::admin::AuditVerificationResult::Valid {
            verified_count,
        } => AuditVerifyResponse {
            valid: true,
            verified_count,
            broken_link: None,
        },
        ::korgan::application::use_cases::admin::AuditVerificationResult::Corrupted(broken) => {
            AuditVerifyResponse {
                valid: false,
                verified_count: broken.record_index,
                broken_link: Some(BrokenAuditLinkResponse {
                    record_index: broken.record_index,
                    log_id: broken.log_id,
                    reason: broken.reason,
                }),
            }
        }
    };

    Ok(HttpResponse::Ok().json(body))
}

#[derive(Deserialize)]
pub struct KorganAuditLogsQuery {
    pub page: Option<u64>,
    pub per_page: Option<u32>,
}

#[derive(Serialize)]
pub struct PaginatedAuditLogsResponse {
    pub items: Vec<::korgan::domain::entities::AuditLog>,
    pub total: u64,
    pub page: u64,
    pub per_page: u32,
    pub total_pages: u64,
}

pub async fn list_audit_logs(
    _admin: RequireAdmin,
    req: HttpRequest,
    query: web::Query<KorganAuditLogsQuery>,
) -> Result<HttpResponse, AdminApiError> {
    let ctx = extract_context(&req)?;

    let page = query.page.unwrap_or(1);
    let per_page = query.per_page.unwrap_or(20);

    if page < 1 {
        return Err(AdminApiError::UnprocessableEntity {
            code: "VALIDATION_FAILED",
            detail: "page must be >= 1".to_owned(),
        });
    }

    if !(1..=100).contains(&per_page) {
        return Err(AdminApiError::UnprocessableEntity {
            code: "VALIDATION_FAILED",
            detail: "per_page must be between 1 and 100".to_owned(),
        });
    }

    let offset = page.saturating_sub(1).saturating_mul(u64::from(per_page));

    let (items, total) = tokio::try_join!(
        ctx.state.audit_repo().list_recent(per_page, offset),
        ctx.state.audit_repo().count_all()
    )
    .map_err(|e| internal_error("AUDIT_LIST_FAILED", format!("audit list failed: {e}")))?;

    let total_pages = if total == 0 {
        0
    } else {
        total.div_ceil(u64::from(per_page))
    };

    Ok(HttpResponse::Ok().json(PaginatedAuditLogsResponse {
        items,
        total,
        page,
        per_page,
        total_pages,
    }))
}

#[derive(Serialize)]
pub struct UnlockUserResponse {
    pub id: String,
    pub email: String,
    pub unlocked: bool,
}

pub async fn unlock_user(
    _admin: RequireAdmin,
    req: HttpRequest,
    id: web::Path<String>,
) -> Result<HttpResponse, AdminApiError> {
    let ctx = extract_context(&req)?;

    let uuid =
        uuid::Uuid::parse_str(id.trim()).map_err(|e| AdminApiError::UnprocessableEntity {
            code: "VALIDATION_FAILED",
            detail: format!("invalid user id: {e}"),
        })?;

    let user_id = ::korgan::domain::value_objects::UserId::from_uuid(uuid).map_err(|e| {
        AdminApiError::UnprocessableEntity {
            code: "VALIDATION_FAILED",
            detail: format!("invalid user id: {e}"),
        }
    })?;

    let user = ctx
        .state
        .user_repo()
        .find_by_id(&user_id)
        .await
        .map_err(|e| internal_error("USER_LOOKUP_FAILED", format!("find_by_id failed: {e}")))?
        .ok_or_else(|| AdminApiError::NotFound {
            code: "RESOURCE_NOT_FOUND",
            detail: format!("user not found: {uuid}"),
        })?;

    ctx.state
        .unlock_user_use_case
        .execute(user.email.as_str())
        .await
        .map_err(|e| match e {
            ::korgan::application::error::AppError::NotFound => AdminApiError::NotFound {
                code: "RESOURCE_NOT_FOUND",
                detail: format!("user not found: {uuid}"),
            },
            ::korgan::application::error::AppError::Validation(_) => {
                AdminApiError::UnprocessableEntity {
                    code: "VALIDATION_FAILED",
                    detail: e.to_string(),
                }
            }
            other => internal_error("UNLOCK_USER_FAILED", format!("unlock failed: {other}")),
        })?;

    Ok(HttpResponse::Ok().json(UnlockUserResponse {
        id: user.id.to_string(),
        email: user.email.as_str().to_owned(),
        unlocked: true,
    }))
}

pub fn configure_routes(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/korgan")
            .service(web::resource("/status").route(web::get().to(get_status)))
            .service(web::resource("/bootstrap").route(web::post().to(bootstrap_superadmin)))
            .service(web::resource("/audit/verify").route(web::post().to(verify_audit_chain)))
            .service(web::resource("/audit-logs").route(web::get().to(list_audit_logs)))
            .service(web::resource("/users/{id}/unlock").route(web::post().to(unlock_user))),
    );
}
