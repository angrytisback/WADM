//! Router assembly and the global middleware stack.

use std::any::Any;
use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::{from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, SET_COOKIE};
use http::{HeaderName, HeaderValue, Method, StatusCode};
use thiserror::Error;
use tokio::sync::Semaphore;
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::sensitive_headers::SetSensitiveHeadersLayer;
use tower_http::timeout::TimeoutLayer;

use super::error::{ApiError, ErrorKind, problem_details_middleware};
use super::handlers::{
    admin, auth, fallback, health, jwks, metrics, mfa, oauth, passkeys, password, sessions, users,
};
use super::middleware::concurrency::concurrency_limit_middleware;
use super::middleware::origin::origin_check_middleware;
use super::middleware::rate_limit::{
    EndpointLimit, endpoint_rate_limit_middleware, rate_limit_middleware,
};
use super::middleware::request_id::{X_REQUEST_ID, request_id_middleware};
use super::middleware::security_headers::security_headers_middleware;
use super::openapi;
use super::state::AppState;
use crate::config::Settings;

/// How long browsers may cache a CORS preflight result.
const CORS_MAX_AGE_SECS: u64 = 600;

/// Errors raised while assembling the router.
#[derive(Debug, Error)]
pub enum RouterError {
    /// A configured CORS origin is not a valid header value.
    #[error("server.cors_allowed_origins contains an invalid origin")]
    InvalidCorsOrigin,
    /// Failed to initialize application state from configuration.
    #[error("state initialization error: {0}")]
    StateInitialization(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Builds the fully-layered application router.
///
/// Layers, outermost first:
///
/// 1. sensitive-header redaction (`Authorization`, `Cookie`, `Set-Cookie`)
/// 2. request id / tracing span
/// 3. security headers
/// 4. CORS
/// 5. `Origin` check on state-changing requests (CSRF)
/// 6. sliding-window rate limiting
/// 7. panic catcher (panics become RFC 9457 `500`s)
/// 8. RFC 9457 normaliser for framework-generated errors
/// 9. request timeout and body-size limit
///
/// # Errors
///
/// Returns [`RouterError`] when the CORS configuration cannot be applied.
pub fn build_router(state: AppState) -> Result<Router, RouterError> {
    build_router_inner(state, true)
}

/// Builds the application router without a [`CorsLayer`].
///
/// This variant omits the `CorsLayer` so that an outer gateway or CORS
/// middleware (e.g., WADM `actix_cors`) acts as the canonical CORS emitter.
/// All other security middleware — sensitive-header redaction, request id,
/// security headers, `Origin` CSRF check, rate limiting, panic catching,
/// RFC 9457 normalisation, and timeout/body-size limits — remain intact.
///
/// # Errors
///
/// Returns [`RouterError`] when the underlying state or layer construction fails.
pub fn build_router_without_cors(state: AppState) -> Result<Router, RouterError> {
    build_router_inner(state, false)
}

fn build_router_inner(state: AppState, with_cors: bool) -> Result<Router, RouterError> {
    let settings = state.settings.clone();

    let outer_stack = ServiceBuilder::new()
        .layer(SetSensitiveHeadersLayer::new([
            AUTHORIZATION,
            COOKIE,
            SET_COOKIE,
        ]))
        .layer(from_fn(request_id_middleware))
        .layer(from_fn(security_headers_middleware))
        .layer(from_fn_with_state(
            Arc::new(Semaphore::new(settings.server.max_concurrent_requests)),
            concurrency_limit_middleware,
        ));

    let inner_stack = ServiceBuilder::new()
        .layer(from_fn_with_state(state.clone(), origin_check_middleware))
        .layer(from_fn_with_state(state.clone(), rate_limit_middleware))
        .layer(CatchPanicLayer::custom(panic_response))
        .layer(from_fn(problem_details_middleware))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            settings.server.request_timeout(),
        ))
        .layer(RequestBodyLimitLayer::new(
            settings.server.request_body_limit_bytes,
        ))
        .layer(DefaultBodyLimit::max(
            settings.server.request_body_limit_bytes,
        ));

    let api_v1 = Router::new()
        // Authentication
        .route(
            "/auth/register",
            post(auth::register).route_layer(from_fn_with_state(
                (state.clone(), EndpointLimit::Register),
                endpoint_rate_limit_middleware,
            )),
        )
        .route("/auth/login", post(auth::login))
        .route(
            "/auth/mfa/verify",
            post(auth::verify_mfa).route_layer(from_fn_with_state(
                (state.clone(), EndpointLimit::MfaVerify),
                endpoint_rate_limit_middleware,
            )),
        )
        .route("/auth/refresh", post(auth::refresh))
        .route("/auth/verify-email", post(auth::verify_email))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/ws-ticket", post(auth::issue_ws_ticket))
        .route("/auth/ws-ticket/verify", post(auth::verify_ws_ticket))
        // OAuth2 Social Login
        .route("/auth/oauth/{provider}/url", get(oauth::generate_url))
        .route(
            "/auth/oauth/{provider}/callback",
            get(oauth::callback).post(oauth::callback_post),
        )
        // WebAuthn / Passkeys
        .route(
            "/auth/passkeys/register/start",
            post(passkeys::register_start),
        )
        .route(
            "/auth/passkeys/register/finish",
            post(passkeys::register_finish),
        )
        .route("/auth/passkeys/login/start", post(passkeys::login_start))
        .route("/auth/passkeys/login/finish", post(passkeys::login_finish))
        // Password Management
        .route(
            "/password/forgot",
            post(password::forgot).route_layer(from_fn_with_state(
                (state.clone(), EndpointLimit::ForgotPassword),
                endpoint_rate_limit_middleware,
            )),
        )
        .route(
            "/password/reset",
            post(password::reset).route_layer(from_fn_with_state(
                (state.clone(), EndpointLimit::PasswordReset),
                endpoint_rate_limit_middleware,
            )),
        )
        .route(
            "/password/change",
            post(password::change).route_layer(from_fn_with_state(
                (state.clone(), EndpointLimit::PasswordChange),
                endpoint_rate_limit_middleware,
            )),
        )
        // Multi-Factor Authentication
        .route("/mfa/setup", post(mfa::setup))
        // Both accept a TOTP code, so they share the MFA brute-force budget.
        .route(
            "/mfa/enable",
            post(mfa::enable).route_layer(from_fn_with_state(
                (state.clone(), EndpointLimit::MfaVerify),
                endpoint_rate_limit_middleware,
            )),
        )
        .route(
            "/mfa/disable",
            post(mfa::disable).route_layer(from_fn_with_state(
                (state.clone(), EndpointLimit::MfaVerify),
                endpoint_rate_limit_middleware,
            )),
        )
        // Sessions
        .route(
            "/sessions",
            get(sessions::list).delete(sessions::revoke_all),
        )
        .route("/sessions/{id}", delete(sessions::revoke))
        // User Profile, Lifecycle (KVKK/GDPR) & Devices
        .route(
            "/users/me",
            get(users::me)
                .patch(users::update)
                .delete(users::schedule_deletion),
        )
        .route("/users/me/deletion/cancel", post(users::cancel_deletion))
        .route("/users/me/export", get(users::export_data))
        .route("/users/me/passkeys", get(passkeys::list))
        .route("/users/me/passkeys/{id}", delete(passkeys::delete))
        // Admin Backoffice
        .route("/admin/users", get(admin::list_users))
        .route("/admin/users/{id}/ban", post(admin::ban_user))
        .route("/admin/users/{id}/unban", post(admin::unban_user));

    let mut public = Router::new()
        .route("/health", get(health::live))
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready));
    // With a dedicated metrics listener configured, /metrics must not be
    // reachable through the public listener.
    if settings.server.metrics_addr.is_none() {
        public = public.route("/metrics", get(metrics::metrics));
    }

    let mut public = public
        .route("/.well-known/jwks.json", get(jwks::jwks))
        .nest("/api/v1", api_v1)
        .fallback(fallback::not_found);
    if settings.server.should_expose_docs() {
        public = public.merge(openapi::routes());
    }

    let router = public.layer(inner_stack);
    let router = if with_cors {
        router.layer(cors_layer(&settings)?)
    } else {
        router
    };
    Ok(router.layer(outer_stack).with_state(state))
}

/// Builds the CORS layer from the configured exact origins.
fn cors_layer(settings: &Settings) -> Result<CorsLayer, RouterError> {
    let origins = settings
        .server
        .cors_allowed_origins
        .iter()
        .map(|origin| HeaderValue::from_str(origin.trim_end_matches('/')))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RouterError::InvalidCorsOrigin)?;

    Ok(CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            AUTHORIZATION,
            ACCEPT,
            CONTENT_TYPE,
            X_REQUEST_ID.clone(),
            HeaderName::from_static("x-client-type"),
            HeaderName::from_static("x-csrf-token"),
            HeaderName::from_static("x-device-name"),
        ])
        .expose_headers([
            X_REQUEST_ID.clone(),
            HeaderName::from_static("ratelimit-limit"),
            HeaderName::from_static("ratelimit-remaining"),
            HeaderName::from_static("ratelimit-reset"),
            http::header::RETRY_AFTER,
        ])
        .allow_credentials(true)
        .max_age(std::time::Duration::from_secs(CORS_MAX_AGE_SECS)))
}

/// Converts a caught panic into a sanitised RFC 9457 `500` response.
///
/// The panic payload is logged for operators but never returned to clients.
fn panic_response(payload: Box<dyn Any + Send + 'static>) -> Response {
    let message = match payload.downcast::<String>() {
        Ok(s) => *s,
        Err(payload) => payload.downcast_ref::<&str>().map_or_else(
            || "non-string panic payload".to_owned(),
            |s| (*s).to_owned(),
        ),
    };
    tracing::error!(panic = %message, "request handler panicked");
    ApiError::new(ErrorKind::Internal).into_response()
}
