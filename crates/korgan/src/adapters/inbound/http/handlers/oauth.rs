//! `OAuth2` external authentication HTTP handlers.
//!
//! * `GET /api/v1/auth/oauth/:provider/url` - generate authorization URL with CSRF state
//! * `GET /api/v1/auth/oauth/:provider/callback` - process OAuth provider redirect callback
//! * `POST /api/v1/auth/oauth/:provider/callback` - process Apple `form_post` callback

use axum::Json;
use axum::extract::{Form, Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use cookie::time::Duration as CookieDuration;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::auth::{LoginResponse, deliver_auth_tokens};
use crate::adapters::inbound::http::error::{ApiError, ProblemDetails};
use crate::adapters::inbound::http::extractors::ClientMetadata;
use crate::adapters::inbound::http::state::AppState;
use crate::application::dto::OAuthCallbackCommand;
use crate::domain::entities::OAuthProvider;

/// Authorization URL response payload.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OAuthUrlResponse {
    /// External provider authorization URL with parameters and CSRF state token.
    #[schema(example = "https://accounts.google.com/o/oauth2/v2/auth?...")]
    pub url: String,
    /// Anti-CSRF state token.
    #[schema(example = "dGhpcyBpcyBhIHJhbmRvbSBzdGF0ZQ...")]
    pub state: String,
}

/// Query parameters passed back by external `OAuth2` identity providers.
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
pub struct OAuthCallbackQuery {
    /// Authorization code issued by provider.
    #[schema(example = "4/0AX4XfWh...")]
    pub code: String,
    /// Anti-CSRF state parameter returned by provider.
    #[schema(example = "dGhpcyBpcyBhIHJhbmRvbSBzdGF0ZQ...")]
    pub state: String,
}

/// Generates an external `OAuth2` authorization URL.
///
/// # Errors
///
/// Returns [`ApiError`] if the provider name is unsupported or CSRF state
/// generation/caching fails.
#[utoipa::path(
    get,
    path = "/api/v1/auth/oauth/{provider}/url",
    tag = "Auth",
    operation_id = "auth_oauth_url",
    params(
        ("provider" = String, Path, description = "OAuth provider ('google', 'github', or 'apple')", example = "google")
    ),
    responses(
        (status = 200, description = "Authorization URL and state generated", body = OAuthUrlResponse),
        (status = 422, description = "Unsupported provider", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn generate_url(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(provider_str): Path<String>,
) -> Result<(CookieJar, Json<OAuthUrlResponse>), ApiError> {
    let provider = OAuthProvider::parse(&provider_str)?;
    let res = state.generate_oauth_url_use_case.execute(provider).await?;

    // Apple Sign-In posts cross-site (`response_mode=form_post` from appleid.apple.com),
    // which requires `SameSite=None; Secure` so browsers attach the anti-CSRF cookie.
    let same_site = match provider {
        OAuthProvider::Apple => SameSite::None,
        OAuthProvider::Google | OAuthProvider::GitHub => SameSite::Lax,
    };

    let host_state_cookie = Cookie::build(("__Host-oauth_state", res.state.clone()))
        .path("/")
        .http_only(true)
        .secure(true)
        .same_site(same_site)
        .max_age(CookieDuration::seconds(300))
        .build();

    let updated_jar = jar.add(host_state_cookie);

    Ok((
        updated_jar,
        Json(OAuthUrlResponse {
            url: res.url,
            state: res.state,
        }),
    ))
}

/// Processes an external `OAuth2` identity provider redirect callback (`GET`).
#[utoipa::path(
    get,
    path = "/api/v1/auth/oauth/{provider}/callback",
    tag = "Auth",
    operation_id = "auth_oauth_callback",
    params(
        ("provider" = String, Path, description = "OAuth provider ('google', 'github', or 'apple')", example = "google"),
        OAuthCallbackQuery
    ),
    responses(
        (status = 200, description = "Authentication successful (tokens issued), or an MFA challenge when the account has MFA enabled", body = LoginResponse),
        (status = 401, description = "Invalid credentials or code exchange failed", body = ProblemDetails),
        (status = 403, description = "Invalid or expired anti-CSRF state parameter", body = ProblemDetails),
        (status = 422, description = "Validation failed", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn callback(
    State(state): State<AppState>,
    metadata: ClientMetadata,
    jar: CookieJar,
    Path(provider_str): Path<String>,
    Query(query): Query<OAuthCallbackQuery>,
) -> (CookieJar, Response) {
    handle_oauth_callback(state, metadata, jar, provider_str, query.code, query.state).await
}

/// Processes an external `OAuth2` identity provider `form_post` callback (`POST`, used by Apple Sign-In).
#[utoipa::path(
    post,
    path = "/api/v1/auth/oauth/{provider}/callback",
    tag = "Auth",
    operation_id = "auth_oauth_callback_post",
    params(
        ("provider" = String, Path, description = "OAuth provider ('apple', 'google', or 'github')", example = "apple")
    ),
    responses(
        (status = 200, description = "Authentication successful (tokens issued), or an MFA challenge when the account has MFA enabled", body = LoginResponse),
        (status = 401, description = "Invalid credentials or code exchange failed", body = ProblemDetails),
        (status = 403, description = "Invalid or expired anti-CSRF state parameter", body = ProblemDetails),
        (status = 422, description = "Validation failed", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn callback_post(
    State(state): State<AppState>,
    metadata: ClientMetadata,
    jar: CookieJar,
    Path(provider_str): Path<String>,
    Form(form): Form<OAuthCallbackQuery>,
) -> (CookieJar, Response) {
    handle_oauth_callback(state, metadata, jar, provider_str, form.code, form.state).await
}

async fn handle_oauth_callback(
    state: AppState,
    metadata: ClientMetadata,
    jar: CookieJar,
    provider_str: String,
    code: String,
    oauth_state: String,
) -> (CookieJar, Response) {
    // Only accept the RFC 6265bis `__Host-oauth_state` cookie; never fall back
    // to unprefixed `oauth_state` (defeats sibling-subdomain cookie tossing).
    let cookie_state = jar.get("__Host-oauth_state").map(|c| c.value().to_owned());

    let clear_same_site = if provider_str.eq_ignore_ascii_case("apple") {
        SameSite::None
    } else {
        SameSite::Lax
    };

    // Ensure anti-CSRF cookie is cleared with Max-Age=0 across all response branches
    let clear_host_cookie = Cookie::build(("__Host-oauth_state", ""))
        .path("/")
        .http_only(true)
        .secure(true)
        .same_site(clear_same_site)
        .max_age(CookieDuration::seconds(0))
        .build();
    let cleared_jar = jar.add(clear_host_cookie);

    let execute_result: Result<crate::application::dto::LoginOutcome, ApiError> = async {
        let provider = OAuthProvider::parse(&provider_str)?;
        let cmd = OAuthCallbackCommand {
            provider,
            code,
            state: oauth_state,
            cookie_state,
            ip_address: metadata.ip,
            user_agent: metadata.user_agent,
            device_name: metadata.device_name,
            request_id: metadata.request_id,
        };
        state
            .oauth_callback_use_case
            .execute(cmd)
            .await
            .map_err(ApiError::from)
    }
    .await;

    match execute_result {
        Ok(crate::application::dto::LoginOutcome::Authenticated(tokens)) => {
            let (final_jar, response) =
                deliver_auth_tokens(cleared_jar, tokens, metadata.client_type, &state);
            (
                final_jar,
                Json(LoginResponse::Authenticated(response)).into_response(),
            )
        }
        // MFA-protected account: no tokens and no cookies yet, only the single-use
        // ticket to present to `POST /auth/mfa/verify`.
        Ok(crate::application::dto::LoginOutcome::MfaRequired(challenge)) => (
            cleared_jar,
            Json(LoginResponse::MfaRequired(challenge.into())).into_response(),
        ),
        Err(err) => (cleared_jar, err.into_response()),
    }
}
