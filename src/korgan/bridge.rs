use actix_web::http::StatusCode;
use actix_web::HttpResponse;
use axum::body::Body;
use bytes::BytesMut;
use tower::ServiceExt;

#[derive(Clone, Debug)]
pub struct KorganBridge {
    router: axum::Router,
    body_limit_bytes: usize,
    /// `Some` overrides the `WADM_ALLOW_REGISTRATION` environment variable.
    registration_open: Option<bool>,
}

impl KorganBridge {
    pub fn new(
        state: &::korgan::adapters::inbound::http::AppState,
    ) -> Result<Self, ::korgan::adapters::inbound::http::RouterError> {
        let router = ::korgan::adapters::inbound::http::build_router_without_cors(state.clone())?;
        let body_limit_bytes = state.settings().server.request_body_limit_bytes;
        Ok(Self {
            router,
            body_limit_bytes,
            registration_open: None,
        })
    }

    pub const fn body_limit_bytes(&self) -> usize {
        self.body_limit_bytes
    }

    /// Overrides `WADM_ALLOW_REGISTRATION` (used by tests and embedders).
    #[must_use]
    pub const fn with_registration_open(mut self, open: bool) -> Self {
        self.registration_open = Some(open);
        self
    }

    /// Whether anonymous visitors may create accounts through `POST /api/v1/auth/register`.
    /// Closed unless `WADM_ALLOW_REGISTRATION` is truthy: WADM is an admin panel and any
    /// account created through Korgan is mapped to a panel role, so sign-ups are opt-in.
    pub fn registration_open(&self) -> bool {
        self.registration_open
            .unwrap_or_else(|| env_flag_enabled("WADM_ALLOW_REGISTRATION"))
    }
}

pub fn configure_routes(cfg: &mut actix_web::web::ServiceConfig) {
    cfg.route("/api/v1", actix_web::web::route().to(forward_to_korgan))
        .route(
            "/api/v1/{tail:.*}",
            actix_web::web::route().to(forward_to_korgan),
        )
        .route("/health", actix_web::web::route().to(forward_to_korgan))
        .route(
            "/health/live",
            actix_web::web::route().to(forward_to_korgan),
        )
        .route(
            "/health/ready",
            actix_web::web::route().to(forward_to_korgan),
        )
        .route("/metrics", actix_web::web::route().to(forward_to_korgan))
        .route(
            "/.well-known/jwks.json",
            actix_web::web::route().to(forward_to_korgan),
        )
        .route(
            "/openapi.json",
            actix_web::web::route().to(forward_to_korgan),
        )
        .route(
            "/api-docs/openapi.json",
            actix_web::web::route().to(forward_to_korgan),
        )
        .route("/docs", actix_web::web::route().to(forward_to_korgan))
        .route(
            "/docs/{tail:.*}",
            actix_web::web::route().to(forward_to_korgan),
        );
}

/// Prometheus metrics reveal internal counters (auth failures, session counts, ...).
/// They are served to loopback scrapers only, unless the operator opts in to
/// public exposure with `WADM_METRICS_PUBLIC=1`.
fn metrics_access_allowed(peer: Option<std::net::SocketAddr>, public: bool) -> bool {
    public || peer.is_none_or(|a| a.ip().is_loopback())
}

fn is_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| is_truthy(&v))
}

/// Percent-decodes `input`; malformed escapes are kept verbatim.
fn percent_decode_lossy(input: &str) -> String {
    fn hex_val(b: u8) -> Option<u8> {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let (Some(hi), Some(lo)) = (
                bytes.get(i + 1).copied().and_then(hex_val),
                bytes.get(i + 2).copied().and_then(hex_val),
            ) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// True when `path` addresses Korgan's password-registration handler under any
/// spelling that could still resolve to it: repeated or trailing slashes, `.`/`..`
/// segments, percent-encoding and letter case.
fn is_registration_path(path: &str) -> bool {
    let decoded = percent_decode_lossy(path);
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    segments.len() == 4
        && ["api", "v1", "auth", "register"]
            .iter()
            .zip(&segments)
            .all(|(want, got)| want.eq_ignore_ascii_case(got))
}

pub async fn forward_to_korgan(
    req: actix_web::HttpRequest,
    mut payload: actix_web::web::Payload,
    bridge: actix_web::web::Data<KorganBridge>,
) -> actix_web::HttpResponse {
    if req.method() == actix_web::http::Method::GET
        && req.path().trim_end_matches('/') == "/api/v1/auth/registration-status"
    {
        return HttpResponse::Ok()
            .insert_header(("Cache-Control", "no-store"))
            .json(serde_json::json!({ "registration_open": bridge.registration_open() }));
    }
    if req.method() == actix_web::http::Method::POST
        && is_registration_path(req.path())
        && !bridge.registration_open()
    {
        return registration_closed_response(&req);
    }
    if req.path() == "/metrics" {
        let public = std::env::var("WADM_METRICS_PUBLIC")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(false);
        if !metrics_access_allowed(req.peer_addr(), public) {
            return problem_response(
                StatusCode::FORBIDDEN,
                "Forbidden",
                "metrics are only available from localhost",
            );
        }
    }
    let limit = bridge.body_limit_bytes;
    let mut body_buf = BytesMut::new();
    let cap = limit.saturating_add(1);

    while body_buf.len() < cap {
        match futures_util::StreamExt::next(&mut payload).await {
            Some(Ok(chunk)) => {
                let remaining = cap.saturating_sub(body_buf.len());
                if remaining == 0 {
                    break;
                }
                if chunk.len() > remaining {
                    body_buf.extend_from_slice(&chunk[..remaining]);
                    break;
                }
                body_buf.extend_from_slice(&chunk);
            }
            Some(Err(_)) => {
                return problem_response(
                    StatusCode::BAD_REQUEST,
                    "Bad Request",
                    "failed to read request body",
                );
            }
            None => break,
        }
    }

    let method = match http::Method::from_bytes(req.method().as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "Bad Request",
                "invalid request method",
            );
        }
    };

    let uri_str = match req.uri().path_and_query() {
        Some(pq) => pq.as_str().to_string(),
        None => req.path().to_string(),
    };
    let uri = match http::Uri::try_from(uri_str) {
        Ok(u) => u,
        Err(_) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "Bad Request",
                "invalid request URI",
            );
        }
    };

    let mut axum_req = match http::Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::from(body_buf.freeze()))
    {
        Ok(r) => r,
        Err(_) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "Bad Request",
                "failed to build request",
            );
        }
    };

    for (name, value) in req.headers().iter() {
        let lname = name.as_str().to_ascii_lowercase();
        if lname == "transfer-encoding" || lname == "connection" {
            continue;
        }
        if let Ok(http_name) = http::header::HeaderName::from_bytes(name.as_str().as_bytes()) {
            if let Ok(http_val) = http::header::HeaderValue::from_bytes(value.as_bytes()) {
                axum_req.headers_mut().append(http_name, http_val);
            }
        }
    }

    let peer = req
        .peer_addr()
        .unwrap_or_else(|| std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
    axum_req
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));

    let req_path = req.path().to_string();
    let is_mutating = matches!(req.method().as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    let is_user_or_iam_mutation = is_mutating
        && (req_path.starts_with("/api/v1/admin/")
            || req_path.starts_with("/api/v1/users/")
            || req_path == "/api/v1/auth/register");

    let axum_res = match bridge.router.clone().oneshot(axum_req).await {
        Ok(res) => res,
        Err(infallible) => match infallible {},
    };

    let (parts, axum_body) = axum_res.into_parts();
    let status =
        StatusCode::from_u16(parts.status.as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    if is_user_or_iam_mutation && status.is_success() {
        crate::bump_auth_cache_epoch();
    }

    let mut builder = HttpResponse::build(status);
    for (name, value) in parts.headers.iter() {
        let lname = name.as_str().to_ascii_lowercase();
        if lname == "transfer-encoding"
            || lname == "connection"
            || lname.starts_with("access-control-")
            || ((status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED)
                && lname == "content-length")
        {
            continue;
        }
        if let Ok(actix_name) =
            actix_web::http::header::HeaderName::from_bytes(name.as_str().as_bytes())
        {
            if let Ok(actix_val) =
                actix_web::http::header::HeaderValue::from_bytes(value.as_bytes())
            {
                builder.append_header((actix_name, actix_val));
            }
        }
    }

    match axum::body::to_bytes(axum_body, 32 * 1024 * 1024).await {
        Ok(bytes) => {
            if bytes.is_empty() {
                builder.finish()
            } else {
                builder.body(bytes)
            }
        }
        Err(_) => problem_response(
            StatusCode::BAD_GATEWAY,
            "Bad Gateway",
            "failed to read upstream response body",
        ),
    }
}

/// RFC 9457 body matching what Korgan itself returns (`code`, `instance`, `timestamp`),
/// so clients parse a closed registration like any other authorization failure.
fn registration_closed_response(req: &actix_web::HttpRequest) -> actix_web::HttpResponse {
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| uuid::Uuid::parse_str(v.trim()).ok())
        .unwrap_or_else(uuid::Uuid::new_v4);
    let body = serde_json::json!({
        "type": "about:blank",
        "title": "Forbidden",
        "status": StatusCode::FORBIDDEN.as_u16(),
        "detail": "Self-registration is disabled on this server. Ask an administrator to create your account.",
        "instance": format!("urn:uuid:{request_id}"),
        "code": "AUTH_FORBIDDEN",
        "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    });
    HttpResponse::build(StatusCode::FORBIDDEN)
        .content_type("application/problem+json")
        .insert_header(("Cache-Control", "no-store"))
        .json(body)
}

fn problem_response(
    status: actix_web::http::StatusCode,
    title: &str,
    detail: &str,
) -> actix_web::HttpResponse {
    let body = serde_json::json!({
        "type": "about:blank",
        "title": title,
        "status": status.as_u16(),
        "detail": detail,
    });
    HttpResponse::build(status)
        .content_type("application/problem+json")
        .insert_header(("Cache-Control", "no-store"))
        .json(body)
}

#[cfg(test)]
mod metrics_guard_tests {
    use super::metrics_access_allowed;
    use std::net::SocketAddr;

    #[test]
    fn metrics_are_loopback_only_by_default() {
        let lo: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let v6: SocketAddr = "[::1]:5000".parse().unwrap();
        let remote: SocketAddr = "203.0.113.7:5000".parse().unwrap();
        assert!(metrics_access_allowed(Some(lo), false));
        assert!(metrics_access_allowed(Some(v6), false));
        assert!(!metrics_access_allowed(Some(remote), false));
        assert!(metrics_access_allowed(Some(remote), true));
    }
}

#[cfg(test)]
mod registration_gate_tests {
    use super::{env_flag_enabled, is_registration_path, is_truthy, percent_decode_lossy};

    #[test]
    fn truthy_values_are_recognised_and_everything_else_is_closed() {
        for v in ["1", "true", "TRUE", " yes ", "On"] {
            assert!(is_truthy(v), "{v:?}");
        }
        for v in ["", "0", "false", "no", "off", "enabled", "2"] {
            assert!(!is_truthy(v), "{v:?}");
        }
    }

    #[test]
    fn env_flag_is_closed_when_unset_and_follows_the_variable() {
        // Unique names: tests run in parallel and share the process environment.
        let name = "WADM_TEST_FLAG_REGISTRATION_GATE";
        assert!(!env_flag_enabled(name));
        std::env::set_var(name, "1");
        assert!(env_flag_enabled(name));
        std::env::set_var(name, "0");
        assert!(!env_flag_enabled(name));
        std::env::remove_var(name);
        assert!(!env_flag_enabled(name));
    }

    #[test]
    fn registration_path_matches_every_equivalent_spelling() {
        for p in [
            "/api/v1/auth/register",
            "/api/v1/auth/register/",
            "/api/v1//auth/register",
            "/api/v1/auth/./register",
            "/api/v1/auth/x/../register",
            "/api/v1/auth/%72egister",
            "/api/v1/auth/%52EGISTER",
            "/API/V1/AUTH/REGISTER",
            "/api%2Fv1/auth/register",
        ] {
            assert!(is_registration_path(p), "{p}");
        }
    }

    #[test]
    fn other_paths_are_not_treated_as_registration() {
        for p in [
            "/api/v1/auth/login",
            "/api/v1/auth/register-extra",
            "/api/v1/auth/register/confirm",
            "/api/v1/users/register",
            "/api/v1/auth",
            "/",
        ] {
            assert!(!is_registration_path(p), "{p}");
        }
    }

    #[test]
    fn percent_decoding_keeps_malformed_escapes_and_never_panics() {
        assert_eq!(percent_decode_lossy("a%2Fb"), "a/b");
        assert_eq!(percent_decode_lossy("100%"), "100%");
        assert_eq!(percent_decode_lossy("%zz%4"), "%zz%4");
        assert_eq!(percent_decode_lossy("é%41"), "éA");
    }
}
