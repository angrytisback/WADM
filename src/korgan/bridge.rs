use actix_web::http::StatusCode;
use actix_web::HttpResponse;
use axum::body::Body;
use bytes::BytesMut;
use tower::ServiceExt;

#[derive(Clone, Debug)]
pub struct KorganBridge {
    router: axum::Router,
    body_limit_bytes: usize,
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
        })
    }

    pub const fn body_limit_bytes(&self) -> usize {
        self.body_limit_bytes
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

pub async fn forward_to_korgan(
    req: actix_web::HttpRequest,
    mut payload: actix_web::web::Payload,
    bridge: actix_web::web::Data<KorganBridge>,
) -> actix_web::HttpResponse {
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

    let axum_res = match bridge.router.clone().oneshot(axum_req).await {
        Ok(res) => res,
        Err(infallible) => match infallible {},
    };

    let (parts, axum_body) = axum_res.into_parts();
    let status =
        StatusCode::from_u16(parts.status.as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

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
