//! Global in-flight request cap with load shedding.
//!
//! The per-IP rate limiter bounds how fast one client may call; it does not bound how many
//! requests the process works on at the same time. Many slow or expensive requests (Argon2,
//! provider round-trips, database waits) from many sources could otherwise exhaust memory,
//! connection pools or the runtime. Beyond `server.max_concurrent_requests` in-flight
//! requests the service answers immediately with a RFC 9457 `503` + `Retry-After` instead of
//! queueing unboundedly, so it stays responsive and recovers by itself.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::HeaderValue;
use http::header::RETRY_AFTER;
use tokio::sync::Semaphore;

use crate::adapters::inbound::http::error::{ApiError, ErrorKind};

use super::HEALTH_METRICS_EXEMPT_PATHS;

/// Rejects the request with `503` when the in-flight cap is reached.
pub async fn concurrency_limit_middleware(
    State(permits): State<Arc<Semaphore>>,
    request: Request,
    next: Next,
) -> Response {
    if HEALTH_METRICS_EXEMPT_PATHS.contains(&request.uri().path()) {
        return next.run(request).await;
    }

    // The permit is held until the response has been produced.
    let Ok(_permit) = permits.try_acquire_owned() else {
        metrics::counter!("korgan_http_requests_shed_total").increment(1);
        let mut response = ApiError::new(ErrorKind::ServiceUnavailable).into_response();
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        return response;
    };
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::Router;
    use axum::body::Body;
    use axum::middleware::from_fn_with_state;
    use axum::routing::get;
    use http::{Request, StatusCode};
    use tokio::sync::Notify;
    use tower::ServiceExt;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn app(limit: usize, gate: Arc<Notify>) -> Router {
        let slow = {
            let gate = gate.clone();
            move || {
                let gate = gate.clone();
                async move {
                    gate.notified().await;
                    "done"
                }
            }
        };
        Router::new()
            .route("/slow", get(slow))
            .route("/health", get(|| async { "ok" }))
            .layer(from_fn_with_state(
                Arc::new(Semaphore::new(limit)),
                concurrency_limit_middleware,
            ))
    }

    fn get_req(path: &str) -> Result<Request<Body>, http::Error> {
        Request::builder().uri(path).body(Body::empty())
    }

    #[tokio::test]
    async fn sheds_with_503_once_the_in_flight_cap_is_reached_and_recovers() -> TestResult {
        let gate = Arc::new(Notify::new());
        let router = app(1, gate.clone());

        // First request occupies the only permit.
        let first = tokio::spawn(router.clone().oneshot(get_req("/slow")?));
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Second is shed immediately with a Problem Details body and Retry-After.
        let shed = router.clone().oneshot(get_req("/slow")?).await?;
        assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            shed.headers().get(RETRY_AFTER).map(HeaderValue::as_bytes),
            Some(&b"1"[..])
        );

        // Probes are never shed, even at capacity.
        let health = router.clone().oneshot(get_req("/health")?).await?;
        assert_eq!(health.status(), StatusCode::OK);

        // Releasing the first request frees the permit.
        gate.notify_one();
        let first = first.await??;
        assert_eq!(first.status(), StatusCode::OK);
        let gate2 = gate.clone();
        let again = tokio::spawn(router.oneshot(get_req("/slow")?));
        tokio::time::sleep(Duration::from_millis(50)).await;
        gate2.notify_one();
        assert_eq!(again.await??.status(), StatusCode::OK);
        Ok(())
    }
}
