//! HTTP middleware: request correlation, RFC 9457 normalisation, security
//! headers, sliding-window rate limiting and global concurrency load shedding.

pub mod concurrency;
pub mod origin;
pub mod rate_limit;
pub mod request_id;
pub mod security_headers;

pub use concurrency::concurrency_limit_middleware;
pub use rate_limit::rate_limit_middleware;
pub use request_id::request_id_middleware;
pub use security_headers::security_headers_middleware;

/// Health and metrics paths exempt from global rate-limiting and concurrency shedding.
pub(crate) const HEALTH_METRICS_EXEMPT_PATHS: [&str; 4] =
    ["/health", "/health/live", "/health/ready", "/metrics"];
