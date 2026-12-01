//! In-process ephemeral cache and sliding-window rate limiter adapters.
//!
//! Used in single-node / embedded SQLite+Memory deployments where an external
//! Redis/Valkey instance is not configured.

pub mod rate_limiter;
pub mod token_store;

pub use rate_limiter::InMemoryRateLimiter;
pub use token_store::InMemoryTokenStore;
