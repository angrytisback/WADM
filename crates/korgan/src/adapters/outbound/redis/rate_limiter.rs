//! Redis sliding-window rate limiter using Redis sorted sets (ZSET) and atomic Lua script.

use std::time::Duration;

use async_trait::async_trait;
use deadpool_redis::Pool;
use deadpool_redis::redis::{AsyncCommands, Script};

use crate::ports::cache::{RateLimitStatus, RateLimiterPort};
use crate::ports::errors::PortError;

/// Sliding-window rate limiter Lua script using Redis sorted sets.
///
/// Time comes from the Redis server (`TIME`), never from the calling instance: with several
/// application replicas, per-instance clocks that drift would otherwise shift each
/// replica's view of the window and let a client gain extra requests.
///
/// KEYS[1]: rate limit key
/// ARGV[1]: window duration in milliseconds
/// ARGV[2]: maximum allowed requests in window (limit)
/// ARGV[3]: unique member identifier
///
/// Returns an array: { allowed (1 or 0), remaining, reset_epoch_secs, server_now_secs }
const SLIDING_WINDOW_LUA: &str = r#"
if redis.replicate_commands then redis.replicate_commands() end
local key = KEYS[1]
local window = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local member = ARGV[3]

local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local now_secs = tonumber(t[1])

local clear_before = now - window
redis.call('ZREMRANGEBYSCORE', key, '-inf', clear_before)
local current_count = redis.call('ZCARD', key)

if current_count < limit then
    redis.call('ZADD', key, now, member)
    redis.call('PEXPIRE', key, window)
    local remaining = limit - current_count - 1
    local reset_epoch = math.ceil((now + window) / 1000)
    return { 1, remaining, reset_epoch, now_secs }
else
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local reset_epoch
    if #oldest >= 2 then
        reset_epoch = math.ceil((tonumber(oldest[2]) + window) / 1000)
    else
        reset_epoch = math.ceil((now + window) / 1000)
    end
    return { 0, 0, reset_epoch, now_secs }
end
"#;

/// Production Redis sliding-window rate limiter implementing [`RateLimiterPort`].
#[derive(Clone)]
pub struct RedisRateLimiter {
    pool: Pool,
    prefix: String,
    script: Script,
}

impl std::fmt::Debug for RedisRateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisRateLimiter")
            .field("prefix", &self.prefix)
            .finish()
    }
}

impl RedisRateLimiter {
    /// Creates a new [`RedisRateLimiter`].
    #[must_use]
    pub fn new(pool: Pool, prefix: impl Into<String>) -> Self {
        Self {
            pool,
            prefix: prefix.into(),
            script: Script::new(SLIDING_WINDOW_LUA),
        }
    }

    /// Prefixes a raw key with the configured namespace.
    fn namespaced_key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            format!("ratelimit:{key}")
        } else {
            format!("{}:ratelimit:{key}", self.prefix.trim_end_matches(':'))
        }
    }

    /// Acquires a connection from the pool.
    async fn get_conn(&self) -> Result<deadpool_redis::Connection, PortError> {
        self.pool.get().await.map_err(|e| {
            PortError::cache(format!(
                "failed to acquire Redis connection for rate limiter: {e}"
            ))
        })
    }
}

#[async_trait]
impl RateLimiterPort for RedisRateLimiter {
    async fn check_and_increment(
        &self,
        key: &str,
        limit: u32,
        window: Duration,
    ) -> Result<RateLimitStatus, PortError> {
        let mut conn = self.get_conn().await?;
        let namespaced = self.namespaced_key(key);

        let window_ms = u64::try_from(window.as_millis().max(1)).unwrap_or(u64::MAX);
        let member = uuid::Uuid::now_v7().to_string();

        let result: (i64, i64, i64, i64) = self
            .script
            .key(namespaced)
            .arg(window_ms)
            .arg(limit)
            .arg(member)
            .invoke_async(&mut conn)
            .await
            .map_err(|e| {
                PortError::rate_limit(format!("failed to evaluate sliding window script: {e}"))
            })?;
        drop(conn);

        let allowed = result.0 == 1;
        let remaining = u32::try_from(result.1.max(0)).unwrap_or(u32::MAX);
        let reset_epoch_secs = u64::try_from(result.2.max(0)).unwrap_or(0);
        let server_now_secs = u64::try_from(result.3.max(0)).unwrap_or(0);

        let retry_after_secs = if allowed {
            None
        } else {
            Some(reset_epoch_secs.saturating_sub(server_now_secs).max(1))
        };

        Ok(RateLimitStatus {
            allowed,
            limit,
            remaining,
            reset_epoch_secs,
            retry_after_secs,
        })
    }

    async fn reset(&self, key: &str) -> Result<(), PortError> {
        let mut conn = self.get_conn().await?;
        let namespaced = self.namespaced_key(key);

        conn.del::<_, ()>(namespaced).await.map_err(|e| {
            PortError::cache(format!("failed to reset rate limit key in Redis: {e}"))
        })?;

        Ok(())
    }
}
