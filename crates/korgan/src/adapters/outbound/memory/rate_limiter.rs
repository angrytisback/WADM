//! In-memory sliding-window [`RateLimiterPort`] using monotonic `Instant`
//! timestamps and bounded bucket memory.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use crate::ports::cache::{RateLimitStatus, RateLimiterPort};
use crate::ports::errors::PortError;

const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const DEFAULT_SWEEP_THRESHOLD: usize = 4_096;
const DEFAULT_MAX_BUCKETS: usize = 100_000;
const MAX_EXPIRY_FALLBACK: Duration = Duration::from_secs(10 * 365 * 24 * 3_600);

struct Bucket {
    timestamps: VecDeque<Instant>,
    expires_at: Instant,
}

struct RateLimiterState {
    buckets: HashMap<String, Bucket>,
    last_sweep: Instant,
}

/// Concurrency-safe in-process sliding-window [`RateLimiterPort`].
#[derive(Clone)]
pub struct InMemoryRateLimiter {
    state: Arc<Mutex<RateLimiterState>>,
    sweep_interval: Duration,
    sweep_threshold: usize,
    max_buckets: usize,
}

impl std::fmt::Debug for InMemoryRateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.state.lock().map(|s| s.buckets.len()).unwrap_or(0);
        f.debug_struct("InMemoryRateLimiter")
            .field("bucket_count", &count)
            .field("max_buckets", &self.max_buckets)
            .finish()
    }
}

impl Default for InMemoryRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryRateLimiter {
    /// Creates a new [`InMemoryRateLimiter`] with default sweep and bucket limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_SWEEP_INTERVAL,
            DEFAULT_SWEEP_THRESHOLD,
            DEFAULT_MAX_BUCKETS,
        )
    }

    /// Creates a new [`InMemoryRateLimiter`] with explicit sweep and bucket capacity bounds.
    #[must_use]
    pub fn with_limits(
        sweep_interval: Duration,
        sweep_threshold: usize,
        max_buckets: usize,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(RateLimiterState {
                buckets: HashMap::new(),
                last_sweep: Instant::now(),
            })),
            sweep_interval,
            sweep_threshold: sweep_threshold.max(1),
            max_buckets: max_buckets.max(1),
        }
    }

    /// Explicitly purges expired buckets and returns the number removed.
    ///
    /// # Errors
    ///
    /// Returns [`PortError::RateLimit`] if the internal lock is poisoned.
    pub fn purge_expired(&self) -> Result<usize, PortError> {
        let now = Instant::now();
        let mut guard = self.lock_state()?;
        Ok(Self::sweep_locked(&mut guard, now))
    }

    /// Returns the number of currently tracked rate-limit buckets.
    ///
    /// # Errors
    ///
    /// Returns [`PortError::RateLimit`] if the internal lock is poisoned.
    pub fn bucket_count(&self) -> Result<usize, PortError> {
        let guard = self.lock_state()?;
        Ok(guard.buckets.len())
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, RateLimiterState>, PortError> {
        self.state
            .lock()
            .map_err(|_| PortError::rate_limit("in-memory rate limiter lock poisoned"))
    }

    fn saturating_add_instant(now: Instant, dur: Duration) -> Instant {
        now.checked_add(dur)
            .unwrap_or_else(|| now + MAX_EXPIRY_FALLBACK)
    }

    fn sweep_locked(state: &mut RateLimiterState, now: Instant) -> usize {
        let before = state.buckets.len();
        state
            .buckets
            .retain(|_, b| b.expires_at > now && !b.timestamps.is_empty());
        state.last_sweep = now;
        let len = state.buckets.len();
        let cap = state.buckets.capacity();
        if cap > DEFAULT_SWEEP_THRESHOLD && len.saturating_mul(4) < cap {
            state.buckets.shrink_to_fit();
        }
        before.saturating_sub(len)
    }

    fn maybe_sweep_locked(&self, state: &mut RateLimiterState, now: Instant) {
        if state.buckets.len() >= self.sweep_threshold
            || now.saturating_duration_since(state.last_sweep) >= self.sweep_interval
        {
            let _ = Self::sweep_locked(state, now);
        }
    }
}

#[async_trait]
impl RateLimiterPort for InMemoryRateLimiter {
    async fn check_and_increment(
        &self,
        key: &str,
        limit: u32,
        window: Duration,
    ) -> Result<RateLimitStatus, PortError> {
        let now_mono = Instant::now();
        let now_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let effective_window = if window < Duration::from_millis(1) {
            Duration::from_millis(1)
        } else {
            window
        };
        let window_ms = effective_window.as_millis();

        if limit == 0 {
            let reset_epoch_secs =
                u64::try_from(now_unix_ms.saturating_add(window_ms).div_ceil(1_000))
                    .unwrap_or(u64::MAX);
            let retry_after_secs = u64::try_from(window_ms.div_ceil(1_000))
                .unwrap_or(u64::MAX)
                .max(1);
            return Ok(RateLimitStatus {
                allowed: false,
                limit: 0,
                remaining: 0,
                reset_epoch_secs,
                retry_after_secs: Some(retry_after_secs),
            });
        }

        let mut guard = self.lock_state()?;
        self.maybe_sweep_locked(&mut guard, now_mono);

        if !guard.buckets.contains_key(key) && guard.buckets.len() >= self.max_buckets {
            let _ = Self::sweep_locked(&mut guard, now_mono);
            while guard.buckets.len() >= self.max_buckets {
                let oldest_key = guard
                    .buckets
                    .iter()
                    .min_by_key(|(_, b)| b.expires_at)
                    .map(|(k, _)| k.clone());
                match oldest_key {
                    Some(evict_key) => {
                        guard.buckets.remove(&evict_key);
                    }
                    None => break,
                }
            }
        }

        let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
        let bucket = guard
            .buckets
            .entry(key.to_owned())
            .or_insert_with(|| Bucket {
                timestamps: VecDeque::new(),
                expires_at: Self::saturating_add_instant(now_mono, effective_window),
            });

        while let Some(&front) = bucket.timestamps.front() {
            if now_mono.saturating_duration_since(front) >= effective_window {
                bucket.timestamps.pop_front();
            } else {
                break;
            }
        }

        if bucket.timestamps.len() < limit_usize {
            bucket.timestamps.push_back(now_mono);
            bucket.expires_at = Self::saturating_add_instant(now_mono, effective_window);

            let used = u32::try_from(bucket.timestamps.len()).unwrap_or(u32::MAX);
            let remaining = limit.saturating_sub(used);
            let reset_epoch_secs =
                u64::try_from(now_unix_ms.saturating_add(window_ms).div_ceil(1_000))
                    .unwrap_or(u64::MAX);

            Ok(RateLimitStatus {
                allowed: true,
                limit,
                remaining,
                reset_epoch_secs,
                retry_after_secs: None,
            })
        } else {
            let wait = bucket
                .timestamps
                .front()
                .map_or(effective_window, |oldest| {
                    let expiry = Self::saturating_add_instant(*oldest, effective_window);
                    expiry.saturating_duration_since(now_mono)
                });
            let wait_ms = wait.as_millis();
            let reset_epoch_secs =
                u64::try_from(now_unix_ms.saturating_add(wait_ms).div_ceil(1_000))
                    .unwrap_or(u64::MAX);
            let retry_after_secs = u64::try_from(wait_ms.div_ceil(1_000))
                .unwrap_or(u64::MAX)
                .max(1);

            Ok(RateLimitStatus {
                allowed: false,
                limit,
                remaining: 0,
                reset_epoch_secs,
                retry_after_secs: Some(retry_after_secs),
            })
        }
    }

    async fn reset(&self, key: &str) -> Result<(), PortError> {
        let mut guard = self.lock_state()?;
        guard.buckets.remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn burst_concurrency_admits_exactly_limit() -> TestResult {
        let limiter = Arc::new(InMemoryRateLimiter::new());
        let mut handles = Vec::with_capacity(40);
        for _ in 0..40 {
            let l = Arc::clone(&limiter);
            handles.push(tokio::spawn(async move {
                l.check_and_increment("burst:ip", 10, Duration::from_secs(30))
                    .await
            }));
        }

        let mut allowed = 0u32;
        let mut denied = 0u32;
        for handle in handles {
            let status = handle.await??;
            if status.allowed {
                allowed += 1;
                assert!(status.retry_after_secs.is_none());
            } else {
                denied += 1;
                assert_eq!(status.remaining, 0);
                assert!(status.retry_after_secs.is_some());
            }
        }
        assert_eq!(allowed, 10);
        assert_eq!(denied, 30);
        Ok(())
    }

    #[tokio::test]
    async fn sliding_window_recovers_and_denied_requests_do_not_extend_window() -> TestResult {
        let limiter = InMemoryRateLimiter::new();
        let window = Duration::from_millis(60);

        let s1 = limiter.check_and_increment("k1", 2, window).await?;
        assert!(s1.allowed);
        assert_eq!(s1.remaining, 1);

        let s2 = limiter.check_and_increment("k1", 2, window).await?;
        assert!(s2.allowed);
        assert_eq!(s2.remaining, 0);

        // Denied requests must NOT push timestamps or extend the window.
        let denied = limiter.check_and_increment("k1", 2, window).await?;
        assert!(!denied.allowed);
        assert_eq!(denied.remaining, 0);
        assert!(denied.retry_after_secs.is_some());

        tokio::time::sleep(Duration::from_millis(75)).await;
        let recovered = limiter.check_and_increment("k1", 2, window).await?;
        assert!(recovered.allowed);
        assert_eq!(recovered.remaining, 1);
        Ok(())
    }

    #[tokio::test]
    async fn zero_limit_always_denies_without_allocating_bucket() -> TestResult {
        let limiter = InMemoryRateLimiter::new();
        let status = limiter
            .check_and_increment("zero:key", 0, Duration::from_secs(10))
            .await?;
        assert!(!status.allowed);
        assert_eq!(status.limit, 0);
        assert_eq!(status.remaining, 0);
        assert!(status.retry_after_secs.is_some());
        assert_eq!(limiter.bucket_count()?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn reset_clears_bucket_and_max_buckets_evicts_oldest() -> TestResult {
        let limiter = InMemoryRateLimiter::with_limits(Duration::from_secs(60), 100, 3);
        assert!(
            limiter
                .check_and_increment("ip:1", 5, Duration::from_secs(60))
                .await?
                .allowed
        );
        assert!(
            limiter
                .check_and_increment("ip:2", 5, Duration::from_secs(60))
                .await?
                .allowed
        );
        assert!(
            limiter
                .check_and_increment("ip:3", 5, Duration::from_secs(60))
                .await?
                .allowed
        );
        assert_eq!(limiter.bucket_count()?, 3);

        // Inserting 4th key must evict one bucket to stay <= max_buckets (3).
        assert!(
            limiter
                .check_and_increment("ip:4", 5, Duration::from_secs(60))
                .await?
                .allowed
        );
        assert!(limiter.bucket_count()? <= 3);

        limiter.reset("ip:4").await?;
        let after_reset = limiter
            .check_and_increment("ip:4", 5, Duration::from_secs(60))
            .await?;
        assert!(after_reset.allowed);
        assert_eq!(after_reset.remaining, 4);
        Ok(())
    }
}
