//! Future cancellation safety utilities for asynchronous side-effects.

use std::future::Future;
use std::time::Duration;

use crate::application::error::AppError;

use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;

/// Maximum number of attempts for a shielded side-effect.
const SHIELDED_MAX_ATTEMPTS: u32 = 3;

/// Delay before the first retry; doubled after every failed attempt.
const SHIELDED_INITIAL_BACKOFF: Duration = Duration::from_millis(25);

/// Whether retrying could help: dependency outages and unexpected failures
/// are retried, deterministic outcomes (conflict, forbidden, ...) are not.
const fn is_transient(error: &AppError) -> bool {
    matches!(
        error,
        AppError::Internal { .. } | AppError::ServiceUnavailable
    )
}

// Process-wide on purpose: a process has exactly one shutdown drain, and the
// counter must see tasks spawned from every use case.
static ACTIVE_SHIELDED_TASKS: AtomicUsize = AtomicUsize::new(0);
static SHIELDED_DRAIN_NOTIFY: Notify = Notify::const_new();

/// Guard that tracks active shielded tasks and notifies waiters upon completion.
struct ShieldedGuard;

impl ShieldedGuard {
    fn new() -> Self {
        ACTIVE_SHIELDED_TASKS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for ShieldedGuard {
    fn drop(&mut self) {
        let prev = ACTIVE_SHIELDED_TASKS.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            SHIELDED_DRAIN_NOTIFY.notify_waiters();
        }
    }
}

/// Returns the current number of in-flight shielded tasks.
#[must_use]
pub fn active_shielded_tasks() -> usize {
    ACTIVE_SHIELDED_TASKS.load(Ordering::Acquire)
}

/// Waits for all currently in-flight shielded background tasks to drain, up to `timeout`.
/// Returns `true` if all tasks drained cleanly, or `false` if the timeout elapsed.
pub async fn wait_for_shielded_tasks(timeout: Duration) -> bool {
    // `Instant + Duration` panics on overflow and `timeout` is configuration-derived:
    // saturate to a far-future deadline instead.
    let start = tokio::time::Instant::now();
    let deadline = start
        .checked_add(timeout)
        .unwrap_or_else(|| start + Duration::from_secs(30 * 365 * 24 * 3_600));
    loop {
        let notified = SHIELDED_DRAIN_NOTIFY.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        if ACTIVE_SHIELDED_TASKS.load(Ordering::Acquire) == 0 {
            return true;
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return false;
        }
        let remaining = deadline - now;
        let _ = tokio::time::timeout(remaining, notified).await;
    }
}

/// Shields an asynchronous side-effect (such as Redis blacklist dual-write) from future cancellation.
///
/// Uses a 3-attempt exponential backoff retry for transient failures only
/// (`Internal`, `ServiceUnavailable`); deterministic errors are returned at once.
///
/// Spawns the operation onto the Tokio runtime and awaits its completion.
/// If the calling future is dropped before completion (e.g. client disconnect / Request Drop in Axum),
/// the spawned task is detached and continues executing to completion in the background.
///
/// Executes `op()` up to 3 times on transient failures:
/// - Attempt 1: immediate execution.
/// - Attempt 2: retried after 25ms delay.
/// - Attempt 3: retried after 50ms delay.
///
/// # Errors
///
/// Returns any [`AppError`] produced by `op()` after retries are exhausted,
/// or [`AppError::Internal`] if the background task panicked or was aborted (`tokio::task::JoinError`).
pub async fn shielded<F, Fut, T>(mut op: F) -> Result<T, AppError>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, AppError>> + Send + 'static,
    T: Send + 'static,
{
    let guard = ShieldedGuard::new();
    let handle = tokio::spawn(async move {
        let _guard = guard;
        let mut attempts = 0u32;
        let mut backoff = SHIELDED_INITIAL_BACKOFF;
        loop {
            attempts += 1;
            match op().await {
                Ok(val) => return Ok(val),
                Err(err) if attempts < SHIELDED_MAX_ATTEMPTS && is_transient(&err) => {
                    tracing::warn!(
                        attempt = attempts,
                        error = %err,
                        "transient error in shielded block; retrying with backoff"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2);
                }
                Err(err) => return Err(err),
            }
        }
    });

    match handle.await {
        Ok(res) => res,
        Err(join_err) => Err(AppError::internal(
            "shielded background task failed",
            join_err,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn waiting_with_an_absurd_timeout_does_not_panic() {
        // No shielded tasks are in flight, so this returns immediately; the point is that the
        // deadline arithmetic saturates instead of overflowing `Instant`.
        assert!(wait_for_shielded_tasks(Duration::MAX).await);
    }
}
