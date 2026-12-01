//! In-memory [`TokenStore`] implementation using monotonic `Instant` expiry
//! and constant-time token verification.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use subtle::ConstantTimeEq;

use crate::ports::cache::TokenStore;
use crate::ports::errors::PortError;

const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const DEFAULT_SWEEP_THRESHOLD: usize = 4_096;
/// Saturating fallback horizon when adding a huge `Duration` to `Instant` overflows.
const MAX_EXPIRY_FALLBACK: Duration = Duration::from_secs(10 * 365 * 24 * 3_600);

struct TokenEntry {
    value: String,
    expires_at: Instant,
}

struct TokenStoreState {
    entries: HashMap<String, TokenEntry>,
    last_sweep: Instant,
}

/// Concurrency-safe in-process [`TokenStore`] with monotonic TTL expiration
/// and hybrid opportunistic + explicit sweep.
#[derive(Clone)]
pub struct InMemoryTokenStore {
    state: Arc<Mutex<TokenStoreState>>,
    sweep_interval: Duration,
    sweep_threshold: usize,
}

impl std::fmt::Debug for InMemoryTokenStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.state.lock().map(|s| s.entries.len()).unwrap_or(0);
        f.debug_struct("InMemoryTokenStore")
            .field("entry_count", &count)
            .field("sweep_interval", &self.sweep_interval)
            .field("sweep_threshold", &self.sweep_threshold)
            .finish()
    }
}

impl Default for InMemoryTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryTokenStore {
    /// Creates a new [`InMemoryTokenStore`] with default sweep bounds.
    #[must_use]
    pub fn new() -> Self {
        Self::with_sweep_config(DEFAULT_SWEEP_INTERVAL, DEFAULT_SWEEP_THRESHOLD)
    }

    /// Creates a new [`InMemoryTokenStore`] with custom sweep interval and threshold.
    #[must_use]
    pub fn with_sweep_config(sweep_interval: Duration, sweep_threshold: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(TokenStoreState {
                entries: HashMap::new(),
                last_sweep: Instant::now(),
            })),
            sweep_interval,
            sweep_threshold: sweep_threshold.max(1),
        }
    }

    /// Explicitly purges all expired entries and returns the number removed.
    ///
    /// # Errors
    ///
    /// Returns [`PortError::Cache`] if the internal lock is poisoned.
    pub fn purge_expired(&self) -> Result<usize, PortError> {
        let now = Instant::now();
        let mut guard = self.lock_state()?;
        Ok(Self::sweep_locked(&mut guard, now))
    }

    /// Returns the number of currently stored (possibly unexpired) entries.
    ///
    /// # Errors
    ///
    /// Returns [`PortError::Cache`] if the internal lock is poisoned.
    pub fn len(&self) -> Result<usize, PortError> {
        let guard = self.lock_state()?;
        Ok(guard.entries.len())
    }

    /// Returns `true` when the store contains no entries.
    ///
    /// # Errors
    ///
    /// Returns [`PortError::Cache`] if the internal lock is poisoned.
    pub fn is_empty(&self) -> Result<bool, PortError> {
        Ok(self.len()? == 0)
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, TokenStoreState>, PortError> {
        self.state
            .lock()
            .map_err(|_| PortError::cache("in-memory token store lock poisoned"))
    }

    /// Clamps zero TTL to 1 second (never infinite), while preserving non-zero sub-second
    /// durations for deterministic unit testing.
    fn compute_expiry(now: Instant, ttl: Duration) -> Instant {
        let effective = if ttl.is_zero() {
            Duration::from_secs(1)
        } else {
            ttl
        };
        now.checked_add(effective)
            .unwrap_or_else(|| now + MAX_EXPIRY_FALLBACK)
    }

    fn sweep_locked(state: &mut TokenStoreState, now: Instant) -> usize {
        let before = state.entries.len();
        state.entries.retain(|_, entry| entry.expires_at > now);
        state.last_sweep = now;
        let len = state.entries.len();
        let cap = state.entries.capacity();
        if cap > DEFAULT_SWEEP_THRESHOLD && len.saturating_mul(4) < cap {
            state.entries.shrink_to_fit();
        }
        before.saturating_sub(len)
    }

    fn maybe_sweep_locked(&self, state: &mut TokenStoreState, now: Instant) {
        if state.entries.len() >= self.sweep_threshold
            || now.saturating_duration_since(state.last_sweep) >= self.sweep_interval
        {
            let _ = Self::sweep_locked(state, now);
        }
    }
}

#[async_trait]
impl TokenStore for InMemoryTokenStore {
    async fn set_token(&self, key: &str, token_hash: &str, ttl: Duration) -> Result<(), PortError> {
        let now = Instant::now();
        let expires_at = Self::compute_expiry(now, ttl);
        let mut guard = self.lock_state()?;
        self.maybe_sweep_locked(&mut guard, now);
        guard.entries.insert(
            key.to_owned(),
            TokenEntry {
                value: token_hash.to_owned(),
                expires_at,
            },
        );
        Ok(())
    }

    async fn get_token(&self, key: &str) -> Result<Option<String>, PortError> {
        let now = Instant::now();
        let mut guard = self.lock_state()?;
        if let Some(entry) = guard.entries.get(key) {
            if entry.expires_at > now {
                return Ok(Some(entry.value.clone()));
            }
            guard.entries.remove(key);
        }
        Ok(None)
    }

    async fn delete_token(&self, key: &str) -> Result<(), PortError> {
        let mut guard = self.lock_state()?;
        guard.entries.remove(key);
        Ok(())
    }

    async fn get_and_delete(&self, key: &str) -> Result<Option<String>, PortError> {
        let now = Instant::now();
        let mut guard = self.lock_state()?;
        match guard.entries.remove(key) {
            Some(entry) if entry.expires_at > now => Ok(Some(entry.value)),
            Some(_) | None => Ok(None),
        }
    }

    async fn consume_token(&self, key: &str, expected_token_hash: &str) -> Result<bool, PortError> {
        let now = Instant::now();
        let mut guard = self.lock_state()?;
        let Some(entry) = guard.entries.get(key) else {
            return Ok(false);
        };
        if entry.expires_at <= now {
            guard.entries.remove(key);
            return Ok(false);
        }
        let matches: bool = entry
            .value
            .as_bytes()
            .ct_eq(expected_token_hash.as_bytes())
            .into();
        if matches {
            guard.entries.remove(key);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn set_if_not_exists(
        &self,
        key: &str,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, PortError> {
        let now = Instant::now();
        let expires_at = Self::compute_expiry(now, ttl);
        let mut guard = self.lock_state()?;
        self.maybe_sweep_locked(&mut guard, now);

        if let Some(existing) = guard.entries.get(key)
            && existing.expires_at > now
        {
            return Ok(false);
        }

        guard.entries.insert(
            key.to_owned(),
            TokenEntry {
                value: value.to_owned(),
                expires_at,
            },
        );
        Ok(true)
    }

    async fn set_tokens_batch(&self, items: &[(&str, &str, Duration)]) -> Result<(), PortError> {
        if items.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        let mut guard = self.lock_state()?;
        self.maybe_sweep_locked(&mut guard, now);
        guard.entries.reserve(items.len());
        for &(key, val, ttl) in items {
            let expires_at = Self::compute_expiry(now, ttl);
            guard.entries.insert(
                key.to_owned(),
                TokenEntry {
                    value: val.to_owned(),
                    expires_at,
                },
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::cache::WsTicketPayload;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn set_get_delete_and_zero_ttl_clamp() -> TestResult {
        let store = InMemoryTokenStore::new();
        // Zero TTL clamps to 1s (never immediately expired or infinite).
        store.set_token("k0", "v0", Duration::ZERO).await?;
        assert_eq!(store.get_token("k0").await?, Some("v0".to_owned()));

        store.delete_token("k0").await?;
        assert_eq!(store.get_token("k0").await?, None);
        // Idempotent delete on missing key
        store.delete_token("k0").await?;
        Ok(())
    }

    #[tokio::test]
    async fn subsecond_ttl_expires_and_purge_removes_entries() -> TestResult {
        let store = InMemoryTokenStore::new();
        store
            .set_token("short", "secret", Duration::from_millis(25))
            .await?;
        assert_eq!(store.get_token("short").await?, Some("secret".to_owned()));

        tokio::time::sleep(Duration::from_millis(45)).await;
        assert_eq!(store.get_token("short").await?, None);

        store
            .set_token("short2", "secret2", Duration::from_millis(20))
            .await?;
        store
            .set_token("long", "secret3", Duration::from_secs(60))
            .await?;
        tokio::time::sleep(Duration::from_millis(35)).await;
        let purged = store.purge_expired()?;
        assert_eq!(purged, 1);
        assert_eq!(store.len()?, 1);
        assert_eq!(store.get_token("long").await?, Some("secret3".to_owned()));
        Ok(())
    }

    #[tokio::test]
    async fn get_and_delete_is_atomic_single_use_under_concurrency() -> TestResult {
        let store = Arc::new(InMemoryTokenStore::new());
        store
            .set_token("race:getdel", "one-time", Duration::from_secs(30))
            .await?;

        let mut handles = Vec::with_capacity(30);
        for _ in 0..30 {
            let s = Arc::clone(&store);
            handles.push(tokio::spawn(async move {
                s.get_and_delete("race:getdel").await
            }));
        }

        let mut winners = 0usize;
        for handle in handles {
            if let Some(val) = handle.await?? {
                assert_eq!(val, "one-time");
                winners += 1;
            }
        }
        assert_eq!(winners, 1);
        assert_eq!(store.get_token("race:getdel").await?, None);
        Ok(())
    }

    #[tokio::test]
    async fn set_if_not_exists_is_atomic_under_concurrency() -> TestResult {
        let store = Arc::new(InMemoryTokenStore::new());

        let mut handles = Vec::with_capacity(30);
        for i in 0..30 {
            let s = Arc::clone(&store);
            handles.push(tokio::spawn(async move {
                s.set_if_not_exists("race:setnx", &format!("v{i}"), Duration::from_secs(30))
                    .await
            }));
        }

        let mut winners = 0usize;
        for handle in handles {
            if handle.await?? {
                winners += 1;
            }
        }
        assert_eq!(winners, 1);

        // Expired entry can be overwritten by set_if_not_exists.
        store
            .set_token("exp:setnx", "old", Duration::from_millis(20))
            .await?;
        tokio::time::sleep(Duration::from_millis(35)).await;
        let won = store
            .set_if_not_exists("exp:setnx", "new", Duration::from_secs(30))
            .await?;
        assert!(won);
        assert_eq!(store.get_token("exp:setnx").await?, Some("new".to_owned()));
        Ok(())
    }

    #[tokio::test]
    async fn consume_token_preserves_on_mismatch_and_deletes_on_match() -> TestResult {
        let store = InMemoryTokenStore::new();
        store
            .set_token("verify:1", "expected-hash", Duration::from_secs(30))
            .await?;

        // Mismatch leaves the token intact.
        assert!(!store.consume_token("verify:1", "wrong-hash").await?);
        assert_eq!(
            store.get_token("verify:1").await?,
            Some("expected-hash".to_owned())
        );

        // Match consumes atomically.
        assert!(store.consume_token("verify:1", "expected-hash").await?);
        assert_eq!(store.get_token("verify:1").await?, None);
        // Replay fails.
        assert!(!store.consume_token("verify:1", "expected-hash").await?);
        Ok(())
    }

    #[tokio::test]
    async fn set_tokens_batch_and_ws_ticket_roundtrip() -> TestResult {
        let store = InMemoryTokenStore::new();
        store.set_tokens_batch(&[]).await?;
        store
            .set_tokens_batch(&[
                ("b1", "v1", Duration::from_secs(60)),
                ("b2", "v2", Duration::ZERO),
            ])
            .await?;
        assert_eq!(store.get_token("b1").await?, Some("v1".to_owned()));
        assert_eq!(store.get_token("b2").await?, Some("v2".to_owned()));

        let payload = WsTicketPayload::new("user-1", "sess-1", "admin");
        store.save_ws_ticket("ticket-abc", &payload, 15).await?;
        let consumed = store.consume_ws_ticket("ticket-abc").await?;
        assert_eq!(consumed, Some(payload));
        assert_eq!(store.consume_ws_ticket("ticket-abc").await?, None);
        Ok(())
    }

    #[test]
    fn debug_output_redacts_secrets() -> TestResult {
        let store = InMemoryTokenStore::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        rt.block_on(store.set_token("secret-key", "super-secret-hash", Duration::from_secs(60)))?;
        let dbg = format!("{store:?}");
        assert!(!dbg.contains("secret-key"));
        assert!(!dbg.contains("super-secret-hash"));
        assert!(dbg.contains("entry_count: 1"));
        Ok(())
    }
}
