//! Tests against a real Redis/Valkey server.
//!
//! `#[ignore]`d so a plain `cargo test` never silently "passes" without a server:
//!
//! ```text
//! KORGAN_TEST_REDIS_URL=redis://127.0.0.1:6379 cargo test --test real_redis -- --ignored
//! ```
//!
//! Every test uses its own random key prefix; nothing outside it is touched.

use std::sync::Arc;
use std::time::Duration;

use deadpool_redis::{Config, Pool, Runtime};
use korgan::adapters::outbound::redis::{RedisRateLimiter, RedisTokenStore};
use korgan::ports::cache::{RateLimiterPort, TokenStore};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn pool() -> Result<Pool, Box<dyn std::error::Error>> {
    let url =
        std::env::var("KORGAN_TEST_REDIS_URL").map_err(|_| "KORGAN_TEST_REDIS_URL is not set")?;
    Ok(Config::from_url(url).create_pool(Some(Runtime::Tokio1))?)
}

fn prefix() -> String {
    format!("korgan-test-{}", uuid::Uuid::now_v7().simple())
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_REDIS_URL"]
async fn rate_limiter_admits_exactly_the_limit_under_concurrency() -> TestResult {
    let limiter = Arc::new(RedisRateLimiter::new(pool()?, prefix()));
    let key = "burst";

    let mut tasks = Vec::new();
    for _ in 0..40 {
        let limiter = limiter.clone();
        tasks.push(tokio::spawn(async move {
            limiter
                .check_and_increment(key, 5, Duration::from_secs(30))
                .await
        }));
    }
    let mut allowed = 0;
    for task in tasks {
        if task.await??.allowed {
            allowed += 1;
        }
    }
    assert_eq!(
        allowed, 5,
        "same-millisecond requests must each be counted (unique members) and never exceed the limit"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_REDIS_URL"]
async fn rate_limiter_window_slides_and_reports_a_sane_retry_after() -> TestResult {
    let limiter = RedisRateLimiter::new(pool()?, prefix());
    let window = Duration::from_millis(1_500);

    for _ in 0..3 {
        assert!(
            limiter
                .check_and_increment("slide", 3, window)
                .await?
                .allowed
        );
    }
    let denied = limiter.check_and_increment("slide", 3, window).await?;
    assert!(!denied.allowed);
    assert!(
        denied
            .retry_after_secs
            .is_some_and(|s| (1..=3).contains(&s)),
        "retry-after must be derived from the server clock, got {:?}",
        denied.retry_after_secs
    );

    tokio::time::sleep(Duration::from_millis(1_700)).await;
    assert!(
        limiter
            .check_and_increment("slide", 3, window)
            .await?
            .allowed,
        "requests are admitted again once the window has slid past"
    );

    limiter.reset("slide").await?;
    Ok(())
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_REDIS_URL"]
async fn get_and_delete_hands_a_token_to_exactly_one_of_many_racers() -> TestResult {
    let store = Arc::new(RedisTokenStore::new(pool()?, prefix()));
    store
        .set_token("ticket", "payload", Duration::from_secs(30))
        .await?;

    let mut tasks = Vec::new();
    for _ in 0..30 {
        let store = store.clone();
        tasks.push(tokio::spawn(
            async move { store.get_and_delete("ticket").await },
        ));
    }
    let mut winners = 0;
    for task in tasks {
        if task.await??.is_some() {
            winners += 1;
        }
    }
    assert_eq!(
        winners, 1,
        "a single-use token must be consumable exactly once"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_REDIS_URL"]
async fn set_if_not_exists_admits_exactly_one_writer() -> TestResult {
    let store = Arc::new(RedisTokenStore::new(pool()?, prefix()));
    let mut tasks = Vec::new();
    for _ in 0..30 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .set_if_not_exists("replay", "1", Duration::from_secs(30))
                .await
        }));
    }
    let mut winners = 0;
    for task in tasks {
        if task.await?? {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);
    Ok(())
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_REDIS_URL"]
async fn batch_write_sets_every_key_with_its_ttl() -> TestResult {
    let pool = pool()?;
    let prefix = prefix();
    let store = RedisTokenStore::new(pool.clone(), prefix.clone());
    store
        .set_tokens_batch(&[
            ("a", "1", Duration::from_secs(60)),
            ("b", "2", Duration::from_secs(120)),
            ("c", "3", Duration::from_secs(0)), // clamped to 1s, never "no expiry"
        ])
        .await?;

    assert_eq!(store.get_token("a").await?.as_deref(), Some("1"));
    assert_eq!(store.get_token("b").await?.as_deref(), Some("2"));
    assert_eq!(store.get_token("c").await?.as_deref(), Some("3"));

    let mut conn = pool.get().await?;
    for (key, max_ttl) in [("a", 60_i64), ("b", 120), ("c", 1)] {
        let ttl: i64 = deadpool_redis::redis::cmd("TTL")
            .arg(format!("{prefix}:{key}"))
            .query_async(&mut conn)
            .await?;
        assert!(
            (1..=max_ttl).contains(&ttl),
            "{key} must expire (ttl {ttl}, max {max_ttl})"
        );
    }
    Ok(())
}
