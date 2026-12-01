//! Panic-free calendar arithmetic.
//!
//! `chrono`'s `DateTime + TimeDelta` (and `TimeDelta::days`) **panic** when the result is out
//! of the representable range. Durations in this service come from configuration, so every
//! such addition goes through these helpers, which saturate instead of unwinding.

use chrono::{DateTime, Duration, Utc};

/// `base + delta`, saturating at the end of the representable range instead of panicking.
#[must_use]
pub fn saturating_add(base: DateTime<Utc>, delta: Duration) -> DateTime<Utc> {
    base.checked_add_signed(delta)
        .unwrap_or(if delta < Duration::zero() {
            DateTime::<Utc>::MIN_UTC
        } else {
            DateTime::<Utc>::MAX_UTC
        })
}

/// `base - delta`, saturating instead of panicking.
#[must_use]
pub fn saturating_sub(base: DateTime<Utc>, delta: Duration) -> DateTime<Utc> {
    base.checked_sub_signed(delta)
        .unwrap_or(if delta < Duration::zero() {
            DateTime::<Utc>::MAX_UTC
        } else {
            DateTime::<Utc>::MIN_UTC
        })
}

/// A whole number of days as a [`Duration`], or `None` if it is not representable.
#[must_use]
pub fn try_days(days: i64) -> Option<Duration> {
    Duration::try_days(days)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_durations_saturate_instead_of_panicking() {
        let now = Utc::now();
        assert_eq!(
            saturating_add(
                now,
                Duration::try_days(i64::from(u32::MAX)).unwrap_or(Duration::MAX)
            ),
            DateTime::<Utc>::MAX_UTC
        );
        assert_eq!(saturating_add(now, Duration::MAX), DateTime::<Utc>::MAX_UTC);
        assert_eq!(saturating_sub(now, Duration::MAX), DateTime::<Utc>::MIN_UTC);
        assert_eq!(
            saturating_add(now, Duration::seconds(5)),
            now + Duration::seconds(5)
        );
        assert!(try_days(i64::MAX).is_none());
        assert!(try_days(30).is_some());
    }
}
