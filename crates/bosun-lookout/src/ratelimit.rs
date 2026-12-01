//! A token-bucket limiter keyed by source address (or client), with a bounded table.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// `rate` events per second with bursts up to `burst`. At most `max_keys` keys are tracked; when the table is
/// full, idle keys are dropped first and a new key is refused if none is idle, so memory stays bounded.
pub struct RateLimiter<K> {
    rate: f64,
    burst: f64,
    max_keys: usize,
    map: Mutex<HashMap<K, Bucket>>,
}

impl<K: Hash + Eq + Clone> RateLimiter<K> {
    pub fn new(rate_per_sec: f64, burst: u32, max_keys: usize) -> Self {
        Self {
            rate: rate_per_sec.max(0.0),
            burst: f64::from(burst.max(1)),
            max_keys: max_keys.max(1),
            map: Mutex::new(HashMap::new()),
        }
    }

    fn idle(&self) -> Duration {
        Duration::from_secs_f64((self.burst / self.rate.max(0.001)).min(3600.0))
    }

    /// True when the event is allowed.
    pub fn check(&self, key: &K) -> bool {
        self.check_at(key, Instant::now())
    }

    pub fn check_at(&self, key: &K, now: Instant) -> bool {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(key) && map.len() >= self.max_keys {
            let idle = self.idle();
            map.retain(|_, b| now.saturating_duration_since(b.last) < idle);
            if map.len() >= self.max_keys {
                return false;
            }
        }
        let b = map.entry(key.clone()).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * self.rate).min(self.burst);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether an event would be allowed, without counting it.
    pub fn would_allow(&self, key: &K) -> bool {
        let now = Instant::now();
        let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.get(key).is_none_or(|b| {
            let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
            b.tokens + elapsed * self.rate >= 1.0
        })
    }

    /// Drop entries that have been idle long enough to be full again.
    pub fn purge(&self, now: Instant) {
        let idle = self.idle();
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, b| now.saturating_duration_since(b.last) < idle);
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bursts_then_refills() {
        let rl = RateLimiter::new(1.0, 3, 10);
        let t0 = Instant::now();
        assert!(rl.check_at(&1u32, t0));
        assert!(rl.check_at(&1, t0));
        assert!(rl.check_at(&1, t0));
        assert!(!rl.check_at(&1, t0));
        assert!(rl.check_at(&1, t0 + Duration::from_secs(2)));
        // Another key has its own bucket.
        assert!(rl.check_at(&2, t0));
    }

    #[test]
    fn the_table_stays_bounded() {
        let rl = RateLimiter::new(1.0, 2, 4);
        let t0 = Instant::now();
        for k in 0..4u32 {
            assert!(rl.check_at(&k, t0));
        }
        // Full of busy keys: a new one is refused instead of growing the table.
        assert!(!rl.check_at(&99, t0));
        assert_eq!(rl.len(), 4);
        // Once they have been idle long enough there is room again.
        assert!(rl.check_at(&99, t0 + Duration::from_secs(10)));
        assert!(rl.len() <= 4);
    }
}
