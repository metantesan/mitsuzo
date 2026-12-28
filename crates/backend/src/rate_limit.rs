use std::{collections::HashMap, sync::Arc, time::Instant};
use tokio::sync::Mutex;

/// Default ceiling on distinct rate-limit keys held in memory. Keys are client
/// identities; without a bound, a client that can influence its identity (for
/// example via a spoofable forwarded header) could grow the map without limit.
const DEFAULT_MAX_KEYS: usize = 100_000;

#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
    max_keys: usize,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::with_max_keys(DEFAULT_MAX_KEYS)
    }

    pub fn with_max_keys(max_keys: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            max_keys: max_keys.max(1),
        }
    }

    pub async fn check(&self, key: &str, max_requests: usize, window_secs: u64) -> bool {
        self.check_many(&[(key, max_requests, window_secs)]).await
    }

    pub(crate) async fn allows_many(&self, checks: &[(&str, usize, u64)]) -> bool {
        let map = self.inner.lock().await;
        Self::within_budget(&map, checks, Instant::now())
    }

    /// Atomically check and reserve one request against every `(key, max,
    /// window)` budget. If any budget is exhausted, no key is charged, so a
    /// failure on the second key cannot leak or consume the first key's quota.
    pub async fn check_many(&self, checks: &[(&str, usize, u64)]) -> bool {
        if checks.is_empty() {
            return true;
        }
        let mut map = self.inner.lock().await;
        let now = Instant::now();

        if !Self::within_budget(&map, checks, now) {
            return false;
        }

        let mut missing_keys = 0usize;
        let mut seen_new = std::collections::HashSet::new();
        for (key, _, _) in checks {
            if !map.contains_key(*key) && seen_new.insert(*key) {
                missing_keys += 1;
            }
        }
        if missing_keys > 0 && map.len().saturating_add(missing_keys) > self.max_keys {
            self.make_room(&mut map, now, missing_keys);
            while map.len().saturating_add(missing_keys) > self.max_keys {
                if map.is_empty() {
                    return false;
                }
                self.evict_oldest(&mut map);
            }
        } else if missing_keys > 0 {
            map.reserve(missing_keys);
        }

        for (key, _, window_secs) in checks {
            let window = std::time::Duration::from_secs(*window_secs);
            let entries = map.entry((*key).to_string()).or_default();
            entries.retain(|t| now.duration_since(*t) < window);
            entries.push(now);
        }
        true
    }

    fn within_budget(
        map: &HashMap<String, Vec<Instant>>,
        checks: &[(&str, usize, u64)],
        now: Instant,
    ) -> bool {
        checks.iter().all(|(key, max_requests, window_secs)| {
            let window = std::time::Duration::from_secs(*window_secs);
            let count = map.get(*key).map_or(0, |entries| {
                entries
                    .iter()
                    .filter(|t| now.duration_since(**t) < window)
                    .count()
            });
            count < *max_requests
        })
    }

    fn make_room(&self, map: &mut HashMap<String, Vec<Instant>>, now: Instant, needed: usize) {
        let max_window = std::time::Duration::from_secs(300);
        map.retain(|_, entries| {
            entries.retain(|t| now.duration_since(*t) < max_window);
            !entries.is_empty()
        });
        let _ = needed;
    }

    fn evict_oldest(&self, map: &mut HashMap<String, Vec<Instant>>) {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, entries)| entries.last().copied())
            .map(|(key, _)| key.clone())
        {
            map.remove(&oldest);
        }
    }

    pub async fn cleanup(&self) {
        let mut map = self.inner.lock().await;
        let now = Instant::now();
        map.retain(|_, entries| {
            entries.retain(|t| now.duration_since(*t) < std::time::Duration::from_secs(300));
            !entries.is_empty()
        });
    }

    #[cfg(test)]
    pub async fn key_count(&self) -> usize {
        self.inner.lock().await.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn allows_up_to_limit_then_blocks() {
        let limiter = RateLimiter::new();
        for _ in 0..3 {
            assert!(limiter.check("k", 3, 60).await);
        }
        assert!(!limiter.check("k", 3, 60).await);
    }

    #[tokio::test]
    async fn distinct_keys_are_independent() {
        let limiter = RateLimiter::new();
        assert!(limiter.check("a", 1, 60).await);
        assert!(!limiter.check("a", 1, 60).await);
        // A different key still has its own budget.
        assert!(limiter.check("b", 1, 60).await);
    }

    #[tokio::test]
    async fn key_count_is_bounded() {
        let limiter = RateLimiter::with_max_keys(8);
        for i in 0..1_000 {
            limiter.check(&format!("key-{i}"), 10, 60).await;
        }
        // The map never grows past the configured ceiling.
        assert!(limiter.key_count().await <= 8);
    }

    #[tokio::test]
    async fn check_many_does_not_partially_charge_on_failure() {
        let limiter = RateLimiter::new();
        assert!(limiter.check("ip", 1, 60).await);
        assert!(!limiter.check_many(&[("ip", 1, 60), ("paste", 1, 60)]).await);
        // The paste budget must remain untouched after the combined check fails.
        assert!(limiter.check("paste", 1, 60).await);
    }
}
