//! Per-client token bucket rate limiting with bounded memory.

use std::collections::HashMap;

use crate::config::RateLimit;

#[derive(Debug)]
struct Bucket {
    milli_tokens: u64,
    last_micros: u64,
}

/// A token bucket per client. One call costs one token; tokens refill continuously. When more than
/// `max_clients` clients are seen, the one whose bucket was refilled longest ago is evicted, so
/// memory stays bounded (an evicted client starts again with a full bucket).
#[derive(Debug)]
pub struct RateLimiter {
    capacity_milli: u64,
    refill_per_second: u64,
    max_clients: usize,
    buckets: HashMap<String, Bucket>,
}

impl RateLimiter {
    /// Creates a limiter that tracks at most `max_clients` clients (at least 1).
    #[must_use]
    pub fn new(limit: RateLimit, max_clients: usize) -> Self {
        Self {
            capacity_milli: u64::from(limit.capacity) * 1000,
            refill_per_second: u64::from(limit.refill_per_second),
            max_clients: max_clients.max(1),
            buckets: HashMap::new(),
        }
    }

    /// Takes one token for `client` at the monotonic time `now_micros`. Returns `false` when the
    /// bucket is empty, meaning the call is over the limit.
    pub fn try_acquire(&mut self, client: &str, now_micros: u64) -> bool {
        if !self.buckets.contains_key(client) {
            if self.buckets.len() >= self.max_clients {
                self.evict_oldest();
            }
            let fresh = Bucket {
                milli_tokens: self.capacity_milli,
                last_micros: now_micros,
            };
            self.buckets.insert(client.to_owned(), fresh);
        }
        let capacity = self.capacity_milli;
        let rate = self.refill_per_second;
        let Some(bucket) = self.buckets.get_mut(client) else {
            return false;
        };
        take(bucket, capacity, rate, now_micros)
    }

    /// How many clients are currently tracked.
    #[must_use]
    pub fn tracked_clients(&self) -> usize {
        self.buckets.len()
    }

    fn evict_oldest(&mut self) {
        let oldest = self
            .buckets
            .iter()
            .min_by_key(|(_, bucket)| bucket.last_micros)
            .map(|(client, _)| client.clone());
        if let Some(client) = oldest {
            self.buckets.remove(&client);
        }
    }
}

fn take(bucket: &mut Bucket, capacity: u64, rate: u64, now: u64) -> bool {
    let elapsed = now.saturating_sub(bucket.last_micros);
    let added = u64::try_from(u128::from(elapsed) * u128::from(rate) / 1000).unwrap_or(u64::MAX);
    if added > 0 {
        bucket.milli_tokens = bucket.milli_tokens.saturating_add(added).min(capacity);
        bucket.last_micros = now;
    }
    if bucket.milli_tokens >= 1000 {
        bucket.milli_tokens -= 1000;
        true
    } else {
        false
    }
}
