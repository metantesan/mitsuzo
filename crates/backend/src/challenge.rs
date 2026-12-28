//! Transient single-use login challenges. Challenges live in memory only —
//! they are never persisted and expire after a short TTL.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct PendingChallenge {
    /// Server-held ephemeral X25519 private key used to seal the challenge.
    pub ephemeral_priv: [u8; 32],
    /// The 32-byte response nonce the client must recover.
    pub expected_response: [u8; 32],
    /// Optional expected X-Wing decapsulation secret for account registration
    /// proof-of-possession checks.
    pub expected_xwing_response: Option<[u8; 32]>,
    pub created: Instant,
}

pub const CHALLENGE_TTL: Duration = Duration::from_secs(60);
const MAX_PENDING_CHALLENGES: usize = 10_000;
const MAX_CHALLENGES_PER_KEY: usize = 32;

#[derive(Clone)]
pub struct ChallengeStore {
    inner: Arc<Mutex<HashMap<String, Vec<PendingChallenge>>>>,
}

impl Default for ChallengeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ChallengeStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn insert(
        &self,
        key: String,
        ephemeral_priv: [u8; 32],
        expected_response: [u8; 32],
    ) -> bool {
        self.insert_internal(key, ephemeral_priv, expected_response, None)
            .await
    }

    pub async fn insert_with_xwing(
        &self,
        key: String,
        ephemeral_priv: [u8; 32],
        expected_response: [u8; 32],
        expected_xwing_response: [u8; 32],
    ) -> bool {
        self.insert_internal(
            key,
            ephemeral_priv,
            expected_response,
            Some(expected_xwing_response),
        )
        .await
    }

    async fn insert_internal(
        &self,
        key: String,
        ephemeral_priv: [u8; 32],
        expected_response: [u8; 32],
        expected_xwing_response: Option<[u8; 32]>,
    ) -> bool {
        let mut map = self.inner.lock().await;
        let now = Instant::now();
        map.retain(|_, pending| {
            pending.retain(|p| now.duration_since(p.created) <= CHALLENGE_TTL);
            !pending.is_empty()
        });
        let total: usize = map.values().map(Vec::len).sum();
        if total >= MAX_PENDING_CHALLENGES {
            return false;
        }
        if map
            .get(&key)
            .is_some_and(|pending| pending.len() >= MAX_CHALLENGES_PER_KEY)
        {
            return false;
        }
        map.entry(key).or_default().push(PendingChallenge {
            ephemeral_priv,
            expected_response,
            expected_xwing_response,
            created: now,
        });
        true
    }

    /// Constant-time verification of the response and single-use consumption.
    /// A stale challenge is expired (removed) and treated as a miss.
    pub async fn verify_and_consume(&self, key: &str, response: &[u8]) -> bool {
        self.verify_internal(key, response, None, false).await
    }

    /// Verify both the X25519 challenge response and the X-Wing decapsulation
    /// proof, consuming only the matching pending challenge.
    pub async fn verify_and_consume_with_xwing(
        &self,
        key: &str,
        response: &[u8],
        xwing_response: &[u8],
    ) -> bool {
        self.verify_internal(key, response, Some(xwing_response), true)
            .await
    }

    async fn verify_internal(
        &self,
        key: &str,
        response: &[u8],
        xwing_response: Option<&[u8]>,
        require_xwing: bool,
    ) -> bool {
        let mut map = self.inner.lock().await;
        let matched = {
            let Some(pending) = map.get_mut(key) else {
                return false;
            };
            let now = Instant::now();
            pending.retain(|p| now.duration_since(p.created) <= CHALLENGE_TTL);
            let mut found = None;
            for (index, p) in pending.iter().enumerate() {
                if !constant_time_eq(&p.expected_response, response) {
                    continue;
                }
                let valid_scope = match (p.expected_xwing_response, xwing_response) {
                    (None, None) => !require_xwing,
                    (Some(expected), Some(provided)) => {
                        require_xwing && constant_time_eq(&expected, provided)
                    }
                    _ => false,
                };
                if !valid_scope {
                    continue;
                }
                found = Some(index);
                break;
            }
            if let Some(index) = found {
                pending.remove(index);
                true
            } else {
                false
            }
        };
        if map.get(key).is_some_and(Vec::is_empty) {
            map.remove(key);
        }
        matched
    }

    pub async fn cleanup(&self) {
        let mut map = self.inner.lock().await;
        let now = Instant::now();
        map.retain(|_, pending| {
            pending.retain(|p| now.duration_since(p.created) <= CHALLENGE_TTL);
            !pending.is_empty()
        });
    }

    #[cfg(test)]
    pub async fn pending_count(&self) -> usize {
        self.inner.lock().await.values().map(Vec::len).sum()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn multiple_pending_challenges_for_same_key_all_verify() {
        let store = ChallengeStore::new();
        assert!(store.insert("acct:owner".into(), [1; 32], [2; 32]).await);
        assert!(store.insert("acct:owner".into(), [3; 32], [4; 32]).await);
        assert_eq!(store.pending_count().await, 2);
        assert!(store.verify_and_consume("acct:owner", &[2; 32]).await);
        assert!(!store.verify_and_consume("acct:owner", &[2; 32]).await);
        assert!(store.verify_and_consume("acct:owner", &[4; 32]).await);
        assert_eq!(store.pending_count().await, 0);
    }

    #[tokio::test]
    async fn capacity_pressure_does_not_evict_existing_valid_challenge() {
        let store = ChallengeStore::new();
        assert!(store.insert("acct:owner".into(), [1; 32], [2; 32]).await);
        for index in 0..10_000u32 {
            let _ = store
                .insert(format!("acct:other-{index}"), [3; 32], [4; 32])
                .await;
        }
        assert!(store.verify_and_consume("acct:owner", &[2; 32]).await);
    }

    #[tokio::test]
    async fn xwing_proof_is_required_when_challenge_expects_it() {
        let store = ChallengeStore::new();
        assert!(
            store
                .insert_with_xwing("acct:owner".into(), [1; 32], [2; 32], [3; 32])
                .await
        );
        assert!(
            !store
                .verify_and_consume_with_xwing("acct:owner", &[2; 32], &[9; 32])
                .await
        );
        // A failed proof attempt does not consume the challenge.
        assert!(
            store
                .verify_and_consume_with_xwing("acct:owner", &[2; 32], &[3; 32])
                .await
        );
    }
}
