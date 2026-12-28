use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use mitsuzo_utils::sha256_digest;
use tokio::sync::Mutex;

const GRANT_TTL: Duration = Duration::from_secs(300);
const MAX_GRANTS: usize = 10_000;

struct DownloadGrant {
    uid: String,
    password_binding: [u8; 32],
    expires: Instant,
}

/// In-memory credentials for range requests following a successful password check.
#[derive(Clone, Default)]
pub(crate) struct DownloadGrants(Arc<Mutex<HashMap<[u8; 32], DownloadGrant>>>);

impl DownloadGrants {
    pub(crate) async fn issue(&self, uid: &str, password_binding: [u8; 32]) -> Option<String> {
        let mut token = [0; 32];
        getrandom::fill(&mut token).ok()?;
        let mut grants = self.0.lock().await;
        let now = Instant::now();
        grants.retain(|_, grant| grant.expires > now);
        if grants.len() >= MAX_GRANTS {
            return None;
        }
        grants.insert(
            sha256_digest(&token),
            DownloadGrant {
                uid: uid.to_owned(),
                password_binding,
                expires: now + GRANT_TTL,
            },
        );
        Some(STANDARD.encode(token))
    }

    pub(crate) async fn password_binding(&self, uid: &str, token: &str) -> Option<[u8; 32]> {
        let mut bytes = [0; 32];
        if STANDARD.decode_slice(token, &mut bytes).ok()? != bytes.len() {
            return None;
        }
        let grants = self.0.lock().await;
        let grant = grants.get(&sha256_digest(&bytes))?;
        (grant.uid == uid && grant.expires > Instant::now()).then_some(grant.password_binding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn grants_are_paste_scoped_and_expire() {
        let grants = DownloadGrants::default();
        let token = grants.issue("current-uid", [1; 32]).await.unwrap();
        assert_eq!(
            grants.password_binding("current-uid", &token).await,
            Some([1; 32])
        );
        assert_eq!(
            grants.password_binding("replacement-uid", &token).await,
            None
        );
        for grant in grants.0.lock().await.values_mut() {
            grant.expires = Instant::now();
        }
        assert_eq!(grants.password_binding("current-uid", &token).await, None);
    }
}
