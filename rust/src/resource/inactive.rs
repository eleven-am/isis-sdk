//! A short memory of the tokens the issuer answered were inactive.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use aws_lc_rs::digest::{SHA256, digest};

/// How long a token the issuer reported inactive is refused without asking again.
const INACTIVE_TOKEN_TTL: Duration = Duration::from_secs(30);

/// The most inactive tokens remembered; when full, a new one is not remembered.
const INACTIVE_TOKEN_LIMIT: usize = 4096;

type TokenDigest = [u8; 32];

/// Inactive tokens by SHA-256 of the token. Active answers are never stored, so a revocation
/// takes effect on the next introspection.
#[derive(Default)]
pub(super) struct InactiveTokens {
    expiries: Mutex<HashMap<TokenDigest, SystemTime>>,
}

fn digest_of(token: &str) -> TokenDigest {
    let mut hashed = [0; 32];
    hashed.copy_from_slice(digest(&SHA256, token.as_bytes()).as_ref());
    hashed
}

impl InactiveTokens {
    /// Whether `token` was recorded inactive and the record has not expired at `now`.
    pub(super) fn contains(&self, token: &str, now: SystemTime) -> bool {
        let key = digest_of(token);
        let mut expiries = self.expiries.lock().unwrap_or_else(PoisonError::into_inner);
        match expiries.get(&key) {
            Some(expiry) if now < *expiry => true,
            Some(_) => {
                expiries.remove(&key);
                false
            }
            None => false,
        }
    }

    /// Records `token` as inactive until `now` plus the time to live. Expired records are dropped
    /// first; if the memory is still full the token is not remembered.
    pub(super) fn add(&self, token: &str, now: SystemTime) {
        let mut expiries = self.expiries.lock().unwrap_or_else(PoisonError::into_inner);
        if expiries.len() >= INACTIVE_TOKEN_LIMIT {
            expiries.retain(|_, expiry| now < *expiry);
        }
        if expiries.len() >= INACTIVE_TOKEN_LIMIT {
            return;
        }
        expiries.insert(digest_of(token), now + INACTIVE_TOKEN_TTL);
    }
}
