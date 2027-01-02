//! Creating DPoP proofs for requests to the issuer and to resources.
//!
//! A [`Prover`] holds the client's proof key and remembers the last `DPoP-Nonce` each origin
//! sent, so the next proof to that origin carries it.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

use super::{PROOF_TYPE, access_token_hash};
use crate::error::Error;
use crate::jose::SigningKey;
use crate::jose::random::random_token;
use crate::target::{normalized_target, origin_of};

/// Signs DPoP proofs with one key.
pub(crate) struct Prover {
    key: SigningKey,
    nonces: Mutex<HashMap<String, String>>,
}

impl Prover {
    /// A prover that signs with `key`.
    pub(crate) fn new(key: SigningKey) -> Self {
        Self {
            key,
            nonces: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn thumbprint(&self) -> Result<String, Error> {
        self.key.thumbprint()
    }

    /// A proof for a `method` request to `url` made at `issued_at`. `access_token` is the token
    /// the request presents; an empty one gives a proof without `ath`, as for a token request.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when signing fails.
    pub(crate) fn proof(
        &self,
        method: &str,
        url: &str,
        access_token: &str,
        issued_at: SystemTime,
    ) -> Result<String, Error> {
        let seconds = issued_at
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let mut claims = json!({
            "jti": random_token(),
            "htm": method,
            "htu": normalized_target(url),
            "iat": seconds,
        });
        if !access_token.is_empty() {
            claims["ath"] = json!(access_token_hash(access_token));
        }
        if let Some(nonce) = self.nonce(url) {
            claims["nonce"] = json!(nonce);
        }
        self.key.sign_jws(PROOF_TYPE, true, &claims)
    }

    /// The nonce last sent by the origin of `url`.
    fn nonce(&self, url: &str) -> Option<String> {
        self.nonces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&origin_of(url))
            .cloned()
    }

    /// Keeps the nonce an origin sent; an empty one is ignored.
    pub(crate) fn remember(&self, url: &str, nonce: &str) {
        if nonce.is_empty() {
            return;
        }
        self.nonces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(origin_of(url), nonce.to_owned());
    }
}
