//! DPoP proofs for tests.

use std::time::UNIX_EPOCH;

use serde_json::json;

use crate::dpop::access_token_hash;
use crate::error::Error;
use crate::jose::SigningKey;
use crate::jose::random::random_token;

/// A DPoP proof signed by `key` for a `method` request to `url`, made now.
///
/// `access_token` is the token the request presents; an empty one gives a proof without `ath`, as
/// for a token request.
///
/// # Errors
///
/// Returns [`Error::Configuration`] when signing fails.
pub fn dpop_proof(
    key: &SigningKey,
    method: &str,
    url: &str,
    access_token: &str,
) -> Result<String, Error> {
    let issued_at = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut claims = json!({"jti": random_token(), "htm": method, "htu": url, "iat": issued_at});
    if !access_token.is_empty() {
        claims["ath"] = json!(access_token_hash(access_token));
    }
    key.sign_jws(crate::dpop::PROOF_TYPE, true, &claims)
}
