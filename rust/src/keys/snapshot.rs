//! One fetched generation of the issuer's published keys and the signature check against it.

use std::time::Instant;

use serde_json::{Map, Value};

use crate::error::{Error, TokenFailure};
use crate::jose::alg::SigAlg;
use crate::jose::compact::Compact;
use crate::jose::public_key::PublicKey;

/// A usable key of the set with the members that select it.
pub(super) struct PublishedKey {
    key_id: Option<String>,
    algorithm: Option<String>,
    key: PublicKey,
}

/// The keys of one fetch.
pub(super) struct Snapshot {
    pub(super) keys: Vec<PublishedKey>,
    pub(super) fetched_at: Instant,
    pub(super) version: u64,
}

/// The key of `jwk`; `None` for an encryption key or one the SDK cannot use.
pub(super) fn published_key(jwk: &Map<String, Value>) -> Option<PublishedKey> {
    if jwk.get("use").and_then(Value::as_str) == Some("enc") {
        return None;
    }
    Some(PublishedKey {
        key_id: jwk.get("kid").and_then(Value::as_str).map(str::to_owned),
        algorithm: jwk.get("alg").and_then(Value::as_str).map(str::to_owned),
        key: PublicKey::from_jwk(jwk)?,
    })
}

impl Snapshot {
    /// Whether a published key selected by the header of `compact` verifies its signature.
    pub(super) fn verify(&self, compact: &Compact<'_>, algorithm: SigAlg) -> Result<(), Error> {
        let key_id = compact.key_id();
        let verified = self.candidates(key_id).any(|published| {
            published
                .algorithm
                .as_deref()
                .is_none_or(|declared| declared == algorithm.name())
                && published.key.verify(
                    algorithm,
                    compact.signing_input.as_bytes(),
                    &compact.signature,
                )
        });
        if verified {
            Ok(())
        } else {
            Err(Error::token(
                TokenFailure::BadSignature,
                format!("no published key verifies the signature (kid {key_id:?})"),
            ))
        }
    }

    fn candidates<'snapshot>(
        &'snapshot self,
        key_id: &'snapshot str,
    ) -> impl Iterator<Item = &'snapshot PublishedKey> {
        let single = self.keys.len() == 1 && key_id.is_empty();
        self.keys.iter().filter(move |published| {
            single || (!key_id.is_empty() && published.key_id.as_deref() == Some(key_id))
        })
    }
}
