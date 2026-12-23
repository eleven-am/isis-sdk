//! Random identifiers.

use super::b64;

const IDENTIFIER_BYTES: usize = 24;

/// A fresh unguessable identifier: 24 random bytes as unpadded base64url.
pub(crate) fn random_token() -> String {
    random_token_of::<IDENTIFIER_BYTES>()
}

/// `N` random bytes as unpadded base64url.
pub(crate) fn random_token_of<const N: usize>() -> String {
    let mut bytes = [0_u8; N];
    aws_lc_rs::rand::fill(&mut bytes).expect("the system random number generator is available");
    b64::encode(bytes)
}
