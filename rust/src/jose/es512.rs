//! ES512 verification.
//!
//! jsonwebtoken has no ES512, so the one algorithm it lacks is verified here with aws-lc-rs.

use aws_lc_rs::signature::{ECDSA_P521_SHA512_FIXED, UnparsedPublicKey};

const COORDINATE_BYTES: usize = 66;

/// A P-521 public key in uncompressed point form.
#[derive(Debug, Clone)]
pub(crate) struct P521Key {
    point: Vec<u8>,
}

impl P521Key {
    /// The key with affine coordinates `x` and `y`; `None` unless both are 66 bytes.
    pub(crate) fn new(x: &[u8], y: &[u8]) -> Option<Self> {
        (x.len() == COORDINATE_BYTES && y.len() == COORDINATE_BYTES).then(|| {
            let mut point = vec![0x04];
            point.extend_from_slice(x);
            point.extend_from_slice(y);
            Self { point }
        })
    }

    /// Whether `signature` is a valid ES512 signature of `message`.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P521_SHA512_FIXED, &self.point)
            .verify(message, signature)
            .is_ok()
    }
}
