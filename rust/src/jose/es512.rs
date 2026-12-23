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

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P521_SHA512_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    use super::P521Key;

    fn pair() -> (EcdsaKeyPair, P521Key) {
        let pair = EcdsaKeyPair::generate(&ECDSA_P521_SHA512_FIXED_SIGNING).expect("a key");
        let point = pair.public_key().as_ref().to_vec();
        let key = P521Key::new(&point[1..67], &point[67..]).expect("a P-521 key");
        (pair, key)
    }

    #[test]
    fn a_signature_of_the_message_verifies_and_another_does_not() {
        let (pair, key) = pair();
        let signature = pair
            .sign(&SystemRandom::new(), b"message")
            .expect("a signature");
        assert!(key.verify(b"message", signature.as_ref()));
        assert!(!key.verify(b"other", signature.as_ref()));
    }

    #[test]
    fn coordinates_of_the_wrong_size_are_refused() {
        assert!(P521Key::new(&[0; 65], &[0; 66]).is_none());
        assert!(P521Key::new(&[0; 66], &[0; 67]).is_none());
    }
}
