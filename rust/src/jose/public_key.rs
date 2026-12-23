//! Public keys read from JWKs, and signature verification and thumbprints through jsonwebtoken.

use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, ThumbprintHash};
use jsonwebtoken::{DecodingKey, crypto};
use serde_json::{Map, Value};

use super::alg::SigAlg;
use super::b64;
use super::es512::P521Key;

const ED25519_BYTES: usize = 32;

/// A public verification key.
#[derive(Debug, Clone)]
pub(crate) enum PublicKey {
    Standard(DecodingKey),
    P521(P521Key),
}

fn jwk_of(members: &Map<String, Value>) -> Option<Jwk> {
    serde_json::from_value(Value::Object(members.clone())).ok()
}

fn coordinates(curve: &EllipticCurve) -> Option<usize> {
    match curve {
        EllipticCurve::P256 => Some(32),
        EllipticCurve::P384 => Some(48),
        EllipticCurve::P521 => Some(66),
        _ => None,
    }
}

impl PublicKey {
    /// Reads the public key of a JWK; `None` when the key type is unsupported or its members are
    /// missing or malformed.
    pub(crate) fn from_jwk(members: &Map<String, Value>) -> Option<Self> {
        match jwk_of(members)?.algorithm {
            AlgorithmParameters::RSA(rsa) => DecodingKey::from_rsa_components(&rsa.n, &rsa.e)
                .ok()
                .map(Self::Standard),
            AlgorithmParameters::EllipticCurve(ec) => {
                let size = coordinates(&ec.curve)?;
                let (x, y) = (b64::decode(&ec.x)?, b64::decode(&ec.y)?);
                if x.len() != size || y.len() != size {
                    return None;
                }
                match ec.curve {
                    EllipticCurve::P521 => P521Key::new(&x, &y).map(Self::P521),
                    _ => DecodingKey::from_ec_components(&ec.x, &ec.y)
                        .ok()
                        .map(Self::Standard),
                }
            }
            AlgorithmParameters::OctetKeyPair(okp) => {
                let x = b64::decode(&okp.x)?;
                (okp.curve == EllipticCurve::Ed25519 && x.len() == ED25519_BYTES)
                    .then(|| DecodingKey::from_ed_components(&okp.x).ok())?
                    .map(Self::Standard)
            }
            _ => None,
        }
    }

    /// Whether `signature` is a valid `algorithm` signature of `message` under this key.
    pub(crate) fn verify(&self, algorithm: SigAlg, message: &[u8], signature: &[u8]) -> bool {
        match (self, algorithm.jwt()) {
            (Self::P521(key), None) => algorithm == SigAlg::Es512 && key.verify(message, signature),
            (Self::Standard(key), Some(jwt)) => {
                crypto::verify(&b64::encode(signature), message, key, jwt).unwrap_or(false)
            }
            _ => false,
        }
    }
}

/// The RFC 7638 SHA-256 thumbprint of a JWK, base64url encoded; `None` for an unsupported key type
/// or a missing member.
pub(crate) fn thumbprint(members: &Map<String, Value>) -> Option<String> {
    jwk_of(members)?.thumbprint(ThumbprintHash::SHA256).ok()
}
