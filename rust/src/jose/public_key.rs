//! Public keys read from JWKs and the signature verification they perform.

use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ECDSA_P521_SHA512_FIXED, ED25519,
    RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
};
use serde_json::{Map, Value};

use super::alg::SigAlg;
use super::b64;

/// A public verification key.
#[derive(Debug, Clone)]
pub(crate) enum PublicKey {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    Ec { curve: String, point: Vec<u8> },
    Okp { x: Vec<u8> },
}

fn member<'jwk>(jwk: &'jwk Map<String, Value>, name: &str) -> Option<&'jwk str> {
    jwk.get(name)?.as_str()
}

fn octets(jwk: &Map<String, Value>, name: &str) -> Option<Vec<u8>> {
    b64::decode(member(jwk, name)?)
}

fn coordinate_size(curve: &str) -> Option<usize> {
    match curve {
        "P-256" => Some(32),
        "P-384" => Some(48),
        "P-521" => Some(66),
        _ => None,
    }
}

impl PublicKey {
    /// Reads the public key of a JWK; `None` when the key type is unsupported or its members are
    /// missing or malformed.
    pub(crate) fn from_jwk(jwk: &Map<String, Value>) -> Option<Self> {
        match member(jwk, "kty")? {
            "RSA" => Some(Self::Rsa {
                modulus: octets(jwk, "n")?,
                exponent: octets(jwk, "e")?,
            }),
            "EC" => {
                let curve = member(jwk, "crv")?.to_owned();
                let size = coordinate_size(&curve)?;
                let (x, y) = (octets(jwk, "x")?, octets(jwk, "y")?);
                (x.len() == size && y.len() == size).then(|| {
                    let mut point = vec![0x04];
                    point.extend_from_slice(&x);
                    point.extend_from_slice(&y);
                    Self::Ec { curve, point }
                })
            }
            "OKP" => {
                let curve = member(jwk, "crv")?;
                let x = octets(jwk, "x")?;
                (curve == "Ed25519" && x.len() == 32).then_some(Self::Okp { x })
            }
            _ => None,
        }
    }

    /// Whether `signature` is a valid `algorithm` signature of `message` under this key.
    pub(crate) fn verify(&self, algorithm: SigAlg, message: &[u8], signature: &[u8]) -> bool {
        match (self, algorithm) {
            (Self::Rsa { modulus, exponent }, _) => rsa_scheme(algorithm).is_some_and(|scheme| {
                RsaPublicKeyComponents {
                    n: modulus,
                    e: exponent,
                }
                .verify(scheme, message, signature)
                .is_ok()
            }),
            (Self::Ec { curve, point }, _) => ec_scheme(algorithm, curve).is_some_and(|scheme| {
                UnparsedPublicKey::new(scheme, point)
                    .verify(message, signature)
                    .is_ok()
            }),
            (Self::Okp { x }, SigAlg::EdDsa) => UnparsedPublicKey::new(&ED25519, x)
                .verify(message, signature)
                .is_ok(),
            (Self::Okp { .. }, _) => false,
        }
    }
}

fn rsa_scheme(algorithm: SigAlg) -> Option<&'static signature::RsaParameters> {
    Some(match algorithm {
        SigAlg::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        SigAlg::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        SigAlg::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        SigAlg::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
        SigAlg::Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
        SigAlg::Ps512 => &signature::RSA_PSS_2048_8192_SHA512,
        _ => return None,
    })
}

fn ec_scheme(algorithm: SigAlg, curve: &str) -> Option<&'static dyn VerificationAlgorithm> {
    match (algorithm, curve) {
        (SigAlg::Es256, "P-256") => Some(&ECDSA_P256_SHA256_FIXED),
        (SigAlg::Es384, "P-384") => Some(&ECDSA_P384_SHA384_FIXED),
        (SigAlg::Es512, "P-521") => Some(&ECDSA_P521_SHA512_FIXED),
        _ => None,
    }
}

/// The RFC 7638 SHA-256 thumbprint of a JWK, base64url encoded; `None` for an unsupported key type
/// or a missing member.
pub(crate) fn thumbprint(jwk: &Map<String, Value>) -> Option<String> {
    let names: &[&str] = match member(jwk, "kty")? {
        "EC" => &["crv", "kty", "x", "y"],
        "RSA" => &["e", "kty", "n"],
        "OKP" => &["crv", "kty", "x"],
        _ => return None,
    };
    let mut canonical = String::from("{");
    for (position, name) in names.iter().enumerate() {
        if position > 0 {
            canonical.push(',');
        }
        let value = serde_json::to_string(member(jwk, name)?).ok()?;
        canonical.push_str(&format!("\"{name}\":{value}"));
    }
    canonical.push('}');
    Some(b64::encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        canonical.as_bytes(),
    )))
}
