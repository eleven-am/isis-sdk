//! The public key a DPoP proof carries in its `jwk` header member.
//!
//! The key is attacker-supplied, so every member and every number is held to one canonical form:
//! only the members of the key family, plus the optional descriptive members, with canonical
//! base64url, minimal RSA integers, fixed-size curve coordinates and no private material.

use serde_json::{Map, Value};

use crate::jose::alg::SigAlg;
use crate::jose::b64;
use crate::jose::public_key::PublicKey;

const MAXIMUM_RSA_BITS: usize = 8192;
const MINIMUM_RSA_BITS: usize = 2048;
const COORDINATE_SIZE: usize = 32;
const OPTIONAL_MEMBERS: [&str; 5] = ["use", "alg", "key_ops", "ext", "kid"];

/// A proof key that passed the member and encoding rules.
pub(super) struct ProofKey {
    pub(super) key: PublicKey,
    jwk: Map<String, Value>,
    modulus_bits: Option<usize>,
}

impl ProofKey {
    /// Reads `member` as the proof key for `algorithm`; `None` when it breaks any rule.
    pub(super) fn read(algorithm: SigAlg, member: Option<&Value>) -> Option<Self> {
        let Some(Value::Object(jwk)) = member else {
            return None;
        };
        let shape = Shape::of(algorithm)?;
        if !shape.members_allowed(algorithm, jwk) || !shape.matches_family(jwk) {
            return None;
        }
        let modulus_bits = shape.canonical_parameters(jwk)?;
        Some(Self {
            key: PublicKey::from_jwk(jwk)?,
            jwk: jwk.clone(),
            modulus_bits,
        })
    }

    /// Whether the key is an RSA key below the minimum strength.
    pub(super) fn is_weak(&self) -> bool {
        self.modulus_bits
            .is_some_and(|bits| bits < MINIMUM_RSA_BITS)
    }

    /// The RFC 7638 thumbprint of the key.
    pub(super) fn thumbprint(&self) -> Option<String> {
        crate::jose::public_key::thumbprint(&self.jwk)
    }
}

/// What a proof key of one algorithm must look like.
struct Shape {
    key_type: &'static str,
    curve: Option<&'static str>,
    required: &'static [&'static str],
    binary: &'static [&'static str],
}

impl Shape {
    /// The shape for `algorithm`; `None` when proofs may not use it.
    fn of(algorithm: SigAlg) -> Option<Self> {
        match algorithm {
            SigAlg::Es256 => Some(Self {
                key_type: "EC",
                curve: Some("P-256"),
                required: &["kty", "crv", "x", "y"],
                binary: &["x", "y"],
            }),
            SigAlg::Rs256 => Some(Self {
                key_type: "RSA",
                curve: None,
                required: &["kty", "n", "e"],
                binary: &["n", "e"],
            }),
            SigAlg::EdDsa => Some(Self {
                key_type: "OKP",
                curve: Some("Ed25519"),
                required: &["kty", "crv", "x"],
                binary: &["x"],
            }),
            _ => None,
        }
    }

    /// Whether every member is a required one with a non-empty text value or an optional one in an
    /// allowed form, and no required member is missing.
    fn members_allowed(&self, algorithm: SigAlg, jwk: &Map<String, Value>) -> bool {
        let every_member_allowed = jwk.iter().all(|(name, value)| {
            if self.required.contains(&name.as_str()) {
                value.as_str().is_some_and(|text| !text.is_empty())
            } else {
                OPTIONAL_MEMBERS.contains(&name.as_str())
                    && optional_member_allowed(algorithm, name, value)
            }
        });
        every_member_allowed && self.required.iter().all(|name| jwk.contains_key(*name))
    }

    /// Whether `kty` (and `crv`, for curve keys) are the family's.
    fn matches_family(&self, jwk: &Map<String, Value>) -> bool {
        let text = |name: &str| jwk.get(name).and_then(Value::as_str);
        text("kty") == Some(self.key_type)
            && self.curve.is_none_or(|curve| text("crv") == Some(curve))
    }

    /// Checks the binary members for canonical encoding and size. The outer `None` means a rule
    /// is broken; the inner value is the modulus size in bits for an RSA key.
    fn canonical_parameters(&self, jwk: &Map<String, Value>) -> Option<Option<usize>> {
        let octets: Vec<Vec<u8>> = self
            .binary
            .iter()
            .map(|name| b64::decode_canonical(jwk.get(*name)?.as_str()?))
            .collect::<Option<_>>()?;
        if self.key_type == "RSA" {
            let minimal = octets
                .iter()
                .all(|integer| integer.first().is_some_and(|first| *first != 0));
            let bits = bit_length(&octets[0]);
            return (minimal && bits <= MAXIMUM_RSA_BITS).then_some(Some(bits));
        }
        octets
            .iter()
            .all(|coordinate| coordinate.len() == COORDINATE_SIZE)
            .then_some(None)
    }
}

/// The number of bits of a big-endian unsigned integer without leading zero octets.
fn bit_length(octets: &[u8]) -> usize {
    (octets.len().saturating_sub(1)) * 8
        + (8 - octets
            .first()
            .map_or(8, |first| first.leading_zeros() as usize))
}

/// Whether the optional descriptive member `name` has an acceptable value for `algorithm`.
fn optional_member_allowed(algorithm: SigAlg, name: &str, value: &Value) -> bool {
    match name {
        "use" => value.as_str() == Some("sig"),
        "alg" => value.as_str() == Some(algorithm.name()),
        "key_ops" => permits_verify(value),
        "ext" => value.is_boolean(),
        _ => value.is_string(),
    }
}

/// Whether a `key_ops` value is a list of distinct operations that includes `verify`.
fn permits_verify(value: &Value) -> bool {
    let Value::Array(operations) = value else {
        return false;
    };
    let mut listed: Vec<&str> = Vec::with_capacity(operations.len());
    for operation in operations {
        match operation.as_str() {
            Some(name) if !listed.contains(&name) => listed.push(name),
            _ => return false,
        }
    }
    listed.contains(&"verify")
}
