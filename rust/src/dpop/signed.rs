//! A DPoP proof split into its decoded segments, with its strict header read.

use serde_json::{Map, Value};

use super::{PROOF_ALGORITHMS, PROOF_TYPE};
use crate::error::{Error, ProofReason};
use crate::jose::alg::SigAlg;
use crate::jose::b64;
use crate::jose::strict_json::parse_strict_object;

const FOREIGN_KEY_SOURCES: [&str; 3] = ["x5c", "x5u", "jku"];

/// The refusal of a proof for `reason`.
fn refuse(reason: ProofReason, detail: &str) -> Error {
    Error::proof(reason, detail)
}

/// A proof split into its decoded segments.
pub(super) struct SignedProof<'proof> {
    pub(super) signing_input: &'proof [u8],
    pub(super) payload: Vec<u8>,
    pub(super) signature: Vec<u8>,
    header: Vec<u8>,
}

/// The header members of a proof the checks use.
pub(super) struct Header {
    pub(super) algorithm: SigAlg,
    pub(super) jwk: Option<Value>,
}

impl<'proof> SignedProof<'proof> {
    /// Splits `proof` into three canonically encoded segments.
    pub(super) fn split(proof: &'proof str) -> Result<Self, Error> {
        let malformed = || refuse(ProofReason::Malformed, "the proof is not a signed JWT");
        let segments: Vec<&str> = proof.split('.').collect();
        let [header, payload, signature] = segments[..] else {
            return Err(malformed());
        };
        let decode = |segment: &str| b64::decode_canonical(segment).ok_or_else(malformed);
        Ok(Self {
            signing_input: &proof.as_bytes()[..proof.len() - signature.len() - 1],
            header: decode(header)?,
            payload: decode(payload)?,
            signature: decode(signature)?,
        })
    }

    /// Reads the strict header: no critical extensions, an accepted `alg`, the `dpop+jwt` type and no
    /// foreign key source.
    pub(super) fn header(&self) -> Result<Header, Error> {
        let members: Map<String, Value> = parse_strict_object(&self.header)
            .ok_or_else(|| refuse(ProofReason::Malformed, "the proof is not a signed JWT"))?;
        if members.contains_key("crit") {
            return Err(refuse(
                ProofReason::Malformed,
                "the proof lists critical extensions",
            ));
        }
        let algorithm = members
            .get("alg")
            .and_then(Value::as_str)
            .and_then(SigAlg::parse)
            .filter(|algorithm| PROOF_ALGORITHMS.contains(algorithm))
            .ok_or_else(|| {
                refuse(
                    ProofReason::DisallowedAlgorithm,
                    "the proof algorithm is not accepted",
                )
            })?;
        if members.get("typ").and_then(Value::as_str) != Some(PROOF_TYPE) {
            return Err(refuse(
                ProofReason::WrongType,
                "the proof type must be dpop+jwt",
            ));
        }
        if FOREIGN_KEY_SOURCES
            .iter()
            .any(|member| members.contains_key(*member))
        {
            return Err(refuse(
                ProofReason::Malformed,
                "the proof key must be carried in jwk",
            ));
        }
        Ok(Header {
            algorithm,
            jwk: members.get("jwk").cloned(),
        })
    }
}
