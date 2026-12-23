//! Verification of the DPoP proof presented with a resource request (RFC 9449 section 4.3).

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Map, Value};

use super::key::ProofKey;
use super::{PROOF_ALGORITHMS, PROOF_TYPE, access_token_hash};
use crate::error::{Error, ProofReason};
use crate::issuer::Clock;
use crate::jose::alg::SigAlg;
use crate::jose::b64;
use crate::jose::strict_json::parse_strict_object;
use crate::replay::ReplayStore;
use crate::target::normalized_target;

const PROOF_WINDOW: Duration = Duration::from_secs(60);
const REPLAY_LIFETIME: Duration = Duration::from_secs(120);
const MAXIMUM_PROOF_BYTES: usize = 8192;
const FOREIGN_KEY_SOURCES: [&str; 3] = ["x5c", "x5u", "jku"];

/// What a request presents: the proof and the facts it must agree with.
pub(crate) struct Presentation<'request> {
    pub(crate) proof: &'request str,
    pub(crate) method: &'request str,
    pub(crate) target: &'request str,
    pub(crate) access_token: &'request str,
    pub(crate) thumbprint: &'request str,
}

/// Verifies proofs and refuses any proof it has accepted before.
pub(crate) struct ProofVerifier {
    replays: Arc<dyn ReplayStore>,
    clock: Clock,
}

/// The claims of a proof that the checks use.
struct ProofClaims {
    id: String,
    method: String,
    target: String,
    issued_at: f64,
    access_token_hash: String,
}

/// The refusal of a proof for `reason`.
fn refuse(reason: ProofReason, detail: &str) -> Error {
    Error::proof(reason, detail)
}

impl ProofVerifier {
    pub(crate) fn new(replays: Arc<dyn ReplayStore>, clock: Clock) -> Self {
        Self { replays, clock }
    }

    /// Checks `presentation`: the proof is well formed, signed by the key it carries, bound to the
    /// request and the access token, fresh, made with the key the token is bound to and unused.
    pub(crate) async fn verify(&self, presentation: &Presentation<'_>) -> Result<(), Error> {
        let (key, claims) = parse(presentation.proof)?;
        self.check_binding(&claims, presentation)?;
        let thumbprint = key
            .thumbprint()
            .ok_or_else(|| refuse(ProofReason::BadKey, "the proof key cannot be identified"))?;
        if thumbprint != presentation.thumbprint {
            return Err(refuse(
                ProofReason::WrongKey,
                "the proof key is not the key the access token is bound to",
            ));
        }
        let expires = from_seconds(claims.issued_at) + REPLAY_LIFETIME;
        let fresh = self
            .replays
            .remember(&format!("{thumbprint}.{}", claims.id), expires)
            .await
            .map_err(Error::ReplayUnavailable)?;
        if !fresh {
            return Err(refuse(
                ProofReason::Replayed,
                "the proof has been used before",
            ));
        }
        Ok(())
    }

    fn check_binding(
        &self,
        claims: &ProofClaims,
        presentation: &Presentation<'_>,
    ) -> Result<(), Error> {
        let claimed_target = normalized_target(&claims.target);
        let now = (self.clock)()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |since| since.as_secs_f64());
        let age = now - claims.issued_at;
        if claims.id.is_empty() {
            Err(refuse(ProofReason::MissingId, "the proof needs a jti"))
        } else if claims.method != presentation.method {
            Err(refuse(
                ProofReason::WrongMethod,
                "the proof is for another method",
            ))
        } else if claimed_target.is_empty()
            || claimed_target != normalized_target(presentation.target)
        {
            Err(refuse(
                ProofReason::WrongUrl,
                "the proof is for another URL",
            ))
        } else if claims.issued_at == 0.0 || age.abs() > PROOF_WINDOW.as_secs_f64() {
            Err(refuse(ProofReason::NotFresh, "the proof is not fresh"))
        } else if claims.access_token_hash != access_token_hash(presentation.access_token) {
            Err(refuse(
                ProofReason::WrongToken,
                "the proof does not match the access token",
            ))
        } else {
            Ok(())
        }
    }
}

/// The instant `seconds` after the Unix epoch, to millisecond precision.
fn from_seconds(seconds: f64) -> std::time::SystemTime {
    UNIX_EPOCH + Duration::from_millis((seconds.max(0.0) * 1000.0) as u64)
}

/// Reads and cryptographically verifies a proof: shape, header, key, strength and signature.
/// Returns the key it carries and its claims.
fn parse(proof: &str) -> Result<(ProofKey, ProofClaims), Error> {
    if proof.is_empty() {
        return Err(refuse(
            ProofReason::Missing,
            "the request carries no DPoP proof",
        ));
    }
    if proof.len() > MAXIMUM_PROOF_BYTES {
        return Err(refuse(ProofReason::Malformed, "the proof is too large"));
    }
    if proof.contains(',') {
        return Err(refuse(
            ProofReason::TooMany,
            "the request carries more than one DPoP proof",
        ));
    }
    let signed = SignedProof::split(proof)?;
    let header = signed.header()?;
    let key = ProofKey::read(header.algorithm, header.jwk.as_ref())
        .ok_or_else(|| refuse(ProofReason::BadKey, "the proof must carry its public key"))?;
    if key.is_weak() {
        return Err(refuse(ProofReason::WeakKey, "the proof key is too small"));
    }
    if !key
        .key
        .verify(header.algorithm, signed.signing_input, &signed.signature)
    {
        return Err(refuse(
            ProofReason::BadSignature,
            "the proof signature does not verify",
        ));
    }
    Ok((key, claims_of(&signed.payload)?))
}

/// A proof split into its decoded segments.
struct SignedProof<'proof> {
    signing_input: &'proof [u8],
    header: Vec<u8>,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

/// The header members of a proof the checks use.
struct Header {
    algorithm: SigAlg,
    jwk: Option<Value>,
}

impl<'proof> SignedProof<'proof> {
    /// Splits `proof` into three canonically encoded segments.
    fn split(proof: &'proof str) -> Result<Self, Error> {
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

    /// Reads the strict header: an accepted `alg`, the `dpop+jwt` type and no foreign key source.
    fn header(&self) -> Result<Header, Error> {
        let members: Map<String, Value> = parse_strict_object(&self.header)
            .ok_or_else(|| refuse(ProofReason::Malformed, "the proof is not a signed JWT"))?;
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

/// Reads the strict payload of a proof; absent or mistyped claims read as empty.
fn claims_of(payload: &[u8]) -> Result<ProofClaims, Error> {
    let members = parse_strict_object(payload)
        .ok_or_else(|| refuse(ProofReason::Malformed, "the proof claims are malformed"))?;
    let text = |name: &str| {
        members
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    Ok(ProofClaims {
        id: text("jti"),
        method: text("htm"),
        target: text("htu"),
        issued_at: members.get("iat").and_then(Value::as_f64).unwrap_or(0.0),
        access_token_hash: text("ath"),
    })
}
