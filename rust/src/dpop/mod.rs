//! DPoP (RFC 9449): sender-constrained access tokens.
//!
//! [`ProofVerifier`] checks the proof a client presents with a resource request.

#[cfg(test)]
mod critical_test;
mod key;
mod proof;
mod prover;
mod signed;
#[cfg(test)]
mod vectors_test;

pub(crate) use proof::{Presentation, ProofVerifier};
pub(crate) use prover::Prover;

use crate::jose::alg::SigAlg;
use crate::jose::b64;

pub(crate) const PROOF_TYPE: &str = "dpop+jwt";

/// The algorithms DPoP proofs may use, in the order advertised in challenges.
pub(crate) const PROOF_ALGORITHMS: [SigAlg; 3] = [SigAlg::Es256, SigAlg::Rs256, SigAlg::EdDsa];

/// The names of [`PROOF_ALGORITHMS`] joined by spaces, as the `algs` challenge parameter.
pub(crate) fn algorithm_names() -> String {
    PROOF_ALGORITHMS
        .iter()
        .map(|algorithm| algorithm.name())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The `ath` claim for `access_token`: the base64url SHA-256 of the token.
pub(crate) fn access_token_hash(access_token: &str) -> String {
    b64::encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        access_token.as_bytes(),
    ))
}
