//! Why a token, assertion or DPoP proof was refused.

use std::fmt;

/// The reason a DPoP proof was refused. The spelling of [`ProofReason::as_str`] is the one used by
/// the conformance vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProofReason {
    /// The proof is not a well-formed signed JWT.
    Malformed,
    /// The proof algorithm is not accepted.
    DisallowedAlgorithm,
    /// The proof `typ` is not `dpop+jwt`.
    WrongType,
    /// The embedded public key is unusable.
    BadKey,
    /// The embedded RSA key is too small.
    WeakKey,
    /// The signature does not verify.
    BadSignature,
    /// The proof has no `jti`.
    MissingId,
    /// The `htm` claim is not the request method.
    WrongMethod,
    /// The `htu` claim is not the request URL.
    WrongUrl,
    /// The `iat` claim is outside the freshness window.
    NotFresh,
    /// The `ath` claim is not the hash of the access token.
    WrongToken,
    /// The proof key is not the key the access token is bound to.
    WrongKey,
    /// The proof was presented before.
    Replayed,
    /// The request carries no proof.
    Missing,
    /// The request carries more than one proof.
    TooMany,
}

impl ProofReason {
    /// The snake_case code of the reason, as spelled in the conformance vectors.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::DisallowedAlgorithm => "disallowed_alg",
            Self::WrongType => "wrong_typ",
            Self::BadKey => "invalid_jwk",
            Self::WeakKey => "weak_key",
            Self::BadSignature => "bad_signature",
            Self::MissingId => "missing_jti",
            Self::WrongMethod => "wrong_htm",
            Self::WrongUrl => "wrong_htu",
            Self::NotFresh => "wrong_iat",
            Self::WrongToken => "wrong_ath",
            Self::WrongKey => "wrong_jkt",
            Self::Replayed => "replayed",
            Self::Missing => "missing_proof",
            Self::TooMany => "multiple_proofs",
        }
    }
}

/// Why a presented token or assertion was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenFailure {
    /// The token is not a well-formed JWT or a claim has the wrong shape.
    Malformed,
    /// The signing algorithm is not in the profile's list.
    DisallowedAlgorithm,
    /// The `typ` header is not one the profile accepts for this token.
    WrongType,
    /// No published key verifies the signature.
    BadSignature,
    /// The audience is not the expected one.
    WrongAudience,
    /// The issuer is not the expected one.
    WrongIssuer,
    /// The token has expired.
    Expired,
    /// The token is not valid yet.
    NotYetValid,
    /// A sender-constrained token was presented without the DPoP scheme and a proof.
    SenderConstrained,
    /// The DPoP scheme was used with a token that is not bound to a key.
    UnboundDpop,
    /// The token binding disagrees with the introspection result.
    BindingDisagrees,
    /// The assertion is bound to another method than the request it was presented with.
    WrongMethod,
    /// The assertion is bound to another URL than the request it was presented with.
    WrongTarget,
    /// The assertion was presented before.
    Replayed,
    /// The DPoP proof was refused.
    DpopProof(ProofReason),
    /// Introspection reports the token as not active.
    Inactive,
    /// The authentication is older than the requested maximum age.
    StaleAuthentication,
    /// The authentication does not meet the requested `acr`.
    UnmetAcr,
}

impl fmt::Display for TokenFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Malformed => "malformed",
            Self::DisallowedAlgorithm => "signing algorithm not allowed",
            Self::WrongType => "wrong token type",
            Self::BadSignature => "signature not verified",
            Self::WrongAudience => "wrong audience",
            Self::WrongIssuer => "issuer mismatch",
            Self::Expired => "expired",
            Self::NotYetValid => "not yet valid",
            Self::SenderConstrained => {
                "a sender-constrained token must be presented with the DPoP scheme and a proof"
            }
            Self::UnboundDpop => "the DPoP scheme was used with a token that is not bound to a key",
            Self::BindingDisagrees => "the token binding disagrees with the introspection result",
            Self::WrongMethod => "the assertion is for another method",
            Self::WrongTarget => "the assertion is for another URL",
            Self::Replayed => "the assertion has been used before",
            Self::DpopProof(reason) => {
                return write!(formatter, "invalid DPoP proof ({})", reason.as_str());
            }
            Self::Inactive => "token is not active",
            Self::StaleAuthentication => "the authentication is older than the requested max age",
            Self::UnmetAcr => "the authentication does not meet the requested acr",
        };
        formatter.write_str(text)
    }
}
