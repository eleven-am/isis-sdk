//! The error types returned by every role of the SDK.
//!
//! One [`Error`] enum covers all failures; token and DPoP proof rejections carry a
//! [`TokenFailure`] that names the exact reason.

use std::fmt;
use std::time::Duration;

/// A transport failure reported by an [`HttpClient`](crate::HttpClient).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct HttpError(pub String);

impl HttpError {
    /// Builds a transport failure from its description.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// A failure of a replay store to record a proof identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ReplayError(pub String);

impl ReplayError {
    /// Builds a replay store failure from its description.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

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

/// An OAuth error: the `error` code, its description and the HTTP status that carried it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthError {
    /// The `error` code.
    pub code: String,
    /// The `error_description`, empty when absent.
    pub description: String,
    /// The HTTP status of the response, zero when the error did not come from a response.
    pub status: u16,
    /// The `max_age` of a step-up challenge.
    pub max_age: Option<Duration>,
    /// The `acr_values` of a step-up challenge.
    pub acr_values: Vec<String>,
}

impl OAuthError {
    /// Builds an error with a code and description and no status or step-up parameters.
    pub fn new(code: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            description: description.into(),
            status: 0,
            max_age: None,
            acr_values: Vec::new(),
        }
    }

    fn describe(&self) -> String {
        let mut message = format!("isis: {}", self.code);
        if !self.description.is_empty() {
            message.push_str(": ");
            message.push_str(&self.description);
        }
        if self.status != 0 {
            message.push_str(&format!(" (status {})", self.status));
        }
        message
    }
}

impl fmt::Display for OAuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.describe())
    }
}

/// The error of every SDK operation.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The request carries no usable credential.
    #[error("isis: no credential presented")]
    NoCredential,
    /// A token, assertion or proof was refused.
    #[error("isis: invalid token: {failure}{}", detail_suffix(.detail))]
    InvalidToken {
        /// The reason for the refusal.
        failure: TokenFailure,
        /// A human-readable detail; empty when the failure says it all.
        detail: String,
    },
    /// The state of a sign-in callback does not match the sign-in in progress.
    #[error("isis: state does not match the sign-in in progress")]
    StateMismatch,
    /// The nonce of an ID token does not match the sign-in in progress.
    #[error("isis: nonce does not match the sign-in in progress")]
    NonceMismatch,
    /// The issuer named by a document is not the expected issuer.
    #[error("isis: issuer mismatch: {0}")]
    IssuerMismatch(String),
    /// The issuer's signing keys cannot be read.
    #[error("isis: issuer signing keys unavailable: {0}")]
    KeysUnavailable(String),
    /// Token introspection could not be completed.
    #[error("isis: token introspection unavailable: {0}")]
    IntrospectionUnavailable(String),
    /// Replay protection could not record a proof.
    #[error("isis: replay protection unavailable: {0}")]
    ReplayUnavailable(ReplayError),
    /// The issuer does not advertise an `end_session_endpoint`.
    #[error("isis: the issuer does not advertise an end_session_endpoint")]
    NoEndSession,
    /// A post-sign-in return path is not a local absolute path.
    #[error("isis: return path must be a local absolute path")]
    InvalidReturnTo,
    /// The joined `acr_values` exceed 256 bytes.
    #[error("isis: ACR values must be at most 256 bytes when joined")]
    InvalidAcrValues,
    /// An authorization parameter is empty or set by the SDK.
    #[error("isis: the authorization parameter is empty or set by the SDK: {0}")]
    ReservedParameter(String),
    /// The issuer does not advertise a `userinfo_endpoint`.
    #[error("isis: the issuer does not advertise a userinfo_endpoint")]
    NoUserInfo,
    /// The UserInfo subject is not the expected subject.
    #[error("isis: the UserInfo subject is not the expected subject")]
    SubjectMismatch,
    /// A request target is outside the resource it is sent for.
    #[error("isis: the request target is outside the resource")]
    TargetOutsideResource,
    /// An OAuth error response.
    #[error("{0}")]
    OAuth(OAuthError),
    /// The SDK was configured with unusable settings.
    #[error("isis: {0}")]
    Configuration(String),
    /// A transport failure.
    #[error("isis: http request failed: {0}")]
    Http(#[from] HttpError),
}

fn detail_suffix(detail: &str) -> String {
    if detail.is_empty() {
        String::new()
    } else {
        format!(": {detail}")
    }
}

impl Error {
    pub(crate) fn token(failure: TokenFailure, detail: impl Into<String>) -> Self {
        Self::InvalidToken {
            failure,
            detail: detail.into(),
        }
    }

    pub(crate) fn proof(reason: ProofReason, detail: impl Into<String>) -> Self {
        Self::token(TokenFailure::DpopProof(reason), detail)
    }

    pub(crate) fn malformed(detail: impl Into<String>) -> Self {
        Self::token(TokenFailure::Malformed, detail)
    }

    pub(crate) fn configuration(detail: impl Into<String>) -> Self {
        Self::Configuration(detail.into())
    }

    /// Whether the error is a refusal of a token, assertion or proof.
    pub fn is_invalid_token(&self) -> bool {
        matches!(self, Self::InvalidToken { .. })
    }

    /// The reason of a token refusal, or `None` for any other error.
    pub fn token_failure(&self) -> Option<TokenFailure> {
        match self {
            Self::InvalidToken { failure, .. } => Some(*failure),
            _ => None,
        }
    }
}
