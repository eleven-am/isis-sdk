//! The error types returned by every role of the SDK.
//!
//! One [`Error`] enum covers all failures; token and DPoP proof rejections carry a
//! [`TokenFailure`] that names the exact reason.

use std::fmt;
use std::time::Duration;

mod token;

pub use token::{ProofReason, TokenFailure};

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
    /// The subject of a UserInfo response or a refreshed ID token is not the expected subject.
    #[error("isis: the subject is not the expected subject")]
    SubjectMismatch,
    /// A request target is outside the resource it is sent for.
    #[error("isis: the request target is outside the resource")]
    TargetOutsideResource,
    /// The peer of a request is not inside the gate's trusted proxies.
    #[error("isis: the request did not come from a trusted proxy")]
    UntrustedSource,
    /// A session request carries an `Origin` the gate does not allow.
    #[error("isis: a session request came from another origin")]
    CrossOrigin,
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
