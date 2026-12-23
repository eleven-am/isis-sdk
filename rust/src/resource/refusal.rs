//! The responses a resource sends for requests it refuses.

use http::StatusCode;
use http::request::Parts;

use super::Resource;
use super::credential::{Scheme, presented_scheme};
use crate::caller::Caller;
use crate::challenge::{
    CODE_INSUFFICIENT_SCOPE, CODE_INVALID_DPOP_PROOF, CODE_INVALID_TOKEN, format_challenge,
};
use crate::dpop::algorithm_names;
use crate::error::{Error, TokenFailure};
use crate::refusal::Refusal;

/// The scopes a route needs; every one must be granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    scopes: Vec<String>,
}

impl Requirement {
    /// A requirement of all of `scopes`.
    pub fn scopes<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
        }
    }

    /// The required scopes.
    pub fn names(&self) -> &[String] {
        &self.scopes
    }

    /// Whether `caller` was granted every required scope.
    pub fn is_met_by(&self, caller: &Caller) -> bool {
        self.scopes.iter().all(|scope| caller.has_scope(scope))
    }
}

impl Resource {
    /// The response for a failed [`Resource::verify`]: 503 when a check could not be made, 401
    /// with the matching challenges otherwise. `request` is the refused request, whose scheme
    /// decides which challenge a rejected token gets.
    pub fn refusal(&self, error: &Error, request: &Parts) -> Refusal {
        match error {
            Error::KeysUnavailable(_)
            | Error::IntrospectionUnavailable(_)
            | Error::ReplayUnavailable(_) => {
                Refusal::new(StatusCode::SERVICE_UNAVAILABLE, Vec::new())
            }
            Error::NoCredential => self.unauthorized(vec![
                self.challenge_line(Scheme::Bearer, &[]),
                self.challenge_line(Scheme::Dpop, &[]),
            ]),
            Error::InvalidToken {
                failure: TokenFailure::DpopProof(_),
                ..
            } => self.unauthorized(vec![
                self.challenge_line(Scheme::Dpop, &[("error", CODE_INVALID_DPOP_PROOF)]),
            ]),
            Error::InvalidToken {
                failure: TokenFailure::SenderConstrained,
                ..
            } => self.unauthorized(vec![
                self.challenge_line(Scheme::Dpop, &[("error", CODE_INVALID_TOKEN)]),
            ]),
            _ => self.unauthorized(vec![self.challenge_line(
                presented_scheme(&request.headers),
                &[("error", CODE_INVALID_TOKEN)],
            )]),
        }
    }

    /// The 403 response for a verified caller that lacks the scopes of `requirement`.
    pub fn refusal_for_scope(&self, requirement: &Requirement, request: &Parts) -> Refusal {
        let scope = requirement.scopes.join(" ");
        Refusal::new(
            StatusCode::FORBIDDEN,
            vec![self.challenge_line(
                presented_scheme(&request.headers),
                &[("error", CODE_INSUFFICIENT_SCOPE), ("scope", &scope)],
            )],
        )
    }

    /// A 401 refusal with `challenges`.
    fn unauthorized(&self, challenges: Vec<String>) -> Refusal {
        Refusal::new(StatusCode::UNAUTHORIZED, challenges)
    }

    /// One challenge for `scheme` with `parameters`, the DPoP algorithms where they apply and the
    /// protected resource metadata URL.
    fn challenge_line(&self, scheme: Scheme, parameters: &[(&str, &str)]) -> String {
        let algorithms = algorithm_names();
        let mut all = parameters.to_vec();
        if scheme == Scheme::Dpop {
            all.push(("algs", &algorithms));
        }
        all.push(("resource_metadata", &self.metadata_url));
        format_challenge(scheme.name(), &all)
    }
}
