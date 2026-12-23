//! Profiles: how an issuer's tokens are read.
//!
//! [`Profile::isis`] reads isis tokens exactly. [`Profile::standard`] reads the tokens of any
//! provider that follows RFC 9068 or issues plain JWTs, with the differences configured through
//! [`StandardProfile`].

mod rules;

use crate::error::Error;
use crate::jose::alg::{SUPPORTED, SigAlg};

pub(crate) const TYPE_ASSERTION: &str = "isis-assertion+jwt";
pub(crate) const TYPE_JWT: &str = "JWT";
pub(crate) const TYPE_ACCESS_TOKEN: &str = "at+jwt";
pub(crate) const TYPE_LOGOUT_TOKEN: &str = "logout+jwt";
const DEFAULT_GROUPS_CLAIM: &str = "groups";
const ISIS_ASSERTION_HEADER: &str = "x-isis-assertion";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Isis,
    Standard,
}

/// The audience of a `private_key_jwt` client assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AssertionAudience {
    /// The issuer identifier (RFC 7523 section 3).
    #[default]
    Issuer,
    /// The URL of the endpoint the assertion is sent to (Okta).
    Endpoint,
}

/// The settings of a standards profile. Every field has a default.
#[derive(Debug, Clone, Default)]
pub struct StandardProfile {
    /// Accepted signing algorithms. `None` takes the asymmetric algorithms discovery advertises,
    /// or only `RS256` when none are advertised. `Some` of an empty list is refused.
    pub algorithms: Option<Vec<String>>,
    /// Accepted access token `typ` values: media types such as `at+jwt`, or `JWT` for a token
    /// whose `typ` is absent, `JWT` or `application/jwt`. `None` means `["at+jwt"]`.
    pub access_token_types: Option<Vec<String>>,
    /// The `typ` of the gate assertion; empty when the profile has no gate.
    pub assertion_type: String,
    /// The header carrying the gate assertion; empty when the profile has no gate.
    pub assertion_header: String,
    /// The claim path of the groups, one object key per element. `None` means `["groups"]`.
    pub groups_claim: Option<Vec<String>>,
    /// The audience of `private_key_jwt` assertions.
    pub client_assertion_audience: AssertionAudience,
}

/// How tokens of one issuer are verified and read into a [`Caller`](crate::Caller).
///
/// Build one with [`Profile::isis`] or [`Profile::standard`]; the default for an issuer is isis.
#[derive(Debug, Clone)]
pub struct Profile {
    kind: Kind,
    algorithms: Option<Vec<SigAlg>>,
    access_token_types: Vec<String>,
    assertion_type: String,
    assertion_header: String,
    groups_path: Vec<String>,
    client_assertion_audience: AssertionAudience,
}

impl Profile {
    /// The profile that reads isis tokens exactly: RS256, `subject_type` and `credential` claims,
    /// the `isis-assertion+jwt` gate assertion in `X-Isis-Assertion`.
    pub fn isis() -> Self {
        Self {
            kind: Kind::Isis,
            algorithms: Some(vec![SigAlg::Rs256]),
            access_token_types: vec![TYPE_ACCESS_TOKEN.to_owned()],
            assertion_type: TYPE_ASSERTION.to_owned(),
            assertion_header: ISIS_ASSERTION_HEADER.to_owned(),
            groups_path: vec![DEFAULT_GROUPS_CLAIM.to_owned()],
            client_assertion_audience: AssertionAudience::Issuer,
        }
    }

    /// Builds a standards profile from `settings`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when a list is empty, an algorithm is not allowed in a
    /// profile, or only one of the assertion type and header is set.
    pub fn standard(settings: StandardProfile) -> Result<Self, Error> {
        if settings.assertion_type.is_empty() != settings.assertion_header.is_empty() {
            return Err(Error::configuration(
                "assertion_type and assertion_header must be set together",
            ));
        }
        Ok(Self {
            kind: Kind::Standard,
            algorithms: standard_algorithms(settings.algorithms)?,
            access_token_types: standard_access_token_types(settings.access_token_types)?,
            assertion_type: settings.assertion_type,
            assertion_header: settings.assertion_header.to_ascii_lowercase(),
            groups_path: standard_groups_path(settings.groups_claim)?,
            client_assertion_audience: settings.client_assertion_audience,
        })
    }

    pub(crate) fn is_standard(&self) -> bool {
        self.kind == Kind::Standard
    }

    pub(crate) fn groups_path(&self) -> &[String] {
        &self.groups_path
    }

    pub(crate) fn access_token_types(&self) -> &[String] {
        &self.access_token_types
    }

    pub(crate) fn assertion_type(&self) -> &str {
        &self.assertion_type
    }

    pub(crate) fn assertion_header(&self) -> &str {
        &self.assertion_header
    }
}

fn standard_algorithms(names: Option<Vec<String>>) -> Result<Option<Vec<SigAlg>>, Error> {
    let Some(names) = names else { return Ok(None) };
    if names.is_empty() {
        return Err(Error::configuration("algorithms must not be empty"));
    }
    names
        .iter()
        .map(|name| {
            SigAlg::parse(name)
                .filter(|algorithm| SUPPORTED.contains(algorithm))
                .ok_or_else(|| {
                    Error::configuration(format!(
                        "the signing algorithm {name:?} is not allowed in a profile"
                    ))
                })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn standard_access_token_types(types: Option<Vec<String>>) -> Result<Vec<String>, Error> {
    match types {
        None => Ok(vec![TYPE_ACCESS_TOKEN.to_owned()]),
        Some(types) if types.is_empty() => {
            Err(Error::configuration("access_token_types must not be empty"))
        }
        Some(types) if types.iter().any(|name| name.trim().is_empty()) => Err(
            Error::configuration("access_token_types cannot contain an empty type"),
        ),
        Some(types) => Ok(types),
    }
}

fn standard_groups_path(path: Option<Vec<String>>) -> Result<Vec<String>, Error> {
    match path {
        None => Ok(vec![DEFAULT_GROUPS_CLAIM.to_owned()]),
        Some(path) if path.is_empty() => {
            Err(Error::configuration("groups_claim needs at least one name"))
        }
        Some(path) if path.iter().any(String::is_empty) => Err(Error::configuration(
            "a groups_claim path cannot contain an empty name",
        )),
        Some(path) => Ok(path),
    }
}
