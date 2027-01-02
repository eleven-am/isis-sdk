//! The verified identity behind a request.

mod amr;
mod decode;
mod gate_confirmation;
mod groups;
pub(crate) mod members;

use std::sync::Arc;
use std::time::SystemTime;

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::error::Error;

pub use amr::{AMR_MULTI_FACTOR, AMR_ONE_TIME_PASSWORD, AMR_PASSWORD, AMR_PROOF_OF_POSSESSION};
pub(crate) use decode::CallerClaims;
pub(crate) use groups::groups_at;

/// Whether the subject of a token is a person or a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectKind {
    /// A person.
    User,
    /// A service account or confidential client.
    Service,
}

/// How the subject proved its identity to the issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    /// An interactive session.
    Session,
    /// A key issued to a user.
    UserKey,
    /// An OAuth grant.
    Oauth,
}

impl Credential {
    /// The spelling of the credential in the `credential` claim.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::UserKey => "user_key",
            Self::Oauth => "oauth",
        }
    }
}

/// The profile of a person subject. Empty strings mean the claim was not present.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Person {
    /// The email address.
    pub email: String,
    /// Whether the issuer verified the email address.
    pub email_verified: bool,
    /// The display name.
    pub name: String,
    /// The given name.
    pub given_name: String,
    /// The family name.
    pub family_name: String,
    /// The URL of the profile picture.
    pub picture: String,
}

/// The description of a service subject. Empty under a standards profile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Service {
    /// The service name.
    pub name: String,
    /// The service slug.
    pub slug: String,
    /// The identifier of the user who owns the service.
    pub owner_id: String,
}

/// A verified caller: who made the request and what they may do.
///
/// Strings are empty and lists are empty when the token does not state them; use
/// [`Caller::raw_claims`] to see whether a claim was present.
#[derive(Debug, Clone, PartialEq)]
pub struct Caller {
    /// The `sub` claim.
    pub subject: String,
    /// Whether the subject is a person or a service.
    pub kind: SubjectKind,
    /// How the subject authenticated.
    pub credential: Credential,
    /// The `client_id` claim.
    pub client_id: String,
    /// The granted scopes.
    pub scopes: Vec<String>,
    /// The groups of the subject; empty when none are stated.
    pub groups: Vec<String>,
    /// Whether the groups claim was present, even when empty.
    pub groups_stated: bool,
    /// The person profile, for a user with any profile claim.
    pub person: Option<Person>,
    /// The service description, for a service.
    pub service: Option<Service>,
    /// The `sub` of the `act` claim, when someone acts for the subject.
    pub actor: String,
    /// The `jti` claim.
    pub token_id: String,
    /// The `exp` claim.
    pub expires: Option<SystemTime>,
    /// The `auth_time` claim.
    pub auth_time: Option<SystemTime>,
    /// The `acr` claim.
    pub acr: String,
    /// The `amr` claim: the RFC 8176 authentication method references of the sign-in. Empty when the
    /// token carries none, as access tokens and gate assertions do.
    pub amr: Vec<String>,
    /// The latest moment a gate assertion allows the credential to be trusted without asking isis
    /// again, from the `credential_exp` claim. isis sends it only in gate assertions; `None` means
    /// unknown (an older isis, an access token, or a standards profile).
    pub credential_expires: Option<SystemTime>,
    /// The live passkey confirmation from a verified Isis gate assertion.
    pub passkey_confirmed_at: Option<SystemTime>,
    pub(crate) confirmation_issuer: Option<String>,
    pub(crate) isis_gate_verified: bool,
    pub(crate) claims: Arc<Map<String, Value>>,
}

impl Caller {
    /// A caller with the given identity and no other claims; set the public fields for the rest.
    /// Used to describe a caller to the `testing` helpers.
    pub fn new(subject: &str, kind: SubjectKind, credential: Credential) -> Self {
        Self {
            subject: subject.to_owned(),
            kind,
            credential,
            client_id: String::new(),
            scopes: Vec::new(),
            groups: Vec::new(),
            groups_stated: false,
            person: None,
            service: None,
            actor: String::new(),
            token_id: String::new(),
            expires: None,
            auth_time: None,
            acr: String::new(),
            amr: Vec::new(),
            credential_expires: None,
            passkey_confirmed_at: None,
            confirmation_issuer: None,
            isis_gate_verified: false,
            claims: Arc::new(Map::new()),
        }
    }

    /// Whether `scope` was granted.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|granted| granted == scope)
    }

    /// Whether the caller is a member of the group named `name`.
    pub fn has_group(&self, name: &str) -> bool {
        self.groups.iter().any(|group| group == name)
    }

    /// The verified claims exactly as the token carried them.
    pub fn raw_claims(&self) -> &Map<String, Value> {
        &self.claims
    }

    /// Decodes the verified claims into `T`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the claims do not fit `T`.
    pub fn claims<T: DeserializeOwned>(&self) -> Result<T, Error> {
        serde_json::from_value(Value::Object(self.claims.as_ref().clone())).map_err(|error| {
            Error::configuration(format!("the claims do not fit the requested type: {error}"))
        })
    }
}
