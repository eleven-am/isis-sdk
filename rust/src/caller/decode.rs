//! Reading the claims of a verified token into a [`Caller`].

use std::sync::Arc;
use std::time::SystemTime;

use serde_json::{Map, Value};

use super::members::{
    email_verified, fields, instant, named_scopes, nested_text, numeric_date, present,
    profile_text, text, text_list,
};
use super::{Caller, Credential, Person, Service, SubjectKind, groups_at};
use crate::error::Error;
use crate::profile::Profile;

const CREDENTIAL_EXPIRY_RANGE: std::ops::RangeInclusive<f64> =
    -62_135_596_800.0..=253_402_300_799.0;

/// The caller-relevant claims of a verified payload, with the type rules of the contract applied.
pub(crate) struct CallerClaims {
    subject: String,
    credential: String,
    client_id: String,
    subject_type: String,
    scope: Option<Value>,
    scope_list: Option<Value>,
    groups: Vec<String>,
    groups_stated: bool,
    email: String,
    email_verified: bool,
    name: String,
    username: Option<Value>,
    given_name: String,
    family_name: String,
    picture: String,
    service_name: String,
    service_slug: String,
    owner_id: String,
    actor: String,
    token_id: String,
    expires: Option<f64>,
    auth_time: Option<f64>,
    acr: String,
    amr: Vec<String>,
    thumbprint: String,
    payload: Arc<Map<String, Value>>,
}

impl CallerClaims {
    /// Reads `payload` under `profile`.
    pub(crate) fn decode(profile: &Profile, payload: Map<String, Value>) -> Result<Self, Error> {
        let (groups, groups_stated) =
            groups_at(&payload, profile.groups_path(), profile.is_standard())?;
        let thumbprint = nested_text(&payload, "cnf", "jkt")?;
        if matches!(payload.get("cnf"), Some(Value::Object(_))) && thumbprint.is_empty() {
            return Err(Error::malformed("cnf must carry a jkt"));
        }
        Ok(Self {
            subject: text(&payload, "sub")?,
            credential: text(&payload, "credential")?,
            client_id: text(&payload, "client_id")?,
            subject_type: text(&payload, "subject_type")?,
            scope: payload.get("scope").cloned(),
            scope_list: payload.get("scp").cloned(),
            groups,
            groups_stated,
            email: profile_text(&payload, "email"),
            email_verified: email_verified(&payload)?,
            name: profile_text(&payload, "name"),
            username: payload.get("preferred_username").cloned(),
            given_name: profile_text(&payload, "given_name"),
            family_name: profile_text(&payload, "family_name"),
            picture: profile_text(&payload, "picture"),
            service_name: text(&payload, "service_name")?,
            service_slug: text(&payload, "service_slug")?,
            owner_id: text(&payload, "owner_id")?,
            actor: nested_text(&payload, "act", "sub")?,
            token_id: text(&payload, "jti")?,
            expires: numeric_date(&payload, "exp")?,
            auth_time: numeric_date(&payload, "auth_time")?,
            acr: text(&payload, "acr")?,
            amr: text_list(&payload, "amr")?,
            thumbprint,
            payload: Arc::new(payload),
        })
    }

    /// The thumbprint of the key the token is bound to (`cnf.jkt`); empty for a bearer token.
    pub(crate) fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// The `sub` claim, empty when absent.
    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }

    /// The groups and whether the claim was stated.
    pub(crate) fn groups(&self) -> (&[String], bool) {
        (&self.groups, self.groups_stated)
    }

    /// The claims exactly as received.
    pub(crate) fn payload(&self) -> &Arc<Map<String, Value>> {
        &self.payload
    }

    /// The `auth_time` claim in seconds, `None` when absent or zero.
    pub(crate) fn auth_time(&self) -> Option<f64> {
        self.auth_time
    }

    /// The `acr` claim, empty when absent.
    pub(crate) fn acr(&self) -> &str {
        &self.acr
    }

    /// Reads the claims as those of a person who just signed in to `client_id`: a session of a
    /// user of that client, with no scopes and no expiry of its own.
    pub(crate) fn for_sign_in(mut self, client_id: &str) -> Self {
        self.credential = "session".to_owned();
        self.subject_type = "user".to_owned();
        self.client_id = client_id.to_owned();
        self.scope = None;
        self.scope_list = None;
        self.expires = None;
        self
    }

    /// Whether the payload carries a claim only an ID token has (`nonce`, `at_hash`, `c_hash`).
    pub(crate) fn carries_identity_token_claims(&self) -> bool {
        ["nonce", "at_hash", "c_hash"].iter().any(|name| {
            self.payload
                .get(*name)
                .is_some_and(|value| !value.is_null())
        })
    }

    /// Builds the caller. `fallback` is the credential assumed when the claims do not state one
    /// under the isis profile, and always the credential under a standards profile.
    pub(crate) fn caller(
        self,
        profile: &Profile,
        fallback: Option<Credential>,
    ) -> Result<Caller, Error> {
        let (kind, credential) = self.identity(profile, fallback)?;
        if self.subject.is_empty() {
            return Err(Error::malformed("sub is required"));
        }
        let scopes = self.scopes(profile)?;
        let credential_expires = self.credential_expiry(profile)?;
        let (service, person) = if kind == SubjectKind::Service {
            (Some(self.service(profile)), None)
        } else {
            (None, self.person(profile)?)
        };
        Ok(Caller {
            isis_gate_verified: false,
            subject: self.subject,
            kind,
            credential,
            client_id: self.client_id,
            scopes,
            groups: self.groups,
            groups_stated: self.groups_stated,
            person,
            service,
            actor: self.actor,
            token_id: self.token_id,
            expires: instant(self.expires)?,
            auth_time: instant(self.auth_time)?,
            credential_expires,
            passkey_confirmed_at: None,
            confirmation_issuer: None,
            acr: self.acr,
            amr: self.amr,
            claims: self.payload,
        })
    }

    /// The `credential_exp` claim, which only the isis profile defines: `None` when absent, zero or
    /// under a standards profile, truncated to seconds (a result of zero is unknown too), and
    /// malformed unless it is a number within years 1 to 9999.
    fn credential_expiry(&self, profile: &Profile) -> Result<Option<SystemTime>, Error> {
        if profile.is_standard() {
            return Ok(None);
        }
        let seconds = numeric_date(&self.payload, "credential_exp")?
            .map(f64::trunc)
            .filter(|seconds| *seconds != 0.0);
        if seconds.is_some_and(|seconds| !CREDENTIAL_EXPIRY_RANGE.contains(&seconds)) {
            return Err(Error::malformed("credential_exp is out of range"));
        }
        instant(seconds)
    }

    fn identity(
        &self,
        profile: &Profile,
        fallback: Option<Credential>,
    ) -> Result<(SubjectKind, Credential), Error> {
        if profile.is_standard() {
            let kind = if !self.client_id.is_empty() && self.subject == self.client_id {
                SubjectKind::Service
            } else {
                SubjectKind::User
            };
            return Ok((
                kind,
                fallback.ok_or_else(|| Error::malformed("credential is required"))?,
            ));
        }
        let kind = match self.subject_type.as_str() {
            "" => return Err(Error::malformed("subject_type is required")),
            "user" => SubjectKind::User,
            "service" => SubjectKind::Service,
            other => return Err(Error::malformed(format!("unknown subject_type {other:?}"))),
        };
        let credential = match self.credential.as_str() {
            "" => fallback.ok_or_else(|| Error::malformed("credential is required"))?,
            "session" => Credential::Session,
            "user_key" => Credential::UserKey,
            "oauth" => Credential::Oauth,
            other => return Err(Error::malformed(format!("unknown credential {other:?}"))),
        };
        Ok((kind, credential))
    }

    fn scopes(&self, profile: &Profile) -> Result<Vec<String>, Error> {
        if !profile.is_standard() {
            return match present(&self.scope) {
                None => Ok(Vec::new()),
                Some(Value::String(scopes)) => Ok(fields(scopes)),
                Some(_) => Err(Error::malformed("scope must be a string")),
            };
        }
        if let Some(scope) = present(&self.scope) {
            match scope {
                Value::String(scopes) if !scopes.is_empty() => return Ok(fields(scopes)),
                Value::String(_) => {}
                other => return named_scopes("scope", other),
            }
        }
        match present(&self.scope_list) {
            None => Ok(Vec::new()),
            Some(Value::String(scopes)) => Ok(fields(scopes)),
            Some(other) => named_scopes("scp", other),
        }
    }

    fn service(&self, profile: &Profile) -> Service {
        if profile.is_standard() {
            return Service::default();
        }
        Service {
            name: self.service_name.clone(),
            slug: self.service_slug.clone(),
            owner_id: self.owner_id.clone(),
        }
    }

    /// The person profile claims, `None` when there are none.
    pub(crate) fn person(&self, profile: &Profile) -> Result<Option<Person>, Error> {
        let person = Person {
            email: self.email.clone(),
            email_verified: self.email_verified,
            name: profile.display_name(&self.name, self.username.as_ref())?,
            given_name: self.given_name.clone(),
            family_name: self.family_name.clone(),
            picture: self.picture.clone(),
        };
        Ok((person != Person::default()).then_some(person))
    }
}
