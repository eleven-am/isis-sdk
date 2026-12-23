//! Reading the claims of a verified token into a [`Caller`].

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use super::{Caller, Credential, Person, Service, SubjectKind, groups_at};
use crate::error::Error;
use crate::profile::Profile;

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
    thumbprint: String,
    payload: Arc<Map<String, Value>>,
}

fn text(payload: &Map<String, Value>, name: &str) -> Result<String, Error> {
    match payload.get(name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(Error::malformed(format!("{name} must be a string"))),
    }
}

fn numeric_date(payload: &Map<String, Value>, name: &str) -> Result<Option<f64>, Error> {
    match payload.get(name) {
        None => Ok(None),
        Some(Value::Number(value)) => Ok(value.as_f64().filter(|seconds| *seconds != 0.0)),
        Some(_) => Err(Error::malformed(format!("{name} must be a number"))),
    }
}

fn email_verified(payload: &Map<String, Value>) -> Result<bool, Error> {
    match payload.get("email_verified") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        Some(Value::String(flag)) if flag == "true" => Ok(true),
        Some(Value::String(flag)) if flag == "false" => Ok(false),
        Some(_) => Err(Error::malformed("email_verified must be a boolean")),
    }
}

fn nested_text(payload: &Map<String, Value>, claim: &str, member: &str) -> Result<String, Error> {
    match payload.get(claim) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::Object(inner)) => text(inner, member),
        Some(_) => Err(Error::malformed(format!("{claim} must be an object"))),
    }
}

/// Converts seconds since the Unix epoch, with millisecond precision, to a point in time.
pub(crate) fn from_unix_seconds(seconds: f64) -> Option<SystemTime> {
    if !seconds.is_finite() || seconds.abs() > 1e12 {
        return None;
    }
    let offset = Duration::from_millis((seconds.abs() * 1000.0) as u64);
    if seconds >= 0.0 {
        UNIX_EPOCH.checked_add(offset)
    } else {
        UNIX_EPOCH.checked_sub(offset)
    }
}

fn instant(seconds: Option<f64>) -> Result<Option<SystemTime>, Error> {
    seconds
        .map(|seconds| {
            from_unix_seconds(seconds)
                .ok_or_else(|| Error::malformed("a time claim is out of range"))
        })
        .transpose()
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
            email: text(&payload, "email")?,
            email_verified: email_verified(&payload)?,
            name: text(&payload, "name")?,
            username: payload.get("preferred_username").cloned(),
            given_name: text(&payload, "given_name")?,
            family_name: text(&payload, "family_name")?,
            picture: text(&payload, "picture")?,
            service_name: text(&payload, "service_name")?,
            service_slug: text(&payload, "service_slug")?,
            owner_id: text(&payload, "owner_id")?,
            actor: nested_text(&payload, "act", "sub")?,
            token_id: text(&payload, "jti")?,
            expires: numeric_date(&payload, "exp")?,
            auth_time: numeric_date(&payload, "auth_time")?,
            acr: text(&payload, "acr")?,
            thumbprint,
            payload: Arc::new(payload),
        })
    }

    /// The thumbprint of the key the token is bound to (`cnf.jkt`); empty for a bearer token.
    pub(crate) fn thumbprint(&self) -> &str {
        &self.thumbprint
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
        let (service, person) = if kind == SubjectKind::Service {
            (Some(self.service(profile)), None)
        } else {
            (None, self.person(profile)?)
        };
        Ok(Caller {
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
            acr: self.acr,
            claims: self.payload,
        })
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

    fn person(&self, profile: &Profile) -> Result<Option<Person>, Error> {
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

fn present(value: &Option<Value>) -> Option<&Value> {
    value.as_ref().filter(|value| !value.is_null())
}

fn fields(scopes: &str) -> Vec<String> {
    scopes.split_whitespace().map(str::to_owned).collect()
}

fn named_scopes(claim: &str, value: &Value) -> Result<Vec<String>, Error> {
    let Value::Array(members) = value else {
        return Err(Error::malformed(format!(
            "{claim} is neither a list nor a string"
        )));
    };
    members
        .iter()
        .map(|member| match member {
            Value::String(scope) => Ok(scope.clone()),
            _ => Err(Error::malformed(format!(
                "{claim} holds a member that is not a string"
            ))),
        })
        .collect()
}
