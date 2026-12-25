//! Token minting for the fake issuer.

use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use super::FakeIssuer;
use crate::caller::Caller;
use crate::error::Error;

/// The `typ` of an access token.
pub const TYPE_ACCESS_TOKEN: &str = crate::profile::TYPE_ACCESS_TOKEN;

/// The `typ` of an isis gate assertion.
pub const TYPE_ASSERTION: &str = crate::profile::TYPE_ASSERTION;

impl FakeIssuer {
    /// The registered claims of a token for `audience` valid for `lifetime` from now: `iss`,
    /// `aud`, `iat`, `nbf`, `exp` and a random `jti`.
    pub fn standard_claims(&self, audience: &str, lifetime: Duration) -> Map<String, Value> {
        let now = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let mut claims = Map::new();
        claims.insert("iss".to_owned(), json!(self.url()));
        claims.insert("aud".to_owned(), json!(audience));
        claims.insert("iat".to_owned(), json!(now));
        claims.insert("nbf".to_owned(), json!(now));
        claims.insert("exp".to_owned(), json!(now + lifetime.as_secs()));
        claims.insert(
            "jti".to_owned(),
            json!(format!("{:x}", now ^ u64::from(rand_word()))),
        );
        claims
    }

    /// Signs `claims` as a JWT of `token_type` with the issuer's key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when signing fails.
    pub fn sign(&self, token_type: &str, claims: Map<String, Value>) -> Result<String, Error> {
        self.signing_key()
            .sign_jws(token_type, false, &Value::Object(claims))
    }

    /// Signs `claims` like [`Self::sign`], with a `crit` header member.
    #[cfg(test)]
    pub(crate) fn sign_critical(
        &self,
        token_type: &str,
        claims: Map<String, Value>,
    ) -> Result<String, Error> {
        self.signing_key()
            .sign_jws_critical(token_type, false, &Value::Object(claims))
    }

    /// An isis gate assertion for `caller`, addressed to `audience`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when signing fails.
    pub fn assertion_for(&self, audience: &str, caller: &Caller) -> Result<String, Error> {
        let mut claims = self.standard_claims(audience, Duration::from_secs(60));
        caller_claims(&mut claims, caller);
        self.sign(TYPE_ASSERTION, claims)
    }

    /// An assertion like [`FakeIssuer::assertion_for`] that also carries the `htm` and `htu`
    /// claims of the request it is minted for, as current isis servers sign them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when signing fails.
    pub fn assertion_bound_to(
        &self,
        audience: &str,
        caller: &Caller,
        method: &str,
        url: &str,
    ) -> Result<String, Error> {
        let mut claims = self.standard_claims(audience, Duration::from_secs(60));
        caller_claims(&mut claims, caller);
        claims.insert("htm".to_owned(), json!(method));
        claims.insert("htu".to_owned(), json!(url));
        self.sign(TYPE_ASSERTION, claims)
    }

    /// An access token for `caller` addressed to `audience`, bound to the DPoP key with
    /// `thumbprint` when one is given.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when signing fails.
    pub fn access_token_for(
        &self,
        audience: &str,
        caller: &Caller,
        thumbprint: Option<&str>,
    ) -> Result<String, Error> {
        let mut claims = self.standard_claims(audience, Duration::from_secs(300));
        caller_claims(&mut claims, caller);
        if let Some(thumbprint) = thumbprint {
            claims.insert("cnf".to_owned(), json!({ "jkt": thumbprint }));
        }
        self.sign(TYPE_ACCESS_TOKEN, claims)
    }
}

fn rand_word() -> u32 {
    let mut bytes = [0_u8; 4];
    let _ = aws_lc_rs::rand::fill(&mut bytes);
    u32::from_le_bytes(bytes)
}

fn set_unless_empty(claims: &mut Map<String, Value>, name: &str, value: &str) {
    if !value.is_empty() {
        claims.insert(name.to_owned(), json!(value));
    }
}

/// Writes the identity claims of `caller` into `claims`, as isis issues them.
pub(super) fn caller_claims(claims: &mut Map<String, Value>, caller: &Caller) {
    let kind = match caller.kind {
        crate::SubjectKind::User => "user",
        crate::SubjectKind::Service => "service",
    };
    claims.insert("sub".to_owned(), json!(caller.subject));
    claims.insert("credential".to_owned(), json!(caller.credential.as_str()));
    claims.insert("subject_type".to_owned(), json!(kind));
    set_unless_empty(claims, "client_id", &caller.client_id);
    let mut scopes = caller.scopes.clone();
    scopes.sort();
    set_unless_empty(claims, "scope", &scopes.join(" "));
    if !caller.groups.is_empty() {
        claims.insert("groups".to_owned(), json!(caller.groups));
    }
    if !caller.amr.is_empty() {
        claims.insert("amr".to_owned(), json!(caller.amr));
    }
    if !caller.actor.is_empty() {
        claims.insert("act".to_owned(), json!({ "sub": caller.actor }));
    }
    if let Some(person) = &caller.person {
        set_unless_empty(claims, "email", &person.email);
        claims.insert("email_verified".to_owned(), json!(person.email_verified));
        set_unless_empty(claims, "name", &person.name);
        set_unless_empty(claims, "given_name", &person.given_name);
        set_unless_empty(claims, "family_name", &person.family_name);
        set_unless_empty(claims, "picture", &person.picture);
    }
    if let Some(deadline) = caller.credential_expires
        && let Ok(since_epoch) = deadline.duration_since(std::time::UNIX_EPOCH)
    {
        claims.insert("credential_exp".to_owned(), json!(since_epoch.as_secs()));
    }
    if let Some(service) = &caller.service {
        set_unless_empty(claims, "service_name", &service.name);
        set_unless_empty(claims, "service_slug", &service.slug);
        set_unless_empty(claims, "owner_id", &service.owner_id);
    }
}
