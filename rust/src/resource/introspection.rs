//! Token introspection (RFC 7662) for resources that accept opaque tokens or want a live check.

use bytes::Bytes;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{Introspection, Resource};
use crate::caller::CallerClaims;
use crate::endpoint::Endpoint;
use crate::error::{Error, TokenFailure};
use crate::form::Form;
use crate::issuer::Issuer;

/// The `aud` of an introspection response: one audience or a list.
#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

/// The members of an introspection response the resource checks itself.
#[derive(Deserialize)]
struct Introspected {
    #[serde(default)]
    active: bool,
    iss: Option<String>,
    aud: Option<Audience>,
    #[serde(default)]
    token_type: String,
}

impl Introspected {
    /// Whether `expected` is among the audiences.
    fn names_audience(&self, expected: &str) -> bool {
        match &self.aud {
            Some(Audience::One(single)) => single == expected,
            Some(Audience::Many(members)) => members.iter().any(|member| member == expected),
            None => false,
        }
    }

    /// Whether the response declares the token a DPoP token.
    fn declares_dpop(&self) -> bool {
        self.token_type.eq_ignore_ascii_case("DPoP")
    }
}

impl Issuer {
    /// The authenticated introspection endpoint for `config`.
    pub(super) fn introspection_endpoint(&self, config: Introspection) -> Result<Endpoint, Error> {
        let metadata = self.metadata();
        if config.client_id.is_empty() {
            return Err(Error::configuration(
                "introspection needs a client_id and client authentication",
            ));
        }
        if metadata.introspection_endpoint.is_empty() {
            return Err(Error::configuration(
                "the issuer does not advertise an introspection_endpoint",
            ));
        }
        if !config.auth.is_confidential() {
            return Err(Error::configuration(
                "a public client cannot authenticate to the introspection endpoint",
            ));
        }
        config.auth.validate()?;
        let methods = if metadata.introspection_endpoint_auth_methods.is_empty() {
            &metadata.token_endpoint_auth_methods
        } else {
            &metadata.introspection_endpoint_auth_methods
        };
        Ok(Endpoint::new(
            self,
            &metadata.introspection_endpoint,
            &config.client_id,
            config.auth,
            methods,
        ))
    }
}

/// An introspection that could not be completed.
fn unavailable(detail: impl std::fmt::Display) -> Error {
    Error::IntrospectionUnavailable(detail.to_string())
}

impl Resource {
    /// Asks the issuer about `token` and reads the active response into caller claims.
    pub(super) async fn introspect(
        &self,
        endpoint: &Endpoint,
        token: &str,
    ) -> Result<CallerClaims, Error> {
        if self.inactive.contains(token, self.issuer.now()) {
            return Err(Error::token(TokenFailure::Inactive, ""));
        }
        let form = Form::from([
            ("token".to_owned(), token.to_owned()),
            ("token_type_hint".to_owned(), "access_token".to_owned()),
        ]);
        let response = endpoint.post(form).await.map_err(unavailable)?;
        if response.status != StatusCode::OK {
            return Err(unavailable(response.failure()));
        }
        let decoded = decode(&response.body)?;
        if !decoded.checked.active {
            self.inactive.add(token, self.issuer.now());
            return Err(Error::token(TokenFailure::Inactive, ""));
        }
        let profile = self.issuer.profile();
        profile.check_introspection_issuer(decoded.checked.iss.as_deref(), self.issuer.url())?;
        if !decoded.checked.names_audience(&self.audience) {
            return Err(Error::token(TokenFailure::WrongAudience, ""));
        }
        let claims = CallerClaims::decode(profile, decoded.claims)?;
        if decoded.checked.declares_dpop() != !claims.thumbprint().is_empty() {
            return Err(Error::token(TokenFailure::BindingDisagrees, ""));
        }
        Ok(claims)
    }
}

/// An introspection response read twice: the members the resource checks, and every claim.
struct Decoded {
    checked: Introspected,
    claims: Map<String, Value>,
}

/// Reads an introspection body both as the checked members and as the full claim set.
fn decode(body: &Bytes) -> Result<Decoded, Error> {
    let unreadable = || unavailable("unreadable response");
    let value: Value = serde_json::from_slice(body).map_err(|_| unreadable())?;
    let introspected = Introspected::deserialize(&value).map_err(|_| unreadable())?;
    match value {
        Value::Object(claims) => Ok(Decoded {
            checked: introspected,
            claims,
        }),
        _ => Err(unreadable()),
    }
}
