//! The UserInfo endpoint (OpenID Connect Core section 5.3).

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::App;
use crate::caller::{CallerClaims, Person};
use crate::challenge::parse_challenge;
use crate::error::{Error, OAuthError};
use crate::http_client::send_limited;

/// What the issuer says about a person.
#[derive(Debug, Clone, PartialEq)]
pub struct UserInfo {
    /// The `sub` claim, which is the subject the caller asked about.
    pub subject: String,
    /// The profile claims; `None` when the issuer states none.
    pub person: Option<Person>,
    /// The groups of the person.
    pub groups: Vec<String>,
    /// Whether the groups claim was present, even when empty.
    pub groups_stated: bool,
    claims: Map<String, Value>,
}

impl UserInfo {
    /// The claims exactly as the issuer sent them.
    pub fn raw_claims(&self) -> &Map<String, Value> {
        &self.claims
    }

    /// Decodes the claims into `T`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the claims do not fit `T`.
    pub fn claims<T: DeserializeOwned>(&self) -> Result<T, Error> {
        serde_json::from_value(Value::Object(self.claims.clone())).map_err(|error| {
            Error::configuration(format!("the claims do not fit the requested type: {error}"))
        })
    }
}

fn invalid_response(description: &str, status: StatusCode) -> Error {
    Error::OAuth(OAuthError {
        status: status.as_u16(),
        ..OAuthError::new("invalid_response", description)
    })
}

impl App {
    /// Reads the UserInfo of the holder of `access_token`, which must be about `expected_subject`:
    /// the `sub` of the ID token, so one person's profile is never taken for another's.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoUserInfo`] when the issuer has no UserInfo endpoint,
    /// [`Error::SubjectMismatch`] for another subject, and [`Error::OAuth`] when the issuer
    /// refuses the token or answers with something that is not a JSON claim set.
    pub async fn user_info(
        &self,
        access_token: &str,
        expected_subject: &str,
    ) -> Result<UserInfo, Error> {
        if access_token.is_empty() || expected_subject.is_empty() {
            return Err(Error::configuration(
                "an access token and the expected subject are required",
            ));
        }
        let endpoint = &self.issuer.metadata().userinfo_endpoint;
        if endpoint.is_empty() {
            return Err(Error::NoUserInfo);
        }
        let payload = self.request_user_info(endpoint, access_token).await?;
        let profile = self.issuer.profile();
        let claims = CallerClaims::decode(profile, payload)?;
        if claims.subject().is_empty() {
            return Err(invalid_response(
                "the UserInfo response has no sub",
                StatusCode::OK,
            ));
        }
        if claims.subject() != expected_subject {
            return Err(Error::SubjectMismatch);
        }
        let (groups, groups_stated) = claims.groups();
        Ok(UserInfo {
            subject: claims.subject().to_owned(),
            person: claims.person(profile)?,
            groups: groups.to_vec(),
            groups_stated,
            claims: claims.payload().as_ref().clone(),
        })
    }

    async fn request_user_info(
        &self,
        endpoint: &str,
        access_token: &str,
    ) -> Result<Map<String, Value>, Error> {
        let bearer = HeaderValue::from_str(&format!("Bearer {access_token}"))
            .map_err(|_| Error::configuration("the access token is not a header value"))?;
        let request = Request::builder()
            .method(Method::GET)
            .uri(endpoint)
            .header(AUTHORIZATION, bearer)
            .header(ACCEPT, "application/json")
            .body(bytes::Bytes::new())
            .map_err(|error| Error::configuration(error.to_string()))?;
        let response = send_limited(self.issuer.http(), request).await?;
        let status = response.status();
        if status != StatusCode::OK {
            let mut failure = parse_challenge(response.headers()).unwrap_or_else(|| {
                OAuthError::new(
                    "invalid_response",
                    "the UserInfo request was refused without a challenge",
                )
            });
            failure.status = status.as_u16();
            return Err(Error::OAuth(failure));
        }
        let media_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(|media| media.trim().to_ascii_lowercase());
        if media_type.as_deref() != Some("application/json") {
            return Err(invalid_response(
                "the UserInfo response is not JSON",
                status,
            ));
        }
        match serde_json::from_slice(response.body()) {
            Ok(Value::Object(claims)) => Ok(claims),
            _ => Err(Error::malformed("the UserInfo response is not a claim set")),
        }
    }
}
