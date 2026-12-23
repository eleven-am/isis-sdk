//! The token endpoint: requests to it and the tokens it returns.

use std::time::{Duration, SystemTime};

use http::StatusCode;
use serde::Deserialize;

use crate::client_auth::ClientAuth;
use crate::endpoint::Endpoint;
use crate::error::{Error, OAuthError};
use crate::form::Form;
use crate::issuer::Issuer;

/// The scheme in which an access token must be presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenType {
    /// A bearer token (RFC 6750).
    Bearer,
    /// A DPoP-bound token (RFC 9449).
    DPoP,
}

impl TokenType {
    fn parse(declared: &str) -> Option<Self> {
        if declared.eq_ignore_ascii_case("Bearer") {
            Some(Self::Bearer)
        } else if declared.eq_ignore_ascii_case("DPoP") {
            Some(Self::DPoP)
        } else {
            None
        }
    }
}

/// The tokens a token endpoint issued.
#[derive(Clone, PartialEq, Eq)]
pub struct Tokens {
    /// The access token.
    pub access_token: String,
    /// How the access token must be presented.
    pub token_type: TokenType,
    /// The refresh token; empty when none was issued.
    pub refresh_token: String,
    /// When the access token expires; `None` when the response gave no lifetime.
    pub expires_at: Option<SystemTime>,
    /// The scopes the response lists.
    pub scopes: Vec<String>,
    /// The ID token; empty when none was issued.
    pub id_token: String,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Tokens")
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    token_type: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    id_token: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    expires_in: i64,
}

impl Issuer {
    /// The token endpoint, called as `client_id`.
    pub(crate) fn token_endpoint(
        &self,
        client_id: &str,
        auth: ClientAuth,
    ) -> Result<Endpoint, Error> {
        let metadata = self.metadata();
        if metadata.token_endpoint.is_empty() {
            return Err(Error::configuration(
                "the issuer metadata has no token_endpoint",
            ));
        }
        Ok(Endpoint::new(
            self,
            &metadata.token_endpoint,
            client_id,
            auth,
            &metadata.token_endpoint_auth_methods,
        ))
    }
}

fn invalid_response(status: StatusCode) -> Error {
    Error::OAuth(OAuthError {
        status: status.as_u16(),
        ..OAuthError::new("invalid_response", "the token response is not valid")
    })
}

impl Endpoint {
    /// Posts `form` to the token endpoint and reads the tokens of the answer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OAuth`] for an error answer or an answer that is not a usable token
    /// response, and the errors of [`Endpoint::post`].
    pub(crate) async fn token(&self, form: Form) -> Result<Tokens, Error> {
        let response = self.post(form).await?;
        if response.status != StatusCode::OK {
            return Err(Error::OAuth(response.failure()));
        }
        let decoded: TokenResponse = serde_json::from_slice(&response.body)
            .map_err(|_| invalid_response(response.status))?;
        let token_type = TokenType::parse(&decoded.token_type)
            .filter(|_| !decoded.access_token.is_empty())
            .ok_or_else(|| invalid_response(response.status))?;
        let expires_at = u64::try_from(decoded.expires_in)
            .ok()
            .filter(|seconds| *seconds > 0)
            .map(|seconds| self.now() + Duration::from_secs(seconds));
        Ok(Tokens {
            access_token: decoded.access_token,
            token_type,
            refresh_token: decoded.refresh_token,
            expires_at,
            scopes: decoded
                .scope
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            id_token: decoded.id_token,
        })
    }
}
