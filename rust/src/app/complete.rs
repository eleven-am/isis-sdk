//! Finishing a sign-in on the callback.

use http::header::HeaderMap;
use http::request::Parts;
use serde_json::{Map, Value};

use super::flow::{Flow, cookie_value};
use super::id_token::same_text;
use super::{App, SignedIn, append_cookie};
use crate::caller::{CallerClaims, Credential};
use crate::error::{Error, OAuthError};
use crate::form::Form;
use crate::token_endpoint::Tokens;

/// The members of the authorization response.
struct Response {
    members: Vec<(String, String)>,
}

impl Response {
    fn of(request: &Parts) -> Self {
        Self {
            members: form_urlencoded::parse(request.uri.query().unwrap_or("").as_bytes())
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect(),
        }
    }

    fn first(&self, name: &str) -> Option<&str> {
        self.members
            .iter()
            .find(|(member, _)| member == name)
            .map(|(_, value)| value.as_str())
    }
}

impl App {
    /// Finishes the sign-in the callback `request` answers: checks the flow cookie, the state and
    /// the issuer, exchanges the code, verifies the ID token and returns the person. The flow
    /// cookie is cleared in `response_headers` once the state matches.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StateMismatch`] when the cookie is missing, altered, expired or for
    /// another state, [`Error::IssuerMismatch`] when the response names another issuer,
    /// [`Error::OAuth`] when the issuer refused, [`Error::NonceMismatch`] and
    /// [`Error::InvalidToken`] when the ID token is wrong, and the transport errors of the token
    /// request.
    pub async fn complete(
        &self,
        request: &Parts,
        response_headers: &mut HeaderMap,
    ) -> Result<SignedIn, Error> {
        let flow = self.open_flow(&request.headers)?;
        let response = Response::of(request);
        if !same_text(response.first("state").unwrap_or(""), &flow.state) {
            return Err(Error::StateMismatch);
        }
        append_cookie(response_headers, "")?;
        let code = self.authorization_code(&response)?;
        let tokens = self
            .endpoint
            .token(Form::from([
                ("grant_type".to_owned(), "authorization_code".to_owned()),
                ("code".to_owned(), code),
                ("redirect_uri".to_owned(), self.redirect_url.clone()),
                ("code_verifier".to_owned(), flow.verifier.clone()),
            ]))
            .await?;
        self.signed_in(tokens, &flow).await
    }

    fn open_flow(&self, headers: &HeaderMap) -> Result<Flow, Error> {
        cookie_value(headers)
            .and_then(|value| self.sealer.open(value, self.issuer.now()))
            .ok_or(Error::StateMismatch)
    }

    fn authorization_code(&self, response: &Response) -> Result<String, Error> {
        match response.first("iss") {
            None if self.issuer.metadata().issuer_parameter => {
                return Err(Error::IssuerMismatch(
                    "the authorization response names no issuer".to_owned(),
                ));
            }
            Some(reported) if reported != self.issuer.url() => {
                return Err(Error::IssuerMismatch(format!(
                    "the authorization response names {reported}"
                )));
            }
            _ => {}
        }
        if let Some(code) = response.first("error").filter(|code| !code.is_empty()) {
            return Err(Error::OAuth(OAuthError::new(
                code,
                response.first("error_description").unwrap_or(""),
            )));
        }
        response
            .first("code")
            .filter(|code| !code.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| {
                Error::OAuth(OAuthError::new(
                    "invalid_response",
                    "the authorization response has no code",
                ))
            })
    }

    /// Turns the token response of a sign-in into the person who signed in.
    pub(crate) async fn signed_in(&self, tokens: Tokens, flow: &Flow) -> Result<SignedIn, Error> {
        if tokens.id_token.is_empty() {
            return Err(Error::OAuth(OAuthError::new(
                "invalid_response",
                "the token response has no id_token",
            )));
        }
        let payload = self
            .verify_identity_token(&tokens.id_token, &tokens.access_token)
            .await?;
        if !same_text(nonce_of(&payload)?, &flow.nonce) {
            return Err(Error::NonceMismatch);
        }
        let profile = self.issuer.profile();
        let claims = CallerClaims::decode(profile, payload.clone())?;
        let session_id = session_id_of(&payload)?;
        if profile.requires_session_id() && session_id.is_empty() {
            return Err(Error::malformed("sid is required"));
        }
        let claims = claims.for_sign_in(&self.client_id);
        self.check_authentication(flow, claims.auth_time(), claims.acr())?;
        let caller = claims.caller(profile, Some(Credential::Session))?;
        Ok(SignedIn {
            caller,
            tokens,
            session_id,
            return_to: flow.return_to.clone(),
        })
    }
}

fn nonce_of(payload: &Map<String, Value>) -> Result<&str, Error> {
    match payload.get("nonce") {
        None | Some(Value::Null) => Ok(""),
        Some(Value::String(nonce)) => Ok(nonce),
        Some(_) => Err(Error::malformed("nonce must be a string")),
    }
}

fn session_id_of(payload: &Map<String, Value>) -> Result<String, Error> {
    match payload.get("sid") {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(session)) => Ok(session.clone()),
        Some(_) => Err(Error::malformed("sid must be a string")),
    }
}
