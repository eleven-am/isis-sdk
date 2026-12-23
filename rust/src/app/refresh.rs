//! Refreshing tokens.

use serde_json::Value;

use super::App;
use crate::error::Error;
use crate::form::Form;
use crate::token_endpoint::Tokens;

impl App {
    /// Exchanges `refresh_token` for new tokens. `expected_subject` is the subject of the sign-in
    /// being refreshed, normally `SignedIn::caller.subject`. An ID token in the answer is
    /// verified, must name `expected_subject` (`OpenID` Connect Core section 12.2), and is then
    /// dropped from the result; the refresh token is kept when the answer issues no new one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] for an empty refresh token or expected subject,
    /// [`Error::OAuth`] when the issuer refuses, [`Error::InvalidToken`] when an ID token in the
    /// answer is invalid, and [`Error::SubjectMismatch`] when it names another subject.
    pub async fn refresh(
        &self,
        refresh_token: &str,
        expected_subject: &str,
    ) -> Result<Tokens, Error> {
        if refresh_token.is_empty() || expected_subject.is_empty() {
            return Err(Error::configuration(
                "a refresh token and the expected subject are required",
            ));
        }
        let mut tokens = self
            .endpoint
            .token(Form::from([
                ("grant_type".to_owned(), "refresh_token".to_owned()),
                ("refresh_token".to_owned(), refresh_token.to_owned()),
            ]))
            .await?;
        if !tokens.id_token.is_empty() {
            let identity = self
                .verify_identity_token(&tokens.id_token, &tokens.access_token)
                .await?;
            if identity.get("sub").and_then(Value::as_str) != Some(expected_subject) {
                return Err(Error::SubjectMismatch);
            }
            tokens.id_token.clear();
        }
        if tokens.refresh_token.is_empty() {
            refresh_token.clone_into(&mut tokens.refresh_token);
        }
        Ok(tokens)
    }
}
