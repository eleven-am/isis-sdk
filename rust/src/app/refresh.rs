//! Refreshing tokens.

use super::App;
use crate::error::Error;
use crate::form::Form;
use crate::token_endpoint::Tokens;

impl App {
    /// Exchanges `refresh_token` for new tokens. An ID token in the answer is verified and then
    /// dropped from the result; the refresh token is kept when the answer issues no new one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] for an empty refresh token, [`Error::OAuth`] when the
    /// issuer refuses, and [`Error::InvalidToken`] when an ID token in the answer is invalid.
    pub async fn refresh(&self, refresh_token: &str) -> Result<Tokens, Error> {
        if refresh_token.is_empty() {
            return Err(Error::configuration("a refresh token is required"));
        }
        let mut tokens = self
            .endpoint
            .token(Form::from([
                ("grant_type".to_owned(), "refresh_token".to_owned()),
                ("refresh_token".to_owned(), refresh_token.to_owned()),
            ]))
            .await?;
        if !tokens.id_token.is_empty() {
            self.verify_identity_token(&tokens.id_token, &tokens.access_token)
                .await?;
            tokens.id_token.clear();
        }
        if tokens.refresh_token.is_empty() {
            refresh_token.clone_into(&mut tokens.refresh_token);
        }
        Ok(tokens)
    }
}
