//! The application role: a web application that signs people in with the issuer.
//!
//! An [`App`] runs the authorization code flow with PKCE: [`App::sign_in`] starts it,
//! [`App::complete`] finishes it on the callback and returns the [`SignedIn`] person. It also
//! refreshes tokens, reads UserInfo, builds the sign-out URL and verifies back-channel logout
//! notices.

mod authorize;
mod complete;
mod flow;
mod id_token;
mod logout;
mod refresh;
mod userinfo;
#[cfg(test)]
mod vectors_test;

use std::collections::BTreeMap;
use std::time::Duration;

use http::header::{HeaderMap, HeaderValue, SET_COOKIE};

pub use logout::LogoutNotice;
pub use userinfo::UserInfo;

use crate::caller::Caller;
use crate::client_auth::ClientAuth;
use crate::endpoint::Endpoint;
use crate::error::Error;
use crate::issuer::Issuer;
use crate::token_endpoint::Tokens;
use flow::{Sealer, set_cookie_line};

const OPENID_SCOPE: &str = "openid";

/// The settings of an [`App`].
#[derive(Debug)]
pub struct AppConfig {
    /// The client identifier registered with the issuer.
    pub client_id: String,
    /// How the application authenticates to the token endpoint.
    pub auth: ClientAuth,
    /// The callback URL registered with the issuer, where [`App::complete`] runs.
    pub redirect_url: String,
    /// The scopes to request; `openid` is always added.
    pub scopes: Vec<String>,
    /// 32 random bytes that seal the flow cookie. All replicas of the application share them.
    pub state_key: [u8; 32],
}

/// A request to sign a person in.
#[derive(Debug, Clone, Default)]
pub struct SignIn {
    /// The local path to return to after sign-in; empty for none.
    pub return_to: String,
    /// The `prompt` to send, such as `login`; empty for none.
    pub prompt: String,
    /// The longest age of the authentication the application accepts; the ID token must then
    /// carry `auth_time`.
    pub max_age: Option<Duration>,
    /// The authentication context classes the application accepts; the ID token's `acr` must be
    /// one of them.
    pub acr_values: Vec<String>,
    /// Further authorization parameters. Those the SDK sets itself are refused.
    pub parameters: BTreeMap<String, String>,
}

/// A completed sign-in.
#[derive(Debug, Clone)]
pub struct SignedIn {
    /// The person who signed in.
    pub caller: Caller,
    /// The tokens issued, including the ID token.
    pub tokens: Tokens,
    /// The `sid` of the issuer session, empty when the issuer does not state one.
    pub session_id: String,
    /// The path [`SignIn::return_to`] asked for.
    pub return_to: String,
}

/// An application that signs people in with the issuer.
pub struct App {
    issuer: Issuer,
    client_id: String,
    redirect_url: String,
    scopes: Vec<String>,
    endpoint: Endpoint,
    sealer: Sealer,
}

impl Issuer {
    /// Builds an application from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the client id or redirect URL is empty, the client
    /// authentication or state key is unusable, or the issuer offers no OpenID Connect sign-in
    /// (no OpenID discovery document, `authorization_endpoint` or `token_endpoint`).
    pub fn app(&self, config: AppConfig) -> Result<App, Error> {
        let AppConfig {
            client_id,
            auth,
            redirect_url,
            scopes,
            state_key,
        } = config;
        if client_id.is_empty() || redirect_url.is_empty() {
            return Err(Error::configuration(
                "client_id and redirect_url are required",
            ));
        }
        auth.validate()?;
        if !self.is_open_id_connect() {
            return Err(Error::configuration(
                "sign-in needs an OpenID Connect discovery document",
            ));
        }
        if self.metadata().authorization_endpoint.is_empty() {
            return Err(Error::configuration(
                "the discovery document has no authorization_endpoint",
            ));
        }
        let sealer = Sealer::new(&state_key)?;
        let endpoint = self.token_endpoint(&client_id, auth)?;
        Ok(App {
            issuer: self.clone(),
            client_id,
            redirect_url,
            scopes: with_openid(&scopes),
            endpoint,
            sealer,
        })
    }
}

fn with_openid(scopes: &[String]) -> Vec<String> {
    let mut all = scopes.to_vec();
    if !all.iter().any(|scope| scope == OPENID_SCOPE) {
        all.insert(0, OPENID_SCOPE.to_owned());
    }
    all
}

impl App {
    /// Starts a sign-in: adds the flow cookie to `response_headers` and returns the authorization
    /// URL to redirect the browser to.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidReturnTo`], [`Error::InvalidAcrValues`] or
    /// [`Error::ReservedParameter`] when `sign_in` is refused; nothing is set then.
    pub fn sign_in(
        &self,
        sign_in: &SignIn,
        response_headers: &mut HeaderMap,
    ) -> Result<String, Error> {
        sign_in.validate()?;
        let flow = sign_in.new_flow(self.issuer.now());
        let location = self.authorization_url(&flow, sign_in);
        append_cookie(response_headers, &self.sealer.seal(&flow)?)?;
        Ok(location)
    }
}

fn append_cookie(headers: &mut HeaderMap, value: &str) -> Result<(), Error> {
    let line = HeaderValue::from_str(&set_cookie_line(value))
        .map_err(|_| Error::configuration("the flow cookie is not a header value"))?;
    headers.append(SET_COOKIE, line);
    Ok(())
}
