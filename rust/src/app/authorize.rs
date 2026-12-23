//! Starting a sign-in: validating the request, building the flow and the authorization URL.

use std::time::SystemTime;

use aws_lc_rs::digest::{SHA256, digest};

use super::flow::Flow;
use super::{App, SignIn};
use crate::error::Error;
use crate::form::{Form, with_query};
use crate::jose::b64;
use crate::jose::random::{random_token, random_token_of};

const MAX_RETURN_TO_BYTES: usize = 2048;
const MAX_ACR_VALUES_BYTES: usize = 256;
const RESERVED_PARAMETERS: [&str; 14] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "prompt",
    "max_age",
    "acr_values",
    "request",
    "request_uri",
    "response_mode",
];

impl SignIn {
    /// Checks the request: a local return path, `acr_values` of bounded size and no extra
    /// parameter that the SDK sets itself.
    pub(super) fn validate(&self) -> Result<(), Error> {
        if self.return_to.len() > MAX_RETURN_TO_BYTES || !is_local_path(&self.return_to) {
            return Err(Error::InvalidReturnTo);
        }
        if self.acr_values.join(" ").len() > MAX_ACR_VALUES_BYTES {
            return Err(Error::InvalidAcrValues);
        }
        match self
            .parameters
            .keys()
            .find(|name| name.is_empty() || RESERVED_PARAMETERS.contains(&name.as_str()))
        {
            Some(name) => Err(Error::ReservedParameter(name.clone())),
            None => Ok(()),
        }
    }

    /// A fresh flow for this request, valid for ten minutes from `now`.
    pub(super) fn new_flow(&self, now: SystemTime) -> Flow {
        Flow {
            state: random_token(),
            nonce: random_token(),
            verifier: random_token_of::<32>(),
            return_to: self.return_to.clone(),
            max_age: self
                .max_age
                .filter(|age| !age.is_zero())
                .map(|age| i64::try_from(age.as_secs().max(1)).unwrap_or(i64::MAX)),
            acr_values: self.acr_values.clone(),
            expires: Flow::expiry_after(now),
        }
    }
}

/// Whether `path` is empty or an absolute path on this host: it starts with one slash, has no
/// scheme or authority, no control character or backslash and only valid percent-escapes.
fn is_local_path(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    if path
        .chars()
        .any(|character| character.is_control() || character == '\\')
    {
        return false;
    }
    let location = &path[..path.find(['?', '#']).unwrap_or(path.len())];
    location.starts_with('/') && !location.starts_with("//") && valid_escapes(path)
}

fn valid_escapes(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.iter().enumerate().all(|(at, byte)| {
        *byte != b'%'
            || bytes
                .get(at + 1..at + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    })
}

impl App {
    /// The URL that starts the authorization code flow for `flow`.
    pub(super) fn authorization_url(&self, flow: &Flow, sign_in: &SignIn) -> String {
        let challenge = b64::encode(digest(&SHA256, flow.verifier.as_bytes()));
        let mut query: Form = sign_in.parameters.clone();
        query.extend(
            [
                ("response_type", "code"),
                ("client_id", &self.client_id),
                ("redirect_uri", &self.redirect_url),
                ("scope", &self.scopes.join(" ")),
                ("state", &flow.state),
                ("nonce", &flow.nonce),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        );
        if !sign_in.prompt.is_empty() {
            query.insert("prompt".to_owned(), sign_in.prompt.clone());
        }
        if let Some(max_age) = flow.max_age {
            query.insert("max_age".to_owned(), max_age.to_string());
        }
        if !flow.acr_values.is_empty() {
            query.insert("acr_values".to_owned(), flow.acr_values.join(" "));
        }
        with_query(&self.issuer.metadata().authorization_endpoint, &query)
    }
}
