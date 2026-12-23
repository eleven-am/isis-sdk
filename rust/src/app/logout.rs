//! Signing out: the end-session URL and back-channel logout (OpenID Connect Back-Channel Logout).

use std::future::Future;

use bytes::Bytes;
use http::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use serde_json::{Map, Value};

use super::App;
use crate::error::Error;
use crate::form::{Form, with_query};
use crate::token::TypedVerifier;

const BACK_CHANNEL_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
const BODY_LIMIT: usize = 64 << 10;
const TOKEN_FIELD: &str = "logout_token";
const FORM_TYPE: &str = "application/x-www-form-urlencoded";

/// What a verified logout token announces: the issuer ended these sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutNotice {
    /// The `sub` whose sessions end; empty when only a session is named.
    pub subject: String,
    /// The `sid` of the session that ends; empty when every session of the subject ends.
    pub session_id: String,
    /// The `jti` of the logout token.
    pub token_id: String,
}

fn text_member(payload: &Map<String, Value>, name: &str) -> Result<String, Error> {
    match payload.get(name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(Error::malformed(format!("{name} must be a string"))),
    }
}

impl App {
    /// The URL that ends the session at the issuer (RP-initiated logout). Empty arguments are left
    /// out.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoEndSession`] when the issuer has no `end_session_endpoint`.
    pub fn sign_out_url(
        &self,
        id_token: &str,
        post_logout_redirect: &str,
        state: &str,
    ) -> Result<String, Error> {
        let endpoint = &self.issuer.metadata().end_session_endpoint;
        if endpoint.is_empty() {
            return Err(Error::NoEndSession);
        }
        let mut query = Form::from([("client_id".to_owned(), self.client_id.clone())]);
        for (name, value) in [
            ("id_token_hint", id_token),
            ("post_logout_redirect_uri", post_logout_redirect),
            ("state", state),
        ] {
            if !value.is_empty() {
                query.insert(name.to_owned(), value.to_owned());
            }
        }
        Ok(with_query(endpoint, &query))
    }

    /// Verifies a logout token for this client and returns what it announces.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidToken`] when the token is invalid, lacks the logout event, carries
    /// a nonce or names neither a subject nor a session, and [`Error::KeysUnavailable`] when the
    /// issuer keys cannot be read.
    pub async fn logout_notice(&self, token: &str) -> Result<LogoutNotice, Error> {
        let verifier = TypedVerifier::new(
            self.issuer.clone(),
            self.client_id.clone(),
            self.issuer.profile().logout_token_types(),
        );
        let payload = verifier.verify(token).await?;
        let announced = match payload.get("events") {
            Some(Value::Object(events)) => events.contains_key(BACK_CHANNEL_EVENT),
            None | Some(Value::Null) => false,
            Some(_) => return Err(Error::malformed("events must be an object")),
        };
        if !announced {
            return Err(Error::malformed("logout event missing"));
        }
        if payload.contains_key("nonce") {
            return Err(Error::malformed("a logout token must not carry a nonce"));
        }
        let notice = LogoutNotice {
            subject: text_member(&payload, "sub")?,
            session_id: text_member(&payload, "sid")?,
            token_id: text_member(&payload, "jti")?,
        };
        if notice.subject.is_empty() && notice.session_id.is_empty() {
            return Err(Error::malformed("sub or sid is required"));
        }
        if notice.token_id.is_empty() {
            return Err(Error::malformed("jti is required"));
        }
        Ok(notice)
    }

    /// Answers a back-channel logout request: verifies the logout token in the form body and hands
    /// the notice to `handle`.
    ///
    /// Responds 200 when `handle` succeeds, 405 to anything but POST, 400 to a request whose token
    /// is missing or invalid, 503 when the issuer keys are unavailable and 500 when `handle`
    /// fails.
    pub async fn back_channel_logout<F, Fut, E>(
        &self,
        request: Request<Bytes>,
        handle: F,
    ) -> Response<String>
    where
        F: FnOnce(LogoutNotice) -> Fut,
        Fut: Future<Output = Result<(), E>>,
    {
        if request.method() != Method::POST {
            return method_not_allowed();
        }
        let Some(token) = logout_token_of(&request) else {
            return refusal(StatusCode::BAD_REQUEST);
        };
        match self.logout_notice(&token).await {
            Err(Error::KeysUnavailable(_)) => refusal(StatusCode::SERVICE_UNAVAILABLE),
            Err(_) => refusal(StatusCode::BAD_REQUEST),
            Ok(notice) => match handle(notice).await {
                Ok(()) => reply(StatusCode::OK, String::new()),
                Err(_) => refusal(StatusCode::INTERNAL_SERVER_ERROR),
            },
        }
    }
}

fn logout_token_of(request: &Request<Bytes>) -> Option<String> {
    let is_form = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().to_ascii_lowercase().starts_with(FORM_TYPE));
    if request.body().len() > BODY_LIMIT {
        return None;
    }
    if !is_form {
        return Some(String::new());
    }
    Some(
        form_urlencoded::parse(request.body())
            .find(|(name, _)| name == TOKEN_FIELD)
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default(),
    )
}

fn reply(status: StatusCode, body: String) -> Response<String> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
    response
}

fn method_not_allowed() -> Response<String> {
    let mut response = reply(
        StatusCode::METHOD_NOT_ALLOWED,
        "method not allowed\n".to_owned(),
    );
    response
        .headers_mut()
        .insert(ALLOW, http::HeaderValue::from_static("POST"));
    response
}

fn refusal(status: StatusCode) -> Response<String> {
    let mut response = reply(status, "{\"error\":\"invalid_request\"}\n".to_owned());
    response.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}
