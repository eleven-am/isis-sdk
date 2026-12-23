//! A form POST to an endpoint of the issuer, authenticated as the client.

use std::time::SystemTime;

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue};
use http::{Method, Request, StatusCode};
use serde::Deserialize;

use crate::challenge::parse_challenge;
use crate::client_auth::{ClientAuth, ClientRequest};
use crate::error::{Error, OAuthError};
use crate::form::{Form, encode};
use crate::http_client::send_limited;
use crate::issuer::Issuer;

/// An endpoint the client calls with its credentials.
pub(crate) struct Endpoint {
    issuer: Issuer,
    url: String,
    client_id: String,
    auth: ClientAuth,
    post_secret: bool,
}

/// What an endpoint answered.
pub(crate) struct EndpointResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
}

/// The members of an OAuth error response.
#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    error: String,
    #[serde(default)]
    error_description: String,
}

impl EndpointResponse {
    /// The OAuth error the response carries. A response without an `error` member is reported as
    /// `invalid_response`; a step-up challenge adds its `max_age` and `acr_values`.
    pub(crate) fn failure(&self) -> OAuthError {
        let status = self.status.as_u16();
        let mut failure = match serde_json::from_slice::<ErrorBody>(&self.body) {
            Ok(body) if !body.error.is_empty() => {
                OAuthError::new(body.error, body.error_description)
            }
            _ => OAuthError::new(
                "invalid_response",
                format!("unexpected status {status} without an OAuth error body"),
            ),
        };
        failure.status = status;
        if let Some(challenge) = parse_challenge(&self.headers) {
            failure.max_age = challenge.max_age;
            failure.acr_values = challenge.acr_values;
        }
        failure
    }
}

impl Endpoint {
    /// An endpoint at `url` called as `client_id`; `advertised_methods` are the client
    /// authentication methods the issuer lists for it.
    pub(crate) fn new(
        issuer: &Issuer,
        url: &str,
        client_id: &str,
        auth: ClientAuth,
        advertised_methods: &[String],
    ) -> Self {
        Self {
            issuer: issuer.clone(),
            url: url.to_owned(),
            client_id: client_id.to_owned(),
            post_secret: issuer.profile().posts_client_secret(advertised_methods),
            auth,
        }
    }

    /// The current time of the issuer's clock.
    pub(crate) fn now(&self) -> SystemTime {
        self.issuer.now()
    }

    /// Posts `form` with the client's credentials added.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Http`] when no response is obtained, and [`Error::Configuration`] when
    /// the credentials cannot be applied.
    pub(crate) async fn post(&self, mut form: Form) -> Result<EndpointResponse, Error> {
        form.insert("client_id".to_owned(), self.client_id.clone());
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        self.auth.apply(ClientRequest {
            client_id: &self.client_id,
            audience: self
                .issuer
                .profile()
                .assertion_audience(self.issuer.url(), &self.url),
            now: self.issuer.now(),
            post_secret: self.post_secret,
            form: &mut form,
            headers: &mut headers,
        })?;
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(&self.url)
            .body(encode(&form))
            .map_err(|error| Error::configuration(error.to_string()))?;
        request.headers_mut().extend(headers);
        let response = send_limited(self.issuer.http(), request).await?;
        let (parts, body) = response.into_parts();
        Ok(EndpointResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }
}
