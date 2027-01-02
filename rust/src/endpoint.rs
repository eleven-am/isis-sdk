//! A form POST to an endpoint of the issuer, authenticated as the client.

use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use http::{Method, Request, StatusCode};
use serde::Deserialize;

use crate::challenge::{CODE_USE_DPOP_NONCE, parse_challenge};
use crate::client_auth::{ClientAuth, ClientRequest};
use crate::dpop::Prover;
use crate::error::{Error, OAuthError};
use crate::form::{Form, encode};
use crate::http_client::send_limited;
use crate::issuer::Issuer;

const DPOP: &str = "dpop";
pub(crate) const DPOP_NONCE: &str = "dpop-nonce";

/// An endpoint the client calls with its credentials.
pub(crate) struct Endpoint {
    issuer: Issuer,
    url: String,
    client_id: String,
    auth: Arc<ClientAuth>,
    assertion_audience: String,
    post_secret: bool,
    dpop: Option<Arc<Prover>>,
}

/// What an endpoint answered.
pub(crate) struct EndpointResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
}

/// The members of an OAuth error response.
#[derive(Deserialize)]
pub(crate) struct ErrorBody {
    #[serde(default)]
    pub(crate) error: String,
    #[serde(default)]
    pub(crate) error_description: String,
}

impl EndpointResponse {
    /// Whether the endpoint refused the request only for lack of the nonce it just supplied.
    fn demands_nonce(&self) -> bool {
        self.status.as_u16() >= 400
            && self.headers.contains_key(DPOP_NONCE)
            && (self.failure().code == CODE_USE_DPOP_NONCE
                || parse_challenge(&self.headers)
                    .is_some_and(|challenge| challenge.code == CODE_USE_DPOP_NONCE))
    }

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
            auth: Arc::new(auth),
            assertion_audience: issuer
                .profile()
                .assertion_audience(issuer.url(), url)
                .to_owned(),
            dpop: None,
        }
    }

    /// The same endpoint, with each request carrying a DPoP proof from `prover`.
    pub(crate) fn with_dpop(mut self, prover: Arc<Prover>) -> Self {
        self.dpop = Some(prover);
        self
    }

    pub(crate) fn approval_target(&self, url: &str) -> Self {
        Self {
            issuer: self.issuer.clone(),
            url: url.to_owned(),
            client_id: self.client_id.clone(),
            auth: Arc::clone(&self.auth),
            assertion_audience: url.to_owned(),
            post_secret: true,
            dpop: self.dpop.clone(),
        }
    }

    pub(crate) fn client_id(&self) -> &str {
        &self.client_id
    }

    /// The current time of the issuer's clock.
    pub(crate) fn now(&self) -> SystemTime {
        self.issuer.now()
    }

    /// Posts `form` with the client's credentials added; a DPoP endpoint that demands a nonce gets
    /// the request once more with it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Http`] when no response is obtained, and [`Error::Configuration`] when
    /// the credentials cannot be applied.
    pub(crate) async fn post(&self, form: Form) -> Result<EndpointResponse, Error> {
        self.post_bound(form, "").await
    }

    pub(crate) async fn post_bound(
        &self,
        form: Form,
        token: &str,
    ) -> Result<EndpointResponse, Error> {
        let response = self.attempt(form.clone(), token).await?;
        if self.dpop.is_some() && response.demands_nonce() {
            return self.attempt(form, token).await;
        }
        Ok(response)
    }

    async fn attempt(&self, mut form: Form, token: &str) -> Result<EndpointResponse, Error> {
        form.insert("client_id".to_owned(), self.client_id.clone());
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        self.auth.apply(ClientRequest {
            client_id: &self.client_id,
            audience: &self.assertion_audience,
            now: self.issuer.now(),
            post_secret: self.post_secret,
            form: &mut form,
            headers: &mut headers,
        })?;
        if let Some(prover) = &self.dpop {
            let proof = prover.proof("POST", &self.url, token, self.issuer.now())?;
            headers.insert(
                DPOP,
                HeaderValue::from_str(&proof)
                    .map_err(|_| Error::configuration("the DPoP proof is not a header value"))?,
            );
        }
        if !token.is_empty() {
            let value = HeaderValue::from_str(&format!("DPoP {token}"))
                .map_err(|_| Error::configuration("the approval token is not a header value"))?;
            headers.insert(AUTHORIZATION, value);
        }
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(&self.url)
            .body(encode(&form))
            .map_err(|error| Error::configuration(error.to_string()))?;
        request.headers_mut().extend(headers);
        let response = send_limited(self.issuer.http(), request).await?;
        let (parts, body) = response.into_parts();
        if let Some(prover) = &self.dpop {
            let nonce = parts
                .headers
                .get(DPOP_NONCE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            prover.remember(&self.url, nonce);
        }
        Ok(EndpointResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }
}
