//! The default [`HttpClient`] on top of reqwest.

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::future::BoxFuture;
use http::{Request, Response};

use super::{HttpClient, RESPONSE_LIMIT};
use crate::error::HttpError;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// An [`HttpClient`] backed by reqwest with rustls.
///
/// Redirects are never followed, requests time out after 10 seconds by default, and a response
/// body larger than 1 MiB is refused while it is being read.
#[derive(Debug, Clone)]
pub struct ReqwestClient {
    client: reqwest::Client,
}

impl ReqwestClient {
    /// Builds a client with the default 10 second timeout.
    ///
    /// # Errors
    ///
    /// Returns an [`HttpError`] when the TLS backend cannot be initialised.
    pub fn new() -> Result<Self, HttpError> {
        Self::with_timeout(DEFAULT_TIMEOUT)
    }

    /// Builds a client whose requests time out after `timeout`.
    ///
    /// # Errors
    ///
    /// Returns an [`HttpError`] when the TLS backend cannot be initialised.
    pub fn with_timeout(timeout: Duration) -> Result<Self, HttpError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|error| HttpError::new(error.to_string()))?;
        Ok(Self { client })
    }
}

async fn exchange(
    client: &reqwest::Client,
    request: Request<Bytes>,
) -> Result<Response<Bytes>, HttpError> {
    let request =
        reqwest::Request::try_from(request).map_err(|error| HttpError::new(error.to_string()))?;
    let mut reply = client
        .execute(request)
        .await
        .map_err(|error| HttpError::new(error.to_string()))?;
    let mut body = BytesMut::new();
    while let Some(chunk) = reply
        .chunk()
        .await
        .map_err(|error| HttpError::new(error.to_string()))?
    {
        if body.len() + chunk.len() > RESPONSE_LIMIT {
            return Err(HttpError::new("the response body exceeds 1 MiB"));
        }
        body.extend_from_slice(&chunk);
    }
    let mut response = Response::builder().status(reply.status());
    if let Some(headers) = response.headers_mut() {
        headers.extend(reply.headers().clone());
    }
    response
        .body(body.freeze())
        .map_err(|error| HttpError::new(error.to_string()))
}

impl HttpClient for ReqwestClient {
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, HttpError>> {
        Box::pin(exchange(&self.client, request))
    }
}
