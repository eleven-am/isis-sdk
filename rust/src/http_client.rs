//! The HTTP transport the SDK uses for every request to the issuer.
//!
//! The SDK never opens connections itself: it calls an [`HttpClient`]. The default,
//! [`ReqwestClient`] (feature `reqwest`), refuses redirects, applies a 10 second timeout and caps
//! response bodies at 1 MiB. A custom client lets tests script the issuer and lets deployments
//! route traffic through their own stack.

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Request, Response};

use crate::error::HttpError;

#[cfg(feature = "reqwest")]
mod reqwest_client;
#[cfg(feature = "reqwest")]
pub use reqwest_client::ReqwestClient;

/// The largest response body the SDK accepts, in bytes.
pub(crate) const RESPONSE_LIMIT: usize = 1 << 20;

/// Sends one HTTP request and returns its response.
///
/// Implementations must not follow redirects: a 3xx response is returned as is and the SDK treats
/// it as a failure. Bodies larger than 1 MiB are refused by the SDK even when the client returns
/// them. Deadlines belong to the implementation; dropping the returned future cancels the request.
pub trait HttpClient: Send + Sync + 'static {
    /// Sends `request` and resolves to the response, or to an [`HttpError`] when no response
    /// could be obtained.
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, HttpError>>;
}

/// Sends `request` through `client` and refuses a body above the response limit.
pub(crate) async fn send_limited(
    client: &dyn HttpClient,
    request: Request<Bytes>,
) -> Result<Response<Bytes>, HttpError> {
    let response = client.send(request).await?;
    if response.body().len() > RESPONSE_LIMIT {
        return Err(HttpError::new("the response body exceeds 1 MiB"));
    }
    Ok(response)
}

/// Builds a request with an `Accept: application/json` header.
pub(crate) fn json_request(
    method: http::Method,
    location: &str,
    body: Bytes,
) -> Result<Request<Bytes>, HttpError> {
    Request::builder()
        .method(method)
        .uri(location)
        .header(http::header::ACCEPT, "application/json")
        .body(body)
        .map_err(|error| HttpError::new(error.to_string()))
}
