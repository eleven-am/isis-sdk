//! An HTTP client that calls one resource with the service's access token.

use bytes::Bytes;
use http::header::{AUTHORIZATION, HeaderValue};
use http::{Request, Response};

use super::token_source::TokenSource;
use crate::challenge::{CODE_USE_DPOP_NONCE, parse_challenge};
use crate::dpop::Prover;
use crate::endpoint::DPOP_NONCE;
use crate::error::Error;
use crate::http_client::send_limited;
use crate::issuer::Issuer;
use crate::target::origin_of;
use crate::token_endpoint::{TokenType, Tokens};
use std::sync::Arc;

const DPOP: &str = "dpop";

/// Sends requests to one resource, each carrying the access token for it.
///
/// Requests to any other origin, or over plain HTTP unless the issuer was configured to allow
/// it, are refused before a token is attached. DPoP-bound tokens travel with a proof, and a
/// request the resource refuses for lack of the nonce it supplied is sent once more with it.
pub struct ResourceClient {
    issuer: Issuer,
    source: TokenSource,
    prover: Option<Arc<Prover>>,
    resource: String,
}

impl ResourceClient {
    pub(super) fn new(
        issuer: Issuer,
        source: TokenSource,
        prover: Option<Arc<Prover>>,
        resource: &str,
    ) -> Self {
        Self {
            issuer,
            source,
            prover,
            resource: resource.to_owned(),
        }
    }

    /// Sends `request` with the access token and, when the token is DPoP-bound, a proof.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TargetOutsideResource`] for a request to another origin or an insecure
    /// scheme, [`Error::OAuth`] when no token can be obtained, [`Error::Configuration`] when the
    /// token is DPoP-bound but the service has no DPoP key, and [`Error::Http`] when no response
    /// arrives or the body is over 1 MiB. Any other response, including a refusal by the resource,
    /// is returned as it came.
    pub async fn send(&self, request: Request<Bytes>) -> Result<Response<Bytes>, Error> {
        self.admit(&request.uri().to_string())?;
        let tokens = self.source.token().await?;
        let response = self.send_once(&request, &tokens).await?;
        if !self.demands_nonce(&response) {
            return Ok(response);
        }
        self.send_once(&request, &tokens).await
    }

    fn admit(&self, target: &str) -> Result<(), Error> {
        let wanted = origin_of(&self.resource);
        let secure = target
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
        if !wanted.is_empty()
            && origin_of(target) == wanted
            && (secure || self.issuer.allows_insecure_requests())
        {
            Ok(())
        } else {
            Err(Error::TargetOutsideResource)
        }
    }

    async fn send_once(
        &self,
        request: &Request<Bytes>,
        tokens: &Tokens,
    ) -> Result<Response<Bytes>, Error> {
        let scheme = match tokens.token_type {
            TokenType::Bearer => "Bearer",
            TokenType::DPoP => "DPoP",
        };
        let mut authorized = Request::new(request.body().clone());
        *authorized.method_mut() = request.method().clone();
        *authorized.uri_mut() = request.uri().clone();
        *authorized.headers_mut() = request.headers().clone();
        let credential = HeaderValue::from_str(&format!("{scheme} {}", tokens.access_token))
            .map_err(|_| Error::configuration("the access token is not a header value"))?;
        authorized.headers_mut().insert(AUTHORIZATION, credential);
        let target = request.uri().to_string();
        if tokens.token_type == TokenType::DPoP {
            let prover = self.prover.as_ref().ok_or_else(|| {
                Error::configuration(
                    "the access token is DPoP-bound but the service has no DPoP key",
                )
            })?;
            let proof = prover.proof(
                request.method().as_str(),
                &target,
                &tokens.access_token,
                self.issuer.now(),
            )?;
            let proof = HeaderValue::from_str(&proof)
                .map_err(|_| Error::configuration("the DPoP proof is not a header value"))?;
            authorized.headers_mut().insert(DPOP, proof);
        }
        let response = send_limited(self.issuer.http(), authorized).await?;
        if let Some(prover) = &self.prover {
            let nonce = response
                .headers()
                .get(DPOP_NONCE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            prover.remember(&target, nonce);
        }
        Ok(response)
    }

    fn demands_nonce(&self, response: &Response<Bytes>) -> bool {
        self.prover.is_some()
            && response.headers().contains_key(DPOP_NONCE)
            && parse_challenge(response.headers())
                .is_some_and(|failure| failure.code == CODE_USE_DPOP_NONCE)
    }
}
