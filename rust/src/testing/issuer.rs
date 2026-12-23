//! The fake issuer: discovery, key publication and the signing key.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Request, Response, StatusCode};
use serde_json::{Value, json};

use crate::error::{Error, HttpError};
use crate::http_client::HttpClient;
use crate::issuer::{Issuer, IssuerMetadata, IssuerOptions};
use crate::jose::SigningKey;

const DEFAULT_URL: &str = "https://idp.sdk.test";
const KEY_ID: &str = "fake-key-1";

pub(super) struct Inner {
    pub(super) url: String,
    keys: Mutex<Vec<Arc<SigningKey>>>,
    hits: Mutex<HashMap<String, usize>>,
    available: AtomicBool,
}

/// An in-memory identity provider for tests.
///
/// It is an [`HttpClient`]: hand it to [`IssuerOptions::http_client`] (or use
/// [`FakeIssuer::issuer`]) and every request to its URL is answered locally. Cloning shares the
/// same keys.
#[derive(Clone)]
pub struct FakeIssuer {
    pub(super) inner: Arc<Inner>,
}

impl FakeIssuer {
    /// Creates a fake issuer at `https://idp.sdk.test` with a fresh RSA signing key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when key generation fails.
    pub fn new() -> Result<Self, Error> {
        Self::at(DEFAULT_URL)
    }

    /// Creates a fake issuer whose identifier and endpoints live under `url`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when key generation fails.
    pub fn at(url: &str) -> Result<Self, Error> {
        let key = SigningKey::generate_rsa_2048(&format!("{KEY_ID}-1"))?;
        Ok(Self {
            inner: Arc::new(Inner {
                url: url.trim_end_matches('/').to_owned(),
                keys: Mutex::new(vec![Arc::new(key)]),
                hits: Mutex::default(),
                available: AtomicBool::new(true),
            }),
        })
    }

    /// Adds a new signing key. Tokens minted from now on use it, and the old keys stay published.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when key generation fails.
    pub fn rotate_key(&self) -> Result<(), Error> {
        let mut keys = self
            .inner
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = SigningKey::generate_rsa_2048(&format!("{KEY_ID}-{}", keys.len() + 1))?;
        keys.push(Arc::new(key));
        Ok(())
    }

    /// Makes the issuer answer 503 to every request while `available` is false.
    pub fn set_available(&self, available: bool) {
        self.inner.available.store(available, Ordering::SeqCst);
    }

    /// How many requests the issuer received for `path`.
    pub fn request_count(&self, path: &str) -> usize {
        self.inner
            .hits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn signing_key(&self) -> Arc<SigningKey> {
        let keys = self
            .inner
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        keys.last()
            .cloned()
            .expect("a fake issuer always holds a key")
    }

    /// The issuer identifier.
    pub fn url(&self) -> &str {
        &self.inner.url
    }

    /// The metadata the issuer publishes.
    pub fn metadata(&self) -> IssuerMetadata {
        let url = self.url();
        IssuerMetadata {
            issuer: url.to_owned(),
            jwks_uri: format!("{url}/jwks"),
            token_endpoint: format!("{url}/token"),
            introspection_endpoint: format!("{url}/introspect"),
            authorization_endpoint: format!("{url}/authorize"),
            end_session_endpoint: format!("{url}/logout"),
            userinfo_endpoint: format!("{url}/userinfo"),
            ..IssuerMetadata::default()
        }
    }

    /// Discovers this issuer with `options`, routed to the fake.
    ///
    /// # Errors
    ///
    /// Returns whatever [`Issuer::discover`] returns.
    pub async fn issuer(&self, options: IssuerOptions) -> Result<Issuer, Error> {
        Issuer::discover(self.url(), options.http_client(Arc::new(self.clone()))).await
    }

    fn answer(&self, path: &str) -> (StatusCode, Value) {
        *self
            .inner
            .hits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(path.to_owned())
            .or_default() += 1;
        if !self.inner.available.load(Ordering::SeqCst) {
            return (StatusCode::SERVICE_UNAVAILABLE, Value::Null);
        }
        match path {
            "/.well-known/openid-configuration" => (StatusCode::OK, json!(self.metadata())),
            "/jwks" => (StatusCode::OK, json!({ "keys": self.published_keys() })),
            _ => (StatusCode::NOT_FOUND, Value::Null),
        }
    }

    fn published_keys(&self) -> Vec<Value> {
        let keys = self
            .inner
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        keys.iter()
            .filter_map(|key| key.public_jwk().ok())
            .map(Value::Object)
            .collect()
    }
}

impl HttpClient for FakeIssuer {
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, HttpError>> {
        let origin = request.uri().authority().map(|authority| {
            format!(
                "{}://{authority}",
                request.uri().scheme_str().unwrap_or("https")
            )
        });
        let outcome = match origin {
            Some(origin) if origin == self.url() => {
                let (status, body) = self.answer(request.uri().path());
                Response::builder()
                    .status(status)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(Bytes::from(body.to_string()))
                    .map_err(|error| HttpError::new(error.to_string()))
            }
            _ => Err(HttpError::new(format!(
                "{} is not served by the fake issuer",
                request.uri()
            ))),
        };
        Box::pin(std::future::ready(outcome))
    }
}
