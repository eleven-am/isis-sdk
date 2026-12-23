//! A source of access tokens that renews them shortly before they expire.

use std::sync::Arc;
use std::time::Duration;

use futures_util::lock::Mutex;

use super::grant::GrantShape;
use crate::endpoint::Endpoint;
use crate::error::Error;
use crate::form::Form;
use crate::token_endpoint::Tokens;

const RENEWAL_MARGIN: Duration = Duration::from_secs(60);

struct Inner {
    endpoint: Arc<Endpoint>,
    shape: Arc<GrantShape>,
    resource: String,
    scopes: Vec<String>,
    current: Mutex<Option<Tokens>>,
}

/// Client-credentials access tokens for one resource and set of scopes.
///
/// [`token`](Self::token) returns the held token until it is within a minute of expiry, then
/// fetches a new one; concurrent callers share one fetch. A token without an expiry is fetched
/// every time. Clones share the same state.
#[derive(Clone)]
pub struct TokenSource {
    inner: Arc<Inner>,
}

impl TokenSource {
    pub(super) fn new(
        endpoint: Arc<Endpoint>,
        shape: Arc<GrantShape>,
        resource: &str,
        scopes: &[String],
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                endpoint,
                shape,
                resource: resource.to_owned(),
                scopes: scopes.to_vec(),
                current: Mutex::new(None),
            }),
        }
    }

    /// A token valid for at least another minute.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OAuth`] when the issuer refuses the client, and the transport errors of
    /// the token request.
    pub async fn token(&self) -> Result<Tokens, Error> {
        let inner = &self.inner;
        let mut current = inner.current.lock().await;
        if let Some(held) = current.as_ref().filter(|held| inner.reusable(held)) {
            return Ok(held.clone());
        }
        let grant = inner.shape.complete(
            Form::from([("grant_type".to_owned(), "client_credentials".to_owned())]),
            &inner.resource,
            &inner.scopes,
        );
        let fresh = inner.endpoint.token(grant).await?;
        *current = Some(fresh.clone());
        Ok(fresh)
    }
}

impl Inner {
    fn reusable(&self, tokens: &Tokens) -> bool {
        tokens
            .expires_at
            .is_some_and(|expiry| expiry > self.endpoint.now() + RENEWAL_MARGIN)
    }
}
