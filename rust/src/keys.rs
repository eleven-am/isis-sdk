//! The issuer's published signing keys: fetching, caching and signature verification.
//!
//! The key set is fetched lazily and kept for `max_age`. A signature that no cached key verifies
//! triggers one refetch, at most once per `refetch_interval`. When the issuer cannot be reached
//! the last fetched keys keep verifying until `expiry`, then verification fails closed. Concurrent
//! callers share one fetch, and a fetch survives the cancellation of the caller that started it.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::future::{BoxFuture, FutureExt, Shared};
use http::{Method, StatusCode};
use serde_json::{Map, Value};

use crate::error::Error;
use crate::http_client::{HttpClient, json_request, send_limited};
use crate::jose::alg::SigAlg;
use crate::jose::compact::Compact;
use crate::jose::public_key::PublicKey;

pub(crate) const DEFAULT_KEY_MAX_AGE: Duration = Duration::from_secs(5 * 60);
pub(crate) const DEFAULT_KEY_REFETCH_INTERVAL: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_KEY_EXPIRY: Duration = Duration::from_secs(10 * 60);

struct PublishedKey {
    key_id: Option<String>,
    algorithm: Option<String>,
    key: PublicKey,
}

struct Snapshot {
    keys: Vec<PublishedKey>,
    fetched_at: Instant,
    version: u64,
}

type Download = Shared<BoxFuture<'static, Result<Arc<Snapshot>, String>>>;

#[derive(Default)]
struct State {
    snapshot: Option<Arc<Snapshot>>,
    attempted_at: Option<Instant>,
    last_error: Option<String>,
    inflight: Option<Download>,
}

struct Inner {
    uri: String,
    http: Arc<dyn HttpClient>,
    max_age: Duration,
    refetch_interval: Duration,
    expiry: Duration,
    state: Mutex<State>,
}

/// The result of asking for a fetch: the key set now held, if any, and the last fetch failure.
struct Fetched {
    snapshot: Option<Arc<Snapshot>>,
    error: Option<String>,
}

/// The key cache of one issuer.
pub(crate) struct KeySet {
    shared: Arc<Inner>,
}

impl KeySet {
    pub(crate) fn new(
        uri: String,
        http: Arc<dyn HttpClient>,
        max_age: Duration,
        refetch_interval: Duration,
        expiry: Duration,
    ) -> Self {
        Self {
            shared: Arc::new(Inner {
                uri,
                http,
                max_age,
                refetch_interval,
                expiry,
                state: Mutex::default(),
            }),
        }
    }

    /// Verifies the signature of `compact` made with `algorithm`, refetching the key set once when
    /// no cached key verifies it.
    pub(crate) async fn verify(
        &self,
        compact: &Compact<'_>,
        algorithm: SigAlg,
    ) -> Result<(), Error> {
        let known = self.held().await?;
        let failure = match known.verify(compact, algorithm) {
            Ok(()) => return Ok(()),
            Err(failure) => failure,
        };
        let refetched = self.fetch(known.version).await;
        if let Some(error) = refetched.error {
            return Err(Error::KeysUnavailable(error));
        }
        match refetched.snapshot {
            Some(snapshot) if snapshot.version != known.version => {
                snapshot.verify(compact, algorithm)
            }
            _ => Err(failure),
        }
    }

    /// Resolves once a usable key set is held, fetching it when needed.
    pub(crate) async fn ready(&self) -> Result<(), Error> {
        self.held().await.map(|_| ())
    }

    async fn held(&self) -> Result<Arc<Snapshot>, Error> {
        let current = self.shared.lock().snapshot.clone();
        if let Some(current) = current
            .as_ref()
            .filter(|held| held.fetched_at.elapsed() < self.shared.max_age)
        {
            return Ok(current.clone());
        }
        let fetched = self.fetch(current.map_or(0, |held| held.version)).await;
        match fetched.snapshot {
            None => {
                Err(Error::KeysUnavailable(fetched.error.unwrap_or_else(|| {
                    "no key set has been fetched".to_owned()
                })))
            }
            Some(snapshot) if snapshot.fetched_at.elapsed() >= self.shared.expiry => {
                Err(Error::KeysUnavailable(format!(
                    "the key set was last fetched {}s ago, past its expiry of {}s",
                    snapshot.fetched_at.elapsed().as_secs(),
                    self.shared.expiry.as_secs()
                )))
            }
            Some(snapshot) => Ok(snapshot),
        }
    }

    async fn fetch(&self, observed_version: u64) -> Fetched {
        let pending = {
            let mut state = self.shared.lock();
            if let Some(current) = state
                .snapshot
                .as_ref()
                .filter(|held| held.version != observed_version)
            {
                return Fetched {
                    snapshot: Some(current.clone()),
                    error: None,
                };
            }
            match state.inflight.clone() {
                Some(pending) => pending,
                None if !state.may_attempt(self.shared.refetch_interval) => {
                    return Fetched {
                        snapshot: state.snapshot.clone(),
                        error: state.last_error.clone(),
                    };
                }
                None => {
                    let pending = Inner::download(self.shared.clone()).boxed().shared();
                    state.attempted_at = Some(Instant::now());
                    state.inflight = Some(pending.clone());
                    pending
                }
            }
        };
        match pending.await {
            Ok(snapshot) => Fetched {
                snapshot: Some(snapshot),
                error: None,
            },
            Err(error) => Fetched {
                snapshot: self.shared.lock().snapshot.clone(),
                error: Some(error),
            },
        }
    }
}

impl State {
    fn may_attempt(&self, interval: Duration) -> bool {
        self.attempted_at
            .is_none_or(|attempted| attempted.elapsed() >= interval)
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn download(shared: Arc<Self>) -> Result<Arc<Snapshot>, String> {
        let outcome = shared.read().await;
        let mut state = shared.lock();
        state.inflight = None;
        match outcome {
            Ok(keys) => {
                let version = state.snapshot.as_ref().map_or(0, |held| held.version) + 1;
                let snapshot = Arc::new(Snapshot {
                    keys,
                    fetched_at: Instant::now(),
                    version,
                });
                state.snapshot = Some(snapshot.clone());
                state.last_error = None;
                Ok(snapshot)
            }
            Err(error) => {
                state.last_error = Some(error.clone());
                Err(error)
            }
        }
    }

    async fn read(&self) -> Result<Vec<PublishedKey>, String> {
        let request = json_request(Method::GET, &self.uri, Bytes::new())
            .map_err(|error| error.to_string())?;
        let response = send_limited(self.http.as_ref(), request)
            .await
            .map_err(|error| error.to_string())?;
        if response.status() != StatusCode::OK {
            return Err(format!(
                "key set endpoint answered {}",
                response.status().as_u16()
            ));
        }
        let published: Value = serde_json::from_slice(response.body())
            .map_err(|error| format!("key set unreadable: {error}"))?;
        let keys: Vec<PublishedKey> = published
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| "key set unreadable: no keys member".to_owned())?
            .iter()
            .filter_map(Value::as_object)
            .filter_map(published_key)
            .collect();
        if keys.is_empty() {
            Err("key set is empty".to_owned())
        } else {
            Ok(keys)
        }
    }
}

fn published_key(jwk: &Map<String, Value>) -> Option<PublishedKey> {
    if jwk.get("use").and_then(Value::as_str) == Some("enc") {
        return None;
    }
    Some(PublishedKey {
        key_id: jwk.get("kid").and_then(Value::as_str).map(str::to_owned),
        algorithm: jwk.get("alg").and_then(Value::as_str).map(str::to_owned),
        key: PublicKey::from_jwk(jwk)?,
    })
}

impl Snapshot {
    fn verify(&self, compact: &Compact<'_>, algorithm: SigAlg) -> Result<(), Error> {
        let key_id = compact.key_id();
        let verified = self.candidates(key_id).any(|published| {
            published
                .algorithm
                .as_deref()
                .is_none_or(|declared| declared == algorithm.name())
                && published.key.verify(
                    algorithm,
                    compact.signing_input.as_bytes(),
                    &compact.signature,
                )
        });
        if verified {
            Ok(())
        } else {
            Err(Error::token(
                crate::error::TokenFailure::BadSignature,
                format!("no published key verifies the signature (kid {key_id:?})"),
            ))
        }
    }

    fn candidates<'snapshot>(
        &'snapshot self,
        key_id: &'snapshot str,
    ) -> impl Iterator<Item = &'snapshot PublishedKey> {
        let single = self.keys.len() == 1 && key_id.is_empty();
        self.keys.iter().filter(move |published| {
            single || (!key_id.is_empty() && published.key_id.as_deref() == Some(key_id))
        })
    }
}
