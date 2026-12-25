//! The issuer: the identity provider every role of the SDK hangs off.
//!
//! One [`Issuer`] per process, built with [`Issuer::discover`] (one discovery request) or
//! [`Issuer::new`] (metadata you supply, no request). It is a cheap [`Clone`] and is shared
//! between the roles.

mod discovery;
mod metadata;
mod options;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use metadata::IssuerMetadata;
pub use options::{Clock, IssuerOptions};

use crate::dpop::ProofVerifier;
use crate::error::Error;
use crate::http_client::HttpClient;
use crate::jose::alg::SigAlg;
use crate::keys::KeySet;
use crate::profile::Profile;
use crate::replay::ReplayStore;
use metadata::{insecure_address, uses_https};
use options::ResolvedOptions;

struct Inner {
    url: String,
    metadata: IssuerMetadata,
    open_id_connect: bool,
    allow_insecure_requests: bool,
    http: Arc<dyn HttpClient>,
    proofs: ProofVerifier,
    replays: Arc<dyn ReplayStore>,
    algorithms: Vec<SigAlg>,
    leeway: Duration,
    clock: Clock,
    profile: Profile,
    keys: KeySet,
}

/// An identity provider the application trusts.
#[derive(Clone)]
pub struct Issuer {
    inner: Arc<Inner>,
}

impl Issuer {
    /// Discovers the issuer at `issuer_url` with one request to its OpenID configuration (or, for
    /// standards profiles, its RFC 8414 metadata).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the options are inconsistent, the URL is not https
    /// (unless insecure requests are allowed), or discovery fails, and
    /// [`Error::IssuerMismatch`] when the document names another issuer.
    pub async fn discover(issuer_url: &str, options: IssuerOptions) -> Result<Self, Error> {
        let options = options.resolve()?;
        if !options.allow_insecure_requests && !uses_https(issuer_url) {
            return Err(insecure_address("the issuer URL"));
        }
        let discovered = discovery::discover_metadata(
            options.http_client.as_ref(),
            &options.profile,
            issuer_url,
        )
        .await?;
        if discovered.document.issuer != issuer_url {
            return Err(Error::IssuerMismatch(format!(
                "the discovery document of {issuer_url} names {}",
                discovered.document.issuer
            )));
        }
        Self::build(discovered.document, discovered.open_id_connect, options)
    }

    /// Builds an issuer from `metadata` without any request.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the options are inconsistent, the metadata lacks an
    /// issuer or `jwks_uri`, an address is not https (unless insecure requests are allowed), or
    /// the issuer advertises no signing algorithm the profile accepts.
    pub fn new(metadata: IssuerMetadata, options: IssuerOptions) -> Result<Self, Error> {
        Self::build(metadata, true, options.resolve()?)
    }

    fn build(
        metadata: IssuerMetadata,
        open_id_connect: bool,
        options: ResolvedOptions,
    ) -> Result<Self, Error> {
        metadata.require()?;
        if !options.allow_insecure_requests {
            metadata.require_secure(&options.profile)?;
        }
        let algorithms = options
            .profile
            .signing_algorithms(&metadata.signing_algorithms)?;
        let keys = KeySet::new(
            metadata.jwks_uri.clone(),
            options.http_client.clone(),
            options.key_max_age,
            options.key_refetch_interval,
            options.key_expiry,
        );
        Ok(Self {
            inner: Arc::new(Inner {
                url: metadata.issuer.clone(),
                metadata,
                open_id_connect,
                allow_insecure_requests: options.allow_insecure_requests,
                http: options.http_client,
                proofs: ProofVerifier::new(options.replay_store.clone(), options.clock.clone()),
                replays: options.replay_store,
                algorithms,
                leeway: options.leeway,
                clock: options.clock,
                profile: options.profile,
                keys,
            }),
        })
    }

    /// The issuer identifier.
    pub fn url(&self) -> &str {
        &self.inner.url
    }

    /// Fetches the signing keys now, so a misconfigured issuer fails at start-up rather than on
    /// the first request.
    ///
    /// # Errors
    ///
    /// Returns [`Error::KeysUnavailable`] when the key set cannot be read.
    pub async fn ready(&self) -> Result<(), Error> {
        self.inner.keys.ready().await
    }

    pub(crate) fn metadata(&self) -> &IssuerMetadata {
        &self.inner.metadata
    }

    pub(crate) fn is_open_id_connect(&self) -> bool {
        self.inner.open_id_connect
    }

    pub(crate) fn allows_insecure_requests(&self) -> bool {
        self.inner.allow_insecure_requests
    }

    pub(crate) fn http(&self) -> &dyn HttpClient {
        self.inner.http.as_ref()
    }

    pub(crate) fn replays(&self) -> &dyn ReplayStore {
        self.inner.replays.as_ref()
    }

    pub(crate) fn proofs(&self) -> &ProofVerifier {
        &self.inner.proofs
    }

    pub(crate) fn algorithms(&self) -> &[SigAlg] {
        &self.inner.algorithms
    }

    pub(crate) fn profile(&self) -> &Profile {
        &self.inner.profile
    }

    pub(crate) fn keys(&self) -> &KeySet {
        &self.inner.keys
    }

    pub(crate) fn leeway(&self) -> Duration {
        self.inner.leeway
    }

    pub(crate) fn now(&self) -> SystemTime {
        (self.inner.clock)()
    }

    pub(crate) fn now_seconds(&self) -> f64 {
        self.now().duration_since(UNIX_EPOCH).map_or_else(
            |before| -before.duration().as_secs_f64(),
            |since| since.as_secs_f64(),
        )
    }
}
