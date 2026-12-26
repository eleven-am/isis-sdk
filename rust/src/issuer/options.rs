//! Settings of an [`Issuer`](super::Issuer).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::error::Error;
use crate::http_client::HttpClient;
use crate::keys::{DEFAULT_KEY_EXPIRY, DEFAULT_KEY_MAX_AGE, DEFAULT_KEY_REFETCH_INTERVAL};
use crate::profile::Profile;
use crate::replay::{CappedReplayStore, ReplayStore};

const MAX_LEEWAY: Duration = Duration::from_secs(30);
const DEFAULT_LEEWAY: Duration = MAX_LEEWAY;

/// A source of the current time, replaceable for tests.
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Settings for [`Issuer::discover`](super::Issuer::discover) and
/// [`Issuer::new`](super::Issuer::new). Every setting has a default.
#[derive(Clone)]
pub struct IssuerOptions {
    http_client: Option<Arc<dyn HttpClient>>,
    replay_store: Option<Arc<dyn ReplayStore>>,
    leeway: Duration,
    clock: Clock,
    profile: Profile,
    allow_insecure_requests: bool,
    key_max_age: Duration,
    key_refetch_interval: Duration,
    key_expiry: Duration,
}

impl Default for IssuerOptions {
    fn default() -> Self {
        Self {
            http_client: None,
            replay_store: None,
            leeway: DEFAULT_LEEWAY,
            clock: Arc::new(SystemTime::now),
            profile: Profile::isis(),
            allow_insecure_requests: false,
            key_max_age: DEFAULT_KEY_MAX_AGE,
            key_refetch_interval: DEFAULT_KEY_REFETCH_INTERVAL,
            key_expiry: DEFAULT_KEY_EXPIRY,
        }
    }
}

/// Settings after defaults and consistency checks.
pub(crate) struct ResolvedOptions {
    pub(crate) http_client: Arc<dyn HttpClient>,
    pub(crate) replay_store: Arc<dyn ReplayStore>,
    pub(crate) leeway: Duration,
    pub(crate) clock: Clock,
    pub(crate) profile: Profile,
    pub(crate) allow_insecure_requests: bool,
    pub(crate) key_max_age: Duration,
    pub(crate) key_refetch_interval: Duration,
    pub(crate) key_expiry: Duration,
}

impl IssuerOptions {
    /// Starts from the defaults: the isis profile, the reqwest client, 30 seconds of clock leeway,
    /// keys cached for 5 minutes, refetched at most every 30 seconds and trusted for 10 minutes
    /// after the last successful fetch.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sends every request through `client` instead of the default reqwest client.
    pub fn http_client(mut self, client: Arc<dyn HttpClient>) -> Self {
        self.http_client = Some(client);
        self
    }

    /// Records DPoP proofs and gate assertions in `store`. By default all issuers
    /// and gates in the process share one in-memory store of 65,536 entries.
    /// A deployment with several replicas needs a shared store.
    pub fn replay_store(mut self, store: Arc<dyn ReplayStore>) -> Self {
        self.replay_store = Some(store);
        self
    }

    /// Allows `http` URLs for the issuer and its endpoints. For tests and local development only.
    pub fn allow_insecure_requests(mut self) -> Self {
        self.allow_insecure_requests = true;
        self
    }

    /// Reads tokens with `profile` instead of the isis profile.
    pub fn profile(mut self, profile: Profile) -> Self {
        self.profile = profile;
        self
    }

    /// Tolerates this much clock difference between the issuer and this process, up to 30 seconds.
    pub fn leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// Reads the current time from `clock`.
    pub fn clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// How long a fetched key set is used without being fetched again.
    pub fn key_max_age(mut self, max_age: Duration) -> Self {
        self.key_max_age = max_age;
        self
    }

    /// The shortest time between two key set fetches.
    pub fn key_refetch_interval(mut self, interval: Duration) -> Self {
        self.key_refetch_interval = interval;
        self
    }

    /// How long after the last successful fetch the keys still verify when the issuer is down.
    pub fn key_expiry(mut self, expiry: Duration) -> Self {
        self.key_expiry = expiry;
        self
    }

    pub(crate) fn resolve(self) -> Result<ResolvedOptions, Error> {
        if self.leeway > MAX_LEEWAY {
            return Err(Error::configuration(format!(
                "clock leeway must not exceed {} seconds",
                MAX_LEEWAY.as_secs()
            )));
        }
        if self.key_max_age < self.key_refetch_interval {
            return Err(Error::configuration(format!(
                "the key max age {:?} is shorter than the key refetch interval {:?}",
                self.key_max_age, self.key_refetch_interval
            )));
        }
        if self.key_expiry < self.key_max_age {
            return Err(Error::configuration(format!(
                "the key expiry {:?} is shorter than the key max age {:?}; raise it with key_expiry",
                self.key_expiry, self.key_max_age
            )));
        }
        let replay_store = self
            .replay_store
            .unwrap_or_else(|| Arc::new(CappedReplayStore::process(self.clock.clone())));
        Ok(ResolvedOptions {
            http_client: default_client(self.http_client)?,
            replay_store,
            leeway: self.leeway,
            clock: self.clock,
            profile: self.profile,
            allow_insecure_requests: self.allow_insecure_requests,
            key_max_age: self.key_max_age,
            key_refetch_interval: self.key_refetch_interval,
            key_expiry: self.key_expiry,
        })
    }
}

#[cfg(feature = "reqwest")]
fn default_client(supplied: Option<Arc<dyn HttpClient>>) -> Result<Arc<dyn HttpClient>, Error> {
    match supplied {
        Some(client) => Ok(client),
        None => Ok(Arc::new(crate::ReqwestClient::new()?)),
    }
}

#[cfg(not(feature = "reqwest"))]
fn default_client(supplied: Option<Arc<dyn HttpClient>>) -> Result<Arc<dyn HttpClient>, Error> {
    supplied.ok_or_else(|| {
        Error::configuration("an HTTP client is required when the reqwest feature is off")
    })
}
