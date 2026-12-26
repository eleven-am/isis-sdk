//! Replay protection for DPoP proofs.
//!
//! A proof may be accepted once. [`ReplayStore`] records the identifier of every accepted proof
//! until the proof can no longer pass the freshness check. The default store lives in the memory
//! of the process; a deployment with several replicas supplies a shared one.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::SystemTime;

use futures_util::future::BoxFuture;

use crate::error::ReplayError;
use crate::issuer::Clock;

const PROCESS_CAPACITY: usize = 65_536;

/// A record of the proofs accepted so far.
pub trait ReplayStore: Send + Sync + 'static {
    /// Atomically checks and records `key` until `expires` and resolves to `true`, or to `false` when `key` is already
    /// recorded and has not expired. An error means the store cannot decide, and the request is
    /// refused as unavailable rather than accepted unchecked.
    fn remember(&self, key: &str, expires: SystemTime) -> BoxFuture<'_, Result<bool, ReplayError>>;
}

/// The recorded proofs: by key for lookup, and by arrival for expiring the oldest first.
#[derive(Default)]
struct Ledger {
    next_sequence: u64,
    order: BTreeMap<u64, String>,
    entries: HashMap<String, (u64, SystemTime)>,
    earliest_expiry: Option<SystemTime>,
}

/// The ledger every issuer of the process shares unless it brings its own store.
static PROCESS_LEDGER: LazyLock<Arc<Mutex<Ledger>>> = LazyLock::new(Arc::default);

/// A [`ReplayStore`] in process memory with a fixed capacity.
///
/// Expired entries are dropped as time passes. When the store is full of live entries it refuses
/// to decide, so an attacker flooding it cannot make an old proof acceptable again.
#[derive(Clone)]
pub struct CappedReplayStore {
    ledger: Arc<Mutex<Ledger>>,
    capacity: usize,
    clock: Clock,
}

impl CappedReplayStore {
    /// A store holding at most `capacity` live proofs, reading the time from `clock`.
    pub fn new(capacity: usize, clock: Clock) -> Self {
        Self {
            ledger: Arc::default(),
            capacity,
            clock,
        }
    }

    /// The store shared by every issuer of the process that does not bring its own: it holds
    /// 65 536 proofs.
    pub(crate) fn process(clock: Clock) -> Self {
        Self {
            ledger: PROCESS_LEDGER.clone(),
            capacity: PROCESS_CAPACITY,
            clock,
        }
    }

    /// Decides about `key` as of `now`; an error when the store is full of live entries.
    fn remember_at(
        &self,
        key: &str,
        expires: SystemTime,
        now: SystemTime,
    ) -> Result<bool, ReplayError> {
        let mut ledger = self.ledger.lock().unwrap_or_else(PoisonError::into_inner);
        ledger.drop_expired_head(now);
        if let Some(&(sequence, held_until)) = ledger.entries.get(key) {
            if held_until > now {
                return Ok(false);
            }
            ledger.forget(sequence);
        }
        if ledger.entries.len() >= self.capacity {
            ledger.sweep(now);
        }
        if ledger.entries.len() >= self.capacity {
            return Err(ReplayError::new("the replay cache is full"));
        }
        ledger.insert(key, expires);
        Ok(true)
    }
}

impl ReplayStore for CappedReplayStore {
    fn remember(&self, key: &str, expires: SystemTime) -> BoxFuture<'_, Result<bool, ReplayError>> {
        let outcome = self.remember_at(key, expires, (self.clock)());
        Box::pin(std::future::ready(outcome))
    }
}

impl Ledger {
    /// Records `key` as the newest entry.
    fn insert(&mut self, key: &str, expires: SystemTime) {
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        self.order.insert(sequence, key.to_owned());
        self.entries.insert(key.to_owned(), (sequence, expires));
        if self
            .earliest_expiry
            .is_some_and(|earliest| expires < earliest)
        {
            self.earliest_expiry = Some(expires);
        }
    }

    /// Removes the entry that arrived as `sequence`.
    fn forget(&mut self, sequence: u64) {
        if let Some(key) = self.order.remove(&sequence) {
            self.entries.remove(&key);
        }
    }

    /// Drops expired entries from the oldest end until a live one is found.
    fn drop_expired_head(&mut self, now: SystemTime) {
        while let Some((&sequence, key)) = self.order.first_key_value() {
            let expired = self
                .entries
                .get(key)
                .is_none_or(|&(_, expires)| expires <= now);
            if !expired {
                break;
            }
            self.forget(sequence);
        }
    }

    /// Drops every expired entry, unless none can have expired yet.
    fn sweep(&mut self, now: SystemTime) {
        if self.earliest_expiry.is_some_and(|earliest| now < earliest) {
            return;
        }
        let expired: Vec<u64> = self
            .entries
            .values()
            .filter(|&&(_, expires)| expires <= now)
            .map(|&(sequence, _)| sequence)
            .collect();
        for sequence in expired {
            self.forget(sequence);
        }
        self.earliest_expiry = self.entries.values().map(|&(_, expires)| expires).min();
    }
}
