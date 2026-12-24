//! The optional checks a [`Gate`](crate::Gate) makes besides verifying the assertion.

use std::net::IpAddr;

use http::HeaderMap;
use http::header::ORIGIN;

use crate::address::{canonical_origin, is_origin};
use crate::caller::{Caller, Credential};
use crate::error::Error;
use crate::ip_prefix::IpPrefix;

/// The peer-address and `Origin` checks a gate was configured with; both are off by default.
#[derive(Debug, Clone, Default)]
pub(crate) struct GateChecks {
    proxies: Option<Vec<IpPrefix>>,
    origins: Option<Vec<String>>,
}

impl GateChecks {
    pub(crate) fn with_proxies(mut self, prefixes: Vec<IpPrefix>) -> Result<Self, Error> {
        if prefixes.is_empty() {
            return Err(Error::configuration(
                "with_trusted_proxies needs at least one prefix",
            ));
        }
        self.proxies = Some(prefixes);
        Ok(self)
    }

    pub(crate) fn with_origins(mut self, origins: Vec<String>) -> Result<Self, Error> {
        if origins.is_empty() {
            return Err(Error::configuration(
                "with_session_origins needs at least one origin",
            ));
        }
        if let Some(invalid) = origins.iter().find(|origin| !is_origin(origin)) {
            return Err(Error::configuration(format!(
                "with_session_origins entry {invalid:?} is not an origin such as https://app.example.com"
            )));
        }
        self.origins = Some(
            origins
                .iter()
                .map(|origin| canonical_origin(origin))
                .collect(),
        );
        Ok(self)
    }

    /// [`Error::UntrustedSource`] unless a peer is known and inside a trusted prefix.
    pub(crate) fn check_peer(&self, peer: Option<IpAddr>) -> Result<(), Error> {
        let Some(proxies) = &self.proxies else {
            return Ok(());
        };
        match peer {
            Some(address) if proxies.iter().any(|prefix| prefix.contains(address)) => Ok(()),
            _ => Err(Error::UntrustedSource),
        }
    }

    /// [`Error::CrossOrigin`] for a session caller whose `Origin` header is present and not allowed.
    pub(crate) fn check_origin(&self, headers: &HeaderMap, caller: &Caller) -> Result<(), Error> {
        let Some(allowed) = &self.origins else {
            return Ok(());
        };
        let Some(origin) = headers.get(ORIGIN) else {
            return Ok(());
        };
        let permitted = origin
            .to_str()
            .is_ok_and(|origin| origin.is_empty() || allowed.contains(&canonical_origin(origin)));
        if caller.credential == Credential::Session && !permitted {
            return Err(Error::CrossOrigin);
        }
        Ok(())
    }
}
