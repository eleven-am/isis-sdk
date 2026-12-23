//! The decisions that differ between the isis profile and standards profiles.

use serde_json::{Map, Value};

use super::{Profile, TYPE_JWT};
use crate::address::canonical_origin;
use crate::caller::Credential;
use crate::error::Error;
use crate::jose::alg::{SUPPORTED, SigAlg};

const MEDIA_TYPE_PREFIX: &str = "application/";

fn media_type(name: &str) -> String {
    let lowered = name.to_ascii_lowercase();
    lowered
        .strip_prefix(MEDIA_TYPE_PREFIX)
        .map_or(lowered.clone(), str::to_owned)
}

impl Profile {
    /// The algorithms accepted for an issuer that advertises `advertised`.
    pub(crate) fn signing_algorithms(&self, advertised: &[String]) -> Result<Vec<SigAlg>, Error> {
        if let Some(configured) = &self.algorithms {
            return Ok(configured.clone());
        }
        if advertised.is_empty() {
            return Ok(vec![SigAlg::Rs256]);
        }
        let accepted: Vec<SigAlg> = SUPPORTED
            .into_iter()
            .filter(|algorithm| advertised.iter().any(|name| name == algorithm.name()))
            .collect();
        if accepted.is_empty() {
            return Err(Error::configuration(format!(
                "the issuer advertises no accepted signing algorithm, only {}",
                advertised.join(", ")
            )));
        }
        Ok(accepted)
    }

    /// Whether the `typ` header of a token is one of `expected`.
    pub(crate) fn matches_type(&self, expected: &[String], header: &Map<String, Value>) -> bool {
        let declared = header.get("typ");
        let text = declared.and_then(Value::as_str);
        expected.iter().any(|candidate| {
            if !self.is_standard() {
                return text == Some(candidate.as_str());
            }
            if media_type(candidate) == media_type(TYPE_JWT) && declared.is_none() {
                return true;
            }
            text.is_some_and(|declared| media_type(declared) == media_type(candidate))
        })
    }

    /// Whether discovery falls back to RFC 8414 metadata when OpenID configuration is missing.
    pub(crate) fn accepts_discovery_fallback(&self) -> bool {
        self.is_standard()
    }

    /// The display name of a person: `name`, or under a standards profile `preferred_username`.
    pub(crate) fn display_name(
        &self,
        name: &str,
        preferred: Option<&Value>,
    ) -> Result<String, Error> {
        match preferred {
            Some(preferred) if name.is_empty() && self.is_standard() && !preferred.is_null() => {
                preferred
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::malformed("preferred_username must be a string"))
            }
            _ => Ok(name.to_owned()),
        }
    }

    /// The credential of a gate caller when the assertion does not state one.
    pub(crate) fn gate_credential(&self) -> Option<Credential> {
        self.is_standard().then_some(Credential::Session)
    }

    /// The audience a gate expects for the application address `audience`.
    pub(crate) fn gate_audience(&self, audience: &str) -> String {
        if self.is_standard() {
            audience.to_owned()
        } else {
            canonical_origin(audience)
        }
    }
}
