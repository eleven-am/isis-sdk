//! Verification of a token of a known type for a known audience.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use super::claims::{RegisteredClaims, last_accepted_instant};
use crate::error::{Error, TokenFailure};
use crate::issuer::Issuer;
use crate::jose::alg::SigAlg;
use crate::jose::compact::Compact;

/// The span past the last accepted instant that absorbs the rounding of an `f64` time.
const CLOCK_RESOLUTION: Duration = Duration::from_millis(1);

/// Stands in for an instant too far ahead to represent: about 8,700 years past the epoch, which
/// every platform's `SystemTime` can hold (Windows stops near the year 30828).
const FAR_FUTURE: Duration = Duration::from_secs(1 << 38);

/// Verifies tokens of the given `typ` values issued for one audience.
///
/// The order of the checks is part of the contract: parse, algorithm allow-list, `typ`,
/// signature, then registered claims.
pub(crate) struct TypedVerifier {
    issuer: Issuer,
    types: Option<Vec<String>>,
    audience: String,
}

impl TypedVerifier {
    pub(crate) fn new(issuer: Issuer, audience: String, types: Vec<String>) -> Self {
        Self {
            issuer,
            types: Some(types),
            audience,
        }
    }

    /// A verifier that does not look at `typ`, for ID tokens.
    pub(crate) fn untyped(issuer: Issuer, audience: String) -> Self {
        Self {
            issuer,
            types: None,
            audience,
        }
    }

    /// The first instant at which this verifier no longer accepts a token that expires at `expiry`
    /// (seconds since the Unix epoch): just past the last instant it accepts, so a record held
    /// until then covers every instant the token verifies. An overflowing instant is the far
    /// future.
    pub(crate) fn refused_from(&self, expiry: f64) -> SystemTime {
        let last_accepted = last_accepted_instant(expiry, self.issuer.leeway().as_secs_f64());
        Duration::try_from_secs_f64(last_accepted.max(0.0))
            .ok()
            .and_then(|since_epoch| UNIX_EPOCH.checked_add(since_epoch))
            .and_then(|instant| instant.checked_add(CLOCK_RESOLUTION))
            .unwrap_or_else(|| UNIX_EPOCH + FAR_FUTURE)
    }

    /// Verifies `raw` and returns its payload.
    pub(crate) async fn verify(&self, raw: &str) -> Result<Map<String, Value>, Error> {
        self.verify_signed(raw).await.map(|(payload, _)| payload)
    }

    /// Verifies `raw` and returns its payload and the algorithm that signed it.
    pub(crate) async fn verify_signed(
        &self,
        raw: &str,
    ) -> Result<(Map<String, Value>, SigAlg), Error> {
        let compact = Compact::parse(raw).map_err(Error::malformed)?;
        let algorithm = compact
            .algorithm_in(self.issuer.algorithms())
            .ok_or_else(|| {
                Error::token(
                    TokenFailure::DisallowedAlgorithm,
                    "the token algorithm is not accepted",
                )
            })?;
        if let Some(types) = &self.types
            && !self.issuer.profile().matches_type(types, &compact.header)
        {
            return Err(Error::token(
                TokenFailure::WrongType,
                format!("expected {}", types.join(" or ")),
            ));
        }
        self.issuer.keys().verify(&compact, algorithm).await?;
        let payload = match serde_json::from_slice(&compact.payload) {
            Ok(Value::Object(payload)) => payload,
            Ok(_) => return Err(Error::malformed("the payload is not a JSON object")),
            Err(error) => return Err(Error::malformed(error.to_string())),
        };
        RegisteredClaims::read(&payload)?.validate(
            self.issuer.url(),
            &self.audience,
            self.issuer.now_seconds(),
            self.issuer.leeway().as_secs_f64(),
        )?;
        Ok((payload, algorithm))
    }
}
