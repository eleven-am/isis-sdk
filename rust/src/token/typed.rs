//! Verification of a token of a known type for a known audience.

use serde_json::{Map, Value};

use super::claims::RegisteredClaims;
use crate::error::{Error, TokenFailure};
use crate::issuer::Issuer;
use crate::jose::compact::Compact;

/// Verifies tokens of the given `typ` values issued for one audience.
///
/// The order of the checks is part of the contract: parse, algorithm allow-list, `typ`,
/// signature, then registered claims.
pub(crate) struct TypedVerifier {
    issuer: Issuer,
    types: Vec<String>,
    audience: String,
}

impl TypedVerifier {
    pub(crate) fn new(issuer: Issuer, audience: String, types: Vec<String>) -> Self {
        Self {
            issuer,
            types,
            audience,
        }
    }

    /// Verifies `raw` and returns its payload.
    pub(crate) async fn verify(&self, raw: &str) -> Result<Map<String, Value>, Error> {
        let compact = Compact::parse(raw).map_err(Error::malformed)?;
        let algorithm = compact
            .algorithm_in(self.issuer.algorithms())
            .ok_or_else(|| {
                Error::token(
                    TokenFailure::DisallowedAlgorithm,
                    "the token algorithm is not accepted",
                )
            })?;
        if !self
            .issuer
            .profile()
            .matches_type(&self.types, &compact.header)
        {
            return Err(Error::token(
                TokenFailure::WrongType,
                format!("expected {}", self.types.join(" or ")),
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
        Ok(payload)
    }
}
