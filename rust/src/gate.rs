//! The gate role: an application behind the isis proxy.
//!
//! The proxy forwards an identity assertion in a header. A [`Gate`] verifies it and returns the
//! [`Caller`](crate::Caller).

use http::{HeaderMap, HeaderName, StatusCode};

use crate::Caller;
use crate::caller::CallerClaims;
use crate::error::Error;
use crate::issuer::Issuer;
use crate::refusal::Refusal;
use crate::token::TypedVerifier;

/// Verifies the identity assertions an application receives from the proxy in front of it.
pub struct Gate {
    issuer: Issuer,
    verifier: TypedVerifier,
    header: HeaderName,
}

impl Issuer {
    /// Builds a gate for assertions addressed to `audience`, the address of the application as the
    /// proxy knows it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the profile has no assertion settings, `audience` is
    /// empty, or the assertion header is not a valid header name.
    pub fn gate(&self, audience: &str) -> Result<Gate, Error> {
        let profile = self.profile();
        if profile.assertion_header().is_empty() {
            return Err(Error::configuration(
                "the profile has no assertion settings; set assertion_type and assertion_header",
            ));
        }
        if audience.is_empty() {
            return Err(Error::configuration(
                "a gate needs the audience its assertions carry",
            ));
        }
        let header = HeaderName::from_bytes(profile.assertion_header().as_bytes())
            .map_err(|_| Error::configuration("the assertion header is not a valid header name"))?;
        Ok(Gate {
            issuer: self.clone(),
            verifier: TypedVerifier::new(
                self.clone(),
                profile.gate_audience(audience),
                vec![profile.assertion_type().to_owned()],
            ),
            header,
        })
    }
}

impl Gate {
    /// Verifies the assertion in `headers` and returns the caller it describes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoCredential`] when the assertion header is absent or empty,
    /// [`Error::KeysUnavailable`] when the issuer keys cannot be read, and
    /// [`Error::InvalidToken`] when the assertion is refused.
    pub async fn verify(&self, headers: &HeaderMap) -> Result<Caller, Error> {
        let assertion = headers
            .get(&self.header)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if assertion.is_empty() {
            return Err(Error::NoCredential);
        }
        let profile = self.issuer.profile();
        let payload = self.verifier.verify(assertion).await?;
        CallerClaims::decode(profile, payload)?.caller(profile, profile.gate_credential())
    }

    /// The response to send for a failed [`Gate::verify`]: 503 when the issuer keys are
    /// unavailable, 401 otherwise.
    pub fn refusal(&self, error: &Error) -> Refusal {
        let status = match error {
            Error::KeysUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::UNAUTHORIZED,
        };
        Refusal::new(status, Vec::new())
    }
}
