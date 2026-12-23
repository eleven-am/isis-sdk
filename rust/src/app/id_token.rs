//! ID token verification (OpenID Connect Core section 3.1.3.7).

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, SHA384, SHA512, digest};
use serde_json::{Map, Value};

use super::App;
use super::flow::Flow;
use crate::error::{Error, TokenFailure};
use crate::jose::alg::SigAlg;
use crate::jose::b64;
use crate::token::TypedVerifier;

/// Whether two strings are equal, decided in constant time.
pub(super) fn same_text(left: &str, right: &str) -> bool {
    verify_slices_are_equal(left.as_bytes(), right.as_bytes()).is_ok()
}

/// A member that must be a string when present; `null` counts as absent.
fn optional_text<'payload>(
    payload: &'payload Map<String, Value>,
    name: &str,
) -> Result<Option<&'payload str>, Error> {
    match payload.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(Error::malformed(format!("{name} must be a string"))),
    }
}

impl App {
    /// Verifies `raw` as an ID token for this client and, when it carries `at_hash`, checks it
    /// against `access_token`. Returns the payload.
    pub(super) async fn verify_identity_token(
        &self,
        raw: &str,
        access_token: &str,
    ) -> Result<Map<String, Value>, Error> {
        let verifier = TypedVerifier::untyped(self.issuer.clone(), self.client_id.clone());
        let (payload, algorithm) = verifier.verify_signed(raw).await?;
        if optional_text(&payload, "sub")?.is_none_or(str::is_empty) {
            return Err(Error::malformed("sub is required"));
        }
        self.check_authorized_party(&payload)?;
        check_access_token_hash(&payload, algorithm, access_token)?;
        Ok(payload)
    }

    fn check_authorized_party(&self, payload: &Map<String, Value>) -> Result<(), Error> {
        let wrong_audience = |detail: &str| Error::token(TokenFailure::WrongAudience, detail);
        match optional_text(payload, "azp")? {
            Some(party) if party != self.client_id => Err(wrong_audience("azp is not this client")),
            None if matches!(payload.get("aud"), Some(Value::Array(members)) if members.len() > 1) => {
                Err(wrong_audience(
                    "azp is required when there are several audiences",
                ))
            }
            _ => Ok(()),
        }
    }
}

fn check_access_token_hash(
    payload: &Map<String, Value>,
    algorithm: SigAlg,
    access_token: &str,
) -> Result<(), Error> {
    let Some(claimed) = optional_text(payload, "at_hash")? else {
        return Ok(());
    };
    let function = match algorithm {
        SigAlg::Rs384 | SigAlg::Ps384 | SigAlg::Es384 => &SHA384,
        SigAlg::Rs512 | SigAlg::Ps512 | SigAlg::Es512 | SigAlg::EdDsa => &SHA512,
        _ => &SHA256,
    };
    let full = digest(function, access_token.as_bytes());
    let half = &full.as_ref()[..full.as_ref().len() / 2];
    if same_text(claimed, &b64::encode(half)) {
        Ok(())
    } else {
        Err(Error::malformed("at_hash does not match the access token"))
    }
}

impl App {
    /// Checks the authentication against what the sign-in asked for: `max_age` needs a recent
    /// `auth_time`, `acr_values` need a listed `acr`.
    pub(super) fn check_authentication(
        &self,
        flow: &Flow,
        auth_time: Option<f64>,
        acr: &str,
    ) -> Result<(), Error> {
        if let Some(max_age) = flow.max_age {
            let auth_time = auth_time
                .ok_or_else(|| Error::malformed("auth_time is required when max_age is sent"))?;
            let deadline = auth_time + max_age as f64;
            if self.issuer.now_seconds() - self.issuer.leeway().as_secs_f64() > deadline {
                return Err(Error::token(TokenFailure::StaleAuthentication, ""));
            }
        }
        if !flow.acr_values.is_empty() && !flow.acr_values.iter().any(|accepted| accepted == acr) {
            return Err(Error::token(TokenFailure::UnmetAcr, ""));
        }
        Ok(())
    }
}
