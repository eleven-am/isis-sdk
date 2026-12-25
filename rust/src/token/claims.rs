//! The registered claims every typed token is checked for.

use serde_json::{Map, Value};

use crate::error::{Error, TokenFailure};

/// The registered claims of a token payload, with times in seconds since the Unix epoch.
pub(crate) struct RegisteredClaims {
    issuer: String,
    audience: Vec<String>,
    expiry: Option<f64>,
    not_before: Option<f64>,
    issued_at: Option<f64>,
}

/// The last instant, in seconds since the Unix epoch, at which a token that expires at `expiry` is still accepted
/// with `leeway` seconds of clock tolerance: the one rule of the expiry check.
pub(crate) fn last_accepted_instant(expiry: f64, leeway: f64) -> f64 {
    expiry + leeway
}

fn optional_time(payload: &Map<String, Value>, name: &str) -> Result<Option<f64>, Error> {
    match payload.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(value)) => Ok(value.as_f64()),
        Some(_) => Err(Error::malformed(format!("{name} must be a number"))),
    }
}

fn optional_text(payload: &Map<String, Value>, name: &str) -> Result<String, Error> {
    match payload.get(name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(Error::malformed(format!("{name} must be a string"))),
    }
}

fn audiences(payload: &Map<String, Value>) -> Result<Vec<String>, Error> {
    match payload.get("aud") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(single)) => Ok(vec![single.clone()]),
        Some(Value::Array(members)) => members
            .iter()
            .map(|member| {
                member
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::malformed("aud holds a member that is not a string"))
            })
            .collect(),
        Some(_) => Err(Error::malformed(
            "aud must be a string or a list of strings",
        )),
    }
}

impl RegisteredClaims {
    /// Reads the registered claims; a claim of the wrong type is malformed.
    pub(crate) fn read(payload: &Map<String, Value>) -> Result<Self, Error> {
        optional_text(payload, "sub")?;
        optional_text(payload, "jti")?;
        Ok(Self {
            issuer: optional_text(payload, "iss")?,
            audience: audiences(payload)?,
            expiry: optional_time(payload, "exp")?,
            not_before: optional_time(payload, "nbf")?,
            issued_at: optional_time(payload, "iat")?,
        })
    }

    /// Checks issuer, audience and the validity window at `now` (seconds) with `leeway` seconds
    /// of tolerance. `exp` and `iat` must be present.
    pub(crate) fn validate(
        &self,
        issuer: &str,
        audience: &str,
        now: f64,
        leeway: f64,
    ) -> Result<(), Error> {
        let (Some(expiry), Some(issued_at)) = (self.expiry, self.issued_at) else {
            return Err(Error::malformed("exp and iat are required"));
        };
        if self.issuer != issuer {
            return Err(Error::token(TokenFailure::WrongIssuer, ""));
        }
        if !self.audience.iter().any(|member| member == audience) {
            return Err(Error::token(TokenFailure::WrongAudience, ""));
        }
        if self
            .not_before
            .is_some_and(|not_before| now + leeway < not_before)
        {
            return Err(Error::token(TokenFailure::NotYetValid, ""));
        }
        if now > last_accepted_instant(expiry, leeway) {
            return Err(Error::token(TokenFailure::Expired, ""));
        }
        if now + leeway < issued_at {
            return Err(Error::token(TokenFailure::NotYetValid, ""));
        }
        Ok(())
    }
}
