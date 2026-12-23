//! Verification of signed tokens: signature, type, issuer, audience and time.

mod claims;
mod typed;

pub(crate) use typed::TypedVerifier;
