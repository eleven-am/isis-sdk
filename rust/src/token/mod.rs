//! Verification of signed tokens: signature, type, issuer, audience and time.

mod claims;
#[cfg(test)]
mod critical_test;
mod typed;

pub(crate) use typed::TypedVerifier;
