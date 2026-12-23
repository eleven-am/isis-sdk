//! Test support: an in-memory fake issuer and token minting.
//!
//! [`FakeIssuer`] serves discovery and the signing keys without any network and mints tokens that
//! verify against it, so applications can test their gate, resource and sign-in code. Available
//! with the `testing` feature.

mod issuer;
mod mint;

pub use issuer::FakeIssuer;
pub use mint::TYPE_ASSERTION;
