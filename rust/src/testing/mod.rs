//! Test support: an in-memory fake issuer and token minting.
//!
//! [`FakeIssuer`] serves discovery and the signing keys without any network and mints tokens that
//! verify against it, so applications can test their gate, resource and sign-in code. Available
//! with the `testing` feature.

mod approval_store;

pub use approval_store::run_approval_store_tests;
mod dpop;
mod issuer;
mod mint;

pub use dpop::dpop_proof;
pub use issuer::FakeIssuer;
pub use mint::{TYPE_ACCESS_TOKEN, TYPE_ASSERTION};
