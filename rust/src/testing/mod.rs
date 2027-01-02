//! Test support for issuer and app-owned approval stores, enabled with the `testing` feature.
//!
//! Use [`FakeIssuer`] to test gate, resource and sign-in code without a network.
//! Use [`run_approval_store_tests`] to check an app's durable approval store.

mod approval_store;
mod dpop;
mod issuer;
mod mint;

pub use approval_store::run_approval_store_tests;
pub use dpop::dpop_proof;
pub use issuer::FakeIssuer;
pub use mint::{TYPE_ACCESS_TOKEN, TYPE_ASSERTION};
