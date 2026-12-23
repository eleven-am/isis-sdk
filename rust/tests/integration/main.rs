//! Integration scenarios against a real isis, Postgres and Envoy.
//!
//! They skip unless `ISIS_SDK_IT_ISSUER` is set; see `go/integration/README.md` for the stack and
//! the variables. The scenarios share the fixed listeners Envoy and the issuer call, so they run
//! in parallel with `cargo test --test integration`.

mod app;
mod apps;
mod browser;
mod envoy;
mod exchange;
mod gate;
mod resource_dpop;
mod service;
mod stack;
mod upstream;
