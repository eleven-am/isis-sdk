//! Integration scenarios against a real isis, Postgres and Envoy.
//!
//! They skip unless `ISIS_SDK_IT_ISSUER` is set; see `go/integration/README.md` for the stack and
//! the variables. Run with `cargo test --test integration -- --test-threads=1`.

mod gate;
mod stack;
