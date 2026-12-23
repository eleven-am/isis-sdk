//! Tower layers that run the SDK's roles in front of a service.
//!
//! The layers answer a refused request themselves and, on success, put the verified
//! [`Caller`](crate::Caller) in the request extensions. Any tower-based framework works; with
//! axum, read it with `Extension<Caller>`.

mod gate;
mod resource;

pub use gate::{GateLayer, GateService};
pub use resource::{ResourceLayer, ResourceService};
