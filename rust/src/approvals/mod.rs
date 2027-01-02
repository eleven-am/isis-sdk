//! Durable application-side action approvals with an explicit execution fence.

mod digest;
mod guard;
mod model;

pub use digest::{action_digest, live, poll_disposition};
pub use guard::{Guard, GuardConfig};
pub use model::{
    Acknowledgment, Binding, Effect, EffectResult, Execution, Intent, Outcome, PollReply, Record,
    Stage, Status, Store, Transport,
};

/// An approval lifecycle or transport operation failed.
#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    /// The issuer, app, or stored intent supplied malformed state.
    #[error("invalid approval state")]
    Invalid,
    /// An operation ID was reused for different content or a different proof key.
    #[error("approval operation conflict")]
    Conflict,
    /// No approval can be used or observed by this caller.
    #[error("approval unavailable")]
    Unavailable,
    /// The app's durable store did not complete an operation.
    #[error("approval storage unavailable")]
    Storage,
    /// The request could not be completed with the issuer.
    #[error("approval issuer request failed")]
    Issuer,
}

#[cfg(test)]
mod tests;
