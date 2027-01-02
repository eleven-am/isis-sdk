//! Durable application-side action approvals with an explicit execution fence.

mod digest;
mod guard;
mod model;
pub(crate) mod protocol;

pub use digest::action_digest;
pub use guard::{Guard, GuardConfig};
pub use model::{
    Acknowledgment, Binding, DecisionMethod, Effect, EffectResult, Execution, Intent, Outcome,
    Phase, PollReply, PollState, Record, Stage, Status, Store, TerminalStatus, Transport,
    VerifiedBinding,
};

/// An approval lifecycle or transport operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApprovalError {
    /// The issuer, app, or stored intent supplied malformed state.
    #[error("invalid approval state")]
    InvalidState,
    /// A time source could not supply a valid epoch timestamp.
    #[error("approval clock unavailable")]
    Clock,
    /// The caller has no original human approval evidence.
    #[error("approval owner required")]
    OwnerRequired,
    /// The resource has not registered the approval action.
    #[error("approval action not enabled")]
    ActionNotEnabled,
    /// Local configuration prevented the request from being sent.
    #[error("approval request could not be prepared")]
    Local,
    /// A transport failure left the response unknown.
    #[error("approval transport unavailable")]
    Transport,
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
    #[error("approval issuer returned {code} ({http_status})")]
    Issuer {
        /// OAuth error code.
        code: String,
        /// HTTP status of the response.
        http_status: u16,
    },
}

#[cfg(test)]
mod tests;
