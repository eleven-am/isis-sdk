use std::future::Future;

use serde::{Deserialize, Serialize};

use super::{ApprovalError, protocol::epoch_ms};

/// Agent-visible disposition. Pending can mean approval or execution is still in progress.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Waiting for an approval or effect outcome.
    Pending,
    /// The owner refused.
    Refused,
    /// The deadline passed before starting the effect.
    Expired,
    /// The effect completed.
    Completed,
    /// The effect definitively failed before any side effect.
    FailedBeforeSideEffect,
    /// An effect or one-time response may have been lost. There is no automatic replay.
    Unknown,
}

/// Scheduling and handle for a pending CIBA poll.
#[derive(Clone, Deserialize, Serialize)]
pub struct PollState {
    /// Issuer-side handle, for backend use only.
    pub auth_request_id: String,
    /// Earliest next poll in epoch milliseconds.
    pub poll_after_ms: u64,
    /// Base CIBA interval in seconds.
    pub interval_seconds: u32,
}

/// A status eligible for a finished record.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalStatus {
    /// Authority was denied.
    Refused,
    /// The deadline passed before starting.
    Expired,
    /// The effect completed.
    Completed,
    /// The effect definitively failed before any side effect.
    FailedBeforeSideEffect,
    /// Execution or a one-time response may have been lost.
    Unknown,
}

impl From<TerminalStatus> for Status {
    fn from(value: TerminalStatus) -> Self {
        match value {
            TerminalStatus::Refused => Self::Refused,
            TerminalStatus::Expired => Self::Expired,
            TerminalStatus::Completed => Self::Completed,
            TerminalStatus::FailedBeforeSideEffect => Self::FailedBeforeSideEffect,
            TerminalStatus::Unknown => Self::Unknown,
        }
    }
}

/// Durable operation phase and its data.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Persisted before contacting the issuer.
    Draft,
    /// CIBA handle is waiting for its next poll.
    Waiting(PollState),
    /// One worker owns a poll which could issue a token.
    Polling(PollState),
    /// Verified consume token is persisted.
    Issued(String),
    /// The exact execution fence is durable.
    Ready(Execution),
    /// The effect has or could have started.
    Started(Execution),
    /// The terminal result is durable.
    Finished {
        /// Disposition of the effect or approval.
        status: TerminalStatus,
        /// Optional app-safe result.
        value: Option<Vec<u8>>,
    },
}

/// The original verified grant, restricted to one issuer and registered resource client.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct Binding {
    /// Issuer URL.
    pub issuer: String,
    /// Registered confidential resource client ID.
    pub resource_client_id: String,
    /// Verified person subject.
    pub owner_id: String,
    /// Assistant OAuth client ID.
    pub assistant_id: String,
    /// Original resource grant ID.
    pub grant_id: String,
}

impl Binding {
    pub(super) fn parts(&self) -> [&str; 5] {
        [
            &self.issuer,
            &self.resource_client_id,
            &self.owner_id,
            &self.assistant_id,
            &self.grant_id,
        ]
    }
}

/// Grant binding verified by the approval client on a current gate request.
pub struct VerifiedBinding(pub(crate) Binding);

impl VerifiedBinding {
    /// Return the original binding to place into a frozen intent.
    pub fn binding(&self) -> &Binding {
        &self.0
    }
}

/// Frozen operation snapshot without transient original-call evidence.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct Intent {
    /// Identity established by the application boundary.
    pub initiator: Binding,
    /// Canonical UUID stable across retries of this operation.
    pub operation_id: String,
    /// Exact application-supplied argument encoding.
    pub arguments: Vec<u8>,
    /// Verbatim app description.
    pub what: String,
    /// Verbatim assistant reason.
    pub why: String,
    /// Optional app-owned preview link.
    pub preview: Option<String>,
}

/// Durable app-owned record. Treat it as sensitive and protect it at rest and in transit.
#[derive(Clone, Deserialize, Serialize)]
pub struct Record {
    /// App-generated opaque request identifier.
    pub request_id: String,
    /// Unique operation key scoped to the original grant and action.
    pub operation_key: String,
    /// Compare-and-swap revision.
    pub revision: u64,
    /// Registered action name.
    pub action_type: String,
    /// Application action encoding version.
    pub action_version: String,
    /// Digest that commits to the normalized arguments.
    pub digest: String,
    /// Frozen original intent.
    pub intent: Intent,
    /// Original DPoP public thumbprint.
    pub proof_key_id: String,
    /// Current durable stage and its state-specific data.
    pub stage: Stage,
    /// Estimated approval polling deadline in epoch milliseconds.
    pub approval_expiry_ms: u64,
}

/// Durable app store. Writes must commit before their futures resolve.
pub trait Store: Send + Sync {
    /// Uniquely insert an operation draft or retrieve the same-key record.
    fn create(&self, draft: Record) -> impl Future<Output = Result<Record, ApprovalError>> + Send;
    /// Read by opaque app request ID.
    fn read(
        &self,
        request_id: &str,
    ) -> impl Future<Output = Result<Option<Record>, ApprovalError>> + Send;
    /// Replace the record only if the expected revision remains current.
    fn compare_and_swap(
        &self,
        revision: u64,
        next: Record,
    ) -> impl Future<Output = Result<bool, ApprovalError>> + Send;
}

/// Initial CIBA handle and integer seconds supplied by the issuer.
pub struct Acknowledgment {
    /// Issuer-side request handle.
    pub auth_request_id: String,
    /// Remaining approval seconds.
    pub expires_in: u32,
    /// Minimum polling interval in seconds.
    pub interval: u32,
}

/// Verified way the owner approved the request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionMethod {
    /// Phishing-resistant passkey.
    Passkey,
    /// Time-based one-time code.
    Totp,
    /// One-time code delivered to the owner's email.
    EmailCode,
}

/// Poll disposition or a consume token with an independently verified CIBA identity response.
pub enum PollReply {
    /// Issuer status code.
    Code {
        /// OAuth error code.
        code: String,
        /// Minimum retry delay requested by the issuer, in seconds.
        retry_after_seconds: u64,
    },
    /// A backend-only consume token and its verified decision method.
    Issued {
        /// Token presented only to the approval consume endpoint.
        consume_token: String,
        /// Method verified against the signed identity response and client policy.
        method: DecisionMethod,
    },
}

/// Issuer-side execution fence and exclusive deadline.
#[derive(Clone, Deserialize, Serialize)]
pub struct Execution {
    /// Stable execution ID allocated by the issuer.
    pub id: String,
    /// Exclusive deadline in epoch milliseconds.
    pub expires_at_ms: u64,
}

/// Confidential resource-client CIBA transport bound to one persistent DPoP key.
pub trait Transport: Send + Sync {
    /// Read the issuer-aligned clock in epoch milliseconds.
    fn approval_now(&self) -> Result<u64, ApprovalError> {
        epoch_ms(std::time::SystemTime::now())
    }
    /// Public thumbprint of the key carried across retries and restarts.
    fn proof_key_id(&self) -> &str;
    /// Start or recover this approval with evidence verified for the request's original grant.
    fn request(
        &self,
        draft: &Record,
        evidence: &str,
    ) -> impl Future<Output = Result<Acknowledgment, ApprovalError>> + Send;
    /// Poll the approval and check the CIBA ID token and exact action before returning a token.
    fn poll(
        &self,
        request: &Record,
    ) -> impl Future<Output = Result<PollReply, ApprovalError>> + Send;
    /// Consume the token with the frozen digest and stable nonce.
    fn consume(
        &self,
        request: &Record,
    ) -> impl Future<Output = Result<Execution, ApprovalError>> + Send;
}

/// Definite app effect result. Errors and lost execution are ambiguous.
pub enum EffectResult {
    /// The side effect succeeded and can carry an app-safe result.
    Completed(Option<Vec<u8>>),
    /// Definitive failure before the first side effect.
    FailedBeforeSideEffect(Option<Vec<u8>>),
}

/// Application callback that accepts the issuer's execution fence and frozen argument bytes.
pub trait Effect: Send + Sync {
    /// Run once after the durable start is won.
    fn run(
        &self,
        execution: Execution,
        arguments: Vec<u8>,
    ) -> impl Future<Output = Result<EffectResult, ApprovalError>> + Send;
}

impl<F, Fut> Effect for F
where
    F: Fn(Execution, Vec<u8>) -> Fut + Send + Sync,
    Fut: Future<Output = Result<EffectResult, ApprovalError>> + Send,
{
    fn run(
        &self,
        execution: Execution,
        arguments: Vec<u8>,
    ) -> impl Future<Output = Result<EffectResult, ApprovalError>> + Send {
        self(execution, arguments)
    }
}

/// Agent-visible phase of a pending action.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The app has yet to claim the effect.
    AwaitingStart,
    /// The app has claimed the effect and may be running it.
    Executing,
}

/// Safe, read-only view for the original agent.
#[non_exhaustive]
pub enum Outcome {
    /// The app has yet to claim the effect.
    AwaitingStart {
        /// Opaque app request ID.
        request_id: String,
        /// Exclusive deadline to start the effect.
        expires_at_ms: u64,
        /// Suggested wait before collecting again.
        retry_after_seconds: u64,
    },
    /// The app has claimed the effect and may be running it.
    Executing {
        /// Opaque app request ID.
        request_id: String,
        /// Suggested wait before collecting again.
        retry_after_seconds: u64,
    },
    /// No more work is pending.
    Finished {
        /// Opaque app request ID.
        request_id: String,
        /// Final disposition.
        status: TerminalStatus,
        /// Safe app-provided result, when present.
        value: Option<Vec<u8>>,
    },
}

impl Outcome {
    /// Opaque app request ID.
    pub fn request_id(&self) -> &str {
        match self {
            Self::AwaitingStart { request_id, .. }
            | Self::Executing { request_id, .. }
            | Self::Finished { request_id, .. } => request_id,
        }
    }

    /// Current disposition.
    pub fn status(&self) -> Status {
        match self {
            Self::Finished { status, .. } => (*status).into(),
            Self::AwaitingStart { .. } | Self::Executing { .. } => Status::Pending,
        }
    }

    /// Phase when the outcome is pending.
    pub fn phase(&self) -> Option<Phase> {
        match self {
            Self::AwaitingStart { .. } => Some(Phase::AwaitingStart),
            Self::Executing { .. } => Some(Phase::Executing),
            Self::Finished { .. } => None,
        }
    }

    /// Exclusive start deadline before the effect is claimed.
    pub fn expires_at_ms(&self) -> Option<u64> {
        match self {
            Self::AwaitingStart { expires_at_ms, .. } => Some(*expires_at_ms),
            Self::Executing { .. } | Self::Finished { .. } => None,
        }
    }

    /// Suggested wait before collecting again.
    pub fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Self::AwaitingStart {
                retry_after_seconds,
                ..
            }
            | Self::Executing {
                retry_after_seconds,
                ..
            } => Some(*retry_after_seconds),
            Self::Finished { .. } => None,
        }
    }

    /// Safe app-provided result, when present.
    pub fn value(&self) -> Option<&[u8]> {
        match self {
            Self::Finished { value, .. } => value.as_deref(),
            Self::AwaitingStart { .. } | Self::Executing { .. } => None,
        }
    }
}
