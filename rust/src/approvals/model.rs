use std::future::Future;

use serde::{Deserialize, Serialize};

use super::ApprovalError;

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

/// Durable operation position.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Persisted before contacting the issuer.
    Draft,
    /// CIBA handle is waiting for its next poll.
    Waiting,
    /// One worker owns a poll which could issue a token.
    Polling,
    /// Verified consume token is persisted.
    Issued,
    /// The exact execution fence is durable.
    Ready,
    /// The effect has or could have started.
    Started,
    /// The terminal result is durable.
    Finished,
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
    /// Current durable stage.
    pub stage: Stage,
    /// Agent-visible status.
    pub status: Status,
    /// Issuer-side handle, for backend use only.
    pub auth_request_id: Option<String>,
    /// Verified consume token, for backend use only.
    pub consume_token: Option<String>,
    /// Issuer execution fence, if consumed.
    pub execution_id: Option<String>,
    /// Estimated approval polling deadline in epoch milliseconds.
    pub approval_expiry_ms: Option<u64>,
    /// Earliest next poll in epoch milliseconds.
    pub poll_after_ms: u64,
    /// CIBA poll interval in seconds.
    pub poll_interval: u32,
    /// Exact issuer execution deadline in epoch milliseconds.
    pub execution_expiry_ms: Option<u64>,
    /// App result bytes, if present.
    pub result: Option<Vec<u8>>,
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

/// Poll disposition or a consume token with an independently verified CIBA identity response.
pub enum PollReply {
    /// Issuer status code.
    Code(String),
    /// Backend-only consume access token.
    Issued(String),
}

/// Issuer-side execution fence and exclusive deadline.
#[derive(Clone)]
pub struct Execution {
    /// Stable execution ID allocated by the issuer.
    pub id: String,
    /// Exclusive deadline in epoch milliseconds.
    pub expires_at_ms: u64,
}

/// Confidential resource-client CIBA transport bound to one persistent DPoP key.
pub trait Transport: Send + Sync {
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

/// Safe, read-only view for the original agent.
pub struct Outcome {
    /// Opaque app request ID.
    pub request_id: String,
    /// Current disposition.
    pub status: Status,
    /// Current stage, including execution waiting.
    pub stage: Stage,
    /// Polling deadline during the approval phase only.
    pub expires_at_ms: Option<u64>,
    /// Suggested retry interval during the approval phase.
    pub retry_after_seconds: Option<u64>,
    /// Safe app-provided result, when present.
    pub value: Option<Vec<u8>>,
}
