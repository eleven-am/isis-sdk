use aws_lc_rs::rand;

use super::digest::{canonical_uuid, framed_digest, live, poll_disposition};
use super::protocol::{
    LIFETIME_SECONDS, MAX_BINDING_BYTES, MAX_DISPLAY_CHARACTERS, MIN_LIFETIME_SECONDS,
    POLL_SECONDS, consume_disposition,
};
use super::{
    ApprovalError, Effect, EffectResult, Execution, Intent, Outcome, Phase, PollReply, PollState,
    Record, Stage, Status, Store, TerminalStatus, Transport, VerifiedBinding, action_digest,
};

/// Versioned guard settings and durable dependencies.
pub struct GuardConfig<S, T> {
    /// Registered action type.
    pub action_type: String,
    /// Argument encoding version.
    pub version: String,
    /// App's durable record store.
    pub store: S,
    /// Configured confidential approval transport.
    pub issuer: T,
    /// Epoch milliseconds, defaulting to the approval transport clock.
    pub now: Option<fn() -> Result<u64, ApprovalError>>,
}

/// App-side approval guard that runs the effect only after a durable start claim.
pub struct Guard<S, T, F> {
    config: GuardConfig<S, T>,
    effect: F,
}

impl<S: Store, T: Transport, F: Effect> Guard<S, T, F> {
    /// Bind one versioned action and effect to a durable store and persistent proof key.
    pub fn new(config: GuardConfig<S, T>, effect: F) -> Result<Self, ApprovalError> {
        action_digest(&config.action_type, &config.version, &[])?;
        if config.issuer.proof_key_id().is_empty() {
            return Err(ApprovalError::InvalidState);
        }
        Ok(Self { config, effect })
    }

    /// Save a frozen intent before starting or reusing its issuer approval.
    pub async fn request(&self, intent: Intent, evidence: &str) -> Result<Outcome, ApprovalError> {
        if evidence.is_empty() {
            return Err(ApprovalError::OwnerRequired);
        }
        let draft = self.draft(intent)?;
        let record = self.config.store.create(draft.clone()).await?;
        if !self.owns(&record)
            || record.operation_key != draft.operation_key
            || record.proof_key_id != draft.proof_key_id
            || record.digest != draft.digest
            || record.intent != draft.intent
        {
            return Err(ApprovalError::Conflict);
        }
        if !matches!(record.stage, Stage::Draft) {
            return self.view(record);
        }
        let sent_at = self.now()?;
        let ack = self.config.issuer.request(&record, evidence).await?;
        if !canonical_uuid(&ack.auth_request_id)
            || !(MIN_LIFETIME_SECONDS..=LIFETIME_SECONDS).contains(&ack.expires_in)
            || !(POLL_SECONDS..=LIFETIME_SECONDS).contains(&ack.interval)
        {
            return Err(ApprovalError::InvalidState);
        }
        let mut next = record;
        next.approval_expiry_ms = sent_at.saturating_add(u64::from(ack.expires_in) * 1_000);
        let poll = PollState {
            auth_request_id: ack.auth_request_id,
            poll_after_ms: self.now()?.saturating_add(u64::from(ack.interval) * 1_000),
            interval_seconds: ack.interval,
        };
        self.save(next, Stage::Waiting(poll)).await
    }

    /// Observe the outcome only for the current gate-verified grant.
    pub async fn outcome(
        &self,
        request_id: &str,
        caller: &VerifiedBinding,
    ) -> Result<Outcome, ApprovalError> {
        let record = self.read(request_id).await?;
        if &record.intent.initiator != caller.binding() {
            return Err(ApprovalError::Unavailable);
        }
        self.view(record)
    }

    /// Advance one due transition. Step issued and ready rows immediately.
    pub async fn step(&self, request_id: &str) -> Result<Outcome, ApprovalError> {
        let record = self.read(request_id).await?;
        if record.proof_key_id != self.config.issuer.proof_key_id() {
            return Err(ApprovalError::Unavailable);
        }
        match record.stage.clone() {
            Stage::Waiting(poll) => self.poll(record, poll).await,
            Stage::Issued(_) => self.consume(record).await,
            Stage::Ready(execution) => self.start(record, execution).await,
            Stage::Draft | Stage::Polling(_) | Stage::Started(_) | Stage::Finished { .. } => {
                self.view(record)
            }
        }
    }

    /// Mark an orphaned effect or poll unknown after the original worker has been fenced and stopped.
    pub async fn recover_lost(
        &self,
        request_id: &str,
        revision: u64,
    ) -> Result<Outcome, ApprovalError> {
        let record = self.read(request_id).await?;
        if record.revision != revision
            || !matches!(record.stage, Stage::Polling(_) | Stage::Started(_))
        {
            return Err(ApprovalError::Unavailable);
        }
        self.finish(record, TerminalStatus::Unknown, None).await
    }

    fn draft(&self, intent: Intent) -> Result<Record, ApprovalError> {
        let parts = intent.initiator.parts();
        if !canonical_uuid(&intent.operation_id)
            || parts
                .iter()
                .any(|part| part.is_empty() || part.len() > MAX_BINDING_BYTES)
            || !valid_display(&intent.what)
            || !valid_display(&intent.why)
        {
            return Err(ApprovalError::InvalidState);
        }
        let digest = action_digest(
            &self.config.action_type,
            &self.config.version,
            &intent.arguments,
        )?;
        let operation_key = framed_digest(
            b"isis.approval.operation.v1\0",
            parts
                .into_iter()
                .chain([
                    self.config.action_type.as_str(),
                    intent.operation_id.as_str(),
                ])
                .map(str::as_bytes),
        )?;
        Ok(Record {
            request_id: new_uuid()?,
            operation_key,
            revision: 0,
            action_type: self.config.action_type.clone(),
            action_version: self.config.version.clone(),
            digest,
            intent,
            stage: Stage::Draft,
            proof_key_id: self.config.issuer.proof_key_id().to_owned(),
            approval_expiry_ms: self
                .now()?
                .saturating_add(u64::from(LIFETIME_SECONDS) * 1_000),
        })
    }

    async fn poll(&self, record: Record, mut poll: PollState) -> Result<Outcome, ApprovalError> {
        let now = self.now()?;
        if !live(record.approval_expiry_ms, now) {
            return self.finish(record, TerminalStatus::Expired, None).await;
        }
        if now < poll.poll_after_ms {
            return self.view(record);
        }
        let Some(claimed) = self.claim(&record, Stage::Polling(poll.clone())).await? else {
            return self.view(self.read(&record.request_id).await?);
        };
        match self.config.issuer.poll(&claimed).await {
            Ok(PollReply::Issued { consume_token, .. }) if !consume_token.is_empty() => {
                self.save(claimed, Stage::Issued(consume_token)).await
            }
            Ok(PollReply::Code {
                code,
                retry_after_seconds,
            }) => {
                let disposition = poll_disposition(&code, poll.interval_seconds);
                if disposition.status != Status::Pending {
                    let status = match disposition.status {
                        Status::Refused => TerminalStatus::Refused,
                        Status::Expired => TerminalStatus::Expired,
                        _ => TerminalStatus::Unknown,
                    };
                    return self.finish(claimed, status, None).await;
                }
                poll.interval_seconds = disposition.interval_seconds;
                let seconds = u64::from(poll.interval_seconds).max(retry_after_seconds);
                poll.poll_after_ms = self.now()?.saturating_add(seconds.saturating_mul(1_000));
                self.save(claimed, Stage::Waiting(poll)).await
            }
            Ok(PollReply::Issued { .. }) => {
                self.finish(claimed, TerminalStatus::Unknown, None).await
            }
            Err(
                error @ (ApprovalError::Local | ApprovalError::Unavailable | ApprovalError::Clock),
            ) => {
                self.save(claimed, Stage::Waiting(poll)).await?;
                Err(error)
            }
            Err(error) => {
                self.finish(claimed, TerminalStatus::Unknown, None).await?;
                Err(error)
            }
        }
    }

    async fn consume(&self, record: Record) -> Result<Outcome, ApprovalError> {
        if !live(record.approval_expiry_ms, self.now()?) {
            return self.finish(record, TerminalStatus::Expired, None).await;
        }
        match self.config.issuer.consume(&record).await {
            Ok(value) if canonical_uuid(&value.id) && value.expires_at_ms > 0 => {
                self.save(record, Stage::Ready(value)).await
            }
            Err(ApprovalError::Issuer { code, http_status }) if http_status < 500 => {
                self.finish(record, consume_disposition(&code), None).await
            }
            Ok(_) | Err(ApprovalError::InvalidState) => {
                self.finish(record, TerminalStatus::Unknown, None).await?;
                Err(ApprovalError::InvalidState)
            }
            Err(error) => Err(error),
        }
    }

    async fn start(&self, record: Record, execution: Execution) -> Result<Outcome, ApprovalError> {
        if !canonical_uuid(&execution.id) || execution.expires_at_ms == 0 {
            return Err(ApprovalError::InvalidState);
        }
        if !live(execution.expires_at_ms, self.now()?) {
            return self.finish(record, TerminalStatus::Expired, None).await;
        }
        if action_digest(
            &record.action_type,
            &record.action_version,
            &record.intent.arguments,
        )? != record.digest
        {
            return Err(ApprovalError::InvalidState);
        }
        let Some(claimed) = self
            .claim(&record, Stage::Started(execution.clone()))
            .await?
        else {
            return self.view(self.read(&record.request_id).await?);
        };
        if !live(execution.expires_at_ms, self.now()?) {
            return self.finish(claimed, TerminalStatus::Expired, None).await;
        }
        match self.effect.run(execution, record.intent.arguments).await {
            Ok(EffectResult::Completed(value)) => {
                self.finish(claimed, TerminalStatus::Completed, value).await
            }
            Ok(EffectResult::FailedBeforeSideEffect(value)) => {
                self.finish(claimed, TerminalStatus::FailedBeforeSideEffect, value)
                    .await
            }
            Err(error) => {
                self.finish(claimed, TerminalStatus::Unknown, None).await?;
                Err(error)
            }
        }
    }

    async fn claim(&self, record: &Record, stage: Stage) -> Result<Option<Record>, ApprovalError> {
        let mut next = record.clone();
        let previous = next.revision;
        next.stage = stage;
        next.revision = previous.checked_add(1).ok_or(ApprovalError::InvalidState)?;
        Ok(self
            .config
            .store
            .compare_and_swap(previous, next.clone())
            .await?
            .then_some(next))
    }

    async fn save(&self, record: Record, stage: Stage) -> Result<Outcome, ApprovalError> {
        if let Some(next) = self.claim(&record, stage).await? {
            return self.view(next);
        }
        self.view(self.read(&record.request_id).await?)
    }

    async fn finish(
        &self,
        record: Record,
        status: TerminalStatus,
        value: Option<Vec<u8>>,
    ) -> Result<Outcome, ApprovalError> {
        self.save(record, Stage::Finished { status, value }).await
    }

    async fn read(&self, id: &str) -> Result<Record, ApprovalError> {
        self.config
            .store
            .read(id)
            .await?
            .filter(|record| self.owns(record))
            .ok_or(ApprovalError::Unavailable)
    }

    fn owns(&self, record: &Record) -> bool {
        record.action_type == self.config.action_type
            && record.action_version == self.config.version
    }

    fn now(&self) -> Result<u64, ApprovalError> {
        self.config
            .now
            .map_or_else(|| self.config.issuer.approval_now(), |now| now())
    }

    fn view(&self, record: Record) -> Result<Outcome, ApprovalError> {
        let now = self.now()?;
        let (phase, expiry, retry) = match record.stage {
            Stage::Finished { status, value } => {
                return Ok(Outcome {
                    request_id: record.request_id,
                    status: status.into(),
                    phase: None,
                    expires_at_ms: None,
                    retry_after_seconds: None,
                    value,
                });
            }
            Stage::Waiting(poll) | Stage::Polling(poll) => (
                Phase::AwaitingDecision,
                Some(record.approval_expiry_ms),
                poll.poll_after_ms.saturating_sub(now).div_ceil(1_000),
            ),
            Stage::Ready(execution) => (
                Phase::AwaitingDecision,
                Some(execution.expires_at_ms),
                u64::from(POLL_SECONDS),
            ),
            Stage::Started(_) => (Phase::Executing, None, u64::from(POLL_SECONDS)),
            Stage::Draft | Stage::Issued(_) => (
                Phase::AwaitingDecision,
                Some(record.approval_expiry_ms),
                u64::from(POLL_SECONDS),
            ),
        };
        Ok(Outcome {
            request_id: record.request_id,
            status: Status::Pending,
            phase: Some(phase),
            expires_at_ms: expiry,
            retry_after_seconds: Some(retry.max(u64::from(POLL_SECONDS))),
            value: None,
        })
    }
}

fn valid_display(value: &str) -> bool {
    !value.is_empty() && value.chars().count() <= MAX_DISPLAY_CHARACTERS
}

fn new_uuid() -> Result<String, ApprovalError> {
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes).map_err(|_| ApprovalError::InvalidState)?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = bytes;
    Ok(format!(
        "{a:02x}{b:02x}{c:02x}{d:02x}-{e:02x}{f:02x}-{g:02x}{h:02x}-{i:02x}{j:02x}-{k:02x}{l:02x}{m:02x}{n:02x}{o:02x}{p:02x}"
    ))
}
