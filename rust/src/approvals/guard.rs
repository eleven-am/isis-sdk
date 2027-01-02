use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand;

use super::digest::{canonical_uuid, framed_digest};
use super::{
    ApprovalError, Binding, Effect, EffectResult, Execution, Intent, Outcome, PollReply, Record,
    Stage, Status, Store, Transport, action_digest, live, poll_disposition,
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
    /// Epoch milliseconds, defaulting to the system clock.
    pub now: Option<fn() -> u64>,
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
            return Err(ApprovalError::Invalid);
        }
        Ok(Self { config, effect })
    }

    /// Save a frozen intent before starting or reusing its issuer approval.
    pub async fn request(&self, intent: Intent, evidence: &str) -> Result<Outcome, ApprovalError> {
        let draft = self.draft(intent, evidence)?;
        let record = self.config.store.create(draft.clone()).await?;
        if !self.owns(&record)
            || record.operation_key != draft.operation_key
            || record.proof_key_id != draft.proof_key_id
            || record.digest != draft.digest
            || record.intent != draft.intent
        {
            return Err(ApprovalError::Conflict);
        }
        if record.stage != Stage::Draft {
            return Ok(self.view(record));
        }
        let sent_at = self.now();
        let ack = self.config.issuer.request(&record, evidence).await?;
        if !canonical_uuid(&ack.auth_request_id)
            || !(1..=300).contains(&ack.expires_in)
            || !(5..=300).contains(&ack.interval)
        {
            return Err(ApprovalError::Invalid);
        }
        let next = Record {
            stage: Stage::Waiting,
            auth_request_id: Some(ack.auth_request_id),
            approval_expiry_ms: Some(sent_at.saturating_add(u64::from(ack.expires_in) * 1_000)),
            poll_after_ms: self.now().saturating_add(u64::from(ack.interval) * 1_000),
            poll_interval: ack.interval,
            ..record.clone()
        };
        self.save(record.revision, next).await
    }

    /// Observe the outcome only for the original verified binding.
    pub async fn outcome(
        &self,
        request_id: &str,
        caller: &Binding,
    ) -> Result<Outcome, ApprovalError> {
        let record = self.read(request_id).await?;
        if &record.intent.initiator != caller {
            return Err(ApprovalError::Unavailable);
        }
        Ok(self.view(record))
    }

    /// Advance one due transition. Step issued and ready rows immediately.
    pub async fn step(&self, request_id: &str) -> Result<Outcome, ApprovalError> {
        let record = self.read(request_id).await?;
        if record.proof_key_id != self.config.issuer.proof_key_id() {
            return Err(ApprovalError::Unavailable);
        }
        match record.stage {
            Stage::Waiting => self.poll(record).await,
            Stage::Issued => self.consume(record).await,
            Stage::Ready => self.start(record).await,
            _ => Ok(self.view(record)),
        }
    }

    /// Mark an orphaned effect or poll unknown after the original worker has been fenced and stopped.
    pub async fn recover_lost(
        &self,
        request_id: &str,
        revision: u64,
    ) -> Result<Outcome, ApprovalError> {
        let record = self.read(request_id).await?;
        if record.revision != revision || !matches!(record.stage, Stage::Polling | Stage::Started) {
            return Err(ApprovalError::Unavailable);
        }
        self.finish(record, Status::Unknown, None).await
    }

    fn draft(&self, intent: Intent, evidence: &str) -> Result<Record, ApprovalError> {
        let parts = intent.initiator.parts();
        if evidence.is_empty()
            || !canonical_uuid(&intent.operation_id)
            || parts
                .iter()
                .any(|part| part.is_empty() || part.len() > 2_048)
            || !valid_display(&intent.what)
            || !valid_display(&intent.why)
        {
            return Err(ApprovalError::Invalid);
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
            status: Status::Pending,
            proof_key_id: self.config.issuer.proof_key_id().to_owned(),
            auth_request_id: None,
            consume_token: None,
            execution_id: None,
            approval_expiry_ms: None,
            poll_after_ms: 0,
            poll_interval: 5,
            execution_expiry_ms: None,
            result: None,
        })
    }

    async fn poll(&self, record: Record) -> Result<Outcome, ApprovalError> {
        let now = self.now();
        if !live(record.approval_expiry_ms, now) {
            return self.finish(record, Status::Expired, None).await;
        }
        if now < record.poll_after_ms {
            return Ok(self.view(record));
        }
        let Some(claimed) = self.claim(&record, Stage::Polling).await? else {
            return Ok(self.view(self.read(&record.request_id).await?));
        };
        match self.config.issuer.poll(&claimed).await {
            Ok(PollReply::Issued(token)) if !token.is_empty() => {
                self.save(
                    claimed.revision,
                    Record {
                        stage: Stage::Issued,
                        consume_token: Some(token),
                        ..claimed
                    },
                )
                .await
            }
            Ok(PollReply::Code(code)) => {
                let (status, interval) = poll_disposition(&code, claimed.poll_interval);
                if status != Status::Pending {
                    return self.finish(claimed, status, None).await;
                }
                self.save(
                    claimed.revision,
                    Record {
                        stage: Stage::Waiting,
                        poll_interval: interval,
                        poll_after_ms: self.now().saturating_add(u64::from(interval) * 1_000),
                        ..claimed
                    },
                )
                .await
            }
            _ => self.finish(claimed, Status::Unknown, None).await,
        }
    }

    async fn consume(&self, record: Record) -> Result<Outcome, ApprovalError> {
        if !live(record.approval_expiry_ms, self.now()) {
            return self.finish(record, Status::Expired, None).await;
        }
        let execution = self.config.issuer.consume(&record).await?;
        if !canonical_uuid(&execution.id) || execution.expires_at_ms == 0 {
            return Err(ApprovalError::Invalid);
        }
        self.save(
            record.revision,
            Record {
                stage: Stage::Ready,
                execution_id: Some(execution.id),
                execution_expiry_ms: Some(execution.expires_at_ms),
                consume_token: None,
                ..record
            },
        )
        .await
    }

    async fn start(&self, record: Record) -> Result<Outcome, ApprovalError> {
        if !live(record.execution_expiry_ms, self.now()) {
            return self.finish(record, Status::Expired, None).await;
        }
        let (Some(id), Some(expires_at_ms)) = (&record.execution_id, record.execution_expiry_ms)
        else {
            return Err(ApprovalError::Invalid);
        };
        if action_digest(
            &record.action_type,
            &record.action_version,
            &record.intent.arguments,
        )? != record.digest
        {
            return Err(ApprovalError::Invalid);
        }
        let Some(claimed) = self.claim(&record, Stage::Started).await? else {
            return Ok(self.view(self.read(&record.request_id).await?));
        };
        if !live(Some(expires_at_ms), self.now()) {
            return self.finish(claimed, Status::Expired, None).await;
        }
        let effect = self
            .effect
            .run(
                Execution {
                    id: id.clone(),
                    expires_at_ms,
                },
                record.intent.arguments,
            )
            .await;
        let (status, result) = match effect {
            Ok(EffectResult::Completed(value)) => (Status::Completed, value),
            Ok(EffectResult::FailedBeforeSideEffect(value)) => {
                (Status::FailedBeforeSideEffect, value)
            }
            Err(_) => (Status::Unknown, None),
        };
        self.finish(claimed, status, result).await
    }

    async fn claim(&self, record: &Record, stage: Stage) -> Result<Option<Record>, ApprovalError> {
        let mut next = record.clone();
        next.stage = stage;
        next.revision = record
            .revision
            .checked_add(1)
            .ok_or(ApprovalError::Invalid)?;
        Ok(self
            .config
            .store
            .compare_and_swap(record.revision, next.clone())
            .await?
            .then_some(next))
    }

    async fn save(&self, revision: u64, mut next: Record) -> Result<Outcome, ApprovalError> {
        next.revision = revision.checked_add(1).ok_or(ApprovalError::Invalid)?;
        if self
            .config
            .store
            .compare_and_swap(revision, next.clone())
            .await?
        {
            return Ok(self.view(next));
        }
        Ok(self.view(self.read(&next.request_id).await?))
    }

    async fn finish(
        &self,
        record: Record,
        status: Status,
        value: Option<Vec<u8>>,
    ) -> Result<Outcome, ApprovalError> {
        self.save(
            record.revision,
            Record {
                stage: Stage::Finished,
                status,
                result: value,
                consume_token: None,
                ..record
            },
        )
        .await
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

    fn now(&self) -> u64 {
        self.config.now.unwrap_or(epoch_ms)()
    }

    fn view(&self, record: Record) -> Outcome {
        let pending = matches!(
            record.stage,
            Stage::Waiting | Stage::Polling | Stage::Issued
        );
        Outcome {
            request_id: record.request_id,
            status: record.status,
            stage: record.stage,
            expires_at_ms: if pending {
                record.approval_expiry_ms
            } else {
                None
            },
            retry_after_seconds: pending.then(|| {
                record
                    .poll_after_ms
                    .saturating_sub(self.now())
                    .div_ceil(1_000)
            }),
            value: record.result,
        }
    }
}

fn valid_display(value: &str) -> bool {
    !value.is_empty() && value.chars().count() <= 1_000
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or_default()
}

fn new_uuid() -> Result<String, ApprovalError> {
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes).map_err(|_| ApprovalError::Invalid)?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = bytes;
    Ok(format!(
        "{a:02x}{b:02x}{c:02x}{d:02x}-{e:02x}{f:02x}-{g:02x}{h:02x}-{i:02x}{j:02x}-{k:02x}{l:02x}{m:02x}{n:02x}{o:02x}{p:02x}"
    ))
}
