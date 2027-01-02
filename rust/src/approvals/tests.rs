use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use serde::Deserialize;

use super::digest::{live, poll_disposition};
use super::*;

#[derive(Deserialize)]
struct Vectors {
    digests: Vec<Digest>,
    deadlines: Vec<Deadline>,
    pending_outcomes: BTreeMap<String, PendingOutcome>,
    poll: Vec<Poll>,
    consume: Vec<Consume>,
}

#[derive(Deserialize)]
struct PendingOutcome {
    phase: Phase,
    has_expires_at: bool,
}

#[derive(Deserialize)]
struct Digest {
    action: String,
    version: String,
    arguments: String,
    digest: String,
}

#[derive(Deserialize)]
struct Deadline {
    now_ms: u64,
    deadline_ms: u64,
    live: bool,
}

#[derive(Deserialize)]
struct Poll {
    response: String,
    interval: u32,
    next_interval: u32,
    status: Status,
    retry_after_seconds: Option<u64>,
    next_delay_seconds: Option<u64>,
}

#[derive(Deserialize)]
struct Consume {
    response: String,
    http_status: u16,
    status: Status,
}

#[test]
fn approval_guard_matches_shared_vectors() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../spec/vectors/v1/approval_guard.json")).unwrap();
    for case in vectors.digests {
        assert_eq!(
            action_digest(&case.action, &case.version, case.arguments.as_bytes()).unwrap(),
            case.digest
        );
    }
    for case in vectors.deadlines {
        assert_eq!(live(case.deadline_ms, case.now_ms), case.live);
    }
    for case in vectors.poll {
        let result = poll_disposition(&case.response, case.interval);
        assert_eq!(result.status, case.status);
        assert_eq!(result.interval_seconds, case.next_interval);
    }
}

#[derive(Default)]
struct LocalStore(Mutex<BTreeMap<String, Record>>, Mutex<Option<fn()>>);

impl Store for &LocalStore {
    async fn create(&self, draft: Record) -> Result<Record, ApprovalError> {
        let mut rows = self.0.lock().unwrap();
        if let Some(record) = rows
            .values()
            .find(|row| row.operation_key == draft.operation_key)
        {
            return Ok(record.clone());
        }
        rows.insert(draft.request_id.clone(), draft.clone());
        Ok(draft)
    }
    async fn read(&self, id: &str) -> Result<Option<Record>, ApprovalError> {
        Ok(self.0.lock().unwrap().get(id).cloned())
    }
    async fn compare_and_swap(&self, revision: u64, next: Record) -> Result<bool, ApprovalError> {
        let mut rows = self.0.lock().unwrap();
        if rows
            .get(&next.request_id)
            .is_none_or(|record| record.revision != revision)
        {
            return Ok(false);
        }
        let started = matches!(next.stage, Stage::Started(_));
        rows.insert(next.request_id.clone(), next);
        if started && let Some(hook) = *self.1.lock().unwrap() {
            hook();
        }
        Ok(true)
    }
}

struct TestIssuer;

impl Transport for TestIssuer {
    fn proof_key_id(&self) -> &str {
        "test-key"
    }
    async fn request(&self, _: &Record, _: &str) -> Result<Acknowledgment, ApprovalError> {
        Ok(Acknowledgment {
            auth_request_id: "b5e85de8-f651-4fde-a056-480c1ff68fa4".to_owned(),
            expires_in: 300,
            interval: 5,
        })
    }
    async fn poll(&self, _: &Record) -> Result<PollReply, ApprovalError> {
        Ok(PollReply::Issued {
            consume_token: "synthetic-consume".to_owned(),
            method: DecisionMethod::Passkey,
        })
    }
    async fn consume(&self, _: &Record) -> Result<Execution, ApprovalError> {
        Ok(Execution {
            id: "c5e85de8-f651-4fde-a056-480c1ff68fa4".to_owned(),
            expires_at_ms: 301_000,
        })
    }
}

#[tokio::test]
async fn local_store_conforms() {
    let store = LocalStore::default();
    crate::testing::run_approval_store_tests(|| &store).await;
}

#[tokio::test]
async fn approval_guard_starts_once_when_two_workers_share_storage() {
    static TIME: AtomicU64 = AtomicU64::new(1_000);
    let store = LocalStore::default();
    let effects = AtomicUsize::new(0);
    let config = || GuardConfig {
        action_type: "profile.open".to_owned(),
        version: "1".to_owned(),
        store: &store,
        issuer: TestIssuer,
        now: Some(|| Ok(TIME.load(Ordering::SeqCst))),
    };
    let effects_ref = &effects;
    let effect = |_: Execution, args: Vec<u8>| async move {
        assert_eq!(args, b"shopping");
        tokio::task::yield_now().await;
        effects_ref.fetch_add(1, Ordering::SeqCst);
        Ok(EffectResult::Completed(None))
    };
    let guard = Guard::new(config(), effect).unwrap();
    let binding = Binding {
        issuer: "https://issuer.example.test".to_owned(),
        resource_client_id: "resource".to_owned(),
        owner_id: "owner".to_owned(),
        assistant_id: "assistant".to_owned(),
        grant_id: "grant".to_owned(),
    };
    let intent = Intent {
        initiator: binding.clone(),
        operation_id: "a5e85de8-f651-4fde-a056-480c1ff68fa4".to_owned(),
        arguments: b"shopping".to_vec(),
        what: "Open Shopping".to_owned(),
        why: "Read one receipt".to_owned(),
        preview: None,
    };
    let pending = guard
        .request(intent.clone(), "synthetic-evidence")
        .await
        .unwrap();
    let retry = guard.request(intent, "synthetic-retry").await.unwrap();
    assert_eq!(pending.request_id, retry.request_id);
    assert_eq!(effects.load(Ordering::SeqCst), 0);
    TIME.fetch_add(5_000, Ordering::SeqCst);
    guard.step(&pending.request_id).await.unwrap();
    assert!(matches!(
        store.0.lock().unwrap()[&pending.request_id].stage,
        Stage::Issued(_)
    ));
    guard.step(&pending.request_id).await.unwrap();
    assert!(matches!(
        store.0.lock().unwrap()[&pending.request_id].stage,
        Stage::Ready(_)
    ));
    let restarted = Guard::new(config(), effect).unwrap();
    let (a, b) = tokio::join!(
        guard.step(&pending.request_id),
        restarted.step(&pending.request_id)
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    assert_eq!(
        guard
            .outcome(&pending.request_id, &VerifiedBinding(binding))
            .await
            .unwrap()
            .status,
        Status::Completed
    );
}

#[derive(Default)]
struct ScriptIssuer {
    poll: Mutex<Option<Result<PollReply, ApprovalError>>>,
    consume: Mutex<Option<ApprovalError>>,
    operations: Mutex<Vec<String>>,
    now: AtomicU64,
}

impl Transport for &ScriptIssuer {
    fn proof_key_id(&self) -> &str {
        "test-key"
    }
    fn approval_now(&self) -> Result<u64, ApprovalError> {
        Ok(self.now.load(Ordering::SeqCst))
    }
    async fn request(&self, row: &Record, evidence: &str) -> Result<Acknowledgment, ApprovalError> {
        TestIssuer.request(row, evidence).await
    }
    async fn poll(&self, row: &Record) -> Result<PollReply, ApprovalError> {
        let reply = self.poll.lock().unwrap().take();
        if let Some(reply) = reply {
            return reply;
        }
        TestIssuer.poll(row).await
    }
    async fn consume(&self, row: &Record) -> Result<Execution, ApprovalError> {
        self.operations
            .lock()
            .unwrap()
            .push(row.intent.operation_id.clone());
        let reply = self.consume.lock().unwrap().take();
        if let Some(error) = reply {
            return Err(error);
        }
        TestIssuer.consume(row).await
    }
}

fn scenario<'a>(
    store: &'a LocalStore,
    issuer: &'a ScriptIssuer,
) -> Guard<&'a LocalStore, &'a ScriptIssuer, impl Effect> {
    Guard::new(
        GuardConfig {
            action_type: "profile.open".to_owned(),
            version: "1".to_owned(),
            store,
            issuer,
            now: None,
        },
        |_: Execution, _: Vec<u8>| async { panic!("no effect expected") },
    )
    .unwrap()
}

fn intent() -> Intent {
    Intent {
        initiator: Binding {
            issuer: "https://issuer.example.test".to_owned(),
            resource_client_id: "resource".to_owned(),
            owner_id: "owner".to_owned(),
            assistant_id: "assistant".to_owned(),
            grant_id: "grant".to_owned(),
        },
        operation_id: "a5e85de8-f651-4fde-a056-480c1ff68fa4".to_owned(),
        arguments: b"shopping".to_vec(),
        what: "Open".to_owned(),
        why: "Read".to_owned(),
        preview: None,
    }
}

#[tokio::test]
async fn poll_backoff_and_final_status_follow_the_vectors() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../spec/vectors/v1/approval_guard.json")).unwrap();
    for case in vectors.poll {
        let issuer = ScriptIssuer::default();
        issuer.now.store(1_000, Ordering::SeqCst);
        let store = LocalStore::default();
        let guard = scenario(&store, &issuer);
        let id = guard.request(intent(), "fixture").await.unwrap().request_id;
        issuer.now.store(6_000, Ordering::SeqCst);
        *issuer.poll.lock().unwrap() = Some(Ok(PollReply::Code {
            code: case.response.clone(),
            retry_after_seconds: case.retry_after_seconds.unwrap_or(0),
        }));
        let result = guard.step(&id).await.unwrap();
        assert_eq!(result.status, case.status);
        if let Some(delay) = case.next_delay_seconds {
            assert_eq!(result.retry_after_seconds, Some(delay));
        }
        if case.response == "slow_down" {
            let rows = store.0.lock().unwrap();
            let Stage::Waiting(poll) = &rows[&id].stage else {
                panic!("expected waiting")
            };
            assert_eq!(poll.interval_seconds, 10);
            assert_eq!(poll.poll_after_ms, 16_000);
        }
    }
}

#[tokio::test]
async fn consume_failures_and_same_operation_retry() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../spec/vectors/v1/approval_guard.json")).unwrap();
    for case in vectors.consume {
        let issuer = ScriptIssuer::default();
        issuer.now.store(1_000, Ordering::SeqCst);
        let store = LocalStore::default();
        let guard = scenario(&store, &issuer);
        let id = guard.request(intent(), "fixture").await.unwrap().request_id;
        issuer.now.store(6_000, Ordering::SeqCst);
        guard.step(&id).await.unwrap();
        *issuer.consume.lock().unwrap() = Some(ApprovalError::Issuer {
            code: case.response,
            http_status: case.http_status,
        });
        let result = guard.step(&id).await;
        if case.status == Status::Pending {
            assert!(matches!(result, Err(ApprovalError::Issuer { .. })));
        } else {
            assert_eq!(result.unwrap().status, case.status);
        }
        assert_eq!(
            guard
                .outcome(&id, &VerifiedBinding(intent().initiator))
                .await
                .unwrap()
                .status,
            case.status
        );
        if case.status == Status::Pending {
            guard.step(&id).await.unwrap();
            assert_eq!(
                &*issuer.operations.lock().unwrap(),
                &[intent().operation_id, intent().operation_id]
            );
            let rows = store.0.lock().unwrap();
            let Stage::Ready(execution) = &rows[&id].stage else {
                panic!("missing execution")
            };
            assert_eq!(execution.id, "c5e85de8-f651-4fde-a056-480c1ff68fa4");
            assert_eq!(execution.expires_at_ms, 301_000);
        }
    }
}

#[tokio::test]
async fn no_start_at_or_after_expiry() {
    for now in [301_000, 301_001] {
        let issuer = ScriptIssuer::default();
        issuer.now.store(1_000, Ordering::SeqCst);
        let store = LocalStore::default();
        let guard = scenario(&store, &issuer);
        let id = guard.request(intent(), "fixture").await.unwrap().request_id;
        issuer.now.store(6_000, Ordering::SeqCst);
        guard.step(&id).await.unwrap();
        let ready = guard.step(&id).await.unwrap();
        assert_eq!(ready.expires_at_ms, Some(301_000));
        assert_eq!(ready.retry_after_seconds, Some(5));
        issuer.now.store(now, Ordering::SeqCst);
        assert_eq!(guard.step(&id).await.unwrap().status, Status::Expired);
    }
}

#[tokio::test]
async fn start_claim_rechecks_the_deadline() {
    static TIME: AtomicU64 = AtomicU64::new(1_000);
    let store = LocalStore::default();
    *store.1.lock().unwrap() = Some(|| TIME.store(301_000, Ordering::SeqCst));
    let guard = Guard::new(
        GuardConfig {
            action_type: "profile.open".into(),
            version: "1".into(),
            store: &store,
            issuer: TestIssuer,
            now: Some(|| Ok(TIME.load(Ordering::SeqCst))),
        },
        |_: Execution, _: Vec<u8>| async { panic!("effect was admitted past expiry") },
    )
    .unwrap();
    let id = guard.request(intent(), "fixture").await.unwrap().request_id;
    TIME.store(6_000, Ordering::SeqCst);
    guard.step(&id).await.unwrap();
    guard.step(&id).await.unwrap();
    assert_eq!(guard.step(&id).await.unwrap().status, Status::Expired);
}

#[tokio::test]
async fn running_effect_can_complete_after_expiry() {
    static TIME: AtomicU64 = AtomicU64::new(1_000);
    let store = LocalStore::default();
    let entered = tokio::sync::Notify::new();
    let proceed = tokio::sync::Notify::new();
    let entered_ref = &entered;
    let proceed_ref = &proceed;
    let guard = Guard::new(
        GuardConfig {
            action_type: "profile.open".into(),
            version: "1".into(),
            store: &store,
            issuer: TestIssuer,
            now: Some(|| Ok(TIME.load(Ordering::SeqCst))),
        },
        |execution: Execution, _: Vec<u8>| async move {
            entered_ref.notify_one();
            proceed_ref.notified().await;
            assert!(TIME.load(Ordering::SeqCst) > execution.expires_at_ms);
            Ok(EffectResult::Completed(None))
        },
    )
    .unwrap();
    let original = intent();
    let id = guard
        .request(original.clone(), "fixture")
        .await
        .unwrap()
        .request_id;
    TIME.store(6_000, Ordering::SeqCst);
    guard.step(&id).await.unwrap();
    let ready = guard.step(&id).await.unwrap();
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../spec/vectors/v1/approval_guard.json")).unwrap();
    let phases = vectors.pending_outcomes;
    assert_eq!(ready.phase, Some(phases["ready"].phase));
    assert_eq!(
        ready.expires_at_ms.is_some(),
        phases["ready"].has_expires_at
    );
    let (result, ()) = tokio::join!(guard.step(&id), async {
        entered.notified().await;
        TIME.store(301_001, Ordering::SeqCst);
        let running = guard
            .outcome(&id, &VerifiedBinding(original.initiator))
            .await
            .unwrap();
        assert_eq!(running.phase, Some(phases["started"].phase));
        assert_eq!(
            running.expires_at_ms.is_some(),
            phases["started"].has_expires_at
        );
        assert_eq!(running.retry_after_seconds, Some(5));
        proceed.notify_one();
    });
    assert_eq!(result.unwrap().status, Status::Completed);
}

#[tokio::test]
async fn dropping_worker_future_cancels_the_effect() {
    struct OnDrop<'a>(&'a AtomicUsize);
    impl Drop for OnDrop<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    static TIME: AtomicU64 = AtomicU64::new(1_000);
    let store = LocalStore::default();
    let entered = tokio::sync::Notify::new();
    let stopped = AtomicUsize::new(0);
    let entered_ref = &entered;
    let stopped_ref = &stopped;
    let guard = Guard::new(
        GuardConfig {
            action_type: "profile.open".into(),
            version: "1".into(),
            store: &store,
            issuer: TestIssuer,
            now: Some(|| Ok(TIME.load(Ordering::SeqCst))),
        },
        |_: Execution, _: Vec<u8>| async move {
            let _on_drop = OnDrop(stopped_ref);
            entered_ref.notify_one();
            std::future::pending::<Result<EffectResult, ApprovalError>>().await
        },
    )
    .unwrap();
    let id = guard.request(intent(), "fixture").await.unwrap().request_id;
    TIME.store(6_000, Ordering::SeqCst);
    guard.step(&id).await.unwrap();
    guard.step(&id).await.unwrap();
    tokio::select! {
        _ = guard.step(&id) => panic!("effect was expected to remain active"),
        _ = entered.notified() => {}
    }
    assert_eq!(stopped.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn lost_poll_is_unknown_and_local_error_preserves_waiting() {
    let issuer = ScriptIssuer::default();
    issuer.now.store(1_000, Ordering::SeqCst);
    let store = LocalStore::default();
    let guard = scenario(&store, &issuer);
    let id = guard.request(intent(), "fixture").await.unwrap().request_id;
    issuer.now.store(6_000, Ordering::SeqCst);
    *issuer.poll.lock().unwrap() = Some(Err(ApprovalError::Local));
    assert!(matches!(guard.step(&id).await, Err(ApprovalError::Local)));
    assert!(matches!(
        store.0.lock().unwrap()[&id].stage,
        Stage::Waiting(_)
    ));
    *issuer.poll.lock().unwrap() = Some(Err(ApprovalError::Transport));
    assert!(matches!(
        guard.step(&id).await,
        Err(ApprovalError::Transport)
    ));
    assert_eq!(
        guard
            .outcome(&id, &VerifiedBinding(intent().initiator))
            .await
            .unwrap()
            .status,
        Status::Unknown
    );
}

#[tokio::test]
async fn recovery_requires_current_revision_and_collect_refuses_missing_ids() {
    let issuer = ScriptIssuer::default();
    let store = LocalStore::default();
    let guard = scenario(&store, &issuer);
    assert!(matches!(
        guard
            .outcome("missing", &VerifiedBinding(intent().initiator))
            .await,
        Err(ApprovalError::Unavailable)
    ));
    assert!(matches!(
        guard.request(intent(), "").await,
        Err(ApprovalError::OwnerRequired)
    ));
    let id = guard.request(intent(), "fixture").await.unwrap().request_id;
    let revision = {
        let mut rows = store.0.lock().unwrap();
        let row = rows.get_mut(&id).unwrap();
        let Stage::Waiting(poll) = &row.stage else {
            panic!("expected waiting")
        };
        row.stage = Stage::Polling(poll.clone());
        row.revision += 1;
        row.revision
    };
    assert!(matches!(
        guard.recover_lost(&id, revision - 1).await,
        Err(ApprovalError::Unavailable)
    ));
    assert_eq!(
        guard.recover_lost(&id, revision).await.unwrap().status,
        Status::Unknown
    );
}

#[test]
fn rejects_a_pre_epoch_clock() {
    use std::time::{Duration, UNIX_EPOCH};
    assert!(matches!(
        super::protocol::epoch_ms(UNIX_EPOCH - Duration::from_secs(1)),
        Err(ApprovalError::Clock)
    ));
}
