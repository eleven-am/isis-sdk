use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use serde::Deserialize;

use super::*;

#[derive(Deserialize)]
struct Vectors {
    digests: Vec<Digest>,
    deadlines: Vec<Deadline>,
    poll: Vec<Poll>,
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
        assert_eq!(live(Some(case.deadline_ms), case.now_ms), case.live);
    }
    for case in vectors.poll {
        assert_eq!(
            poll_disposition(&case.response, case.interval),
            (case.status, case.next_interval)
        );
    }
}

#[derive(Default)]
struct LocalStore(Mutex<BTreeMap<String, Record>>);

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
        rows.insert(next.request_id.clone(), next);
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
        Ok(PollReply::Issued("synthetic-consume".to_owned()))
    }
    async fn consume(&self, _: &Record) -> Result<Execution, ApprovalError> {
        Ok(Execution {
            id: "c5e85de8-f651-4fde-a056-480c1ff68fa4".to_owned(),
            expires_at_ms: 301_000,
        })
    }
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
        now: Some(|| TIME.load(Ordering::SeqCst)),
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
    assert_eq!(
        guard.step(&pending.request_id).await.unwrap().stage,
        Stage::Issued
    );
    assert_eq!(
        guard.step(&pending.request_id).await.unwrap().stage,
        Stage::Ready
    );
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
            .outcome(&pending.request_id, &binding)
            .await
            .unwrap()
            .status,
        Status::Completed
    );
}
