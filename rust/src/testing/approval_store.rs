use crate::approvals::{Binding, Intent, PollState, Record, Stage, Store, action_digest};

/// Runs conformance checks against a fresh approval store.
///
/// Run this async function from an application test with its usual executor.
/// Panics if a store violates the contract or returns an unexpected error.
pub async fn run_approval_store_tests<S: Store>(new_store: impl FnOnce() -> S) {
    let store = new_store();
    let draft = Record {
        request_id: "8a49ddeb-732f-4ecf-878d-c7e1d8185f86".into(),
        operation_key: "fixture-operation".into(),
        revision: 0,
        stage: Stage::Draft,
        action_type: "profile.open".into(),
        action_version: "1".into(),
        digest: action_digest("profile.open", "1", b"fixture").unwrap(),
        intent: Intent {
            initiator: Binding {
                issuer: "https://issuer.example.test".into(),
                resource_client_id: "client".into(),
                owner_id: "owner".into(),
                assistant_id: "assistant".into(),
                grant_id: "grant".into(),
            },
            operation_id: "60eeeeb1-d8e4-42c0-9204-dd06ccb45b85".into(),
            arguments: b"fixture".to_vec(),
            what: "Open profile".into(),
            why: "Read a receipt".into(),
            preview: None,
        },
        proof_key_id: "fixture-key".into(),
        approval_expiry_ms: 1_800_000_300_000,
    };
    let mut inserted = store.create(draft.clone()).await.unwrap();
    assert_eq!(inserted.request_id, draft.request_id);
    assert!(matches!(inserted.stage, Stage::Draft));
    inserted.intent.arguments[0] = 0;
    let stored = store.read(&draft.request_id).await.unwrap().unwrap();
    assert_eq!(stored.intent.arguments, b"fixture", "Create aliased state");

    let poll = PollState {
        auth_request_id: "475dd844-a8ca-4072-a407-e92b364fd6c1".into(),
        poll_after_ms: 1_800_000_240_000,
        interval_seconds: 5,
    };
    let current = Record {
        revision: 1,
        stage: Stage::Waiting(poll.clone()),
        ..draft.clone()
    };
    assert!(store.compare_and_swap(0, current.clone()).await.unwrap());
    let duplicate = Record {
        request_id: "fbbae1db-b9cb-4144-8ab3-53f79ac80bad".into(),
        ..draft
    };
    let mut existing = store.create(duplicate.clone()).await.unwrap();
    assert_eq!(existing.request_id, current.request_id);
    assert_waiting(&existing, &poll);
    existing.intent.arguments[0] = 0;
    let mut snapshot = store.read(&current.request_id).await.unwrap().unwrap();
    assert_waiting(&snapshot, &poll);
    snapshot.intent.arguments[0] = 0;

    let stale = Record {
        revision: 2,
        stage: Stage::Waiting(PollState {
            poll_after_ms: poll.poll_after_ms + 1,
            ..poll.clone()
        }),
        ..current.clone()
    };
    assert!(!store.compare_and_swap(0, stale).await.unwrap());
    assert_waiting(
        &store.read(&current.request_id).await.unwrap().unwrap(),
        &poll,
    );
    assert!(store.read(&duplicate.request_id).await.unwrap().is_none());
}

fn assert_waiting(record: &Record, poll: &PollState) {
    assert_eq!(record.revision, 1);
    assert_eq!(record.intent.arguments, b"fixture");
    let Stage::Waiting(stored) = &record.stage else {
        panic!("expected the committed waiting stage");
    };
    assert_eq!(stored.poll_after_ms, poll.poll_after_ms);
}
