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
    let mut source = draft.clone();
    let mut inserted = store.create(source.clone()).await.unwrap();
    assert_record_eq(&inserted, &draft, "inserted draft");
    source.intent.arguments[0] = 0;
    assert_read(&store, &draft, "Create source").await;
    inserted.intent.arguments[0] = 1;
    assert_read(&store, &draft, "Create output").await;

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
    let mut cas_source = current.clone();
    assert!(store.compare_and_swap(0, cas_source.clone()).await.unwrap());
    cas_source.intent.arguments[0] = 0;
    assert_read(&store, &current, "CAS source").await;

    let duplicate = Record {
        request_id: "fbbae1db-b9cb-4144-8ab3-53f79ac80bad".into(),
        ..draft
    };
    let mut existing = store.create(duplicate.clone()).await.unwrap();
    assert_record_eq(&existing, &current, "already-committed same-key row");
    existing.intent.arguments[0] = 1;
    let mut snapshot = assert_read(&store, &current, "deduplicated Create output").await;
    snapshot.intent.arguments[0] = 2;
    assert_read(&store, &current, "Read output").await;

    let stale = Record {
        revision: 2,
        stage: Stage::Waiting(PollState {
            poll_after_ms: poll.poll_after_ms + 1,
            ..poll
        }),
        ..current.clone()
    };
    assert!(!store.compare_and_swap(0, stale).await.unwrap());
    assert_read(&store, &current, "stale CAS").await;
    assert!(store.read(&duplicate.request_id).await.unwrap().is_none());
}

async fn assert_read(store: &impl Store, expected: &Record, operation: &str) -> Record {
    let stored = store.read(&expected.request_id).await.unwrap().unwrap();
    assert_record_eq(&stored, expected, operation);
    stored
}

fn assert_record_eq(actual: &Record, expected: &Record, operation: &str) {
    assert!(
        serde_json::to_value(actual).unwrap() == serde_json::to_value(expected).unwrap(),
        "unexpected committed record after {operation}"
    );
}
