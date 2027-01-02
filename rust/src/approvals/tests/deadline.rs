use super::*;

#[tokio::test]
async fn no_start_at_or_after_expiry() {
    for now in [301_000, 301_001] {
        let issuer = ScriptIssuer::default();
        issuer.now.store(1_000, Ordering::SeqCst);
        let store = LocalStore::default();
        let guard = scenario(&store, &issuer);
        let id = guard
            .request(intent(), "fixture")
            .await
            .unwrap()
            .request_id()
            .to_owned();
        issuer.now.store(6_000, Ordering::SeqCst);
        guard.step(&id).await.unwrap();
        let ready = guard.step(&id).await.unwrap();
        assert_eq!(ready.expires_at_ms(), Some(301_000));
        assert_eq!(ready.retry_after_seconds(), Some(5));
        issuer.now.store(now, Ordering::SeqCst);
        assert_eq!(guard.step(&id).await.unwrap().status(), Status::Expired);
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
    let id = guard
        .request(intent(), "fixture")
        .await
        .unwrap()
        .request_id()
        .to_owned();
    TIME.store(6_000, Ordering::SeqCst);
    guard.step(&id).await.unwrap();
    guard.step(&id).await.unwrap();
    assert_eq!(guard.step(&id).await.unwrap().status(), Status::Expired);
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
        .request_id()
        .to_owned();
    TIME.store(6_000, Ordering::SeqCst);
    guard.step(&id).await.unwrap();
    let ready = guard.step(&id).await.unwrap();
    let vectors: Vectors = serde_json::from_str(include_str!(
        "../../../../spec/vectors/v1/approval_guard.json"
    ))
    .unwrap();
    let phases = vectors.pending_outcomes;
    assert_eq!(ready.phase(), Some(phases["ready"].phase));
    assert_eq!(
        ready.expires_at_ms().is_some(),
        phases["ready"].has_expires_at
    );
    let (result, ()) = tokio::join!(guard.step(&id), async {
        entered.notified().await;
        TIME.store(301_001, Ordering::SeqCst);
        let running = guard
            .outcome(&id, &VerifiedBinding(original.initiator))
            .await
            .unwrap();
        assert_eq!(running.phase(), Some(phases["started"].phase));
        assert_eq!(
            running.expires_at_ms().is_some(),
            phases["started"].has_expires_at
        );
        assert_eq!(running.retry_after_seconds(), Some(5));
        proceed.notify_one();
    });
    assert_eq!(result.unwrap().status(), Status::Completed);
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
    let id = guard
        .request(intent(), "fixture")
        .await
        .unwrap()
        .request_id()
        .to_owned();
    TIME.store(6_000, Ordering::SeqCst);
    guard.step(&id).await.unwrap();
    guard.step(&id).await.unwrap();
    tokio::select! {
        _ = guard.step(&id) => panic!("effect was expected to remain active"),
        _ = entered.notified() => {}
    }
    assert_eq!(stopped.load(Ordering::SeqCst), 1);
}
