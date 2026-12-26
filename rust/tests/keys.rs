//! The key cache: single flight, refetch on rotation, fetch interval and fail-closed expiry.

use std::time::Duration;

use futures_util::future::join_all;
use http::request::Parts;
use isis_sdk::testing::FakeIssuer;
use isis_sdk::{Caller, Credential, Error, Gate, IssuerOptions, SubjectKind, TokenFailure};

const AUDIENCE: &str = "https://app.sdk.test";

fn person() -> Caller {
    Caller::new("user-1", SubjectKind::User, Credential::Session)
}

fn request(assertion: &str) -> Parts {
    http::Request::builder()
        .header("x-isis-assertion", assertion)
        .body(())
        .expect("request")
        .into_parts()
        .0
}

async fn gate_of(fake: &FakeIssuer, options: IssuerOptions) -> Gate {
    fake.issuer(options)
        .await
        .expect("discovery")
        .gate(AUDIENCE)
        .expect("a gate")
}

#[tokio::test]
async fn concurrent_first_verifications_share_one_key_fetch() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake, IssuerOptions::new()).await;
    let presented: Vec<_> = (0..8)
        .map(|_| {
            request(
                &fake
                    .assertion_for(AUDIENCE, &person())
                    .expect("an assertion"),
            )
        })
        .collect();
    let outcomes = join_all(
        presented
            .iter()
            .map(|parts| gate.verify_request(parts, None)),
    )
    .await;
    assert!(outcomes.iter().all(Result::is_ok));
    assert_eq!(fake.request_count("/jwks"), 1);
}

#[tokio::test]
async fn a_rotated_key_is_found_by_one_refetch() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(
        &fake,
        IssuerOptions::new().key_refetch_interval(Duration::ZERO),
    )
    .await;
    let before = fake
        .assertion_for(AUDIENCE, &person())
        .expect("an assertion");
    gate.verify_request(&request(&before), None)
        .await
        .expect("the first key verifies");
    fake.rotate_key().expect("a rotation");
    let after = fake
        .assertion_for(AUDIENCE, &person())
        .expect("an assertion");
    gate.verify_request(&request(&after), None)
        .await
        .expect("the rotated key verifies after a refetch");
    assert_eq!(fake.request_count("/jwks"), 2);
}

#[tokio::test]
async fn an_unknown_key_is_refetched_at_most_once_per_interval() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let stranger = FakeIssuer::new().expect("a second fake issuer");
    let gate = gate_of(&fake, IssuerOptions::new()).await;
    let forged = stranger
        .assertion_for(AUDIENCE, &person())
        .expect("an assertion");
    for _ in 0..3 {
        let error = gate
            .verify_request(&request(&forged), None)
            .await
            .expect_err("an unknown signer");
        assert_eq!(error.token_failure(), Some(TokenFailure::BadSignature));
    }
    assert_eq!(fake.request_count("/jwks"), 1);
}

#[tokio::test]
async fn keys_keep_verifying_during_an_outage_and_then_fail_closed() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let options = IssuerOptions::new()
        .key_max_age(Duration::from_millis(20))
        .key_refetch_interval(Duration::ZERO)
        .key_expiry(Duration::from_millis(300));
    let gate = gate_of(&fake, options).await;
    let assertion = fake
        .assertion_for(AUDIENCE, &person())
        .expect("an assertion");
    gate.verify_request(&request(&assertion), None)
        .await
        .expect("keys are fetched");
    fake.set_available(false);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let second = fake
        .assertion_for(AUDIENCE, &person())
        .expect("an assertion");
    gate.verify_request(&request(&second), None)
        .await
        .expect("the cached keys still verify");
    tokio::time::sleep(Duration::from_millis(400)).await;
    let error = gate
        .verify_request(&request(&assertion), None)
        .await
        .expect_err("past the expiry");
    assert!(matches!(error, Error::KeysUnavailable(_)), "{error}");
    assert_eq!(
        gate.refusal(&error).status,
        http::StatusCode::SERVICE_UNAVAILABLE
    );
}
