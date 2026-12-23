//! Validly signed tokens whose header lists critical extensions are refused (RFC 7515 section
//! 4.1.11), for every kind of token the SDK verifies; the same tokens without `crit` are accepted.

use std::time::Duration;

use serde_json::{Map, Value};

use super::TypedVerifier;
use crate::error::{Error, TokenFailure};
use crate::issuer::{Issuer, IssuerOptions};
use crate::testing::FakeIssuer;

const AUDIENCE: &str = "https://api.example.test";

async fn issuer_of(fake: &FakeIssuer) -> Issuer {
    fake.issuer(IssuerOptions::new()).await.expect("an issuer")
}

fn claims_of(fake: &FakeIssuer) -> Map<String, Value> {
    fake.standard_claims(AUDIENCE, Duration::from_secs(60))
}

fn assert_critical_refusal(outcome: Result<Map<String, Value>, Error>, kind: &str) {
    match outcome {
        Err(Error::InvalidToken {
            failure: TokenFailure::Malformed,
            detail,
        }) => assert!(detail.contains("critical extensions"), "{kind}: {detail}"),
        other => panic!("{kind}: expected the critical-extension refusal, got {other:?}"),
    }
}

async fn check(kind: &str, verifier: TypedVerifier, fake: &FakeIssuer, token_type: &str) {
    let plain = fake.sign(token_type, claims_of(fake)).expect("a token");
    verifier
        .verify(&plain)
        .await
        .unwrap_or_else(|error| panic!("{kind}: the control token was refused: {error}"));
    let critical = fake
        .sign_critical(token_type, claims_of(fake))
        .expect("a token with crit");
    assert_critical_refusal(verifier.verify(&critical).await, kind);
}

#[tokio::test]
async fn an_access_token_that_lists_critical_extensions_is_refused() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let verifier = TypedVerifier::new(
        issuer_of(&fake).await,
        AUDIENCE.to_owned(),
        vec!["at+jwt".to_owned()],
    );
    check("access token", verifier, &fake, "at+jwt").await;
}

#[tokio::test]
async fn an_id_token_that_lists_critical_extensions_is_refused() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let verifier = TypedVerifier::untyped(issuer_of(&fake).await, AUDIENCE.to_owned());
    check("ID token", verifier, &fake, "JWT").await;
}

#[tokio::test]
async fn a_logout_token_that_lists_critical_extensions_is_refused() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let verifier = TypedVerifier::new(
        issuer_of(&fake).await,
        AUDIENCE.to_owned(),
        vec!["logout+jwt".to_owned()],
    );
    check("logout token", verifier, &fake, "logout+jwt").await;
}
