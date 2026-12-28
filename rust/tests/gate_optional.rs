//! The optional gate mode: an absent assertion is anonymous, a present one is never downgraded.

use std::net::IpAddr;

use http::request::Parts;
use http::{HeaderValue, Method, Request};
use isis_sdk::testing::{FakeIssuer, TYPE_ASSERTION};
use isis_sdk::{Caller, Credential, Error, Gate, IssuerOptions, SubjectKind, TokenFailure};
use serde_json::json;

const AUDIENCE: &str = "https://app.sdk.test";

async fn gate_of(fake: &FakeIssuer) -> Gate {
    fake.issuer(IssuerOptions::new())
        .await
        .expect("discovery")
        .gate(AUDIENCE)
        .expect("a gate")
}

fn parts_with(headers: &[(&'static str, &str)]) -> Parts {
    let mut parts = Request::new(()).into_parts().0;
    for (name, value) in headers {
        parts
            .headers
            .insert(*name, HeaderValue::from_str(value).expect("a header value"));
    }
    parts
}

fn assertion(fake: &FakeIssuer) -> String {
    fake.assertion_for(
        AUDIENCE,
        &Caller::new("user-1", SubjectKind::User, Credential::Session),
    )
    .expect("an assertion")
}

#[tokio::test]
async fn an_absent_or_empty_assertion_is_anonymous() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake).await;
    for headers in [
        vec![],
        vec![("x-isis-assertion", "")],
        vec![("x-isis-assertion", ""), ("x-isis-user-id", "")],
    ] {
        let outcome = gate
            .verify_request_optional(&parts_with(&headers), None)
            .await;
        assert!(matches!(outcome, Ok(None)), "{headers:?}: {outcome:?}");
    }
}

#[tokio::test]
async fn a_valid_assertion_returns_its_caller() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake).await;
    let parts = parts_with(&[("x-isis-assertion", &assertion(&fake))]);
    let caller = gate
        .verify_request_optional(&parts, None)
        .await
        .expect("verified")
        .expect("a caller");
    assert_eq!(caller.subject, "user-1");
}

#[tokio::test]
async fn a_present_but_invalid_assertion_is_never_anonymous() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake).await;
    let valid = assertion(&fake);
    let wrong_audience = fake
        .assertion_for(
            "https://other.sdk.test",
            &Caller::new("user-1", SubjectKind::User, Credential::Session),
        )
        .expect("an assertion");
    let tampered = format!("{}AAAA", &valid[..valid.len() - 4]);
    for (name, token) in [
        ("garbage", "not-a-jwt".to_string()),
        ("wrong audience", wrong_audience),
        ("tampered", tampered),
    ] {
        let outcome = gate
            .verify_request_optional(&parts_with(&[("x-isis-assertion", &token)]), None)
            .await;
        assert!(
            matches!(&outcome, Err(error) if error.is_invalid_token()),
            "{name}: {outcome:?}"
        );
    }
}

#[tokio::test]
async fn a_replayed_assertion_is_refused() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake).await;
    let parts = parts_with(&[("x-isis-assertion", &assertion(&fake))]);
    gate.verify_request_optional(&parts, None)
        .await
        .expect("first use");
    assert!(matches!(
        gate.verify_request_optional(&parts, None).await,
        Err(error) if error.is_invalid_token()
    ));
}

#[tokio::test]
async fn identity_headers_without_an_assertion_are_refused() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake).await;
    for name in [
        "x-isis-user-id",
        "x-isis-scopes",
        "x-isis-credential",
        "x_isis_user_id",
    ] {
        let outcome = gate
            .verify_request_optional(&parts_with(&[(name, "user-1")]), None)
            .await;
        assert!(
            matches!(&outcome, Err(error) if error.is_invalid_token()),
            "{name}: {outcome:?}"
        );
    }
}

#[tokio::test]
async fn an_untrusted_peer_is_refused_first() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake)
        .await
        .with_trusted_proxies(["10.0.0.0/8".parse().expect("a prefix")])
        .expect("proxies");
    let peer = Some("192.168.1.1".parse::<IpAddr>().expect("an address"));
    for headers in [
        vec![],
        vec![("x-isis-assertion", "not-a-jwt")],
        vec![("x-isis-user-id", "user-1")],
    ] {
        let outcome = gate
            .verify_request_optional(&parts_with(&headers), peer)
            .await;
        assert!(
            matches!(outcome, Err(Error::UntrustedSource)),
            "{headers:?}: {outcome:?}"
        );
    }
}

#[tokio::test]
async fn the_vary_hint_and_other_non_identity_headers_are_not_identity() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake).await;
    let outcome = gate
        .verify_request_optional(
            &parts_with(&[
                ("x-isis-vary", "Cookie, Authorization"),
                ("x-isis-user-id", ""),
                ("x-isis-other", "anything"),
            ]),
            None,
        )
        .await;
    assert!(matches!(outcome, Ok(None)), "{outcome:?}");
}

#[tokio::test]
async fn an_identity_header_sent_twice_with_only_the_first_empty_is_refused() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake).await;
    let mut parts = parts_with(&[]);
    parts
        .headers
        .append("x-isis-user-id", HeaderValue::from_static(""));
    parts
        .headers
        .append("x-isis-user-id", HeaderValue::from_static("user-1"));
    let outcome = gate.verify_request_optional(&parts, None).await;
    assert!(
        matches!(&outcome, Err(error) if error.is_invalid_token()),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn an_expired_assertion_is_refused_not_anonymous() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake).await;
    let mut claims = fake.standard_claims(AUDIENCE, std::time::Duration::from_secs(60));
    claims.insert("sub".to_owned(), json!("user-1"));
    claims.insert("exp".to_owned(), json!(1));
    let token = fake.sign(TYPE_ASSERTION, claims).expect("an assertion");
    let outcome = gate
        .verify_request_optional(&parts_with(&[("x-isis-assertion", &token)]), None)
        .await;
    assert!(
        matches!(&outcome, Err(error) if error.token_failure() == Some(TokenFailure::Expired)),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn an_assertion_bound_to_another_url_is_refused_not_anonymous() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake).await;
    let token = fake
        .assertion_bound_to(
            AUDIENCE,
            &Caller::new("user-1", SubjectKind::User, Credential::Session),
            "GET",
            &format!("{AUDIENCE}/admin"),
        )
        .expect("an assertion");
    let mut parts = Request::builder()
        .method(Method::GET)
        .uri(format!("{AUDIENCE}/library"))
        .body(())
        .expect("a request")
        .into_parts()
        .0;
    parts.headers.insert(
        "x-isis-assertion",
        HeaderValue::from_str(&token).expect("a header value"),
    );
    let outcome = gate.verify_request_optional(&parts, None).await;
    assert!(
        matches!(&outcome, Err(error) if error.token_failure() == Some(TokenFailure::WrongTarget)),
        "{outcome:?}"
    );
}
