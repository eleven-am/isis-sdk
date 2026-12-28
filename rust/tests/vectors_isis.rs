//! Runs the isis contract vectors of `spec/vectors/v1` against the gate.

mod support;

use std::collections::HashMap;

use isis_sdk::{Caller, Credential, Error, Issuer, IssuerOptions, ResourceConfig, TokenFailure};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use support::{
    ScriptedClient, clock_at_rfc3339, decode_vectors, expected_caller, payload_of, read_json,
    read_vectors, shape_of, text,
};

const VECTOR_ISSUER: &str = "https://auth.example.test";

#[derive(Deserialize)]
struct Verify {
    aud: String,
    at: String,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    token: String,
    verify: Verify,
    #[serde(default)]
    expected_claims: Map<String, Value>,
    #[serde(default)]
    failure: String,
}

#[derive(Deserialize)]
struct DeclaredCaller {
    name: String,
    audience: String,
    claims: Map<String, Value>,
}

async fn vector_issuer(at: &str) -> Issuer {
    let keys: Value = read_json(&["vectors", "v1", "jwks.json"]);
    let client = ScriptedClient::new(move |request| match request.uri().path() {
        "/.well-known/openid-configuration" => (
            200,
            json!({"issuer": VECTOR_ISSUER, "jwks_uri": format!("{VECTOR_ISSUER}/jwks.json"), "token_endpoint": format!("{VECTOR_ISSUER}/oauth2/token"), "authorization_endpoint": format!("{VECTOR_ISSUER}/oauth2/authorize")}),
        ),
        "/jwks.json" => (200, keys.clone()),
        _ => (404, Value::Null),
    });
    Issuer::discover(
        VECTOR_ISSUER,
        IssuerOptions::new()
            .http_client(client)
            .clock(clock_at_rfc3339(at)),
    )
    .await
    .expect("discovery of the vector issuer")
}

async fn gate_at(entry: &Vector) -> Result<Caller, Error> {
    let gate = vector_issuer(&entry.verify.at)
        .await
        .gate(&entry.verify.aud)
        .expect("a gate");
    let request = http::Request::builder()
        .uri(VECTOR_REQUEST_PATH)
        .header("x-isis-assertion", &entry.token)
        .body(())
        .expect("a request")
        .into_parts()
        .0;
    gate.verify_request(&request, None).await
}

/// The path the assertion vectors' `htu` claim is bound to.
const VECTOR_REQUEST_PATH: &str = "/library";

#[tokio::test]
async fn assertions_decode_to_the_declared_callers() {
    let declared: HashMap<String, DeclaredCaller> =
        read_vectors::<DeclaredCaller>(&["vectors", "v1", "callers.json"])
            .into_iter()
            .map(|entry| (entry.name.clone(), entry))
            .collect();
    for entry in read_vectors::<Vector>(&["vectors", "v1", "assertion_positive.json"]) {
        let caller = declared
            .get(&entry.name)
            .unwrap_or_else(|| panic!("no declared caller for {}", entry.name));
        assert_eq!(caller.audience, entry.verify.aud, "{}", entry.name);
        let got = gate_at(&entry)
            .await
            .unwrap_or_else(|error| panic!("{}: {error}", entry.name));
        let mut want = expected_caller(&caller.claims, Credential::Session);
        want.token_id = text(&entry.expected_claims, "jti");
        want.expires = expected_caller(&entry.expected_claims, Credential::Session).expires;
        assert_eq!(shape_of(&got), want, "{}", entry.name);
        assert_eq!(
            got.raw_claims(),
            &payload_of(&entry.token),
            "{}: raw claims",
            entry.name
        );
    }
}

#[tokio::test]
async fn negative_vectors_fail_with_their_named_reason() {
    let reasons = HashMap::from([
        ("disallowed_alg", TokenFailure::DisallowedAlgorithm),
        ("wrong_typ", TokenFailure::WrongType),
        ("wrong_aud", TokenFailure::WrongAudience),
        ("expired", TokenFailure::Expired),
        ("unknown_kid", TokenFailure::BadSignature),
        ("bad_signature", TokenFailure::BadSignature),
    ]);
    for entry in read_vectors::<Vector>(&["vectors", "v1", "negative.json"]) {
        let want = reasons
            .get(entry.failure.as_str())
            .unwrap_or_else(|| panic!("unmapped failure reason {}", entry.failure));
        let error = gate_at(&entry).await.expect_err(&entry.name);
        assert_eq!(
            error.token_failure().as_ref(),
            Some(want),
            "{}: {error}",
            entry.name
        );
    }
}

#[test]
fn an_empty_vector_file_is_refused() {
    assert!(decode_vectors::<Vector>(b"[]").is_err());
}

#[tokio::test]
async fn access_tokens_decode_to_the_expected_callers() {
    for entry in read_vectors::<Vector>(&["vectors", "v1", "access_token_positive.json"]) {
        let resource = vector_issuer(&entry.verify.at)
            .await
            .resource(ResourceConfig::new(entry.verify.aud.clone()))
            .expect("a resource");
        let (parts, ()) = http::Request::get(&entry.verify.aud)
            .header("authorization", format!("Bearer {}", entry.token))
            .body(())
            .expect("a request")
            .into_parts();
        let outcome = resource.verify(&parts).await;
        if entry.expected_claims.contains_key("cnf") {
            let error = outcome.expect_err(&entry.name);
            assert_eq!(
                error.token_failure(),
                Some(TokenFailure::SenderConstrained),
                "{}: {error}",
                entry.name
            );
            continue;
        }
        let got = outcome.unwrap_or_else(|error| panic!("{}: {error}", entry.name));
        assert_eq!(
            shape_of(&got),
            expected_caller(&entry.expected_claims, Credential::Oauth),
            "{}",
            entry.name
        );
        assert_eq!(
            got.raw_claims(),
            &payload_of(&entry.token),
            "{}: raw claims",
            entry.name
        );
    }
}

#[derive(Deserialize)]
struct AnonymousCase {
    name: String,
    headers: HashMap<String, String>,
    method: String,
    url: String,
    expect: String,
}

#[derive(Deserialize)]
struct AnonymousVectors {
    identity_header_names: Vec<String>,
    optional_cases: Vec<AnonymousCase>,
}

fn optional_parts(
    method: &str,
    url: &str,
    headers: &HashMap<String, String>,
) -> http::request::Parts {
    let mut builder = http::Request::builder().method(method).uri(url);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    builder.body(()).expect("a request").into_parts().0
}

#[tokio::test]
async fn the_optional_gate_follows_the_anonymous_vectors() {
    let vectors: AnonymousVectors = read_json(&["vectors", "v1", "anonymous.json"]);
    let bad_signature = read_vectors::<Vector>(&["vectors", "v1", "negative.json"])
        .into_iter()
        .find(|entry| entry.name == "bad_signature")
        .expect("the bad_signature vector");
    let gate = vector_issuer(&bad_signature.verify.at)
        .await
        .gate(VECTOR_AUDIENCE)
        .expect("a gate");
    for entry in &vectors.optional_cases {
        let parts = optional_parts(&entry.method, &entry.url, &entry.headers);
        let outcome = gate.verify_request_optional(&parts, None).await;
        match entry.expect.as_str() {
            "anonymous" => assert!(matches!(outcome, Ok(None)), "{}: {outcome:?}", entry.name),
            "reject" => assert!(
                matches!(&outcome, Err(error) if error.is_invalid_token()),
                "{}: {outcome:?}",
                entry.name
            ),
            other => panic!("{}: unknown expectation {other}", entry.name),
        }
    }
}

#[tokio::test]
async fn the_optional_gate_refuses_each_identity_header_without_an_assertion() {
    let vectors: AnonymousVectors = read_json(&["vectors", "v1", "anonymous.json"]);
    assert!(!vectors.identity_header_names.is_empty());
    let gate = vector_issuer("2026-12-20T12:00:10Z")
        .await
        .gate(VECTOR_AUDIENCE)
        .expect("a gate");
    for name in vectors
        .identity_header_names
        .iter()
        .filter(|name| name.as_str() != "x-isis-assertion")
    {
        let headers = HashMap::from([(name.clone(), "value".to_owned())]);
        let parts = optional_parts("GET", &format!("{VECTOR_AUDIENCE}/library"), &headers);
        let outcome = gate.verify_request_optional(&parts, None).await;
        assert!(
            matches!(&outcome, Err(error) if error.is_invalid_token()),
            "{name}: {outcome:?}"
        );
    }
}

/// The audience of the anonymous vectors' URL.
const VECTOR_AUDIENCE: &str = "https://immich.example.test:8443";
