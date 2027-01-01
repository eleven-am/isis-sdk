//! The gate checks an assertion against the request it is presented with, and accepts it once.

mod support;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use futures_util::future::BoxFuture;
use http::request::Parts;
use http::{Method, Request};
use isis_sdk::testing::{FakeIssuer, TYPE_ASSERTION};
use isis_sdk::{
    Caller, CappedReplayStore, Credential, Error, Gate, IssuerOptions, Profile, ReplayError,
    ReplayStore, StandardProfile, SubjectKind, TokenFailure,
};
use serde_json::json;

const AUDIENCE: &str = "https://app.sdk.test";
const LIBRARY: &str = "https://app.sdk.test/library";

async fn gate_with(fake: &FakeIssuer, options: IssuerOptions) -> Gate {
    fake.issuer(options)
        .await
        .expect("discovery")
        .gate(AUDIENCE)
        .expect("a gate")
}

fn user() -> Caller {
    Caller::new("user-1", SubjectKind::User, Credential::Session)
}

fn request_to(method: Method, uri: &str, assertion: &str) -> Parts {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("x-isis-assertion", assertion)
        .body(())
        .expect("a request")
        .into_parts()
        .0
}

#[tokio::test]
async fn gate_checks_the_request_against_the_assertion_binding() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_with(&fake, IssuerOptions::new()).await;
    let cases = [
        ("matching request", Method::GET, "/library", false),
        (
            "query string ignored",
            Method::GET,
            "/library?page=2",
            false,
        ),
        ("other method", Method::POST, "/library", true),
        ("other path", Method::GET, "/admin", true),
    ];
    for (name, method, uri, refused) in cases {
        let assertion = fake
            .assertion_bound_to(AUDIENCE, &user(), "GET", LIBRARY)
            .expect("an assertion");
        let outcome = gate
            .verify_request(&request_to(method, uri, &assertion), None)
            .await;
        match (refused, outcome) {
            (false, Ok(_)) => {}
            (true, Err(error)) if error.is_invalid_token() => {}
            (_, other) => panic!("{name}: refused expected {refused}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn gate_refuses_a_bound_assertion_without_a_request() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_with(&fake, IssuerOptions::new()).await;
    let assertion = fake
        .assertion_bound_to(AUDIENCE, &user(), "GET", LIBRARY)
        .expect("an assertion");
    let headers = request_to(Method::GET, "/library", &assertion).headers;
    let error = gate.verify(&headers).await.expect_err("refused");
    assert_eq!(error.token_failure(), Some(TokenFailure::Malformed));
}

#[tokio::test]
async fn gate_refuses_an_assertion_presented_twice() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_with(&fake, IssuerOptions::new()).await;
    let assertion = fake.assertion_for(AUDIENCE, &user()).expect("an assertion");
    let request = request_to(Method::GET, "/", &assertion);
    gate.verify_request(&request, None).await.expect("first");
    let error = gate
        .verify_request(&request, None)
        .await
        .expect_err("second");
    assert_eq!(error.token_failure(), Some(TokenFailure::Replayed));
}

struct FullStore;

impl ReplayStore for FullStore {
    fn remember(
        &self,
        _key: &str,
        _expires: SystemTime,
    ) -> BoxFuture<'_, Result<bool, ReplayError>> {
        Box::pin(std::future::ready(Err(ReplayError::new(
            "the replay cache is full",
        ))))
    }
}

#[tokio::test]
async fn gate_fails_closed_when_the_replay_store_is_full() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_with(
        &fake,
        IssuerOptions::new().replay_store(Arc::new(FullStore)),
    )
    .await;
    let assertion = fake.assertion_for(AUDIENCE, &user()).expect("an assertion");
    let error = gate
        .verify_request(&request_to(Method::GET, "/", &assertion), None)
        .await
        .expect_err("refused");
    assert!(matches!(error, Error::ReplayUnavailable(_)), "{error:?}");
}

#[derive(serde::Deserialize)]
struct BindingVector {
    origin: String,
    method: String,
    request_target: String,
    htm: String,
    htu: String,
}

#[tokio::test]
async fn binding_vectors_accept_the_request_they_describe() {
    let vectors: Vec<BindingVector> =
        support::read_vectors(&["vectors", "v1", "assertion_binding.json"]);
    for entry in vectors {
        let fake = FakeIssuer::new().expect("a fake issuer");
        let gate = fake
            .issuer(IssuerOptions::new())
            .await
            .expect("discovery")
            .gate(&entry.origin)
            .expect("a gate");
        let assertion = fake
            .assertion_bound_to(
                &isis_sdk::canonical_origin(&entry.origin),
                &user(),
                &entry.htm,
                &entry.htu,
            )
            .expect("an assertion");
        let method = Method::from_bytes(entry.method.as_bytes()).expect("a method");
        let request = request_to(method, &entry.request_target, &assertion);
        if let Err(error) = gate.verify_request(&request, None).await {
            panic!("{} {}: {error:?}", entry.method, entry.request_target);
        }
    }
}

#[tokio::test]
async fn the_method_is_compared_case_sensitively() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_with(&fake, IssuerOptions::new()).await;
    let assertion = fake
        .assertion_bound_to(AUDIENCE, &user(), "GET", LIBRARY)
        .expect("an assertion");
    let method = Method::from_bytes(b"get").expect("a method");
    let error = gate
        .verify_request(&request_to(method, "/library", &assertion), None)
        .await
        .expect_err("refused");
    assert_eq!(error.token_failure(), Some(TokenFailure::WrongMethod));
}

#[tokio::test]
async fn a_wrong_url_is_told_apart_from_a_wrong_method() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_with(&fake, IssuerOptions::new()).await;
    let assertion = fake
        .assertion_bound_to(AUDIENCE, &user(), "GET", LIBRARY)
        .expect("an assertion");
    let error = gate
        .verify_request(&request_to(Method::GET, "/admin", &assertion), None)
        .await
        .expect_err("refused");
    assert_eq!(error.token_failure(), Some(TokenFailure::WrongTarget));
}

#[tokio::test]
async fn gate_refuses_an_assertion_bound_by_only_one_claim() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_with(&fake, IssuerOptions::new()).await;
    for (claim, value) in [("htm", "GET"), ("htu", LIBRARY)] {
        let mut claims = fake.standard_claims(AUDIENCE, Duration::from_secs(60));
        claims.insert("sub".to_owned(), json!("user-1"));
        claims.insert("credential".to_owned(), json!("session"));
        claims.insert("subject_type".to_owned(), json!("user"));
        claims.insert(claim.to_owned(), json!(value));
        let assertion = fake.sign(TYPE_ASSERTION, claims).expect("an assertion");
        let error = gate
            .verify_request(&request_to(Method::GET, "/library", &assertion), None)
            .await
            .expect_err("refused");
        assert_eq!(
            error.token_failure(),
            Some(TokenFailure::Malformed),
            "{claim}"
        );
    }
}

#[tokio::test]
async fn a_standard_gate_accepts_the_same_assertion_on_every_request() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let profile = Profile::standard(StandardProfile {
        access_token_types: Some(vec!["JWT".to_owned()]),
        assertion_type: "JWT".to_owned(),
        assertion_header: "x-assertion".to_owned(),
        ..StandardProfile::default()
    })
    .expect("a profile");
    let gate = gate_with(&fake, IssuerOptions::new().profile(profile)).await;
    let mut claims = fake.standard_claims(AUDIENCE, Duration::from_secs(60));
    claims.insert("sub".to_owned(), json!("user-1"));
    let assertion = fake.sign("JWT", claims).expect("an assertion");
    let (parts, ()) = Request::builder()
        .uri("/")
        .header("x-assertion", assertion)
        .body(())
        .expect("a request")
        .into_parts();
    for attempt in 1..=2 {
        if let Err(error) = gate.verify_request(&parts, None).await {
            panic!("request {attempt}: {error:?}");
        }
    }
}

struct RecordingStore(std::sync::Mutex<Vec<SystemTime>>);

impl ReplayStore for RecordingStore {
    fn remember(
        &self,
        _key: &str,
        expires: SystemTime,
    ) -> BoxFuture<'_, Result<bool, ReplayError>> {
        self.0.lock().expect("the record").push(expires);
        Box::pin(std::future::ready(Ok(true)))
    }
}

fn expiry_of(assertion: &str) -> f64 {
    use base64::Engine;
    let payload = assertion.split('.').nth(1).expect("a payload");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url");
    let claims: serde_json::Value = serde_json::from_slice(&bytes).expect("claims");
    claims["exp"].as_f64().expect("exp")
}

#[tokio::test]
async fn gate_remembers_an_assertion_until_exp_plus_the_leeway() {
    for leeway in [None, Some(Duration::from_secs(15))] {
        let store = Arc::new(RecordingStore(std::sync::Mutex::new(Vec::new())));
        let mut options = IssuerOptions::new().replay_store(store.clone());
        if let Some(leeway) = leeway {
            options = options.leeway(leeway);
        }
        let fake = FakeIssuer::new().expect("a fake issuer");
        let gate = gate_with(&fake, options).await;
        let assertion = fake.assertion_for(AUDIENCE, &user()).expect("an assertion");
        gate.verify_request(&request_to(Method::GET, "/", &assertion), None)
            .await
            .expect("accepted");
        let last_accepted = SystemTime::UNIX_EPOCH
            + Duration::from_secs_f64(expiry_of(&assertion))
            + leeway.unwrap_or(Duration::from_secs(30));
        let recorded = store.0.lock().expect("the record").clone();
        assert_eq!(recorded.len(), 1, "leeway {leeway:?}");
        assert!(
            recorded[0] > last_accepted && recorded[0] <= last_accepted + Duration::from_secs(1),
            "leeway {leeway:?}: recorded until {:?}, last accepted {last_accepted:?}",
            recorded[0]
        );
    }
}

#[tokio::test]
async fn gate_refuses_a_replay_up_to_the_last_instant_the_verifier_accepts() {
    let leeway = Duration::from_secs(15);
    let now = Arc::new(std::sync::Mutex::new(SystemTime::now()));
    let clock: isis_sdk::Clock = {
        let now = now.clone();
        Arc::new(move || *now.lock().expect("the clock"))
    };
    let store = Arc::new(CappedReplayStore::new(16, clock.clone()));
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_with(
        &fake,
        IssuerOptions::new()
            .clock(clock)
            .leeway(leeway)
            .replay_store(store),
    )
    .await;
    let assertion = fake.assertion_for(AUDIENCE, &user()).expect("an assertion");
    let request = request_to(Method::GET, "/", &assertion);
    gate.verify_request(&request, None).await.expect("first");
    let last_accepted =
        SystemTime::UNIX_EPOCH + Duration::from_secs_f64(expiry_of(&assertion)) + leeway;
    for (label, instant) in [
        ("a second before", last_accepted - Duration::from_secs(1)),
        ("exactly at", last_accepted),
    ] {
        *now.lock().expect("the clock") = instant;
        let error = gate.verify_request(&request, None).await.expect_err(label);
        assert_eq!(
            error.token_failure(),
            Some(TokenFailure::Replayed),
            "{label} the last accepted instant"
        );
    }
}

#[tokio::test]
async fn missing_binding_or_empty_method_is_malformed() {
    let fake = FakeIssuer::new().expect("issuer");
    let gate = gate_with(&fake, IssuerOptions::new()).await;
    for missing in ["htm", "htu", "both", "jti", "empty jti", "empty htm"] {
        let mut claims = fake.standard_claims(AUDIENCE, Duration::from_secs(60));
        for (name, value) in [
            ("sub", "user-1"),
            ("credential", "session"),
            ("subject_type", "user"),
            ("htm", "GET"),
            ("htu", LIBRARY),
        ] {
            claims.insert(name.to_owned(), json!(value));
        }
        match missing {
            "both" => {
                claims.remove("htm");
                claims.remove("htu");
            }
            "empty htm" => {
                claims.insert("htm".into(), json!(""));
            }
            "empty jti" => {
                claims.insert("jti".into(), json!(""));
            }
            _ => {
                claims.remove(missing);
            }
        }
        let assertion = fake.sign(TYPE_ASSERTION, claims).expect("assertion");
        let result = gate
            .verify_request(&request_to(Method::GET, "/library", &assertion), None)
            .await;
        assert_eq!(
            result.expect_err("rejected").token_failure(),
            Some(TokenFailure::Malformed),
            "{missing}"
        );
    }
}

#[tokio::test]
async fn leeway_over_thirty_seconds_is_a_configuration_error() {
    let fake = FakeIssuer::new().expect("issuer");
    fake.issuer(IssuerOptions::new().leeway(Duration::from_secs(30)))
        .await
        .expect("at limit");
    for beyond in [Duration::from_millis(30001), Duration::MAX] {
        assert!(matches!(
            fake.issuer(IssuerOptions::new().leeway(beyond)).await,
            Err(Error::Configuration(_))
        ));
    }
}

#[tokio::test]
async fn configured_prefix_restores_only_the_matching_public_path() {
    let fake = FakeIssuer::new().expect("issuer");
    let issuer = fake.issuer(IssuerOptions::new()).await.expect("discovery");
    for bad in [
        "",
        "/",
        "//foreign",
        "/a/",
        "/a/../b",
        "/a?b",
        "/a#x",
        "/a%2fb",
        "relative",
    ] {
        assert!(
            issuer
                .gate(AUDIENCE)
                .expect("gate")
                .with_public_path_prefix(bad)
                .is_err(),
            "accepted {bad}"
        );
    }
    let gate = issuer
        .gate(AUDIENCE)
        .expect("gate")
        .with_public_path_prefix("/apps/books")
        .expect("prefix");
    for path in ["/apps/books/library", "/library", "/apps/books/other"] {
        let token = fake
            .assertion_bound_to(AUDIENCE, &user(), "GET", &format!("{AUDIENCE}{path}"))
            .expect("assertion");
        let mut request = request_to(Method::GET, "/library?x=1", &token);
        request.headers.insert(
            "x-forwarded-prefix",
            http::HeaderValue::from_static("/untrusted"),
        );
        let result = gate.verify_request(&request, None).await;
        if path == "/apps/books/library" {
            result.expect("matching path");
        } else {
            assert_eq!(
                result.expect_err("wrong prefix").token_failure(),
                Some(TokenFailure::WrongTarget)
            );
        }
    }
}

#[tokio::test]
async fn mounted_root_matches_the_prefix_itself() {
    let fake = FakeIssuer::new().expect("issuer");
    let gate = gate_with(&fake, IssuerOptions::new())
        .await
        .with_public_path_prefix("/apps/books")
        .expect("prefix");
    let token = fake
        .assertion_bound_to(AUDIENCE, &user(), "GET", &format!("{AUDIENCE}/apps/books"))
        .expect("assertion");
    gate.verify_request(&request_to(Method::GET, "/", &token), None)
        .await
        .expect("prefix root");
}

#[tokio::test]
async fn mounted_paths_cannot_leave_the_configured_prefix() {
    let fake = FakeIssuer::new().expect("issuer");
    let gate = gate_with(&fake, IssuerOptions::new())
        .await
        .with_public_path_prefix("/apps/books")
        .expect("prefix");
    for (path, target) in [
        ("/../admin", "/apps/admin"),
        ("/%2e%2e/admin", "/apps/admin"),
        ("/library/..", "/apps/books/"),
        ("/.%2E/admin", "/apps/admin"),
        ("/library%2fadmin", "/apps/books/library/admin"),
        ("*", "/apps/books*"),
        ("/", "/apps/books/"),
    ] {
        let token = fake
            .assertion_bound_to(AUDIENCE, &user(), "GET", &format!("{AUDIENCE}{target}"))
            .expect("assertion");
        let err = gate
            .verify_request(&request_to(Method::GET, path, &token), None)
            .await
            .expect_err("wrong public target");
        assert_eq!(
            err.token_failure(),
            Some(TokenFailure::WrongTarget),
            "{path}"
        );
    }
}

#[tokio::test]
async fn mounted_path_keeps_an_escaped_slash_in_its_segment() {
    let fake = FakeIssuer::new().expect("issuer");
    let gate = gate_with(&fake, IssuerOptions::new())
        .await
        .with_public_path_prefix("/apps/books")
        .expect("prefix");
    let token = fake
        .assertion_bound_to(
            AUDIENCE,
            &user(),
            "GET",
            &format!("{AUDIENCE}/apps/books/library%2Fadmin"),
        )
        .expect("assertion");
    gate.verify_request(&request_to(Method::GET, "/library%2fadmin", &token), None)
        .await
        .expect("escaped slash");
}

#[tokio::test]
async fn capped_store_returns_http_503_after_its_last_slot_is_used() {
    let fake = FakeIssuer::new().expect("issuer");
    let store = Arc::new(CappedReplayStore::new(1, Arc::new(SystemTime::now)));
    let gate = gate_with(&fake, IssuerOptions::new().replay_store(store)).await;
    for first in [true, false] {
        let token = fake
            .assertion_bound_to(AUDIENCE, &user(), "GET", LIBRARY)
            .expect("assertion");
        let result = gate
            .verify_request(&request_to(Method::GET, "/library", &token), None)
            .await;
        if first {
            result.expect("first");
        } else {
            assert_eq!(
                gate.refusal(&result.expect_err("full")).status,
                http::StatusCode::SERVICE_UNAVAILABLE
            );
        }
    }
}

#[tokio::test]
async fn verifies_shared_gate_confirmation_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../spec/vectors/v1/gate_confirmation.json")).unwrap();
    let origin = vectors["origin"].as_str().unwrap();
    let fake = FakeIssuer::new().unwrap();
    let gate = fake
        .issuer(IssuerOptions::default())
        .await
        .unwrap()
        .gate(origin)
        .unwrap();
    let window = Duration::from_secs(vectors["window_seconds"].as_u64().unwrap());
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(vectors["now"].as_u64().unwrap());
    let target = format!("{origin}/");
    let origins: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../spec/vectors/v1/gate_confirmation_origins.json"
    ))
    .unwrap();
    for entry in vectors["cases"].as_array().unwrap().iter().chain(&origins) {
        let mut claims = fake.standard_claims(origin, Duration::from_secs(60));
        claims.extend(entry["claims"].as_object().unwrap().clone());
        claims.insert("sub".into(), json!("subject"));
        claims.insert("htm".into(), json!("GET"));
        claims.entry("htu").or_insert_with(|| json!(target));
        let signed = fake.sign(TYPE_ASSERTION, claims).unwrap();
        let caller = gate
            .verify_request(&request_to(Method::GET, &target, &signed), None)
            .await
            .unwrap();
        assert_eq!(
            caller.confirmed_within(window, now),
            entry["confirmed"].as_bool().unwrap(),
            "{:?}",
            entry["name"]
        );
        let expected = entry["url"]
            .as_str()
            .map(|value| value.replacen(vectors["issuer"].as_str().unwrap(), fake.url(), 1));
        assert_eq!(
            caller.confirm_url(vectors["return_to"].as_str()),
            expected,
            "{:?}",
            entry["name"]
        );
    }
}
