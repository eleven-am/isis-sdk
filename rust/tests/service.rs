//! The service role against a scripted issuer and resource: token renewal, DPoP binding and the
//! nonce retry on both the token endpoint and the resource, and the origin check.

mod support;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::future::{BoxFuture, join_all};
use http::{Request, Response};
use isis_sdk::{
    ClientAuth, Clock, Error, HttpClient, HttpError, Issuer, IssuerMetadata, IssuerOptions,
    ServiceConfig, SigningKey, TokenType,
};
use serde_json::{Map, Value};
use support::payload_of;

const RESOURCE: &str = "https://api.example.test";
const NONCE: &str = "server-nonce";

#[derive(Default)]
struct Seen {
    token_proofs: Vec<Map<String, Value>>,
    resource_proofs: Vec<Map<String, Value>>,
    resource_schemes: Vec<String>,
    token_forms: Vec<String>,
}

struct Server {
    token_type: &'static str,
    expires_in: u64,
    demand_nonce: bool,
    extra_token_json: &'static str,
    token_requests: AtomicU64,
    seen: Mutex<Seen>,
}

fn proof_of(request: &Request<Bytes>) -> Option<Map<String, Value>> {
    request
        .headers()
        .get("dpop")
        .and_then(|value| value.to_str().ok())
        .map(payload_of)
}

fn answer(status: u16, nonce: bool, challenge: &str, body: &str) -> Response<Bytes> {
    let mut response = Response::builder()
        .status(status)
        .header("content-type", "application/json");
    if nonce {
        response = response.header("dpop-nonce", NONCE);
    }
    if !challenge.is_empty() {
        response = response.header("www-authenticate", challenge);
    }
    response
        .body(Bytes::from(body.to_owned()))
        .expect("a response")
}

impl HttpClient for Server {
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, HttpError>> {
        let proof = proof_of(&request);
        let nonced = proof
            .as_ref()
            .is_some_and(|claims| claims.get("nonce").and_then(Value::as_str) == Some(NONCE));
        let reply = if request.uri().path() == "/token" {
            self.token_requests.fetch_add(1, Ordering::SeqCst);
            self.seen
                .lock()
                .expect("the log")
                .token_forms
                .push(String::from_utf8_lossy(request.body()).into_owned());
            if let Some(claims) = proof {
                self.seen.lock().expect("the log").token_proofs.push(claims);
            }
            if self.demand_nonce && !nonced {
                answer(400, true, "", r#"{"error":"use_dpop_nonce"}"#)
            } else {
                let body = format!(
                    r#"{{"access_token":"token-1","token_type":"{}","expires_in":{}{}}}"#,
                    self.token_type, self.expires_in, self.extra_token_json
                );
                answer(200, false, "", &body)
            }
        } else {
            let scheme = request
                .headers()
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(' ').next())
                .unwrap_or("")
                .to_owned();
            let mut seen = self.seen.lock().expect("the log");
            seen.resource_schemes.push(scheme);
            if let Some(claims) = proof {
                seen.resource_proofs.push(claims);
            }
            if self.demand_nonce && !nonced {
                answer(401, true, r#"DPoP error="use_dpop_nonce""#, "")
            } else {
                answer(200, false, "", "ok")
            }
        };
        Box::pin(std::future::ready(Ok(reply)))
    }
}

fn server(token_type: &'static str, expires_in: u64, demand_nonce: bool) -> Arc<Server> {
    Arc::new(Server {
        token_type,
        expires_in,
        demand_nonce,
        extra_token_json: "",
        token_requests: AtomicU64::new(0),
        seen: Mutex::default(),
    })
}

fn clock(seconds: Arc<AtomicU64>) -> Clock {
    Arc::new(move || UNIX_EPOCH + Duration::from_secs(seconds.load(Ordering::SeqCst)))
}

fn issuer_over(server: &Arc<Server>, seconds: &Arc<AtomicU64>) -> Issuer {
    Issuer::new(
        IssuerMetadata {
            issuer: "https://idp.example.test".to_owned(),
            jwks_uri: "https://idp.example.test/jwks".to_owned(),
            token_endpoint: "https://idp.example.test/token".to_owned(),
            ..IssuerMetadata::default()
        },
        IssuerOptions::new()
            .http_client(server.clone())
            .clock(clock(seconds.clone())),
    )
    .expect("an issuer")
}

fn secret() -> ClientAuth {
    ClientAuth::Secret("s3cret".to_owned())
}

fn get(url: &str) -> Request<Bytes> {
    Request::get(url).body(Bytes::new()).expect("a request")
}

#[tokio::test]
async fn a_token_is_reused_until_a_minute_before_it_expires() {
    let (server, seconds) = (
        server("Bearer", 120, false),
        Arc::new(AtomicU64::new(1_000)),
    );
    let source = issuer_over(&server, &seconds)
        .service(ServiceConfig::new("svc", secret()))
        .expect("a service")
        .token_source(RESOURCE, &[]);
    let tokens = join_all((0..5).map(|_| source.token())).await;
    assert!(tokens.iter().all(Result::is_ok));
    assert_eq!(server.token_requests.load(Ordering::SeqCst), 1);
    seconds.store(1_059, Ordering::SeqCst);
    source.token().await.expect("a token");
    assert_eq!(server.token_requests.load(Ordering::SeqCst), 1);
    seconds.store(1_061, Ordering::SeqCst);
    source.token().await.expect("a token");
    assert_eq!(server.token_requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_token_without_a_lifetime_is_fetched_every_time() {
    let (server, seconds) = (server("Bearer", 0, false), Arc::new(AtomicU64::new(1_000)));
    let source = issuer_over(&server, &seconds)
        .service(ServiceConfig::new("svc", secret()))
        .expect("a service")
        .token_source(RESOURCE, &[]);
    source.token().await.expect("a token");
    source.token().await.expect("a token");
    assert_eq!(server.token_requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn the_token_endpoint_nonce_is_supplied_on_the_retry() {
    let (server, seconds) = (server("DPoP", 300, true), Arc::new(AtomicU64::new(1_000)));
    let key = SigningKey::generate_es256().expect("a key");
    let tokens = issuer_over(&server, &seconds)
        .service(ServiceConfig::new("svc", secret()).dpop_key(key))
        .expect("a service")
        .token_source(RESOURCE, &[])
        .token()
        .await
        .expect("a token");
    assert_eq!(tokens.token_type, TokenType::DPoP);
    assert_eq!(server.token_requests.load(Ordering::SeqCst), 2);
    let seen = server.seen.lock().expect("the log");
    assert!(seen.token_proofs[0].get("nonce").is_none());
    assert_eq!(seen.token_proofs[1]["nonce"], NONCE);
    assert_eq!(seen.token_proofs[1]["htm"], "POST");
    assert_eq!(
        seen.token_proofs[1]["htu"],
        "https://idp.example.test/token"
    );
    assert!(seen.token_proofs[1].get("ath").is_none());
}

#[tokio::test]
async fn a_resource_call_carries_a_bound_proof_and_retries_once_with_the_nonce() {
    let (server, seconds) = (server("DPoP", 300, true), Arc::new(AtomicU64::new(1_000)));
    let key = SigningKey::generate_es256().expect("a key");
    let client = issuer_over(&server, &seconds)
        .service(ServiceConfig::new("svc", secret()).dpop_key(key))
        .expect("a service")
        .client(RESOURCE, &[]);
    let response = client
        .send(get("https://api.example.test/things?page=2"))
        .await
        .expect("a response");
    assert_eq!(response.status(), 200);
    let seen = server.seen.lock().expect("the log");
    assert_eq!(seen.resource_schemes, ["DPoP", "DPoP"]);
    assert!(seen.resource_proofs[0].get("nonce").is_none());
    let bound = &seen.resource_proofs[1];
    assert_eq!(bound["nonce"], NONCE);
    assert_eq!(bound["htm"], "GET");
    assert_eq!(bound["htu"], "https://api.example.test/things");
    assert!(bound.get("ath").is_some());
}

#[tokio::test]
async fn a_bearer_call_has_no_proof() {
    let (server, seconds) = (
        server("Bearer", 300, false),
        Arc::new(AtomicU64::new(1_000)),
    );
    let client = issuer_over(&server, &seconds)
        .service(ServiceConfig::new("svc", secret()))
        .expect("a service")
        .client(RESOURCE, &[]);
    client
        .send(get("https://api.example.test/things"))
        .await
        .expect("a response");
    let seen = server.seen.lock().expect("the log");
    assert_eq!(seen.resource_schemes, ["Bearer"]);
    assert!(seen.resource_proofs.is_empty());
}

#[tokio::test]
async fn a_request_outside_the_resource_is_refused_before_a_token_is_fetched() {
    let (server, seconds) = (
        server("Bearer", 300, false),
        Arc::new(AtomicU64::new(1_000)),
    );
    let client = issuer_over(&server, &seconds)
        .service(ServiceConfig::new("svc", secret()))
        .expect("a service")
        .client(RESOURCE, &[]);
    for target in [
        "https://other.example.test/things",
        "http://api.example.test/things",
        "https://api.example.test:8443/things",
    ] {
        let error = client.send(get(target)).await.expect_err(target);
        assert!(
            matches!(error, Error::TargetOutsideResource),
            "{target}: {error}"
        );
    }
    assert_eq!(server.token_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_bound_token_without_a_dpop_key_is_refused() {
    let (server, seconds) = (server("DPoP", 300, false), Arc::new(AtomicU64::new(1_000)));
    let client = issuer_over(&server, &seconds)
        .service(ServiceConfig::new("svc", secret()))
        .expect("a service")
        .client(RESOURCE, &[]);
    let error = client
        .send(get("https://api.example.test/things"))
        .await
        .expect_err("a refusal");
    assert!(matches!(error, Error::Configuration(_)), "{error}");
    assert!(
        server
            .seen
            .lock()
            .expect("the log")
            .resource_schemes
            .is_empty()
    );
}

#[tokio::test]
async fn stream_ticket_has_a_separate_response_type_and_form() {
    let endpoint = server(
        "https://isis.maix.ovh/token-types/isis-stream-read",
        900,
        false,
    );
    let seconds = Arc::new(AtomicU64::new(1_000));
    let service = issuer_over(&endpoint, &seconds)
        .service(ServiceConfig::new("svc", secret()))
        .expect("a service");
    let recipient = "c3b4ced8-ecdc-4dec-8929-b04a951214dc";
    let ticket = service
        .stream_ticket(RESOURCE, "readable/feed", recipient)
        .await
        .expect("a ticket");
    assert_eq!(ticket.value, "token-1");
    assert_eq!(ticket.expires_at, UNIX_EPOCH + Duration::from_secs(1_900));
    {
        let seen = endpoint.seen.lock().expect("the log");
        let body = form_urlencoded::parse(seen.token_forms[0].as_bytes())
            .into_owned()
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(body["grant_type"], "client_credentials");
        assert_eq!(body["resource"], RESOURCE);
        assert_eq!(
            serde_json::from_str::<Value>(&body["authorization_details"]).expect("details"),
            serde_json::json!([{"type":"isis_stream_read","stream_id":"readable/feed","recipient":recipient}]),
        );
    }
    assert!(matches!(
        service.token_source(RESOURCE, &[]).token().await,
        Err(Error::OAuth(_))
    ));
}

#[test]
fn stream_identifier_grammar_matches_the_shared_spec() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../spec/vectors/v1/streams_ids.json"))
            .expect("vectors");
    type ValidationCase = (&'static str, fn(&str) -> bool);
    let tests: [ValidationCase; 2] = [
        ("namespace", isis_sdk::valid_stream_namespace),
        ("stream_id", isis_sdk::valid_stream_id),
    ];
    for (group, validate) in tests {
        for (cases, accepted) in [("valid", true), ("invalid", false)] {
            for value in vectors[group][cases].as_array().expect("cases") {
                let value = value.as_str().expect("string");
                assert_eq!(validate(value), accepted, "{group}: {value:?}");
            }
        }
    }
}

#[tokio::test]
async fn stream_ticket_refuses_bearer_bad_lifetimes_and_refresh_fields() {
    const TYPE: &str = "https://isis.maix.ovh/token-types/isis-stream-read";
    for (token_type, expires_in, extra) in [
        ("Bearer", 900, ""),
        (TYPE, 0, ""),
        (TYPE, 3601, ""),
        (TYPE, 900, r#","refresh_token":"""#),
        (TYPE, 900, r#","refresh_token":null"#),
    ] {
        let mut endpoint = server(token_type, expires_in, false);
        Arc::get_mut(&mut endpoint)
            .expect("one reference")
            .extra_token_json = extra;
        let seconds = Arc::new(AtomicU64::new(1_000));
        let client = issuer_over(&endpoint, &seconds)
            .service(ServiceConfig::new("svc", secret()))
            .expect("a service");
        let result = client
            .stream_ticket(
                RESOURCE,
                "readable/feed",
                "c3b4ced8-ecdc-4dec-8929-b04a951214dc",
            )
            .await;
        assert!(
            matches!(result, Err(Error::OAuth(error)) if error.code == "invalid_response"),
            "{token_type}, {expires_in}, {extra}: want invalid_response"
        );
    }
}
