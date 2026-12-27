//! The account deletions feed against a scripted issuer: the shared vector, the contract checks
//! and the cursor a failing handler leaves with the caller.

mod support;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Request, Response};
use isis_sdk::{
    ClientAuth, Error, HandleDeletionsError, HttpClient, HttpError, Issuer, IssuerMetadata,
    IssuerOptions, ServiceClient, ServiceConfig, SigningKey,
};
use serde::Deserialize;
use serde_json::Value;
use support::{payload_of, read_json};

const ISSUER: &str = "https://idp.example.test";

#[derive(Deserialize)]
struct Vector {
    pages: Vec<VectorPage>,
    follow: Follow,
}

#[derive(Deserialize)]
struct VectorPage {
    after: u64,
    body: Value,
}

#[derive(Deserialize)]
struct Follow {
    from: u64,
    handled: Vec<u64>,
    cursor: u64,
}

struct Answer {
    status: u16,
    challenge: &'static str,
    content_type: &'static str,
    body: String,
}

fn ok(body: impl Into<String>) -> Answer {
    Answer {
        status: 200,
        challenge: "",
        content_type: "application/json",
        body: body.into(),
    }
}

struct Feed {
    answer: Box<dyn Fn(u64) -> Answer + Send + Sync>,
    token_requests: AtomicU64,
    feed_requests: Mutex<Vec<(String, String)>>,
    feed_proofs: Mutex<Vec<String>>,
    token_type: &'static str,
    token_forms: Mutex<Vec<String>>,
}

impl HttpClient for Feed {
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, HttpError>> {
        let reply = if request.uri().path() == "/token" {
            self.token_requests.fetch_add(1, Ordering::SeqCst);
            self.token_forms
                .lock()
                .expect("the log")
                .push(String::from_utf8_lossy(request.body()).into_owned());
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(Bytes::from(format!(
                    r#"{{"access_token":"feed-token","token_type":"{}","expires_in":3600}}"#,
                    self.token_type
                )))
        } else {
            let query = request.uri().query().unwrap_or("").to_owned();
            let credential = request
                .headers()
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_owned();
            if let Some(proof) = request.headers().get("dpop") {
                self.feed_proofs
                    .lock()
                    .expect("the log")
                    .push(proof.to_str().expect("a proof").to_owned());
            }
            self.feed_requests
                .lock()
                .expect("the log")
                .push((query.clone(), credential));
            let after = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("after="))
                .and_then(|value| value.parse().ok())
                .expect("an after parameter");
            let answer = (self.answer)(after);
            let mut response = Response::builder()
                .status(answer.status)
                .header("content-type", answer.content_type);
            if !answer.challenge.is_empty() {
                response = response.header("www-authenticate", answer.challenge);
            }
            response.body(Bytes::from(answer.body))
        };
        Box::pin(std::future::ready(Ok(reply.expect("a response"))))
    }
}

fn service_over(
    answer: impl Fn(u64) -> Answer + Send + Sync + 'static,
) -> (Arc<Feed>, ServiceClient) {
    service_with(
        answer,
        "Bearer",
        ServiceConfig::new("svc", ClientAuth::Secret("s3cret".to_owned())),
        IssuerOptions::new(),
    )
}

fn service_with(
    answer: impl Fn(u64) -> Answer + Send + Sync + 'static,
    token_type: &'static str,
    config: ServiceConfig,
    options: IssuerOptions,
) -> (Arc<Feed>, ServiceClient) {
    let feed = Arc::new(Feed {
        answer: Box::new(answer),
        token_requests: AtomicU64::new(0),
        feed_requests: Mutex::default(),
        feed_proofs: Mutex::default(),
        token_type,
        token_forms: Mutex::default(),
    });
    let issuer = Issuer::new(
        IssuerMetadata {
            issuer: ISSUER.to_owned(),
            jwks_uri: format!("{ISSUER}/jwks"),
            token_endpoint: format!("{ISSUER}/token"),
            ..IssuerMetadata::default()
        },
        options.http_client(feed.clone()),
    )
    .expect("an issuer");
    let service = issuer.service(config).expect("a service");
    (feed, service)
}

fn vector_service() -> (Arc<Feed>, ServiceClient, Vector) {
    let vector: Vector = read_json(&["vectors", "v1", "account_deletions.json"]);
    let pages: Vec<(u64, String)> = vector
        .pages
        .iter()
        .map(|page| (page.after, page.body.to_string()))
        .collect();
    let (feed, service) = service_over(move |after| {
        let body = pages
            .iter()
            .find(|(page_after, _)| *page_after == after)
            .map(|(_, body)| body.clone())
            .unwrap_or_else(|| panic!("the vector has no page after {after}"));
        ok(body)
    });
    (feed, service, vector)
}

fn oauth_code(error: &Error) -> (&str, u16) {
    match error {
        Error::OAuth(failure) => (failure.code.as_str(), failure.status),
        other => panic!("not an OAuth error: {other}"),
    }
}

#[tokio::test]
async fn following_the_vector_handles_every_deletion_in_order() {
    let (_, service, vector) = vector_service();
    let handled = Mutex::new(Vec::new());
    let cursor = service
        .handle_deleted_accounts(vector.follow.from, |deletion| {
            handled.lock().expect("the log").push(deletion.seq);
            std::future::ready(Ok::<(), String>(()))
        })
        .await
        .expect("the feed to be followed");
    assert_eq!(*handled.lock().expect("the log"), vector.follow.handled);
    assert_eq!(cursor, vector.follow.cursor);
}

#[tokio::test]
async fn a_page_decodes_its_records_and_reuses_one_token() {
    let (feed, service, _) = vector_service();
    let page = service.deleted_accounts(2).await.expect("a page");
    service.deleted_accounts(3).await.expect("a page");
    assert_eq!(page.next, 3);
    let deletion = &page.deletions[0];
    assert_eq!(deletion.seq, 3);
    assert_eq!(deletion.subject, "0b6f5e7a-1c2d-4e3f-8a9b-0c1d2e3f4a53");
    let nanoseconds = deletion
        .deleted_at
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .subsec_nanos();
    assert_eq!(nanoseconds, 123_456_000);
    let requests = feed.feed_requests.lock().expect("the log");
    assert_eq!(
        requests[0],
        (
            "after=2&limit=100".to_owned(),
            "Bearer feed-token".to_owned()
        )
    );
    assert_eq!(feed.token_requests.load(Ordering::SeqCst), 1);
    let form = feed.token_forms.lock().expect("the log")[0].clone();
    assert!(
        form.contains("resource=https%3A%2F%2Fidp.example.test%2Fmcp"),
        "{form}"
    );
    assert!(form.contains("scope=isis.account_deletions"), "{form}");
}

#[tokio::test]
async fn every_break_of_the_contract_is_an_invalid_response() {
    const SUBJECT: &str = "0b6f5e7a-1c2d-4e3f-8a9b-0c1d2e3f4a51";
    let record = |seq: &str, subject: &str, at: &str| {
        format!(r#"{{"seq":{seq},"subject":"{subject}","deleted_at":"{at}"}}"#)
    };
    let good = record("1", SUBJECT, "2026-12-01T10:00:00Z");
    let cases = [
        ("not json", "nope".to_owned()),
        ("deletions missing", r#"{"next":0}"#.to_owned()),
        (
            "deletions null",
            r#"{"deletions":null,"next":0}"#.to_owned(),
        ),
        ("next missing", r#"{"deletions":[]}"#.to_owned()),
        (
            "seq missing",
            format!(
                r#"{{"deletions":[{{"subject":"{SUBJECT}","deleted_at":"2026-12-01T10:00:00Z"}}],"next":1}}"#
            ),
        ),
        (
            "subject missing",
            r#"{"deletions":[{"seq":1,"deleted_at":"2026-12-01T10:00:00Z"}],"next":1}"#.to_owned(),
        ),
        (
            "deleted_at missing",
            format!(r#"{{"deletions":[{{"seq":1,"subject":"{SUBJECT}"}}],"next":1}}"#),
        ),
        (
            "seq not past after",
            format!(
                r#"{{"deletions":[{}],"next":0}}"#,
                record("0", SUBJECT, "2026-12-01T10:00:00Z")
            ),
        ),
        (
            "seq repeated",
            format!(r#"{{"deletions":[{good},{good}],"next":1}}"#),
        ),
        (
            "seq decreasing",
            format!(
                r#"{{"deletions":[{},{good}],"next":1}}"#,
                record("2", SUBJECT, "2026-12-01T10:00:00Z")
            ),
        ),
        (
            "seq fractional",
            format!(
                r#"{{"deletions":[{}],"next":1}}"#,
                record("1.5", SUBJECT, "2026-12-01T10:00:00Z")
            ),
        ),
        (
            "next not the last seq",
            format!(r#"{{"deletions":[{good}],"next":5}}"#),
        ),
        (
            "next moved on an empty page",
            r#"{"deletions":[],"next":4}"#.to_owned(),
        ),
        (
            "time not RFC 3339",
            format!(
                r#"{{"deletions":[{}],"next":1}}"#,
                record("1", SUBJECT, "2026-12-01 10:00:00")
            ),
        ),
        (
            "subject empty",
            format!(
                r#"{{"deletions":[{}],"next":1}}"#,
                record("1", "", "2026-12-01T10:00:00Z")
            ),
        ),
        (
            "seq above i64::MAX",
            format!(
                r#"{{"deletions":[{}],"next":9223372036854775808}}"#,
                record("9223372036854775808", SUBJECT, "2026-12-01T10:00:00Z")
            ),
        ),
        (
            "next above i64::MAX on an empty page",
            r#"{"deletions":[],"next":9223372036854775808}"#.to_owned(),
        ),
        (
            "seq written as a float",
            format!(
                r#"{{"deletions":[{}],"next":1}}"#,
                record("1.0", SUBJECT, "2026-12-01T10:00:00Z")
            ),
        ),
    ];
    for (name, body) in cases {
        let (_, service) = service_over(move |_| ok(body.clone()));
        let error = service.deleted_accounts(0).await.expect_err(name);
        assert_eq!(
            oauth_code(&error),
            ("invalid_response", 200),
            "{name}: {error}"
        );
    }
}

#[tokio::test]
async fn a_refusal_carries_the_challenge_code_and_status() {
    let cases = [
        (
            403,
            r#"Bearer error="insufficient_scope", scope="isis.account_deletions""#,
            "",
            "insufficient_scope",
        ),
        (401, r#"Bearer error="invalid_token""#, "", "invalid_token"),
        (400, "", r#"{"error":"invalid_request"}"#, "invalid_request"),
        (400, "", r#"{"error":""}"#, "invalid_response"),
        (401, "", "", "invalid_response"),
        (500, "", "upstream down", "invalid_response"),
    ];
    for (status, challenge, body, code) in cases {
        let (_, service) = service_over(move |_| Answer {
            status,
            challenge,
            content_type: "text/plain",
            body: body.to_owned(),
        });
        let error = service.deleted_accounts(0).await.expect_err(code);
        assert_eq!(oauth_code(&error), (code, status), "{error}");
    }
}

#[tokio::test]
async fn a_failing_handler_returns_its_error_and_no_cursor() {
    let (_, service, _) = vector_service();
    let handled = Mutex::new(Vec::new());
    let outcome = service
        .handle_deleted_accounts(0, |deletion| {
            handled.lock().expect("the log").push(deletion.seq);
            std::future::ready(if deletion.seq == 2 {
                Err("store unavailable".to_owned())
            } else {
                Ok(())
            })
        })
        .await;
    assert!(
        matches!(outcome, Err(HandleDeletionsError::Handler(ref reason)) if reason == "store unavailable")
    );
    assert_eq!(*handled.lock().expect("the log"), [1, 2]);
}

#[tokio::test]
async fn a_failing_page_returns_the_feed_error() {
    let vector: Vector = read_json(&["vectors", "v1", "account_deletions.json"]);
    let first = vector.pages[0].body.to_string();
    let (_, service) = service_over(move |after| {
        if after == 0 {
            ok(first.clone())
        } else {
            Answer {
                status: 500,
                challenge: "",
                content_type: "text/plain",
                body: String::new(),
            }
        }
    });
    let outcome = service
        .handle_deleted_accounts(0, |_| std::future::ready(Ok::<(), String>(())))
        .await;
    assert!(matches!(outcome, Err(HandleDeletionsError::Feed(_))));
}

#[tokio::test]
async fn a_time_with_a_numeric_offset_is_read() {
    let (_, service) = service_over(|_| {
        ok(
            r#"{"deletions":[{"seq":1,"subject":"person-1","deleted_at":"2026-12-01T12:00:00+02:00"}],"next":1}"#,
        )
    });
    let page = service.deleted_accounts(0).await.expect("a page");
    let seconds = page.deletions[0]
        .deleted_at
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    assert_eq!(
        (page.deletions[0].subject.as_str(), seconds),
        ("person-1", 1_796_119_200)
    );
}

#[tokio::test]
async fn a_200_that_is_not_json_is_an_invalid_response() {
    let (_, service) = service_over(|_| Answer {
        content_type: "text/html",
        ..ok(r#"{"deletions":[],"next":0}"#)
    });
    let error = service.deleted_accounts(0).await.expect_err("not JSON");
    assert_eq!(oauth_code(&error), ("invalid_response", 200));
}

#[tokio::test]
async fn a_body_over_the_limit_is_refused_not_decoded() {
    let padding = "x".repeat(1 << 20);
    let (_, service) = service_over(move |_| {
        ok(format!(
            r#"{{"deletions":[],"next":0,"padding":"{padding}"}}"#
        ))
    });
    let error = service.deleted_accounts(0).await.expect_err("too large");
    assert!(matches!(error, Error::Http(_)), "{error}");
}

#[tokio::test]
async fn a_cursor_above_i64_max_is_refused_before_it_is_sent() {
    let (feed, service, _) = vector_service();
    let error = service
        .deleted_accounts(i64::MAX as u64 + 1)
        .await
        .expect_err("a cursor above i64::MAX");
    assert!(matches!(error, Error::Configuration(_)), "{error}");
    assert!(feed.feed_requests.lock().expect("the log").is_empty());
}

#[tokio::test]
async fn a_bound_token_sends_a_dpop_proof_for_the_feed_request() {
    let vector: Vector = read_json(&["vectors", "v1", "account_deletions.json"]);
    let first = vector.pages[0].body.to_string();
    let (feed, service) = service_with(
        move |_| ok(first.clone()),
        "DPoP",
        ServiceConfig::new("svc", ClientAuth::Secret("s3cret".to_owned()))
            .dpop_key(SigningKey::generate_es256().expect("a key")),
        IssuerOptions::new(),
    );
    service.deleted_accounts(0).await.expect("a page");
    let credential = feed.feed_requests.lock().expect("the log")[0].1.clone();
    assert_eq!(credential, "DPoP feed-token");
    let proofs = feed.feed_proofs.lock().expect("the log");
    let proof = payload_of(&proofs[0]);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"feed-token");
    assert_eq!(proof["htm"], "GET");
    assert_eq!(proof["htu"], format!("{ISSUER}/api/account-deletions"));
    assert_eq!(proof["ath"], URL_SAFE_NO_PAD.encode(digest.as_ref()));
}

#[tokio::test]
async fn the_token_is_renewed_after_it_expires() {
    let now = Arc::new(Mutex::new(std::time::SystemTime::now()));
    let clock = now.clone();
    let vector: Vector = read_json(&["vectors", "v1", "account_deletions.json"]);
    let first = vector.pages[0].body.to_string();
    let (feed, service) = service_with(
        move |_| ok(first.clone()),
        "Bearer",
        ServiceConfig::new("svc", ClientAuth::Secret("s3cret".to_owned())),
        IssuerOptions::new().clock(Arc::new(move || *clock.lock().expect("the clock"))),
    );
    service.deleted_accounts(0).await.expect("a page");
    service.deleted_accounts(0).await.expect("a page");
    assert_eq!(feed.token_requests.load(Ordering::SeqCst), 1);
    *now.lock().expect("the clock") += std::time::Duration::from_secs(2 * 3600);
    service.deleted_accounts(0).await.expect("a page");
    assert_eq!(feed.token_requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn times_are_read_by_the_rfc_3339_parser() {
    let seconds = |text: &str| {
        let body = format!(
            r#"{{"deletions":[{{"seq":1,"subject":"person-1","deleted_at":"{text}"}}],"next":1}}"#
        );
        let (_, service) = service_over(move |_| ok(body.clone()));
        async move { service.deleted_accounts(0).await }
    };
    let before_1970 = seconds("1969-12-31T23:59:58.25Z")
        .await
        .expect("a page")
        .deletions[0]
        .deleted_at;
    let gap = std::time::UNIX_EPOCH
        .duration_since(before_1970)
        .expect("before 1970");
    assert_eq!(gap, std::time::Duration::new(1, 750_000_000));
    for text in ["2026-12-01T10:00:00", "2026-02-30T10:00:00Z"] {
        let error = seconds(text).await.expect_err(text);
        assert_eq!(oauth_code(&error), ("invalid_response", 200), "{text}");
    }
}
