//! The account deletions feed against a scripted issuer: the shared vector, the contract checks
//! and the cursor a failing handler leaves with the caller.

mod support;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Request, Response};
use isis_sdk::{
    ClientAuth, Error, HandleDeletionsError, HttpClient, HttpError, Issuer, IssuerMetadata,
    IssuerOptions, ServiceClient, ServiceConfig,
};
use serde::Deserialize;
use serde_json::Value;
use support::read_json;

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
    body: String,
}

fn ok(body: impl Into<String>) -> Answer {
    Answer {
        status: 200,
        challenge: "",
        body: body.into(),
    }
}

struct Feed {
    answer: Box<dyn Fn(u64) -> Answer + Send + Sync>,
    token_requests: AtomicU64,
    feed_requests: Mutex<Vec<(String, String)>>,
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
                .body(Bytes::from(
                    r#"{"access_token":"feed-token","token_type":"Bearer","expires_in":3600}"#,
                ))
        } else {
            let query = request.uri().query().unwrap_or("").to_owned();
            let credential = request
                .headers()
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_owned();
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
            let mut response = Response::builder().status(answer.status);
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
    let feed = Arc::new(Feed {
        answer: Box::new(answer),
        token_requests: AtomicU64::new(0),
        feed_requests: Mutex::default(),
        token_forms: Mutex::default(),
    });
    let issuer = Issuer::new(
        IssuerMetadata {
            issuer: ISSUER.to_owned(),
            jwks_uri: format!("{ISSUER}/jwks"),
            token_endpoint: format!("{ISSUER}/token"),
            ..IssuerMetadata::default()
        },
        IssuerOptions::new().http_client(feed.clone()),
    )
    .expect("an issuer");
    let service = issuer
        .service(ServiceConfig::new(
            "svc",
            ClientAuth::Secret("s3cret".to_owned()),
        ))
        .expect("a service");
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
            "subject not a UUID",
            format!(
                r#"{{"deletions":[{}],"next":1}}"#,
                record("1", "person-1", "2026-12-01T10:00:00Z")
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
    ];
    for (status, challenge, body, code) in cases {
        let (_, service) = service_over(move |_| Answer {
            status,
            challenge,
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
                body: String::new(),
            }
        }
    });
    let outcome = service
        .handle_deleted_accounts(0, |_| std::future::ready(Ok::<(), String>(())))
        .await;
    assert!(matches!(outcome, Err(HandleDeletionsError::Feed(_))));
}
