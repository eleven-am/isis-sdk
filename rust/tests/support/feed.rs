//! A scripted issuer and account deletions feed behind the SDK's HTTP client seam.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Request, Response};
use isis_sdk::{
    ClientAuth, Error, HttpClient, HttpError, Issuer, IssuerMetadata, IssuerOptions, ServiceClient,
    ServiceConfig,
};
use serde::Deserialize;
use serde_json::Value;

use super::read_json;

pub const ISSUER: &str = "https://idp.example.test";

#[derive(Deserialize)]
pub struct Vector {
    pub pages: Vec<VectorPage>,
    pub follow: Follow,
}

#[derive(Deserialize)]
pub struct VectorPage {
    pub after: u64,
    pub body: Value,
}

#[derive(Deserialize)]
pub struct Follow {
    pub from: u64,
    pub handled: Vec<u64>,
    pub cursor: u64,
}

pub struct Answer {
    pub status: u16,
    pub challenge: &'static str,
    pub content_type: &'static str,
    pub body: String,
}

pub fn ok(body: impl Into<String>) -> Answer {
    Answer {
        status: 200,
        challenge: "",
        content_type: "application/json",
        body: body.into(),
    }
}

pub struct Feed {
    pub answer: Box<dyn Fn(u64) -> Answer + Send + Sync>,
    pub token_requests: AtomicU64,
    pub feed_requests: Mutex<Vec<(String, String)>>,
    pub feed_proofs: Mutex<Vec<String>>,
    pub token_type: &'static str,
    pub token_forms: Mutex<Vec<String>>,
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

pub fn service_over(
    answer: impl Fn(u64) -> Answer + Send + Sync + 'static,
) -> (Arc<Feed>, ServiceClient) {
    service_with(
        answer,
        "Bearer",
        ServiceConfig::new("svc", ClientAuth::Secret("s3cret".to_owned())),
        IssuerOptions::new(),
    )
}

pub fn service_with(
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

pub fn vector_service() -> (Arc<Feed>, ServiceClient, Vector) {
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

pub fn oauth_code(error: &Error) -> (&str, u16) {
    match error {
        Error::OAuth(failure) => (failure.code.as_str(), failure.status),
        other => panic!("not an OAuth error: {other}"),
    }
}
