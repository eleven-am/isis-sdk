//! The gate as a tower layer.

use std::convert::Infallible;
use std::future::{Ready, ready};
use std::task::{Context, Poll};

use http::{HeaderValue, Request, Response, StatusCode};
use isis_sdk::testing::FakeIssuer;
use isis_sdk::tower::GateLayer;
use isis_sdk::{Caller, Credential, IssuerOptions, SubjectKind};
use tower::{Layer, Service};

const AUDIENCE: &str = "https://app.sdk.test";

#[derive(Clone)]
struct Echo;

impl Service<Request<()>> for Echo {
    type Response = Response<String>;
    type Error = Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<()>) -> Self::Future {
        let subject = request
            .extensions()
            .get::<Caller>()
            .map(|caller| caller.subject.clone())
            .unwrap_or_default();
        ready(Ok(Response::new(subject)))
    }
}

async fn layered(
    fake: &FakeIssuer,
) -> impl Service<Request<()>, Response = Response<String>, Error = Infallible> {
    let gate = fake
        .issuer(IssuerOptions::new())
        .await
        .expect("discovery")
        .gate(AUDIENCE)
        .expect("a gate");
    GateLayer::new(gate).layer(Echo)
}

#[tokio::test]
async fn an_admitted_request_reaches_the_service_with_its_caller() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let mut service = layered(&fake).await;
    let assertion = fake
        .assertion_for(
            AUDIENCE,
            &Caller::new("user-7", SubjectKind::User, Credential::Session),
        )
        .expect("an assertion");
    let request = Request::builder()
        .header("x-isis-assertion", assertion)
        .body(())
        .expect("a request");
    let response = service.call(request).await.expect("a response");
    assert_eq!(
        (response.status(), response.body().as_str()),
        (StatusCode::OK, "user-7")
    );
}

#[tokio::test]
async fn a_request_without_an_assertion_is_refused_before_the_service() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let mut service = layered(&fake).await;
    let response = service
        .call(Request::builder().body(()).expect("a request"))
        .await
        .expect("a response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn nested_axum_gate_restores_the_mount_path() {
    use axum::{Router, body::Body, routing::get};
    let fake = FakeIssuer::new().expect("issuer");
    let gate = fake
        .issuer(IssuerOptions::new())
        .await
        .expect("issuer")
        .gate(AUDIENCE)
        .expect("gate")
        .with_public_path_prefix("/apps")
        .expect("prefix");
    let nested = Router::new()
        .route("/library", get(|| async { "ok" }))
        .layer(GateLayer::new(gate));
    let mut router = Router::new().nest("/apps", nested);
    for (path, expected) in [
        ("/apps/library", StatusCode::OK),
        ("/library", StatusCode::UNAUTHORIZED),
    ] {
        let assertion = fake
            .assertion_bound_to(
                AUDIENCE,
                &Caller::new("user-7", SubjectKind::User, Credential::Session),
                "GET",
                &format!("{AUDIENCE}{path}"),
            )
            .expect("assertion");
        let request = Request::get("/apps/library")
            .header("x-isis-assertion", assertion)
            .body(Body::empty())
            .expect("request");
        let response = router.call(request).await.expect("response");
        assert_eq!(response.status(), expected);
    }
}

async fn optionally_layered(
    fake: &FakeIssuer,
) -> impl Service<Request<()>, Response = Response<String>, Error = Infallible> {
    let gate = fake
        .issuer(IssuerOptions::new())
        .await
        .expect("discovery")
        .gate(AUDIENCE)
        .expect("a gate");
    GateLayer::optional(gate).layer(Echo)
}

#[tokio::test]
async fn an_optional_layer_lets_an_anonymous_request_through_with_vary() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let mut service = optionally_layered(&fake).await;
    let response = service
        .call(Request::builder().body(()).expect("a request"))
        .await
        .expect("a response");
    assert_eq!(
        (response.status(), response.body().as_str()),
        (StatusCode::OK, "")
    );
    assert_eq!(vary_tokens(&response), ["Cookie", "Authorization"]);
}

#[tokio::test]
async fn an_optional_layer_gives_the_service_the_caller_of_a_valid_assertion() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let mut service = optionally_layered(&fake).await;
    let assertion = fake
        .assertion_for(
            AUDIENCE,
            &Caller::new("user-7", SubjectKind::User, Credential::Session),
        )
        .expect("an assertion");
    let request = Request::builder()
        .header("x-isis-assertion", assertion)
        .body(())
        .expect("a request");
    let response = service.call(request).await.expect("a response");
    assert_eq!(response.body().as_str(), "user-7");
    assert!(response.headers().contains_key("vary"));
}

#[tokio::test]
async fn an_optional_layer_refuses_what_the_required_layer_refuses() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let mut service = optionally_layered(&fake).await;
    for (name, value) in [("x-isis-assertion", "not-a-jwt"), ("x-isis-user-id", "u")] {
        let request = Request::builder()
            .header(name, value)
            .body(())
            .expect("a request");
        let response = service.call(request).await.expect("a response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{name}");
    }
}

fn vary_values(response: &Response<String>) -> Vec<String> {
    response
        .headers()
        .get_all("vary")
        .iter()
        .map(|value| value.to_str().expect("text").to_owned())
        .collect()
}

#[tokio::test]
async fn an_optional_layer_varies_a_refusal_on_the_credentials() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let mut service = optionally_layered(&fake).await;
    let request = Request::builder()
        .header("x-isis-assertion", "not-a-jwt")
        .body(())
        .expect("a request");
    let response = service.call(request).await.expect("a response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(vary_tokens(&response), ["Cookie", "Authorization"]);
}

#[derive(Clone)]
struct VaryingEcho(HeaderValue);

impl Service<Request<()>> for VaryingEcho {
    type Response = Response<String>;
    type Error = Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<()>) -> Self::Future {
        let mut response = Response::new(String::new());
        response.headers_mut().insert("vary", self.0.clone());
        ready(Ok(response))
    }
}

fn vary_tokens(response: &Response<String>) -> Vec<String> {
    vary_values(response)
        .iter()
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_owned())
        .collect()
}

async fn optional_response(vary: HeaderValue) -> Response<String> {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = fake
        .issuer(IssuerOptions::new())
        .await
        .expect("discovery")
        .gate(AUDIENCE)
        .expect("a gate");
    let mut service = GateLayer::optional(gate).layer(VaryingEcho(vary));
    service
        .call(Request::builder().body(()).expect("a request"))
        .await
        .expect("a response")
}

#[tokio::test]
async fn an_optional_layer_merges_with_the_vary_the_service_sets() {
    for (set, want) in [
        (
            "Accept-Language",
            vec!["Accept-Language", "Cookie", "Authorization"],
        ),
        (
            "accept-language, cookie",
            vec!["accept-language", "cookie", "Authorization"],
        ),
        ("Cookie, Authorization", vec!["Cookie", "Authorization"]),
        ("*", vec!["*"]),
    ] {
        let response = optional_response(HeaderValue::from_static(set)).await;
        assert_eq!(vary_tokens(&response), want, "service set {set:?}");
    }
}

#[tokio::test]
async fn an_optional_layer_keeps_a_vary_value_that_is_not_text() {
    let unreadable = HeaderValue::from_bytes(b"Accept-Language, caf\xe9").expect("a header value");
    let response = optional_response(unreadable.clone()).await;
    let values: Vec<_> = response.headers().get_all("vary").iter().collect();
    assert_eq!(
        values.first(),
        Some(&&unreadable),
        "the service's own value is kept as it was"
    );
    let names: Vec<_> = values
        .iter()
        .skip(1)
        .map(|value| value.as_bytes())
        .collect();
    assert_eq!(names, [b"Cookie".as_slice(), b"Authorization".as_slice()]);
}
