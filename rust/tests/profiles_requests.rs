//! Runs the profile vectors about requests the resource role makes or answers: scope
//! challenges and the client authentication of introspection.

mod support;

use std::convert::Infallible;
use std::future::{Ready, ready};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use http::{Request, Response};
use isis_sdk::tower::ResourceLayer;
use isis_sdk::{
    AssertionAudience, ClientAuth, Introspection, Issuer, IssuerMetadata, IssuerOptions, Profile,
    Requirement, ResourceConfig, ServiceConfig, SigningKey, StandardProfile,
};
use serde::Deserialize;
use serde_json::json;
use support::{ScriptedClient, Sent, capture, form_of, read_vectors};
use tower::{Layer, Service};

const RESOURCE: &str = "https://api.example.test";
const ISSUER: &str = "https://idp.example.test";

#[derive(Clone)]
struct Admitted;

impl Service<Request<()>> for Admitted {
    type Response = Response<String>;
    type Error = Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request<()>) -> Self::Future {
        ready(Ok(Response::new(String::new())))
    }
}

fn standard(settings: StandardProfile) -> Profile {
    Profile::standard(settings).expect("a standard profile")
}

fn issuer_of(profile: Profile, metadata: IssuerMetadata, client: Arc<ScriptedClient>) -> Issuer {
    Issuer::new(
        metadata,
        IssuerOptions::new().http_client(client).profile(profile),
    )
    .expect("an issuer")
}

fn metadata() -> IssuerMetadata {
    IssuerMetadata {
        issuer: ISSUER.to_owned(),
        jwks_uri: format!("{ISSUER}/jwks"),
        token_endpoint: format!("{ISSUER}/token"),
        introspection_endpoint: format!("{ISSUER}/introspect"),
        ..IssuerMetadata::default()
    }
}

fn opaque_request() -> Request<()> {
    Request::get(RESOURCE)
        .header("authorization", "Bearer opaque")
        .body(())
        .expect("a request")
}

#[derive(Deserialize)]
struct Outcome {
    status: u16,
    scope: String,
}

#[derive(Deserialize)]
struct ChallengeCase {
    name: String,
    requirements: Vec<Vec<String>>,
    granted: Vec<String>,
    expected: Outcome,
}

fn challenged_scope(line: &str) -> String {
    line.split_once("scope=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(scope, _)| scope.to_owned())
        .unwrap_or_default()
}

#[tokio::test]
async fn the_first_unmet_requirement_is_named_in_the_challenge() {
    for case in read_vectors::<ChallengeCase>(&["profiles", "v1", "challenges.json"]) {
        let granted = case.granted.join(" ");
        let client = ScriptedClient::new(move |_| {
            (
                200,
                json!({"active": true, "sub": "user-1", "aud": RESOURCE, "scope": granted}),
            )
        });
        let resource = issuer_of(standard(StandardProfile::default()), metadata(), client)
            .resource(ResourceConfig::new(RESOURCE).introspection(Introspection {
                client_id: "svc".to_owned(),
                auth: ClientAuth::Secret("s3cret".to_owned()),
            }))
            .expect("a resource");
        let requirements = case.requirements.iter().map(Requirement::scopes).collect();
        let mut service = ResourceLayer::new(resource, requirements).layer(Admitted);
        let response = service.call(opaque_request()).await.expect("a response");
        let line = response
            .headers()
            .get("www-authenticate")
            .map(|value| value.to_str().expect("text").to_owned())
            .unwrap_or_default();
        assert_eq!(
            response.status().as_u16(),
            case.expected.status,
            "{}",
            case.name
        );
        assert_eq!(
            challenged_scope(&line),
            case.expected.scope,
            "{}",
            case.name
        );
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticationCase {
    name: String,
    claim_set: String,
    #[serde(default)]
    token_endpoint_auth_methods: Vec<String>,
    #[serde(default)]
    introspection_endpoint_auth_methods: Vec<String>,
    endpoint: String,
    expected: String,
    #[serde(default)]
    client_assertion_audience: String,
    #[serde(default)]
    expected_audience: String,
}

fn assertion_audience_of(assertion: &str) -> String {
    let payload = support::payload_of(assertion);
    support::text(&payload, "aud")
}

fn profile_of(case: &AuthenticationCase) -> Profile {
    if case.claim_set == "isis" {
        return Profile::isis();
    }
    standard(StandardProfile {
        client_assertion_audience: if case.client_assertion_audience == "endpoint" {
            AssertionAudience::Endpoint
        } else {
            AssertionAudience::Issuer
        },
        ..StandardProfile::default()
    })
}

fn credential_of(case: &AuthenticationCase) -> ClientAuth {
    if case.expected == "private_key_jwt" {
        return ClientAuth::PrivateKey(SigningKey::generate_es256().expect("a key"));
    }
    ClientAuth::Secret("s3cret".to_owned())
}

#[tokio::test]
async fn the_endpoints_authenticate_as_the_vectors_say() {
    for case in read_vectors::<AuthenticationCase>(&["profiles", "v1", "client-auth.json"]) {
        let sent: Arc<Mutex<Sent>> = Arc::default();
        let log = sent.clone();
        let client = ScriptedClient::new(move |request| {
            capture(&log, request);
            (
                200,
                json!({"active": false, "access_token": "a", "token_type": "Bearer"}),
            )
        });
        let mut advertised = metadata();
        advertised.token_endpoint_auth_methods = case.token_endpoint_auth_methods.clone();
        advertised.introspection_endpoint_auth_methods =
            case.introspection_endpoint_auth_methods.clone();
        let issuer = issuer_of(profile_of(&case), advertised, client);
        if case.endpoint == "token" {
            issuer
                .service(ServiceConfig::new("svc", credential_of(&case)))
                .expect("a service")
                .token_source(RESOURCE, &[])
                .token()
                .await
                .expect(&case.name);
        } else {
            let resource = issuer
                .resource(ResourceConfig::new(RESOURCE).introspection(Introspection {
                    client_id: "svc".to_owned(),
                    auth: credential_of(&case),
                }))
                .expect("a resource");
            let (parts, ()) = opaque_request().into_parts();
            let error = resource.verify(&parts).await.expect_err(&case.name);
            assert!(error.is_invalid_token(), "{}: {error}", case.name);
        }
        let sent = sent.lock().expect("the sent log");
        let (headers, body) = &sent[0];
        let form = form_of(body);
        assert_eq!(form["client_id"], "svc", "{}", case.name);
        if case.expected == "private_key_jwt" {
            assert!(!headers.contains_key("authorization") && !form.contains_key("client_secret"));
            assert_eq!(
                assertion_audience_of(&form["client_assertion"]),
                case.expected_audience,
                "{}",
                case.name
            );
            continue;
        }
        let method = if headers.contains_key("authorization") {
            "client_secret_basic"
        } else {
            "client_secret_post"
        };
        assert_eq!(method, case.expected, "{}", case.name);
    }
}
