//! Runs the profile vectors of `spec/profiles/v1` about the service role: token responses and the
//! form of token requests.

mod support;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use isis_sdk::{
    ClientAuth, Error, Issuer, IssuerMetadata, IssuerOptions, Profile, ServiceConfig,
    StandardProfile, TokenType,
};
use serde::Deserialize;
use serde_json::{Value, json};
use support::{ScriptedClient, form_of, read_vectors};

const RESOURCE: &str = "https://api.example.test";

fn issuer_over(profile: Profile, client: Arc<ScriptedClient>) -> Issuer {
    Issuer::new(
        IssuerMetadata {
            issuer: "https://idp.example.test".to_owned(),
            jwks_uri: "https://idp.example.test/jwks".to_owned(),
            token_endpoint: "https://idp.example.test/token".to_owned(),
            ..IssuerMetadata::default()
        },
        IssuerOptions::new().http_client(client).profile(profile),
    )
    .expect("an issuer")
}

fn profile_of(claim_set: &str) -> Profile {
    if claim_set == "isis" {
        Profile::isis()
    } else {
        Profile::standard(StandardProfile::default()).expect("a standard profile")
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResponseCase {
    name: String,
    token_type: Option<String>,
    expected: String,
    #[serde(default)]
    normalised: String,
}

#[tokio::test]
async fn unusable_token_types_are_refused_as_the_vectors_say() {
    for case in read_vectors::<ResponseCase>(&["profiles", "v1", "token-response.json"]) {
        let declared = case.token_type.clone();
        let client = ScriptedClient::new(move |_| {
            let mut body = json!({"access_token": "a"});
            if let Some(declared) = &declared {
                body["token_type"] = json!(declared);
            }
            (200, body)
        });
        let service = issuer_over(Profile::isis(), client)
            .service(ServiceConfig::new(
                "svc",
                ClientAuth::Secret("s3cret".to_owned()),
            ))
            .expect("a service");
        let outcome = service.token_source(RESOURCE, &[]).token().await;
        if case.expected == "accepted" {
            let tokens = outcome.unwrap_or_else(|error| panic!("{}: {error}", case.name));
            let normalised = if tokens.token_type == TokenType::DPoP {
                "DPoP"
            } else {
                "Bearer"
            };
            assert_eq!(normalised, case.normalised, "{}", case.name);
        } else {
            match outcome {
                Err(Error::OAuth(failure)) => {
                    assert_eq!(failure.code, case.expected, "{}", case.name);
                    assert_eq!(failure.status, 200, "{}", case.name);
                }
                other => panic!("{}: {other:?}", case.name),
            }
        }
    }
}

#[derive(Deserialize)]
struct FormExpectation {
    #[serde(default)]
    form: HashMap<String, String>,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestCase {
    name: String,
    claim_set: String,
    grant: String,
    resource: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    omit_resource: bool,
    #[serde(default)]
    token_parameters: BTreeMap<String, String>,
    expected: FormExpectation,
}

#[tokio::test]
async fn token_requests_are_shaped_as_the_vectors_say() {
    for case in read_vectors::<RequestCase>(&["profiles", "v1", "token-request.json"]) {
        let sent: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::default();
        let log = sent.clone();
        let client = ScriptedClient::new(move |request| {
            log.lock().expect("the log").push(form_of(request.body()));
            (200, json!({"access_token": "a", "token_type": "Bearer"}))
        });
        let mut config = ServiceConfig::new("svc", ClientAuth::Secret("s3cret".to_owned()));
        if case.omit_resource {
            config = config.omit_resource();
        }
        for (name, value) in &case.token_parameters {
            config = config.token_parameter(name, value);
        }
        let built = issuer_over(profile_of(&case.claim_set), client).service(config);
        if !case.expected.error.is_empty() {
            assert!(built.is_err(), "{}", case.name);
            continue;
        }
        let service = built.unwrap_or_else(|error| panic!("{}: {error}", case.name));
        match case.grant.as_str() {
            "client_credentials" => {
                service
                    .token_source(&case.resource, &case.scopes)
                    .token()
                    .await
                    .expect(&case.name);
            }
            "token_exchange" => {
                service
                    .exchange("subject-token-1", &case.resource, &case.scopes)
                    .await
                    .expect(&case.name);
            }
            other => panic!("unknown grant {other}"),
        }
        let mut form = sent.lock().expect("the log")[0].clone();
        form.remove("client_id");
        form.remove("client_secret");
        assert_eq!(form, case.expected.form, "{}", case.name);
    }
}

#[test]
fn a_public_client_cannot_be_a_service() {
    let client = ScriptedClient::new(|_| (200, Value::Null));
    let issuer = issuer_over(Profile::isis(), client);
    assert!(
        issuer
            .service(ServiceConfig::new("svc", ClientAuth::Public))
            .is_err()
    );
    assert!(
        issuer
            .service(ServiceConfig::new("", ClientAuth::Secret("s".to_owned())))
            .is_err()
    );
}
