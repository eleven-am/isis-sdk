//! Runs the profile vectors of `spec/profiles/v1` that read tokens: positive and negative cases
//! on every surface.

mod support;

use std::collections::HashMap;

use http::{HeaderMap, HeaderName, HeaderValue};
use isis_sdk::{Caller, Error, Profile, ResourceConfig, StandardProfile};
use serde::Deserialize;
use support::{
    CallerShape, ProfileDefinition, payload_of, read_json, read_vectors, shape_of, vector_code,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Expected {
    caller: Option<CallerShape>,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    name: String,
    profile: String,
    surface: String,
    token: String,
    verify_at: i64,
    expected: Expected,
}

async fn run(definition: &ProfileDefinition, case: &Case) -> Option<Result<Caller, Error>> {
    let issuer = definition.issuer(case.verify_at);
    match case.surface.as_str() {
        "assertion" => {
            let gate = issuer.gate(&definition.audience).expect("a gate");
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_bytes(definition.assertion_header.to_ascii_lowercase().as_bytes())
                    .expect("a header name"),
                HeaderValue::from_str(&case.token).expect("a header value"),
            );
            let (mut parts, ()) = http::Request::get("/")
                .body(())
                .expect("a request")
                .into_parts();
            parts.headers = headers;
            Some(gate.verify_request(&parts, None).await)
        }
        "access" => {
            let resource = issuer
                .resource(
                    ResourceConfig::new("https://api.example.test/v1")
                        .audience(&definition.audience),
                )
                .expect("a resource");
            let (parts, ()) = http::Request::get("https://api.example.test/v1")
                .header("authorization", format!("Bearer {}", case.token))
                .body(())
                .expect("a request")
                .into_parts();
            Some(resource.verify(&parts).await)
        }
        _ => None,
    }
}

fn definitions() -> HashMap<String, ProfileDefinition> {
    read_json(&["profiles", "v1", "profiles.json"])
}

#[tokio::test]
async fn every_positive_case_is_accepted() {
    let definitions = definitions();
    let mut ran = 0;
    for case in read_vectors::<Case>(&["profiles", "v1", "positive.json"]) {
        let Some(outcome) = run(&definitions[&case.profile], &case).await else {
            continue;
        };
        let caller = outcome.unwrap_or_else(|error| panic!("{}: {error}", case.name));
        assert_eq!(
            &shape_of(&caller),
            case.expected.caller.as_ref().expect("a caller"),
            "{}",
            case.name
        );
        assert_eq!(
            caller.raw_claims(),
            &payload_of(&case.token),
            "{}: raw claims",
            case.name
        );
        ran += 1;
    }
    assert!(ran > 0);
}

#[tokio::test]
async fn every_negative_case_is_refused_with_its_code() {
    let definitions = definitions();
    let mut ran = 0;
    for case in read_vectors::<Case>(&["profiles", "v1", "negative.json"]) {
        let Some(outcome) = run(&definitions[&case.profile], &case).await else {
            continue;
        };
        let error = outcome.expect_err(&case.name);
        assert_eq!(
            vector_code(&error),
            case.expected.error,
            "{}: {error}",
            case.name
        );
        ran += 1;
    }
    assert!(ran > 0);
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfigurationCase {
    name: String,
    access_token_types: Vec<String>,
    outcome: String,
}

#[test]
fn profiles_agree_on_configuration() {
    for case in read_vectors::<ConfigurationCase>(&["profiles", "v1", "configuration.json"]) {
        let built = Profile::standard(StandardProfile {
            access_token_types: Some(case.access_token_types),
            ..StandardProfile::default()
        });
        assert_eq!(built.is_err(), case.outcome == "refused", "{}", case.name);
    }
}
