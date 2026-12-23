//! Runs the `id` surface of `spec/profiles/v1/positive.json` and `negative.json` through the
//! sign-in completion, with the nonce of the case standing in for the one a sign-in generated.

#[path = "../../tests/support/mod.rs"]
mod support;

use std::collections::HashMap;

use serde::Deserialize;

use super::flow::Flow;
use crate::{AppConfig, ClientAuth, TokenType, Tokens};
use support::{CallerShape, ProfileDefinition, read_json, read_vectors, shape_of, vector_code};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Expected {
    caller: Option<CallerShape>,
    #[serde(default)]
    session_id: String,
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
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    acr_values: Vec<String>,
    verify_at: i64,
    expected: Expected,
}

async fn complete(
    definition: &ProfileDefinition,
    case: &Case,
) -> Result<super::SignedIn, crate::Error> {
    let issuer = definition.issuer(case.verify_at);
    let app = issuer
        .app(AppConfig {
            client_id: definition.audience.clone(),
            auth: ClientAuth::Secret("secret".to_owned()),
            redirect_url: "https://app.example.test/callback".to_owned(),
            scopes: Vec::new(),
            state_key: [1; 32],
        })
        .expect("an app");
    let tokens = Tokens {
        access_token: "access".to_owned(),
        token_type: TokenType::Bearer,
        refresh_token: String::new(),
        expires_at: None,
        scopes: Vec::new(),
        id_token: case.token.clone(),
    };
    let flow = Flow {
        nonce: case.nonce.clone(),
        acr_values: case.acr_values.clone(),
        ..Flow::default()
    };
    app.signed_in(tokens, &flow).await
}

#[tokio::test]
async fn id_token_vectors_are_decided_as_specified() {
    let definitions: HashMap<String, ProfileDefinition> =
        read_json(&["profiles", "v1", "profiles.json"]);
    let mut ran = 0;
    for file in ["positive.json", "negative.json"] {
        for case in read_vectors::<Case>(&["profiles", "v1", file]) {
            if case.surface != "id" {
                continue;
            }
            let outcome = complete(&definitions[&case.profile], &case).await;
            if file == "negative.json" {
                let error = outcome.expect_err(&case.name);
                assert_eq!(
                    vector_code(&error),
                    case.expected.error,
                    "{}: {error}",
                    case.name
                );
            } else {
                let signed_in = outcome.unwrap_or_else(|error| panic!("{}: {error}", case.name));
                let mut shape = shape_of(&signed_in.caller);
                let mut want = case.expected.caller.clone().expect("a caller");
                (shape.client_id, shape.expires) = (String::new(), 0);
                (want.client_id, want.expires) = (String::new(), 0);
                assert_eq!(shape, want, "{}", case.name);
                assert_eq!(
                    signed_in.session_id, case.expected.session_id,
                    "{}",
                    case.name
                );
            }
            ran += 1;
        }
    }
    assert!(ran > 0);
}
