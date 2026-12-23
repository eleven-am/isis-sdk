//! Runs the profile vectors of `spec/profiles/v1` about discovery.

mod support;

use isis_sdk::{AppConfig, ClientAuth, Error, Issuer, IssuerOptions, Profile, StandardProfile};
use serde::Deserialize;
use serde_json::json;
use support::{ScriptedClient, read_vectors};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiscoveryCase {
    name: String,
    claim_set: String,
    issuer: String,
    openid_status: u16,
    oauth_status: u16,
    document_issuer: String,
    requests: Vec<String>,
    outcome: String,
    #[serde(default)]
    sign_in: bool,
}

fn flow_profile(claim_set: &str) -> Profile {
    if claim_set == "isis" {
        Profile::isis()
    } else {
        Profile::standard(StandardProfile::default()).expect("a default standard profile")
    }
}

#[tokio::test]
async fn the_issuer_is_discovered_as_the_vectors_say() {
    for case in read_vectors::<DiscoveryCase>(&["profiles", "v1", "discovery.json"]) {
        let (openid, oauth, document) = (
            case.openid_status,
            case.oauth_status,
            case.document_issuer.clone(),
        );
        let client = ScriptedClient::new(move |request| {
            let status = if request.uri().path().contains("oauth-authorization-server") {
                oauth
            } else {
                openid
            };
            (
                status,
                json!({"issuer": document, "jwks_uri": "https://idp.example.test/jwks", "token_endpoint": "https://idp.example.test/token", "authorization_endpoint": "https://idp.example.test/authorize"}),
            )
        });
        let options = IssuerOptions::new()
            .http_client(client.clone())
            .profile(flow_profile(&case.claim_set));
        let discovered = Issuer::discover(&case.issuer, options).await;
        let outcome = match &discovered {
            Ok(_) => "discovered",
            Err(Error::IssuerMismatch(_)) => "issuer_mismatch",
            Err(_) => "failed",
        };
        assert_eq!(outcome, case.outcome, "{}", case.name);
        assert_eq!(client.requested(), case.requests, "{}", case.name);
        if let Ok(issuer) = &discovered {
            let app = issuer.app(AppConfig {
                client_id: "web".to_owned(),
                auth: ClientAuth::Secret("s3cret".to_owned()),
                redirect_url: "https://app.example.test/callback".to_owned(),
                scopes: Vec::new(),
                state_key: [1; 32],
            });
            assert_eq!(app.is_ok(), case.sign_in, "{}: {:?}", case.name, app.err());
        }
    }
}

#[test]
fn an_issuer_advertising_no_accepted_algorithm_is_refused() {
    let metadata = isis_sdk::IssuerMetadata {
        issuer: "https://idp.example.test".to_owned(),
        jwks_uri: "https://idp.example.test/jwks".to_owned(),
        signing_algorithms: vec!["HS256".to_owned(), "none".to_owned()],
        ..isis_sdk::IssuerMetadata::default()
    };
    let standard = IssuerOptions::new().profile(flow_profile("standard"));
    assert!(Issuer::new(metadata.clone(), standard).is_err());
    assert!(Issuer::new(metadata, IssuerOptions::new()).is_ok());
}
