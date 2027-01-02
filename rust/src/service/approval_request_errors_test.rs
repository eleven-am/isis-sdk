use serde::Deserialize;
use serde_json::{Map, Value};

use super::ApprovalClientOptions;

#[derive(Deserialize)]
struct RequestErrorVector {
    code: String,
    path: String,
    #[serde(default)]
    http_status: u16,
    #[serde(default)]
    gate_claims: Map<String, Value>,
}

#[tokio::test]
async fn classifies_request_errors_from_gate_and_oauth() {
    use crate::approvals::{ApprovalError, protocol::issuer_failure};
    use crate::caller::{Caller, Credential, SubjectKind};
    use crate::client_auth::ClientAuth;
    use crate::issuer::{Issuer, IssuerOptions};
    use crate::jose::SigningKey;
    use crate::service::ServiceConfig;
    use crate::testing::FakeIssuer;
    use std::sync::Arc;

    let vectors: Vec<RequestErrorVector> = serde_json::from_str(include_str!(
        "../../../spec/vectors/v1/approval_request_errors.json"
    ))
    .unwrap();
    let fake = FakeIssuer::new().unwrap();
    let mut metadata = fake.metadata();
    metadata.token_endpoint = format!("{}/oauth2/token", fake.url());
    metadata.backchannel_authentication_endpoint =
        format!("{}/oauth2/backchannel-authentication", fake.url());
    metadata.backchannel_token_delivery_modes_supported = vec!["poll".to_owned()];
    let issuer = Issuer::new(metadata, IssuerOptions::new()).unwrap();
    let service = issuer
        .service(
            ServiceConfig::new("fixture", ClientAuth::Secret("fixture".to_owned()))
                .dpop_key(SigningKey::generate_es256().unwrap()),
        )
        .unwrap();
    let client = service.approvals(ApprovalClientOptions::default()).unwrap();
    for vector in vectors {
        let disabled = vector.code == "approval_action_not_enabled";
        match vector.path.as_str() {
            "gate" => {
                let mut caller = Caller::new("owner", SubjectKind::User, Credential::Oauth);
                let mut claims = vector.gate_claims;
                claims.insert("iss".to_owned(), Value::String(fake.url().to_owned()));
                caller.claims = Arc::new(claims);
                assert!(matches!(
                    client.grant(&caller).await,
                    Err(ApprovalError::Unavailable)
                ));
                caller.isis_gate_verified = true;
                let grant = client.grant(&caller).await;
                if disabled {
                    assert!(matches!(grant, Err(ApprovalError::ActionNotEnabled)));
                } else {
                    assert!(matches!(grant, Err(ApprovalError::OwnerRequired)));
                }
            }
            "backchannel" => {
                let wire = issuer_failure(&vector.code, vector.http_status);
                if disabled {
                    assert!(matches!(wire, ApprovalError::ActionNotEnabled));
                } else {
                    assert!(matches!(wire, ApprovalError::OwnerRequired));
                }
            }
            _ => panic!("unknown request-error path"),
        }
    }
}
