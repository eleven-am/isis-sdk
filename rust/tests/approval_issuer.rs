//! Real local Isis CIBA and consume integration for the Rust SDK.

#![cfg(feature = "reqwest")]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Request, Response, Uri};
use isis_sdk::approvals::{
    DecisionMethod, Intent, PollReply, PollState, Record, Stage, Transport, action_digest,
};
use isis_sdk::{
    ApprovalClientOptions, ClientAuth, HttpClient, HttpError, Issuer, IssuerOptions, ReqwestClient,
    ServiceConfig, SigningKey,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Fixture {
    issuer: String,
    origin: String,
    #[serde(rename = "ClientID")]
    client_id: String,
    secret: String,
}

struct LocalTransport {
    http: ReqwestClient,
    peer: Uri,
    issuer: Uri,
}

impl HttpClient for LocalTransport {
    fn send(
        &self,
        mut request: Request<Bytes>,
    ) -> BoxFuture<'_, Result<Response<Bytes>, HttpError>> {
        Box::pin(async move {
            if request.uri().authority() != self.issuer.authority()
                || request.uri().scheme() != self.issuer.scheme()
            {
                return Err(HttpError::new("unexpected fixture issuer destination"));
            }
            let mut uri = self.peer.clone().into_parts();
            uri.path_and_query = request.uri().path_and_query().cloned();
            *request.uri_mut() =
                Uri::from_parts(uri).map_err(|_| HttpError::new("bad fixture URI"))?;
            self.http.send(request).await
        })
    }
}

async fn fixture_call(http: &ReqwestClient, base: &Uri, path: &str) -> Bytes {
    let target = format!(
        "{}://{}{}",
        base.scheme_str().unwrap(),
        base.authority().unwrap(),
        path
    );
    let response = http
        .send(Request::post(target).body(Bytes::new()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.into_body()
}

#[tokio::test]
#[ignore = "requires the local Isis server fixture"]
async fn approval_client_against_local_isis() {
    let fixture_url = std::env::var("ISIS_RUST_APPROVAL_FIXTURE").expect("local Isis fixture URL");
    let peer = fixture_url.parse::<Uri>().unwrap();
    assert_eq!(peer.scheme_str(), Some("http"));
    assert_eq!(peer.host(), Some("127.0.0.1"));
    let http = ReqwestClient::new().unwrap();
    let fixture: Fixture =
        serde_json::from_slice(&fixture_call(&http, &peer, "/fixture/config").await).unwrap();
    let issuer = Issuer::discover(
        &fixture.issuer,
        IssuerOptions::new().http_client(Arc::new(LocalTransport {
            http: http.clone(),
            peer: peer.clone(),
            issuer: fixture.issuer.parse().unwrap(),
        })),
    )
    .await
    .unwrap();
    let gate = issuer.gate(&fixture.origin).unwrap();
    let service = issuer
        .service(
            ServiceConfig::new(fixture.client_id, ClientAuth::Secret(fixture.secret))
                .dpop_key(SigningKey::generate_es256().unwrap()),
        )
        .unwrap();
    let client = service
        .approvals(ApprovalClientOptions {
            require_passkey: true,
        })
        .unwrap();
    let assertion = fixture_call(&http, &peer, "/fixture/assertion").await;
    let (parts, _) = Request::post(format!("{}/mcp", fixture.origin))
        .header("X-Isis-Assertion", assertion.as_ref())
        .body(())
        .unwrap()
        .into_parts();
    let caller = gate.verify_request(&parts, None).await.unwrap();
    let grant = client.grant(&caller).await.unwrap();
    let intent = Intent {
        initiator: grant.binding.binding().clone(),
        operation_id: "f948b208-6840-455d-9543-ba231f7c4c57".to_owned(),
        arguments: b"shopping".to_vec(),
        what: "Open Shopping".to_owned(),
        why: "Read a receipt".to_owned(),
        preview: None,
    };
    let action_type = "profile.open";
    let action_version = "1";
    let mut row = Record {
        request_id: "synthetic-intent".to_owned(),
        operation_key: "synthetic-operation".to_owned(),
        revision: 0,
        action_type: action_type.to_owned(),
        action_version: action_version.to_owned(),
        digest: action_digest(action_type, action_version, &intent.arguments).unwrap(),
        intent,
        proof_key_id: client.proof_key_id().to_owned(),
        stage: Stage::Draft,
        approval_expiry_ms: client.approval_now().unwrap() + 300_000,
    };
    let ack = client.request(&row, &grant.evidence).await.unwrap();
    row.stage = Stage::Polling(PollState {
        auth_request_id: ack.auth_request_id,
        poll_after_ms: client.approval_now().unwrap() + u64::from(ack.interval) * 1_000,
        interval_seconds: ack.interval,
    });
    fixture_call(&http, &peer, "/fixture/approve").await;
    tokio::time::sleep(Duration::from_secs(u64::from(ack.interval))).await;
    let PollReply::Issued {
        consume_token,
        method: DecisionMethod::Passkey,
    } = client.poll(&row).await.unwrap()
    else {
        panic!("no verified approval token");
    };
    row.stage = Stage::Issued(consume_token);
    let first = client.consume(&row).await.unwrap();
    let second = client.consume(&row).await.unwrap();
    assert_eq!(first.id, second.id);
    assert_eq!(first.expires_at_ms, second.expires_at_ms);
}
