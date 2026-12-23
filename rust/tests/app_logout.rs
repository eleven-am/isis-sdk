//! Back-channel logout against the fake issuer: the response each outcome gets.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode};
use isis_sdk::testing::FakeIssuer;
use isis_sdk::{App, AppConfig, ClientAuth, IssuerOptions, LogoutNotice};
use serde_json::{Value, json};

const CLIENT: &str = "web";

async fn app_on_fake() -> (FakeIssuer, App) {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let app = fake
        .issuer(IssuerOptions::new())
        .await
        .expect("an issuer")
        .app(AppConfig {
            client_id: CLIENT.to_owned(),
            auth: ClientAuth::Secret("secret".to_owned()),
            redirect_url: "https://app.example.test/callback".to_owned(),
            scopes: Vec::new(),
            state_key: [7; 32],
        })
        .expect("an app");
    (fake, app)
}

fn logout_request(method: Method, body: String) -> Request<Bytes> {
    Request::builder()
        .method(method)
        .uri("https://app.example.test/logout")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Bytes::from(body))
        .expect("a request")
}

#[tokio::test]
async fn back_channel_logout_answers_by_what_the_notice_holds() {
    let (fake, app) = app_on_fake().await;
    let mut claims = fake.standard_claims(CLIENT, Duration::from_secs(60));
    claims.insert("sid".to_owned(), json!("session-1"));
    claims.insert(
        "events".to_owned(),
        json!({"http://schemas.openid.net/event/backchannel-logout": {}}),
    );
    let token = fake.sign("logout+jwt", claims).expect("a logout token");
    let seen: Arc<Mutex<Vec<LogoutNotice>>> = Arc::default();
    let handler = |seen: Arc<Mutex<Vec<LogoutNotice>>>, ok: bool| {
        move |notice: LogoutNotice| async move {
            seen.lock().expect("the notices").push(notice);
            if ok { Ok(()) } else { Err(()) }
        }
    };

    let wrong_method = app
        .back_channel_logout(
            logout_request(Method::GET, String::new()),
            handler(seen.clone(), true),
        )
        .await;
    assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        wrong_method.headers()["allow"],
        HeaderValue::from_static("POST")
    );

    let missing = app
        .back_channel_logout(
            logout_request(Method::POST, String::new()),
            handler(seen.clone(), true),
        )
        .await;
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
    let invalid = app
        .back_channel_logout(
            logout_request(Method::POST, "logout_token=nope".to_owned()),
            handler(seen.clone(), true),
        )
        .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(invalid.headers()["cache-control"], "no-store");
    let body: Value = serde_json::from_str(invalid.body()).expect("JSON");
    assert_eq!(body["error"], "invalid_request");

    let form = format!("logout_token={token}");
    let accepted = app
        .back_channel_logout(
            logout_request(Method::POST, form.clone()),
            handler(seen.clone(), true),
        )
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    let failed = app
        .back_channel_logout(
            logout_request(Method::POST, form.clone()),
            handler(seen.clone(), false),
        )
        .await;
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let notices = seen.lock().expect("the notices").clone();
    assert_eq!(notices.len(), 2);
    assert_eq!(notices[0].session_id, "session-1");
}

#[tokio::test]
async fn back_channel_logout_asks_the_issuer_to_retry_when_its_keys_are_unavailable() {
    let (fake, app) = app_on_fake().await;
    let mut claims = fake.standard_claims(CLIENT, Duration::from_secs(60));
    claims.insert("sid".to_owned(), json!("session-1"));
    claims.insert(
        "events".to_owned(),
        json!({"http://schemas.openid.net/event/backchannel-logout": {}}),
    );
    let token = fake.sign("logout+jwt", claims).expect("a logout token");
    fake.set_available(false);
    let response = app
        .back_channel_logout(
            logout_request(Method::POST, format!("logout_token={token}")),
            |_| async { Ok::<(), ()>(()) },
        )
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

async fn refused_logout_token(events: Value, nonce: bool) -> bool {
    let (fake, app) = app_on_fake().await;
    let mut claims = fake.standard_claims(CLIENT, Duration::from_secs(60));
    claims.insert("sid".to_owned(), json!("session-1"));
    claims.insert("events".to_owned(), events);
    if nonce {
        claims.insert("nonce".to_owned(), json!("n"));
    }
    let token = fake.sign("logout+jwt", claims).expect("a logout token");
    app.logout_notice(&token).await.is_err()
}

#[tokio::test]
async fn a_logout_token_without_the_logout_event_is_refused() {
    assert!(refused_logout_token(json!({}), false).await);
}

#[tokio::test]
async fn a_logout_token_with_a_nonce_is_refused() {
    let event = json!({"http://schemas.openid.net/event/backchannel-logout": {}});
    assert!(refused_logout_token(event, true).await);
}
