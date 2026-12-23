//! The sign-in flow end to end against the fake issuer: the flow cookie, state, PKCE, the code
//! exchange and ID token checks.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use base64::Engine;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::header::{COOKIE, SET_COOKIE};
use http::{HeaderMap, Request, Response};
use isis_sdk::testing::FakeIssuer;
use isis_sdk::{App, AppConfig, ClientAuth, Error, HttpClient, HttpError, IssuerOptions, SignIn};
use serde_json::json;
use support::form_of;

const CLIENT: &str = "web";
const REDIRECT: &str = "https://app.example.test/callback";

struct World {
    fake: FakeIssuer,
    nonce: Mutex<String>,
    token_form: Mutex<Vec<Bytes>>,
}

struct Routed(Arc<World>);

impl HttpClient for Routed {
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, HttpError>> {
        if request.uri().path() != "/token" {
            return self.0.fake.send(request);
        }
        self.0
            .token_form
            .lock()
            .expect("the form log")
            .push(request.body().clone());
        let fake = &self.0.fake;
        let mut claims = fake.standard_claims(CLIENT, Duration::from_secs(300));
        claims.insert("sub".to_owned(), json!("user-1"));
        claims.insert("sid".to_owned(), json!("session-1"));
        claims.insert(
            "nonce".to_owned(),
            json!(self.0.nonce.lock().expect("the nonce").clone()),
        );
        let id_token = fake.sign("JWT", claims).expect("an ID token");
        let body = json!({"access_token": "access", "token_type": "Bearer", "id_token": id_token, "refresh_token": "refresh", "expires_in": 300});
        Box::pin(std::future::ready(Ok(Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Bytes::from(body.to_string()))
            .expect("a response"))))
    }
}

async fn app_in(world: &Arc<World>) -> App {
    isis_sdk::Issuer::discover(
        world.fake.url(),
        IssuerOptions::new().http_client(Arc::new(Routed(world.clone()))),
    )
    .await
    .expect("an issuer")
    .app(AppConfig {
        client_id: CLIENT.to_owned(),
        auth: ClientAuth::Secret("secret".to_owned()),
        redirect_url: REDIRECT.to_owned(),
        scopes: vec!["profile".to_owned()],
        state_key: [7; 32],
    })
    .expect("an app")
}

fn world() -> Arc<World> {
    Arc::new(World {
        fake: FakeIssuer::new().expect("a fake issuer"),
        nonce: Mutex::new(String::new()),
        token_form: Mutex::new(Vec::new()),
    })
}

fn query_of(location: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(location.split_once('?').expect("a query").1.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

fn member(query: &[(String, String)], name: &str) -> String {
    query
        .iter()
        .find(|(member, _)| member == name)
        .map(|(_, value)| value.clone())
        .unwrap_or_default()
}

fn callback(cookie: &str, query: &str) -> http::request::Parts {
    let (parts, ()) = Request::get(format!("{REDIRECT}?{query}"))
        .header(COOKIE, cookie)
        .body(())
        .expect("a request")
        .into_parts();
    parts
}

fn cookie_pair(headers: &HeaderMap) -> String {
    headers
        .get(SET_COOKIE)
        .and_then(|line| line.to_str().ok())
        .and_then(|line| line.split(';').next())
        .expect("a flow cookie")
        .to_owned()
}

struct Started {
    app: App,
    world: Arc<World>,
    cookie: String,
    state: String,
}

async fn started() -> Started {
    let world = world();
    let app = app_in(&world).await;
    let mut headers = HeaderMap::new();
    let location = app
        .sign_in(
            &SignIn {
                return_to: "/home".to_owned(),
                ..SignIn::default()
            },
            &mut headers,
        )
        .expect("a sign-in");
    let query = query_of(&location);
    *world.nonce.lock().expect("the nonce") = member(&query, "nonce");
    let setting = headers[SET_COOKIE].to_str().expect("a cookie").to_owned();
    assert!(setting.starts_with("__Host-isis_flow="), "{setting}");
    for attribute in [
        "Path=/",
        "Max-Age=600",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
    ] {
        assert!(setting.contains(attribute), "{attribute} in {setting}");
    }
    assert_eq!(member(&query, "scope"), "openid profile");
    assert_eq!(member(&query, "code_challenge_method"), "S256");
    Started {
        app,
        world,
        cookie: cookie_pair(&headers),
        state: member(&query, "state"),
    }
}

#[tokio::test]
async fn a_completed_sign_in_returns_the_person_and_clears_the_cookie() {
    let Started {
        app,
        world,
        cookie,
        state,
    } = started().await;
    let mut headers = HeaderMap::new();
    let signed_in = app
        .complete(
            &callback(&cookie, &format!("code=c&state={state}")),
            &mut headers,
        )
        .await
        .expect("a sign-in");
    assert_eq!(signed_in.caller.subject.as_str(), "user-1");
    assert_eq!(signed_in.session_id, "session-1");
    assert_eq!(signed_in.return_to, "/home");
    assert_eq!(signed_in.tokens.refresh_token, "refresh");
    assert!(
        headers[SET_COOKIE]
            .to_str()
            .expect("a cookie")
            .contains("Max-Age=0")
    );
    let form = form_of(&world.token_form.lock().expect("the form log")[0]);
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], "c");
    assert_eq!(form["redirect_uri"], REDIRECT);
    assert_eq!(form["client_id"], CLIENT);
    assert!(!form["code_verifier"].is_empty());
}

#[tokio::test]
async fn the_verifier_sent_matches_the_challenge_of_the_authorization_url() {
    let world = world();
    let app = app_in(&world).await;
    let mut headers = HeaderMap::new();
    let location = app
        .sign_in(&SignIn::default(), &mut headers)
        .expect("a sign-in");
    let query = query_of(&location);
    *world.nonce.lock().expect("the nonce") = member(&query, "nonce");
    app.complete(
        &callback(
            &cookie_pair(&headers),
            &format!("code=c&state={}", member(&query, "state")),
        ),
        &mut HeaderMap::new(),
    )
    .await
    .expect("a sign-in");
    let form = form_of(&world.token_form.lock().expect("the form log")[0]);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(digest(&SHA256, form["code_verifier"].as_bytes()));
    assert_eq!(challenge, member(&query, "code_challenge"));
}

async fn refusal(app: &App, parts: http::request::Parts) -> Error {
    app.complete(&parts, &mut HeaderMap::new())
        .await
        .expect_err("a refusal")
}

#[tokio::test]
async fn a_callback_that_does_not_match_the_flow_is_refused() {
    let Started {
        app, cookie, state, ..
    } = started().await;
    assert!(matches!(
        refusal(&app, callback(&cookie, "code=c&state=other")).await,
        Error::StateMismatch
    ));
    assert!(matches!(
        refusal(
            &app,
            callback(
                "__Host-isis_flow=tampered",
                &format!("code=c&state={state}")
            )
        )
        .await,
        Error::StateMismatch
    ));
    let (without_cookie, ()) = Request::get(format!("{REDIRECT}?code=c&state={state}"))
        .body(())
        .expect("a request")
        .into_parts();
    assert!(matches!(
        refusal(&app, without_cookie).await,
        Error::StateMismatch
    ));
    assert!(matches!(
        refusal(
            &app,
            callback(
                &cookie,
                &format!("state={state}&iss=https%3A%2F%2Fother.example.test&code=c")
            )
        )
        .await,
        Error::IssuerMismatch(_)
    ));
    match refusal(
        &app,
        callback(
            &cookie,
            &format!("state={state}&error=access_denied&error_description=no"),
        ),
    )
    .await
    {
        Error::OAuth(failure) => assert_eq!(failure.code, "access_denied"),
        other => panic!("{other}"),
    }
}

#[tokio::test]
async fn an_id_token_for_another_nonce_is_refused() {
    let Started {
        app,
        world,
        cookie,
        state,
    } = started().await;
    "another".clone_into(&mut world.nonce.lock().expect("the nonce"));
    let error = app
        .complete(
            &callback(&cookie, &format!("code=c&state={state}")),
            &mut HeaderMap::new(),
        )
        .await
        .expect_err("a refusal");
    assert!(matches!(error, Error::NonceMismatch), "{error}");
}

#[test]
fn a_sign_in_request_the_sdk_cannot_honour_is_refused_without_a_cookie() {
    for return_to in [
        "https://evil.example.test/",
        "//evil.example.test",
        "home",
        "/a\\b",
    ] {
        let request = SignIn {
            return_to: return_to.to_owned(),
            ..SignIn::default()
        };
        assert!(
            matches!(try_sign_in(&request), Err(Error::InvalidReturnTo)),
            "{return_to}"
        );
    }
    let acr = SignIn {
        acr_values: vec!["x".repeat(300)],
        ..SignIn::default()
    };
    assert!(matches!(try_sign_in(&acr), Err(Error::InvalidAcrValues)));
}

fn try_sign_in(request: &SignIn) -> Result<String, Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let world = world();
    let app = runtime.block_on(app_in(&world));
    let mut headers = HeaderMap::new();
    let outcome = app.sign_in(request, &mut headers);
    assert!(headers.is_empty() || outcome.is_ok());
    outcome
}
