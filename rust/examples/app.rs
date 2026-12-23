//! A web application that signs people in with the authorization code flow and PKCE.
//!
//! Run with `ISIS_URL`, `CLIENT_ID`, `CLIENT_SECRET` and `STATE_KEY` (a file of 32 random bytes) set. The
//! redirect URL registered with the issuer is `http://127.0.0.1:3002/callback`.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use http::header::{LOCATION, SET_COOKIE};
use http::{HeaderMap, Request, StatusCode};
use isis_sdk::{App, AppConfig, ClientAuth, Issuer, IssuerOptions, SignIn};

fn redirect(location: &str, headers: HeaderMap) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    response.headers_mut().extend(headers);
    response
        .headers_mut()
        .insert(LOCATION, location.parse().expect("a location header"));
    response
}

async fn login(State(app): State<Arc<App>>) -> Response {
    let mut headers = HeaderMap::new();
    match app.sign_in(&SignIn::default(), &mut headers) {
        Ok(location) => redirect(&location, headers),
        Err(error) => failure(&error.to_string()),
    }
}

async fn callback(State(app): State<Arc<App>>, request: Request<Body>) -> Response {
    let (parts, _) = request.into_parts();
    let mut headers = HeaderMap::new();
    match app.complete(&parts, &mut headers).await {
        Ok(signed_in) => {
            let mut response =
                Response::new(Body::from(format!("hello {}", signed_in.caller.subject)));
            if let Some(cleared) = headers.get(SET_COOKIE) {
                response.headers_mut().insert(SET_COOKIE, cleared.clone());
            }
            response
        }
        Err(error) => failure(&error.to_string()),
    }
}

fn failure(message: &str) -> Response {
    let mut response = Response::new(Body::from(message.to_owned()));
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = Issuer::discover(&std::env::var("ISIS_URL")?, IssuerOptions::new()).await?;
    let key = std::env::var("STATE_KEY")?;
    let state_key: [u8; 32] = std::fs::read(key)?
        .try_into()
        .map_err(|_| "STATE_KEY names a file of exactly 32 bytes")?;
    let app = Arc::new(issuer.app(AppConfig {
        client_id: std::env::var("CLIENT_ID")?,
        auth: ClientAuth::Secret(std::env::var("CLIENT_SECRET")?),
        redirect_url: "http://127.0.0.1:3002/callback".to_owned(),
        scopes: vec!["profile".to_owned(), "email".to_owned()],
        state_key,
    })?);
    let router = Router::new()
        .route("/login", get(login))
        .route("/callback", get(callback))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3002").await?;
    axum::serve(listener, router).await?;
    Ok(())
}
