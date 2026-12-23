//! The listener the issuer posts back-channel logout notices to, shared by every scenario.

use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::response::Response;
use http::Request;
use isis_sdk::{App, LogoutNotice};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::stack::World;

const BODY_LIMIT: usize = 128 << 10;

type Registration = Arc<Mutex<Option<(Arc<App>, UnboundedSender<LogoutNotice>)>>>;

static LISTENER: OnceLock<Registration> = OnceLock::new();

async fn receive(State(registration): State<Registration>, request: Request<Body>) -> Response {
    let registered = registration.lock().expect("the registration").clone();
    let Some((app, notices)) = registered else {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
        return response;
    };
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, BODY_LIMIT).await.unwrap_or_default();
    let answer = app
        .back_channel_logout(Request::from_parts(parts, body), |notice| async move {
            notices.send(notice).map_err(|_| ())
        })
        .await;
    answer.map(Body::from)
}

async fn serve(address: String, registration: Registration) {
    let listener = TcpListener::bind(address).await.expect("the apps listener");
    let router = Router::new().fallback(receive).with_state(registration);
    axum::serve(listener, router)
        .await
        .expect("the apps listener serves");
}

/// Makes `app` the receiver of back-channel logout notices, and returns the notices it gets.
pub async fn watch_logouts(world: &World, app: Arc<App>) -> UnboundedReceiver<LogoutNotice> {
    let registration = LISTENER
        .get_or_init(|| {
            let registration = Registration::default();
            let serving = registration.clone();
            let port = world
                .origins
                .apps_address
                .rsplit(':')
                .next()
                .unwrap_or_default()
                .to_owned();
            let address = format!("0.0.0.0:{port}");
            std::thread::spawn(move || {
                tokio::runtime::Runtime::new()
                    .expect("a runtime")
                    .block_on(serve(address, serving));
            });
            registration
        })
        .clone();
    let (sender, receiver) = unbounded_channel();
    *registration.lock().expect("the registration") = Some((app, sender));
    receiver
}
