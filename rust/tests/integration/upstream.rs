//! The application Envoy forwards to, shared by every scenario of the process.
//!
//! Envoy is configured with one fixed upstream address, so one listener serves all scenarios.
//! Each scenario tags its requests with its own lane (a `lane` query parameter) and sees only the
//! callers admitted on that lane.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use http::{Request, StatusCode};
use isis_sdk::{Caller, Gate};
use tokio::net::TcpListener;

use crate::envoy::issuer_for;
use crate::stack::World;

type Lanes = Arc<Mutex<HashMap<String, Vec<Caller>>>>;

struct State_ {
    gates: HashMap<String, Gate>,
    lanes: Lanes,
}

pub struct Upstream {
    lanes: Lanes,
}

static UPSTREAM: OnceLock<Upstream> = OnceLock::new();
static NEXT_LANE: AtomicU64 = AtomicU64::new(0);

fn lane_of(request: &Request<Body>) -> Option<String> {
    form_urlencoded::parse(request.uri().query()?.as_bytes())
        .find(|(name, _)| name == "lane")
        .map(|(_, value)| value.into_owned())
}

async fn admit(State(state): State<Arc<State_>>, request: Request<Body>) -> Response {
    let host = request
        .headers()
        .get(http::header::HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let Some(gate) = state.gates.get(&host) else {
        return reply(StatusCode::MISDIRECTED_REQUEST);
    };
    let Some(lane) = lane_of(&request) else {
        return reply(StatusCode::BAD_REQUEST);
    };
    match gate.verify(request.headers()).await {
        Ok(caller) => {
            state
                .lanes
                .lock()
                .expect("the lanes")
                .entry(lane)
                .or_default()
                .push(caller);
            reply(StatusCode::OK)
        }
        Err(error) => gate.refusal(&error).into_response().map(Body::from),
    }
}

fn reply(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

async fn serve(world: &'static World, lanes: Lanes) {
    let issuer = issuer_for(world).await;
    let gates = [
        &world.applications.plain.host,
        &world.applications.vault.host,
    ]
    .into_iter()
    .map(|host| {
        (
            host.clone(),
            issuer.gate(&format!("https://{host}")).expect("a gate"),
        )
    })
    .collect();
    let listener = TcpListener::bind(&world.origins.upstream_address)
        .await
        .expect("the upstream listener");
    let app = Router::new()
        .fallback(admit)
        .with_state(Arc::new(State_ { gates, lanes }));
    axum::serve(listener, app)
        .await
        .expect("the upstream serves");
}

/// The shared upstream, started on first use on a runtime of its own.
pub fn upstream(world: &'static World) -> &'static Upstream {
    UPSTREAM.get_or_init(|| {
        let lanes = Lanes::default();
        let serving = lanes.clone();
        let (ready, started) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("a runtime");
            runtime.block_on(async {
                let listening = tokio::spawn(serve(world, serving));
                ready.send(()).expect("the starter waits");
                listening.await.expect("the upstream runs");
            });
        });
        started.recv().expect("the upstream starts");
        Upstream { lanes }
    })
}

/// The callers admitted for one scenario.
pub struct Lane {
    id: String,
    lanes: Lanes,
}

impl Upstream {
    /// A fresh lane: its [`query`](Lane::query) goes on every request the scenario sends.
    pub async fn lane(&self, world: &World) -> Lane {
        wait_until_listening(world).await;
        Lane {
            id: format!("l{}", NEXT_LANE.fetch_add(1, Ordering::SeqCst)),
            lanes: self.lanes.clone(),
        }
    }
}

async fn wait_until_listening(world: &World) {
    for _ in 0..200 {
        let address = world
            .origins
            .upstream_address
            .replace("0.0.0.0", "127.0.0.1");
        if tokio::net::TcpStream::connect(address).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the upstream never started listening");
}

impl Lane {
    pub fn query(&self) -> String {
        format!("lane={}", self.id)
    }

    pub fn count(&self) -> usize {
        self.lanes
            .lock()
            .expect("the lanes")
            .get(&self.id)
            .map_or(0, Vec::len)
    }

    pub async fn next(&self) -> Caller {
        for _ in 0..100 {
            if let Some(caller) = self.take() {
                return caller;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the upstream saw no request");
    }

    fn take(&self) -> Option<Caller> {
        let mut lanes = self.lanes.lock().expect("the lanes");
        let seen = lanes.get_mut(&self.id)?;
        (!seen.is_empty()).then(|| seen.remove(0))
    }
}
