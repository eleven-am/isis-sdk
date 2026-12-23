//! The seeded world, the itstack helper and the transports of the integration scenarios.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{HeaderValue, Request, StatusCode};
use isis_sdk::{Caller, Gate, HttpClient, HttpError, Issuer, IssuerOptions, ReqwestClient};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const FIXTURE_HOST_SUFFIX: &str = ".sdk.test";

#[derive(Debug, Deserialize)]
pub struct Origins {
    pub issuer: String,
    pub envoy: String,
    pub upstream_address: String,
}

#[derive(Debug, Deserialize)]
pub struct HostedApplication {
    pub host: String,
}

#[derive(Debug, Deserialize)]
pub struct Admin {
    pub user_key: String,
}

#[derive(Debug, Deserialize)]
pub struct Applications {
    pub plain: HostedApplication,
    pub vault: HostedApplication,
}

#[derive(Debug, Deserialize)]
pub struct World {
    pub origins: Origins,
    pub admin: Admin,
    pub applications: Applications,
}

pub struct Stack {
    pub world: World,
}

static STACK: OnceLock<Option<Stack>> = OnceLock::new();

fn itstack_command(binary: &PathBuf, arguments: &[&str]) -> Vec<u8> {
    let output = Command::new(binary)
        .args(arguments)
        .output()
        .expect("the itstack helper runs");
    assert!(
        output.status.success(),
        "itstack {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn build_and_seed() -> Stack {
    let directory = std::env::temp_dir().join(format!("isis-sdk-itstack-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a scratch directory");
    let binary = directory.join("itstack");
    let go_module = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("go");
    let built = Command::new("go")
        .args(["build", "-tags", "integration", "-o"])
        .arg(&binary)
        .arg("./integration/cmd/itstack")
        .current_dir(go_module)
        .status()
        .expect("go builds itstack");
    assert!(built.success(), "itstack did not build");
    let world =
        serde_json::from_slice(&itstack_command(&binary, &["seed"])).expect("the seeded world");
    std::fs::remove_dir_all(&directory).expect("the scratch directory is removed");
    Stack { world }
}

/// The seeded stack, or `None` when `ISIS_SDK_IT_ISSUER` is not set and the scenarios skip.
pub fn stack() -> Option<&'static Stack> {
    STACK
        .get_or_init(|| {
            std::env::var("ISIS_SDK_IT_ISSUER")
                .is_ok_and(|issuer| !issuer.is_empty())
                .then(build_and_seed)
        })
        .as_ref()
}

/// Routes requests for `*.sdk.test` hosts through Envoy with the original host kept in `Host`.
pub struct EnvoyClient {
    envoy: String,
    inner: ReqwestClient,
}

impl EnvoyClient {
    pub fn new(world: &World) -> Arc<Self> {
        let inner = ReqwestClient::with_timeout(std::time::Duration::from_secs(20))
            .expect("a reqwest client");
        Arc::new(Self {
            envoy: world.origins.envoy.trim_end_matches('/').to_owned(),
            inner,
        })
    }
}

impl HttpClient for EnvoyClient {
    fn send(
        &self,
        request: Request<Bytes>,
    ) -> BoxFuture<'_, Result<http::Response<Bytes>, HttpError>> {
        let fixture = request
            .uri()
            .host()
            .is_some_and(|host| host.ends_with(FIXTURE_HOST_SUFFIX));
        if !fixture {
            return self.inner.send(request);
        }
        let (mut parts, body) = request.into_parts();
        let authority = parts
            .uri
            .authority()
            .map(ToString::to_string)
            .unwrap_or_default();
        let path = parts
            .uri
            .path_and_query()
            .map(ToString::to_string)
            .unwrap_or_else(|| "/".to_owned());
        parts.uri = format!("{}{path}", self.envoy)
            .parse()
            .expect("an Envoy URL");
        parts.headers.insert(
            http::header::HOST,
            HeaderValue::from_str(&authority).expect("a host header"),
        );
        self.inner.send(Request::from_parts(parts, body))
    }
}

pub async fn issuer_for(world: &World) -> Issuer {
    let options = IssuerOptions::new()
        .http_client(EnvoyClient::new(world))
        .allow_insecure_requests();
    Issuer::discover(&world.origins.issuer, options)
        .await
        .expect("discovery through Envoy")
}

/// The application Envoy forwards to: it verifies the assertion for the host it is addressed as.
pub struct Upstream {
    observed: Arc<Mutex<Vec<Caller>>>,
    shutdown: Option<oneshot::Sender<()>>,
}

struct UpstreamState {
    gates: HashMap<String, Gate>,
    observed: Arc<Mutex<Vec<Caller>>>,
}

async fn admit(State(state): State<Arc<UpstreamState>>, request: Request<Body>) -> Response {
    let host = request
        .headers()
        .get(http::header::HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let Some(gate) = state.gates.get(&host) else {
        return reply(StatusCode::MISDIRECTED_REQUEST);
    };
    match gate.verify(request.headers()).await {
        Ok(caller) => {
            state
                .observed
                .lock()
                .expect("the observed callers")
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

impl Upstream {
    pub async fn start(world: &World, issuer: &Issuer) -> Self {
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
        let observed = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::new(UpstreamState {
            gates,
            observed: observed.clone(),
        });
        let listener = TcpListener::bind(&world.origins.upstream_address)
            .await
            .expect("the upstream listener");
        let (shutdown, stop) = oneshot::channel();
        let app = Router::new().fallback(admit).with_state(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stop.await;
                })
                .await;
        });
        Self {
            observed,
            shutdown: Some(shutdown),
        }
    }

    pub fn count(&self) -> usize {
        self.observed.lock().expect("the observed callers").len()
    }

    pub fn take(&self) -> Option<Caller> {
        let mut observed = self.observed.lock().expect("the observed callers");
        (!observed.is_empty()).then(|| observed.remove(0))
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }
}

pub struct Reply {
    pub status: u16,
}

pub async fn send_through_envoy(
    world: &World,
    host: &str,
    path: &str,
    authorization: Option<&str>,
) -> Reply {
    let mut request = Request::builder()
        .method("GET")
        .uri(format!(
            "{}{path}",
            world.origins.envoy.trim_end_matches('/')
        ))
        .header(http::header::HOST, host);
    if let Some(authorization) = authorization {
        request = request.header(http::header::AUTHORIZATION, authorization);
    }
    let client =
        ReqwestClient::with_timeout(std::time::Duration::from_secs(20)).expect("a reqwest client");
    let response = client
        .send(request.body(Bytes::new()).expect("a request"))
        .await
        .expect("Envoy answers");
    Reply {
        status: response.status().as_u16(),
    }
}

pub async fn send_to_upstream(world: &World, host: &str, headers: &[(&str, &str)]) -> Reply {
    let port = world
        .origins
        .upstream_address
        .rsplit(':')
        .next()
        .unwrap_or("0");
    let mut request = Request::builder()
        .method("GET")
        .uri(format!("http://127.0.0.1:{port}/photos"))
        .header(http::header::HOST, host);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let client =
        ReqwestClient::with_timeout(std::time::Duration::from_secs(20)).expect("a reqwest client");
    let response = client
        .send(request.body(Bytes::new()).expect("a request"))
        .await
        .expect("the upstream answers");
    Reply {
        status: response.status().as_u16(),
    }
}
