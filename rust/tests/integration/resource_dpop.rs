//! A DPoP-bound token verified by a resource behind a TLS-terminating proxy, locally and by
//! introspection, and what the resource does with a replay.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Extension;
use axum::response::Response;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::header::{AUTHORIZATION, HOST};
use http::{HeaderMap, HeaderValue, Request};
use isis_sdk::tower::ResourceLayer;
use isis_sdk::{
    Caller, ClientAuth, HttpClient, HttpError, Introspection, Requirement, ReqwestClient,
    ResourceConfig, ServiceConfig, SigningKey, SubjectKind,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

use crate::envoy::{EnvoyClient, issuer_over};
use crate::stack::{World, stack};

struct Proxy {
    public_host: String,
    backend: String,
    envoy: Arc<EnvoyClient>,
    forwarded: Mutex<Option<HeaderMap>>,
}

impl HttpClient for Proxy {
    fn send(
        &self,
        request: Request<Bytes>,
    ) -> BoxFuture<'_, Result<http::Response<Bytes>, HttpError>> {
        let host = request.uri().authority().map(ToString::to_string);
        if host.as_deref() != Some(self.public_host.as_str()) {
            return self.envoy.send(request);
        }
        let (mut parts, body) = request.into_parts();
        *self.forwarded.lock().expect("the forwarded headers") = Some(parts.headers.clone());
        let path = parts
            .uri
            .path_and_query()
            .map(ToString::to_string)
            .unwrap_or_default();
        parts.uri = format!("http://{}{path}", self.backend)
            .parse()
            .expect("a backend URL");
        parts.headers.insert(
            HOST,
            HeaderValue::from_str(&self.public_host).expect("a host header"),
        );
        let client = ReqwestClient::with_timeout(Duration::from_secs(20)).expect("a client");
        Box::pin(async move { client.send(Request::from_parts(parts, body)).await })
    }
}

async fn observe(
    Extension(caller): Extension<Caller>,
    sender: Extension<UnboundedSender<Caller>>,
) -> Response {
    let _ = sender.send(caller);
    Response::new(Body::empty())
}

async fn replay(backend: &str, headers: &HeaderMap, scheme: Option<&str>) -> (u16, String) {
    let mut request = Request::get(format!("http://{backend}/api/things"))
        .body(Bytes::new())
        .expect("a request");
    *request.headers_mut() = headers.clone();
    request.headers_mut().insert(
        HOST,
        headers
            .get(HOST)
            .cloned()
            .unwrap_or(HeaderValue::from_static("")),
    );
    if let Some(scheme) = scheme {
        let token = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .map_or("", |(_, token)| token)
            .to_owned();
        request.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("{scheme} {token}")).expect("a header"),
        );
    }
    let response = ReqwestClient::with_timeout(Duration::from_secs(20))
        .expect("a client")
        .send(request)
        .await
        .expect("the backend answers");
    let challenge = response
        .headers()
        .get(http::header::WWW_AUTHENTICATE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    (response.status().as_u16(), challenge)
}

async fn scenario(world: &World, introspect: bool) {
    let vault = &world.resources.vault;
    let public_host = vault.uri.split('/').nth(2).expect("a host").to_owned();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a backend listener");
    let backend = listener.local_addr().expect("an address").to_string();
    let proxy = Arc::new(Proxy {
        public_host,
        backend: backend.clone(),
        envoy: EnvoyClient::new(world),
        forwarded: Mutex::default(),
    });
    let issuer = issuer_over(world, proxy.clone()).await;
    let mut config = ResourceConfig::new(&vault.uri);
    if introspect {
        config = config.introspection(Introspection {
            client_id: vault.client_id.clone(),
            auth: ClientAuth::Secret(vault.client_secret.clone()),
        });
    }
    let scope = world.scope("things.read");
    let resource = issuer.resource(config).expect("a resource");
    let (sender, mut callers) = unbounded_channel::<Caller>();
    let router = Router::new()
        .fallback(observe)
        .layer(Extension(sender))
        .layer(ResourceLayer::new(
            resource,
            vec![Requirement::scopes([scope.clone()])],
        ));
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("the backend serves");
    });

    let secret = &world.services.secret;
    let service = issuer
        .service(
            ServiceConfig::new(
                &secret.client_id,
                ClientAuth::Secret(secret.client_secret.clone()),
            )
            .dpop_key(SigningKey::generate_es256().expect("a key")),
        )
        .expect("a service");
    let response = service
        .client(&vault.uri, std::slice::from_ref(&scope))
        .send(
            Request::get(format!("{}/things", vault.uri))
                .body(Bytes::new())
                .expect("a request"),
        )
        .await
        .expect("a response");
    assert_eq!(response.status(), 200);
    let caller = callers
        .recv()
        .await
        .expect("the resource admitted the call");
    assert_eq!(caller.kind, SubjectKind::Service);
    assert_eq!(caller.client_id, secret.client_id);

    let headers = proxy
        .forwarded
        .lock()
        .expect("the forwarded headers")
        .clone()
        .expect("the proxy saw the request");
    let (status, challenge) = replay(&backend, &headers, None).await;
    assert_eq!(status, 401);
    assert!(
        challenge.contains("invalid_dpop_proof"),
        "replayed proof: {challenge}"
    );
    let (status, challenge) = replay(&backend, &headers, Some("Bearer")).await;
    assert_eq!(status, 401);
    assert!(challenge.contains("invalid_token"), "bearer: {challenge}");
}

#[tokio::test]
async fn a_dpop_bound_token_is_verified_locally_behind_a_tls_terminating_proxy() {
    let Some(stack) = stack() else { return };
    scenario(&stack.world, false).await;
}

#[tokio::test]
async fn a_dpop_bound_token_is_verified_by_introspection_behind_a_tls_terminating_proxy() {
    let Some(stack) = stack() else { return };
    scenario(&stack.world, true).await;
}
