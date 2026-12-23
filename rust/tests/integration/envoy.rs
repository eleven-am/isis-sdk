//! Reaching the stack through Envoy: the HTTP client, the issuer and plain requests.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{HeaderValue, Request};
use isis_sdk::{HttpClient, HttpError, Issuer, IssuerOptions, ReqwestClient};

use crate::stack::World;

const FIXTURE_HOST_SUFFIX: &str = ".sdk.test";

/// Routes requests for `*.sdk.test` hosts through Envoy with the original host kept in `Host`.
pub struct EnvoyClient {
    envoy: String,
    inner: ReqwestClient,
}

impl EnvoyClient {
    pub fn new(world: &World) -> Arc<Self> {
        Arc::new(Self {
            envoy: world.origins.envoy.trim_end_matches('/').to_owned(),
            inner: ReqwestClient::with_timeout(Duration::from_secs(20)).expect("a reqwest client"),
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

pub async fn issuer_over(world: &World, client: Arc<dyn HttpClient>) -> Issuer {
    let options = IssuerOptions::new()
        .http_client(client)
        .allow_insecure_requests();
    Issuer::discover(&world.origins.issuer, options)
        .await
        .expect("discovery through Envoy")
}

pub async fn issuer_for(world: &World) -> Issuer {
    issuer_over(world, EnvoyClient::new(world)).await
}

pub struct Reply {
    pub status: u16,
    pub challenge: String,
}

pub async fn get(url: &str, headers: &[(&str, &str)]) -> Reply {
    let mut request = Request::builder().method("GET").uri(url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let client = ReqwestClient::with_timeout(Duration::from_secs(20)).expect("a reqwest client");
    let response = client
        .send(request.body(Bytes::new()).expect("a request"))
        .await
        .expect("the server answers");
    Reply {
        status: response.status().as_u16(),
        challenge: response
            .headers()
            .get_all(http::header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|line| line.to_str().ok())
            .collect::<Vec<_>>()
            .join(", "),
    }
}

pub async fn send_through_envoy(
    world: &World,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Reply {
    let url = format!("{}{path}", world.origins.envoy.trim_end_matches('/'));
    let mut all = vec![("host", host)];
    all.extend_from_slice(headers);
    get(&url, &all).await
}
