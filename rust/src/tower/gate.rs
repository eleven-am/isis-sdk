//! The gate as a tower layer.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::future::BoxFuture;
use http::header::VARY;
use http::request::Parts;
use http::{Extensions, HeaderMap, HeaderValue, Request, Response};
use tower::{Layer, Service};

use crate::Caller;
use crate::error::Error;
use crate::gate::Gate;

/// A layer that verifies the gate assertion of every request.
///
/// [`GateLayer::new`] requires an assertion. [`GateLayer::optional`] also lets a request with no
/// assertion through, without a [`Caller`](crate::Caller) in its extensions, and adds
/// `Vary: Cookie, Authorization` to every response. A present assertion is verified the same way in
/// both, so an invalid one is never anonymous.
///
/// A refused request is answered with [`Gate::refusal`] and never reaches the inner service. The
/// response body type of the inner service must be buildable from a `String`.
///
/// The peer address a gate with trusted proxies checks is read by a [`PeerExtractor`] from the
/// request extensions; without a peer the request is refused. By default the extractor reads a bare
/// [`SocketAddr`], which the server in front of the layer must insert. axum inserts
/// `ConnectInfo<SocketAddr>` instead (serve with `into_make_service_with_connect_info`), so read that:
///
/// ```ignore
/// GateLayer::new(gate).with_peer_extractor(|extensions| {
///     extensions
///         .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
///         .map(|connection| connection.0.ip())
/// })
/// ```
#[derive(Clone)]
pub struct GateLayer {
    gate: Arc<Gate>,
    peer_of: PeerExtractor,
    presence: Presence,
}

/// Credential headers every optional response varies on, because the same URL answers a member and
/// an anonymous visitor differently.
const VARY_ON_CREDENTIALS: [&str; 2] = ["Cookie", "Authorization"];

/// How a request is verified and which headers its response varies on.
#[derive(Clone, Copy)]
struct Presence {
    verify: Verification,
    varies: &'static [&'static str],
}

impl Presence {
    /// A request without an assertion is refused, and the response varies on nothing.
    const REQUIRED: Self = Self {
        verify: verify_required,
        varies: &[],
    };

    /// A request without an assertion is anonymous, and the response varies on the credentials.
    const OPTIONAL: Self = Self {
        verify: verify_optional,
        varies: &VARY_ON_CREDENTIALS,
    };
}

type Verification =
    for<'a> fn(&'a Gate, &'a Parts, Option<IpAddr>) -> BoxFuture<'a, Result<Option<Caller>, Error>>;

fn verify_required<'a>(
    gate: &'a Gate,
    parts: &'a Parts,
    peer: Option<IpAddr>,
) -> BoxFuture<'a, Result<Option<Caller>, Error>> {
    Box::pin(async move { gate.verify_request(parts, peer).await.map(Some) })
}

fn verify_optional<'a>(
    gate: &'a Gate,
    parts: &'a Parts,
    peer: Option<IpAddr>,
) -> BoxFuture<'a, Result<Option<Caller>, Error>> {
    Box::pin(gate.verify_request_optional(parts, peer))
}

/// Makes `Vary` list each of `names`, as one header value that keeps what the inner service
/// already listed. Nothing changes when every name is listed or a `*` already varies on everything.
fn merge_vary(headers: &mut HeaderMap, names: &[&str]) {
    let mut listed: Vec<String> = headers
        .get_all(VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_owned())
        .filter(|token| !token.is_empty())
        .collect();
    if listed.iter().any(|token| token == "*") {
        return;
    }
    let before = listed.len();
    for name in names {
        if !listed.iter().any(|token| token.eq_ignore_ascii_case(name)) {
            listed.push((*name).to_owned());
        }
    }
    if listed.len() == before {
        return;
    }
    if let Ok(value) = HeaderValue::from_str(&listed.join(", ")) {
        headers.insert(VARY, value);
    }
}

/// Reads the address of the connecting peer from the extensions of a request.
pub type PeerExtractor = fn(&Extensions) -> Option<IpAddr>;

fn bare_socket_address(extensions: &Extensions) -> Option<IpAddr> {
    extensions.get::<SocketAddr>().map(SocketAddr::ip)
}

impl GateLayer {
    /// Wraps `gate` in a layer that reads the peer from a bare [`SocketAddr`] extension.
    pub fn new(gate: Gate) -> Self {
        Self {
            gate: Arc::new(gate),
            peer_of: bare_socket_address,
            presence: Presence::REQUIRED,
        }
    }

    /// Wraps `gate` in a layer for a path where signing in is optional; see [`GateLayer`].
    pub fn optional(gate: Gate) -> Self {
        Self {
            presence: Presence::OPTIONAL,
            ..Self::new(gate)
        }
    }

    /// Reads the peer address with `peer_of` instead of from a bare [`SocketAddr`] extension.
    pub fn with_peer_extractor(mut self, peer_of: PeerExtractor) -> Self {
        self.peer_of = peer_of;
        self
    }
}

/// The service produced by [`GateLayer`].
#[derive(Clone)]
pub struct GateService<S> {
    gate: Arc<Gate>,
    peer_of: PeerExtractor,
    presence: Presence,
    inner: S,
}

impl<S> Layer<S> for GateLayer {
    type Service = GateService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GateService {
            gate: self.gate.clone(),
            peer_of: self.peer_of,
            presence: self.presence,
            inner,
        }
    }
}

impl<S, RequestBody, ResponseBody> Service<Request<RequestBody>> for GateService<S>
where
    S: Service<Request<RequestBody>, Response = Response<ResponseBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    RequestBody: Send + 'static,
    ResponseBody: From<String> + 'static,
{
    type Response = Response<ResponseBody>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, request: Request<RequestBody>) -> Self::Future {
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        let gate = self.gate.clone();
        let peer_of = self.peer_of;
        let presence = self.presence;
        Box::pin(async move {
            let peer = peer_of(request.extensions());
            let (parts, body) = request.into_parts();
            let verified = (presence.verify)(&gate, &parts, peer).await;
            let mut response = match verified {
                Ok(caller) => {
                    let mut request = Request::from_parts(parts, body);
                    if let Some(caller) = caller {
                        request.extensions_mut().insert(caller);
                    }
                    inner.call(request).await?
                }
                Err(error) => gate.refusal(&error).into_response().map(ResponseBody::from),
            };
            merge_vary(response.headers_mut(), presence.varies);
            Ok(response)
        })
    }
}
