//! The gate as a tower layer.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::future::BoxFuture;
use http::header::VARY;
use http::{Extensions, HeaderValue, Request, Response};
use tower::{Layer, Service};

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

/// Whether a request without an assertion is refused or passed on anonymously.
#[derive(Clone, Copy)]
enum Presence {
    Required,
    Optional,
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
            presence: Presence::Required,
        }
    }

    /// Wraps `gate` in a layer for a path where signing in is optional; see [`GateLayer`].
    pub fn optional(gate: Gate) -> Self {
        Self {
            presence: Presence::Optional,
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
            let verified = match presence {
                Presence::Required => gate.verify_request(&parts, peer).await.map(Some),
                Presence::Optional => gate.verify_request_optional(&parts, peer).await,
            };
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
            if matches!(presence, Presence::Optional) {
                response
                    .headers_mut()
                    .append(VARY, HeaderValue::from_static("Cookie, Authorization"));
            }
            Ok(response)
        })
    }
}
