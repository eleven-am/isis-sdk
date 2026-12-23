//! The resource as a tower layer.

use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::future::BoxFuture;
use http::{Request, Response};
use tower::{Layer, Service};

use crate::resource::{Requirement, Resource};

/// A layer that verifies the access token of every request and checks its scope requirements.
///
/// A refused request is answered with [`Resource::refusal`] or [`Resource::refusal_for_scope`] and
/// never reaches the inner service. The response body type of the inner service must be buildable
/// from a `String`.
#[derive(Clone)]
pub struct ResourceLayer {
    resource: Arc<Resource>,
    requirements: Arc<[Requirement]>,
}

impl ResourceLayer {
    /// Wraps `resource` in a layer that also requires every one of `requirements`, checked in
    /// order; the first one a caller does not meet decides the refusal.
    pub fn new(resource: Resource, requirements: Vec<Requirement>) -> Self {
        Self {
            resource: Arc::new(resource),
            requirements: requirements.into(),
        }
    }
}

/// The service produced by [`ResourceLayer`].
#[derive(Clone)]
pub struct ResourceService<S> {
    resource: Arc<Resource>,
    requirements: Arc<[Requirement]>,
    inner: S,
}

impl<S> Layer<S> for ResourceLayer {
    type Service = ResourceService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ResourceService {
            resource: self.resource.clone(),
            requirements: self.requirements.clone(),
            inner,
        }
    }
}

impl<S, RequestBody, ResponseBody> Service<Request<RequestBody>> for ResourceService<S>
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
        let resource = self.resource.clone();
        let requirements = self.requirements.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let caller = match resource.verify(&parts).await {
                Ok(caller) => caller,
                Err(error) => {
                    let refusal = resource.refusal(&error, &parts);
                    return Ok(refusal.into_response().map(ResponseBody::from));
                }
            };
            if let Some(unmet) = requirements.iter().find(|need| !need.is_met_by(&caller)) {
                let refusal = resource.refusal_for_scope(unmet, &parts);
                return Ok(refusal.into_response().map(ResponseBody::from));
            }
            let mut request = Request::from_parts(parts, body);
            request.extensions_mut().insert(caller);
            inner.call(request).await
        })
    }
}
