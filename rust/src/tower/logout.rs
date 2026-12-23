//! Back-channel logout as a tower service.

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Request, Response};
use tower::Service;

use crate::app::{App, LogoutNotice};

type Handler = dyn Fn(LogoutNotice) -> BoxFuture<'static, bool> + Send + Sync;

/// A service that answers back-channel logout requests for an [`App`].
///
/// Each verified notice goes to the handler, which resolves to whether it was processed; `false`
/// is answered with a 500 so the issuer retries.
#[derive(Clone)]
pub struct BackChannelLogout {
    app: Arc<App>,
    handler: Arc<Handler>,
}

impl BackChannelLogout {
    /// A service that passes the notices of `app` to `handler`.
    pub fn new<F, Fut>(app: App, handler: F) -> Self
    where
        F: Fn(LogoutNotice) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        Self {
            app: Arc::new(app),
            handler: Arc::new(move |notice| Box::pin(handler(notice))),
        }
    }
}

impl Service<Request<Bytes>> for BackChannelLogout {
    type Response = Response<String>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Bytes>) -> Self::Future {
        let (app, handler) = (self.app.clone(), self.handler.clone());
        Box::pin(async move {
            Ok(app
                .back_channel_logout(request, |notice| async move {
                    if handler(notice).await {
                        Ok(())
                    } else {
                        Err(())
                    }
                })
                .await)
        })
    }
}
