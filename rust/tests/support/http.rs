//! Scripted HTTP clients and request capture.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Request, Response};
use isis_sdk::{HttpClient, HttpError};
use serde_json::Value;

pub type Script = dyn Fn(&Request<Bytes>) -> (u16, Value) + Send + Sync;

pub struct ScriptedClient {
    script: Box<Script>,
    pub requests: Mutex<Vec<String>>,
}

impl ScriptedClient {
    pub fn new(
        script: impl Fn(&Request<Bytes>) -> (u16, Value) + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            script: Box::new(script),
            requests: Mutex::new(Vec::new()),
        })
    }

    pub fn requested(&self) -> Vec<String> {
        self.requests.lock().expect("the request log").clone()
    }
}

impl HttpClient for ScriptedClient {
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, HttpError>> {
        self.requests
            .lock()
            .expect("the request log")
            .push(request.uri().to_string());
        let (status, body) = (self.script)(&request);
        let response = Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Bytes::from(body.to_string()))
            .expect("a response");
        Box::pin(std::future::ready(Ok(response)))
    }
}

pub type Sent = Vec<(http::HeaderMap, Bytes)>;

pub fn capture(sent: &Arc<Mutex<Sent>>, request: &Request<Bytes>) {
    sent.lock()
        .expect("the sent log")
        .push((request.headers().clone(), request.body().clone()));
}

pub fn form_of(body: &Bytes) -> std::collections::HashMap<String, String> {
    url_pairs(std::str::from_utf8(body).expect("a text form"))
}

fn url_pairs(text: &str) -> std::collections::HashMap<String, String> {
    form_urlencoded::parse(text.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}
