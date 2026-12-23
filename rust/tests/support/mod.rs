//! Shared helpers of the conformance runners: vector loading, scripted HTTP clients, clocks and
//! the caller shape the vectors describe.

#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Request, Response};
use isis_sdk::{
    Caller, Clock, Credential, HttpClient, HttpError, Issuer, IssuerMetadata, IssuerOptions,
    Profile, StandardProfile, SubjectKind,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

pub fn spec_path(parts: &[&str]) -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("..");
    path.push("spec");
    path.extend(parts);
    path
}

pub fn decode_vectors<T: DeserializeOwned>(raw: &[u8]) -> Result<Vec<T>, String> {
    let vectors: Vec<T> = serde_json::from_slice(raw).map_err(|error| error.to_string())?;
    if vectors.is_empty() {
        return Err("the vector file has no entries".to_owned());
    }
    Ok(vectors)
}

pub fn read_vectors<T: DeserializeOwned>(parts: &[&str]) -> Vec<T> {
    let path = spec_path(parts);
    let raw = std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    decode_vectors(&raw).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

pub fn read_json<T: DeserializeOwned>(parts: &[&str]) -> T {
    let path = spec_path(parts);
    let raw = std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_slice(&raw).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

pub fn read_text(parts: &[&str]) -> String {
    std::fs::read_to_string(spec_path(parts)).expect("a readable vector file")
}

pub fn clock_at(unix_seconds: i64) -> Clock {
    let at =
        UNIX_EPOCH + Duration::from_secs(u64::try_from(unix_seconds).expect("a non-negative time"));
    Arc::new(move || at)
}

pub fn clock_at_rfc3339(text: &str) -> Clock {
    let at = time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .expect("an RFC 3339 time");
    clock_at(at.unix_timestamp())
}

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HumanShape {
    pub email: String,
    pub email_verified: bool,
    pub name: String,
    pub given_name: String,
    pub family_name: String,
    pub picture: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnedShape {
    pub name: String,
    pub slug: String,
    pub owner_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallerShape {
    pub subject: String,
    pub kind: String,
    pub credential: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub groups: Vec<String>,
    pub groups_stated: bool,
    pub person: Option<HumanShape>,
    pub service: Option<OwnedShape>,
    pub actor: String,
    pub token_id: String,
    pub expires: i64,
    pub auth_time: i64,
    pub acr: String,
}

fn seconds(time: Option<SystemTime>) -> i64 {
    time.map_or(0, |at| {
        at.duration_since(UNIX_EPOCH)
            .map_or(0, |since| i64::try_from(since.as_secs()).unwrap_or(0))
    })
}

pub fn shape_of(caller: &Caller) -> CallerShape {
    CallerShape {
        subject: caller.subject.clone(),
        kind: match caller.kind {
            SubjectKind::User => "user",
            SubjectKind::Service => "service",
        }
        .to_owned(),
        credential: caller.credential.as_str().to_owned(),
        client_id: caller.client_id.clone(),
        scopes: caller.scopes.clone(),
        groups: caller.groups.clone(),
        groups_stated: caller.groups_stated,
        person: caller.person.as_ref().map(|person| HumanShape {
            email: person.email.clone(),
            email_verified: person.email_verified,
            name: person.name.clone(),
            given_name: person.given_name.clone(),
            family_name: person.family_name.clone(),
            picture: person.picture.clone(),
        }),
        service: caller.service.as_ref().map(|service| OwnedShape {
            name: service.name.clone(),
            slug: service.slug.clone(),
            owner_id: service.owner_id.clone(),
        }),
        actor: caller.actor.clone(),
        token_id: caller.token_id.clone(),
        expires: seconds(caller.expires),
        auth_time: seconds(caller.auth_time),
        acr: caller.acr.clone(),
    }
}

pub fn payload_of(token: &str) -> Map<String, Value> {
    let segment = token.split('.').nth(1).expect("a compact token");
    let bytes = base64_decode(segment);
    serde_json::from_slice(&bytes).expect("a JSON payload")
}

pub fn base64_decode(segment: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .expect("base64url")
}

pub fn text(claims: &Map<String, Value>, name: &str) -> String {
    claims
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn number(claims: &Map<String, Value>, name: &str) -> i64 {
    claims
        .get(name)
        .and_then(Value::as_f64)
        .map_or(0, |value| value as i64)
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub fn expected_caller(claims: &Map<String, Value>, fallback: Credential) -> CallerShape {
    let credential = match text(claims, "credential").as_str() {
        "" => fallback.as_str().to_owned(),
        stated => stated.to_owned(),
    };
    let kind = text(claims, "subject_type");
    let actor = claims
        .get("act")
        .and_then(Value::as_object)
        .map(|act| text(act, "sub"))
        .unwrap_or_default();
    let (person, service) = if kind == "service" {
        (
            None,
            Some(OwnedShape {
                name: text(claims, "service_name"),
                slug: text(claims, "service_slug"),
                owner_id: text(claims, "owner_id"),
            }),
        )
    } else {
        let person = HumanShape {
            email: text(claims, "email"),
            email_verified: claims
                .get("email_verified")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            name: text(claims, "name"),
            given_name: text(claims, "given_name"),
            family_name: text(claims, "family_name"),
            picture: text(claims, "picture"),
        };
        let empty = HumanShape {
            email: String::new(),
            email_verified: false,
            name: String::new(),
            given_name: String::new(),
            family_name: String::new(),
            picture: String::new(),
        };
        ((person != empty).then_some(person), None)
    };
    CallerShape {
        subject: text(claims, "sub"),
        kind: if kind.is_empty() {
            "user".to_owned()
        } else {
            kind
        },
        credential,
        client_id: text(claims, "client_id"),
        scopes: text(claims, "scope")
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
        groups: string_list(claims.get("groups")),
        groups_stated: claims.contains_key("groups"),
        person,
        service,
        actor,
        token_id: text(claims, "jti"),
        expires: number(claims, "exp"),
        auth_time: number(claims, "auth_time"),
        acr: text(claims, "acr"),
    }
}

pub fn vector_code(error: &isis_sdk::Error) -> String {
    use isis_sdk::{Error, TokenFailure};
    match error {
        Error::InvalidToken { failure, .. } => match failure {
            TokenFailure::DisallowedAlgorithm => "disallowed_alg",
            TokenFailure::WrongType => "wrong_typ",
            TokenFailure::BadSignature => "bad_signature",
            TokenFailure::WrongAudience => "wrong_aud",
            TokenFailure::WrongIssuer => "wrong_iss",
            TokenFailure::Expired => "expired",
            TokenFailure::NotYetValid => "not_yet_valid",
            TokenFailure::Malformed => "malformed",
            other => return format!("unclassified: {other}"),
        }
        .to_owned(),
        Error::IssuerMismatch(_) => "wrong_iss".to_owned(),
        Error::NonceMismatch => "malformed".to_owned(),
        other => format!("unclassified: {other}"),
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDefinition {
    pub claim_set: String,
    pub algorithms: Option<Vec<String>>,
    pub advertised_algorithms: Option<Vec<String>>,
    pub access_token_types: Option<Vec<String>>,
    #[serde(default)]
    pub assertion_type: String,
    #[serde(default)]
    pub assertion_header: String,
    pub groups_claim: Option<Vec<String>>,
    pub audience: String,
    pub issuer: String,
}

impl ProfileDefinition {
    /// The profile the definition describes.
    pub fn profile(&self) -> Profile {
        if self.claim_set == "isis" {
            return Profile::isis();
        }
        Profile::standard(StandardProfile {
            algorithms: self.algorithms.clone(),
            access_token_types: self.access_token_types.clone(),
            assertion_type: self.assertion_type.clone(),
            assertion_header: self.assertion_header.clone(),
            groups_claim: self.groups_claim.clone(),
            ..StandardProfile::default()
        })
        .expect("a buildable profile")
    }

    /// An issuer for the definition whose keys are the vector keys, whose clock stands at `at`
    /// and whose HTTP client is `client`; `endpoints` may add endpoints to its metadata.
    pub fn issuer_over(
        &self,
        at: i64,
        client: Arc<dyn HttpClient>,
        endpoints: impl FnOnce(&mut IssuerMetadata),
    ) -> Issuer {
        let mut metadata = IssuerMetadata {
            issuer: self.issuer.clone(),
            jwks_uri: "https://idp.example.test/jwks".to_owned(),
            token_endpoint: "https://idp.example.test/token".to_owned(),
            authorization_endpoint: "https://idp.example.test/authorize".to_owned(),
            signing_algorithms: self.advertised_algorithms.clone().unwrap_or_default(),
            ..IssuerMetadata::default()
        };
        endpoints(&mut metadata);
        Issuer::new(
            metadata,
            IssuerOptions::new()
                .http_client(client)
                .profile(self.profile())
                .leeway(Duration::from_secs(30))
                .clock(clock_at(at)),
        )
        .expect("an issuer")
    }

    /// An issuer for the definition that serves the vector keys and nothing else.
    pub fn issuer(&self, at: i64) -> Issuer {
        let keys: Value = read_json(&["profiles", "v1", "jwks.json"]);
        self.issuer_over(
            at,
            ScriptedClient::new(move |_| (200, keys.clone())),
            |_| {},
        )
    }
}
