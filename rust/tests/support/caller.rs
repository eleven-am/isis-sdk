//! The caller shape the vectors describe, and the codes errors map to.

use std::time::{SystemTime, UNIX_EPOCH};

use isis_sdk::{Caller, Credential, SubjectKind};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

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
    #[serde(default)]
    pub credential_expires: i64,
    pub auth_time: i64,
    pub acr: String,
    #[serde(default)]
    pub amr: Vec<String>,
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
        credential_expires: seconds(caller.credential_expires),
        auth_time: seconds(caller.auth_time),
        acr: caller.acr.clone(),
        amr: caller.amr.clone(),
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
        credential_expires: number(claims, "credential_exp"),
        auth_time: number(claims, "auth_time"),
        acr: text(claims, "acr"),
        amr: string_list(claims.get("amr")),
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
