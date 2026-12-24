//! Typed reads of the members of a claim set.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use crate::error::Error;

/// A string member; absent or `null` reads as empty and any other type is malformed.
pub(crate) fn text(payload: &Map<String, Value>, name: &str) -> Result<String, Error> {
    match payload.get(name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(Error::malformed(format!("{name} must be a string"))),
    }
}

/// A list-of-strings member; absent or `null` reads as empty and anything else is malformed.
pub(crate) fn text_list(payload: &Map<String, Value>, name: &str) -> Result<Vec<String>, Error> {
    match payload.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(members)) => members
            .iter()
            .map(|member| match member {
                Value::String(item) => Ok(item.clone()),
                _ => Err(Error::malformed(format!(
                    "{name} must be a list of strings"
                ))),
            })
            .collect(),
        Some(_) => Err(Error::malformed(format!(
            "{name} must be a list of strings"
        ))),
    }
}

pub(crate) fn numeric_date(payload: &Map<String, Value>, name: &str) -> Result<Option<f64>, Error> {
    match payload.get(name) {
        None => Ok(None),
        Some(Value::Number(value)) => Ok(value.as_f64().filter(|seconds| *seconds != 0.0)),
        Some(_) => Err(Error::malformed(format!("{name} must be a number"))),
    }
}

pub(crate) fn email_verified(payload: &Map<String, Value>) -> Result<bool, Error> {
    match payload.get("email_verified") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        Some(Value::String(flag)) if flag == "true" => Ok(true),
        Some(Value::String(flag)) if flag == "false" => Ok(false),
        Some(_) => Err(Error::malformed("email_verified must be a boolean")),
    }
}

pub(crate) fn nested_text(
    payload: &Map<String, Value>,
    claim: &str,
    member: &str,
) -> Result<String, Error> {
    match payload.get(claim) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::Object(inner)) => text(inner, member),
        Some(_) => Err(Error::malformed(format!("{claim} must be an object"))),
    }
}

/// Converts seconds since the Unix epoch, with millisecond precision, to a point in time.
pub(crate) fn from_unix_seconds(seconds: f64) -> Option<SystemTime> {
    if !seconds.is_finite() || seconds.abs() > 1e12 {
        return None;
    }
    let offset = Duration::from_millis((seconds.abs() * 1000.0) as u64);
    if seconds >= 0.0 {
        UNIX_EPOCH.checked_add(offset)
    } else {
        UNIX_EPOCH.checked_sub(offset)
    }
}

pub(crate) fn instant(seconds: Option<f64>) -> Result<Option<SystemTime>, Error> {
    seconds
        .map(|seconds| {
            from_unix_seconds(seconds)
                .ok_or_else(|| Error::malformed("a time claim is out of range"))
        })
        .transpose()
}

pub(crate) fn present(value: &Option<Value>) -> Option<&Value> {
    value.as_ref().filter(|value| !value.is_null())
}

pub(crate) fn fields(scopes: &str) -> Vec<String> {
    scopes.split_whitespace().map(str::to_owned).collect()
}

pub(crate) fn named_scopes(claim: &str, value: &Value) -> Result<Vec<String>, Error> {
    let Value::Array(members) = value else {
        return Err(Error::malformed(format!(
            "{claim} is neither a list nor a string"
        )));
    };
    members
        .iter()
        .map(|member| match member {
            Value::String(scope) => Ok(scope.clone()),
            _ => Err(Error::malformed(format!(
                "{claim} holds a member that is not a string"
            ))),
        })
        .collect()
}
