//! Reading the groups claim along a profile's claim path.

use serde_json::{Map, Value};

use crate::error::Error;

/// Reads the groups at `path` of `payload`; the flag says whether the claim was present.
///
/// A missing claim or a `null` anywhere along the path gives no groups and `false`. A value that
/// is not an object before the end of the path, or a final value that is not a list of strings
/// (or, when `accepts_single`, a single string), is malformed.
pub(crate) fn groups_at(
    payload: &Map<String, Value>,
    path: &[String],
    accepts_single: bool,
) -> Result<(Vec<String>, bool), Error> {
    let mut current = Some(Value::Object(payload.clone()));
    for name in path {
        let Some(value) = current.filter(|value| !value.is_null()) else {
            return Ok((Vec::new(), false));
        };
        let Value::Object(mut members) = value else {
            return Err(Error::malformed(format!(
                "groups claim {name:?} is not reachable through an object"
            )));
        };
        current = members.remove(name);
    }
    let Some(value) = current.filter(|value| !value.is_null()) else {
        return Ok((Vec::new(), false));
    };
    if accepts_single && let Value::String(single) = &value {
        return Ok((vec![single.clone()], true));
    }
    let not_a_list = || Error::malformed("the groups claim is not a list of names");
    let Value::Array(members) = value else {
        return Err(not_a_list());
    };
    let groups = members
        .into_iter()
        .map(|member| match member {
            Value::String(name) => Ok(name),
            _ => Err(not_a_list()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((groups, true))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde::Deserialize;
    use serde_json::{Map, Value};

    use super::groups_at;

    #[derive(Deserialize)]
    struct Expected {
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default)]
        stated: bool,
        #[serde(default)]
        error: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Case {
        name: String,
        claim_set: String,
        claims: Map<String, Value>,
        path: Vec<String>,
        expected: Expected,
    }

    #[test]
    fn groups_are_read_along_the_claim_path() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../spec/profiles/v1/groups.json");
        let cases: Vec<Case> =
            serde_json::from_slice(&std::fs::read(path).expect("the groups vectors"))
                .expect("valid vectors");
        assert!(!cases.is_empty());
        for case in cases {
            let outcome = groups_at(&case.claims, &case.path, case.claim_set == "standard");
            if case.expected.error.is_empty() {
                assert_eq!(
                    outcome.expect(&case.name),
                    (case.expected.groups, case.expected.stated),
                    "{}",
                    case.name
                );
            } else {
                assert!(
                    outcome.expect_err(&case.name).is_invalid_token(),
                    "{}",
                    case.name
                );
            }
        }
    }
}
