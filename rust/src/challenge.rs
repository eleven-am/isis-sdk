//! `WWW-Authenticate` challenges: formatting (RFC 6750, RFC 9449, RFC 9728) and parsing.

use std::collections::HashMap;
use std::time::Duration;

use http::HeaderMap;
use http::header::WWW_AUTHENTICATE;

use crate::error::OAuthError;

pub(crate) const SCHEME_BEARER: &str = "Bearer";
pub(crate) const SCHEME_DPOP: &str = "DPoP";
pub(crate) const CODE_USE_DPOP_NONCE: &str = "use_dpop_nonce";
pub(crate) const CODE_INVALID_TOKEN: &str = "invalid_token";
pub(crate) const CODE_INVALID_DPOP_PROOF: &str = "invalid_dpop_proof";
pub(crate) const CODE_INSUFFICIENT_SCOPE: &str = "insufficient_scope";

/// Formats a challenge: the scheme followed by its parameters as quoted strings. A parameter with
/// an empty value is left out.
pub(crate) fn format_challenge(scheme: &str, parameters: &[(&str, &str)]) -> String {
    let mut challenge = scheme.to_owned();
    let mut separator = " ";
    for (name, value) in parameters.iter().filter(|(_, value)| !value.is_empty()) {
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
        challenge.push_str(&format!("{separator}{name}=\"{escaped}\""));
        separator = ", ";
    }
    challenge
}

/// Reads the first Bearer or DPoP challenge that carries an `error` from the `WWW-Authenticate`
/// headers of a response.
///
/// Returns the error code, description and the `max_age` and `acr_values` of a step-up challenge,
/// or `None` when no such challenge is present.
pub fn parse_challenge(headers: &HeaderMap) -> Option<OAuthError> {
    headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .find_map(|line| {
            let (scheme, parameters) = split_challenge(line);
            let code = parameters.get("error").filter(|code| !code.is_empty())?;
            if !scheme.eq_ignore_ascii_case(SCHEME_BEARER)
                && !scheme.eq_ignore_ascii_case(SCHEME_DPOP)
            {
                return None;
            }
            let mut failure = OAuthError::new(
                code.clone(),
                parameters
                    .get("error_description")
                    .cloned()
                    .unwrap_or_default(),
            );
            failure.max_age = parameters
                .get("max_age")
                .and_then(|seconds| seconds.parse::<i64>().ok())
                .and_then(|seconds| u64::try_from(seconds).ok())
                .map(Duration::from_secs);
            failure.acr_values = parameters
                .get("acr_values")
                .map(|values| values.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_default();
            Some(failure)
        })
}

fn split_challenge(line: &str) -> (&str, HashMap<String, String>) {
    let trimmed = line.trim();
    let (scheme, rest) = trimmed.split_once(' ').unwrap_or((trimmed, ""));
    let mut parameters = HashMap::new();
    let mut rest = rest.trim();
    while !rest.is_empty() {
        let Some((name, remainder)) = rest.split_once('=') else {
            break;
        };
        let (value, remainder) = read_parameter_value(remainder);
        parameters.insert(name.trim().to_ascii_lowercase(), value);
        rest = remainder.trim_start_matches([',', ' ']);
    }
    (scheme, parameters)
}

fn read_parameter_value(text: &str) -> (String, &str) {
    let Some(quoted) = text.strip_prefix('"') else {
        let (value, remainder) = text.split_once(',').unwrap_or((text, ""));
        return (value.trim().to_owned(), remainder);
    };
    let mut value = String::new();
    let mut characters = quoted.char_indices();
    while let Some((index, character)) = characters.next() {
        match character {
            '\\' => {
                if let Some((_, escaped)) = characters.next() {
                    value.push(escaped);
                }
            }
            '"' => return (value, &quoted[index + 1..]),
            other => value.push(other),
        }
    }
    (value, "")
}
