//! The shared reading of a response from a protected resource of isis.

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Response, StatusCode};

use crate::challenge::parse_challenge;
use crate::endpoint::ErrorBody;
use crate::error::{Error, OAuthError};

const JSON_MEDIA_TYPE: &str = "application/json";

/// Checks a response from a protected resource before its body is read. Any status but 200 is
/// returned as an [`Error::OAuth`] with that status: the challenge in `WWW-Authenticate` when
/// there is one, else the OAuth error body with a non-empty `error`, else the code
/// `invalid_response`. A 200 that is not `application/json` is `invalid_response` too. `name`
/// says which resource, for error text.
pub(crate) fn require_json(response: &Response<Bytes>, name: &str) -> Result<(), Error> {
    let status = response.status();
    if status != StatusCode::OK {
        return Err(Error::OAuth(refusal(response, name)));
    }
    let media_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|media| media.trim().to_ascii_lowercase());
    if media_type.as_deref() != Some(JSON_MEDIA_TYPE) {
        return Err(Error::OAuth(OAuthError {
            status: status.as_u16(),
            ..OAuthError::new(
                "invalid_response",
                format!("the {name} response is not JSON"),
            )
        }));
    }
    Ok(())
}

fn refusal(response: &Response<Bytes>, name: &str) -> OAuthError {
    let mut failure = parse_challenge(response.headers()).unwrap_or_else(|| {
        match serde_json::from_slice::<ErrorBody>(response.body()) {
            Ok(body) if !body.error.is_empty() => {
                OAuthError::new(body.error, body.error_description)
            }
            _ => OAuthError::new(
                "invalid_response",
                format!(
                    "the {name} request was refused without a challenge or an OAuth error body"
                ),
            ),
        }
    });
    failure.status = response.status().as_u16();
    failure
}
