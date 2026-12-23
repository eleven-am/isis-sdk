//! The HTTP response an application sends for a refused request.

use http::{HeaderValue, Response, StatusCode, header::WWW_AUTHENTICATE};

/// A refusal: a status and the `WWW-Authenticate` challenge lines to send with it.
///
/// Framework-neutral; [`Refusal::into_response`] turns it into an [`http::Response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The HTTP status to answer with.
    pub status: StatusCode,
    /// The `WWW-Authenticate` header lines, one per challenge; empty for a gate.
    pub challenges: Vec<String>,
}

impl Refusal {
    pub(crate) fn new(status: StatusCode, challenges: Vec<String>) -> Self {
        Self { status, challenges }
    }

    /// The response to send: the status, one `WWW-Authenticate` header per challenge and the
    /// status text as the body.
    pub fn into_response(self) -> Response<String> {
        let mut response = Response::new(format!(
            "{}\n",
            self.status.canonical_reason().unwrap_or("")
        ));
        *response.status_mut() = self.status;
        for challenge in &self.challenges {
            if let Ok(value) = HeaderValue::from_str(challenge) {
                response.headers_mut().append(WWW_AUTHENTICATE, value);
            }
        }
        response
    }
}
