//! The credential a request presents in its `Authorization` header.

use http::HeaderMap;
use http::header::AUTHORIZATION;

use crate::challenge::{SCHEME_BEARER, SCHEME_DPOP};
use crate::error::Error;

/// The authentication scheme of a presented credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Scheme {
    Bearer,
    Dpop,
}

impl Scheme {
    /// The scheme name as it appears in headers and challenges.
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Bearer => SCHEME_BEARER,
            Self::Dpop => SCHEME_DPOP,
        }
    }
}

/// An access token and the scheme it was presented with.
pub(super) struct Presented {
    pub(super) scheme: Scheme,
    pub(super) token: String,
}

impl Presented {
    /// Reads the `Authorization` header; anything but a Bearer or DPoP token is no credential.
    pub(super) fn read(headers: &HeaderMap) -> Result<Self, Error> {
        let line = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .trim();
        let (scheme, token) = line.split_once(' ').unwrap_or((line, ""));
        let token = token.trim();
        let scheme = if scheme.eq_ignore_ascii_case(SCHEME_BEARER) {
            Scheme::Bearer
        } else if scheme.eq_ignore_ascii_case(SCHEME_DPOP) {
            Scheme::Dpop
        } else {
            return Err(Error::NoCredential);
        };
        if token.is_empty() {
            return Err(Error::NoCredential);
        }
        Ok(Self {
            scheme,
            token: token.to_owned(),
        })
    }
}

/// The scheme of the credential in `headers`, Bearer when there is none.
pub(super) fn presented_scheme(headers: &HeaderMap) -> Scheme {
    Presented::read(headers).map_or(Scheme::Bearer, |presented| presented.scheme)
}

/// Whether `token` has the shape of a compact JWS: three non-empty base64url segments.
pub(super) fn is_compact_jws(token: &str) -> bool {
    let segments: Vec<&str> = token.split('.').collect();
    segments.len() == 3
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}
