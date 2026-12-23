//! The sign-in flow cookie.
//!
//! The state, nonce and PKCE verifier of a sign-in in progress travel in a sealed cookie
//! (AES-256-GCM, with the cookie name as associated data) so the application keeps no
//! server-side session for it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use http::header::{COOKIE, HeaderMap};
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::jose::b64;

pub(super) const COOKIE_NAME: &str = "__Host-isis_flow";
pub(super) const LIFETIME: Duration = Duration::from_secs(600);

/// A sign-in in progress.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Flow {
    pub(crate) state: String,
    pub(crate) nonce: String,
    pub(crate) verifier: String,
    pub(crate) return_to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_age: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) acr_values: Vec<String>,
    #[serde(rename = "exp")]
    pub(crate) expires: i64,
}

impl Flow {
    pub(super) fn expiry_after(now: SystemTime) -> i64 {
        let issued = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        i64::try_from(issued + LIFETIME.as_secs()).unwrap_or(i64::MAX)
    }
}

/// Seals and opens flows with the application's state key.
pub(super) struct Sealer {
    key: LessSafeKey,
}

impl Sealer {
    /// A sealer for `key`, which must not be all zero.
    pub(super) fn new(key: &[u8; 32]) -> Result<Self, Error> {
        if key.iter().all(|byte| *byte == 0) {
            return Err(Error::configuration(
                "state_key must be 32 random bytes, not the zero key",
            ));
        }
        let key = UnboundKey::new(&AES_256_GCM, key)
            .map_err(|_| Error::configuration("state_key is not usable"))?;
        Ok(Self {
            key: LessSafeKey::new(key),
        })
    }

    /// The cookie value for `flow`.
    pub(super) fn seal(&self, flow: &Flow) -> Result<String, Error> {
        let mut sealed =
            serde_json::to_vec(flow).map_err(|error| Error::configuration(error.to_string()))?;
        let mut nonce = [0_u8; NONCE_LEN];
        aws_lc_rs::rand::fill(&mut nonce)
            .map_err(|_| Error::configuration("the random number generator failed"))?;
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(COOKIE_NAME.as_bytes()),
                &mut sealed,
            )
            .map_err(|_| Error::configuration("the flow cookie cannot be sealed"))?;
        let mut cookie = nonce.to_vec();
        cookie.extend_from_slice(&sealed);
        Ok(b64::encode(cookie))
    }

    /// The flow in a cookie value; `None` when it is not one of ours, was altered or has expired.
    pub(super) fn open(&self, value: &str, now: SystemTime) -> Option<Flow> {
        let mut sealed = b64::decode_canonical(value)?;
        if sealed.len() < NONCE_LEN {
            return None;
        }
        let mut body = sealed.split_off(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(&sealed).ok()?;
        let plaintext = self
            .key
            .open_in_place(nonce, Aad::from(COOKIE_NAME.as_bytes()), &mut body)
            .ok()?;
        let flow: Flow = serde_json::from_slice(plaintext).ok()?;
        let seconds = i64::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
        (seconds <= flow.expires).then_some(flow)
    }
}

/// The `Set-Cookie` line that stores `value` for the lifetime of a sign-in, or clears the cookie
/// when `value` is empty.
pub(super) fn set_cookie_line(value: &str) -> String {
    let max_age = if value.is_empty() {
        0
    } else {
        LIFETIME.as_secs()
    };
    format!("{COOKIE_NAME}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax")
}

/// The value of the flow cookie in the `Cookie` headers.
pub(super) fn cookie_value(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == COOKIE_NAME).then_some(value))
}
