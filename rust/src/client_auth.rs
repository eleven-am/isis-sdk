//! How the application proves its identity to the token and introspection endpoints.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde_json::json;

use crate::error::Error;
use crate::form::{Form, escape};
use crate::jose::SigningKey;
use crate::jose::alg::SigAlg;
use crate::jose::random::random_token;

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const ASSERTION_LIFETIME: Duration = Duration::from_secs(60);
const ASSERTION_ALGORITHMS: [SigAlg; 2] = [SigAlg::Rs256, SigAlg::Es256];

/// How a client authenticates to the issuer's endpoints.
///
/// A client secret is sent with `client_secret_basic`, or with `client_secret_post` when the
/// issuer advertises only that method under a standards profile. A signing key sends a
/// `private_key_jwt` assertion signed with RS256 (RSA keys) or ES256 (P-256 keys).
pub enum ClientAuth {
    /// A shared secret.
    Secret(String),
    /// A private key.
    PrivateKey(SigningKey),
    /// A public client, which has no credential.
    Public,
}

impl fmt::Debug for ClientAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Secret(_) => "ClientAuth::Secret(..)",
            Self::PrivateKey(_) => "ClientAuth::PrivateKey(..)",
            Self::Public => "ClientAuth::Public",
        })
    }
}

/// The parts of an endpoint request that client authentication writes to.
pub(crate) struct ClientRequest<'request> {
    pub(crate) client_id: &'request str,
    pub(crate) audience: &'request str,
    pub(crate) now: SystemTime,
    pub(crate) post_secret: bool,
    pub(crate) form: &'request mut Form,
    pub(crate) headers: &'request mut HeaderMap,
}

impl ClientAuth {
    /// Whether the client has a credential an endpoint can verify.
    pub(crate) fn is_confidential(&self) -> bool {
        !matches!(self, Self::Public)
    }

    /// Checks that the credential is usable.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Secret(secret) if secret.is_empty() => {
                Err(Error::configuration("a client secret is required"))
            }
            Self::PrivateKey(key) if !ASSERTION_ALGORITHMS.contains(&key.algorithm()) => Err(
                Error::configuration("client assertions are signed with RSA or P-256 keys"),
            ),
            _ => Ok(()),
        }
    }

    /// Writes the credential into `request`.
    pub(crate) fn apply(&self, request: ClientRequest<'_>) -> Result<(), Error> {
        match self {
            Self::Public => Ok(()),
            Self::Secret(secret) if request.post_secret => {
                request
                    .form
                    .insert("client_secret".to_owned(), secret.clone());
                Ok(())
            }
            Self::Secret(secret) => {
                let credentials = format!("{}:{}", escape(request.client_id), escape(secret));
                let line = format!("Basic {}", STANDARD.encode(credentials));
                let value = HeaderValue::from_str(&line)
                    .map_err(|_| Error::configuration("the client credentials are not a header"))?;
                request.headers.insert(AUTHORIZATION, value);
                Ok(())
            }
            Self::PrivateKey(key) => {
                let assertion = assertion(key, &request)?;
                request.form.insert(
                    "client_assertion_type".to_owned(),
                    ASSERTION_TYPE.to_owned(),
                );
                request
                    .form
                    .insert("client_assertion".to_owned(), assertion);
                Ok(())
            }
        }
    }
}

/// A `private_key_jwt` assertion for `request`, valid for one minute.
fn assertion(key: &SigningKey, request: &ClientRequest<'_>) -> Result<String, Error> {
    let issued_at = request
        .now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    key.sign_jws(
        "JWT",
        false,
        &json!({
            "iss": request.client_id,
            "sub": request.client_id,
            "aud": request.audience,
            "jti": random_token(),
            "iat": issued_at,
            "nbf": issued_at,
            "exp": issued_at + ASSERTION_LIFETIME.as_secs(),
        }),
    )
}
