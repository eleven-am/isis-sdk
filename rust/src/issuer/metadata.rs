//! The issuer metadata the SDK reads from discovery or from the caller.

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::profile::Profile;

/// The members of an OpenID Connect discovery or RFC 8414 metadata document the SDK uses.
///
/// Every member defaults to empty. [`Issuer::new`](super::Issuer::new) takes one directly when
/// discovery is not wanted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IssuerMetadata {
    /// The issuer identifier, compared exactly with the `iss` claim.
    pub issuer: String,
    /// The URL of the JSON Web Key Set.
    pub jwks_uri: String,
    /// The token endpoint.
    pub token_endpoint: String,
    /// CIBA approval creation endpoint.
    pub backchannel_authentication_endpoint: String,
    /// CIBA delivery modes advertised by the issuer.
    pub backchannel_token_delivery_modes_supported: Vec<String>,
    /// The introspection endpoint (RFC 7662).
    pub introspection_endpoint: String,
    /// The authorization endpoint.
    pub authorization_endpoint: String,
    /// The RP-initiated logout endpoint.
    pub end_session_endpoint: String,
    /// The UserInfo endpoint.
    pub userinfo_endpoint: String,
    /// Whether authorization responses carry the `iss` parameter (RFC 9207).
    #[serde(rename = "authorization_response_iss_parameter_supported")]
    pub issuer_parameter: bool,
    /// The signing algorithms the issuer advertises for ID tokens.
    #[serde(rename = "id_token_signing_alg_values_supported")]
    pub signing_algorithms: Vec<String>,
    /// The client authentication methods of the token endpoint.
    #[serde(rename = "token_endpoint_auth_methods_supported")]
    pub token_endpoint_auth_methods: Vec<String>,
    /// The client authentication methods of the introspection endpoint.
    #[serde(rename = "introspection_endpoint_auth_methods_supported")]
    pub introspection_endpoint_auth_methods: Vec<String>,
}

/// Whether `address` uses the `https` scheme.
pub(crate) fn uses_https(address: &str) -> bool {
    address
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
}

pub(crate) fn insecure_address(name: &str) -> Error {
    Error::configuration(format!(
        "{name} must use https unless insecure requests are allowed"
    ))
}

impl IssuerMetadata {
    /// Checks the members every issuer needs.
    pub(crate) fn require(&self) -> Result<(), Error> {
        if self.issuer.is_empty() {
            return Err(Error::configuration("the issuer metadata has no issuer"));
        }
        if self.jwks_uri.is_empty() {
            return Err(Error::configuration("the issuer metadata has no jwks_uri"));
        }
        Ok(())
    }

    /// Checks that every advertised address uses https.
    pub(crate) fn require_secure(&self, profile: &Profile) -> Result<(), Error> {
        let mut addresses = vec![
            ("jwks_uri", &self.jwks_uri),
            ("token_endpoint", &self.token_endpoint),
            (
                "backchannel_authentication_endpoint",
                &self.backchannel_authentication_endpoint,
            ),
            ("introspection_endpoint", &self.introspection_endpoint),
            ("authorization_endpoint", &self.authorization_endpoint),
            ("end_session_endpoint", &self.end_session_endpoint),
            ("userinfo_endpoint", &self.userinfo_endpoint),
        ];
        if !profile.is_standard() || self.issuer.contains("://") {
            addresses.push(("issuer", &self.issuer));
        }
        match addresses
            .into_iter()
            .find(|(_, address)| !address.is_empty() && !uses_https(address))
        {
            Some((name, _)) => Err(insecure_address(name)),
            None => Ok(()),
        }
    }
}
