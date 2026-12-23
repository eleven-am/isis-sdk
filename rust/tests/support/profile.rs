//! Profile definitions of the vectors, clocks and the issuers built from them.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use isis_sdk::{
    Clock, HttpClient, Issuer, IssuerMetadata, IssuerOptions, Profile, StandardProfile,
};
use serde::Deserialize;
use serde_json::Value;

use super::http::ScriptedClient;
use super::vectors::read_json;

pub fn clock_at(unix_seconds: i64) -> Clock {
    let at =
        UNIX_EPOCH + Duration::from_secs(u64::try_from(unix_seconds).expect("a non-negative time"));
    Arc::new(move || at)
}

pub fn clock_at_rfc3339(text: &str) -> Clock {
    let at = time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .expect("an RFC 3339 time");
    clock_at(at.unix_timestamp())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDefinition {
    pub claim_set: String,
    pub algorithms: Option<Vec<String>>,
    pub advertised_algorithms: Option<Vec<String>>,
    pub access_token_types: Option<Vec<String>>,
    #[serde(default)]
    pub assertion_type: String,
    #[serde(default)]
    pub assertion_header: String,
    pub groups_claim: Option<Vec<String>>,
    pub audience: String,
    pub issuer: String,
}

impl ProfileDefinition {
    /// The profile the definition describes.
    pub fn profile(&self) -> Profile {
        if self.claim_set == "isis" {
            return Profile::isis();
        }
        Profile::standard(StandardProfile {
            algorithms: self.algorithms.clone(),
            access_token_types: self.access_token_types.clone(),
            assertion_type: self.assertion_type.clone(),
            assertion_header: self.assertion_header.clone(),
            groups_claim: self.groups_claim.clone(),
            ..StandardProfile::default()
        })
        .expect("a buildable profile")
    }

    /// An issuer for the definition whose keys are the vector keys, whose clock stands at `at`
    /// and whose HTTP client is `client`; `endpoints` may add endpoints to its metadata.
    pub fn issuer_over(
        &self,
        at: i64,
        client: Arc<dyn HttpClient>,
        endpoints: impl FnOnce(&mut IssuerMetadata),
    ) -> Issuer {
        let mut metadata = IssuerMetadata {
            issuer: self.issuer.clone(),
            jwks_uri: "https://idp.example.test/jwks".to_owned(),
            token_endpoint: "https://idp.example.test/token".to_owned(),
            authorization_endpoint: "https://idp.example.test/authorize".to_owned(),
            signing_algorithms: self.advertised_algorithms.clone().unwrap_or_default(),
            ..IssuerMetadata::default()
        };
        endpoints(&mut metadata);
        Issuer::new(
            metadata,
            IssuerOptions::new()
                .http_client(client)
                .profile(self.profile())
                .leeway(Duration::from_secs(30))
                .clock(clock_at(at)),
        )
        .expect("an issuer")
    }

    /// An issuer for the definition that serves the vector keys and nothing else.
    pub fn issuer(&self, at: i64) -> Issuer {
        let keys: Value = read_json(&["profiles", "v1", "jwks.json"]);
        self.issuer_over(
            at,
            ScriptedClient::new(move |_| (200, keys.clone())),
            |_| {},
        )
    }
}
