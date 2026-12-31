//! Exact application origin membership for an authorized service.

use bytes::Bytes;
use serde::Deserialize;

use super::ServiceClient;
use crate::error::{Error, OAuthError};
use crate::form::escape;
use crate::http_client::json_request;
use crate::resource_response::require_json;

pub(super) const SCOPE: &str = "isis.application_origins:read";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginResponse {
    registered: bool,
}

impl ServiceClient {
    /// Checks one serialized browser origin with the issuer using the service's lookup grant.
    ///
    /// # Errors
    /// Returns an error if the issuer refuses the call, the transport fails or the reply
    /// does not contain a boolean registration result.
    pub async fn is_registered_application_origin(&self, origin: &str) -> Result<bool, Error> {
        let target = format!(
            "{}/api/application-origin?origin={}",
            self.issuer.url(),
            escape(origin)
        );
        let request = json_request(http::Method::GET, &target, Bytes::new())?;
        let response = self.origins.send(request).await?;
        read_application_origin(&response)
    }
}

fn read_application_origin(response: &http::Response<Bytes>) -> Result<bool, Error> {
    require_json(response, "application origin")?;
    serde_json::from_slice::<OriginResponse>(response.body())
        .map(|body| body.registered)
        .map_err(|_| {
            Error::OAuth(OAuthError {
                status: 200,
                ..OAuthError::new("invalid_response", "expected a boolean registered value")
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Vectors {
        responses: Vec<Vector>,
    }

    #[derive(Deserialize)]
    struct Vector {
        name: String,
        status: u16,
        body: String,
        registered: Option<bool>,
    }

    #[test]
    fn application_origin_response_vectors() {
        let vectors: Vectors = serde_json::from_str(include_str!(
            "../../../spec/vectors/v1/application_origin_lookup.json"
        ))
        .unwrap();
        for entry in vectors.responses {
            let response = http::Response::builder()
                .status(entry.status)
                .header("content-type", "application/json")
                .body(Bytes::from(entry.body))
                .unwrap();
            let result = read_application_origin(&response);
            match entry.registered {
                Some(expected) => assert_eq!(result.unwrap(), expected, "{}", entry.name),
                None => assert!(result.is_err(), "{}", entry.name),
            }
        }
    }
}
