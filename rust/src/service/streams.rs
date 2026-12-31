//! Streams ticket requests use service authentication and a distinct token response.

use std::time::{Duration, SystemTime};

use http::StatusCode;
use serde::Deserialize;

use crate::address::{canonical_origin, is_origin};
use crate::error::{Error, OAuthError};
use crate::form::Form;
use crate::service::ServiceClient;

const RESPONSE_TYPE: &str = "https://isis.maix.ovh/token-types/isis-stream-read";
const MAXIMUM_SECONDS: u64 = 3600;

/// A Streams read ticket. Its value is never an ordinary Bearer token.
pub struct IssuedStreamTicket {
    /// The signed value to present with separate reader authentication.
    pub value: String,
    /// When the ticket response says the grant ends.
    pub expires_at: SystemTime,
}

#[derive(Deserialize)]
struct TicketResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
    #[serde(default, deserialize_with = "present_field")]
    refresh_token: bool,
    #[serde(default, deserialize_with = "present_field")]
    id_token: bool,
}

fn present_field<'de, D: serde::Deserializer<'de>>(field: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(field).map(|_| true)
}

fn invalid_response(status: StatusCode) -> Error {
    Error::OAuth(OAuthError {
        status: status.as_u16(),
        ..OAuthError::new("invalid_response", "the Streams ticket response is invalid")
    })
}

impl ServiceClient {
    /// Requests one read ticket for a canonical stream and a stable Isis person ID.
    ///
    /// # Errors
    ///
    /// Invalid inputs or a standard issuer profile produce a configuration error. Issuer
    /// refusals, malformed replies, and transport failures are reported without returning a ticket.
    pub async fn stream_ticket(
        &self,
        resource: &str,
        stream_id: &str,
        recipient: &str,
    ) -> Result<IssuedStreamTicket, Error> {
        if self.issuer.profile().is_standard()
            || !resource.starts_with("https://")
            || !is_origin(resource)
            || canonical_origin(resource) != resource
            || !valid_stream_id(stream_id)
            || !valid_person_id(recipient)
        {
            return Err(Error::configuration(
                "Streams needs the Isis profile, an HTTPS origin, a canonical stream ID and a person ID",
            ));
        }
        let details = serde_json::json!([{
            "type": "isis_stream_read",
            "stream_id": stream_id,
            "recipient": recipient,
        }]);
        let response = self
            .endpoint
            .post(Form::from([
                ("grant_type".to_owned(), "client_credentials".to_owned()),
                ("resource".to_owned(), resource.to_owned()),
                ("authorization_details".to_owned(), details.to_string()),
            ]))
            .await?;
        if response.status != StatusCode::OK {
            return Err(Error::OAuth(response.failure()));
        }
        let token: TicketResponse = serde_json::from_slice(&response.body)
            .map_err(|_| invalid_response(response.status))?;
        if token.access_token.is_empty()
            || token.token_type != RESPONSE_TYPE
            || token.refresh_token
            || token.id_token
            || !(1..=MAXIMUM_SECONDS).contains(&token.expires_in)
        {
            return Err(invalid_response(response.status));
        }
        Ok(IssuedStreamTicket {
            value: token.access_token,
            expires_at: self.endpoint.now() + Duration::from_secs(token.expires_in),
        })
    }
}

/// Tests whether the complete string is a canonical Streams namespace.
pub fn valid_stream_namespace(value: &str) -> bool {
    valid_segment(value, 63, false)
}

/// Tests whether the complete string is a canonical namespace and stream component.
pub fn valid_stream_id(value: &str) -> bool {
    value.split_once('/').is_some_and(|(namespace, name)| {
        valid_stream_namespace(namespace) && valid_segment(name, 128, true)
    })
}

fn valid_segment(value: &str, max: usize, underscores: bool) -> bool {
    fn alphanumeric(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }
    value.len() <= max
        && value.as_bytes().first().copied().is_some_and(alphanumeric)
        && value
            .bytes()
            .all(|byte| alphanumeric(byte) || byte == b'-' || (underscores && byte == b'_'))
}

fn valid_person_id(value: &str) -> bool {
    value.len() == 36
        && value != "00000000-0000-0000-0000-000000000000"
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}
