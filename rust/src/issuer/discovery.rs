//! OpenID Connect discovery with the RFC 8414 fallback of standards profiles.

use bytes::Bytes;
use http::{Method, StatusCode};

use super::metadata::IssuerMetadata;
use crate::address::Address;
use crate::error::Error;
use crate::http_client::{HttpClient, json_request, send_limited};
use crate::profile::Profile;

const OPENID_DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
const OAUTH_METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
const NOT_FOUND: &str = "the discovery endpoint answered 404";

/// Fetches the metadata of `issuer_url`: the OpenID configuration first and, for profiles that
/// accept it, the RFC 8414 document with the issuer's path inserted after the well-known segment.
pub(crate) async fn discover_metadata(
    client: &dyn HttpClient,
    profile: &Profile,
    issuer_url: &str,
) -> Result<Discovered, Error> {
    let openid_location = format!(
        "{}{OPENID_DISCOVERY_PATH}",
        issuer_url.trim_end_matches('/')
    );
    if let Some(document) = read_metadata(client, &openid_location).await? {
        return Ok(Discovered {
            document,
            open_id_connect: true,
        });
    }
    if !profile.accepts_discovery_fallback() {
        return Err(failed(NOT_FOUND));
    }
    let location = oauth_metadata_location(issuer_url)?;
    let document = read_metadata(client, &location)
        .await?
        .ok_or_else(|| failed(NOT_FOUND))?;
    Ok(Discovered {
        document,
        open_id_connect: false,
    })
}

/// A discovered document and whether it was the OpenID Connect configuration, which sign-in
/// needs, rather than plain OAuth metadata.
pub(crate) struct Discovered {
    pub(crate) document: IssuerMetadata,
    pub(crate) open_id_connect: bool,
}

fn failed(reason: &str) -> Error {
    Error::configuration(format!("discovery failed: {reason}"))
}

fn oauth_metadata_location(issuer_url: &str) -> Result<String, Error> {
    let issuer = Address::parse(issuer_url)
        .ok_or_else(|| failed("the issuer URL is not an absolute URL"))?;
    Ok(format!(
        "{}://{}{OAUTH_METADATA_PATH}{}",
        issuer.scheme,
        issuer.authority,
        issuer.path.trim_end_matches('/')
    ))
}

async fn read_metadata(
    client: &dyn HttpClient,
    location: &str,
) -> Result<Option<IssuerMetadata>, Error> {
    let request = json_request(Method::GET, location, Bytes::new())?;
    let response = send_limited(client, request)
        .await
        .map_err(|error| failed(&error.to_string()))?;
    match response.status() {
        StatusCode::OK => serde_json::from_slice(response.body())
            .map(Some)
            .map_err(|error| failed(&format!("discovery document unreadable: {error}"))),
        StatusCode::NOT_FOUND => Ok(None),
        status => Err(failed(&format!(
            "the discovery endpoint answered {}",
            status.as_u16()
        ))),
    }
}
