//! A service that calls a protected API with client credentials, DPoP-bound.
//!
//! Run with `ISIS_URL`, `CLIENT_ID`, `CLIENT_SECRET` and `RESOURCE_URI` set.

use bytes::Bytes;
use http::Request;
use isis_sdk::{ClientAuth, Issuer, IssuerOptions, ServiceConfig, SigningKey};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = Issuer::discover(&std::env::var("ISIS_URL")?, IssuerOptions::new()).await?;
    let resource_uri = std::env::var("RESOURCE_URI")?;
    let auth = ClientAuth::Secret(std::env::var("CLIENT_SECRET")?);
    let config = ServiceConfig::new(std::env::var("CLIENT_ID")?, auth)
        .dpop_key(SigningKey::generate_es256()?);
    let service = issuer.service(config)?;
    let client = service.client(&resource_uri, &["things.read".to_owned()]);
    let request = Request::get(format!("{resource_uri}/things")).body(Bytes::new())?;
    let response = client.send(request).await?;
    println!("{}", response.status());
    Ok(())
}
