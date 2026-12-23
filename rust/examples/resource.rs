//! A protected API: Bearer and DPoP access tokens are verified and a scope is required.
//!
//! Run with `ISIS_URL=https://isis.example.com RESOURCE_URI=https://api.example.com`.

use axum::Router;
use axum::extract::Extension;
use axum::routing::get;
use isis_sdk::tower::ResourceLayer;
use isis_sdk::{Caller, Issuer, IssuerOptions, Requirement, ResourceConfig};

async fn things(Extension(caller): Extension<Caller>) -> String {
    format!("things for {}", caller.subject)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer_url = std::env::var("ISIS_URL")?;
    let resource_uri = std::env::var("RESOURCE_URI")?;
    let issuer = Issuer::discover(&issuer_url, IssuerOptions::new()).await?;
    let resource = issuer.resource(ResourceConfig::new(&resource_uri))?;
    let layer = ResourceLayer::new(resource, vec![Requirement::scopes(["things.read"])]);
    let app = Router::new().route("/things", get(things)).layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3001").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
