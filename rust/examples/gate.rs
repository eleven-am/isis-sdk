//! An application behind the isis proxy gate: every request carries a verified [`Caller`].
//!
//! Run with `ISIS_URL=https://isis.example.com PUBLIC_ORIGIN=https://app.example.com`.

use axum::Router;
use axum::extract::Extension;
use axum::routing::get;
use isis_sdk::tower::GateLayer;
use isis_sdk::{Caller, Issuer, IssuerOptions};

async fn whoami(Extension(caller): Extension<Caller>) -> String {
    format!("{} ({:?})", caller.subject, caller.kind)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer_url = std::env::var("ISIS_URL")?;
    let public_origin = std::env::var("PUBLIC_ORIGIN")?;
    let issuer = Issuer::discover(&issuer_url, IssuerOptions::new()).await?;
    let gate = issuer.gate(&public_origin)?;
    let app = Router::new()
        .route("/", get(whoami))
        .layer(GateLayer::new(gate));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
