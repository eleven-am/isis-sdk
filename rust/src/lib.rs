//! Rust client library for isis, the identity provider and access gate, and for any OpenID
//! Connect or OAuth 2.0 provider through standards profiles.
//!
//! The crate has four roles, all hanging off one [`Issuer`]:
//!
//! - **Gate**: an application behind the isis proxy verifies the forwarded identity assertion
//!   ([`Issuer::gate`]).
//! - **App**: a web application signs people in with the authorization code flow and PKCE
//!   ([`Issuer::app`]).
//! - **Service**: a service calls protected resources with client credentials, DPoP and token
//!   exchange ([`Issuer::service`]).
//! - **Resource**: an API verifies Bearer and DPoP access tokens, optionally through introspection
//!   ([`Issuer::resource`]).
//!
//! Every role yields the same [`Caller`]. Signing keys are cached; during an issuer outage
//! verification continues on the last fetched keys for ten minutes, then fails closed.
//!
//! # Features
//!
//! - `reqwest` (default): [`ReqwestClient`], the default [`HttpClient`].
//! - `tower`: tower layers that put the [`Caller`] in the request extensions.
//! - `testing`: a fake issuer, token minting, and `run_approval_store_tests` for app stores.

#![forbid(unsafe_code)]

#[cfg(test)]
extern crate self as isis_sdk;

mod address;
mod app;
pub mod approvals;
mod caller;
mod challenge;
mod client_auth;
mod dpop;
mod endpoint;
mod error;
mod form;
mod gate;
mod gate_assertion;
mod gate_checks;
mod http_client;
mod ip_prefix;
mod issuer;
mod jose;
mod keys;
mod profile;
mod refusal;
mod replay;
mod resource;
mod resource_response;
mod service;
mod target;
#[cfg(feature = "testing")]
pub mod testing;
mod token;
mod token_endpoint;
#[cfg(feature = "tower")]
pub mod tower;

pub use address::canonical_origin;
pub use app::{App, AppConfig, LogoutNotice, SignIn, SignedIn, UserInfo};
pub use caller::{
    AMR_MULTI_FACTOR, AMR_ONE_TIME_PASSWORD, AMR_PASSWORD, AMR_PROOF_OF_POSSESSION, Caller,
    Credential, Person, Service, SubjectKind,
};
pub use challenge::parse_challenge;
pub use client_auth::ClientAuth;
pub use error::{Error, HttpError, OAuthError, ProofReason, ReplayError, TokenFailure};
pub use gate::Gate;
pub use http_client::HttpClient;
#[cfg(feature = "reqwest")]
pub use http_client::ReqwestClient;
pub use ip_prefix::IpPrefix;
pub use issuer::{Clock, Issuer, IssuerMetadata, IssuerOptions};
pub use jose::SigningKey;
pub use profile::{AssertionAudience, Profile, StandardProfile};
pub use refusal::Refusal;
pub use replay::{CappedReplayStore, ReplayStore};
pub use resource::{Introspection, PublicUrl, Requirement, Resource, ResourceConfig};
pub use service::{
    AccountDeletion, ApprovalClient, ApprovalClientOptions, ApprovalGrant, DeletionsPage,
    HandleDeletionsError, IssuedStreamTicket, ResourceClient, ServiceClient, ServiceConfig,
    TokenSource, valid_stream_id, valid_stream_namespace,
};
pub use token_endpoint::{TokenType, Tokens};
