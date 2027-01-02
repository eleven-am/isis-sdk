//! The service role: a backend that calls resources as itself, or on behalf of a person.
//!
//! A [`ServiceClient`] gets access tokens with the client-credentials grant
//! ([`ServiceClient::token_source`]), calls a resource with them ([`ServiceClient::client`]) and
//! exchanges a person's token for one to another resource ([`ServiceClient::exchange`]). A service
//! with the `isis.account_deletions` grant also reads the feed of deleted people
//! ([`ServiceClient::deleted_accounts`]).

mod application_origin;
mod approval_client;
mod deletions;
mod grant;
mod resource_client;
mod streams;
mod token_source;

use std::sync::Arc;

pub use approval_client::{ApprovalClient, ApprovalClientOptions, ApprovalGrant};
pub use deletions::{AccountDeletion, DeletionsPage, HandleDeletionsError};
pub use resource_client::ResourceClient;
pub use streams::{IssuedStreamTicket, valid_stream_id, valid_stream_namespace};
pub use token_source::TokenSource;

use crate::client_auth::ClientAuth;
use crate::dpop::Prover;
use crate::endpoint::Endpoint;
use crate::error::Error;
use crate::form::Form;
use crate::issuer::Issuer;
use crate::jose::SigningKey;
use crate::token_endpoint::Tokens;
use grant::GrantShape;

const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

/// The settings of a [`ServiceClient`].
#[derive(Debug)]
pub struct ServiceConfig {
    client_id: String,
    auth: ClientAuth,
    dpop_key: Option<SigningKey>,
    omit_resource: bool,
    token_parameters: Form,
}

impl ServiceConfig {
    /// A service that calls the token endpoint as `client_id`, authenticated by `auth`.
    pub fn new(client_id: impl Into<String>, auth: ClientAuth) -> Self {
        Self {
            client_id: client_id.into(),
            auth,
            dpop_key: None,
            omit_resource: false,
            token_parameters: Form::new(),
        }
    }

    /// Binds the access tokens to `key` with DPoP, so a stolen token is of no use without it.
    pub fn dpop_key(mut self, key: SigningKey) -> Self {
        self.dpop_key = Some(key);
        self
    }

    /// Leaves the `resource` parameter out of token requests, for issuers that take the audience
    /// from scopes. Needs a standard profile.
    pub fn omit_resource(mut self) -> Self {
        self.omit_resource = true;
        self
    }

    /// Adds a parameter to every token request, such as the `audience` some issuers expect.
    /// Needs a standard profile; parameters the SDK sets itself are refused.
    pub fn token_parameter(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.token_parameters.insert(name.into(), value.into());
        self
    }
}

/// A service that gets tokens from the issuer and uses them.
pub struct ServiceClient {
    issuer: Issuer,
    endpoint: Arc<Endpoint>,
    prover: Option<Arc<Prover>>,
    shape: Arc<GrantShape>,
    deletions: ResourceClient,
    origins: ResourceClient,
}

impl Issuer {
    /// Builds a service from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the client id is empty, the client has no credential
    /// (a public client cannot use the client-credentials grant), the credential is unusable, the
    /// grant shape is not allowed under the issuer's profile, or the issuer has no token endpoint.
    pub fn service(&self, config: ServiceConfig) -> Result<ServiceClient, Error> {
        let ServiceConfig {
            client_id,
            auth,
            dpop_key,
            omit_resource,
            token_parameters,
        } = config;
        if client_id.is_empty() {
            return Err(Error::configuration("client_id is required"));
        }
        if !auth.is_confidential() {
            return Err(Error::configuration(
                "client credentials need a confidential client",
            ));
        }
        auth.validate()?;
        let shape = GrantShape::new(self.profile(), omit_resource, token_parameters)?;
        let prover = dpop_key.map(|key| Arc::new(Prover::new(key)));
        let mut endpoint = self.token_endpoint(&client_id, auth)?;
        if let Some(prover) = &prover {
            endpoint = endpoint.with_dpop(prover.clone());
        }
        let endpoint = Arc::new(endpoint);
        let shape = Arc::new(shape);
        let feed = deletions::feed_resource(self.url());
        let deletions = ResourceClient::new(
            self.clone(),
            TokenSource::new(
                endpoint.clone(),
                shape.clone(),
                &feed,
                &[deletions::ACCOUNT_DELETIONS_SCOPE.to_owned()],
            ),
            prover.clone(),
            &feed,
        );
        let origins = ResourceClient::new(
            self.clone(),
            TokenSource::new(
                endpoint.clone(),
                shape.clone(),
                &feed,
                &[application_origin::SCOPE.to_owned()],
            ),
            prover.clone(),
            &feed,
        );
        Ok(ServiceClient {
            issuer: self.clone(),
            endpoint,
            prover,
            shape,
            deletions,
            origins,
        })
    }
}

impl ServiceClient {
    /// A source of client-credentials tokens for `resource` with `scopes`.
    pub fn token_source(&self, resource: &str, scopes: &[String]) -> TokenSource {
        TokenSource::new(self.endpoint.clone(), self.shape.clone(), resource, scopes)
    }

    /// A client for calls to `resource` that carries tokens for `scopes`.
    pub fn client(&self, resource: &str, scopes: &[String]) -> ResourceClient {
        ResourceClient::new(
            self.issuer.clone(),
            self.token_source(resource, scopes),
            self.prover.clone(),
            resource,
        )
    }

    /// Exchanges `subject_token`, an access token of a person, for a token to `target` with
    /// `scopes` (RFC 8693). The issuer decides whether this service may act for the person.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OAuth`] when the issuer refuses the exchange, and the transport errors of
    /// the token request.
    pub async fn exchange(
        &self,
        subject_token: &str,
        target: &str,
        scopes: &[String],
    ) -> Result<Tokens, Error> {
        let grant = self.shape.complete(
            Form::from([
                ("grant_type".to_owned(), TOKEN_EXCHANGE.to_owned()),
                ("subject_token".to_owned(), subject_token.to_owned()),
                ("subject_token_type".to_owned(), ACCESS_TOKEN.to_owned()),
                ("requested_token_type".to_owned(), ACCESS_TOKEN.to_owned()),
            ]),
            target,
            scopes,
        );
        self.endpoint.token(grant).await
    }
}
