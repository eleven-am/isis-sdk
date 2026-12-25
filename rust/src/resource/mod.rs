//! The resource role: an API that accepts access tokens.
//!
//! A [`Resource`] verifies the `Authorization` header of a request: a Bearer token, or a DPoP
//! token with its proof, optionally checked against the issuer's introspection endpoint. The
//! result is the [`Caller`]. A failed request is answered with the [`Refusal`] the resource
//! builds, which carries the challenges of RFC 6750, RFC 9449 and RFC 9728.

mod credential;
mod inactive;
mod introspection;
mod refusal;

use std::sync::Arc;

use http::request::Parts;

pub use refusal::Requirement;

use self::inactive::InactiveTokens;
use crate::address::Address;
use crate::caller::{Caller, CallerClaims, Credential};
use crate::client_auth::ClientAuth;
use crate::dpop::Presentation;
use crate::endpoint::Endpoint;
use crate::error::{Error, ProofReason, TokenFailure};
use crate::issuer::Issuer;
use crate::token::TypedVerifier;
use credential::{Presented, Scheme, is_compact_jws};

const METADATA_ROOT: &str = "/.well-known/oauth-protected-resource";
const HEADER_DPOP: &str = "dpop";

/// A source of the public URL of a request, for a resource behind a proxy that changes the host or
/// the path. Returns `None` when the request has no public URL.
pub type PublicUrl = Arc<dyn Fn(&Parts) -> Option<String> + Send + Sync>;

/// How a resource checks a token with the issuer's introspection endpoint.
#[derive(Debug)]
pub struct Introspection {
    /// The client the resource introspects as.
    pub client_id: String,
    /// How that client authenticates. A public client cannot introspect.
    pub auth: ClientAuth,
}

/// The settings of a [`Resource`].
pub struct ResourceConfig {
    uri: String,
    audience: Option<String>,
    introspection: Option<Introspection>,
    public_url: Option<PublicUrl>,
}

impl ResourceConfig {
    /// A resource at `uri`, an absolute URL. Its audience is the canonical form of `uri` unless
    /// [`ResourceConfig::audience`] says otherwise.
    pub fn new(uri: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            audience: None,
            introspection: None,
            public_url: None,
        }
    }

    /// The `aud` that tokens for this resource carry, when it is not the canonical resource URI.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Checks tokens with the issuer's introspection endpoint. Opaque tokens need it.
    pub fn introspection(mut self, introspection: Introspection) -> Self {
        self.introspection = Some(introspection);
        self
    }

    /// Reads the public URL of a request from `source` instead of assuming the resource URI's
    /// scheme and host. DPoP proofs are checked against this URL.
    pub fn public_url(mut self, source: PublicUrl) -> Self {
        self.public_url = Some(source);
        self
    }
}

/// Verifies the access tokens an API receives.
pub struct Resource {
    issuer: Issuer,
    audience: String,
    metadata_url: String,
    verifier: TypedVerifier,
    introspection: Option<Endpoint>,
    inactive: InactiveTokens,
    public_origin: String,
    public_url: Option<PublicUrl>,
}

impl Issuer {
    /// Builds a resource from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the resource URI is not an absolute URL or the
    /// introspection settings are unusable.
    pub fn resource(&self, config: ResourceConfig) -> Result<Resource, Error> {
        let address = Address::parse(&config.uri)
            .ok_or_else(|| Error::configuration("the resource URI must be an absolute URL"))?;
        let audience = config.audience.unwrap_or_else(|| address.canonical());
        let introspection = config
            .introspection
            .map(|settings| self.introspection_endpoint(settings))
            .transpose()?;
        Ok(Resource {
            issuer: self.clone(),
            metadata_url: format!(
                "{}{METADATA_ROOT}{}",
                address.origin(),
                address.path.trim_end_matches('/')
            ),
            verifier: TypedVerifier::new(
                self.clone(),
                audience.clone(),
                self.profile().access_token_types().to_vec(),
            ),
            audience,
            introspection,
            inactive: InactiveTokens::default(),
            public_origin: format!("{}://{}", address.scheme, address.authority),
            public_url: config.public_url,
        })
    }
}

impl Resource {
    /// The URL of this resource's protected resource metadata (RFC 9728), the `resource_metadata`
    /// of every challenge.
    pub fn metadata_url(&self) -> &str {
        &self.metadata_url
    }

    /// Verifies the credential of the request described by `request` and returns the caller.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoCredential`] when there is no Bearer or DPoP token,
    /// [`Error::InvalidToken`] when the token or its DPoP proof is refused, and
    /// [`Error::KeysUnavailable`], [`Error::IntrospectionUnavailable`] or
    /// [`Error::ReplayUnavailable`] when a check could not be made.
    pub async fn verify(&self, request: &Parts) -> Result<Caller, Error> {
        let presented = Presented::read(&request.headers)?;
        self.authenticate(request, &presented)
            .await?
            .caller(self.issuer.profile(), Some(Credential::Oauth))
    }

    /// Reads the claims of the presented token, through introspection for opaque tokens, and
    /// checks that the way it was presented suits its binding.
    async fn authenticate(
        &self,
        request: &Parts,
        presented: &Presented,
    ) -> Result<CallerClaims, Error> {
        let opaque_endpoint = self
            .introspection
            .as_ref()
            .filter(|_| !is_compact_jws(&presented.token));
        let claims = match opaque_endpoint {
            Some(endpoint) => self.introspect(endpoint, &presented.token).await?,
            None => self.verified_claims(&presented.token).await?,
        };
        self.check_sender(request, presented, claims.thumbprint())
            .await?;
        let (Some(endpoint), None) = (&self.introspection, opaque_endpoint) else {
            return Ok(claims);
        };
        let introspected = self.introspect(endpoint, &presented.token).await?;
        if introspected.thumbprint() != claims.thumbprint() {
            return Err(Error::token(TokenFailure::BindingDisagrees, ""));
        }
        Ok(introspected)
    }

    /// Verifies a JWT access token locally and reads its claims.
    async fn verified_claims(&self, token: &str) -> Result<CallerClaims, Error> {
        let payload = self.verifier.verify(token).await?;
        let profile = self.issuer.profile();
        let claims = CallerClaims::decode(profile, payload)?;
        if claims.carries_identity_token_claims() && profile.refuses_identity_token_claims() {
            return Err(Error::malformed(
                "an identity token cannot be used as an access token",
            ));
        }
        Ok(claims)
    }

    /// Checks the presentation against the token binding: Bearer for an unbound token, DPoP with
    /// one valid proof for a bound one.
    async fn check_sender(
        &self,
        request: &Parts,
        presented: &Presented,
        thumbprint: &str,
    ) -> Result<(), Error> {
        match (presented.scheme, thumbprint.is_empty()) {
            (Scheme::Bearer, true) => return Ok(()),
            (Scheme::Bearer, false) => {
                return Err(Error::token(TokenFailure::SenderConstrained, ""));
            }
            (Scheme::Dpop, true) => return Err(Error::token(TokenFailure::UnboundDpop, "")),
            (Scheme::Dpop, false) => {}
        }
        let mut proofs = request.headers.get_all(HEADER_DPOP).iter();
        let proof = match (proofs.next(), proofs.next()) {
            (None, _) => {
                return Err(Error::proof(
                    ProofReason::Missing,
                    "the request carries no DPoP proof",
                ));
            }
            (Some(_), Some(_)) => {
                return Err(Error::proof(
                    ProofReason::TooMany,
                    "the request carries more than one DPoP proof",
                ));
            }
            (Some(proof), None) => proof.to_str().unwrap_or(""),
        };
        let target = self.public_target(request);
        self.issuer
            .proofs()
            .verify(&Presentation {
                proof,
                method: request.method.as_str(),
                target: &target,
                access_token: &presented.token,
                thumbprint,
            })
            .await
    }

    /// The URL the client addressed, which a DPoP proof must name.
    fn public_target(&self, request: &Parts) -> String {
        match &self.public_url {
            Some(source) => source(request).unwrap_or_default(),
            None => format!("{}{}", self.public_origin, request.uri.path()),
        }
    }
}
