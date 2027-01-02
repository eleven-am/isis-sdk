//! The gate role: an application behind the isis proxy.
//!
//! The proxy forwards an identity assertion in a header. A [`Gate`] verifies it and returns the
//! [`Caller`](crate::Caller).

use std::net::IpAddr;

use http::request::Parts;
use http::{HeaderMap, HeaderName, StatusCode};

use crate::Caller;
use crate::address::Address;
use crate::caller::CallerClaims;
use crate::error::Error;
use crate::gate_assertion::{check_binding, remember};
use crate::gate_checks::GateChecks;
use crate::ip_prefix::IpPrefix;
use crate::issuer::Issuer;
use crate::refusal::Refusal;
use crate::token::TypedVerifier;

/// The closed list of headers the gate sends with a verified caller (the `identity_header_names` of
/// the `anonymous.json` vector). Other `x-isis-*` headers, such as the `x-isis-vary` hint, are not
/// identity.
const IDENTITY_HEADERS: [&str; 16] = [
    "x-isis-subject-type",
    "x-isis-user-id",
    "x-isis-user-email",
    "x-isis-user-name",
    "x-isis-user-given-name",
    "x-isis-user-family-name",
    "x-isis-groups",
    "x-isis-service-id",
    "x-isis-service-name",
    "x-isis-service-slug",
    "x-isis-service-owner-id",
    "x-isis-credential",
    "x-isis-client-id",
    "x-isis-scopes",
    "x-isis-credential-expires",
    "x-isis-assertion",
];

/// Verifies the identity assertions an application receives from the proxy in front of it.
pub struct Gate {
    issuer: Issuer,
    verifier: TypedVerifier,
    header: HeaderName,
    checks: GateChecks,
    public_origin: String,
    public_path_prefix: String,
}

impl Issuer {
    /// Builds a gate for assertions addressed to `audience`, the address of the application as the
    /// proxy knows it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the profile has no assertion settings, `audience` is
    /// empty, or the assertion header is not a valid header name.
    pub fn gate(&self, audience: &str) -> Result<Gate, Error> {
        let profile = self.profile();
        if profile.assertion_header().is_empty() {
            return Err(Error::configuration(
                "the profile has no assertion settings; set assertion_type and assertion_header",
            ));
        }
        if audience.is_empty() {
            return Err(Error::configuration(
                "a gate needs the audience its assertions carry",
            ));
        }
        let header = HeaderName::from_bytes(profile.assertion_header().as_bytes())
            .map_err(|_| Error::configuration("the assertion header is not a valid header name"))?;
        Ok(Gate {
            issuer: self.clone(),
            verifier: TypedVerifier::new(
                self.clone(),
                profile.gate_audience(audience),
                vec![profile.assertion_type().to_owned()],
            ),
            header,
            checks: GateChecks::default(),
            public_path_prefix: String::new(),
            public_origin: Address::parse(audience)
                .map(|address| address.origin())
                .unwrap_or_default(),
        })
    }
}

impl Gate {
    /// Restores a fixed path prefix removed by a trusted proxy before comparing `htu`.
    /// For example, `/apps/books` maps an incoming `/library` to `/apps/books/library`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] unless the prefix starts with a slash and
    /// contains only nonempty, unreserved ASCII segments other than `.` and `..`.
    pub fn with_public_path_prefix(mut self, prefix: &str) -> Result<Self, Error> {
        if !prefix.strip_prefix('/').is_some_and(|path| {
            path.split('/').all(|segment| {
                !matches!(segment, "" | "." | "..")
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            })
        }) {
            return Err(Error::configuration("invalid public path prefix"));
        }
        self.public_path_prefix = prefix.to_owned();
        Ok(self)
    }

    /// Refuses a request whose peer address is outside `prefixes` with [`Error::UntrustedSource`].
    /// Behind a load balancer the peer is the balancer, so list it as well as the gate. An
    /// IPv4-mapped IPv6 prefix is not allowed: list IPv4 prefixes as IPv4. The peer
    /// is given to [`Gate::verify_from_peer`]; [`Gate::verify`] has none and so refuses every
    /// request once this is set.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when `prefixes` is empty.
    pub fn with_trusted_proxies(
        mut self,
        prefixes: impl IntoIterator<Item = IpPrefix>,
    ) -> Result<Self, Error> {
        self.checks = self.checks.with_proxies(prefixes.into_iter().collect())?;
        Ok(self)
    }

    /// Refuses, with [`Error::CrossOrigin`], a request whose verified credential is a session and
    /// whose `Origin` header is present but is not one of `origins`, compared after
    /// [`canonical_origin`](crate::canonical_origin). Each origin must be an absolute `http` or
    /// `https` origin without path, query or fragment (one trailing slash is allowed), or the
    /// literal `null`. Callers using a bearer token or a key are not checked.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when `origins` is empty or holds an invalid origin.
    pub fn with_session_origins<I, S>(mut self, origins: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.checks = self
            .checks
            .with_origins(origins.into_iter().map(Into::into).collect())?;
        Ok(self)
    }

    /// Verifies the assertion in `headers` and returns the caller it describes, for a caller that
    /// has no request to compare it with and no peer address.
    /// Only Standard profiles can use this method. It refuses every isis assertion.
    ///
    /// # Errors
    ///
    /// As [`Gate::verify_from_peer`].
    pub async fn verify(&self, headers: &HeaderMap) -> Result<Caller, Error> {
        self.verify_from_peer(headers, None).await
    }

    /// Verifies the assertion in `headers` and returns the caller it describes. `peer` is the
    /// address the connection came from; it is checked first when the gate has trusted proxies.
    ///
    /// Only Standard profiles can use this method. Use [`Gate::verify_request`] for isis.
    /// This method refuses every isis assertion with
    /// [`TokenFailure::Malformed`](crate::TokenFailure::Malformed).
    ///
    /// # Errors
    ///
    /// As [`Gate::verify_request`].
    pub async fn verify_from_peer(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<Caller, Error> {
        self.verify_presented(headers, None, peer).await
    }

    /// Verifies the assertion in `request` and returns the caller it describes. `peer` is the
    /// address the connection came from; it is checked first when the gate has trusted proxies.
    ///
    /// An isis assertion requires a nonempty `jti`, the exact request method in
    /// `htm` and the public URL in `htu` (excluding query and fragment).
    /// The replay store remembers each issuer and ID once
    /// until its `exp` plus the clock leeway has passed, as long as the verifier would accept it, so
    /// a second presentation is refused as
    /// [`TokenFailure::Replayed`](crate::TokenFailure::Replayed).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UntrustedSource`] when the gate has trusted proxies and `peer` is not in
    /// one, [`Error::NoCredential`] when the assertion header is absent or empty,
    /// [`Error::KeysUnavailable`] when the issuer keys cannot be read, [`Error::InvalidToken`]
    /// when the assertion is refused (including
    /// [`TokenFailure::WrongMethod`](crate::TokenFailure::WrongMethod),
    /// [`TokenFailure::WrongTarget`](crate::TokenFailure::WrongTarget) and
    /// [`TokenFailure::Replayed`](crate::TokenFailure::Replayed)), [`Error::ReplayUnavailable`]
    /// when the replay store cannot record it, and [`Error::CrossOrigin`] when the gate has
    /// session origins and the `Origin` header of a session caller is not one of them.
    pub async fn verify_request(
        &self,
        request: &Parts,
        peer: Option<IpAddr>,
    ) -> Result<Caller, Error> {
        self.verify_presented(&request.headers, Some(request), peer)
            .await
    }

    /// Like [`Gate::verify_request`] for a path where signing in is optional. A request whose
    /// assertion header is absent or empty is anonymous and returns `Ok(None)`. A request with an
    /// assertion returns exactly what [`Gate::verify_request`] returns, so an invalid, expired,
    /// replayed or mis-bound assertion is an error and never anonymous.
    ///
    /// # Errors
    ///
    /// As [`Gate::verify_request`], except that a missing assertion is not an error. A request with
    /// no assertion but a non-empty identity header (the closed list in the `anonymous.json` vector;
    /// the `x-isis-vary` hint is not one) is refused as
    /// [`TokenFailure::Malformed`](crate::TokenFailure::Malformed), because the gate would have
    /// sent the assertion with them. The peer is checked first, so an untrusted peer gets
    /// [`Error::UntrustedSource`] even when the request is anonymous.
    pub async fn verify_request_optional(
        &self,
        request: &Parts,
        peer: Option<IpAddr>,
    ) -> Result<Option<Caller>, Error> {
        self.checks.check_peer(peer)?;
        let assertion = self.assertion_in(&request.headers);
        if !assertion.is_empty() {
            return self
                .verify_assertion(assertion, &request.headers, Some(request))
                .await
                .map(Some);
        }
        match identity_header_without_assertion(&request.headers) {
            Some(name) => Err(Error::malformed(format!("{name} without an assertion"))),
            None => Ok(None),
        }
    }

    async fn verify_presented(
        &self,
        headers: &HeaderMap,
        request: Option<&Parts>,
        peer: Option<IpAddr>,
    ) -> Result<Caller, Error> {
        self.checks.check_peer(peer)?;
        let assertion = self.assertion_in(headers);
        if assertion.is_empty() {
            return Err(Error::NoCredential);
        }
        self.verify_assertion(assertion, headers, request).await
    }

    fn assertion_in<'a>(&self, headers: &'a HeaderMap) -> &'a str {
        headers
            .get(&self.header)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
    }

    async fn verify_assertion(
        &self,
        assertion: &str,
        headers: &HeaderMap,
        request: Option<&Parts>,
    ) -> Result<Caller, Error> {
        let profile = self.issuer.profile();
        let payload = self.verifier.verify(assertion).await?;
        if !profile.is_standard() {
            check_binding(
                &payload,
                request,
                &self.public_origin,
                &self.public_path_prefix,
            )?;
            remember(
                self.issuer.replays(),
                self.issuer.url(),
                &payload,
                &self.verifier,
            )
            .await?;
        }
        let mut caller =
            CallerClaims::decode(profile, payload)?.caller(profile, profile.gate_credential())?;
        if !profile.is_standard() {
            caller.read_gate_confirmation(self.issuer.url());
        }
        self.checks.check_origin(headers, &caller)?;
        caller.isis_gate_verified = !profile.is_standard();
        Ok(caller)
    }

    /// The response to send for a failed verification: 503 when the issuer keys or the replay store
    /// are unavailable, 403 for [`Error::UntrustedSource`] and [`Error::CrossOrigin`], 401 otherwise.
    pub fn refusal(&self, error: &Error) -> Refusal {
        let status = match error {
            Error::KeysUnavailable(_) | Error::ReplayUnavailable(_) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Error::UntrustedSource | Error::CrossOrigin => StatusCode::FORBIDDEN,
            _ => StatusCode::UNAUTHORIZED,
        };
        Refusal::new(status, Vec::new())
    }
}

/// The name of a non-empty identity header. Header names compare in lower case with underscores
/// read as hyphens, because proxies and servers commonly normalise them to the same name.
fn identity_header_without_assertion(headers: &HeaderMap) -> Option<String> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str().replace('_', "-"), value))
        .find(|(name, value)| IDENTITY_HEADERS.contains(&name.as_str()) && !value.is_empty())
        .map(|(name, _)| name)
}
