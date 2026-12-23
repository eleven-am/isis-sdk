//! The signature algorithms the SDK verifies and signs with.

use jsonwebtoken::Algorithm;

/// A JWS signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SigAlg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    Es512,
    EdDsa,
}

/// Every algorithm a profile may list, in the order discovery filtering preserves.
pub(crate) const SUPPORTED: [SigAlg; 10] = [
    SigAlg::Rs256,
    SigAlg::Rs384,
    SigAlg::Rs512,
    SigAlg::Ps256,
    SigAlg::Ps384,
    SigAlg::Ps512,
    SigAlg::Es256,
    SigAlg::Es384,
    SigAlg::Es512,
    SigAlg::EdDsa,
];

impl SigAlg {
    /// Parses a JWS `alg` name; unknown names, `none` and the HMAC family give `None`.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        SUPPORTED
            .into_iter()
            .find(|candidate| candidate.name() == name)
    }

    /// The JWS `alg` name.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::EdDsa => "EdDSA",
        }
    }

    /// The jsonwebtoken algorithm; `None` for ES512, which jsonwebtoken lacks.
    pub(crate) fn jwt(self) -> Option<Algorithm> {
        Some(match self {
            Self::Rs256 => Algorithm::RS256,
            Self::Rs384 => Algorithm::RS384,
            Self::Rs512 => Algorithm::RS512,
            Self::Ps256 => Algorithm::PS256,
            Self::Ps384 => Algorithm::PS384,
            Self::Ps512 => Algorithm::PS512,
            Self::Es256 => Algorithm::ES256,
            Self::Es384 => Algorithm::ES384,
            Self::EdDsa => Algorithm::EdDSA,
            Self::Es512 => return None,
        })
    }
}
