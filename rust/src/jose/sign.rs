//! Signing keys for client assertions and DPoP proofs.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, RsaKeyPair};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Map, Value, json};

use super::alg::SigAlg;
use crate::error::Error;

/// A private key that signs JWTs.
///
/// RSA keys sign with RS256, P-256 keys with ES256 and Ed25519 keys with EdDSA. Which of these a
/// given use accepts is decided by the caller: client assertions take RSA and P-256 keys, DPoP
/// proofs take all three.
pub struct SigningKey {
    key: EncodingKey,
    algorithm: Algorithm,
    public: Box<Jwk>,
    key_id: Option<String>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SigningKey")
            .field("algorithm", &self.algorithm)
            .field("key_id", &self.key_id)
            .finish()
    }
}

fn unusable(detail: impl std::fmt::Display) -> Error {
    Error::configuration(format!("signing key unusable: {detail}"))
}

fn pem_of(der: &[u8]) -> String {
    let body = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der);
    format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n")
}

type Loader = fn(&[u8]) -> jsonwebtoken::errors::Result<EncodingKey>;

const FAMILIES: [(Algorithm, Loader); 3] = [
    (Algorithm::RS256, EncodingKey::from_rsa_pem),
    (Algorithm::ES256, EncodingKey::from_ec_pem),
    (Algorithm::EdDSA, EncodingKey::from_ed_pem),
];

impl SigningKey {
    /// Reads a PKCS#8 private key in DER form. `key_id` becomes the `kid` header; empty means none.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the bytes are not an RSA, P-256 ECDSA or Ed25519
    /// PKCS#8 key.
    pub fn from_pkcs8_der(der: &[u8], key_id: &str) -> Result<Self, Error> {
        Self::from_pkcs8_pem(&pem_of(der), key_id)
    }

    /// Reads a PKCS#8 private key in PEM form (`-----BEGIN PRIVATE KEY-----`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the text is not PEM or the key is unsupported.
    pub fn from_pkcs8_pem(pem: &str, key_id: &str) -> Result<Self, Error> {
        FAMILIES
            .iter()
            .find_map(|(algorithm, load)| {
                let key = load(pem.as_bytes()).ok()?;
                let public = Jwk::from_encoding_key(&key, *algorithm).ok()?;
                Some(Self {
                    key,
                    algorithm: *algorithm,
                    public: Box::new(public),
                    key_id: (!key_id.is_empty()).then(|| key_id.to_owned()),
                })
            })
            .ok_or_else(|| unusable("only RSA, P-256 ECDSA and Ed25519 PKCS#8 keys are supported"))
    }

    /// Generates a fresh P-256 key, as used for DPoP proofs.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the system random number generator fails.
    pub fn generate_es256() -> Result<Self, Error> {
        let document =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .map_err(unusable)?;
        Self::from_pkcs8_der(document.as_ref(), "")
    }

    /// Generates a fresh 2048-bit RSA key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the system random number generator fails.
    pub fn generate_rsa_2048(key_id: &str) -> Result<Self, Error> {
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).map_err(unusable)?;
        let document = pair.as_der().map_err(unusable)?;
        Self::from_pkcs8_der(document.as_ref(), key_id)
    }

    pub(crate) fn algorithm(&self) -> SigAlg {
        match self.algorithm {
            Algorithm::RS256 => SigAlg::Rs256,
            Algorithm::ES256 => SigAlg::Es256,
            _ => SigAlg::EdDsa,
        }
    }

    /// The key identifier published in the `kid` header, when one was given.
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    /// The public half as a JWK object, including `kid`, `use` and `alg` when known.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the key cannot be exported.
    pub fn public_jwk(&self) -> Result<Map<String, Value>, Error> {
        let mut jwk = self.public_members()?;
        if let Some(key_id) = &self.key_id {
            jwk.insert("kid".to_owned(), json!(key_id));
        }
        jwk.insert("use".to_owned(), json!("sig"));
        jwk.insert("alg".to_owned(), json!(self.algorithm().name()));
        Ok(jwk)
    }

    pub(crate) fn public_members(&self) -> Result<Map<String, Value>, Error> {
        match serde_json::to_value(&*self.public) {
            Ok(Value::Object(members)) => Ok(members),
            _ => Err(unusable("public key export failed")),
        }
    }

    /// The RFC 7638 thumbprint of the public key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the key cannot be exported.
    pub fn thumbprint(&self) -> Result<String, Error> {
        super::public_key::thumbprint(&self.public_members()?)
            .ok_or_else(|| unusable("thumbprint unavailable"))
    }

    /// Signs `claims` as a compact JWS whose header carries the `typ`, the `kid` when there is one
    /// and, when `embed_jwk` is set, the public key.
    pub(crate) fn sign_jws(
        &self,
        token_type: &str,
        embed_jwk: bool,
        claims: &Value,
    ) -> Result<String, Error> {
        jsonwebtoken::encode(&self.header(token_type, embed_jwk), claims, &self.key)
            .map_err(unusable)
    }

    /// Like [`Self::sign_jws`], with a `crit` header member listing the `exp` extension.
    #[cfg(test)]
    pub(crate) fn sign_jws_critical(
        &self,
        token_type: &str,
        embed_jwk: bool,
        claims: &Value,
    ) -> Result<String, Error> {
        let mut header = self.header(token_type, embed_jwk);
        header.crit = Some(vec!["exp".to_owned()]);
        jsonwebtoken::encode(&header, claims, &self.key).map_err(unusable)
    }

    fn header(&self, token_type: &str, embed_jwk: bool) -> Header {
        let mut header = Header::new(self.algorithm);
        header.typ = Some(token_type.to_owned());
        header.kid.clone_from(&self.key_id);
        if embed_jwk {
            header.jwk = Some((*self.public).clone());
        }
        header
    }
}
