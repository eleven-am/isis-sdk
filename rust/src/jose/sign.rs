//! Signing keys for client assertions and DPoP proofs.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair,
};
use serde_json::{Map, Value, json};

use super::alg::SigAlg;
use super::b64;
use crate::error::Error;

enum Pair {
    Rsa(RsaKeyPair),
    Ec(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
}

/// A private key that signs JWTs.
///
/// RSA keys sign with RS256, P-256 keys with ES256 and Ed25519 keys with EdDSA. Which of these a
/// given use accepts is decided by the caller: client assertions take RSA and P-256 keys, DPoP
/// proofs take all three.
pub struct SigningKey {
    pair: Pair,
    key_id: Option<String>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SigningKey")
            .field("algorithm", &self.algorithm().name())
            .field("key_id", &self.key_id)
            .finish()
    }
}

fn unusable(detail: impl std::fmt::Display) -> Error {
    Error::configuration(format!("signing key unusable: {detail}"))
}

impl SigningKey {
    /// Reads a PKCS#8 private key in DER form. `key_id` becomes the `kid` header; empty means none.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the bytes are not an RSA, P-256 ECDSA or Ed25519
    /// PKCS#8 key.
    pub fn from_pkcs8_der(der: &[u8], key_id: &str) -> Result<Self, Error> {
        let pair = if let Ok(pair) = RsaKeyPair::from_pkcs8(der) {
            Pair::Rsa(pair)
        } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der) {
            Pair::Ec(pair)
        } else if let Ok(pair) = Ed25519KeyPair::from_pkcs8(der) {
            Pair::Ed(pair)
        } else {
            return Err(unusable(
                "only RSA, P-256 ECDSA and Ed25519 PKCS#8 keys are supported",
            ));
        };
        Ok(Self {
            pair,
            key_id: (!key_id.is_empty()).then(|| key_id.to_owned()),
        })
    }

    /// Reads a PKCS#8 private key in PEM form (`-----BEGIN PRIVATE KEY-----`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the text is not PEM or the key is unsupported.
    pub fn from_pkcs8_pem(pem: &str, key_id: &str) -> Result<Self, Error> {
        let body: String = pem
            .lines()
            .map(str::trim)
            .skip_while(|line| *line != "-----BEGIN PRIVATE KEY-----")
            .skip(1)
            .take_while(|line| *line != "-----END PRIVATE KEY-----")
            .collect();
        let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body)
            .map_err(|_| unusable("not a PKCS#8 PEM document"))?;
        Self::from_pkcs8_der(&der, key_id)
    }

    /// Generates a fresh P-256 key, as used for DPoP proofs.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the system random number generator fails.
    pub fn generate_es256() -> Result<Self, Error> {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).map_err(unusable)?;
        Ok(Self {
            pair: Pair::Ec(pair),
            key_id: None,
        })
    }

    /// Generates a fresh 2048-bit RSA key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when the system random number generator fails.
    pub fn generate_rsa_2048(key_id: &str) -> Result<Self, Error> {
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).map_err(unusable)?;
        Ok(Self {
            pair: Pair::Rsa(pair),
            key_id: Some(key_id.to_owned()),
        })
    }

    pub(crate) fn algorithm(&self) -> SigAlg {
        match self.pair {
            Pair::Rsa(_) => SigAlg::Rs256,
            Pair::Ec(_) => SigAlg::Es256,
            Pair::Ed(_) => SigAlg::EdDsa,
        }
    }

    /// The key identifier published in the `kid` header, when one was given.
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    /// The public half as a JWK object, including `kid`, `use` and `alg` when known.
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
        let members = match &self.pair {
            Pair::Rsa(pair) => {
                let components =
                    signature::RsaPublicKeyComponents::<Vec<u8>>::from(pair.public_key());
                json!({"kty": "RSA", "n": b64::encode(&components.n), "e": b64::encode(&components.e)})
            }
            Pair::Ec(pair) => {
                let point = pair.public_key().as_ref();
                json!({"kty": "EC", "crv": "P-256", "x": b64::encode(&point[1..33]), "y": b64::encode(&point[33..65])})
            }
            Pair::Ed(pair) => {
                json!({"kty": "OKP", "crv": "Ed25519", "x": b64::encode(pair.public_key().as_ref())})
            }
        };
        match members {
            Value::Object(members) => Ok(members),
            _ => Err(unusable("public key export failed")),
        }
    }

    /// The RFC 7638 thumbprint of the public key.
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
        let mut header = Map::new();
        header.insert("alg".to_owned(), json!(self.algorithm().name()));
        header.insert("typ".to_owned(), json!(token_type));
        if let Some(key_id) = &self.key_id {
            header.insert("kid".to_owned(), json!(key_id));
        }
        if embed_jwk {
            header.insert("jwk".to_owned(), Value::Object(self.public_members()?));
        }
        let encode = |value: &Value| serde_json::to_vec(value).map(b64::encode).map_err(unusable);
        let signing_input = format!("{}.{}", encode(&Value::Object(header))?, encode(claims)?);
        let signature = self.sign_bytes(signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", b64::encode(signature)))
    }

    fn sign_bytes(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        match &self.pair {
            Pair::Rsa(pair) => {
                let mut signature = vec![0; pair.public_modulus_len()];
                pair.sign(
                    &signature::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    message,
                    &mut signature,
                )
                .map_err(unusable)?;
                Ok(signature)
            }
            Pair::Ec(pair) => Ok(pair
                .sign(&SystemRandom::new(), message)
                .map_err(unusable)?
                .as_ref()
                .to_vec()),
            Pair::Ed(pair) => Ok(pair.sign(message).as_ref().to_vec()),
        }
    }
}
