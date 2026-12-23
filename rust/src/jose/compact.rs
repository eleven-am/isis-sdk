//! Compact JWS parsing.

use serde_json::{Map, Value};

use super::alg::SigAlg;
use super::b64;

/// A compact JWS split into its decoded parts. The signing input is the first two segments joined
/// by a dot, exactly as received.
pub(crate) struct Compact<'raw> {
    pub(crate) signing_input: &'raw str,
    pub(crate) header: Map<String, Value>,
    pub(crate) payload: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

impl<'raw> Compact<'raw> {
    /// Splits and decodes `raw`; the error is a description of what is wrong.
    pub(crate) fn parse(raw: &'raw str) -> Result<Self, String> {
        let segments: Vec<&str> = raw.split('.').collect();
        let [header, payload, signature] = segments[..] else {
            return Err("compact JWS format must have three parts".to_owned());
        };
        let decode = |segment: &str| {
            b64::decode(segment).ok_or_else(|| "segment is not base64url".to_owned())
        };
        let header_bytes = decode(header)?;
        let header = match serde_json::from_slice::<Value>(&header_bytes) {
            Ok(Value::Object(members)) => members,
            _ => return Err("the protected header is not a JSON object".to_owned()),
        };
        Ok(Self {
            signing_input: &raw[..raw.len() - signature.len() - 1],
            header,
            payload: decode(payload)?,
            signature: decode(signature)?,
        })
    }

    /// The `alg` header when it names an algorithm in `allowed`.
    pub(crate) fn algorithm_in(&self, allowed: &[SigAlg]) -> Option<SigAlg> {
        let name = self.header.get("alg")?.as_str()?;
        SigAlg::parse(name).filter(|algorithm| allowed.contains(algorithm))
    }

    /// The `kid` header, empty when absent or not a string.
    pub(crate) fn key_id(&self) -> &str {
        self.header.get("kid").and_then(Value::as_str).unwrap_or("")
    }
}
