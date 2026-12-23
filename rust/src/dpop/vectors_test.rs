//! Runs `spec/dpop/v1/proofs.json` against the proof verifier, as the Go and TypeScript SDKs do.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{Presentation, ProofVerifier};
use crate::error::{Error, TokenFailure};
use crate::replay::CappedReplayStore;

#[derive(Deserialize)]
struct Verify {
    method: String,
    url: String,
    access_token: String,
    jkt: String,
    at: String,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    proof: String,
    verify: Verify,
    presentations: usize,
    failure: String,
}

fn vectors() -> Vec<Vector> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/dpop/v1/proofs.json");
    let raw = std::fs::read(path).expect("the DPoP vector file");
    let vectors: Vec<Vector> = serde_json::from_slice(&raw).expect("readable DPoP vectors");
    assert!(!vectors.is_empty(), "the DPoP vector file has no entries");
    vectors
}

fn verifier_at(text: &str) -> ProofVerifier {
    let seconds = OffsetDateTime::parse(text, &Rfc3339)
        .expect("an RFC 3339 time")
        .unix_timestamp();
    let at = UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).expect("a positive time"));
    let clock: Arc<dyn Fn() -> SystemTime + Send + Sync> = Arc::new(move || at);
    ProofVerifier::new(Arc::new(CappedReplayStore::new(1024, clock.clone())), clock)
}

#[tokio::test]
async fn every_vector_is_decided_as_specified() {
    for vector in vectors() {
        let verifier = verifier_at(&vector.verify.at);
        let presentation = Presentation {
            proof: &vector.proof,
            method: &vector.verify.method,
            target: &vector.verify.url,
            access_token: &vector.verify.access_token,
            thumbprint: &vector.verify.jkt,
        };
        for _ in 1..vector.presentations {
            verifier
                .verify(&presentation)
                .await
                .unwrap_or_else(|error| {
                    panic!("{}: an earlier presentation: {error}", vector.name)
                });
        }
        let outcome = verifier.verify(&presentation).await;
        if vector.failure.is_empty() {
            outcome.unwrap_or_else(|error| panic!("{}: {error}", vector.name));
            continue;
        }
        match outcome {
            Err(Error::InvalidToken {
                failure: TokenFailure::DpopProof(reason),
                ..
            }) => assert_eq!(reason.as_str(), vector.failure, "{}", vector.name),
            other => panic!(
                "{}: expected {}, got {other:?}",
                vector.name, vector.failure
            ),
        }
    }
}
