//! A DPoP proof whose header lists critical extensions is refused (RFC 7515 section 4.1.11).

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use super::{Presentation, ProofVerifier, Prover};
use crate::error::{Error, ProofReason, TokenFailure};
use crate::jose::{SigningKey, b64};
use crate::replay::CappedReplayStore;

const TARGET: &str = "https://api.example.test/things";
const ACCESS_TOKEN: &str = "access-token-1";

fn with_critical_header(proof: &str) -> String {
    let mut segments: Vec<&str> = proof.split('.').collect();
    let mut header: Value =
        serde_json::from_slice(&b64::decode(segments[0]).expect("a header")).expect("JSON");
    header["crit"] = json!(["exp"]);
    let rewritten = b64::encode(header.to_string());
    segments[0] = &rewritten;
    segments.join(".")
}

#[tokio::test]
async fn a_proof_that_lists_critical_extensions_is_malformed() {
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let clock: Arc<dyn Fn() -> SystemTime + Send + Sync> = Arc::new(move || now);
    let key = SigningKey::generate_es256().expect("a key");
    let thumbprint = key.thumbprint().expect("a thumbprint");
    let proof = Prover::new(key)
        .proof("GET", TARGET, ACCESS_TOKEN, now)
        .expect("a proof");
    let verifier = ProofVerifier::new(Arc::new(CappedReplayStore::new(16, clock.clone())), clock);
    let presentation = |proof: String| {
        let (verifier, thumbprint) = (&verifier, &thumbprint);
        async move {
            verifier
                .verify(&Presentation {
                    proof: &proof,
                    method: "GET",
                    target: TARGET,
                    access_token: ACCESS_TOKEN,
                    thumbprint,
                })
                .await
        }
    };
    let refused = presentation(with_critical_header(&proof)).await;
    assert!(
        matches!(
            refused,
            Err(Error::InvalidToken {
                failure: TokenFailure::DpopProof(ProofReason::Malformed),
                ..
            })
        ),
        "{refused:?}"
    );
    let accepted = presentation(proof.clone()).await;
    assert!(accepted.is_ok(), "{accepted:?}");
}
