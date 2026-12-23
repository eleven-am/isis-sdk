//! A validly signed DPoP proof whose header lists critical extensions is refused (RFC 7515
//! section 4.1.11); the same proof without `crit` is accepted.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;

use super::{Presentation, ProofVerifier, access_token_hash};
use crate::error::{Error, ProofReason, TokenFailure};
use crate::jose::SigningKey;
use crate::replay::CappedReplayStore;

const TARGET: &str = "https://api.example.test/things";
const ACCESS_TOKEN: &str = "access-token-1";

fn claims_at(seconds: u64, id: &str) -> serde_json::Value {
    json!({
        "jti": id,
        "htm": "GET",
        "htu": TARGET,
        "iat": seconds,
        "ath": access_token_hash(ACCESS_TOKEN),
    })
}

#[tokio::test]
async fn a_proof_that_lists_critical_extensions_is_refused() {
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let clock: Arc<dyn Fn() -> SystemTime + Send + Sync> = Arc::new(move || now);
    let key = SigningKey::generate_es256().expect("a key");
    let thumbprint = key.thumbprint().expect("a thumbprint");
    let verifier = ProofVerifier::new(Arc::new(CappedReplayStore::new(16, clock.clone())), clock);
    let verify = |proof: String| {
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
    let plain = key
        .sign_jws("dpop+jwt", true, &claims_at(1_800_000_000, "plain"))
        .expect("a proof");
    verify(plain).await.expect("the control proof is accepted");
    let critical = key
        .sign_jws_critical("dpop+jwt", true, &claims_at(1_800_000_000, "critical"))
        .expect("a proof with crit");
    match verify(critical).await {
        Err(Error::InvalidToken {
            failure: TokenFailure::DpopProof(ProofReason::Malformed),
            detail,
        }) => assert!(detail.contains("critical extensions"), "{detail}"),
        other => panic!("expected the critical-extension refusal, got {other:?}"),
    }
}
