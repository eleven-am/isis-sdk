//! The account deletions feed through the resource transport: the body cap, the DPoP proof and
//! the renewal of the cached token.

mod support;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use isis_sdk::{ClientAuth, Error, IssuerOptions, ServiceConfig, SigningKey};
use support::{ISSUER, Vector, ok, payload_of, read_json, service_over, service_with};

#[tokio::test]
async fn a_body_over_the_limit_is_refused_not_decoded() {
    let padding = "x".repeat(1 << 20);
    let (_, service) = service_over(move |_| {
        ok(format!(
            r#"{{"deletions":[],"next":0,"padding":"{padding}"}}"#
        ))
    });
    let error = service.deleted_accounts(0).await.expect_err("too large");
    assert!(matches!(error, Error::Http(_)), "{error}");
}

#[tokio::test]
async fn a_bound_token_sends_a_dpop_proof_for_the_feed_request() {
    let vector: Vector = read_json(&["vectors", "v1", "account_deletions.json"]);
    let first = vector.pages[0].body.to_string();
    let (feed, service) = service_with(
        move |_| ok(first.clone()),
        "DPoP",
        ServiceConfig::new("svc", ClientAuth::Secret("s3cret".to_owned()))
            .dpop_key(SigningKey::generate_es256().expect("a key")),
        IssuerOptions::new(),
    );
    service.deleted_accounts(0).await.expect("a page");
    let credential = feed.feed_requests.lock().expect("the log")[0].1.clone();
    assert_eq!(credential, "DPoP feed-token");
    let proofs = feed.feed_proofs.lock().expect("the log");
    let proof = payload_of(&proofs[0]);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"feed-token");
    assert_eq!(proof["htm"], "GET");
    assert_eq!(proof["htu"], format!("{ISSUER}/api/account-deletions"));
    assert_eq!(proof["ath"], URL_SAFE_NO_PAD.encode(digest.as_ref()));
}

#[tokio::test]
async fn the_token_is_renewed_after_it_expires() {
    let now = Arc::new(Mutex::new(std::time::SystemTime::now()));
    let clock = now.clone();
    let vector: Vector = read_json(&["vectors", "v1", "account_deletions.json"]);
    let first = vector.pages[0].body.to_string();
    let (feed, service) = service_with(
        move |_| ok(first.clone()),
        "Bearer",
        ServiceConfig::new("svc", ClientAuth::Secret("s3cret".to_owned())),
        IssuerOptions::new().clock(Arc::new(move || *clock.lock().expect("the clock"))),
    );
    service.deleted_accounts(0).await.expect("a page");
    service.deleted_accounts(0).await.expect("a page");
    assert_eq!(feed.token_requests.load(Ordering::SeqCst), 1);
    *now.lock().expect("the clock") += std::time::Duration::from_secs(2 * 3600);
    service.deleted_accounts(0).await.expect("a page");
    assert_eq!(feed.token_requests.load(Ordering::SeqCst), 2);
}
