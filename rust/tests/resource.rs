//! The resource role end to end against the fake issuer: Bearer and DPoP tokens, refusals and
//! their challenges.

use http::request::Parts;
use http::{Request, StatusCode};
use isis_sdk::testing::{FakeIssuer, dpop_proof};
use isis_sdk::{
    Caller, Credential, Error, IssuerOptions, ProofReason, Requirement, Resource, ResourceConfig,
    SigningKey, SubjectKind, TokenFailure,
};

const API: &str = "https://api.sdk.test/v1";

async fn setup() -> (FakeIssuer, Resource) {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let resource = fake
        .issuer(IssuerOptions::new())
        .await
        .expect("discovery")
        .resource(ResourceConfig::new(API))
        .expect("a resource");
    (fake, resource)
}

fn caller() -> Caller {
    let mut caller = Caller::new("user-1", SubjectKind::User, Credential::Oauth);
    caller.scopes = vec!["read".to_owned(), "write".to_owned()];
    caller
}

fn parts(builder: http::request::Builder) -> Parts {
    builder.body(()).expect("a request").into_parts().0
}

fn bearer(token: &str) -> Parts {
    parts(Request::get(API).header("authorization", format!("Bearer {token}")))
}

fn dpop(token: &str, proofs: &[String]) -> Parts {
    let mut builder = Request::get(API).header("authorization", format!("DPoP {token}"));
    for proof in proofs {
        builder = builder.header("dpop", proof);
    }
    parts(builder)
}

fn proof_failure(error: &Error) -> Option<ProofReason> {
    match error.token_failure() {
        Some(TokenFailure::DpopProof(reason)) => Some(reason),
        _ => None,
    }
}

#[tokio::test]
async fn a_bearer_token_yields_its_caller() {
    let (fake, resource) = setup().await;
    let token = fake
        .access_token_for(API, &caller(), None)
        .expect("a token");
    let verified = resource.verify(&bearer(&token)).await.expect("accepted");
    assert_eq!(verified.subject, "user-1");
    assert_eq!(verified.credential, Credential::Oauth);
    assert!(verified.has_scope("write"));
}

#[tokio::test]
async fn a_request_without_credential_is_challenged_with_both_schemes() {
    let (_, resource) = setup().await;
    let request = parts(Request::get(API));
    let error = resource.verify(&request).await.expect_err("refused");
    assert!(matches!(error, Error::NoCredential));
    let refusal = resource.refusal(&error, &request);
    assert_eq!(refusal.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refusal.challenges.len(), 2);
    assert!(refusal.challenges[0].starts_with("Bearer resource_metadata=\""));
    assert!(
        refusal.challenges[1].starts_with("DPoP algs=\"ES256 RS256 EdDSA\", resource_metadata=")
    );
    assert_eq!(
        resource.metadata_url(),
        "https://api.sdk.test/.well-known/oauth-protected-resource/v1"
    );
}

#[tokio::test]
async fn a_token_for_another_audience_is_refused_with_an_invalid_token_challenge() {
    let (fake, resource) = setup().await;
    let token = fake
        .access_token_for("https://other.sdk.test", &caller(), None)
        .expect("a token");
    let request = bearer(&token);
    let error = resource.verify(&request).await.expect_err("refused");
    assert_eq!(error.token_failure(), Some(TokenFailure::WrongAudience));
    let refusal = resource.refusal(&error, &request);
    assert!(refusal.challenges[0].starts_with("Bearer error=\"invalid_token\""));
}

#[tokio::test]
async fn a_bound_token_presented_as_bearer_is_refused_with_a_dpop_challenge() {
    let (fake, resource) = setup().await;
    let key = SigningKey::generate_es256().expect("a key");
    let thumbprint = key.thumbprint().expect("a thumbprint");
    let token = fake
        .access_token_for(API, &caller(), Some(&thumbprint))
        .expect("a token");
    let request = bearer(&token);
    let error = resource.verify(&request).await.expect_err("refused");
    assert_eq!(error.token_failure(), Some(TokenFailure::SenderConstrained));
    let refusal = resource.refusal(&error, &request);
    assert!(refusal.challenges[0].starts_with("DPoP error=\"invalid_token\", algs="));
}

#[tokio::test]
async fn a_dpop_proof_is_accepted_once() {
    let (fake, resource) = setup().await;
    let key = SigningKey::generate_es256().expect("a key");
    let thumbprint = key.thumbprint().expect("a thumbprint");
    let token = fake
        .access_token_for(API, &caller(), Some(&thumbprint))
        .expect("a token");
    let proof = dpop_proof(&key, "GET", API, &token).expect("a proof");
    let request = dpop(&token, &[proof]);
    resource.verify(&request).await.expect("the first use");
    let error = resource.verify(&request).await.expect_err("a replay");
    assert_eq!(proof_failure(&error), Some(ProofReason::Replayed));
    let refusal = resource.refusal(&error, &request);
    assert!(refusal.challenges[0].starts_with("DPoP error=\"invalid_dpop_proof\""));
}

#[tokio::test]
async fn a_dpop_request_must_carry_exactly_one_proof_for_its_own_url() {
    let (fake, resource) = setup().await;
    let key = SigningKey::generate_es256().expect("a key");
    let thumbprint = key.thumbprint().expect("a thumbprint");
    let token = fake
        .access_token_for(API, &caller(), Some(&thumbprint))
        .expect("a token");
    let proof = |url: &str| dpop_proof(&key, "GET", url, &token).expect("a proof");
    let missing = resource.verify(&dpop(&token, &[])).await.expect_err("none");
    assert_eq!(proof_failure(&missing), Some(ProofReason::Missing));
    let two = [proof(API), proof(API)];
    let many = resource.verify(&dpop(&token, &two)).await.expect_err("two");
    assert_eq!(proof_failure(&many), Some(ProofReason::TooMany));
    let elsewhere = proof("https://api.sdk.test/v2");
    let wrong = resource
        .verify(&dpop(&token, &[elsewhere]))
        .await
        .expect_err("other url");
    assert_eq!(proof_failure(&wrong), Some(ProofReason::WrongUrl));
}

#[tokio::test]
async fn the_dpop_scheme_with_an_unbound_token_is_refused() {
    let (fake, resource) = setup().await;
    let key = SigningKey::generate_es256().expect("a key");
    let token = fake
        .access_token_for(API, &caller(), None)
        .expect("a token");
    let proof = dpop_proof(&key, "GET", API, &token).expect("a proof");
    let error = resource
        .verify(&dpop(&token, &[proof]))
        .await
        .expect_err("refused");
    assert_eq!(error.token_failure(), Some(TokenFailure::UnboundDpop));
}

#[tokio::test]
async fn unavailable_issuer_keys_are_a_503_without_challenge() {
    let (fake, resource) = setup().await;
    let token = fake
        .access_token_for(API, &caller(), None)
        .expect("a token");
    fake.set_available(false);
    let request = bearer(&token);
    let error = resource
        .verify(&request)
        .await
        .expect_err("keys unavailable");
    let refusal = resource.refusal(&error, &request);
    assert_eq!(refusal.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(refusal.challenges.is_empty());
}

#[tokio::test]
async fn a_configured_public_url_decides_the_target_of_the_proof() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let resource =
        fake.issuer(IssuerOptions::new())
            .await
            .expect("discovery")
            .resource(ResourceConfig::new(API).public_url(std::sync::Arc::new(
                |request: &Parts| Some(format!("https://public.sdk.test{}", request.uri.path())),
            )))
            .expect("a resource");
    let key = SigningKey::generate_es256().expect("a key");
    let thumbprint = key.thumbprint().expect("a thumbprint");
    let token = fake
        .access_token_for(API, &caller(), Some(&thumbprint))
        .expect("a token");
    let proof = dpop_proof(&key, "GET", "https://public.sdk.test/v1", &token).expect("a proof");
    resource
        .verify(&dpop(&token, &[proof]))
        .await
        .expect("accepted");
}

#[test]
fn any_scope_is_met_by_one_scope_and_never_by_an_empty_list() {
    let mut caller = Caller::new("user-1", SubjectKind::User, Credential::Oauth);
    caller.scopes = vec!["admin".to_owned()];
    let requirement = Requirement::any_scope(["read", "admin"]);
    assert!(requirement.is_met_by(&caller));
    caller.scopes = vec!["write".to_owned()];
    assert!(!requirement.is_met_by(&caller));
    assert!(!requirement.is_met_by(&Caller::new("u", SubjectKind::User, Credential::Oauth)));
    assert!(!Requirement::any_scope(Vec::<String>::new()).is_met_by(&caller));
}

#[tokio::test]
async fn the_any_scope_challenge_names_only_the_first_scope() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let resource = fake
        .issuer(IssuerOptions::new())
        .await
        .expect("discovery")
        .resource(ResourceConfig::new(API))
        .expect("a resource");
    let request: Parts = Request::get(API)
        .body(())
        .expect("a request")
        .into_parts()
        .0;
    let refusal =
        resource.refusal_for_scope(&Requirement::any_scope(["billing", "admin"]), &request);
    assert_eq!(refusal.status, StatusCode::FORBIDDEN);
    assert!(refusal.challenges[0].contains(r#"error="insufficient_scope", scope="billing""#));
    let all_of = resource.refusal_for_scope(&Requirement::scopes(["billing", "admin"]), &request);
    assert!(all_of.challenges[0].contains(r#"scope="billing admin""#));
}
