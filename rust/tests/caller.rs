//! What a gate assertion says about the caller: `credential_expires`, `amr` and `has_group`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::{HeaderMap, HeaderValue};
use isis_sdk::testing::{FakeIssuer, TYPE_ASSERTION};
use isis_sdk::{
    AMR_MULTI_FACTOR, AMR_PASSWORD, Caller, Credential, Error, IssuerOptions, Profile,
    StandardProfile, SubjectKind,
};
use serde_json::{Value, json};

const AUDIENCE: &str = "https://app.sdk.test";

fn user() -> Caller {
    Caller::new("user-1", SubjectKind::User, Credential::Session)
}

fn header(assertion: &str, name: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        name,
        HeaderValue::from_str(assertion).expect("a header value"),
    );
    headers
}

fn assertion_headers(fake: &FakeIssuer, caller: &Caller) -> HeaderMap {
    let assertion = fake.assertion_for(AUDIENCE, caller).expect("an assertion");
    header(&assertion, "x-isis-assertion")
}

async fn isis_assertion_with(fake: &FakeIssuer, claim: Option<Value>) -> HeaderMap {
    let mut claims = fake.standard_claims(AUDIENCE, Duration::from_secs(60));
    claims.insert("sub".to_owned(), json!("user-1"));
    claims.insert("htm".to_owned(), json!("GET"));
    claims.insert("htu".to_owned(), json!(format!("{AUDIENCE}/")));
    claims.insert("credential".to_owned(), json!("session"));
    claims.insert("subject_type".to_owned(), json!("user"));
    if let Some(claim) = claim {
        claims.insert("credential_exp".to_owned(), claim);
    }
    header(
        &fake.sign(TYPE_ASSERTION, claims).expect("an assertion"),
        "x-isis-assertion",
    )
}

async fn verify_isis(fake: &FakeIssuer, headers: &HeaderMap) -> Result<Caller, Error> {
    let mut request = http::Request::new(()).into_parts().0;
    request.headers = headers.clone();
    fake.issuer(IssuerOptions::new())
        .await
        .expect("discovery")
        .gate(AUDIENCE)
        .expect("a gate")
        .verify_request(&request, None)
        .await
}

#[tokio::test]
async fn the_gate_reads_credential_expires_from_the_assertion() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let deadline = UNIX_EPOCH
        + Duration::from_secs(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 600,
        );
    let mut caller = user();
    caller.credential_expires = Some(deadline);
    let admitted = verify_isis(&fake, &assertion_headers(&fake, &caller))
        .await
        .expect("a caller");
    assert_eq!(admitted.credential_expires, Some(deadline));
}

#[tokio::test]
async fn credential_expires_is_none_without_the_claim() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let admitted = verify_isis(&fake, &assertion_headers(&fake, &user()))
        .await
        .expect("a caller");
    assert_eq!(admitted.credential_expires, None);
}

#[tokio::test]
async fn a_float_credential_exp_is_truncated_to_seconds() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let headers = isis_assertion_with(&fake, Some(json!(1_893_456_000.75))).await;
    let caller = verify_isis(&fake, &headers).await.expect("a caller");
    assert_eq!(
        caller.credential_expires,
        Some(UNIX_EPOCH + Duration::from_secs(1_893_456_000))
    );
}

#[tokio::test]
async fn a_credential_exp_below_one_second_is_unknown() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    for claim in [json!(0.5), json!(-0.5)] {
        let headers = isis_assertion_with(&fake, Some(claim.clone())).await;
        let caller = verify_isis(&fake, &headers).await.expect("a caller");
        assert_eq!(caller.credential_expires, None, "{claim}");
    }
}

#[tokio::test]
async fn an_out_of_range_credential_exp_is_malformed() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    for claim in [
        json!(253_402_300_800_u64),
        json!(1e30),
        json!(u64::MAX),
        json!(-1e30),
    ] {
        let headers = isis_assertion_with(&fake, Some(claim.clone())).await;
        let outcome = verify_isis(&fake, &headers).await;
        assert!(
            matches!(&outcome, Err(error) if error.is_invalid_token()),
            "{claim}: {outcome:?}"
        );
    }
}

#[tokio::test]
async fn a_non_numeric_credential_exp_is_malformed_under_the_isis_profile() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    for claim in [json!("soon"), json!("1893456000"), Value::Null] {
        let headers = isis_assertion_with(&fake, Some(claim.clone())).await;
        let outcome = verify_isis(&fake, &headers).await;
        assert!(
            matches!(&outcome, Err(error) if error.is_invalid_token()),
            "{claim}: {outcome:?}"
        );
    }
}

#[tokio::test]
async fn a_standards_profile_ignores_credential_exp() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let profile = Profile::standard(StandardProfile {
        access_token_types: Some(vec!["JWT".to_owned()]),
        assertion_type: "JWT".to_owned(),
        assertion_header: "x-assertion".to_owned(),
        ..StandardProfile::default()
    })
    .expect("a profile");
    let gate = fake
        .issuer(IssuerOptions::new().profile(profile))
        .await
        .expect("discovery")
        .gate(AUDIENCE)
        .expect("a gate");
    for claim in [json!(1_893_456_000), json!("soon"), Value::Null] {
        let mut claims = fake.standard_claims(AUDIENCE, Duration::from_secs(60));
        claims.insert("sub".to_owned(), json!("user-1"));
        claims.insert("credential_exp".to_owned(), claim.clone());
        let headers = header(
            &fake.sign("JWT", claims).expect("an assertion"),
            "x-assertion",
        );
        let caller = gate.verify(&headers).await.expect("a caller");
        assert_eq!(caller.credential_expires, None, "{claim}");
    }
}

#[test]
fn has_group_reports_membership() {
    let mut caller = user();
    caller.groups = vec!["staff".to_owned(), "ops".to_owned()];
    assert!(caller.has_group("ops") && !caller.has_group("admin"));
    assert!(!user().has_group(""));
}

#[tokio::test]
async fn amr_is_read_from_the_claim_and_empty_without_it() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let mut signed_in = user();
    signed_in.amr = vec![AMR_PASSWORD.to_owned(), AMR_MULTI_FACTOR.to_owned()];
    let admitted = verify_isis(&fake, &assertion_headers(&fake, &signed_in))
        .await
        .expect("a caller");
    assert_eq!(admitted.amr, ["pwd", "mfa"]);
    let bare = verify_isis(&fake, &assertion_headers(&fake, &user()))
        .await
        .expect("a caller");
    assert!(bare.amr.is_empty());
}

#[tokio::test]
async fn a_non_array_amr_is_malformed() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let mut claims = fake.standard_claims(AUDIENCE, Duration::from_secs(60));
    claims.insert("sub".to_owned(), json!("user-1"));
    claims.insert("htm".to_owned(), json!("GET"));
    claims.insert("htu".to_owned(), json!(format!("{AUDIENCE}/")));
    claims.insert("credential".to_owned(), json!("session"));
    claims.insert("subject_type".to_owned(), json!("user"));
    claims.insert("amr".to_owned(), json!("pwd"));
    let headers = header(
        &fake.sign(TYPE_ASSERTION, claims).expect("an assertion"),
        "x-isis-assertion",
    );
    let error = verify_isis(&fake, &headers).await.expect_err("refused");
    assert!(error.is_invalid_token(), "{error}");
}

#[tokio::test]
async fn a_profile_claim_that_is_not_a_string_is_absent_not_malformed() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let mut claims = fake.standard_claims(AUDIENCE, Duration::from_secs(60));
    claims.insert("sub".to_owned(), json!("user-1"));
    claims.insert("htm".to_owned(), json!("GET"));
    claims.insert("htu".to_owned(), json!(format!("{AUDIENCE}/")));
    claims.insert("credential".to_owned(), json!("session"));
    claims.insert("subject_type".to_owned(), json!("user"));
    claims.insert("email".to_owned(), json!(42));
    claims.insert("name".to_owned(), json!({"first": "Ada"}));
    claims.insert("given_name".to_owned(), json!(7));
    claims.insert("family_name".to_owned(), json!(["x"]));
    claims.insert("picture".to_owned(), json!(true));
    let assertion = fake.sign(TYPE_ASSERTION, claims).expect("an assertion");
    let odd = verify_isis(&fake, &header(&assertion, "x-isis-assertion"))
        .await
        .expect("a token with odd profile claims");
    let person = odd.person.unwrap_or_default();
    assert_eq!(
        (
            person.email,
            person.name,
            person.given_name,
            person.family_name,
            person.picture
        ),
        Default::default(),
        "non-string profile claims must be absent"
    );

    let mut claims = fake.standard_claims(AUDIENCE, Duration::from_secs(60));
    claims.insert("sub".to_owned(), json!("user-1"));
    claims.insert("htm".to_owned(), json!("GET"));
    claims.insert("htu".to_owned(), json!(format!("{AUDIENCE}/")));
    claims.insert("credential".to_owned(), json!("session"));
    claims.insert("subject_type".to_owned(), json!("user"));
    claims.insert("email".to_owned(), json!("ada@example.com"));
    let assertion = fake.sign(TYPE_ASSERTION, claims).expect("an assertion");
    let plain = verify_isis(&fake, &header(&assertion, "x-isis-assertion"))
        .await
        .expect("a token with a string email");
    assert_eq!(plain.person.expect("a person").email, "ada@example.com");
}
