//! A token the issuer reported inactive is refused again for 30 seconds without asking; active
//! answers and failures are never remembered.

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use isis_sdk::{
    ClientAuth, Error, Introspection, Issuer, IssuerMetadata, IssuerOptions, Resource,
    ResourceConfig,
};
use serde_json::json;
use support::ScriptedClient;

const RESOURCE: &str = "https://api.example.test";
const ISSUER: &str = "https://idp.example.test";

struct Setup {
    resource: Resource,
    asked: Arc<AtomicUsize>,
    now: Arc<Mutex<SystemTime>>,
}

fn setup(status: u16, active: bool) -> Setup {
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = asked.clone();
    let client = ScriptedClient::new(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        (
            status,
            json!({"active": active, "iss": ISSUER, "aud": RESOURCE, "sub": "user-1", "scope": "read", "subject_type": "user"}),
        )
    });
    let now = Arc::new(Mutex::new(SystemTime::now()));
    let clock = now.clone();
    let issuer = Issuer::new(
        IssuerMetadata {
            issuer: ISSUER.to_owned(),
            jwks_uri: format!("{ISSUER}/jwks"),
            token_endpoint: format!("{ISSUER}/token"),
            introspection_endpoint: format!("{ISSUER}/introspect"),
            ..IssuerMetadata::default()
        },
        IssuerOptions::new()
            .http_client(client)
            .clock(Arc::new(move || *clock.lock().expect("the clock"))),
    )
    .expect("an issuer");
    let resource = issuer
        .resource(ResourceConfig::new(RESOURCE).introspection(Introspection {
            client_id: "svc".to_owned(),
            auth: ClientAuth::Secret("s3cret".to_owned()),
        }))
        .expect("a resource");
    Setup {
        resource,
        asked,
        now,
    }
}

async fn verify(setup: &Setup) -> Result<isis_sdk::Caller, Error> {
    let (parts, ()) = http::Request::get(RESOURCE)
        .header("authorization", "Bearer opaque-token")
        .body(())
        .expect("a request")
        .into_parts();
    setup.resource.verify(&parts).await
}

#[tokio::test]
async fn an_inactive_token_is_introspected_once_within_thirty_seconds() {
    let setup = setup(200, false);
    assert!(verify(&setup).await.is_err());
    assert!(verify(&setup).await.is_err());
    assert_eq!(setup.asked.load(Ordering::SeqCst), 1, "inside the window");
    *setup.now.lock().expect("the clock") += Duration::from_secs(31);
    assert!(verify(&setup).await.is_err());
    assert_eq!(setup.asked.load(Ordering::SeqCst), 2, "after the window");
}

#[tokio::test]
async fn an_active_token_is_introspected_every_time() {
    let setup = setup(200, true);
    for _ in 0..3 {
        verify(&setup).await.expect("an active token");
    }
    assert_eq!(setup.asked.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn an_introspection_failure_is_not_remembered() {
    let setup = setup(503, false);
    for _ in 0..2 {
        assert!(matches!(
            verify(&setup).await,
            Err(Error::IntrospectionUnavailable(_))
        ));
    }
    assert_eq!(setup.asked.load(Ordering::SeqCst), 2);
}
