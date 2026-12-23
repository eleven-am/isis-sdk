//! The gate role through Envoy.

use isis_sdk::{Credential, SubjectKind};

use crate::stack::{Upstream, issuer_for, send_through_envoy, send_to_upstream, stack};

const ADMIN_EMAIL: &str = "admin@sdk.test";

#[tokio::test]
async fn envoy_delivers_a_verifiable_assertion_for_a_person() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let upstream = Upstream::start(world, &issuer_for(world).await).await;
    let authorization = format!("Bearer {}", world.admin.user_key);
    let reply = send_through_envoy(
        world,
        &world.applications.plain.host,
        "/photos",
        Some(&authorization),
    )
    .await;
    assert_eq!(reply.status, 200);
    let caller = upstream.take().expect("the upstream saw a request");
    assert_eq!(caller.kind, SubjectKind::User);
    assert_eq!(caller.credential, Credential::UserKey);
    let person = caller.person.expect("a person");
    assert_eq!(person.email, ADMIN_EMAIL);
    assert!(person.email_verified);
}

#[tokio::test]
async fn envoy_refuses_an_anonymous_request() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let reply = send_through_envoy(world, &world.applications.plain.host, "/photos", None).await;
    assert_eq!(reply.status, 401);
}

#[tokio::test]
async fn the_upstream_refuses_forged_headers_that_bypass_the_proxy() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let upstream = Upstream::start(world, &issuer_for(world).await).await;
    let forged = [
        ("x-isis-user-id", "someone"),
        ("x-isis-subject-type", "user"),
        ("x-isis-scopes", "admin"),
    ];
    let reply = send_to_upstream(world, &world.applications.plain.host, &forged).await;
    assert_eq!(reply.status, 401);
    assert_eq!(upstream.count(), 0);
}
