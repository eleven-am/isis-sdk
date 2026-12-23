//! The gate role through Envoy.

use isis_sdk::{Credential, SubjectKind};

use crate::envoy::send_through_envoy;
use crate::stack::stack;
use crate::upstream::upstream;

const ADMIN_EMAIL: &str = "admin@sdk.test";

#[tokio::test]
async fn envoy_delivers_a_verifiable_assertion_for_a_person() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let lane = upstream(world).lane(world).await;
    let authorization = format!("Bearer {}", world.admin.user_key);
    let reply = send_through_envoy(
        world,
        &world.applications.plain.host,
        &format!("/photos?{}", lane.query()),
        &[("authorization", &authorization)],
    )
    .await;
    assert_eq!(reply.status, 200);
    let caller = lane.next().await;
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
    let reply = send_through_envoy(world, &world.applications.plain.host, "/photos", &[]).await;
    assert_eq!(reply.status, 401);
}

#[tokio::test]
async fn the_upstream_refuses_forged_headers_that_bypass_the_proxy() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let lane = upstream(world).lane(world).await;
    let port = world
        .origins
        .upstream_address
        .rsplit(':')
        .next()
        .unwrap_or("0");
    let reply = crate::envoy::get(
        &format!("http://127.0.0.1:{port}/photos?{}", lane.query()),
        &[
            ("host", &world.applications.plain.host),
            ("x-isis-user-id", "someone"),
            ("x-isis-subject-type", "user"),
            ("x-isis-scopes", "admin"),
        ],
    )
    .await;
    assert_eq!(reply.status, 401);
    assert_eq!(lane.count(), 0);
}
