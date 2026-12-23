//! Token exchange: a service acts for a person towards another API.

use std::collections::BTreeMap;

use isis_sdk::{ClientAuth, Introspection, ResourceConfig, ServiceConfig, SignIn, SubjectKind};

use crate::app::{app_for, signed_in_through};
use crate::browser::Browser;
use crate::envoy::issuer_for;
use crate::stack::stack;

#[tokio::test]
async fn token_exchange_delegates_a_users_token_to_another_api() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let (user_scope, target_scope) = (world.scope("other.read"), world.scope("target.read"));
    let web = &world.applications.web;
    let app = app_for(
        world,
        ClientAuth::Secret(web.client_secret.clone()),
        &web.client_id,
        &["profile", &user_scope],
    )
    .await;
    let signed_in = signed_in_through(
        stack,
        &app,
        &Browser::new(stack),
        SignIn {
            parameters: BTreeMap::from([(
                "resource".to_owned(),
                world.resources.other.uri.clone(),
            )]),
            ..SignIn::default()
        },
    )
    .await;

    let issuer = issuer_for(world).await;
    let other = &world.resources.other;
    let actor = issuer
        .service(ServiceConfig::new(
            &other.client_id,
            ClientAuth::Secret(other.client_secret.clone()),
        ))
        .expect("a service");
    let exchanged = actor
        .exchange(
            &signed_in.tokens.access_token,
            &world.resources.target.uri,
            std::slice::from_ref(&target_scope),
        )
        .await
        .expect("an exchange");
    let target = &world.resources.target;
    let resource = issuer
        .resource(
            ResourceConfig::new(&target.uri).introspection(Introspection {
                client_id: target.client_id.clone(),
                auth: ClientAuth::Secret(target.client_secret.clone()),
            }),
        )
        .expect("a resource");
    let (parts, ()) = http::Request::get(&target.uri)
        .header(
            "authorization",
            format!("Bearer {}", exchanged.access_token),
        )
        .body(())
        .expect("a request")
        .into_parts();
    let caller = resource.verify(&parts).await.expect("a delegated caller");
    assert_eq!(caller.subject, signed_in.caller.subject);
    assert_eq!(caller.kind, SubjectKind::User);
    assert!(caller.has_scope(&target_scope));
    assert_eq!(caller.actor, other.client_id);
}
