//! The service role against the stack: client credentials with a secret and with a signing key,
//! DPoP-bound tokens through Envoy, and hosted APIs.

use bytes::Bytes;
use http::Request;
use isis_sdk::{
    ClientAuth, Credential, Error, Introspection, Issuer, Resource, ResourceConfig, ServiceClient,
    ServiceConfig, SigningKey, SubjectKind, TokenType,
};

use crate::envoy::{issuer_for, send_through_envoy};
use crate::stack::{World, stack};
use crate::upstream::upstream;

fn secret_service(world: &World, issuer: &Issuer, dpop: Option<SigningKey>) -> ServiceClient {
    let service = &world.services.secret;
    let mut config = ServiceConfig::new(
        &service.client_id,
        ClientAuth::Secret(service.client_secret.clone()),
    );
    if let Some(key) = dpop {
        config = config.dpop_key(key);
    }
    issuer.service(config).expect("a service")
}

fn vault_resource(world: &World, issuer: &Issuer, introspect: bool) -> Resource {
    let vault = &world.resources.vault;
    let mut config = ResourceConfig::new(&vault.uri);
    if introspect {
        config = config.introspection(Introspection {
            client_id: vault.client_id.clone(),
            auth: ClientAuth::Secret(vault.client_secret.clone()),
        });
    }
    issuer.resource(config).expect("a resource")
}

pub fn bearer_parts(target: &str, token: &str) -> http::request::Parts {
    Request::get(target)
        .header("authorization", format!("Bearer {token}"))
        .body(())
        .expect("a request")
        .into_parts()
        .0
}

fn get(url: &str) -> Request<Bytes> {
    Request::get(url).body(Bytes::new()).expect("a request")
}

#[tokio::test]
async fn client_credentials_with_a_secret_verify_locally_and_by_introspection() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let issuer = issuer_for(world).await;
    let scope = world.scope("things.read");
    let tokens = secret_service(world, &issuer, None)
        .token_source(&world.resources.vault.uri, std::slice::from_ref(&scope))
        .token()
        .await
        .expect("a token");
    assert_eq!(tokens.token_type, TokenType::Bearer);
    for introspect in [false, true] {
        let parts = bearer_parts(&world.resources.vault.uri, &tokens.access_token);
        let caller = vault_resource(world, &issuer, introspect)
            .verify(&parts)
            .await
            .unwrap_or_else(|error| panic!("introspect={introspect}: {error}"));
        assert_eq!(caller.kind, SubjectKind::Service);
        assert_eq!(caller.client_id, world.services.secret.client_id);
        assert_eq!(caller.credential, Credential::Oauth);
        assert!(caller.has_scope(&scope));
        assert!(
            caller
                .service
                .is_none_or(|service| !service.owner_id.is_empty())
        );
    }
}

#[tokio::test]
async fn introspection_refuses_a_token_for_another_resource() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let issuer = issuer_for(world).await;
    let tokens = secret_service(world, &issuer, None)
        .token_source(&world.resources.vault.uri, &[])
        .token()
        .await
        .expect("a token");
    let other = &world.resources.other;
    let resource = issuer
        .resource(
            ResourceConfig::new(&other.uri).introspection(Introspection {
                client_id: other.client_id.clone(),
                auth: ClientAuth::Secret(other.client_secret.clone()),
            }),
        )
        .expect("a resource");
    let parts = bearer_parts(&other.uri, &tokens.access_token);
    assert!(
        resource.verify(&parts).await.is_err(),
        "a token for one resource was accepted by another"
    );
}

#[tokio::test]
async fn client_credentials_with_a_private_key_jwt() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let issuer = issuer_for(world).await;
    let key = &world.services.key;
    let signing = SigningKey::from_pkcs8_pem(&key.private_key_pkcs8_pem, &key.key_id)
        .expect("the seeded signing key");
    let service = issuer
        .service(ServiceConfig::new(
            &key.client_id,
            ClientAuth::PrivateKey(signing),
        ))
        .expect("a service");
    let scope = world.scope("things.read");
    for _ in 0..2 {
        let tokens = service
            .token_source(&world.resources.vault.uri, std::slice::from_ref(&scope))
            .token()
            .await
            .expect("a token");
        let parts = bearer_parts(&world.resources.vault.uri, &tokens.access_token);
        let caller = vault_resource(world, &issuer, true)
            .verify(&parts)
            .await
            .expect("a caller");
        assert_eq!(caller.client_id, key.client_id);
    }
}

#[tokio::test]
async fn a_private_key_jwt_is_refused_with_the_wrong_key() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let stranger = SigningKey::generate_es256().expect("a key");
    let service = issuer_for(world)
        .await
        .service(ServiceConfig::new(
            &world.services.key.client_id,
            ClientAuth::PrivateKey(stranger),
        ))
        .expect("a service");
    let error = service
        .token_source(&world.resources.vault.uri, &[])
        .token()
        .await
        .expect_err("a refusal");
    assert!(
        matches!(&error, Error::OAuth(failure) if failure.code == "invalid_client"),
        "{error}"
    );
}

#[tokio::test]
async fn a_dpop_bound_token_reaches_the_gate_through_envoy() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let issuer = issuer_for(world).await;
    let lane = upstream(world).lane(world).await;
    let scope = world.scope("things.read");
    let service = secret_service(
        world,
        &issuer,
        Some(SigningKey::generate_es256().expect("a key")),
    );
    let scopes = std::slice::from_ref(&scope);
    let vault = &world.resources.vault.uri;
    let tokens = service
        .token_source(vault, scopes)
        .token()
        .await
        .expect("a token");
    assert_eq!(tokens.token_type, TokenType::DPoP);
    let response = service
        .client(vault, scopes)
        .send(get(&format!("{vault}/things?{}", lane.query())))
        .await
        .expect("a response");
    assert_eq!(response.status(), 200);
    let caller = lane.next().await;
    assert_eq!(caller.kind, SubjectKind::Service);
    assert_eq!(caller.client_id, world.services.secret.client_id);
    let parts = bearer_parts(vault, &tokens.access_token);
    assert!(
        vault_resource(world, &issuer, false)
            .verify(&parts)
            .await
            .is_err(),
        "a DPoP-bound token was accepted as a bearer token"
    );
}

#[tokio::test]
async fn a_service_calls_a_hosted_api_through_envoy() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let issuer = issuer_for(world).await;
    let lane = upstream(world).lane(world).await;
    let scope = world.scope("things.read");
    let vault = &world.resources.vault.uri;
    let response = secret_service(world, &issuer, None)
        .client(vault, std::slice::from_ref(&scope))
        .send(get(&format!("{vault}/things?{}", lane.query())))
        .await
        .expect("a response");
    assert_eq!(response.status(), 200);
    let caller = lane.next().await;
    assert_eq!(caller.kind, SubjectKind::Service);
    assert_eq!(caller.credential, Credential::Oauth);
    assert!(
        caller
            .service
            .is_some_and(|service| service.slug.starts_with("secret-service"))
    );
}

#[tokio::test]
async fn envoy_challenges_an_anonymous_caller_of_a_hosted_api() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let reply = send_through_envoy(world, &world.applications.vault.host, "/api/things", &[]).await;
    assert_eq!(reply.status, 401);
    assert!(
        reply.challenge.contains("resource_metadata="),
        "challenge {:?}",
        reply.challenge
    );
}
