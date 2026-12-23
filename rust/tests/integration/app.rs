//! The application role: sign-in through a browser, refresh, sign-out and back-channel logout.

use std::sync::Arc;
use std::time::Duration;

use http::Request;
use http::header::{COOKIE, HeaderMap, SET_COOKIE};
use isis_sdk::{App, AppConfig, ClientAuth, Credential, SignIn, SignedIn};

use crate::apps::watch_logouts;
use crate::browser::Browser;
use crate::envoy::issuer_for;
use crate::stack::{Stack, World, stack};

const ADMIN_EMAIL: &str = "admin@sdk.test";

pub async fn app_for(world: &World, auth: ClientAuth, client_id: &str, scopes: &[&str]) -> App {
    issuer_for(world)
        .await
        .app(AppConfig {
            client_id: client_id.to_owned(),
            auth,
            redirect_url: world.origins.web_redirect.clone(),
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            state_key: [7; 32],
        })
        .expect("an app")
}

/// Signs the administrator in with `app` through `browser` and completes the flow.
pub async fn signed_in_through(
    stack: &Stack,
    app: &App,
    browser: &Browser,
    request: SignIn,
) -> SignedIn {
    let world = &stack.world;
    let mut started = HeaderMap::new();
    let location = app.sign_in(&request, &mut started).expect("a sign-in");
    let callback = browser.browse(&location, &world.origins.web_redirect).await;
    let flow_cookie = started
        .get(SET_COOKIE)
        .and_then(|line| line.to_str().ok())
        .and_then(|line| line.split(';').next())
        .expect("a flow cookie");
    let (parts, ()) = Request::get(callback)
        .header(COOKIE, flow_cookie)
        .body(())
        .expect("a callback request")
        .into_parts();
    app.complete(&parts, &mut HeaderMap::new())
        .await
        .expect("a completed sign-in")
}

#[tokio::test]
async fn an_application_signs_in_refreshes_and_is_told_of_logout_on_the_back_channel() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let web = &world.applications.web;
    let app = Arc::new(
        app_for(
            world,
            ClientAuth::Secret(web.client_secret.clone()),
            &web.client_id,
            &["profile", "email", "groups", "offline_access"],
        )
        .await,
    );
    let mut notices = watch_logouts(world, app.clone()).await;
    let browser = Browser::new(stack);

    let signed_in = signed_in_through(
        stack,
        &app,
        &browser,
        SignIn {
            return_to: "/dashboard".to_owned(),
            ..SignIn::default()
        },
    )
    .await;
    let caller = &signed_in.caller;
    assert_eq!(signed_in.return_to, "/dashboard");
    assert!(!signed_in.session_id.is_empty());
    assert_eq!(caller.credential, Credential::Session);
    assert_eq!(caller.person.as_ref().expect("a person").email, ADMIN_EMAIL);
    assert!(!signed_in.tokens.refresh_token.is_empty());

    let info = app
        .user_info(&signed_in.tokens.access_token, &caller.subject)
        .await
        .expect("user info");
    assert_eq!(info.person.expect("a person").email, ADMIN_EMAIL);

    let refreshed = app
        .refresh(&signed_in.tokens.refresh_token, &signed_in.caller.subject)
        .await
        .expect("a refresh");
    assert!(!refreshed.refresh_token.is_empty());
    assert_ne!(refreshed.access_token, signed_in.tokens.access_token);
    assert!(
        app.refresh(&signed_in.tokens.refresh_token, &signed_in.caller.subject)
            .await
            .is_err(),
        "a rotated refresh token was accepted again"
    );

    let sign_out = app
        .sign_out_url(
            &signed_in.tokens.id_token,
            &world.origins.web_post_logout,
            "bye",
        )
        .expect("a sign-out URL");
    let landed = browser
        .browse(&sign_out, &world.origins.web_post_logout)
        .await;
    assert!(landed.contains("state=bye"), "logout landed on {landed}");
    assert!(!browser.signed_in().await, "the session survived logout");
    let notice = tokio::time::timeout(Duration::from_secs(40), notices.recv())
        .await
        .expect("a back-channel notice arrives")
        .expect("the notice channel is open");
    assert_eq!(notice.session_id, signed_in.session_id);
    assert_eq!(notice.subject, caller.subject);
}

#[tokio::test]
async fn a_public_application_signs_in_with_pkce_only_and_refreshes() {
    let Some(stack) = stack() else { return };
    let world = &stack.world;
    let app = app_for(
        world,
        ClientAuth::Public,
        &world.applications.public.client_id,
        &["email", "offline_access"],
    )
    .await;
    let browser = Browser::new(stack);
    let signed_in = signed_in_through(stack, &app, &browser, SignIn::default()).await;
    assert_eq!(
        signed_in.caller.person.as_ref().expect("a person").email,
        ADMIN_EMAIL
    );
    let refreshed = app
        .refresh(&signed_in.tokens.refresh_token, &signed_in.caller.subject)
        .await
        .expect("a refresh");
    assert_ne!(refreshed.access_token, signed_in.tokens.access_token);
}
