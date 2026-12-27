//! Runs the profile vectors of `spec/profiles/v1` about the application role: authorization and
//! sign-out URLs, refreshed ID tokens, UserInfo and logout tokens.

mod support;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{HeaderMap, Request, Response};
use isis_sdk::{
    App, AppConfig, ClientAuth, Error, HttpClient, HttpError, Issuer, IssuerMetadata,
    IssuerOptions, Profile, SignIn, StandardProfile,
};
use serde::Deserialize;
use serde_json::{Value, json};
use support::{HumanShape, ProfileDefinition, read_json, read_vectors, vector_code};

const REDIRECT: &str = "https://app.example.test/callback";

fn app_for(
    definition: &ProfileDefinition,
    at: i64,
    client: Arc<dyn HttpClient>,
    endpoints: impl FnOnce(&mut IssuerMetadata),
) -> App {
    definition
        .issuer_over(at, client, endpoints)
        .app(AppConfig {
            client_id: definition.audience.clone(),
            auth: ClientAuth::Secret("secret".to_owned()),
            redirect_url: REDIRECT.to_owned(),
            scopes: Vec::new(),
            state_key: [1; 32],
        })
        .expect("an app")
}

struct Reply {
    status: u16,
    content_type: String,
    challenge: String,
    body: String,
}

struct Serving {
    keys: String,
    reply: Reply,
}

impl HttpClient for Serving {
    fn send(&self, request: Request<Bytes>) -> BoxFuture<'_, Result<Response<Bytes>, HttpError>> {
        let jwks = request.uri().path() == "/jwks";
        let (status, content_type, body) = if jwks {
            (200, "application/json", self.keys.clone())
        } else {
            (
                self.reply.status,
                self.reply.content_type.as_str(),
                self.reply.body.clone(),
            )
        };
        let mut response = Response::builder()
            .status(status)
            .header("content-type", content_type);
        if !jwks && !self.reply.challenge.is_empty() {
            response = response.header("www-authenticate", self.reply.challenge.as_str());
        }
        Box::pin(std::future::ready(Ok(response
            .body(Bytes::from(body))
            .expect("a response"))))
    }
}

fn serving(reply: Reply) -> Arc<Serving> {
    let keys: Value = read_json(&["profiles", "v1", "jwks.json"]);
    Arc::new(Serving {
        keys: keys.to_string(),
        reply,
    })
}

fn definitions() -> HashMap<String, ProfileDefinition> {
    read_json(&["profiles", "v1", "profiles.json"])
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignOutInput {
    id_token: String,
    post_logout_redirect: String,
    state: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct UrlExpectation {
    #[serde(default)]
    authorization_query: BTreeMap<String, String>,
    #[serde(default)]
    end_session_query: BTreeMap<String, String>,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthorizationCase {
    name: String,
    claim_set: String,
    authorization_endpoint: String,
    #[serde(default)]
    end_session_endpoint: String,
    #[serde(default)]
    parameters: BTreeMap<String, String>,
    sign_out: SignOutInput,
    expected: UrlExpectation,
}

fn require_query_members(location: &str, want: &BTreeMap<String, String>) {
    let query = location.split_once('?').map_or("", |(_, query)| query);
    let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    for (name, value) in want {
        let found: Vec<&String> = pairs
            .iter()
            .filter(|(member, _)| member == name)
            .map(|(_, value)| value)
            .collect();
        assert_eq!(found, vec![value], "{name} in {location}");
    }
}

#[test]
fn authorization_and_sign_out_urls_are_built_as_the_vectors_say() {
    for case in read_vectors::<AuthorizationCase>(&["profiles", "v1", "authorization.json"]) {
        let profile = if case.claim_set == "isis" {
            Profile::isis()
        } else {
            Profile::standard(StandardProfile::default()).expect("a standard profile")
        };
        let metadata = IssuerMetadata {
            issuer: "https://idp.example.test".to_owned(),
            jwks_uri: "https://idp.example.test/jwks".to_owned(),
            token_endpoint: "https://idp.example.test/token".to_owned(),
            authorization_endpoint: case.authorization_endpoint.clone(),
            end_session_endpoint: case.end_session_endpoint.clone(),
            ..IssuerMetadata::default()
        };
        let app = Issuer::new(metadata, IssuerOptions::new().profile(profile))
            .expect("an issuer")
            .app(AppConfig {
                client_id: "web".to_owned(),
                auth: ClientAuth::Secret("secret".to_owned()),
                redirect_url: REDIRECT.to_owned(),
                scopes: Vec::new(),
                state_key: [1; 32],
            })
            .expect("an app");
        let mut headers = HeaderMap::new();
        let outcome = app.sign_in(
            &SignIn {
                parameters: case.parameters.clone(),
                ..SignIn::default()
            },
            &mut headers,
        );
        if !case.expected.error.is_empty() {
            assert!(
                matches!(outcome, Err(Error::ReservedParameter(_))),
                "{}",
                case.name
            );
            assert!(headers.is_empty(), "{}", case.name);
            continue;
        }
        let location = outcome.unwrap_or_else(|error| panic!("{}: {error}", case.name));
        require_query_members(&location, &case.expected.authorization_query);
        let sign_out = app
            .sign_out_url(
                &case.sign_out.id_token,
                &case.sign_out.post_logout_redirect,
                &case.sign_out.state,
            )
            .unwrap_or_else(|error| panic!("{}: {error}", case.name));
        require_query_members(&sign_out, &case.expected.end_session_query);
    }
}

fn empty_reply() -> Reply {
    Reply {
        status: 200,
        content_type: "application/json".to_owned(),
        challenge: String::new(),
        body: "{}".to_owned(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshCase {
    name: String,
    profile: String,
    expected_subject: String,
    #[serde(default)]
    id_token: String,
    #[serde(default)]
    access_token: String,
    verify_at: i64,
    expected: String,
}

#[tokio::test]
async fn refreshed_id_tokens_are_verified_as_the_vectors_say() {
    let all = definitions();
    for case in read_vectors::<RefreshCase>(&["profiles", "v1", "refresh.json"]) {
        let definition = &all[&case.profile];
        let mut response =
            json!({"access_token": "access", "token_type": "Bearer", "scope": "openid"});
        if !case.access_token.is_empty() {
            response["access_token"] = json!(case.access_token);
        }
        if !case.id_token.is_empty() {
            response["id_token"] = json!(case.id_token);
        }
        let client = serving(Reply {
            body: response.to_string(),
            ..empty_reply()
        });
        let app = app_for(definition, case.verify_at, client, |_| {});
        let outcome = app.refresh("refresh", &case.expected_subject).await;
        if case.expected == "accepted" {
            let tokens = outcome.unwrap_or_else(|error| panic!("{}: {error}", case.name));
            assert!(tokens.id_token.is_empty(), "{}", case.name);
            assert_eq!(tokens.scopes, ["openid"], "{}", case.name);
            assert_eq!(tokens.refresh_token, "refresh", "{}", case.name);
        } else if case.expected == "subject_mismatch" {
            let error = outcome.expect_err(&case.name);
            assert!(
                matches!(error, Error::SubjectMismatch),
                "{}: {error}",
                case.name
            );
        } else {
            let error = outcome.expect_err(&case.name);
            assert!(
                matches!(error, Error::InvalidToken { .. }),
                "{}: {error}",
                case.name
            );
            assert_eq!(vector_code(&error), case.expected, "{}", case.name);
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserInfoExpectation {
    #[serde(default)]
    subject: String,
    person: Option<HumanShape>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    groups_stated: bool,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserInfoCase {
    name: String,
    profile: String,
    expected_subject: String,
    status: u16,
    content_type: String,
    #[serde(default)]
    www_authenticate: String,
    body: String,
    expected: UserInfoExpectation,
}

#[tokio::test]
async fn user_info_is_read_as_the_vectors_say() {
    let all = definitions();
    for case in read_vectors::<UserInfoCase>(&["profiles", "v1", "userinfo.json"]) {
        let client = serving(Reply {
            status: case.status,
            content_type: case.content_type.clone(),
            challenge: case.www_authenticate.clone(),
            body: case.body.clone(),
        });
        let app = app_for(&all[&case.profile], 0, client, |metadata| {
            metadata.userinfo_endpoint = "https://idp.example.test/userinfo".to_owned();
        });
        let outcome = app.user_info("access", &case.expected_subject).await;
        match case.expected.error.as_str() {
            "" => {
                let info = outcome.unwrap_or_else(|error| panic!("{}: {error}", case.name));
                assert_eq!(info.subject, case.expected.subject, "{}", case.name);
                assert_eq!(info.groups, case.expected.groups, "{}", case.name);
                assert_eq!(
                    info.groups_stated, case.expected.groups_stated,
                    "{}",
                    case.name
                );
                let person = info.person.as_ref().map(|person| HumanShape {
                    email: person.email.clone(),
                    email_verified: person.email_verified,
                    name: person.name.clone(),
                    given_name: person.given_name.clone(),
                    family_name: person.family_name.clone(),
                    picture: person.picture.clone(),
                });
                assert_eq!(person, case.expected.person, "{}", case.name);
                let raw: Value = info.claims().expect("the raw claims");
                assert_eq!(raw["sub"], case.expected.subject.as_str(), "{}", case.name);
            }
            "subject_mismatch" => {
                assert!(
                    matches!(outcome, Err(Error::SubjectMismatch)),
                    "{}",
                    case.name
                );
            }
            code => match outcome {
                Err(Error::OAuth(failure)) => {
                    assert_eq!(failure.code, code, "{}", case.name);
                    assert_eq!(failure.status, case.status, "{}", case.name);
                }
                other => panic!("{}: expected {code}, got {other:?}", case.name),
            },
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogoutCase {
    name: String,
    profile: String,
    token: String,
    verify_at: i64,
    expected: String,
}

#[tokio::test]
async fn logout_tokens_are_verified_as_the_vectors_say() {
    let all = definitions();
    for case in read_vectors::<LogoutCase>(&["profiles", "v1", "logout.json"]) {
        let app = app_for(
            &all[&case.profile],
            case.verify_at,
            serving(empty_reply()),
            |_| {},
        );
        let outcome = match app.logout_notice(&case.token).await {
            Ok(_) => "accepted".to_owned(),
            Err(error) => vector_code(&error),
        };
        assert_eq!(outcome, case.expected, "{}", case.name);
    }
}

#[tokio::test]
async fn refresh_requires_the_expected_subject() {
    let all = definitions();
    let app = app_for(&all["keycloak"], 0, serving(empty_reply()), |_| {});
    let error = app
        .refresh("refresh", "")
        .await
        .expect_err("an empty subject");
    assert!(matches!(error, Error::Configuration(_)), "{error}");
}

#[tokio::test]
async fn a_user_info_refusal_without_a_challenge_uses_the_oauth_error_body() {
    let all = definitions();
    let definition = all.values().next().expect("a profile");
    for (body, code) in [
        (r#"{"error":"invalid_request"}"#, "invalid_request"),
        (r#"{"error":""}"#, "invalid_response"),
        ("down", "invalid_response"),
    ] {
        let client = serving(Reply {
            status: 400,
            content_type: "application/json".to_owned(),
            challenge: String::new(),
            body: body.to_owned(),
        });
        let app = app_for(definition, 0, client, |metadata| {
            metadata.userinfo_endpoint = "https://idp.example.test/userinfo".to_owned();
        });
        match app.user_info("access", "user-1").await {
            Err(Error::OAuth(failure)) => {
                assert_eq!((failure.code.as_str(), failure.status), (code, 400))
            }
            other => panic!("{body}: expected {code}, got {other:?}"),
        }
    }
}
