//! The gate options: trusted proxies and session origins.

use std::net::{IpAddr, SocketAddr};

use http::{HeaderMap, HeaderValue, Request, StatusCode};
use isis_sdk::testing::FakeIssuer;
use isis_sdk::{Caller, Credential, Error, Gate, IpPrefix, IssuerOptions, SubjectKind};

const AUDIENCE: &str = "https://app.sdk.test";

async fn gate_of(fake: &FakeIssuer) -> Gate {
    fake.issuer(IssuerOptions::new())
        .await
        .expect("discovery")
        .gate(AUDIENCE)
        .expect("a gate")
}

fn user() -> Caller {
    Caller::new("user-1", SubjectKind::User, Credential::Session)
}

fn headers(fake: &FakeIssuer, caller: &Caller, origin: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-isis-assertion",
        HeaderValue::from_str(&fake.assertion_for(AUDIENCE, caller).expect("an assertion"))
            .expect("a header value"),
    );
    if let Some(origin) = origin {
        headers.insert("origin", HeaderValue::from_str(origin).expect("an origin"));
    }
    headers
}

fn parts(headers: HeaderMap) -> http::request::Parts {
    let mut request = Request::new(()).into_parts().0;
    request.headers = headers;
    request
}

fn prefix(text: &str) -> IpPrefix {
    text.parse().expect("a prefix")
}

#[tokio::test]
async fn trusted_proxies_accept_only_listed_peers() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake)
        .await
        .with_trusted_proxies([prefix("10.0.0.0/8"), prefix("fd00::/8")])
        .expect("proxies");
    let request = headers(&fake, &user(), None);
    let peers = [
        ("10.1.2.3", true),
        ("fd00::1", true),
        ("::ffff:10.1.2.3", true),
        ("192.168.1.1", false),
        ("::1", false),
    ];
    for (peer, accepted) in peers {
        let request = headers(&fake, &user(), None);
        let outcome = gate
            .verify_request(
                &parts(request),
                Some(peer.parse::<IpAddr>().expect("an address")),
            )
            .await;
        match (accepted, outcome) {
            (true, Ok(_)) | (false, Err(Error::UntrustedSource)) => {}
            (_, other) => panic!("peer {peer}: accepted expected {accepted}, got {other:?}"),
        }
    }
    assert!(matches!(
        gate.verify_from_peer(&request, None).await,
        Err(Error::UntrustedSource)
    ));
    assert_eq!(
        gate.refusal(&Error::UntrustedSource).status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn trusted_proxies_ignore_forwarded_for_headers() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake)
        .await
        .with_trusted_proxies([prefix("10.0.0.0/8")])
        .expect("proxies");
    let mut request = headers(&fake, &user(), None);
    request.insert("x-forwarded-for", HeaderValue::from_static("10.0.0.5"));
    request.insert("forwarded", HeaderValue::from_static("for=10.0.0.5"));
    let peer = Some("192.168.1.1".parse::<IpAddr>().expect("an address"));
    assert!(matches!(
        gate.verify_from_peer(&request, peer).await,
        Err(Error::UntrustedSource)
    ));
}

#[tokio::test]
async fn the_peer_is_checked_before_the_assertion() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake)
        .await
        .with_trusted_proxies([prefix("10.0.0.0/8")])
        .expect("proxies");
    let bare = HeaderMap::new();
    let untrusted = Some("192.168.1.1".parse::<IpAddr>().expect("an address"));
    let trusted = Some("10.0.0.1".parse::<IpAddr>().expect("an address"));
    assert!(matches!(
        gate.verify_from_peer(&bare, untrusted).await,
        Err(Error::UntrustedSource)
    ));
    assert!(matches!(
        gate.verify_from_peer(&bare, trusted).await,
        Err(Error::NoCredential)
    ));
}

#[tokio::test]
async fn session_origins_refuse_only_cross_origin_sessions() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake)
        .await
        .with_session_origins(["https://app.example.com/", "null"])
        .expect("origins");
    let service = Caller::new("svc-1", SubjectKind::Service, Credential::Oauth);
    let cases = [
        ("no origin header", user(), None, false),
        (
            "allowed origin",
            user(),
            Some("HTTPS://app.example.com:443"),
            false,
        ),
        ("other origin", user(), Some("https://evil.example"), true),
        ("listed null origin", user(), Some("null"), false),
        (
            "other port",
            user(),
            Some("https://app.example.com:8443"),
            true,
        ),
        (
            "other origin from a bearer caller",
            service,
            Some("https://evil.example"),
            false,
        ),
    ];
    for (name, caller, origin, refused) in cases {
        let outcome = gate
            .verify_request(&parts(headers(&fake, &caller, origin)), None)
            .await;
        match (refused, outcome) {
            (true, Err(Error::CrossOrigin)) | (false, Ok(_)) => {}
            (_, other) => panic!("{name}: refused expected {refused}, got {other:?}"),
        }
    }
    assert_eq!(
        gate.refusal(&Error::CrossOrigin).status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn gate_options_reject_invalid_configuration() {
    let fake = FakeIssuer::new().expect("a fake issuer");
    assert!(matches!(
        gate_of(&fake).await.with_trusted_proxies([]),
        Err(Error::Configuration(_))
    ));
    for text in [
        "10.0.0.0",
        "10.0.0.0/33",
        "::/129",
        "nonsense/8",
        "::ffff:10.0.0.0/104",
    ] {
        assert!(text.parse::<IpPrefix>().is_err(), "{text}");
    }
    assert!(matches!(
        gate_of(&fake)
            .await
            .with_session_origins(Vec::<String>::new()),
        Err(Error::Configuration(_))
    ));
    for origin in [
        "https://a.example/x",
        "https://a.example?x=1",
        "https://a.example#x",
        "https://user@a.example",
        "ftp://a.example",
        "a.example",
    ] {
        assert!(
            matches!(
                gate_of(&fake).await.with_session_origins([origin]),
                Err(Error::Configuration(_))
            ),
            "{origin}"
        );
    }
}

#[tokio::test]
async fn the_tower_gate_reads_the_peer_from_the_socket_address_extension() {
    use isis_sdk::tower::GateLayer;
    use std::convert::Infallible;
    use tower::{Layer, Service, service_fn};

    let fake = FakeIssuer::new().expect("a fake issuer");
    let gate = gate_of(&fake)
        .await
        .with_trusted_proxies([prefix("10.0.0.0/8")])
        .expect("proxies");
    let mut service = GateLayer::new(gate).layer(service_fn(|_: Request<()>| async {
        Ok::<_, Infallible>(http::Response::new(String::new()))
    }));
    for (peer, status) in [
        ("10.0.0.7:4000", StatusCode::OK),
        ("192.168.1.1:4000", StatusCode::FORBIDDEN),
    ] {
        let mut request = Request::new(());
        *request.headers_mut() = headers(&fake, &user(), None);
        request
            .extensions_mut()
            .insert(peer.parse::<SocketAddr>().expect("a socket address"));
        assert_eq!(
            service.call(request).await.expect("a response").status(),
            status,
            "{peer}"
        );
    }
    let mut request = Request::new(());
    *request.headers_mut() = headers(&fake, &user(), None);
    assert_eq!(
        service.call(request).await.expect("a response").status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn the_tower_gate_admits_an_axum_peer_through_a_connect_info_extractor() {
    use axum::Router;
    use axum::extract::ConnectInfo;
    use axum::routing::get;
    use isis_sdk::tower::GateLayer;
    use tokio::net::TcpListener;

    let fake = FakeIssuer::new().expect("a fake issuer");
    let assertion = fake.assertion_for(AUDIENCE, &user()).expect("an assertion");
    let mut statuses = Vec::new();
    for extract in [false, true] {
        let gate = gate_of(&fake)
            .await
            .with_trusted_proxies([prefix("127.0.0.1/32")])
            .expect("proxies");
        let layer = if extract {
            GateLayer::new(gate).with_peer_extractor(|extensions| {
                extensions
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|connection| connection.0.ip())
            })
        } else {
            GateLayer::new(gate)
        };
        let app = Router::new()
            .route("/", get(|| async { "ok" }))
            .layer(layer);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a listener");
        let address = listener.local_addr().expect("an address");
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
        });
        let response = reqwest::Client::new()
            .get(format!("http://{address}/"))
            .header("x-isis-assertion", &assertion)
            .send()
            .await
            .expect("a response");
        statuses.push(response.status().as_u16());
    }
    assert_eq!(statuses, [403, 200]);
}
