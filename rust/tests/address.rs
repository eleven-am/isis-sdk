//! The canonical origin form.

use isis_sdk::canonical_origin;

#[test]
fn canonical_origin_normalises_origins() {
    assert_eq!(
        canonical_origin("HTTPS://App.Example.com:443/"),
        "https://app.example.com"
    );
    assert_eq!(
        canonical_origin("http://app.example.com:8080"),
        "http://app.example.com:8080"
    );
    assert_eq!(
        canonical_origin("https://a.example/x/y"),
        "https://a.example"
    );
    assert_eq!(canonical_origin("null"), "null");
}
