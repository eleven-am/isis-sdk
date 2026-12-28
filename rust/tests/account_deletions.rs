//! The account deletions feed against a scripted issuer: the shared vector, the contract checks
//! and the cursor a failing handler leaves with the caller.

mod support;

use std::sync::Mutex;
use std::sync::atomic::Ordering;

use isis_sdk::{Error, HandleDeletionsError};
use support::{Answer, Vector, oauth_code, ok, read_json, service_over, vector_service};

#[tokio::test]
async fn following_the_vector_handles_every_deletion_in_order() {
    let (_, service, vector) = vector_service();
    let handled = Mutex::new(Vec::new());
    let cursor = service
        .handle_deleted_accounts(vector.follow.from, |deletion| {
            handled.lock().expect("the log").push(deletion.seq);
            std::future::ready(Ok::<(), String>(()))
        })
        .await
        .expect("the feed to be followed");
    assert_eq!(*handled.lock().expect("the log"), vector.follow.handled);
    assert_eq!(cursor, vector.follow.cursor);
}

#[tokio::test]
async fn a_page_decodes_its_records_and_reuses_one_token() {
    let (feed, service, _) = vector_service();
    let page = service.deleted_accounts(2).await.expect("a page");
    service.deleted_accounts(3).await.expect("a page");
    assert_eq!(page.next, 3);
    let deletion = &page.deletions[0];
    assert_eq!(deletion.seq, 3);
    assert_eq!(deletion.subject, "0b6f5e7a-1c2d-4e3f-8a9b-0c1d2e3f4a53");
    let nanoseconds = deletion
        .deleted_at
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .subsec_nanos();
    assert_eq!(nanoseconds, 123_456_000);
    let requests = feed.feed_requests.lock().expect("the log");
    assert_eq!(
        requests[0],
        (
            "after=2&limit=100".to_owned(),
            "Bearer feed-token".to_owned()
        )
    );
    assert_eq!(feed.token_requests.load(Ordering::SeqCst), 1);
    let form = feed.token_forms.lock().expect("the log")[0].clone();
    assert!(
        form.contains("resource=https%3A%2F%2Fidp.example.test%2Fmcp"),
        "{form}"
    );
    assert!(form.contains("scope=isis.account_deletions"), "{form}");
}

#[tokio::test]
async fn every_break_of_the_contract_is_an_invalid_response() {
    const SUBJECT: &str = "0b6f5e7a-1c2d-4e3f-8a9b-0c1d2e3f4a51";
    let record = |seq: &str, subject: &str, at: &str| {
        format!(r#"{{"seq":{seq},"subject":"{subject}","deleted_at":"{at}"}}"#)
    };
    let good = record("1", SUBJECT, "2026-12-01T10:00:00Z");
    let cases = [
        ("not json", "nope".to_owned()),
        ("deletions missing", r#"{"next":0}"#.to_owned()),
        (
            "deletions null",
            r#"{"deletions":null,"next":0}"#.to_owned(),
        ),
        ("next missing", r#"{"deletions":[]}"#.to_owned()),
        (
            "seq missing",
            format!(
                r#"{{"deletions":[{{"subject":"{SUBJECT}","deleted_at":"2026-12-01T10:00:00Z"}}],"next":1}}"#
            ),
        ),
        (
            "subject missing",
            r#"{"deletions":[{"seq":1,"deleted_at":"2026-12-01T10:00:00Z"}],"next":1}"#.to_owned(),
        ),
        (
            "deleted_at missing",
            format!(r#"{{"deletions":[{{"seq":1,"subject":"{SUBJECT}"}}],"next":1}}"#),
        ),
        (
            "seq not past after",
            format!(
                r#"{{"deletions":[{}],"next":0}}"#,
                record("0", SUBJECT, "2026-12-01T10:00:00Z")
            ),
        ),
        (
            "seq repeated",
            format!(r#"{{"deletions":[{good},{good}],"next":1}}"#),
        ),
        (
            "seq decreasing",
            format!(
                r#"{{"deletions":[{},{good}],"next":1}}"#,
                record("2", SUBJECT, "2026-12-01T10:00:00Z")
            ),
        ),
        (
            "seq fractional",
            format!(
                r#"{{"deletions":[{}],"next":1}}"#,
                record("1.5", SUBJECT, "2026-12-01T10:00:00Z")
            ),
        ),
        (
            "next not the last seq",
            format!(r#"{{"deletions":[{good}],"next":5}}"#),
        ),
        (
            "next moved on an empty page",
            r#"{"deletions":[],"next":4}"#.to_owned(),
        ),
        (
            "time not RFC 3339",
            format!(
                r#"{{"deletions":[{}],"next":1}}"#,
                record("1", SUBJECT, "2026-12-01 10:00:00")
            ),
        ),
        (
            "subject empty",
            format!(
                r#"{{"deletions":[{}],"next":1}}"#,
                record("1", "", "2026-12-01T10:00:00Z")
            ),
        ),
        (
            "seq above i64::MAX",
            format!(
                r#"{{"deletions":[{}],"next":9223372036854775808}}"#,
                record("9223372036854775808", SUBJECT, "2026-12-01T10:00:00Z")
            ),
        ),
        (
            "next above i64::MAX on an empty page",
            r#"{"deletions":[],"next":9223372036854775808}"#.to_owned(),
        ),
        (
            "seq written as a float",
            format!(
                r#"{{"deletions":[{}],"next":1}}"#,
                record("1.0", SUBJECT, "2026-12-01T10:00:00Z")
            ),
        ),
    ];
    for (name, body) in cases {
        let (_, service) = service_over(move |_| ok(body.clone()));
        let error = service.deleted_accounts(0).await.expect_err(name);
        assert_eq!(
            oauth_code(&error),
            ("invalid_response", 200),
            "{name}: {error}"
        );
    }
}

#[tokio::test]
async fn a_refusal_carries_the_challenge_code_and_status() {
    let cases = [
        (
            403,
            r#"Bearer error="insufficient_scope", scope="isis.account_deletions""#,
            "",
            "insufficient_scope",
        ),
        (401, r#"Bearer error="invalid_token""#, "", "invalid_token"),
        (400, "", r#"{"error":"invalid_request"}"#, "invalid_request"),
        (400, "", r#"{"error":""}"#, "invalid_response"),
        (401, "", "", "invalid_response"),
        (500, "", "upstream down", "invalid_response"),
    ];
    for (status, challenge, body, code) in cases {
        let (_, service) = service_over(move |_| Answer {
            status,
            challenge,
            content_type: "text/plain",
            body: body.to_owned(),
        });
        let error = service.deleted_accounts(0).await.expect_err(code);
        assert_eq!(oauth_code(&error), (code, status), "{error}");
    }
}

#[tokio::test]
async fn a_failing_handler_returns_its_error_and_no_cursor() {
    let (_, service, _) = vector_service();
    let handled = Mutex::new(Vec::new());
    let outcome = service
        .handle_deleted_accounts(0, |deletion| {
            handled.lock().expect("the log").push(deletion.seq);
            std::future::ready(if deletion.seq == 2 {
                Err("store unavailable".to_owned())
            } else {
                Ok(())
            })
        })
        .await;
    assert!(
        matches!(outcome, Err(HandleDeletionsError::Handler(ref reason)) if reason == "store unavailable")
    );
    assert_eq!(*handled.lock().expect("the log"), [1, 2]);
}

#[tokio::test]
async fn a_failing_page_returns_the_feed_error() {
    let vector: Vector = read_json(&["vectors", "v1", "account_deletions.json"]);
    let first = vector.pages[0].body.to_string();
    let (_, service) = service_over(move |after| {
        if after == 0 {
            ok(first.clone())
        } else {
            Answer {
                status: 500,
                challenge: "",
                content_type: "text/plain",
                body: String::new(),
            }
        }
    });
    let outcome = service
        .handle_deleted_accounts(0, |_| std::future::ready(Ok::<(), String>(())))
        .await;
    assert!(matches!(outcome, Err(HandleDeletionsError::Feed(_))));
}

#[tokio::test]
async fn a_time_with_a_numeric_offset_is_read() {
    let (_, service) = service_over(|_| {
        ok(
            r#"{"deletions":[{"seq":1,"subject":"person-1","deleted_at":"2026-12-01T12:00:00+02:00"}],"next":1}"#,
        )
    });
    let page = service.deleted_accounts(0).await.expect("a page");
    let seconds = page.deletions[0]
        .deleted_at
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    assert_eq!(
        (page.deletions[0].subject.as_str(), seconds),
        ("person-1", 1_796_119_200)
    );
}

#[tokio::test]
async fn a_200_that_is_not_json_is_an_invalid_response() {
    let (_, service) = service_over(|_| Answer {
        content_type: "text/html",
        ..ok(r#"{"deletions":[],"next":0}"#)
    });
    let error = service.deleted_accounts(0).await.expect_err("not JSON");
    assert_eq!(oauth_code(&error), ("invalid_response", 200));
}

#[tokio::test]
async fn a_cursor_above_i64_max_is_refused_before_it_is_sent() {
    let (feed, service, _) = vector_service();
    let error = service
        .deleted_accounts(i64::MAX as u64 + 1)
        .await
        .expect_err("a cursor above i64::MAX");
    assert!(matches!(error, Error::Configuration(_)), "{error}");
    assert!(feed.feed_requests.lock().expect("the log").is_empty());
}

#[tokio::test]
async fn times_are_read_by_the_rfc_3339_parser() {
    let seconds = |text: &str| {
        let body = format!(
            r#"{{"deletions":[{{"seq":1,"subject":"person-1","deleted_at":"{text}"}}],"next":1}}"#
        );
        let (_, service) = service_over(move |_| ok(body.clone()));
        async move { service.deleted_accounts(0).await }
    };
    let before_1970 = seconds("1969-12-31T23:59:58.25Z")
        .await
        .expect("a page")
        .deletions[0]
        .deleted_at;
    let gap = std::time::UNIX_EPOCH
        .duration_since(before_1970)
        .expect("before 1970");
    assert_eq!(gap, std::time::Duration::new(1, 750_000_000));
    for text in [
        "2026-12-01T10:00:00",
        "2026-02-30T10:00:00Z",
        "2026-12-01 10:00:00Z",
        "2026-12-01X10:00:00Z",
        "2026-12-31T23:59:60Z",
    ] {
        let error = seconds(text).await.expect_err(text);
        assert_eq!(oauth_code(&error), ("invalid_response", 200), "{text}");
    }
}

#[tokio::test]
async fn a_lowercase_separator_and_zone_are_read() {
    let (_, service) = service_over(|_| {
        ok(
            r#"{"deletions":[{"seq":1,"subject":"person-1","deleted_at":"2026-12-01t10:00:00z"}],"next":1}"#,
        )
    });
    let page = service.deleted_accounts(0).await.expect("a page");
    assert_eq!(page.deletions[0].subject, "person-1");
}
