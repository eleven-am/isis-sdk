//! The account deletions feed: the people isis has deleted, for services that hold their data.

use std::future::Future;
use std::time::SystemTime;

use bytes::Bytes;
use http::StatusCode;
use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::ServiceClient;
use crate::error::{Error, OAuthError};
use crate::http_client::json_request;
use crate::resource_response::require_json;

pub(super) const ACCOUNT_DELETIONS_SCOPE: &str = "isis.account_deletions";
const ACCOUNT_DELETIONS_PATH: &str = "/api/account-deletions";
const BUILT_IN_RESOURCE_PATH: &str = "/mcp";
const PAGE_SIZE: u32 = 100;
const DATE_TIME_SEPARATOR_INDEX: usize = 10;
const SECONDS_RANGE: std::ops::Range<usize> = 17..19;
const LEAP_SECOND: &str = "60";
const MAX_CURSOR: u64 = i64::MAX as u64;

/// A person isis has deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDeletion {
    /// The position in the feed; it grows with every deletion and never exceeds `i64::MAX`.
    pub seq: u64,
    /// The `sub` claim the person had, an opaque non-empty string.
    pub subject: String,
    /// When isis deleted the person.
    pub deleted_at: SystemTime,
}

/// One page of the account deletions feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionsPage {
    /// The deletions after the requested cursor, in `seq` order; empty at the end of the feed.
    pub deletions: Vec<AccountDeletion>,
    /// The cursor for the next request: the last `seq`, or the requested cursor for an empty page.
    pub next: u64,
}

/// Why [`ServiceClient::handle_deleted_accounts`] stopped.
#[derive(Debug)]
pub enum HandleDeletionsError<E> {
    /// The feed could not be read or broke its contract.
    Feed(Error),
    /// The handler failed.
    Handler(E),
}

impl<E: std::fmt::Display> std::fmt::Display for HandleDeletionsError<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Feed(error) => error.fmt(formatter),
            Self::Handler(error) => write!(formatter, "the deletion handler failed: {error}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for HandleDeletionsError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Feed(error) => Some(error),
            Self::Handler(error) => Some(error),
        }
    }
}

#[derive(Deserialize)]
struct PageBody {
    deletions: Option<Vec<RecordBody>>,
    next: Option<u64>,
}

#[derive(Deserialize)]
struct RecordBody {
    seq: Option<u64>,
    subject: Option<String>,
    deleted_at: Option<String>,
}

impl ServiceClient {
    /// Reads the page of account deletions whose `seq` is greater than `after` (0 reads from the
    /// start). The service needs the `isis.account_deletions` grant in isis; the token is for the
    /// built-in isis resource, kept and renewed by the client.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Configuration`] when `after` exceeds `i64::MAX`. Returns [`Error::OAuth`]
    /// for a refusal, with the response status: the challenge's code for a 401 or 403 answer
    /// (`insufficient_scope` when the grant is missing), else the code of the OAuth error body,
    /// else `invalid_response`. A response that breaks the feed contract is `invalid_response`
    /// too: not JSON, a missing field, an empty subject, a `seq` or `next` above `i64::MAX`, a
    /// `seq` that does not grow past `after`, a `next` that is not the last `seq` (or `after` for
    /// an empty page), or a time that is not RFC 3339. Also returns the transport errors of the
    /// token and feed requests.
    pub async fn deleted_accounts(&self, after: u64) -> Result<DeletionsPage, Error> {
        if after > MAX_CURSOR {
            return Err(Error::configuration(
                "the deletions cursor exceeds the largest seq, i64::MAX",
            ));
        }
        let target = format!(
            "{}{ACCOUNT_DELETIONS_PATH}?after={after}&limit={PAGE_SIZE}",
            self.issuer.url()
        );
        let request = json_request(http::Method::GET, &target, Bytes::new())?;
        let response = self.deletions.send(request).await?;
        require_json(&response, "account deletions")?;
        decode_page(response.body(), after)
    }

    /// Reads the feed from `after` until an empty page, awaiting `handler` for each deletion in
    /// `seq` order, and returns the cursor to store: the `seq` of the last deletion handled, or
    /// `after` when there was none.
    ///
    /// Delivery is at least once. On any error, including one from `handler`, nothing is returned
    /// but the error, so the caller keeps its stored cursor and the deletions are delivered again;
    /// `handler` must be idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`HandleDeletionsError::Feed`] with the errors of
    /// [`deleted_accounts`](Self::deleted_accounts) and [`HandleDeletionsError::Handler`] with
    /// the error of `handler`.
    pub async fn handle_deleted_accounts<H, F, E>(
        &self,
        after: u64,
        mut handler: H,
    ) -> Result<u64, HandleDeletionsError<E>>
    where
        H: FnMut(AccountDeletion) -> F,
        F: Future<Output = Result<(), E>>,
    {
        let mut cursor = after;
        loop {
            let page = self
                .deleted_accounts(cursor)
                .await
                .map_err(HandleDeletionsError::Feed)?;
            if page.deletions.is_empty() {
                return Ok(cursor);
            }
            for deletion in page.deletions {
                handler(deletion)
                    .await
                    .map_err(HandleDeletionsError::Handler)?;
            }
            cursor = page.next;
        }
    }
}

fn invalid_feed(problem: &str) -> Error {
    Error::OAuth(OAuthError {
        status: StatusCode::OK.as_u16(),
        ..OAuthError::new(
            "invalid_response",
            format!("the account deletions {problem}"),
        )
    })
}

fn decode_page(body: &[u8], after: u64) -> Result<DeletionsPage, Error> {
    let PageBody {
        deletions: Some(records),
        next: Some(next),
    } = serde_json::from_slice(body)
        .map_err(|_| invalid_feed("response is not the expected JSON"))?
    else {
        return Err(invalid_feed("response lacks deletions or next"));
    };
    let mut cursor = after;
    let mut deletions = Vec::with_capacity(records.len());
    for record in records {
        let deletion = parse_record(record, cursor)?;
        cursor = deletion.seq;
        deletions.push(deletion);
    }
    if next > MAX_CURSOR || next != cursor {
        return Err(invalid_feed(
            "next is not the last seq, or after for an empty page",
        ));
    }
    Ok(DeletionsPage { deletions, next })
}

fn parse_record(record: RecordBody, previous: u64) -> Result<AccountDeletion, Error> {
    let RecordBody {
        seq: Some(seq),
        subject: Some(subject),
        deleted_at: Some(deleted_at),
    } = record
    else {
        return Err(invalid_feed("deletion lacks seq, subject or deleted_at"));
    };
    if seq <= previous || seq > MAX_CURSOR {
        return Err(invalid_feed(
            "seq does not increase past the cursor, or exceeds i64::MAX",
        ));
    }
    if subject.is_empty() {
        return Err(invalid_feed("subject is empty"));
    }
    let deleted_at = parse_deleted_at(&deleted_at)
        .ok_or_else(|| invalid_feed("deleted_at is not an RFC 3339 time"))?;
    Ok(AccountDeletion {
        seq,
        subject,
        deleted_at,
    })
}

/// Reads an RFC 3339 time as Go and TypeScript do: the `time` crate skips any byte where the
/// `T` belongs and accepts second 60, so both are refused here.
fn parse_deleted_at(text: &str) -> Option<SystemTime> {
    let separator = text.as_bytes().get(DATE_TIME_SEPARATOR_INDEX);
    if !matches!(separator, Some(b'T' | b't')) || text.get(SECONDS_RANGE) == Some(LEAP_SECOND) {
        return None;
    }
    OffsetDateTime::parse(text, &Rfc3339)
        .ok()
        .map(SystemTime::from)
}

/// The built-in isis resource the feed's token is for.
pub(super) fn feed_resource(issuer_url: &str) -> String {
    format!("{issuer_url}{BUILT_IN_RESOURCE_PATH}")
}
