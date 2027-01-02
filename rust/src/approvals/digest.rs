use aws_lc_rs::digest::{Context, SHA256};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use super::{ApprovalError, Status};

const MAX_ARGUMENTS: usize = 1 << 20;

/// Encodes exact application argument bytes with the version and action name.
pub fn action_digest(
    action_type: &str,
    version: &str,
    arguments: &[u8],
) -> Result<String, ApprovalError> {
    if !valid_action(action_type) || !valid_version(version) || arguments.len() > MAX_ARGUMENTS {
        return Err(ApprovalError::Invalid);
    }
    framed_digest(
        b"isis.approval.action.v1\0",
        [action_type.as_bytes(), version.as_bytes(), arguments],
    )
}

pub(super) fn framed_digest<'a>(
    domain: &[u8],
    parts: impl IntoIterator<Item = &'a [u8]>,
) -> Result<String, ApprovalError> {
    let mut digest = Context::new(&SHA256);
    digest.update(domain);
    for part in parts {
        let length = u32::try_from(part.len()).map_err(|_| ApprovalError::Invalid)?;
        digest.update(&length.to_be_bytes());
        digest.update(part);
    }
    Ok(URL_SAFE_NO_PAD.encode(digest.finish().as_ref()))
}

fn valid_action(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 64
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}

fn valid_version(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 64
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

pub(super) fn canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

/// Reports whether the supplied time is strictly before the expiry.
pub fn live(deadline_ms: Option<u64>, now_ms: u64) -> bool {
    deadline_ms.is_some_and(|deadline| now_ms < deadline)
}

/// Translates a CIBA error into the durable result and updated polling interval in seconds.
pub fn poll_disposition(code: &str, interval: u32) -> (Status, u32) {
    match code {
        "authorization_pending" => (Status::Pending, interval),
        "slow_down" => (Status::Pending, interval.saturating_add(5).min(300)),
        "access_denied" => (Status::Refused, interval),
        "expired_token" => (Status::Expired, interval),
        _ => (Status::Unknown, interval),
    }
}
