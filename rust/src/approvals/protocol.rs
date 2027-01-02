use std::time::{SystemTime, UNIX_EPOCH};

use time::{OffsetDateTime, PrimitiveDateTime, format_description};

use super::{ApprovalError, TerminalStatus};

pub(crate) const MIN_LIFETIME_SECONDS: u32 = 1;
pub(crate) const LIFETIME_SECONDS: u32 = 300;
pub(crate) const POLL_SECONDS: u32 = 5;
pub(super) const MAX_BINDING_BYTES: usize = 2_048;
pub(super) const MAX_DISPLAY_CHARACTERS: usize = 1_000;
pub(crate) const TOKEN_PATH: &str = "/oauth2/token";
pub(crate) const TOKEN_PREFIX: &str = "isis_approval_";
pub(crate) const PASSKEY_ACR: &str = "phr";
pub(crate) const APPROVED_DECISION: &str = "approved";

pub(crate) fn epoch_ms(now: SystemTime) -> Result<u64, ApprovalError> {
    let elapsed = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ApprovalError::Clock)?;
    u64::try_from(elapsed.as_millis()).map_err(|_| ApprovalError::Clock)
}

pub(crate) fn issuer_failure(code: &str, status: u16) -> ApprovalError {
    match code {
        "approval_action_not_enabled" => ApprovalError::ActionNotEnabled,
        "owner_required" => ApprovalError::OwnerRequired,
        "approval_operation_conflict" => ApprovalError::Conflict,
        _ => {
            let code = if code.len() <= 64
                && code.starts_with(|c: char| c.is_ascii_lowercase())
                && code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                code
            } else {
                "invalid_response"
            };
            ApprovalError::Issuer {
                code: code.to_owned(),
                http_status: status,
            }
        }
    }
}

pub(crate) fn retry_after(value: &str, now: SystemTime) -> u64 {
    if let Ok(seconds) = value.parse::<u32>() {
        return u64::from(seconds);
    }
    let Ok(layout) = format_description::parse_borrowed::<2>(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT",
    ) else {
        return 0;
    };
    PrimitiveDateTime::parse(value, &layout)
        .ok()
        .and_then(|date| {
            let now = OffsetDateTime::from(now);
            u64::try_from(date.assume_utc().unix_timestamp() - now.unix_timestamp()).ok()
        })
        .unwrap_or_default()
}

pub(super) fn consume_disposition(code: &str) -> TerminalStatus {
    match code {
        "access_denied" | "invalid_grant" | "invalid_token" => TerminalStatus::Refused,
        "expired_token" => TerminalStatus::Expired,
        _ => TerminalStatus::Unknown,
    }
}
