//! What a [`Gate`](crate::Gate) holds an assertion to besides its signature: the request it is
//! bound to, and being presented once.

use std::time::{Duration, UNIX_EPOCH};

use http::request::Parts;
use serde_json::{Map, Value};

use crate::error::{Error, TokenFailure};
use crate::replay::ReplayStore;
use crate::target::normalized_target;

/// Checks the `htm` and `htu` claims of `payload` against `request`, the request as the application
/// sees it at `public_origin`.
///
/// An assertion carrying neither claim, from an older isis server, is not bound and passes. One
/// carrying only one of them is malformed, and one carrying both needs a `request` to compare
/// with; without one it is refused.
pub(crate) fn check_binding(
    payload: &Map<String, Value>,
    request: Option<&Parts>,
    public_origin: &str,
) -> Result<(), Error> {
    let (method, target) = (payload.get("htm"), payload.get("htu"));
    if method.is_none() && target.is_none() {
        return Ok(());
    }
    if method.is_none() || target.is_none() {
        return Err(Error::token(
            TokenFailure::Malformed,
            "the assertion carries only one of htm and htu",
        ));
    }
    let (Some(request), Some(Value::String(method)), Some(Value::String(target))) =
        (request, method, target)
    else {
        return Err(Error::token(
            TokenFailure::Malformed,
            "the assertion is bound to a request",
        ));
    };
    let claimed = normalized_target(target);
    let actual = normalized_target(&format!("{public_origin}{}", request.uri.path()));
    if method != request.method.as_str() {
        return Err(Error::token(
            TokenFailure::WrongMethod,
            "the assertion is for another method",
        ));
    }
    if claimed.is_empty() || claimed != actual {
        return Err(Error::token(
            TokenFailure::WrongTarget,
            "the assertion is for another URL",
        ));
    }
    Ok(())
}

/// Records the assertion of `payload` (keyed by `issuer` and `jti`) in `replays` until its `exp`
/// plus `leeway`, the time the verifier still accepts it, and refuses it when it was recorded
/// before. An assertion without a `jti` is not recorded. A
/// store that cannot record refuses the request as unavailable.
pub(crate) async fn remember(
    replays: &dyn ReplayStore,
    issuer: &str,
    payload: &Map<String, Value>,
    leeway: Duration,
) -> Result<(), Error> {
    let Some(id) = payload
        .get("jti")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
    else {
        return Ok(());
    };
    let expires_at = payload
        .get("exp")
        .and_then(Value::as_f64)
        .map_or(UNIX_EPOCH, |seconds| {
            UNIX_EPOCH + Duration::from_millis((seconds.max(0.0) * 1000.0) as u64)
        })
        + leeway;
    let fresh = replays
        .remember(&format!("assertion\n{issuer}\n{id}"), expires_at)
        .await
        .map_err(Error::ReplayUnavailable)?;
    if fresh {
        Ok(())
    } else {
        Err(Error::token(
            TokenFailure::Replayed,
            "the assertion has been used before",
        ))
    }
}
