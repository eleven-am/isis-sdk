//! Confirmation metadata from a verified Isis gate assertion.

use std::time::{Duration, SystemTime};

use crate::{address::canonical_origin, form};
use http::Uri;

use super::{Caller, Credential, SubjectKind};

impl Caller {
    pub(crate) fn read_gate_confirmation(&mut self, issuer: &str) {
        if self.kind != SubjectKind::User {
            return;
        }
        let kind = self
            .claims
            .get("confirmation_kind")
            .and_then(|value| value.as_str());
        let app = self
            .claims
            .get("confirmation_app_id")
            .and_then(|value| value.as_str());
        if !matches!(
            (kind, self.credential),
            (Some("assistant"), Credential::Oauth) if !self.client_id.is_empty()
        ) && !matches!(
            (kind, self.credential, app),
            (Some("session"), Credential::Session, Some(app)) if !app.is_empty()
        ) {
            return;
        }
        self.confirmation_issuer = Some(issuer.to_owned());
        self.passkey_confirmed_at = self
            .claims
            .get("passkey_confirmed_at")
            .and_then(|value| value.as_f64())
            .filter(|seconds| (1.0..=253_402_300_799.0).contains(seconds) && seconds.fract() == 0.0)
            .and_then(|seconds| {
                SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs_f64(seconds))
            });
    }

    /// Whether a verified gate confirmation is younger than the window at now.
    /// Up to 60 seconds of future clock skew is accepted.
    pub fn confirmed_within(&self, window: Duration, now: SystemTime) -> bool {
        if self.confirmation_issuer.is_none() || window.is_zero() {
            return false;
        }
        self.passkey_confirmed_at
            .is_some_and(|at| match now.duration_since(at) {
                Ok(age) => age < window,
                Err(future) => future.duration() <= Duration::from_secs(60),
            })
    }

    /// The issuer's confirmation page. Assistant callers ignore return_to.
    /// A browser return can be root-relative or absolute; the issuer checks its registered origin.
    pub fn confirm_url(&self, return_to: Option<&str>) -> Option<String> {
        let issuer = self.confirmation_issuer.as_deref()?;
        if self.credential == Credential::Oauth {
            let client = form_value(&self.client_id);
            return Some(format!(
                "{issuer}/confirm?return={}",
                form_value(&format!("/?confirm_for_assistant={client}"))
            ));
        }
        let app = self.claims.get("confirmation_app_id")?.as_str()?;
        let raw = self.claims.get("htu")?.as_str()?;
        let target: Uri = raw.parse().ok()?;
        if target.authority()?.as_str().contains('@') {
            return None;
        }
        let origin = canonical_origin(raw);
        let back = match return_to.filter(|value| !value.is_empty()) {
            Some(path) if path.starts_with('/') && !path.starts_with("//") => {
                format!("{origin}{path}")
            }
            Some(url) => url.to_owned(),
            None => format!("{origin}/"),
        };
        let local = format!(
            "/?confirm_for_app={}&return={}",
            form_value(app),
            form_value(&back)
        );
        Some(format!(
            "{issuer}/confirm?passkey=true&return={}",
            form_value(&local)
        ))
    }
}

fn form_value(value: &str) -> String {
    form::escape(value).replace("%7E", "~").replace('*', "%2A")
}
