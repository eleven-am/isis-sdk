//! Canonical forms of origins and addresses.

/// The parts of an absolute URL: lower-case scheme, the authority without user information, and
/// the path as written.
pub(crate) struct Address {
    pub(crate) scheme: String,
    pub(crate) authority: String,
    pub(crate) path: String,
}

impl Address {
    /// Splits an absolute `scheme://authority/path` URL; `None` when it has no scheme or host.
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let (scheme, rest) = raw.split_once("://")?;
        let valid_scheme = scheme
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c));
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
        (valid_scheme && !authority.is_empty()).then(|| Self {
            scheme: scheme.to_owned(),
            authority: authority.to_owned(),
            path: tail[..path_end].to_owned(),
        })
    }

    fn split_authority(&self) -> (String, Option<String>) {
        let separator = if self.authority.starts_with('[') {
            let from = self.authority.find(']').unwrap_or(0);
            self.authority[from..].find(':').map(|offset| from + offset)
        } else {
            self.authority.rfind(':')
        };
        match separator {
            Some(at) => (
                self.authority[..at].to_owned(),
                Some(self.authority[at + 1..].to_owned()),
            ),
            None => (self.authority.clone(), None),
        }
    }

    /// `scheme://host[:port]` in lower case, without the scheme's default port.
    pub(crate) fn origin(&self) -> String {
        let scheme = self.scheme.to_ascii_lowercase();
        let (host, port) = self.split_authority();
        let default_port = if scheme == "http" { "80" } else { "443" };
        let mut authority = host.to_ascii_lowercase();
        if let Some(port) = port.filter(|port| !port.is_empty() && port != default_port) {
            authority.push(':');
            authority.push_str(&port);
        }
        format!("{scheme}://{authority}")
    }

    /// The origin followed by the path as written.
    pub(crate) fn canonical(&self) -> String {
        format!("{}{}", self.origin(), self.path)
    }
}

/// The canonical form of `raw` without trailing slashes; `raw` itself when it is not an absolute URL.
pub(crate) fn canonical_origin(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    Address::parse(trimmed).map_or_else(|| trimmed.to_owned(), |address| address.canonical())
}
