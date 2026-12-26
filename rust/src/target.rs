//! Normalisation of request targets for comparison with the `htu` claim of a DPoP proof
//! (RFC 9449 section 4.3, with the syntax-based normalisation of RFC 3986 section 6.2.2).

const UNRESERVED_PUNCTUATION: &[u8] = b"-._~";
const PATH_PUNCTUATION: &[u8] = b"!$&'()*+,;=:@/";

/// The normal form of an absolute URL: lower-case scheme and host, default port dropped, query,
/// fragment and user information removed, percent-escapes upper-cased and unreserved characters
/// decoded, dot segments resolved and an empty path written as `/`.
///
/// Returns an empty string for anything that is not an absolute URL with a plain ASCII host and
/// valid percent-escapes, so such a target never equals another target.
pub(crate) fn normalized_target(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return String::new();
    };
    if !is_scheme(scheme) {
        return String::new();
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let path = &tail[..tail.find(['?', '#']).unwrap_or(tail.len())];
    let scheme = scheme.to_ascii_lowercase();
    match (
        normalized_authority(&scheme, authority),
        normalized_path(path),
    ) {
        (Some(authority), Some(path)) => format!("{scheme}://{authority}{path}"),
        _ => String::new(),
    }
}

/// The normalised `scheme://authority` of an absolute URL; empty for anything that is not one.
pub(crate) fn origin_of(raw: &str) -> String {
    let normal = normalized_target(raw);
    match normal.split_once("://") {
        Some((scheme, rest)) => format!("{scheme}://{}", rest.split('/').next().unwrap_or("")),
        None => String::new(),
    }
}

/// Whether `text` is a URI scheme.
fn is_scheme(text: &str) -> bool {
    text.chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "+.-".contains(character))
}

/// The lower-case host and non-default port, or `None` for an empty, escaped or non-ASCII host.
fn normalized_authority(scheme: &str, authority: &str) -> Option<String> {
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match port_separator(host_port) {
        Some(at) => (&host_port[..at], &host_port[at + 1..]),
        None => (host_port, ""),
    };
    if host.is_empty() || host.contains('%') || !host.is_ascii() {
        return None;
    }
    let default_port = if scheme == "http" { "80" } else { "443" };
    let host = host.to_ascii_lowercase();
    Some(if port.is_empty() || port == default_port {
        host
    } else {
        format!("{host}:{port}")
    })
}

/// The position of the colon that starts the port, ignoring colons inside an IPv6 literal.
fn port_separator(host_port: &str) -> Option<usize> {
    if !host_port.starts_with('[') {
        return host_port.rfind(':');
    }
    let from = host_port.find(']').unwrap_or(0);
    host_port[from..].find(':').map(|offset| from + offset)
}

/// Restores a stripped mount without letting dot segments change its boundary.
pub(crate) fn mounted_path(prefix: &str, path: &str) -> Option<String> {
    if prefix.is_empty() {
        return Some(path.to_owned());
    }
    let escaped = normalized_escapes(path)?;
    if !escaped.starts_with('/') || escaped.split('/').any(|s| matches!(s, "." | "..")) {
        return None;
    }
    if escaped == "/" {
        return Some(prefix.to_owned());
    }
    Some(format!("{prefix}{escaped}"))
}

/// The path with escapes and dot segments normalised; `None` for an invalid escape.
fn normalized_path(raw: &str) -> Option<String> {
    let escaped = normalized_escapes(raw)?;
    let path = remove_dot_segments(&escaped);
    Some(if path.is_empty() {
        "/".to_owned()
    } else {
        path
    })
}

/// The path with unreserved characters decoded and every other byte percent-encoded in capitals.
fn normalized_escapes(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    let mut normalized = String::with_capacity(path.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            push_path_byte(&mut normalized, bytes[index], false);
            index += 1;
            continue;
        }
        let digits = bytes.get(index + 1..index + 3)?;
        let decoded = u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        push_path_byte(&mut normalized, decoded, true);
        index += 3;
    }
    Some(normalized)
}

/// Appends `byte` as itself when it is unreserved (or a literal path delimiter), else escaped.
fn push_path_byte(normalized: &mut String, byte: u8, was_escaped: bool) {
    let kept = byte.is_ascii_alphanumeric()
        || UNRESERVED_PUNCTUATION.contains(&byte)
        || (!was_escaped && PATH_PUNCTUATION.contains(&byte));
    if kept {
        normalized.push(char::from(byte));
    } else {
        normalized.push_str(&format!("%{byte:02X}"));
    }
}

/// Resolves `.` and `..` segments as RFC 3986 section 5.2.4 does.
fn remove_dot_segments(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    let mut resolved: Vec<&str> = Vec::with_capacity(segments.len());
    for (index, segment) in segments.iter().enumerate() {
        match *segment {
            "." => {}
            ".." => {
                resolved.pop();
            }
            other => {
                resolved.push(other);
                continue;
            }
        }
        if index == segments.len() - 1 {
            resolved.push("");
        }
    }
    format!("/{}", resolved.join("/"))
}

#[cfg(test)]
mod tests {
    use super::mounted_path;

    #[test]
    fn mounted_paths_require_a_leading_slash() {
        for path in ["", "library", "../admin", "%2fadmin"] {
            assert_eq!(mounted_path("/apps/books", path), None, "{path}");
        }
    }
}
