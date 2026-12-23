//! Tells which protocol git would use for an address, the host it would reach, and whether git may be
//! pointed at it for a push, fetch or listing.

use crate::contexts::OPERATOR_TRANSPORTS;

/// The schemes git names a protocol for, each with that protocol.
const PROTOCOL_OF_SCHEME: [(&str, &str); 7] = [("https", "https"), ("http", "http"), ("ssh", "ssh"), ("git+ssh", "ssh"), ("ssh+git", "ssh"), ("git", "git"), ("file", "file")];

/// Give the protocol git would use for an address, none for a form git hands to a helper program or
/// that is not an address at all.
pub fn transport_of(url: &str) -> Option<&'static str> {
    if url.is_empty() || url != url.trim() || url.chars().any(|c| (c as u32) < 32) {
        return None;
    }
    if let Some((name, _)) = url.split_once("::")
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && is_scheme_tail(&name[1..])
    {
        return None;
    }
    if let Some((scheme, _)) = url.split_once("://")
        && is_scheme(scheme)
    {
        let scheme = scheme.to_ascii_lowercase();
        return PROTOCOL_OF_SCHEME.iter().find(|(named, _)| *named == scheme).map(|(_, protocol)| *protocol);
    }
    if let Some((head, _)) = url.split_once(':')
        && !head.contains('/')
    {
        let host = head.rsplit('@').next().unwrap_or_default();
        return (!host.is_empty() && !host.starts_with('-') && !head.starts_with('-')).then_some("ssh");
    }
    Some("file")
}

/// Give the address when git may be pointed at it for a push, fetch or listing.
pub fn checked_url(url: &str) -> Option<&str> {
    let allowed = !url.starts_with('-') && transport_of(url).is_some_and(|protocol| OPERATOR_TRANSPORTS.contains(&protocol));
    allowed.then_some(url)
}

/// Split an address into the host git would reach and the path there, none for a folder or an address git reads no host from.
pub fn host_and_path(url: &str) -> Option<(&str, &str)> {
    let (authority, path) = match (transport_of(url)?, url.split_once("://").filter(|(scheme, _)| is_scheme(scheme))) {
        ("file", _) => return None,
        ("https" | "http", Some((_, rest))) => rest.split_at_checked(rest.find(['/', '?', '#'])?)?,
        (_, Some((_, rest))) => rest.split_at_checked(rest.find('/')?).filter(|(authority, _)| !authority.contains(['%', '[']))?,
        (_, None) => url.split_once(':').filter(|(authority, _)| !authority.contains('['))?,
    };
    let host = authority.rsplit('@').next().unwrap_or(authority);
    Some((host.split_once(':').map_or(host, |(name, _port)| name), path))
}

/// Tell whether text is a scheme's name: a letter, then letters, digits, `+`, `.` or `-`.
fn is_scheme(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic()) && is_scheme_tail(&name[1..])
}

/// Tell whether text holds only letters, digits, `+`, `.` and `-`.
fn is_scheme_tail(text: &str) -> bool {
    text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
}
