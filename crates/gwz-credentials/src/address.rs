//! The lines given to `git credential fill`, and which hosts may stand in them.

use std::net::Ipv6Addr;

/// Whether every program reads `host` as a host, and as this one. Only then a helper may
/// be asked about it. Of a name in other letters only the coded form is sure to be this
/// one: some letters stand for plain ones. An IPv6 address has no brackets here.
pub fn is_certain(host: &str) -> bool {
    let sign = |c: char| "/?#\\%@[]".contains(c) || c.is_whitespace() || c.is_control();
    let coded = || url::Host::parse(host).is_ok_and(|read| read.to_string().contains("xn--"));
    !host.is_empty()
        && !host.contains(sign)
        && (!host.contains(':') || host.parse::<Ipv6Addr>().is_ok())
        && (host.is_ascii() || coded())
}

/// The input of `git credential fill`, or why the address or user name may not
/// be used. The address goes only inside the `url=` line, whose parts Git
/// percent-decodes, so no encoded line end or control character is let through
/// either.
pub(crate) fn request(address: &str, username: Option<&str>) -> Result<Vec<u8>, &'static str> {
    for text in [Some(address), username].into_iter().flatten() {
        if text.chars().any(char::is_control) {
            return Err("it holds a control character or a line end");
        }
    }
    if encodes_control(address) {
        return Err("it encodes a control character or a line end");
    }
    let (scheme, rest) = address.split_once("://").ok_or("it has no scheme")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if scheme.is_empty() || authority.is_empty() {
        return Err("it has no scheme or no host");
    }
    // Plain Git ends a host there, others only at a slash.
    if path.starts_with(['?', '#']) || !names_a_server(authority) {
        return Err("its host cannot be told for certain");
    }
    let mut lines = format!("url={scheme}://{authority}{path}\n");
    if let Some(username) = username {
        lines.push_str("username=");
        lines.push_str(username);
        lines.push('\n');
    }
    lines.push('\n');
    Ok(lines.into_bytes())
}

/// Whether `authority` is a host that is certain, with or without a port, and no more.
fn names_a_server(authority: &str) -> bool {
    let (host, port) = match authority.strip_prefix('[') {
        // They are for IPv6 only.
        Some(rest) => rest
            .split_once(']')
            .filter(|(host, _)| host.contains(':'))
            .unwrap_or_default(),
        None => authority.split_at(authority.find(':').unwrap_or(authority.len())),
    };
    let digits = |port: &str| port.bytes().all(|byte| byte.is_ascii_digit());
    is_certain(host) && (port.is_empty() || port.strip_prefix(':').is_some_and(digits))
}

/// Whether a `%XX` stands for an ASCII control character.
fn encodes_control(text: &str) -> bool {
    text.split('%').skip(1).any(|after| {
        after
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .is_some_and(|byte| byte.is_ascii_control())
    })
}
