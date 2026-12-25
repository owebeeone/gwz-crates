//! The lines given to `git credential fill`.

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
    // Read as text with a user name, or decoded, it could name another host.
    if authority.contains(['@', '\\', '%']) || authority.contains(char::is_whitespace) {
        return Err("it holds more than a host and a port before its path");
    }
    if scheme.is_empty() || authority.is_empty() {
        return Err("it has no scheme or no host");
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

/// Whether a `%XX` stands for an ASCII control character.
fn encodes_control(text: &str) -> bool {
    text.split('%').skip(1).any(|after| {
        after
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .is_some_and(|byte| byte.is_ascii_control())
    })
}
