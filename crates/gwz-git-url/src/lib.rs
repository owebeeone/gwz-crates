//! Decides what kind of address a Git remote address is.
//!
//! [`parse`] reads the text the way plain Git does and does no I/O: whether a
//! folder exists is the caller's question. The platform is an argument, so one
//! process can answer for any system.

use std::fmt;
use std::net::Ipv6Addr;

/// The system whose path rules apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    /// macOS, Linux and other systems without drive letters.
    Unix,
    /// Windows: drive letters, backslashes and UNC paths.
    Windows,
}

impl Platform {
    /// The system this program was built for.
    pub fn native() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::Unix
        }
    }
}

/// The form an address is written in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A path on this machine, absolute or relative.
    Local,
    /// A `file://` URL.
    File,
    /// `[user@]host:path`, served over SSH.
    Scp,
    /// An `ssh://`, `git+ssh://` or `ssh+git://` URL.
    Ssh,
    /// An `https://` URL.
    Https,
    /// An `http://` URL.
    Http,
    /// A `git://` URL.
    Git,
    /// Another URL scheme or a `helper::` address. Holds the scheme name, or
    /// nothing when the text before the separator is not a scheme name.
    Unsupported(String),
    /// The text cannot be an address.
    Invalid(Problem),
}

/// Why a text cannot be an address. The message never repeats the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The text is empty.
    Empty,
    /// A control character in the host, the user or an HTTP address.
    ControlCharacter,
    /// A host is required and there is none.
    NoHost,
    /// The host or user cannot be used.
    BadHost,
    /// The port is not a number from 0 to 65535.
    BadPort,
    /// Percent-encoding that does not decode to UTF-8.
    BadEncoding,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "the address is empty",
            Self::ControlCharacter => "the address holds a control character",
            Self::NoHost => "the address names no host",
            Self::BadHost => "the address has an unusable host or user name",
            Self::BadPort => "the address has an unusable port",
            Self::BadEncoding => "the address has percent-encoding that is not UTF-8",
        })
    }
}

impl std::error::Error for Problem {}

/// One parsed address. `Debug` shows its kind and whether it has a password,
/// never any part of the text.
#[derive(Clone, PartialEq, Eq)]
pub struct Address {
    text: String,
    kind: Kind,
    over_ssh: bool,
    user: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    path: String,
    written: String,
    has_password: bool,
    password: Option<String>,
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Address")
            .field("kind", &self.kind)
            .field("password", &self.has_password)
            .finish_non_exhaustive()
    }
}

impl Address {
    /// The address as it was written, to hand it to another process of GWZ. It may hold
    /// a password: never show it.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The form of the address.
    pub fn kind(&self) -> &Kind {
        &self.kind
    }

    /// True when the address is written as one that is served over SSH, also if it
    /// cannot be used and its kind only says why.
    pub fn over_ssh(&self) -> bool {
        self.over_ssh
    }

    /// The user name in a network address, decoded, without a password that follows
    /// it. In an HTTP address it can be a token: never show that one.
    pub fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    /// The host of a network address: lowercase, decoded, without brackets.
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// The port, only when the address writes one.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// The path as Git uses it: percent-decoded for `ssh://`, `git://` and
    /// `file://`, unchanged for the other forms.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The path exactly as written, for building another address from it.
    pub fn written_path(&self) -> &str {
        &self.written
    }

    /// The path on this machine that a local path or `file://` URL names.
    pub fn local_path(&self) -> Option<&str> {
        matches!(self.kind, Kind::Local | Kind::File).then_some(self.path.as_str())
    }

    /// True when the address carries a password, even an empty or unusable one.
    pub fn has_password(&self) -> bool {
        self.has_password
    }

    /// The password in an address served over SSH or HTTP, decoded. An empty one is
    /// none, though [`has_password`](Self::has_password) tells that it is there.
    /// Never show it: neither does anything else here.
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    /// The folder name a clone of this address gets by default.
    pub fn repo_name(&self) -> Option<&str> {
        let last = self
            .written
            .rsplit(['/', '\\', ':'])
            .find(|part| !part.is_empty() && *part != ".git");
        match last {
            Some(part) => Some(part.strip_suffix(".git").unwrap_or(part)),
            None => self.host(),
        }
    }
}

/// Reads one address. Surrounding spaces are part of the text, as in Git.
pub fn parse(text: &str, platform: Platform) -> Address {
    let mut address = Address {
        text: text.to_owned(),
        kind: Kind::Local,
        over_ssh: false,
        user: None,
        host: None,
        port: None,
        path: String::new(),
        written: String::new(),
        has_password: has_password(text),
        password: None,
    };
    if let Err(problem) = read(text, platform, &mut address) {
        address.kind = Kind::Invalid(problem);
        address.user = None;
        address.password = None;
        address.host = None;
        address.port = None;
        address.path.clear();
        address.written.clear();
    }
    address
}

/// Fills `address` from `text`.
fn read(text: &str, platform: Platform, address: &mut Address) -> Result<(), Problem> {
    if text.is_empty() {
        return Err(Problem::Empty);
    }
    if let Some((helper, _)) = text.split_once("::")
        && is_scheme(helper)
    {
        address.kind = Kind::Unsupported(helper.to_owned());
        return Ok(());
    }
    // Windows opens `C://dir` as a path: the drive is not a scheme there.
    let drive_path = platform == Platform::Windows
        && is_drive(text)
        && matches!(text.as_bytes().get(2), Some(b'/' | b'\\'));
    match text.split_once("://") {
        Some((scheme, rest)) if !drive_path => read_url(scheme, rest, platform, address),
        _ => read_plain(text, platform, address),
    }
}

/// An address without `://`: the scp form or a local path.
fn read_plain(text: &str, platform: Platform, address: &mut Address) -> Result<(), Problem> {
    let windows = platform == Platform::Windows;
    let local = match text.find(':') {
        None => true,
        Some(colon) => {
            let before = &text[..colon];
            // Git's rule: a `\\` does not make a path, so `DOMAIN\\user@host:path`
            // is SSH. UNC and `\\\\?\\` prefixes are paths.
            before.contains('/') || windows && (text.starts_with(r"\\") || is_drive(text))
        }
    };
    if local {
        address.path = text.to_owned();
        address.written = text.to_owned();
        return Ok(());
    }
    address.over_ssh = true;
    // A bracketed host may hold colons; the separator follows the bracket. An
    // `@[` after the first colon belongs to the path.
    let first = text.find(':').unwrap_or(text.len());
    let start = text[..first].find("@[").map_or(0, |at| at + 1);
    let search = match text[start..].starts_with('[') {
        true => start + text[start..].find(']').ok_or(Problem::BadHost)?,
        false => 0,
    };
    let colon = search + text[search..].find(':').ok_or(Problem::BadHost)?;
    set_server(&text[..colon], |part| Ok(part.to_owned()), address)?;
    let path = &text[colon + 1..];
    address.kind = Kind::Scp;
    address.written = path.to_owned();
    address.path = before_tilde(path).to_owned();
    Ok(())
}

/// An address with `://`. Scheme names match in any case, as in 1.0.21, except
/// `file`.
fn read_url(
    scheme: &str,
    rest: &str,
    platform: Platform,
    address: &mut Address,
) -> Result<(), Problem> {
    let kind = match scheme.to_ascii_lowercase().as_str() {
        "ssh" | "git+ssh" | "ssh+git" => Kind::Ssh,
        "git" => Kind::Git,
        "https" => Kind::Https,
        "http" => Kind::Http,
        _ if scheme == "file" => Kind::File,
        _ => {
            let name = if is_scheme(scheme) { scheme } else { "" };
            address.kind = Kind::Unsupported(name.to_owned());
            return Ok(());
        }
    };
    address.over_ssh = kind == Kind::Ssh;
    let web = matches!(kind, Kind::Https | Kind::Http);
    if web && rest.chars().any(char::is_control) {
        return Err(Problem::ControlCharacter);
    }
    // Like curl, `https:///host/path` still names `host`.
    let rest = if web {
        rest.trim_start_matches('/')
    } else {
        rest
    };
    let ends: &[char] = match kind {
        _ if web => &['/', '?', '#'],
        // `file://C:\dir` names a path there.
        Kind::File if platform == Platform::Windows => &['/', '\\'],
        _ => &['/'],
    };
    let (authority, written) = rest.split_at(rest.find(ends).unwrap_or(rest.len()));
    address.written = written.to_owned();
    if web {
        set_web_server(authority, address)?;
        address.path = written.to_owned();
    } else if kind == Kind::File {
        address.path = file_path(&decode(authority)?, &decode(written)?, platform);
    } else {
        set_server(authority, decode, address)?;
        address.path = before_tilde(&decode(written)?).to_owned();
    }
    address.kind = kind;
    Ok(())
}

/// User, host and port of an SSH, scp-form or `git://` authority. It is taken apart
/// as it is written, and then each part is decoded, so that an escaped delimiter
/// belongs to its part.
fn set_server(
    authority: &str,
    decode: impl Fn(&str) -> Result<String, Problem>,
    address: &mut Address,
) -> Result<(), Problem> {
    let (user, server) = match authority.find("@[") {
        Some(at) => (&authority[..at], &authority[at + 1..]),
        None if authority.starts_with('[') => ("", authority),
        None => authority.rsplit_once('@').unwrap_or(("", authority)),
    };
    let (user, host, port) = match server.strip_prefix('[') {
        Some(bracketed) => {
            let (inner, after) = bracketed.split_once(']').ok_or(Problem::BadHost)?;
            let (user, inner) = inner.rsplit_once('@').unwrap_or((user, inner));
            match after.strip_prefix(':') {
                Some(port) if !port.is_empty() => (user, inner, port),
                None if !after.is_empty() => return Err(Problem::BadHost),
                // `[host:port]:path`; more colons make it an IPv6 address.
                _ => match inner.split_once(':') {
                    Some((host, port)) if !port.contains(':') => (user, host, port),
                    _ => (user, inner, ""),
                },
            }
        }
        None => match server.split_once(':') {
            Some((host, port)) if !port.contains(':') => (user, host, port),
            _ => (user, server, ""),
        },
    };
    // Also for `[user:password@host]:path`, which is no URL.
    let (name, password) = user.split_once(':').unwrap_or((user, ""));
    address.has_password |= name.len() < user.len();
    let part = |written: &str| match decode(written)? {
        text if text.contains(char::is_control) => Err(Problem::ControlCharacter),
        text => Ok(text),
    };
    let (name, password, decoded) = (part(name)?, decode(password)?, part(host)?);
    // A leading dash would be read as an option by an SSH program.
    if name.starts_with('-') || decoded.starts_with('-') {
        return Err(Problem::BadHost);
    }
    check_host(&decoded, host.contains(':'))?;
    let filled = |text: String| Some(text).filter(|text| !text.is_empty());
    (address.user, address.password) = (filled(name), filled(password));
    set_host(&decoded, port, address)
}

/// Host and port of an `http://` or `https://` authority.
fn set_web_server(authority: &str, address: &mut Address) -> Result<(), Problem> {
    let (user, server) = authority.rsplit_once('@').unwrap_or(("", authority));
    let (name, password) = user.split_once(':').unwrap_or((user, ""));
    let filled = |part| decode(part).map(|text| Some(text).filter(|text| !text.is_empty()));
    (address.user, address.password) = (filled(name)?, filled(password)?);
    let ipv6 = server.starts_with('[');
    let (host, port) = match server.strip_prefix('[') {
        Some(bracketed) => {
            let (host, after) = bracketed.split_once(']').ok_or(Problem::BadHost)?;
            match after.strip_prefix(':') {
                Some(port) => (host, port),
                None if after.is_empty() => (host, ""),
                None => return Err(Problem::BadHost),
            }
        }
        None => server.split_once(':').unwrap_or((server, "")),
    };
    let host = decode(host)?;
    check_host(&host, ipv6)?;
    set_host(&host, port, address)
}

/// Refuses a host that another program could read as another one, because it holds a
/// sign that ends a host. An IPv6 address may have a zone.
fn check_host(host: &str, ipv6: bool) -> Result<(), Problem> {
    let name = match ipv6 {
        false => host,
        true => {
            let (ip, zone) = host.split_once('%').unwrap_or((host, ""));
            ip.parse::<Ipv6Addr>().map_err(|_| Problem::BadHost)?;
            zone
        }
    };
    let delimiter = |c| "/\\@:?#[]%".contains(c);
    let unusable = |c: char| c.is_whitespace() || c.is_control() || delimiter(c);
    match name.contains(unusable) {
        true => Err(Problem::BadHost),
        false => Ok(()),
    }
}

/// Stores a non-empty host and, when one is written, a decimal port.
fn set_host(host: &str, port: &str, address: &mut Address) -> Result<(), Problem> {
    if host.is_empty() {
        return Err(Problem::NoHost);
    }
    if !port.is_empty() {
        if !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Problem::BadPort);
        }
        address.port = Some(port.parse().map_err(|_| Problem::BadPort)?);
    }
    address.host = Some(host.to_ascii_lowercase());
    Ok(())
}

/// The local path of a `file://` URL. Unix ignores the host, as Git does.
fn file_path(host: &str, path: &str, platform: Platform) -> String {
    if platform == Platform::Unix {
        return path.to_owned();
    }
    if is_drive(host) {
        return format!("{host}{path}");
    }
    match path.strip_prefix('/') {
        Some(rest) if is_drive(rest) => rest.to_owned(),
        _ if host.is_empty() || host.eq_ignore_ascii_case("localhost") => path.to_owned(),
        _ => format!("//{host}{path}"),
    }
}

/// Whether the authority of a URL holds `user:password@`. This reads the raw
/// text, so that an address that cannot be used is still known to be secret.
fn has_password(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    let web = scheme.to_ascii_lowercase().ends_with("http")
        || scheme.to_ascii_lowercase().ends_with("https");
    let ends: &[char] = if web { &['/', '?', '#'] } else { &['/'] };
    let rest = if web {
        rest.trim_start_matches('/')
    } else {
        rest
    };
    let authority = rest.split(ends).next().unwrap_or(rest);
    // Git decodes an SSH address before splitting it, but not an HTTP one.
    let authority = match web {
        true => authority.to_owned(),
        false => decode(authority).unwrap_or_else(|_| authority.to_owned()),
    };
    authority
        .rsplit_once('@')
        .is_some_and(|(user, _)| user.contains(':'))
}

/// Percent-decoding as Git does it: `%00` and malformed escapes stay.
fn decode(text: &str) -> Result<String, Problem> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escape = bytes
            .get(at + 1..at + 3)
            .filter(|hex| bytes[at] == b'%' && hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .filter(|byte| *byte != 0);
        match escape {
            Some(byte) => {
                decoded.push(byte);
                at += 3;
            }
            None => {
                decoded.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8(decoded).map_err(|_| Problem::BadEncoding)
}

/// `/~user` is sent as `~user`.
fn before_tilde(path: &str) -> &str {
    match path.strip_prefix('/') {
        Some(rest) if rest.starts_with('~') => rest,
        _ => path,
    }
}

/// A URL scheme name: a letter, then letters, digits, `+`, `-` or `.`.
fn is_scheme(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// A drive letter and its colon.
fn is_drive(text: &str) -> bool {
    matches!(text.as_bytes(), [letter, b':', ..] if letter.is_ascii_alphabetic())
}
