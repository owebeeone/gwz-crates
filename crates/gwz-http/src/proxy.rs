//! Which proxy serves a host, by Git's rules, and what it is told.

use std::net::IpAddr;

use gwz_connect::{Failure, FailureKind, Proxy};
use gwz_git_url::{Kind, Platform, parse};
use hyper::header::HeaderValue;

use crate::Proxies;

/// What a failure calls a proxy that came with the call's [`Choice`](gwz_connect::Choice).
const CONFIGURED: &str = "Git's configuration";
const MACHINE: &str = "the Windows machine proxy (netsh winhttp)";

/// A proxy on the way to a server.
#[derive(Clone)]
pub(crate) struct Hop {
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Whether it is itself reached over TLS.
    pub(crate) secure: bool,
    /// Its sign-in, if the setting holds a user and a password.
    pub(crate) authorization: Option<HeaderValue>,
    /// What names it, for a failure: never its value.
    pub(crate) source: &'static str,
    /// The proxy and who signs in there, for the pool's key: no password.
    pub(crate) identity: String,
}

/// The proxy for `host`: of the configuration, else of the environment, else of the
/// machine. An empty setting is "no proxy". One that is not understood fails, and
/// nothing goes direct for it.
pub(crate) fn choose(
    proxies: &Proxies,
    configured: Option<&Proxy>,
    secure: bool,
    host: &str,
) -> Result<Option<Hop>, Failure> {
    let of_scheme = if secure {
        &proxies.https
    } else {
        &proxies.http
    };
    let named = of_scheme.as_ref().or(proxies.all.as_ref());
    let named = configured
        .map(|proxy| (CONFIGURED, proxy.0.as_str()))
        .or_else(|| named.map(|(name, proxy)| (*name, proxy.0.as_str())));
    if excluded(proxies.no_proxy.as_deref().unwrap_or_default(), host) {
        return Ok(None);
    }
    let (source, value) = match (named, &proxies.machine) {
        (Some(named), _) => named,
        (None, Some((listed, bypass))) => match machine(listed, bypass, secure, host)? {
            Some(value) => (MACHINE, value),
            None => return Ok(None),
        },
        (None, None) => return Ok(None),
    };
    match value.is_empty() {
        true => Ok(None),
        false => read(source, value).map(Some),
    }
}

fn unusable(source: &str, why: &str) -> Failure {
    let text = format!("the proxy setting {source} cannot be used: {why}");
    Failure::new(FailureKind::BadSetting, text)
}

/// `[scheme://][user[:password]@]host[:port]`. A port that is not written is curl's.
fn read(source: &'static str, value: &str) -> Result<Hop, Failure> {
    let written = match value.contains("://") {
        true => value.to_owned(),
        false => format!("http://{value}"),
    };
    if written.to_ascii_lowercase().starts_with("socks") {
        return Err(unusable(source, "gwz does not use SOCKS proxies"));
    }
    let address = parse(&written, Platform::Unix);
    let secure = match address.kind() {
        Kind::Http => false,
        Kind::Https => true,
        Kind::Unsupported(_) => {
            return Err(unusable(source, "gwz uses only http and https proxies"));
        }
        _ => return Err(unusable(source, "it is not an address")),
    };
    let no_host = || unusable(source, "it names no host");
    let host = address.host().ok_or_else(no_host)?.to_owned();
    let port = address.port().unwrap_or(if secure { 443 } else { 1080 });
    // No helper is asked for what is missing.
    let user = address.user().filter(|_| address.has_password());
    let password = address.password().unwrap_or_default();
    let authorization = user.map(|user| basic(user, password));
    let scheme = if secure { "https" } else { "http" };
    let identity = format!("{scheme}://{}@{host}:{port}", user.unwrap_or_default());
    Ok(Hop {
        host,
        port,
        secure,
        authorization,
        source,
        identity,
    })
}

/// The value of a header that signs in with Basic.
fn basic(user: &str, password: &str) -> HeaderValue {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::from("Basic ");
    for group in format!("{user}:{password}").as_bytes().chunks(3) {
        let bits = group.iter().chain([0, 0].iter()).take(3);
        let bits = bits.fold(0u32, |all, &byte| (all << 8) | u32::from(byte));
        for place in 0..4 {
            let digit = DIGITS[(bits >> (18 - 6 * place) & 63) as usize];
            text.push(match place <= group.len() {
                true => char::from(digit),
                false => '=',
            });
        }
    }
    let mut value = HeaderValue::from_str(&text).expect("base64 is a header value");
    value.set_sensitive(true);
    value
}

/// Whether `list`, a `no_proxy`, names `host`, as curl reads it for Git: names and
/// what ends in them after a dot, addresses and networks of them, or `*` alone. A dot
/// at an end counts for nothing, and a port makes an entry match nothing.
fn excluded(list: &str, host: &str) -> bool {
    if list == "*" {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    let address = host.parse::<IpAddr>().ok();
    list.split([',', ' ', '\t']).any(|entry| {
        if let Some(address) = address {
            return in_network(entry, address);
        }
        let entry = entry.strip_suffix('.').unwrap_or(entry);
        let entry = entry
            .strip_prefix('.')
            .unwrap_or(entry)
            .to_ascii_lowercase();
        let before = host.strip_suffix(&entry);
        !entry.is_empty() && before.is_some_and(|before| before.is_empty() || before.ends_with('.'))
    })
}

/// Whether `address` is the one of `entry`, or in its network, as `10.0.0.0/8`.
fn in_network(entry: &str, address: IpAddr) -> bool {
    let (network, bits) = match entry.split_once('/') {
        Some((network, bits)) => (network, bits.parse::<u32>().ok()),
        None => (entry, Some(0)),
    };
    let (Ok(network), Some(bits)) = (network.parse::<IpAddr>(), bits) else {
        return false;
    };
    let (difference, width) = match (network, address) {
        (IpAddr::V4(one), IpAddr::V4(other)) => (u128::from(u32::from(one) ^ u32::from(other)), 32),
        (IpAddr::V6(one), IpAddr::V6(other)) => (u128::from(one) ^ u128::from(other), 128),
        _ => return false,
    };
    // For curl no bits are all of them.
    let bits = if bits == 0 { width } else { bits };
    bits <= width && difference.checked_shr(width - bits).unwrap_or_default() == 0
}

/// The entry of the machine proxy for this scheme, unless `host` goes without. The
/// text is `host:port`, or entries such as `http=a:1;https=b:2`.
fn machine<'a>(
    listed: &'a str,
    bypass: &str,
    secure: bool,
    host: &str,
) -> Result<Option<&'a str>, Failure> {
    let apart = |c: char| c == ';' || c.is_ascii_whitespace();
    let skipped = bypass.split(apart).any(|entry| {
        let entry = entry.trim_matches(['[', ']']).to_ascii_lowercase();
        match entry.as_str() {
            "" => false,
            "<local>" => !host.contains('.'),
            _ => wildcard(&entry, host),
        }
    });
    if skipped {
        return Ok(None);
    }
    let entries: Vec<&str> = listed.split(apart).filter(|one| !one.is_empty()).collect();
    let wanted = if secure { "https" } else { "http" };
    let (mut chosen, mut socks) = (None, false);
    let odd = || unusable(MACHINE, "it is not understood");
    for entry in &entries {
        match entry.split_once('=') {
            None if entries.len() == 1 => chosen = Some(*entry),
            Some((scheme, proxy)) if !proxy.is_empty() => {
                match scheme.to_ascii_lowercase().as_str() {
                    scheme if scheme == wanted => chosen = Some(proxy),
                    "http" | "https" | "ftp" => {}
                    "socks" => socks = true,
                    _ => return Err(odd()),
                }
            }
            _ => return Err(odd()),
        }
    }
    match chosen {
        None if socks => Err(unusable(MACHINE, "gwz does not use SOCKS proxies")),
        None if entries.is_empty() => Err(odd()),
        chosen => Ok(chosen),
    }
}

/// Whether `text` fits `pattern`, in which `*` stands for any run of characters.
fn wildcard(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((head, tail)) => text.strip_prefix(head).is_some_and(|rest| {
            let mut starts = rest.char_indices().map(|(at, _)| at).chain([rest.len()]);
            starts.any(|at| wildcard(tail, &rest[at..]))
        }),
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
