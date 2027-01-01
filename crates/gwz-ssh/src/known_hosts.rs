use std::fs;
use std::io;
use std::net::Ipv6Addr;
use std::path::Path;

use aws_lc_rs::hmac;
use base64ct::{Base64, Encoding};
use gwz_connect::{Failure, FailureKind};
use gwz_pool::Key;
use russh::Preferred;
use russh::keys::{Algorithm, PublicKey, PublicKeyBase64};

use crate::Settings;

/// What `known_hosts` says about one server.
pub(crate) struct KnownHosts {
    /// The kind and the key of each line that names it.
    listed: Vec<(String, String)>,
    revoked: Vec<String>,
}

fn untrusted(text: &str) -> Failure {
    Failure::new(FailureKind::ServerIdentity, text)
}

impl KnownHosts {
    /// What the user's file says now about the server of `key`.
    pub(crate) fn of(settings: &Settings, key: &Key) -> Result<Self, Failure> {
        let file = settings.home.join(".ssh").join("known_hosts");
        Self::read(&file, &key.host, key.port)
    }

    /// Reads what `file` says about `host`, by `[host]:port` or by the host alone,
    /// whatever the port. As in every release so far, a line with a pattern or for
    /// a certificate authority names nobody. But a key that is revoked for a pattern
    /// is refused everywhere. A line that makes no sense is skipped.
    pub(crate) fn read(file: &Path, host: &str, port: u16) -> Result<Self, Failure> {
        let text = match fs::read(file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            read => read.map_err(|error| {
                untrusted("the known_hosts file cannot be read").with_source(error)
            })?,
        };
        let names = [format!("[{host}]:{port}"), host.to_owned()];
        let (mut listed, mut revoked) = (Vec::new(), Vec::new());
        for line in String::from_utf8_lossy(&text).lines() {
            let line = line.trim_ascii_start();
            let bad = line.strip_prefix("@revoked");
            let mut words = bad.unwrap_or(line).split_ascii_whitespace();
            let (Some(hosts), Some(kind), Some(key)) = (words.next(), words.next(), words.next())
            else {
                continue;
            };
            let everywhere = bad.is_some() && hosts.contains(['*', '?']);
            let named = everywhere || names.iter().any(|name| names_host(hosts, name));
            if line.starts_with('#') || !named {
                continue;
            }
            match bad {
                Some(_) => revoked.push(key.to_owned()),
                None => listed.push((kind.to_owned(), key.to_owned())),
            }
        }
        Ok(Self { listed, revoked })
    }

    /// The kinds of host key to ask the server for, the preferred first: those that
    /// are listed for it, or else all. A server has several, and one of a kind that
    /// is not listed would look like a changed key.
    pub(crate) fn kinds(&self) -> Vec<Algorithm> {
        // Not RSA with SHA-1, which no release has taken for a long time.
        let all = Preferred::DEFAULT.key;
        let all = all.iter().filter(|kind| kind.as_str() != "ssh-rsa");
        let is_listed = |kind: &&Algorithm| {
            let word = match kind {
                Algorithm::Rsa { .. } => "ssh-rsa",
                kind => kind.as_str(),
            };
            self.listed.iter().any(|(kind, _)| kind == word)
        };
        let listed: Vec<_> = all.clone().filter(is_listed).cloned().collect();
        match listed.is_empty() {
            true => all.cloned().collect(),
            false => listed,
        }
    }

    /// Fails unless `key` is listed for this server. Another key beside it does no
    /// harm: servers are listed with old and new keys.
    pub(crate) fn check(&self, key: &PublicKey) -> Result<(), Failure> {
        let key = key.public_key_base64();
        if self.revoked.contains(&key) {
            return Err(untrusted(
                "known_hosts marks the server's host key as revoked",
            ));
        }
        if self.listed.iter().any(|(_, listed)| *listed == key) {
            return Ok(());
        }
        if self.listed.is_empty() {
            let text = "the server's host key is not in known_hosts";
            return Err(Failure::new(FailureKind::UnknownServer, text));
        }
        Err(untrusted(
            "the server's host key has changed: it is not the one in known_hosts. The server \
             has a new key, or another computer answers in its place",
        ))
    }
}

/// Whether the first field of a line holds `name`.
fn names_host(hosts: &str, name: &str) -> bool {
    let Some(hashed) = hosts.strip_prefix("|1|") else {
        return hosts.split(',').any(|host| {
            host.eq_ignore_ascii_case(name) || ipv6(host).is_some_and(|ip| ipv6(name) == Some(ip))
        });
    };
    let decoded = hashed.split_once('|').and_then(|(salt, hash)| {
        let decode = |text| Base64::decode_vec(text).ok();
        Some((decode(salt)?, decode(hash)?))
    });
    decoded.is_some_and(|(salt, hash)| {
        let salt = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
        hmac::verify(&salt, name.as_bytes(), &hash).is_ok()
    })
}

/// An IPv6 address, which can be written in several ways, and what follows it.
/// GWZ 1.0.22 took them for the same too.
fn ipv6(name: &str) -> Option<(Ipv6Addr, &str)> {
    let bracketed = name.strip_prefix('[').and_then(|name| name.split_once(']'));
    let (ip, port) = bracketed.unwrap_or((name, ""));
    Some((ip.parse().ok()?, port))
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
