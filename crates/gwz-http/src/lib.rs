//! Git over HTTPS and HTTP, as a [`Connector`] of the shape [`Shape::Requests`].
//!
//! [`Http`] connects, checks the server's certificate and speaks Git's smart HTTP.
//! It does not sign in to a server or follow redirects, and it holds a whole request
//! before it sends it, so it refuses one of more than 1 MiB.
//!
//! # Encryption
//!
//! TLS 1.3, and TLS 1.2 with modern ciphers, with post-quantum key exchange first.
//! On macOS and Windows the system checks the certificate, and a file that the
//! [`Settings`] name is trusted beside what the system trusts. Elsewhere only what
//! the settings name is trusted, if they name anything, and else what OpenSSL keeps
//! in its default places. There only an authority's certificate vouches for others.
//! A server's certificate that is byte for byte one that was named is taken although
//! it is no authority's, or one that is not named issued it; its host name, which is
//! looked for in `subjectAltName` alone, its dates and its purpose are still checked.
//! Windows also takes a host that only the common name has; macOS does not.
//!
//! # Proxies
//!
//! The proxy of a call is the one its [`Choice`] has from Git's configuration, else
//! the one the environment names, else the machine proxy of Windows; `no_proxy`
//! counts for all three. `https://` goes through `CONNECT`, `http://` sends the whole
//! address to the proxy, and the proxy itself may be `http://` or `https://`, checked
//! like any server. A setting that cannot be used fails the call: nothing goes direct
//! for it. SOCKS is refused. A proxy is signed in to with Basic, with the user and
//! password that are written in its setting and no others: **no credential helper is
//! asked for a proxy**, and `http.proxySSLCAInfo` is not read.
//!
//! # Connections
//!
//! They come from a [`Pool`]. An exchange whose answer was read to its end gives its
//! connection back at once, unless its request was longer than 64 KiB. A connection
//! that the server has closed meanwhile is replaced before anything is sent on it.
//!
//! # Threads
//!
//! The caller's thread drives its own connection: nothing runs between two calls, and
//! dropping a connection closes its socket. One thread waits for the sockets of all.
//! Only connecting has a thread of its own, because the look-up of a name and the
//! system's check of a certificate may block and cannot be stopped. A caller whose
//! context ends does not wait for it.

mod dial;
mod exchange;
mod link;
mod proxy;
mod reach;
mod surroundings;
mod tls;
mod tunnel;

use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use gwz_connect::{
    CallContext, Choice, Connector, Exchange, Failure, FailureKind, Report, Service, Shape,
};
use gwz_git_url::{Address, Kind};
use gwz_pool::{Key, Pool, Rules, SystemClock};

pub use surroundings::Proxies;

use dial::Dial;
use exchange::Target;

/// What a program tells [`Http`] about its surroundings. The crate reads the
/// environment only in [`from_environment`](Self::from_environment).
///
/// `git2` sets `SSL_CERT_FILE` and `SSL_CERT_DIR` by itself when it starts, so a
/// program that links it has to read them before it does.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The version of the program, which it tells the server.
    pub version: String,
    /// The file of certificates that `GIT_SSL_CAINFO` names. It wins over
    /// [`ssl_cert_file`](Self::ssl_cert_file).
    pub git_ssl_cainfo: Option<PathBuf>,
    /// The file of certificates that `SSL_CERT_FILE` names.
    pub ssl_cert_file: Option<PathBuf>,
    /// The folders of certificates that `SSL_CERT_DIR` names, separated by `:`. Only
    /// used where the system does not check certificates itself, and there as OpenSSL
    /// does: only files with hashed names.
    pub ssl_cert_dir: Option<OsString>,
    /// The proxies that the environment and the system name.
    pub proxies: Proxies,
    /// How long to wait for others.
    pub limits: Limits,
}

/// How long to wait for a server and the caller. A context that ends before ends the
/// wait. The time spent waiting for a place under the limit of connections does not
/// count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How long a server may be silent when it owes something: 9 s. It runs only inside
    /// a call and begins again when bytes move. `None` is no limit.
    pub silence: Option<Duration>,
    /// How long connecting and agreeing on the encryption may take together: 60 s. It
    /// holds also when `silence` is `None`.
    pub connect: Duration,
    /// How long the server may take to end a push, whose hooks may still run: 10
    /// minutes.
    pub work: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            silence: Some(Duration::from_secs(9)),
            connect: Duration::from_secs(60),
            work: Duration::from_secs(600),
        }
    }
}

/// Reaches remotes over HTTPS and HTTP.
///
/// A clone shares the connections. The last one to go closes them.
#[derive(Clone, Debug)]
pub struct Http {
    settings: Settings,
    pool: Arc<Pool<Dial>>,
}

impl Http {
    /// A connector that has no connections yet.
    pub fn new(settings: Settings) -> Self {
        let pool = Pool::new(Dial::new(&settings), SystemClock, Rules::default());
        Self {
            settings,
            pool: Arc::new(pool),
        }
    }

    fn target(&self, address: &Address, choice: &Choice) -> Result<Target, Failure> {
        let no_host = || Failure::new(FailureKind::Unreachable, "the address names no host");
        let host = address.host().ok_or_else(no_host)?;
        let (scheme, usual) = match address.kind() {
            Kind::Https => ("https", 443),
            _ => ("http", 80),
        };
        let port = address.port().unwrap_or(usual);
        let mut authority = match host.contains(':') {
            true => format!("[{host}]"),
            false => host.to_owned(),
        };
        if port != usual {
            authority = format!("{authority}:{port}");
        }
        let secure = scheme == "https";
        let via = proxy::choose(&self.settings.proxies, choice.proxy.as_ref(), secure, host)?;
        Ok(Target {
            key: Key {
                scheme,
                user: None,
                host: host.to_owned(),
                port,
                // No connection is shared between two ways to a host.
                identity: via
                    .as_ref()
                    .map(|hop| hop.identity.clone())
                    .unwrap_or_default(),
            },
            via,
            authority,
            // A fragment is for whoever shows a page, and is not sent.
            base: address
                .path()
                .split('#')
                .next()
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_owned(),
            limit: choice.per_host.unwrap_or(NonZeroUsize::MAX),
        })
    }
}

impl Connector for Http {
    fn shape(&self, address: &Address) -> Option<Shape> {
        matches!(address.kind(), Kind::Https | Kind::Http).then_some(Shape::Requests)
    }

    fn open(
        &self,
        context: &CallContext,
        address: &Address,
        service: Service,
        choice: &Choice,
    ) -> Result<Box<dyn Exchange>, Failure> {
        let mut report = Report::default();
        let opened = context.check().and_then(|()| {
            let target = self.target(address, choice)?;
            exchange::open(self, context, target, service, &mut report)
        });
        match opened {
            Ok(exchange) => Ok(Box::new(exchange)),
            Err(failure) => Err(failure.with_report(report)),
        }
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
