//! Git over HTTPS and HTTP, as a [`Connector`] of the shape [`Shape::Requests`].
//!
//! [`Http`] connects, checks the server's certificate, signs in with a user name and
//! password or the user's Windows session, and speaks Git's smart HTTP.
//!
//! # Sign-in
//!
//! Nothing is offered before the server asks. The user and password of the address come
//! first, for Basic, or its user alone with an empty password, which is how some servers
//! take a token, if the [`SignInRules`] say so ([`Http::ruled_by`]).
//! Without them, on Windows, the session of the user (below). Else, or if
//! what the address holds is refused, the user's credential helpers are asked, once for
//! an address and for reading or writing. What a
//! server has taken is sent at once with the later requests for the same repository. A password
//! goes to the scheme, host and port of the address, or where a redirect leads to the
//! same host over `https`, and nowhere else; a redirect to elsewhere is followed and
//! signed in to nowhere. To an `http://` server it goes as Git sends it, unencrypted;
//! [`Http::warning`] says so.
//!
//! # The Windows session
//!
//! On Windows, **any server that asks for Negotiate or NTLM is offered the session of the
//! user**, as gwz did before. With NTLM it learns the user's name, and gets an answer made
//! with the password, from which it can try to guess a weak one. The session is not
//! offered if the address has a password, or if it has a user name and the server takes
//! Basic too; nor through a proxy that passes `http://` requests on, which may share a
//! connection between people. A server that refuses the session ends the call, unless the
//! [`SignInRules`] have a helper asked then. The failure names the rule, and that a user
//! name in the address has the helper asked. This spares a password where the session
//! should have done; it is no protection from **somebody in between with a trusted
//! certificate, who can ask for a password only and is then given one**, as with `git`.
//!
//! The sign-in is to `HTTP/` and the host, without a port. Over `https` it is tied to the
//! server's certificate (`tls-server-end-point` of RFC 5929), so a server that checks this
//! takes it from nobody in between; a certificate whose signature names no hash, as
//! Ed25519, ties nothing. NTLM is what has been tested; Kerberos, a domain and a server of
//! Microsoft's have not been.
//!
//! It signs a connection in, not a request. Such a connection serves only calls that sign
//! in so, for any repository of the server. A connection is signed in with the list, or
//! before a transfer with a request of nothing, never with a push. If the server was
//! content with one token, it gets a new one with each request.
//!
//! # Redirects
//!
//! Only those of a list are followed, at most five, never from `https` to `http`, and
//! only if the caller's [`Choice`] allows it. The transfers that follow go where the
//! list was led.
//!
//! # Requests
//!
//! One of up to 1 MiB is held and sent with its length. A longer one is sent in chunks
//! while the caller writes it, after a request of nothing has shown that the server
//! takes it: nothing of it is ever sent twice. A server that refuses such a request
//! early is told as refusing, but on Windows not always if it closes at once with the
//! rest unread: Windows then throws its answer away, and the connection was lost.
//!
//! # Encryption
//!
//! TLS 1.3, and TLS 1.2 with modern ciphers, with post-quantum key exchange first.
//! On macOS and Windows the system checks the certificate, and a file that the
//! [`Settings`] name is trusted beside what the system trusts. Elsewhere it is trusted
//! beside what OpenSSL keeps in its default places, a file and a folder: the file of
//! `SSL_CERT_FILE` stands for that file, and the folders of `SSL_CERT_DIR` for both. If
//! nothing stands for them and they are empty, the system's bundle of certificates is
//! read. There only an authority's certificate vouches for others.
//! A server's certificate that is byte for byte one that was named is taken although
//! it is no authority's, or one that is not named issued it; its host name, which is
//! looked for in `subjectAltName` alone, its dates and its purpose are still checked.
//! Windows also takes a host that only the common name has; macOS does not. Windows takes
//! a self-signed certificate that was named as an authority too, unless it says that it
//! is none: whoever has its key can then vouch for other servers.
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
//! Another gets the crypto library ready, at most some 60 ms, and the last connector
//! waits for it: a program must not end while a thread uses that library.
//! Only connecting, asking a credential helper and a step of a sign-in with the Windows
//! session have a thread of their own, because they may block and cannot be stopped: a
//! look-up of a name, the system's check of a certificate, a domain controller. A caller
//! whose context ends does not wait for it, and there is no limit on such threads.

mod auth;
mod body;
mod der;
mod dial;
mod exchange;
mod link;
mod reach;
mod redirect;
mod session;
mod surroundings;
mod tls;
mod tunnel;
mod upload;

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use gwz_connect::{
    CallContext, Choice, Connector, Exchange, Failure, FailureKind, Report, Service, Shape,
    SignInRules,
};
use gwz_credentials::Answers;
use gwz_git_url::{Address, Kind};
use gwz_pool::{Pool, Rules, SystemClock};

pub use gwz_proxy::Proxies;

use auth::{Scope, SignIns};
use dial::Dial;
use exchange::Target;
use session::Begin;
use tls::Trust;

/// What a program tells [`Http`] about its surroundings. The crate reads the
/// environment only in [`from_environment`](Self::from_environment).
///
/// `git2` sets `SSL_CERT_FILE` and `SSL_CERT_DIR` by itself when it starts, so a
/// program that links it has to read them before it does.
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// The version of the program, which it tells the server.
    pub version: String,
    /// The file of certificates that `GIT_SSL_CAINFO` names. It is trusted beside all others.
    pub git_ssl_cainfo: Option<PathBuf>,
    /// The file of certificates that `SSL_CERT_FILE` names. Where the system does not check
    /// certificates itself, it stands for the system's own file.
    pub ssl_cert_file: Option<PathBuf>,
    /// The folders of certificates that `SSL_CERT_DIR` names, separated by `:`. Only
    /// used where the system does not check certificates itself, and there as OpenSSL
    /// does: only files with hashed names.
    pub ssl_cert_dir: Option<OsString>,
    /// The proxies that the environment and the system name.
    pub proxies: Proxies,
    /// How long to wait for others.
    pub limits: Limits,
    /// The `git` that asks the credential helpers.
    pub git: Git,
}

/// The `git` program, which [`Http`] runs only to ask the user's credential helpers.
/// `Debug` shows the names of the variables and not their values.
#[derive(Clone, PartialEq)]
pub struct Git {
    /// Its name, looked for in `PATH`, or its path.
    pub program: OsString,
    /// Variables for it, on top of the program's own.
    pub environment: Vec<(OsString, OsString)>,
}

impl Default for Git {
    fn default() -> Self {
        Self {
            program: "git".into(),
            environment: Vec::new(),
        }
    }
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
    /// How long a sign-in may take, from the server's first refusal until a request is
    /// taken, a credential helper and its window included: 5 minutes. A further round
    /// does not start it again.
    pub sign_in: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            silence: Some(Duration::from_secs(9)),
            connect: Duration::from_secs(60),
            work: Duration::from_secs(600),
            sign_in: Duration::from_secs(300),
        }
    }
}

/// Reaches remotes over HTTPS and HTTP.
///
/// A clone shares the connections, what the server took of a sign-in and where its
/// redirects led. [`for_operation`](Self::for_operation) shares the connections alone. The
/// last one to go closes the connections and wipes the sign-ins.
#[derive(Clone)]
pub struct Http {
    settings: Settings,
    pool: Arc<Pool<Dial>>,
    trust: Arc<Trust>,
    memory: Arc<Memory>,
    warn: Option<Warn>,
    rules: Option<Rule>,
    /// How many operations there were.
    operations: Arc<AtomicU64>,
}

type Warn = Arc<dyn Fn(&str) + Send + Sync>;
type Rule = Arc<dyn Fn() -> Result<SignInRules, Failure> + Send + Sync>;

/// What one command learns as it goes.
struct Memory {
    /// The number of its operation.
    operation: u64,
    signins: SignIns,
    moved: Mutex<HashMap<Scope, (Target, bool)>>,
    /// How to sign in with the user's Windows session, where there is one.
    sessions: Option<Begin>,
    /// What a warning was given for: an `http://` server, or a refused session at one.
    warned: Mutex<HashSet<String>>,
    /// The user's rules, once they were read.
    rules: OnceLock<SignInRules>,
}

impl Memory {
    fn new(settings: &Settings, sessions: Option<Begin>, operation: u64) -> Arc<Self> {
        let answers = Answers::new(settings.limits.sign_in);
        Arc::new(Self {
            operation,
            signins: SignIns::new(settings.git.clone(), answers),
            moved: Mutex::default(),
            sessions,
            warned: Mutex::default(),
            rules: OnceLock::new(),
        })
    }
}

impl std::fmt::Debug for Http {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let settings = &self.settings;
        f.debug_struct("Http")
            .field("settings", settings)
            .finish_non_exhaustive()
    }
}

impl Http {
    /// A connector that has no connections yet.
    pub fn new(settings: Settings) -> Self {
        Self::with(settings, session::system())
    }

    fn with(settings: Settings, sessions: Option<Begin>) -> Self {
        let trust = Arc::new(Trust::new(&settings));
        let dial = Dial::new(&settings, Arc::clone(&trust));
        let pool = Pool::new(dial, SystemClock, Rules::default());
        let memory = Memory::new(&settings, sessions, 0);
        Self {
            settings,
            pool: Arc::new(pool),
            trust,
            memory,
            warn: None,
            rules: None,
            operations: Arc::default(),
        }
    }

    /// A connector for another operation of the same program. It shares the connections, but
    /// for those that the Windows session has signed in, and nothing else: it asks the
    /// helpers again, reads the rules again, and warns again.
    pub fn for_operation(&self) -> Self {
        let operation = self.operations.fetch_add(1, Ordering::Relaxed) + 1;
        Self {
            memory: Memory::new(&self.settings, self.memory.sessions, operation),
            ..self.clone()
        }
    }

    /// Begins on other threads what the first connection over HTTPS would wait for, 20 to
    /// 60 ms. For a program that knows it is about to reach a remote: only speed depends
    /// on it, and the first connection does it otherwise.
    pub fn get_ready(&self) {
        self.trust.get_ready();
    }

    /// Has `read` asked for the user's rules when a remote is opened, until it gives them;
    /// a failure of it is that of the open. Without this they are the usual ones.
    pub fn ruled_by(
        mut self,
        read: impl Fn() -> Result<SignInRules, Failure> + Send + Sync + 'static,
    ) -> Self {
        self.rules = Some(Arc::new(read));
        self
    }

    fn rules(&self) -> Result<SignInRules, Failure> {
        match (self.memory.rules.get(), &self.rules) {
            (Some(rules), _) => Ok(*rules),
            (None, Some(read)) => {
                let rules = read()?;
                Ok(*self.memory.rules.get_or_init(|| rules))
            }
            (None, None) => Ok(SignInRules::default()),
        }
    }

    /// Has `warn` called, by the thread that opens, with a text for people, once for a
    /// server: when an address is `http://`, before anything is sent to it; and when the
    /// server refuses the user's Windows session and no helper is asked for a password.
    pub fn warning(mut self, warn: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.warn = Some(Arc::new(warn));
        self
    }

    fn warn(&self, address: &Address) {
        let Some(warn) = self.warn.as_ref().filter(|_| *address.kind() == Kind::Http) else {
            return;
        };
        let host = address.host().unwrap_or_default();
        let port = address.port().map(|port| format!(":{port}"));
        let server = match host.contains(':') {
            true => format!("[{host}]"),
            false => host.to_owned(),
        } + &port.unwrap_or_default();
        let mut warned = self.memory.warned.lock().unwrap_or_else(|e| e.into_inner());
        let new = warned.insert(server.clone());
        drop(warned);
        if new {
            warn(&format!(
                "http://{server} is not encrypted: whoever is on the way can read and change \
                 what is sent, passwords included; use https:// if the server has it"
            ));
        }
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
        let opened = context
            .check()
            .and_then(|()| one_host(address))
            .map(|()| self.warn(address))
            .and_then(|()| exchange::open(self, context, address, service, choice, &mut report));
        match opened {
            Ok(exchange) => Ok(Box::new(exchange)),
            Err(failure) => Err(failure.with_report(report)),
        }
    }
}

/// Refuses an address in which another program, such as a credential helper, could read
/// another host: `http://a.example#@b.example/r`, or a number that is not written in
/// the one way that all read alike, as `010.0.0.1`. The last part tells a number.
fn one_host(address: &Address) -> Result<(), Failure> {
    let host = address.host().unwrap_or_default();
    let last = host.trim_end_matches('.').rsplit('.').next();
    let last = last.unwrap_or_default();
    let hex = last.strip_prefix("0x");
    let digit = |byte: u8| byte.is_ascii_digit() || hex.is_some() && byte.is_ascii_hexdigit();
    let number = hex.unwrap_or(last).bytes().all(digit);
    let odd = number && !host.contains(':') && host.parse::<Ipv4Addr>().is_err();
    if odd || address.path().starts_with(['?', '#']) {
        let text = "the host of the address can be read in more than one way, so nothing was \
                    sent; write a number as in 192.0.2.1, and ? and # in a user name or \
                    password as %3F and %23";
        return Err(Failure::new(FailureKind::BadSetting, text));
    }
    Ok(())
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        // The servers of the tests outside, which name the crate as they see it.
        extern crate self as gwz_http;
        #[allow(dead_code)]
        #[path = "../tests/http/far.rs"]
        mod far;
        #[allow(dead_code)]
        #[path = "../tests/http/guard.rs"]
        mod guard;
        #[allow(dead_code)]
        #[path = "../tests/http/proxy_far.rs"]
        mod proxy_far;
        mod tests;
    }
}
