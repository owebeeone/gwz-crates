//! Git over SSH, as a [`Connector`] of the shape [`Shape::Conversation`].
//!
//! [`Ssh`] connects, compares the server's host key with `known_hosts` before it
//! sends anything about the user, signs in and runs Git's service on the server.
//!
//! It signs in with the key file of the remote if there is one, and then with that key
//! alone. Else it offers the keys of the SSH agent, one after the other. A password in the
//! address comes before both. Git's credential helpers are asked for one if the server
//! takes passwords and no keys. The settings of `ssh` are not read.
//!
//! # Connections
//!
//! They come from a [`Pool`]. An exchange that is finished gives its connection back,
//! once the server has closed the service, and a later one starts its own service on
//! it. If the connection turns out to be dead then, or its server allows only one
//! service on each, another takes its place, before anything of the exchange was sent.
//! A later operation has to prove itself first: see [`Ssh::for_operation`].
//!
//! # Threads
//!
//! The SSH library is asynchronous. Each connection has a runtime and a thread of
//! its own, which reads, writes and does the cryptography, so that connections do
//! not wait for each other. One more thread waits for the sockets of all. The
//! caller's thread waits for that of its connection, for a cancel and for its
//! deadline, whichever is first. The end of the connection or of the call that opens
//! it ends the thread and closes the socket, and nobody waits for that. One thing
//! cannot be cut short: a look-up of the host's name that hangs keeps a thread until
//! the system gives it up.
//!
//! # Open files
//!
//! One for each connection, two more while it signs in, and three for all. The usual
//! limit on macOS is 256 for a program, and Git needs some for the packs.

mod command;
mod conversation;
mod dial;
mod engine;
mod known_hosts;
mod reach;
mod session;
mod surroundings;

use std::fmt;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Choice, Connector, Exchange, Failure, FailureKind, Report, Service, Shape,
};
pub use gwz_credentials::AgentPlace;
use gwz_credentials::{Identity, KeyFile};
use gwz_git_url::{Address, Kind};
use gwz_pool::{Key, Pool, Rules, SystemClock};

use conversation::Conversation;
use dial::Dial;
use session::Proof;

/// The user name for an address that has none, as for every release so far.
const USER: &str = "git";
const PORT: u16 = 22;

/// What a program tells [`Ssh`] about its surroundings. The crate reads no file but
/// these, and the environment only in [`from_environment`](Self::from_environment).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The user's home folder, the same that `~/` stands for elsewhere in the program.
    /// Its `.ssh/known_hosts` lists the servers to trust; if there is none, no server
    /// is trusted.
    pub home: PathBuf,
    /// Where the SSH agent answers.
    pub agent: AgentPlace,
    /// The `git` program, whose credential helpers are asked for the password when a
    /// server takes only passwords and no key file was chosen. `None` asks nobody.
    pub git: Option<PathBuf>,
    /// How long to wait for others.
    pub limits: Limits,
}

/// How long to wait, each time, for a server, an agent and the caller. A context that ends
/// before ends the wait. The time spent waiting for a place under the limit of connections
/// does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How long a server may be silent when it owes something: 9 s. It has that time to
    /// accept a connection, at whichever of its addresses, again to agree on the
    /// encryption, and then for each word of an answer and each part of a request that it
    /// takes. In the sign-in it has twice that for each answer. `None` is no limit, for
    /// servers only.
    pub silence: Option<Duration>,
    /// How long an SSH agent may take for its keys or for a signature, which may wait for a
    /// person: 2 minutes, after which most servers give up too.
    pub agent: Duration,
    /// How long Git's credential helpers may take for one answer: 5 minutes, as for HTTPS,
    /// which is enough to sign in in a window that they open. It holds also when `silence`
    /// is `None`.
    pub helper: Duration,
    /// How long nobody may hear anything while somebody is at work: 10 minutes. That is
    /// the caller between two calls, such as Git when it makes a pack, and the server at the
    /// end of a push, whose hooks may still run.
    pub work: Duration,
    /// After this time without a word from a server it is asked for a sign of life: 60 s.
    /// After four times that without one the connection is lost. So a router between
    /// does not forget one on which a hook runs or a pack is made for long. 1.0.22 has
    /// the system do the same.
    pub life: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            silence: Some(Duration::from_secs(9)),
            agent: Duration::from_secs(120),
            helper: Duration::from_secs(300),
            work: Duration::from_secs(600),
            life: Duration::from_secs(60),
        }
    }
}

/// Reaches remotes over SSH.
///
/// A clone shares the connections, and so does what [`for_operation`](Self::for_operation)
/// gives: what happens to one leaves the connections of the others alone. The last one
/// to go closes them.
#[derive(Clone)]
pub struct Ssh {
    settings: Settings,
    pool: Arc<Pool<Dial>>,
    /// Hides passwords in the names of connections. Made for the first password: the
    /// first random number takes 20 ms, and every command makes a connector.
    salt: Arc<OnceLock<[u8; 32]>>,
    /// The number of the operation that this is for, and how many there were.
    operation: u64,
    operations: Arc<AtomicU64>,
    proved: Arc<Mutex<Proved>>,
}

/// Whether a key has signed again for an operation: its name in the pool, the key, and
/// whether it has.
type Proved = Vec<(String, Identity, bool)>;

/// Without the salt: with it, a weak password could be guessed from a [`Key`].
impl fmt::Debug for Ssh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh")
            .field("settings", &self.settings)
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

fn salt() -> [u8; 32] {
    let mut salt = [0; 32];
    aws_lc_rs::rand::fill(&mut salt).expect("the system has random numbers");
    salt
}

impl Ssh {
    /// A connector that has no connections yet.
    pub fn new(settings: Settings) -> Self {
        let pool = Pool::new(Dial::new(settings.clone()), SystemClock, Rules::default());
        Self {
            settings,
            pool: Arc::new(pool),
            salt: Arc::default(),
            operation: 0,
            operations: Arc::default(),
            proved: Arc::default(),
        }
    }

    /// A connector for another operation of the same program. Before that one uses a
    /// connection that it has not opened, `known_hosts` must still list the server, and the
    /// key that signed in must sign a random text, once for all connections that it has signed
    /// in, in the agent or from its file. If not, it gets a new connection, whose sign-in says
    /// what is wrong. So it does if no key signed in, or more than one, or if another key
    /// would be offered first now.
    pub fn for_operation(&self) -> Self {
        Self {
            operation: self.operations.fetch_add(1, Ordering::Relaxed) + 1,
            proved: Arc::default(),
            ..self.clone()
        }
    }

    fn converse(
        &self,
        context: &CallContext,
        address: &Address,
        service: Service,
        choice: &Choice,
        report: &mut Report,
    ) -> Result<Conversation, Failure> {
        context.check()?;
        if let Kind::Invalid(problem) = address.kind() {
            return Err(Failure::new(FailureKind::Protocol, problem.to_string()));
        }
        let no_host = || Failure::new(FailureKind::Unreachable, "the address names no host");
        let host = address.host().ok_or_else(no_host)?;
        // Asked again once the server has said what it runs on.
        command::line(service, address.path(), false)?;
        let mut key = Key {
            scheme: "ssh",
            user: Some(address.user().unwrap_or(USER).to_owned()),
            host: host.to_owned(),
            port: address.port().unwrap_or(PORT),
            identity: String::new(),
        };
        let limit = choice.per_host.unwrap_or(NonZeroUsize::MAX);
        loop {
            let proof = self.proof(address, choice)?;
            key.identity = proof.name(|| self.salt.get_or_init(salt));
            let borrowed = self.pool.borrow(&key, &proof, limit, context);
            let mut session = borrowed.inspect_err(|failure| {
                add(report, failure.report());
            })?;
            add(report, Some(session.report()));
            let reused = session.report().reused;
            if !reused {
                add(report, Some(&session.spent));
            }
            (report.reused, report.identity) = (reused, session.spent.identity);
            if reused && session.operation != self.operation {
                let good = timed(&mut report.signing_in, || {
                    session.holds_good(context, &key, &proof, &self.settings, &self.proved)
                });
                if !good? {
                    continue;
                }
            }
            session.operation = self.operation;
            let opened = timed(&mut report.transferring, || session.channel(context));
            let mut channel = match opened {
                Ok(channel) => channel,
                Err(failure) if reused && context.check().is_ok() => {
                    if failure.kind() == FailureKind::TimedOut {
                        session.died();
                    }
                    continue;
                }
                Err(failure) => return Err(failure),
            };
            timed(&mut report.transferring, || {
                session.start(context, &mut channel, service, address.path())
            })?;
            let report = std::mem::take(report);
            return Ok(Conversation::new(session, channel, service, report));
        }
    }

    /// What to sign in with now. The key file is read each time, for it may have been
    /// replaced.
    fn proof(&self, address: &Address, choice: &Choice) -> Result<Proof, Failure> {
        let read = |path: &PathBuf| KeyFile::read(path, &self.settings.home);
        let chosen = choice.identity.as_ref().map(read).transpose();
        Ok(Proof {
            password: address.password().map(str::to_owned),
            chosen: chosen.map_err(|error| {
                Failure::new(FailureKind::SignInRefused, error.to_string()).with_source(error)
            })?,
        })
    }
}

/// Adds the connections and times of `more` to `report`.
fn add(report: &mut Report, more: Option<&Report>) {
    if let Some(more) = more {
        report.attempts += more.attempts;
        report.waiting += more.waiting;
        report.connecting += more.connecting;
        report.signing_in += more.signing_in;
        report.identity = more.identity;
    }
}

impl Connector for Ssh {
    fn shape(&self, address: &Address) -> Option<Shape> {
        // Also one that cannot be used, so that nobody else tries: `open` says why.
        address.over_ssh().then_some(Shape::Conversation)
    }

    fn open(
        &self,
        context: &CallContext,
        address: &Address,
        service: Service,
        choice: &Choice,
    ) -> Result<Box<dyn Exchange>, Failure> {
        let mut report = Report::default();
        let conversation = self.converse(context, address, service, choice, &mut report);
        Ok(Box::new(
            conversation.map_err(|failure| failure.with_report(report))?,
        ))
    }
}

/// Adds the time that `work` takes to `spent`, however it ends.
fn timed<T>(spent: &mut Duration, work: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let result = work();
    *spent += started.elapsed();
    result
}
