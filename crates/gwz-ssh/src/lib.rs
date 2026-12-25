//! Git over SSH, as a [`Connector`] of the shape [`Shape::Conversation`].
//!
//! [`Ssh`] connects, compares the server's host key with `known_hosts` before it
//! sends anything about the user, signs in and runs Git's service on the server.
//! So far it signs in with the first key of an SSH agent. What it does not do yet it
//! refuses, saying so.
//!
//! # Connections
//!
//! They come from a [`Pool`]. An exchange that is finished gives its connection back,
//! once the server has closed the service, and a later one starts its own service on
//! it. If the connection turns out to be dead then, or its server allows only one
//! service on each, another takes its place, before anything of the exchange was sent.
//!
//! # Threads
//!
//! The SSH library is asynchronous. Each connection has a runtime and a thread of
//! its own, which reads, writes and does the cryptography, so that connections do
//! not wait for each other. The caller's thread waits for that one, for a cancel
//! and for its deadline, whichever is first. The end of the connection or of the
//! call that opens it ends the thread and closes the socket, and nobody waits for
//! that. One thing cannot be cut short: a look-up of the host's name that hangs
//! keeps a thread until the system gives it up.

mod command;
mod conversation;
mod dial;
mod engine;
mod known_hosts;
mod reach;
mod session;

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Choice, Connector, Exchange, Failure, FailureKind, Report, Service, Shape,
};
use gwz_git_url::{Address, Kind};
use gwz_pool::{Key, Pool, Rules, SystemClock};

use conversation::Conversation;
use dial::Dial;

/// The user name for an address that has none, as for every release so far.
const USER: &str = "git";
const PORT: u16 = 22;

/// What a program tells [`Ssh`] about its surroundings. The crate reads neither
/// the environment nor any file but these.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The user's home folder, the same that `~/` stands for elsewhere in the program.
    /// Its `.ssh/known_hosts` lists the servers to trust; if there is none, no server
    /// is trusted.
    pub home: PathBuf,
    /// Where the SSH agent answers: a socket, or on Windows a named pipe.
    pub agent: Option<PathBuf>,
    /// How long a host has to accept a connection, at whichever of its addresses, and
    /// then again to agree on the encryption. `None`: as long as the call may take. The
    /// time spent waiting for a place under the limit of connections does not count.
    pub connect_limit: Option<Duration>,
}

/// Reaches remotes over SSH.
///
/// A clone shares the connections, for operations that overlap: each has its clone,
/// and what happens to one leaves the connections of the others alone. The last one
/// to go closes them.
#[derive(Clone, Debug)]
pub struct Ssh {
    settings: Settings,
    pool: Arc<Pool<Dial>>,
}

impl Ssh {
    /// A connector that has no connections yet.
    pub fn new(settings: Settings) -> Self {
        let pool = Pool::new(Dial(settings.clone()), SystemClock, Rules::default());
        Self {
            settings,
            pool: Arc::new(pool),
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
        let refused = |text| Err(Failure::new(FailureKind::SignInRefused, text));
        if address.has_password() {
            return refused("GWZ cannot use the password in an SSH address yet");
        }
        if choice.identity.is_some() {
            return refused("GWZ cannot sign in with a chosen key file over this connection yet");
        }
        self.settings.agent()?;
        let no_host = || Failure::new(FailureKind::Unreachable, "the address names no host");
        let host = address.host().ok_or_else(no_host)?;
        // Asked again once the server has said what it runs on.
        command::line(service, address.path(), false)?;
        let key = Key {
            scheme: "ssh",
            user: Some(address.user().unwrap_or(USER).to_owned()),
            host: host.to_owned(),
            port: address.port().unwrap_or(PORT),
            identity: "agent".to_owned(),
        };
        let limit = choice.per_host.unwrap_or(NonZeroUsize::MAX);
        loop {
            let borrowed = self.pool.borrow(&key, limit, context);
            let mut session = borrowed.inspect_err(|failure| {
                add(report, failure.report());
            })?;
            add(report, Some(session.report()));
            let reused = session.report().reused;
            if !reused {
                add(report, Some(&session.spent));
            }
            (report.reused, report.identity) = (reused, session.spent.identity);
            let opened = timed(&mut report.transferring, || {
                let limit = self.settings.connect_limit.filter(|_| reused);
                session.channel(context, limit)
            });
            if opened.is_err() && reused && context.check().is_ok() {
                continue;
            }
            let mut channel = opened?;
            timed(&mut report.transferring, || {
                session.start(context, &mut channel, service, address.path())
            })?;
            let report = std::mem::take(report);
            return Ok(Conversation::new(session, channel, service, report));
        }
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
        matches!(address.kind(), Kind::Ssh | Kind::Scp).then_some(Shape::Conversation)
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
