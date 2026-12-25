//! Git over SSH, as a [`Connector`] of the shape [`Shape::Conversation`].
//!
//! [`Ssh`] connects, compares the server's host key with `known_hosts` before it
//! sends anything about the user, signs in and runs Git's service on the server.
//! So far it signs in with the first key of an SSH agent and opens a connection
//! for each exchange. What it does not do yet it refuses, saying so.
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
mod engine;
mod known_hosts;
mod places;
mod session;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Choice, Connector, Exchange, Failure, FailureKind, IdentityKind, Report, Service,
    Shape,
};
use gwz_git_url::{Address, Kind};

use conversation::Conversation;
use engine::Engine;
use known_hosts::KnownHosts;
use places::Places;

/// The user name for an address that has none, as for every release so far.
const USER: &str = "git";
const PORT: u16 = 22;

/// What a program tells [`Ssh`] about its surroundings. The crate reads neither
/// the environment nor any file but these.
#[derive(Clone, Debug)]
pub struct Settings {
    /// OpenSSH's file of host keys. One that does not exist lists none.
    pub known_hosts: PathBuf,
    /// Where the SSH agent answers: a socket, or on Windows a named pipe.
    pub agent: Option<PathBuf>,
}

/// Reaches remotes over SSH.
#[derive(Debug)]
pub struct Ssh {
    settings: Settings,
    places: Arc<Places>,
}

impl Ssh {
    /// A connector that has no connections yet.
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            places: Arc::default(),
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
        let Some(agent) = &self.settings.agent else {
            return refused("no SSH agent is set; start one and set SSH_AUTH_SOCK");
        };
        let no_host = || Failure::new(FailureKind::Unreachable, "the address names no host");
        let host = address.host().ok_or_else(no_host)?;
        // Asked again once the server has said what it runs on.
        command::line(service, address.path(), false)?;
        let port = address.port().unwrap_or(PORT);
        let user = address.user().unwrap_or(USER);

        let place = timed(&mut report.waiting, || {
            let place = self.places.take(host, user, choice.per_host);
            engine::within(context, place)
        })?;
        report.attempts = 1;
        let mut session = timed(&mut report.connecting, || {
            let known = KnownHosts::read(&self.settings.known_hosts, host, port)?;
            let engine = Engine::start(place)?;
            session::connect(engine, context, host, port, known)
        })?;
        timed(&mut report.signing_in, || {
            session.sign_in(context, user, agent)
        })?;
        report.identity = Some(IdentityKind::Agent);
        let channel = timed(&mut report.transferring, || {
            session.start(context, service, address.path())
        })?;
        Ok(Conversation::new(
            session,
            channel,
            service,
            std::mem::take(report),
        ))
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
