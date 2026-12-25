//! Keeps and lends connections to remotes.
//!
//! A [`Pool`] decides which connection a borrower gets: an idle one, one that
//! is about to be free, or a new one, and when to retire it. It knows no
//! protocol. What a connection is, how to open one and how to close one is the
//! [`Opener`]'s. The time comes from a [`Clock`], so that tests need not wait.
//!
//! The pool has no thread and no runtime. A new connection is opened on the
//! thread of whoever borrows it, and no lock is held meanwhile, so neither an
//! open nor a close ever waits for another one.
//!
//! # What a borrower can rely on
//!
//! - A connection serves one borrower at a time, and only borrowers whose
//!   [`Key`] equals the one it was opened with.
//! - A host has at most `limit` connections for one user, across ports. That
//!   counts those being opened, idle ones, and those that are not closed yet.
//!   A borrower beyond the limit waits; that is never an error.
//! - Borrowers are served in the order they came, except that a connection goes
//!   to the first one that can use it. So that no key keeps the others out, a
//!   borrower is passed over in this way at most `limit` times. Then the next
//!   place is its own.
//! - A connection belongs to the pool, not to the operation that opened it.
//!   What a borrower does, or that it is cancelled, ends at most the connection
//!   it holds.

mod book;
mod clock;
mod lease;
mod pool;

use std::time::Duration;

use gwz_connect::{CallContext, Failure};

pub use clock::{Clock, SystemClock};
pub use lease::{Lease, Place};
pub use pool::Pool;

/// What a connection was opened for. Only a borrower with an equal key gets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    /// The protocol, such as `ssh`.
    pub scheme: &'static str,
    /// The user name that the server sees, where the address has one.
    pub user: Option<String>,
    /// The host, in lower case.
    pub host: String,
    /// The port, also when the address does not write it.
    pub port: u16,
    /// Whatever else the connection is bound to: which identity signs in and,
    /// over HTTPS, what its credential is good for. The pool only compares it.
    /// For a key file it is made from the file's present content, read before
    /// each call. It is never a secret itself.
    pub identity: String,
}

/// Opens and closes connections for a [`Pool`].
pub trait Opener: Send + Sync + 'static {
    /// A connection that is ready for an exchange.
    type Connection: Send + 'static;

    /// What a borrower signs in with, if a connection has to be opened for it. The
    /// pool only hands it on, and keeps it no longer than the borrower waits.
    type Proof: ?Sized;

    /// Connects and signs in. It runs on the borrower's thread and may take as
    /// long as `context` lets it. A limit on connecting starts in here, so it
    /// does not run while the borrower waits for a place.
    ///
    /// When it fails, nothing of the connection is left. The failure may carry a
    /// report of the time it took. What the pool does then depends on its kind:
    ///
    /// - `Unreachable` and `Busy`: it tries again. See [`Rules::retest`].
    /// - `TimedOut`: this borrower fails, and the host counts as down, which did not
    ///   answer when it was connected to, or accepted and then said nothing. Not if the
    ///   report has time spent signing in. Then the host did answer, and it is an agent,
    ///   a person or the sign-in that took too long.
    /// - Any other: this borrower fails.
    fn open(
        &self,
        key: &Key,
        proof: &Self::Proof,
        context: &CallContext,
    ) -> Result<Self::Connection, Failure>;

    /// Begins to close `connection` and returns at once. `place` is its place
    /// under the limit: drop it when the connection is closed, however that
    /// went, and never keep it for good.
    ///
    /// It must not panic. A panic reaches whoever uses the pool at the time.
    fn close(&self, connection: Self::Connection, place: Place);
}

/// The times a [`Pool`] keeps to. More than 100 years count as 100 years, so
/// `Duration::MAX` says "never".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    /// How long a connection may be idle: 60 s.
    pub idle: Duration,
    /// How old a connection may get before it is closed instead of lent again:
    /// 10 minutes. One that is in use is not cut off.
    pub age: Duration,
    /// How long a borrower waits for a connection that is about to be free,
    /// when it could open one instead: 2 s, about the fastest sign-in at GitHub.
    pub finishing: Duration,
    /// The time to the first new try after a host could not be reached: 1 s, and
    /// twice that to the second. Only one borrower tries, and the others wait
    /// for its result. After the second they fail together. A try that is refused
    /// while others are still connecting or signing in does not count, and the
    /// next one follows after the same time.
    pub retest: Duration,
    /// How long borrowers fail at once after that: 5 s, so that those next in
    /// line do not each try a dead host again.
    pub down: Duration,
    /// When a host refuses a connection while it serves others, it gets no more
    /// than those for this time: 60 s.
    pub lowered: Duration,
}

impl Rules {
    /// With no time so long that the clock cannot tell its end.
    fn bounded(mut self) -> Self {
        for time in [
            &mut self.idle,
            &mut self.age,
            &mut self.finishing,
            &mut self.retest,
            &mut self.down,
            &mut self.lowered,
        ] {
            *time = Duration::from_secs(100 * 365 * 24 * 3600).min(*time);
        }
        self
    }
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(60),
            age: Duration::from_secs(600),
            finishing: Duration::from_secs(2),
            retest: Duration::from_secs(1),
            down: Duration::from_secs(5),
            lowered: Duration::from_secs(60),
        }
    }
}
