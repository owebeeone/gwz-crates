use std::fmt;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use gwz_git_url::Address;

use crate::{CallContext, Failure, FailureKind};

/// What Git asks of the other side: one of its four actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Service {
    /// List the refs, to fetch.
    UploadPackList,
    /// Negotiate and receive a pack.
    UploadPack,
    /// List the refs, to push.
    ReceivePackList,
    /// Send ref updates and a pack.
    ReceivePack,
}

/// How a list and the transfers that follow it share exchanges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Shape {
    /// All are one conversation on one exchange, as over SSH. It is opened with
    /// a list action, and any number of requests and answers follow the list.
    Conversation,
    /// Each is an exchange of its own, as over HTTP: one for the list, then one
    /// **or more** for the transfer, because each round of a negotiation opens
    /// another. An answer ends with its exchange, and no request relies on what
    /// the server remembers of an earlier one.
    Requests,
}

/// A proxy as a setting of Git names it: a URL, or nothing for "no proxy". It may hold a
/// password, so `Debug` shows none of it, and no failure may repeat it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Proxy(pub String);

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Proxy(..)")
    }
}

/// Whether to follow a redirect of a list action. That of a transfer is never followed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Redirects {
    /// Follow it, as Git does unless it is told otherwise.
    #[default]
    Follow,
    /// Fail with [`FailureKind::Protocol`](crate::FailureKind::Protocol).
    Refuse,
}

/// What the caller has settled about reaching a remote. It holds no credential,
/// but for that of a proxy. What a protocol has no use for, its connector ignores.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Choice {
    /// The key file that the remote's configuration names. The connector then
    /// uses that identity and no other, but for a password in the address.
    pub identity: Option<PathBuf>,
    /// The most connections to have to one host at a time. An open beyond it
    /// waits for a place, within its context, and does not fail for it.
    pub per_host: Option<NonZeroUsize>,
    /// The proxy that Git's configuration names for the remote. `None` leaves it to the
    /// environment and the system.
    pub proxy: Option<Proxy>,
    /// What the configuration says about redirects.
    pub redirects: Redirects,
}

/// What to do when a server refuses the user's Windows session and also takes a password.
/// A server that asks only for a password is none of this: there the helper is asked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RefusedSession {
    /// Fail, and ask nobody for a password.
    #[default]
    Stop,
    /// Ask the user's credential helper, as Git does.
    AskHelper,
}

/// What to do first with a user name that stands in an address without a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NameAlone {
    /// Send it with an empty password, as Git does: some servers take a token so.
    Try,
    /// Ask the credential helper for its password, so that no server counts a failure.
    AskHelper,
}

impl Default for NameAlone {
    /// What gwz 1.1.0 did on each system.
    fn default() -> Self {
        match cfg!(windows) {
            true => Self::AskHelper,
            false => Self::Try,
        }
    }
}

/// What the user has settled about signing in to servers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignInRules {
    /// After a refused Windows session.
    pub refused_session: RefusedSession,
    /// For a user name without a password.
    pub name_alone: NameAlone,
}

/// The kind of identity a server was offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentityKind {
    /// A key that an agent holds.
    Agent,
    /// A key file.
    KeyFile,
    /// A password in the address.
    Password,
    /// A password from a credential helper.
    Helper,
    /// The user's session on this machine, as Windows offers it.
    Session,
}

/// What one exchange did, for people and for measuring. It has no room for an
/// address, a credential or anything the server sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Whether the connection had served an earlier exchange.
    pub reused: bool,
    /// How many connections were tried, the one that was used included.
    pub attempts: u32,
    /// The kind of identity the server accepted, if it asked for one. If a sign-in
    /// failed, the kind that was offered last.
    pub identity: Option<IdentityKind>,
    /// Time spent waiting for a place under a limit.
    pub waiting: Duration,
    /// Time spent connecting, up to the sign-in.
    pub connecting: Duration,
    /// Time spent signing in.
    pub signing_in: Duration,
    /// Time spent inside read, write and finish.
    pub transferring: Duration,
}

/// Reaches remotes. A program builds one for each operation and hands it to the
/// core. What the connector learns, such as a credential or where a redirect led,
/// ends with that operation. Connections may live longer, in a pool that several
/// connectors share.
///
/// `gwz-connect-testkit` holds the contract as a test: every connector passes
/// its `contract` function.
///
/// # What holds for every call that takes a context
///
/// - It returns within 0.2 s of the context's cancel or deadline, wherever it
///   waits, with the failure that [`CallContext::check`] gives. A context that
///   has already ended fails the call before it does anything.
/// - A failure keeps the kind it had where it happened, and its text names no
///   address, no credential and nothing the server sent. What the server said to
///   people goes to [`Failure::with_server_words`].
///
/// No other call blocks, and neither does dropping an exchange.
pub trait Connector: Send + Sync {
    /// The shape of exchanges with `address`, or `None` if this connector does
    /// not serve it. It decides from the address alone and does no I/O.
    fn shape(&self, address: &Address) -> Option<Shape>;

    /// Connects, signs in and starts `service`.
    ///
    /// A connection that turns out to be dead may be replaced **only in here**,
    /// before the exchange starts. Once this returns, the exchange stays on its
    /// connection or fails. So nothing is ever sent twice, least of all a push.
    ///
    /// A failure carries a [`Report`] of what was tried.
    fn open(
        &self,
        context: &CallContext,
        address: &Address,
        service: Service,
        choice: &Choice,
    ) -> Result<Box<dyn Exchange>, Failure>;
}

/// Several connectors as one: the first that serves an address reaches it.
pub struct Several(pub Vec<Arc<dyn Connector>>);

impl Connector for Several {
    fn shape(&self, address: &Address) -> Option<Shape> {
        self.0.iter().find_map(|one| one.shape(address))
    }

    fn open(
        &self,
        context: &CallContext,
        address: &Address,
        service: Service,
        choice: &Choice,
    ) -> Result<Box<dyn Exchange>, Failure> {
        let first = self.0.iter().find(|one| one.shape(address).is_some());
        let nobody = || Failure::new(FailureKind::Protocol, "nothing here serves the address");
        let first = first.ok_or_else(nobody)?;
        first.open(context, address, service, choice)
    }
}

/// Git's bytes to and from one started [`Service`].
///
/// After a call fails, or once it is finished, the exchange is over: every
/// further call fails, and only [`report`](Self::report) and dropping it are
/// left. Finishing or dropping it gives up its place under the limit. If the
/// connection is closed then, it counts until it is closed, and nobody waits for
/// that but an open that needs the place. A connection whose exchange was dropped
/// unfinished never serves another.
pub trait Exchange: Send {
    /// Reads some bytes. `Ok(0)` means that the answer is complete (or `buffer`
    /// empty), never that the connection was lost.
    ///
    /// **The first read after a write means that the request is complete.**
    /// Nothing else says so, because libgit2 never does. Whatever a write held
    /// back must be sent now.
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure>;

    /// Writes all of `data`, as the next part of a request. It may hold back a
    /// limited amount, never a whole request of any size.
    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure>;

    /// Ends the exchange: the caller has all it needs. For a push this returns
    /// only when the server has closed its output, because its hooks may still
    /// be running; after a fetch it need not wait for the server.
    ///
    /// **Some of the answer may be unread.** The caller does not always know: Git
    /// may have what it needs before the answer ends, or give up on it. The
    /// connection serves another exchange only when nothing is left on it.
    fn finish(&mut self, context: &CallContext) -> Result<(), Failure>;

    /// What has happened so far. It is complete once the exchange is over,
    /// whichever way it ended.
    fn report(&self) -> Report;
}
