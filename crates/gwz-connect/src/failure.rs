use std::error::Error;
use std::fmt;

use crate::Report;

/// Why a call to a remote failed, as far as the user is told apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FailureKind {
    /// No connection could be made: the name did not resolve, or the host
    /// refused it or could not be routed to.
    Unreachable,
    /// A deadline or stall limit passed.
    TimedOut,
    /// A connection that was made ended early. This includes a loss during
    /// sign-in, which some libraries report as a refusal.
    ConnectionLost,
    /// The server did not accept who we are, or nothing could be offered.
    SignInRefused,
    /// The server could not prove who it is: an SSH host key that is unknown
    /// or has changed, or a TLS certificate that is not trusted.
    ServerIdentity,
    /// The server answered and said no to the request.
    ServerRefused,
    /// The two sides did not understand each other: a failed handshake, an
    /// answer that is not the protocol, or a redirect that was not followed.
    Protocol,
    /// The caller cancelled the call.
    Cancelled,
    /// There was no room for the call: a limit on this machine stopped it, or
    /// the server refused it because of load. It can be tried again later.
    Busy,
}

/// A failed call: its kind, a text for people and, where there is one, the
/// error underneath.
///
/// The text never holds an address, a credential or anything the server sent;
/// whoever builds a `Failure` keeps to that. `Display` and `Debug` show no
/// part of the source, which is reached only through [`Error::source`]. A
/// source must never hold a credential.
pub struct Failure {
    kind: FailureKind,
    text: String,
    source: Option<Box<dyn Error + Send + Sync + 'static>>,
    report: Option<Box<Report>>,
}

impl Failure {
    /// A failure with no error underneath.
    pub fn new(kind: FailureKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            source: None,
            report: None,
        }
    }

    /// The same failure with `source` as the error underneath.
    pub fn with_source(
        mut self,
        source: impl Into<Box<dyn Error + Send + Sync + 'static>>,
    ) -> Self {
        self.source = Some(source.into());
        self
    }

    /// The same failure with what [`Connector::open`](crate::Connector::open)
    /// did before it gave up.
    pub fn with_report(mut self, report: Report) -> Self {
        self.report = Some(Box::new(report));
        self
    }

    /// The report of an open that failed. Any other call that fails has an
    /// exchange to ask instead.
    pub fn report(&self) -> Option<&Report> {
        self.report.as_deref()
    }

    /// The kind of the failure.
    pub fn kind(&self) -> FailureKind {
        self.kind
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl fmt::Debug for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Failure")
            .field("kind", &self.kind)
            .field("text", &self.text)
            .finish_non_exhaustive()
    }
}

impl Error for Failure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn Error + 'static))
    }
}
