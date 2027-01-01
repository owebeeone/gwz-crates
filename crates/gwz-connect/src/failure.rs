use std::error::Error;
use std::fmt;
use std::io;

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
    /// A proxy on the way did not accept who we are, or nothing could be offered to it.
    ProxyRefused,
    /// A setting of the user cannot be used. The text names the setting, not its value.
    BadSetting,
    /// The server could not prove who it is: an SSH host key that has changed,
    /// or a TLS certificate that is not trusted.
    ServerIdentity,
    /// Nobody has said yet whether to trust the server: its SSH host key is not
    /// known. Once the user has accepted the key, the call can be tried again.
    UnknownServer,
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

const NO_FILES: &str = "the system lets GWZ open no more files and connections; raise that limit, as \
                        with ulimit -n, or use fewer connections at a time, with --max-per-host";

/// Whether a limit on open files is the reason for `error`.
fn out_of_files(error: &(dyn Error + 'static)) -> bool {
    // ERROR_TOO_MANY_OPEN_FILES and WSAEMFILE, else ENFILE and EMFILE.
    let codes = if cfg!(windows) { [4, 10024] } else { [23, 24] };
    let mut next = Some(error);
    while let Some(error) = next {
        let code = error.downcast_ref().and_then(io::Error::raw_os_error);
        if code.is_some_and(|code| codes.contains(&code)) {
            return true;
        }
        next = error.source();
    }
    false
}

/// The most characters to show of what a server said.
const MOST_WORDS: usize = 500;

/// A failed call: its kind, a text for people and, where there is one, the
/// error underneath.
///
/// The text never holds an address, a credential or anything the server sent;
/// whoever builds a `Failure` keeps to that. What the server said about it has a
/// place of its own, [`with_server_words`](Self::with_server_words). `Display`
/// and `Debug` show no part of the source, which is reached only through
/// [`Error::source`]. A source must never hold a credential.
pub struct Failure {
    kind: FailureKind,
    text: String,
    words: Option<String>,
    source: Option<Box<dyn Error + Send + Sync + 'static>>,
    report: Option<Box<Report>>,
}

impl Failure {
    /// A failure with no error underneath.
    pub fn new(kind: FailureKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            words: None,
            source: None,
            report: None,
        }
    }

    /// The same failure with `source` as the error underneath.
    ///
    /// If that is, or has below it, the system's refusal to open another file or
    /// socket, the failure becomes [`FailureKind::Busy`] and says so: whatever was
    /// tried would otherwise get the blame for a limit on this machine.
    pub fn with_source(
        mut self,
        source: impl Into<Box<dyn Error + Send + Sync + 'static>>,
    ) -> Self {
        let source = source.into();
        if out_of_files(&*source) {
            (self.kind, self.text) = (FailureKind::Busy, NO_FILES.to_owned());
        }
        self.source = Some(source);
        self
    }

    /// The same failure with what the server said to people about it, such as
    /// "Repository not found". `Display` shows it after the text and as the
    /// server's: in one line, cut to 500 characters, without any that control a
    /// terminal or change the order of the others. `Debug` does not show it. It can
    /// repeat a part of the address, but never give it anything that was not sent.
    pub fn with_server_words(mut self, words: &[u8]) -> Self {
        let steers = |c: char| {
            let hidden = matches!(c, '\u{61c}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}');
            c.is_control() || hidden
        };
        let words = String::from_utf8_lossy(words).replace(steers, " ");
        let words: Vec<&str> = words.split_whitespace().collect();
        let words = words.join(" ");
        let end = words.char_indices().nth(MOST_WORDS).map(|(end, _)| end);
        self.words = match end {
            Some(end) => Some(format!("{}...", &words[..end])),
            None => Some(words).filter(|words| !words.is_empty()),
        };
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

    /// The text for people, without what the server said.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// What the server said, as it is shown.
    pub fn server_words(&self) -> Option<&str> {
        self.words.as_deref()
    }

    /// The kind of the failure.
    pub fn kind(&self) -> FailureKind {
        self.kind
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)?;
        match &self.words {
            Some(words) => write!(f, ". The server said: {words}"),
            None => Ok(()),
        }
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
