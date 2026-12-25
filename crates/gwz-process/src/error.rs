use std::error::Error;
use std::fmt;
use std::io;
use std::time::Instant;

use gwz_connect::{CallContext, Failure};

/// Why a call of this crate gave no result. A child that ran and failed is not
/// an error: that is its exit status.
///
/// The text names the program and the reason, never the arguments, the
/// environment or the input, which can hold a credential.
#[derive(Debug)]
pub enum ProcessError {
    /// The program did not start.
    NotStarted {
        /// The program, as the caller named it.
        program: String,
        /// The operating system's reason.
        source: io::Error,
    },
    /// The call was cancelled or ran out of time, and the program was stopped.
    Stopped(Failure),
    /// The program did what it may not do here, and was stopped: it wrote more
    /// than the caller allows, for one. The text says what. It is not a
    /// [`Failure`], for the kinds of that are about the other side of a call.
    Limit(String),
    /// The program was stopped because it asked the user something on a terminal
    /// that it was not given. The text says so.
    NoTerminal(String),
}

impl fmt::Display for ProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotStarted { program, source } => {
                write!(f, "could not start {program}: {source}")
            }
            Self::Stopped(failure) => failure.fmt(f),
            Self::Limit(text) | Self::NoTerminal(text) => f.write_str(text),
        }
    }
}

impl Error for ProcessError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NotStarted { source, .. } => Some(source),
            Self::Stopped(failure) => failure.source(),
            Self::Limit(_) | Self::NoTerminal(_) => None,
        }
    }
}

/// The call that starts a program, and the program's name for its errors.
#[derive(Clone, Copy)]
pub(crate) struct Task<'a> {
    pub(crate) call: &'a CallContext,
    pub(crate) program: &'a str,
}

impl Task<'_> {
    pub(crate) fn not_started(&self, source: io::Error) -> ProcessError {
        ProcessError::NotStarted {
            program: self.program.to_owned(),
            source,
        }
    }

    pub(crate) fn fail(&self, kind: fn(String) -> ProcessError, reason: &str) -> ProcessError {
        kind(format!("{} was stopped: {reason}", self.program))
    }

    /// Fails if the call has been cancelled or its time is up.
    pub(crate) fn check(&self) -> Result<(), ProcessError> {
        self.call.check().map_err(|failure| {
            let text = format!("{} was stopped: {failure}", self.program);
            ProcessError::Stopped(Failure::new(failure.kind(), text))
        })
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.call.remaining().map(|left| Instant::now() + left)
    }
}
