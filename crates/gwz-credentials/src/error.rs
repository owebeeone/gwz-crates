use std::error::Error;
use std::fmt;
use std::io;

/// Why there is no answer. The text never holds the address or anything a
/// helper wrote.
#[derive(Debug)]
#[non_exhaustive]
pub enum HelperError {
    /// No credential helper is set for this address.
    NoneConfigured,
    /// Every helper ran without failing, and none gave both a user name and a
    /// password, or one told Git to stop asking.
    Declined,
    /// A helper failed and no other made up for it.
    Failed {
        /// The helper's name, or `None` if it cannot be told.
        helper: Option<String>,
        /// Its exit code, if it ended with one.
        code: Option<i32>,
    },
    /// A helper asked its question on the terminal, and was stopped.
    AskedOnTerminal,
    /// The call's deadline passed, and Git and the helper were stopped.
    TimedOut,
    /// The call was cancelled.
    Cancelled,
    /// `git` was not found, or the system did not start it.
    GitNotStarted(io::Error),
    /// Git or a helper gave something that cannot be used.
    BadAnswer(&'static str),
    /// The address or user name may not be given to a helper. Nothing was
    /// started.
    BadAddress(&'static str),
    /// The server refused what a helper answered. Only [`Answers`](crate::Answers)
    /// gives this.
    Refused,
}

impl fmt::Display for HelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoneConfigured => f.write_str("no Git credential helper is configured"),
            Self::Declined => {
                f.write_str("the Git credential helpers gave no user name and password")
            }
            Self::Failed { helper, code } => {
                match helper {
                    Some(name) => write!(f, "the Git credential helper {name} failed")?,
                    None => f.write_str("a Git credential helper failed")?,
                }
                match code {
                    Some(code) => write!(f, " (exit code {code})"),
                    None => Ok(()),
                }
            }
            Self::AskedOnTerminal => f.write_str(
                "a Git credential helper asked on the terminal, which GWZ does not let it do; \
                 use one that answers by itself or opens a window",
            ),
            Self::TimedOut => f.write_str("the Git credential helper did not answer in time"),
            Self::Cancelled => f.write_str("the operation was cancelled"),
            Self::GitNotStarted(error) if error.kind() == io::ErrorKind::NotFound => {
                f.write_str("git was not found, so no credential helper could be asked")
            }
            Self::GitNotStarted(error) => write!(f, "could not start git: {error}"),
            Self::BadAnswer(why) => write!(f, "no usable answer from Git: {why}"),
            Self::BadAddress(why) => {
                write!(
                    f,
                    "the address cannot be given to a credential helper: {why}"
                )
            }
            Self::Refused => f.write_str(
                "the server refused the user name and password from the Git credential helper, \
                 which is not asked again",
            ),
        }
    }
}

impl Error for HelperError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::GitNotStarted(error) => Some(error),
            _ => None,
        }
    }
}
