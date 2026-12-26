//! A user name and password for a remote, from Git's credential helpers.
//!
//! [`fill`] runs `git credential fill`, so which helpers are asked, in what
//! order and with what, is what plain Git does with the user's system and
//! global settings. The settings of a repository are never read. Nothing is
//! stored or erased: there is no `approve` and no `reject`. [`Answers`] keeps
//! what was answered in memory, for one command.
//!
//! With the feature `agent`, `Identities` are the SSH keys to offer in a sign-in,
//! and sign for it: those of the SSH agent at an `AgentPlace`, or the one of a
//! `KeyFile`. The settings of `ssh` are never read.

mod address;
mod answers;
mod error;
mod secret;
mod trace;

use gwz_connect::{CallContext, FailureKind};
use gwz_process::{ProcessError, Program};

pub use address::is_certain;
pub use answers::{Answers, Purpose};
pub use error::HelperError;
pub use secret::{Answer, Secret};

cfg_if::cfg_if! {
    if #[cfg(feature = "agent")] {
        mod agent;
        mod der;
        mod identities;
        mod keyfile;

        pub use agent::{AgentError, AgentPlace};
        pub use identities::{Identities, IdentitiesError, Identity};
        pub use keyfile::{KeyFile, KeyFileError};
    }
}

/// The most Git and a helper may write to one stream.
const OUTPUT_LIMIT: usize = 4 << 20;

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        /// A `GIT_DIR` or `GIT_COMMON_DIR` that is no repository, so that none is
        /// looked for.
        const NO_REPOSITORY: &str = "NUL";

        /// A directory to start in that is in no repository of the user's.
        fn neutral_directory() -> std::ffi::OsString {
            std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\".into())
        }
    } else {
        const NO_REPOSITORY: &str = "/dev/null";

        fn neutral_directory() -> std::ffi::OsString {
            "/".into()
        }
    }
}

/// Asks Git's credential helpers for the user name and password of `address`,
/// which is `scheme://host[:port][/path]`: the host is taken as it stands, so it
/// must be the one that gets the answer. One with a user name or a password is
/// refused. `username`, if given, is the user the answer is for, decoded.
///
/// `git` is the `git` program, with any environment the caller wants it to have
/// and no arguments; what is set here comes on top. It never asks on the
/// terminal, though a helper may open a window of its own. The call returns
/// when `call` is cancelled or out of time, ending Git and the helper; without
/// a deadline it waits as long as the helper does. What a helper that answered
/// has started is left running.
pub fn fill(
    call: &CallContext,
    git: Program,
    address: &str,
    username: Option<&str>,
) -> Result<Answer, HelperError> {
    let request = address::request(address, username).map_err(HelperError::BadAddress)?;
    let git = git
        .args(["credential", "fill"])
        .env("GIT_DIR", NO_REPOSITORY)
        .env("GIT_COMMON_DIR", NO_REPOSITORY)
        .env("GIT_TERMINAL_PROMPT", "0")
        // Empty, not unset: else `core.askPass` or `SSH_ASKPASS` would be run.
        .env("GIT_ASKPASS", "")
        // Which helpers ran and how each ended is told only by Git's trace.
        .env("GIT_TRACE2_EVENT", "2")
        .current_dir(neutral_directory())
        .input(request);
    let mut output = git.run(call, OUTPUT_LIMIT).map_err(|error| match error {
        ProcessError::Stopped(failure) if failure.kind() == FailureKind::TimedOut => {
            HelperError::TimedOut
        }
        ProcessError::Stopped(_) => HelperError::Cancelled,
        _ if call.cancel().is_cancelled() => HelperError::Cancelled,
        ProcessError::NotStarted { source, .. } => HelperError::GitNotStarted(source),
        ProcessError::NoTerminal(_) => HelperError::AskedOnTerminal,
        // It wrote too much.
        ProcessError::Limit(_) => HelperError::Failed {
            helper: None,
            code: None,
        },
    })?;
    let result = if output.status.success() {
        secret::answer(&output.stdout)
    } else if trace::refused_return(&output.stderr) {
        Err(HelperError::BadAnswer(
            "a value in it holds a carriage return",
        ))
    } else {
        Err(match trace::read(&output.stderr) {
            None => HelperError::BadAnswer("git credential failed before it asked a helper"),
            Some(trace) => trace.error(),
        })
    };
    // Both streams can hold a secret: the answer, and the trace's command lines.
    secret::wipe(&mut output.stdout);
    secret::wipe(&mut output.stderr);
    result
}
