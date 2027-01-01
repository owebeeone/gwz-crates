//! Starts, contains, stops and reaps every child process of GWZ.
//!
//! What the child is for is the caller's business. The caller picks one of
//! four kinds, by the method that starts the [`Program`]:
//!
//! | Kind | Use it for | Who ends it |
//! |---|---|---|
//! | [`run`](Program::run): quiet | A child that never asks the user anything | gwz |
//! | [`run_on_terminal`](Program::run_on_terminal) | A child that may ask: `git commit` and `git tag` with their hooks and signers, a prompting credential helper | gwz |
//! | [`hand_over`](Program::hand_over), [`page`](Program::page) | A `gwz forall` command, a pager | The user, never gwz |
//! | [`talk`](Program::talk) | gwz's own core, as a process that gwz speaks with | Itself, when gwz closes its input |
//!
//! # What gwz ends
//!
//! A quiet or terminal child is ended together with everything it started
//! when the call is cancelled, runs out of time or meets a limit, when the
//! child itself fails, and when gwz is killed. After success, whatever the
//! child left running, such as `git credential-cache`, lives on.
//!
//! The child is told to end and has up to a second for it, with what it has
//! started, so that `git` removes its lock files and a hook puts back what it
//! has changed; then they are killed. Windows can tell them only by the
//! Ctrl-C that also reached gwz's console. A child that runs out of time there
//! is killed at once, and `git` leaves its lock file. No call can tell a cancel
//! by Ctrl-C from any other, so in a console every cancelled child gets that
//! second.
//!
//! On Unix the child runs in a process group led by a watcher, a `/bin/sh`
//! that kills the group when gwz goes away. A child that moves itself to a group
//! or session of its own is still ended by a call that ends early, but not when
//! gwz is killed. What the child started and moved there, as a daemon does, is
//! out of reach. So, on macOS, is now and then a chain of processes that each
//! start the next and end at once. On Windows the child is created inside a job object, which
//! nothing in it can leave.
//!
//! A call returns within about two seconds of a cancel or its deadline, even if
//! the system does not let gwz end the child, as when it runs as another user.
//!
//! # Ctrl-C
//!
//! This crate installs no signal or console handler. The program turns a
//! Ctrl-C that reaches gwz into [`Cancel::cancel`](gwz_connect::Cancel::cancel).
//! A terminal child on Unix is the foreground group of the terminal, so there
//! Ctrl-C reaches the child and not gwz; the call then cancels the context, so
//! that the rest of the command stops too. So does a terminal that goes away,
//! as when its window is closed.
//!
//! When gwz itself is killed, the terminal gets its modes back but not its
//! foreground group. An interactive shell sees to that; a script without job
//! control that goes on after gwz can no longer read from the terminal.
//!
//! # Other code that starts or reaps processes
//!
//! A quiet or terminal child gets its three standard streams and nothing
//! else. On Windows a process that is handed over, or started by another
//! library, at the moment of its start can inherit its ends of those streams,
//! and so could read the input or add to the output. No call hangs on it: a
//! call ends when its child ends, not when a pipe closes.
//! On Unix every descriptor here is close-on-exec from the start, so nothing
//! leaks; on macOS that needs a temporary directory gwz can write to, and does
//! not hold for a pager's input, which a program started at the same moment on
//! another thread can keep open.
//!
//! Nothing else in the program may reap children it did not start
//! (`waitpid(-1)`) or ignore `SIGCHLD`.

mod error;
mod program;
mod run;

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        mod windows;
        use windows as platform;
    } else {
        mod unix;
        use unix as platform;
    }
}

pub use error::ProcessError;
pub use program::{Pager, Program, Terminal};
