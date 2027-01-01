//! The seam between GWZ and whatever reaches a remote.
//!
//! The core asks a [`Connector`] for an [`Exchange`] and moves Git's bytes over
//! it. It never learns which protocol carried them or which credential was
//! used. Every call takes a [`CallContext`] and fails with a [`Failure`]. This
//! crate knows no protocol, holds no credential and starts no runtime.
//!
//! # A connector that is asynchronous inside
//!
//! The seam blocks, because the core and libgit2 do. A connector that runs an
//! asynchronous runtime such as tokio owns that runtime and its threads. Each
//! call hands the work to a task and waits on a channel that the task, the
//! cancel signal and the deadline can all end. Never wait by blocking on the
//! task itself: then a silent server decides when the call returns.
//!
//! ```
//! use std::sync::mpsc::{Receiver, channel};
//! use std::time::Duration;
//! use gwz_connect::{CallContext, Cancel, Failure, FailureKind};
//!
//! /// Waits for what a task sends, for as long as `context` allows.
//! fn wait<T: Send + 'static>(
//!     context: &CallContext,
//!     start: impl FnOnce(Box<dyn FnOnce(T) + Send>),
//! ) -> Result<T, Failure> {
//!     context.check()?;
//!     let (done, answer) = channel();
//!     let woken = done.clone();
//!     let _guard = context.cancel().on_cancel(move || drop(woken.send(None)));
//!     start(Box::new(move |value| drop(done.send(Some(value)))));
//!     let answer = match context.remaining() {
//!         Some(left) => answer.recv_timeout(left).ok().flatten(),
//!         None => answer.recv().ok().flatten(),
//!     };
//!     // Cancelled or out of time: the task is told to stop, not waited for.
//!     context.check()?;
//!     answer.ok_or_else(|| Failure::new(FailureKind::ConnectionLost, "the connection ended"))
//! }
//!
//! let context = CallContext::new(Cancel::new(), None);
//! // `runtime.spawn(async move { done(channel.read().await) })` in a real one.
//! let read = wait(&context, |done| drop(std::thread::spawn(move || done(7))));
//! assert_eq!(read.unwrap(), 7);
//!
//! let late = std::time::Instant::now() + Duration::from_millis(20);
//! let silent = wait::<u8>(&context.with_deadline(late), std::mem::forget);
//! assert_eq!(silent.unwrap_err().kind(), FailureKind::TimedOut);
//! ```

mod cancel;
mod context;
mod failure;
mod seam;
mod wait;

pub use cancel::{Cancel, CancelGuard};
pub use context::CallContext;
pub use failure::{Failure, FailureKind};
pub use seam::{
    Choice, Connector, Exchange, IdentityKind, NameAlone, Proxy, Redirects, RefusedSession, Report,
    Service, Several, Shape, SignInRules,
};
pub use wait::{Stall, within};
