//! The call context and failure kinds shared by everything in GWZ that talks to a remote.
//!
//! This crate knows no protocol and holds no credential. A call takes a
//! [`CallContext`] and fails with a [`Failure`].

mod cancel;
mod context;
mod failure;

pub use cancel::{Cancel, CancelGuard};
pub use context::CallContext;
pub use failure::{Failure, FailureKind};
