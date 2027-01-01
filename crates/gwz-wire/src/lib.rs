//! One call of GWZ's core that runs in a process of its own.
//!
//! The **client** is the program that the user started. It holds every connection and
//! credential. The **core** is its child, and works on repositories. Two pipes join
//! them: the core's standard input and output. Nothing listens anywhere.
//!
//! - The client [`serve`]s one call: it sends a request and gets events and an answer.
//! - Meanwhile the core reaches remotes through [`Core::connector`], a
//!   [`Connector`](gwz_connect::Connector) like any other. Each of its calls is one
//!   message to the client, which makes the call on a connector of its own, and one back.
//!
//! What a method, a request, an event or an answer means is not known here: they are bytes.
//!
//! # Limits
//!
//! An exchange has one call at a time under way, and no message of one holds more than
//! [`PIECE`]. So what waits in memory is bounded by the number of exchanges, and the core
//! may have at most [`MOST_EXCHANGES`] at once, with those that it dropped and that have not
//! ended yet. A core that asks again without reading the last reply breaks the rules.
//! Messages without data go first, but for the last one of an exchange: what still waits
//! of that is taken back.
//!
//! # How it ends
//!
//! If either side goes away, the pipe ends, and that is all the other one needs: the core
//! is cancelled, and the client stops what it was doing for the core. A side that breaks
//! the rules of the wire is treated as gone.

mod client;
mod core;
mod frame;
mod outbox;

pub use client::serve;
pub use core::{Call, Core, accept};

/// The most bytes of an exchange in one message.
pub const PIECE: usize = 64 * 1024;

/// The most exchanges that a core may have at once.
pub const MOST_EXCHANGES: usize = 4096;
