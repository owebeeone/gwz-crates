//! For tests only: what every connector must do, and a connector that does what
//! a script says.
//!
//! [`contract`] tests any [`Connector`](gwz_connect::Connector) against a far end
//! that acts as [`far_end`] describes. [`Fake`] is a connector without a network,
//! to test a connector's callers with.

mod contract;
mod fake;

pub use contract::{contract, far_end};
pub use fake::{Fake, Reply, Step};
