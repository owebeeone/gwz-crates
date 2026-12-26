//! Which proxy serves a host, by Git's rules. It reaches nothing itself.
//!
//! The proxy is the one that Git's configuration names, else the one of the environment,
//! else the machine proxy of Windows. `no_proxy` counts for all three. A setting that
//! cannot be used is a failure that names it and never its value: nothing goes direct
//! for it. SOCKS is such a setting.

mod environment;
mod rules;

pub use environment::Proxies;
pub use rules::{Hop, choose};
