//! The calls to Windows that GWZ needs. This crate alone may hold them, and nothing
//! else: what a caller makes of an answer is the caller's.
//!
//! On other systems it has the same items, and they find nothing.

/// A way in which Windows signs a program in at a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Package {
    /// Kerberos, or NTLM where there is no domain that knows the server.
    Negotiate,
    /// NTLM alone.
    Ntlm,
}

impl Package {
    /// Its name, for Windows and for a server.
    pub fn name(self) -> &'static str {
        match self {
            Self::Negotiate => "Negotiate",
            Self::Ntlm => "NTLM",
        }
    }
}

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        mod proxy;
        mod session;
        pub use proxy::machine_proxy;
        pub use session::{SESSIONS, Session};
    } else {
        /// The proxy of this machine, as `netsh winhttp` sets it on Windows: none here.
        pub fn machine_proxy() -> Option<(String, String)> {
            None
        }

        /// Whether this system has a [`Session`] to sign in with: only Windows has.
        pub const SESSIONS: bool = false;

        /// A sign-in with the user's Windows session: there is none here.
        pub struct Session(std::convert::Infallible);

        impl Session {
            /// Fails: this system has no such session.
            pub fn new(_: Package, _: &str) -> Result<Self, u32> {
                Err(0)
            }

            /// What to send next.
            pub fn step(&mut self, _: Option<&[u8]>, _: Option<&[u8]>) -> Result<Vec<u8>, u32> {
                match self.0 {}
            }
        }
    }
}
