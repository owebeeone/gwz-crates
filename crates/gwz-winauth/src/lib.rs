//! The calls to Windows that GWZ needs. This crate alone may hold them, and nothing
//! else: what a caller makes of an answer is the caller's.
//!
//! On other systems it has the same functions, and they find nothing.

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        mod windows;
        pub use windows::machine_proxy;
    } else {
        /// The proxy of this machine, as `netsh winhttp` sets it on Windows: none here.
        pub fn machine_proxy() -> Option<(String, String)> {
            None
        }
    }
}
