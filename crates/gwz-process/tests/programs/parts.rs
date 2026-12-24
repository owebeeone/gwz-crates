//! The parts that differ between the platforms.
#![allow(unsafe_code, reason = "console and signal calls of a test program")]

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        mod windows;
        pub(crate) use windows::*;
    } else {
        mod unix;
        pub(crate) use unix::*;
    }
}
