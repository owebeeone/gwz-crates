#![allow(unsafe_code)]

use std::ptr;

use windows_sys::Win32::Foundation::GlobalFree;
use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_PROXY_INFO, WinHttpGetDefaultProxyConfiguration,
};

/// The proxy of this machine, as `netsh winhttp` set it: the text that names the
/// proxies and the text of those that go without one. `None` if it names no proxy.
/// It only reads.
pub fn machine_proxy() -> Option<(String, String)> {
    let mut info = WINHTTP_PROXY_INFO {
        dwAccessType: 0,
        lpszProxy: ptr::null_mut(),
        lpszProxyBypass: ptr::null_mut(),
    };
    // SAFETY: `info` is a place for the answer that lives through the call, which only
    // reads the setting.
    if unsafe { WinHttpGetDefaultProxyConfiguration(&mut info) } == 0 {
        return None;
    }
    // SAFETY: each is null or a string that the system made for this answer, and each
    // is taken once.
    let (proxy, bypass) = unsafe { (take(info.lpszProxy), take(info.lpszProxyBypass)) };
    let named = info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && !proxy.is_empty();
    named.then_some((proxy, bypass))
}

/// Copies a string that the system allocated for the caller, and frees it.
///
/// # Safety
///
/// `text` is null, or a string of UTF-16 that ends in zero, was allocated with
/// `GlobalAlloc` and is used by nobody afterwards.
unsafe fn take(text: *mut u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0;
    // SAFETY: the string ends in zero, so every unit up to that one is inside it.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units were just read from it.
    let value = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    // SAFETY: the caller gives it up, and it was allocated with `GlobalAlloc`.
    unsafe { GlobalFree(text.cast()) };
    value
}
