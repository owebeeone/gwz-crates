//! What a helper answered.

use std::fmt;

use crate::HelperError;

/// A text that must not be shown or kept. It is overwritten when it is dropped,
/// it is not `Clone`, and `Debug` shows none of it.
pub struct Secret(Wiped);

impl Secret {
    /// The text. Copy it no further than needed.
    pub fn expose(&self) -> &str {
        // Checked when it was made.
        std::str::from_utf8(&self.0.0).unwrap_or_default()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Bytes that are overwritten when they are dropped. Growing them leaves a copy.
#[derive(PartialEq)]
pub(crate) struct Wiped(pub(crate) Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Overwrites `bytes`. `black_box` keeps the compiler from leaving that out, as
/// far as safe code can.
pub(crate) fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// A helper's answer. Both parts are secrets: a token is often the user name.
#[derive(Debug)]
pub struct Answer {
    /// The user name.
    pub username: Secret,
    /// The password, without the line ends some helpers leave on it.
    pub password: Secret,
}

/// The answer in the output of a `git credential fill` that succeeded.
pub(crate) fn answer(output: &[u8]) -> Result<Answer, HelperError> {
    let value = |key: &[u8]| {
        output
            .split(|byte| *byte == b'\n')
            .find_map(|line| line.strip_prefix(key))
    };
    let (Some(username), Some(mut password)) = (value(b"username="), value(b"password=")) else {
        return Err(HelperError::BadAnswer("no user name and password in it"));
    };
    while let [rest @ .., b'\r'] = password {
        password = rest;
    }
    let secret = |bytes: &[u8]| match std::str::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => Ok(Secret(Wiped(bytes.to_vec()))),
        _ => Err(HelperError::BadAnswer("it is not text")),
    };
    Ok(Answer {
        username: secret(username)?,
        password: secret(password)?,
    })
}
