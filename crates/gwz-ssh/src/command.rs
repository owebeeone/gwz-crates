use gwz_connect::{Failure, FailureKind, Service};

/// What ends a quotation or starts a command in the shells of Windows. The last
/// four are quotation marks to PowerShell.
const STEER_WINDOWS: &str = "&|<>^\"%'\u{2018}\u{2019}\u{201a}\u{201b}";

/// Whether a server runs on Windows, by what it calls itself: OpenSSH says
/// `for_Windows`, Bitvise's server `WinSSHD`. One that does not tell passes for a
/// Unix server.
pub(crate) fn on_windows(name: &[u8]) -> bool {
    let name = String::from_utf8_lossy(name).to_ascii_lowercase();
    name.contains("windows") || name.contains("winsshd")
}

/// The command that starts `service` for the repository at `path`.
///
/// The server gives it to the user's shell, so the path is quoted as Git does it,
/// in `'`, with `'` and `!` between two quotations. A backslash is put there too:
/// inside a quotation fish takes one before a `'` as escaping it. The shells of
/// Windows have no quoting in common with these, so for a server that says it is
/// one, a path that could steer them is refused.
pub(crate) fn line(service: Service, path: &str, windows: bool) -> Result<String, Failure> {
    let refused = |text| Err(Failure::new(FailureKind::Protocol, text));
    if path.is_empty() {
        return refused("the address names no repository");
    }
    // Git's program would take it for an option.
    if path.starts_with('-') {
        return refused("the path in the address starts with a dash");
    }
    if path.contains(char::is_control) {
        return refused("the path in the address holds a control character");
    }
    if windows && path.contains(|c| STEER_WINDOWS.contains(c)) {
        return refused("the path in the address holds a character that is unsafe on Windows");
    }
    let program = match service {
        Service::UploadPackList | Service::UploadPack => "git-upload-pack",
        Service::ReceivePackList | Service::ReceivePack => "git-receive-pack",
    };
    let mut line = format!("{program} '");
    for c in path.chars() {
        match c {
            '\'' | '!' => line.extend(["'\\", c.encode_utf8(&mut [0; 4]), "'"]),
            '\\' if !windows => line.push_str("'\\\\'"),
            _ => line.push(c),
        }
    }
    line.push('\'');
    Ok(line)
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
