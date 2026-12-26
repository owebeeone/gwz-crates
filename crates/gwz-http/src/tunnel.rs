//! Asking a proxy for a way through to a server.

use gwz_connect::{Failure, FailureKind};
use gwz_proxy::Hop;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::auth;

/// The most of a proxy's answer that is read.
const HEAD: usize = 16 * 1024;

/// Asks the proxy `hop` on `stream` to connect to `authority`, a host with its port.
/// Nothing of the answer is told but its status.
pub(crate) async fn connect(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    hop: &Hop,
    authority: &str,
    version: &str,
) -> Result<(), Failure> {
    let lost = |error: std::io::Error| {
        let text = "the connection to the proxy was lost";
        Failure::new(FailureKind::ConnectionLost, text).with_source(error)
    };
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: git/2.0 (gwz {version})\r\n"
    )
    .into_bytes();
    if let Some(authorization) = auth::at_proxy(hop) {
        request.extend_from_slice(b"Proxy-Authorization: ");
        request.extend_from_slice(authorization.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    stream.write_all(&request).await.map_err(lost)?;
    stream.flush().await.map_err(lost)?;
    // Byte by byte, so that nothing behind the head is taken.
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == HEAD {
            let text = "the proxy's answer is too long";
            return Err(Failure::new(FailureKind::Protocol, text));
        }
        head.push(stream.read_u8().await.map_err(lost)?);
    }
    let status = status(&head).ok_or_else(|| {
        let text = "the proxy's answer is not one of HTTP";
        Failure::new(FailureKind::Protocol, text)
    })?;
    let (kind, text) = match status {
        200..=299 => return Ok(()),
        407 => (
            FailureKind::ProxyRefused,
            "the proxy asks for a user name and password, or does not accept those of its setting",
        ),
        502 | 504 => (
            FailureKind::Unreachable,
            "the proxy could not reach the server",
        ),
        429 | 503 => (FailureKind::Busy, "the proxy is too busy; try again later"),
        _ => (
            FailureKind::ProxyRefused,
            "the proxy refused to connect to the server",
        ),
    };
    Err(Failure::new(kind, format!("{text} (status {status})")))
}

/// The status of a head that begins `HTTP/1.x NNN`.
fn status(head: &[u8]) -> Option<u16> {
    let rest = head.strip_prefix(b"HTTP/1.")?;
    let code = rest.get(2..5)?;
    let whole = rest[1] == b' ' && code.iter().all(u8::is_ascii_digit);
    whole.then(|| std::str::from_utf8(code).ok()?.parse().ok())?
}
