use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::sleep;

/// How long an address is tried alone before the next one is tried beside it, as RFC
/// 8305 has it. So one that does not answer costs no more than this.
const HEAD_START: Duration = Duration::from_millis(250);

/// Connects to whichever of a host's addresses answers first, the preferred ones a
/// little ahead. All of them failing is told by the last to do so.
pub(crate) async fn reach(mut places: impl Iterator<Item = SocketAddr>) -> io::Result<TcpStream> {
    let mut tries = JoinSet::new();
    let mut failed = io::Error::other("the host has no address");
    loop {
        let next = places.next();
        let more = next.is_some();
        if let Some(place) = next {
            tries.spawn(TcpStream::connect(place));
        }
        loop {
            tokio::select! {
                done = tries.join_next() => match done {
                    Some(Ok(Ok(socket))) => return Ok(socket),
                    Some(Ok(Err(error))) => failed = error,
                    Some(Err(error)) => failed = error.into(),
                    None => return Err(failed),
                },
                () = sleep(HEAD_START), if more => {}
            }
            if more {
                break;
            }
        }
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
