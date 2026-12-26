//! Connecting to whichever of a host's addresses answers first.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

/// How long an address is tried alone before the next one is tried beside it.
const HEAD_START: Duration = Duration::from_millis(250);

/// `found` with the two families taking turns, beginning with that of the first, so
/// that a family that does not work costs one head start and not one for each address.
pub(crate) fn take_turns(found: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut found: Vec<_> = found.map(Some).collect();
    let sixth = found
        .first()
        .copied()
        .flatten()
        .map(|first| first.is_ipv6());
    let other = |place: &Option<SocketAddr>| place.map(|place| place.is_ipv6()) != sixth;
    let mut others: Vec<_> = found.extract_if(.., |place| other(place)).collect();
    let length = found.len().max(others.len());
    found.resize(length, None);
    others.resize(length, None);
    let turns = found.into_iter().zip(others);
    turns
        .flat_map(|(own, other)| [own, other])
        .flatten()
        .collect()
}

/// Starts `connect` to the first of `places`, and to each next one a head start later,
/// or at once when one fails. The first to succeed wins, and the others are dropped. All
/// of them failing is told by the last to do so.
pub(crate) async fn first<T: Send + 'static, F>(
    places: Vec<SocketAddr>,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<T>
where
    F: Future<Output = io::Result<T>> + Send + 'static,
{
    let mut places = places.into_iter().peekable();
    let mut tries = JoinSet::new();
    let mut failed = io::Error::other("the host has no address");
    let mut due = Instant::now();
    loop {
        tokio::select! {
            () = sleep_until(due), if places.peek().is_some() => {}
            Some(done) = tries.join_next() => match done.map_err(io::Error::from).flatten() {
                Ok(socket) => return Ok(socket),
                Err(error) => failed = error,
            },
            else => return Err(failed),
        }
        if let Some(place) = places.next() {
            tries.spawn(connect(place));
            due = Instant::now() + HEAD_START;
        }
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
