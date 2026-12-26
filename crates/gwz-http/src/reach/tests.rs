use std::future::pending;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::runtime::Builder;
use tokio::time::{Instant, timeout};

use super::{first, take_turns};

fn places(text: &[&str]) -> Vec<SocketAddr> {
    text.iter().map(|text| text.parse().unwrap()).collect()
}

#[test]
fn the_families_take_turns() {
    let found = places(&["[::1]:1", "[::2]:1", "[::3]:1", "10.0.0.1:1", "10.0.0.2:1"]);
    let turns = places(&["[::1]:1", "10.0.0.1:1", "[::2]:1", "10.0.0.2:1", "[::3]:1"]);
    assert_eq!(take_turns(found.into_iter()), turns);
    let found = places(&["10.0.0.1:1", "10.0.0.2:1", "[::1]:1"]);
    let turns = places(&["10.0.0.1:1", "[::1]:1", "10.0.0.2:1"]);
    assert_eq!(take_turns(found.into_iter()), turns);
}

/// What `first` returns, which one it was, and after how long. Port 1 never answers,
/// port 2 fails at once and port 3 answers.
fn race(ports: &[u16]) -> (io::Result<u16>, Vec<u16>, Duration) {
    let runtime = Builder::new_current_thread().enable_time().build().unwrap();
    let tried = Arc::new(Mutex::new(Vec::new()));
    let at = ports
        .iter()
        .map(|port| SocketAddr::from(([10, 0, 0, 1], *port)));
    runtime.block_on(async {
        let started = Instant::now();
        let seen = Arc::clone(&tried);
        let racing = first(at.collect(), move |place| {
            seen.lock().unwrap().push(place.port());
            async move {
                match place.port() {
                    1 => pending().await,
                    2 => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
                    port => Ok(port),
                }
            }
        });
        let won = timeout(Duration::from_secs(5), racing).await;
        let won = won.expect("the race ends");
        let tried = tried.lock().unwrap().clone();
        (won, tried, started.elapsed())
    })
}

#[test]
fn a_dead_first_address_costs_one_head_start() {
    let (won, tried, spent) = race(&[1, 3]);
    assert_eq!((won.unwrap(), tried), (3, vec![1, 3]));
    assert!(spent >= Duration::from_millis(250), "{spent:?}");
    assert!(spent < Duration::from_secs(2), "{spent:?}");
}

#[test]
fn a_failed_address_is_followed_at_once() {
    let (won, tried, spent) = race(&[2, 3]);
    assert_eq!((won.unwrap(), tried), (3, vec![2, 3]));
    assert!(spent < Duration::from_millis(200), "{spent:?}");
    let (won, tried, _) = race(&[2, 2]);
    assert_eq!(won.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(tried, [2, 2]);
    assert!(race(&[]).0.is_err());
}
