use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpSocket, TcpStream};

use super::reach;

const HERE: &str = "127.0.0.1:0";

/// A place that does not answer, as long as what comes with it lives. On Windows it
/// refuses instead, after a time.
async fn dead() -> (SocketAddr, TcpListener, Vec<TcpStream>) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(HERE.parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let place = listener.local_addr().unwrap();
    let mut guests = Vec::new();
    let limit = Duration::from_millis(300);
    while let Ok(Ok(guest)) = tokio::time::timeout(limit, TcpStream::connect(place)).await {
        guests.push(guest);
    }
    (place, listener, guests)
}

#[tokio::test]
async fn an_address_that_does_not_answer_costs_little() {
    let (silent, _listener, _guests) = dead().await;
    let good = TcpListener::bind(HERE).await.unwrap();
    let good = good.local_addr().unwrap();
    for places in [vec![silent, silent, good], vec![good, silent], vec![good]] {
        let started = Instant::now();
        let socket = reach(places.clone().into_iter()).await.unwrap();
        assert_eq!(socket.peer_addr().unwrap(), good);
        let spent = started.elapsed();
        assert!(spent < Duration::from_millis(1500), "{places:?}: {spent:?}");
    }
}

#[tokio::test]
async fn one_that_refuses_costs_nothing_and_all_of_them_fail() {
    // Nothing listens there, and the system gives the port to no other test.
    let refuses = SocketAddr::from(([127, 0, 0, 1], 1));
    let good = TcpListener::bind(HERE).await.unwrap();
    let good = good.local_addr().unwrap();
    let socket = reach([refuses, refuses, good].into_iter()).await.unwrap();
    assert_eq!(socket.peer_addr().unwrap(), good);
    let failed = reach([refuses, refuses].into_iter()).await.unwrap_err();
    assert_eq!(failed.kind(), std::io::ErrorKind::ConnectionRefused);
    assert!(reach([].into_iter()).await.is_err());
}
