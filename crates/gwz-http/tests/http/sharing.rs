//! Which exchanges share a connection, and when one is replaced.

use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{Choice, Connector, Service};

use crate::far::{
    Act, LIST, Mode, Server, answer, chunk, connector, context, good, head, list, open, read_all,
    serve, trusted,
};

/// Lists, and then a round of the transfer, under `limit`.
fn member(connector: &gwz_http::Http, server: &Server, limit: usize) -> usize {
    let choice = Choice {
        per_host: NonZeroUsize::new(limit),
        ..Choice::default()
    };
    let mut reused = 0;
    for service in [Service::UploadPackList, Service::UploadPack] {
        let opened = connector.open(&context(), &server.address("r"), service, &choice);
        let mut exchange = opened.expect("a good server");
        if service == Service::UploadPack {
            exchange.write(&context(), b"want").unwrap();
        }
        let expected: &[u8] = match service {
            Service::UploadPack => b"got want",
            _ => b"list",
        };
        assert_eq!(read_all(&mut *exchange).unwrap(), expected);
        exchange.finish(&context()).unwrap();
        reused += usize::from(exchange.report().reused);
    }
    reused
}

#[test]
fn many_members_share_the_connections_and_stay_within_the_limit() {
    let trust = trusted("sharing");
    for (mode, limit) in [
        (Mode::Plain, 8),
        (Mode::Plain, 32),
        (Mode::Tls(trust.server.clone()), 8),
        (Mode::Tls(trust.server.clone()), 32),
    ] {
        let server = serve(mode, |request| {
            // Long enough for them to overlap.
            thread::sleep(Duration::from_millis(20));
            good(request)
        });
        let connector = connector(Some(&trust.file));
        let reused = AtomicUsize::new(0);
        thread::scope(|scope| {
            for _ in 0..32 {
                scope.spawn(|| {
                    let count = member(&connector, &server, limit);
                    reused.fetch_add(count, Ordering::SeqCst);
                });
            }
        });
        let (most, all) = (&server.seen.most, server.seen.connections());
        assert!(most.load(Ordering::SeqCst) <= limit, "{most:?} of {limit}");
        assert!(reused.load(Ordering::SeqCst) >= 32, "{reused:?}, {all}");
        assert_eq!(server.seen.requests().len(), 64);
        drop(connector);
        server.seen.quiet();
    }
}

#[test]
fn a_connection_that_the_server_closed_while_idle_is_replaced_and_nothing_sent_twice() {
    let trust = trusted("idle");
    for mode in [Mode::Plain, Mode::Tls(trust.server.clone())] {
        let server = serve(mode, good);
        let connector = connector(Some(&trust.file));
        list(&connector, &server.address("r")).unwrap();
        for round in 1..=3 {
            server.seen.hang_up();
            thread::sleep(Duration::from_millis(20));
            list(&connector, &server.address("r")).unwrap();
            assert_eq!(server.seen.connections(), round + 1);
        }
        // Also when it dies between the open of a transfer and its first read.
        let address = server.address("r");
        let mut transfer = open(&connector, &address, Service::UploadPack).unwrap();
        transfer.write(&context(), b"want").unwrap();
        server.seen.hang_up();
        thread::sleep(Duration::from_millis(20));
        assert_eq!(read_all(&mut *transfer).unwrap(), b"got want");
        assert_eq!(server.seen.connections(), 5);
        assert_eq!(server.seen.requests().len(), 5);
    }
}

#[test]
fn a_list_is_asked_once_more_and_a_transfer_never() {
    let server = serve(Mode::Plain, |_| vec![Act::Close]);
    let connector = connector(None);
    let lost = list(&connector, &server.address("r")).unwrap_err();
    assert_eq!(
        lost.kind(),
        gwz_connect::FailureKind::ConnectionLost,
        "{lost}"
    );
    assert_eq!(server.seen.requests().len(), 2);
    let address = server.address("r");
    let mut transfer = open(&connector, &address, Service::ReceivePack).unwrap();
    transfer.write(&context(), b"push").unwrap();
    let lost = transfer.read(&context(), &mut [0; 8]).unwrap_err();
    assert_eq!(
        lost.kind(),
        gwz_connect::FailureKind::ConnectionLost,
        "{lost}"
    );
    assert_eq!(server.seen.requests().len(), 3);
}

#[test]
fn part_of_an_answer_is_not_asked_for_again() {
    // Half a head and then the end.
    let server = serve(Mode::Plain, |_| {
        vec![Act::Send(b"HTTP/1.1 200".to_vec()), Act::Close]
    });
    let lost = list(&connector(None), &server.address("r")).unwrap_err();
    assert_eq!(
        lost.kind(),
        gwz_connect::FailureKind::ConnectionLost,
        "{lost}"
    );
    assert_eq!(server.seen.requests().len(), 1);
}

/// What is left of an answer: a little is read out, more or slower closes the connection.
#[test]
fn an_unread_end_of_an_answer_costs_the_connection_only_if_it_is_long_or_slow() {
    for (rest, ends, connections) in [(100, true, 1), (100_000, true, 2), (100, false, 2)] {
        let server = serve(Mode::Plain, move |_| {
            let mut acts = vec![head(LIST), chunk(b"list"), chunk(&vec![b'x'; rest])];
            acts.push(match ends {
                true => Act::Send(b"0\r\n\r\n".to_vec()),
                false => Act::Hang,
            });
            acts
        });
        let connector = connector(None);
        for _ in 0..2 {
            let address = server.address("r");
            let mut exchange = open(&connector, &address, Service::UploadPackList).unwrap();
            assert!(exchange.read(&context(), &mut [0; 4]).unwrap() > 0);
            let started = Instant::now();
            exchange.finish(&context()).unwrap();
            assert!(started.elapsed() < Duration::from_secs(2));
        }
        assert_eq!(server.seen.connections(), connections, "{rest}, {ends}");
    }
}

#[test]
fn a_dropped_exchange_closes_its_connection() {
    let server = serve(Mode::Plain, |_| vec![head(LIST), chunk(b"list"), Act::Hang]);
    let connector = connector(None);
    let exchange = open(&connector, &server.address("r"), Service::UploadPackList).unwrap();
    let started = Instant::now();
    drop(exchange);
    assert!(started.elapsed() < Duration::from_millis(100));
    server.seen.quiet();
}

#[test]
fn a_request_of_more_than_a_mebibyte_is_refused() {
    let server = serve(Mode::Plain, |request| {
        let length = request.body.len().to_string().into_bytes();
        vec![answer(200, &crate::far::result_of(request), &length)]
    });
    let connector = connector(None);
    let address = server.address("r");
    let mut whole = open(&connector, &address, Service::UploadPack).unwrap();
    whole.write(&context(), &vec![0; 1 << 20]).unwrap();
    assert_eq!(read_all(&mut *whole).unwrap(), b"1048576");
    let mut long = open(&connector, &address, Service::UploadPack).unwrap();
    long.write(&context(), &vec![0; 1 << 20]).unwrap();
    let refused = long.write(&context(), b"x").unwrap_err();
    assert_eq!(refused.kind(), gwz_connect::FailureKind::Protocol);
    assert!(
        refused.to_string().contains("too long for now"),
        "{refused}"
    );
    assert_eq!(server.seen.requests().len(), 1);
}

/// The tickets that a server of TLS 1.3 sends after the handshake do not make a new
/// connection look dead.
#[test]
fn a_new_encrypted_connection_carries_the_transfer_it_was_opened_for() {
    let trust = trusted("tickets");
    for wait in [0, 50] {
        let server = serve(Mode::Tls(trust.server.clone()), good);
        let connector = connector(Some(&trust.file));
        let address = server.address("r");
        let mut transfer = open(&connector, &address, Service::UploadPack).unwrap();
        transfer.write(&context(), b"want").unwrap();
        thread::sleep(Duration::from_millis(wait));
        assert_eq!(read_all(&mut *transfer).unwrap(), b"got want");
        assert_eq!(server.seen.connections(), 1, "{wait}");
        assert_eq!(transfer.report().attempts, 1, "{wait}");
    }
}

#[test]
fn a_connection_with_part_of_a_request_left_is_not_used_again() {
    let (port, taken) = crate::far::raw(|mut socket| {
        let mut some = [0; 200];
        let _ = socket.read(&mut some);
        let (kind, body) = match some.starts_with(b"GET ") {
            true => (LIST, "list"),
            false => ("application/x-git-upload-pack-result", "ok"),
        };
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n");
        let _ = write!(socket, "{head}Content-Length: {}\r\n\r\n{body}", body.len());
        // The rest of the request is never taken.
        thread::sleep(Duration::from_secs(20));
    });
    let connector = connector(None);
    let address = crate::far::address(&format!("http://{}:{port}/r", crate::far::HOST));
    let mut transfer = open(&connector, &address, Service::UploadPack).unwrap();
    transfer.write(&context(), &vec![1; 1 << 20]).unwrap();
    assert_eq!(read_all(&mut *transfer).unwrap(), b"ok");
    transfer.finish(&context()).unwrap();
    let started = Instant::now();
    assert_eq!(list(&connector, &address).unwrap(), b"list");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(taken.load(Ordering::SeqCst), 2);
}

#[test]
fn at_most_64_kibibytes_are_read_out_at_the_end() {
    for (rest, connections) in [(60_000, 1), (70_000, 2)] {
        let server = serve(Mode::Plain, move |_| {
            vec![
                head(LIST),
                chunk(b"list"),
                chunk(&vec![b'x'; rest]),
                Act::Send(b"0\r\n\r\n".to_vec()),
            ]
        });
        let connector = connector(None);
        for _ in 0..2 {
            let address = server.address("r");
            let mut exchange = open(&connector, &address, Service::UploadPackList).unwrap();
            assert!(exchange.read(&context(), &mut [0; 4]).unwrap() > 0);
            exchange.finish(&context()).unwrap();
        }
        assert_eq!(server.seen.connections(), connections, "{rest}");
    }
}

/// A program that runs on a runtime of its own may drop the connector there.
#[test]
fn a_connector_may_be_dropped_inside_a_runtime() {
    let server = serve(Mode::Plain, good);
    let connector = connector(None);
    list(&connector, &server.address("r")).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async move { drop(connector) });
    server.seen.quiet();
}

/// After a long request nothing tells whether all of it has left.
#[test]
fn a_connection_serves_again_after_a_request_of_at_most_64_kibibytes() {
    for (length, connections) in [(60_000, 1), (70_000, 2)] {
        let server = serve(Mode::Plain, good);
        let connector = connector(None);
        for _ in 0..2 {
            let address = server.address("r");
            let mut transfer = open(&connector, &address, Service::UploadPack).unwrap();
            transfer.write(&context(), &vec![1; length]).unwrap();
            assert_eq!(read_all(&mut *transfer).unwrap().len(), length + 4);
            transfer.finish(&context()).unwrap();
        }
        assert_eq!(server.seen.connections(), connections, "{length}");
    }
}
