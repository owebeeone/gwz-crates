//! Requests of more than 1 MiB, which are sent while the caller writes them.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Exchange, Failure, FailureKind, Service,
};
use gwz_http::{Http, Limits};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::far::{
    HOST, Mode, address, context, good, open, raw, read_all, serve, settings, trusted,
};
use crate::guard::push;

const MIB: usize = 1 << 20;

fn body(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at / 7 % 251) as u8).collect()
}

#[test]
fn up_to_a_mebibyte_has_its_length_and_more_goes_in_chunks() {
    let server = serve(Mode::Plain, good);
    let connector = Http::new(settings(None, Limits::default()));
    for (length, part, chunked) in [
        (MIB, 7_000, false),
        (MIB + 1, 7_000, true),
        (3 * MIB, 3 * MIB, true),
        (MIB + 5000, 1, true),
    ] {
        let part = if part == 1 { 997 } else { part };
        let before = server.seen.requests().len();
        let sent = body(length);
        let answer = push(&connector, &server.address("a"), &sent, part).unwrap();
        assert_eq!(answer[4..], sent[..]);
        let requests = server.seen.requests().split_off(before);
        let last = requests.last().unwrap();
        assert_eq!(last.body, sent);
        assert_eq!(requests.len(), 1 + usize::from(chunked));
        let kind = chunked.then_some("chunked");
        assert_eq!(last.header("transfer-encoding"), kind);
        assert_eq!(last.header("content-length").is_none(), chunked);
    }
}

#[test]
fn a_connection_does_not_serve_again_after_a_long_request() {
    let server = serve(Mode::Plain, good);
    let connector = Http::new(settings(None, Limits::default()));
    push(&connector, &server.address("a"), &body(2 * MIB), MIB).unwrap();
    assert_eq!(server.seen.connections(), 1);
    push(&connector, &server.address("a"), b"refs", 4).unwrap();
    assert_eq!(server.seen.connections(), 2);
}

#[test]
fn a_long_push_that_git_does_not_read_is_sent_whole() {
    let server = serve(Mode::Plain, good);
    let connector = Http::new(settings(None, Limits::default()));
    let sent = body(2 * MIB);
    let mut exchange = open(&connector, &server.address("a"), Service::ReceivePack).unwrap();
    exchange.write(&context(), &sent).unwrap();
    exchange.finish(&context()).unwrap();
    assert_eq!(server.seen.requests().last().unwrap().body, sent);
}

#[test]
fn a_long_request_that_is_given_up_never_ends() {
    let server = serve(Mode::Plain, good);
    let connector = Http::new(settings(None, Limits::default()));
    let mut exchange = open(&connector, &server.address("a"), Service::ReceivePack).unwrap();
    exchange.write(&context(), &body(2 * MIB)).unwrap();
    drop(exchange);
    server.seen.quiet();
    // The request of nothing, and no whole one.
    assert_eq!(server.seen.requests().len(), 1);
}

/// What a server of one push does with it once it has the head.
type Then = dyn Fn(&mut dyn ReadWrite) + Send + Sync;

pub trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn head(stream: &mut dyn ReadWrite) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    Some(head)
}

/// Answers the request of nothing, and then does `then` with the long one.
fn long_push(tls: Option<Arc<ServerConfig>>, then: Arc<Then>) -> u16 {
    let serve = move |stream: &mut dyn ReadWrite| {
        let probe = head(stream).unwrap();
        assert!(probe.starts_with(b"POST "));
        stream.read_exact(&mut [0; 4]).unwrap();
        let answer = "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-receive-pack-result\r\n\
                      Content-Length: 0\r\n\r\n";
        stream.write_all(answer.as_bytes()).unwrap();
        stream.flush().unwrap();
        if head(stream).is_some() {
            then(stream);
        }
    };
    let (port, _) = raw(move |mut socket: TcpStream| match &tls {
        None => serve(&mut socket),
        Some(config) => {
            let session = ServerConnection::new(Arc::clone(config)).unwrap();
            serve(&mut StreamOwned::new(session, socket));
        }
    });
    port
}

#[test]
fn a_refusal_before_the_end_of_a_request_is_told_as_itself() {
    let trust = trusted("early");
    for (secure, after) in [(false, 0), (false, 6 * MIB), (true, 0), (true, 6 * MIB)] {
        let then: Arc<Then> = Arc::new(move |stream: &mut dyn ReadWrite| {
            let mut left = after;
            let mut some = vec![0; 16 * 1024];
            while left > 0 {
                let Ok(count @ 1..) = stream.read(&mut some) else {
                    return;
                };
                left = left.saturating_sub(count);
            }
            let answer = "HTTP/1.1 413 x\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\
                          Connection: close\r\n\r\ntoo big";
            let _ = stream.write_all(answer.as_bytes());
            let _ = stream.flush();
            // It closes at once, with what it has not read. Windows then throws away an
            // answer that has arrived, so there the server reads on, as most do.
            let mut left = if cfg!(windows) { MIB } else { 0 };
            while left > 0 {
                let Ok(count @ 1..) = stream.read(&mut some) else {
                    return;
                };
                left = left.saturating_sub(count);
            }
        });
        let tls = secure.then(|| trust.server.clone());
        let scheme = if secure { "https" } else { "http" };
        let port = long_push(tls, then);
        let to = address(&format!("{scheme}://{HOST}:{port}/a"));
        let connector = Http::new(settings(Some(&trust.file), Limits::default()));
        let failure = push(&connector, &to, &body(16 * MIB), 1 << 16).unwrap_err();
        assert_eq!(
            (failure.kind(), failure.to_string()),
            (
                FailureKind::ServerRefused,
                "the server refused the request with status 413. The server said: too big"
                    .to_owned()
            ),
            "secure={secure} after={after}"
        );
    }
}

/// What a server says about a push that it gave up, as Git's report.
const REPORT: &[&str] = &[
    "unpack index-pack abnormal exit\n",
    "ng refs/heads/main no\n",
];

/// Answers with `end` in its head and all of [`REPORT`] in chunks after a part of the
/// push, ends its side, and reads for a while what still comes, as servers do.
fn gives_up(end: &'static str) -> impl Fn(TcpStream) + Send + Sync {
    move |mut socket| {
        if head(&mut socket).is_none() {
            return;
        }
        socket.read_exact(&mut [0; 4]).unwrap();
        let kind = "Content-Type: application/x-git-receive-pack-result\r\n";
        let probed = format!("HTTP/1.1 200 OK\r\n{kind}Content-Length: 0\r\n\r\n");
        socket.write_all(probed.as_bytes()).unwrap();
        if head(&mut socket).is_none() {
            return;
        }
        socket.read_exact(&mut vec![0; 2 * MIB]).unwrap();
        let start = format!("HTTP/1.1 200 OK\r\n{kind}{end}Transfer-Encoding: chunked\r\n\r\n");
        let chunks = REPORT
            .iter()
            .map(|part| format!("{:x}\r\n{part}\r\n", part.len()));
        let answer = start + &chunks.collect::<String>() + "0\r\n\r\n";
        socket.write_all(answer.as_bytes()).unwrap();
        let _ = socket.shutdown(Shutdown::Write);
        let mut left = MIB;
        while left > 0 {
            let Ok(count @ 1..) = socket.read(&mut [0; 16 * 1024]) else {
                return;
            };
            left = left.saturating_sub(count);
        }
    }
}

#[test]
fn a_report_before_the_end_of_a_push_is_there_to_be_read() {
    for end in ["Connection: close\r\n", ""] {
        let (port, _) = raw(gives_up(end));
        let to = address(&format!("http://{HOST}:{port}/a"));
        let connector = Http::new(settings(None, Limits::default()));
        let sent = body(32 * MIB);
        for read in [true, false] {
            let mut exchange = open(&connector, &to, Service::ReceivePack).unwrap();
            for part in sent.chunks(1 << 16) {
                exchange.write(&context(), part).unwrap();
            }
            if read {
                let report = read_all(&mut *exchange).unwrap();
                assert_eq!(report, REPORT.concat().as_bytes(), "{end:?}");
            }
            // Whatever it said, it did not have the push.
            let failure = exchange.finish(&context()).unwrap_err();
            assert_eq!(failure.kind(), FailureKind::ConnectionLost, "{failure}");
        }
    }
}

/// How many bytes `write` takes before it stops, for a server that reads no more.
fn taken(exchange: &mut dyn Exchange, context: &CallContext) -> (usize, Failure) {
    let part = vec![b'x'; 1 << 16];
    let mut taken = 0;
    loop {
        match exchange.write(context, &part) {
            Ok(()) => taken += part.len(),
            Err(failure) => return (taken, failure),
        }
        assert!(taken < 100 * MIB, "a write never waits for the server");
    }
}

#[test]
fn a_write_waits_for_the_server_and_keeps_little() {
    let (release, held) = channel::<()>();
    let held = std::sync::Mutex::new(held);
    let then: Arc<Then> = Arc::new(move |_: &mut dyn ReadWrite| {
        let _ = held.lock().unwrap().recv();
    });
    let port = long_push(None, then);
    let to = address(&format!("http://{HOST}:{port}/a"));
    let limits = Limits {
        silence: Some(Duration::from_secs(1)),
        ..Limits::default()
    };
    let connector = Http::new(settings(None, limits));
    let mut exchange = open(&connector, &to, Service::ReceivePack).unwrap();
    let (count, failure) = taken(&mut *exchange, &context());
    assert_eq!(failure.kind(), FailureKind::TimedOut, "{failure}");
    // What is held, and what the system takes for a socket.
    assert!(count < 32 * MIB, "{count}");
    drop(release);
}

#[test]
fn a_cancel_returns_at_once_while_a_write_waits() {
    let then: Arc<Then> = Arc::new(|_: &mut dyn ReadWrite| thread::sleep(Duration::from_secs(20)));
    let port = long_push(None, then);
    let to = address(&format!("http://{HOST}:{port}/a"));
    let limits = Limits {
        silence: None,
        ..Limits::default()
    };
    let connector = Http::new(settings(None, limits));
    let cancel = Cancel::new();
    let call = CallContext::new(cancel.clone(), None);
    let mut exchange = connector
        .open(&call, &to, Service::ReceivePack, &Choice::default())
        .unwrap();
    let cancelling = thread::spawn(move || {
        thread::sleep(Duration::from_millis(700));
        let at = Instant::now();
        cancel.cancel();
        at
    });
    let (_, failure) = taken(&mut *exchange, &call);
    let took = cancelling.join().unwrap().elapsed();
    assert_eq!(failure.kind(), FailureKind::Cancelled, "{failure}");
    assert!(took < Duration::from_millis(200), "{took:?}");
}

#[test]
fn a_server_that_goes_in_the_middle_is_a_lost_connection() {
    let then: Arc<Then> = Arc::new(|stream: &mut dyn ReadWrite| {
        let _ = stream.read(&mut [0; 100]);
    });
    let port = long_push(None, then);
    let to = address(&format!("http://{HOST}:{port}/a"));
    let connector = Http::new(settings(None, Limits::default()));
    let failure = push(&connector, &to, &body(32 * MIB), 1 << 16).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::ConnectionLost, "{failure}");
}

#[test]
fn an_answer_that_begins_early_is_read_when_the_request_has_ended() {
    // As git http-backend does: the head comes before the request has been read.
    let then: Arc<Then> = Arc::new(|stream: &mut dyn ReadWrite| {
        let answer = "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-receive-pack-result\r\n\
                      Transfer-Encoding: chunked\r\n\r\n";
        stream.write_all(answer.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut tail = Vec::new();
        let mut some = vec![0; 16 * 1024];
        while !tail.ends_with(b"\r\n0\r\n\r\n") {
            let Ok(count @ 1..) = stream.read(&mut some) else {
                return;
            };
            tail.extend_from_slice(&some[..count]);
            tail.drain(..tail.len().saturating_sub(16));
        }
        let _ = stream.write_all(b"2\r\nok\r\n0\r\n\r\n");
    });
    let port = long_push(None, then);
    let to = address(&format!("http://{HOST}:{port}/a"));
    let connector = Http::new(settings(None, Limits::default()));
    let mut exchange = open(&connector, &to, Service::ReceivePack).unwrap();
    for part in body(8 * MIB).chunks(1 << 16) {
        exchange.write(&context(), part).unwrap();
    }
    assert_eq!(read_all(&mut *exchange).unwrap(), b"ok");
    exchange.finish(&context()).unwrap();
}
