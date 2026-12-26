//! Cancel, silence and the limit on connecting, wherever a call waits.

use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, Choice, Connector, Failure, FailureKind, Service};
use gwz_git_url::Address;
use gwz_http::{Http, Limits};
use socket2::{Domain, Socket, Type};

use crate::far::{
    Act, HOST, LIST, Mode, Server, address, chunk, connector, context, good, head, list, open, raw,
    read_all, serve, settings, trusted,
};

/// A port whose connections are never answered: its queue is full. Kept for as long as
/// what is returned lives. `None` where the system does not leave them unanswered.
fn unanswering() -> Option<(Address, Socket, Vec<TcpStream>)> {
    let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    let any: SocketAddr = (std::net::Ipv4Addr::LOCALHOST, 0).into();
    listener.bind(&any.into()).unwrap();
    // Not 0: macOS takes that for its largest.
    listener.listen(1).unwrap();
    let place = listener.local_addr().unwrap().as_socket().unwrap();
    let mut queued = Vec::new();
    for _ in 0..16 {
        let started = Instant::now();
        match TcpStream::connect_timeout(&place, Duration::from_millis(300)) {
            Ok(connection) => queued.push(connection),
            Err(_) if started.elapsed() < Duration::from_millis(250) => return None,
            Err(_) => {
                let text = format!("http://{place}/r");
                return Some((address(&text), listener, queued));
            }
        }
    }
    None
}

/// Where a server goes silent: at the handshake, before a head, or within an answer.
fn silent(at: &str, mode: Mode) -> Server {
    let middle = at == "middle";
    serve(mode, move |_| match middle {
        true => vec![head(LIST), chunk(b"li"), Act::Hang],
        false => vec![Act::Hang],
    })
}

/// Opens a list and reads it to its end.
fn whole(connector: &Http, context: &CallContext, address: &Address) -> Result<(), Failure> {
    let mut exchange = connector.open(
        context,
        address,
        Service::UploadPackList,
        &Choice::default(),
    )?;
    while exchange.read(context, &mut [0; 64])? > 0 {}
    Ok(())
}

/// `name` is the test's own: its folder of certificates goes with it.
fn connector_for(name: &str, limits: Limits) -> (Http, Box<dyn std::any::Any>) {
    let trust = trusted(name);
    (
        Http::new(settings(Some(&trust.file), limits)),
        Box::new(trust),
    )
}

#[test]
fn cancel_ends_a_call_at_once_and_leaves_no_socket() {
    let trust = trusted("stops-cancel");
    let mute = serve(Mode::Mute, |_| Vec::new());
    let mut cases = vec![("tls", mute.address("r"), Some(mute))];
    for at in ["headers", "middle"] {
        for mode in [Mode::Plain, Mode::Tls(trust.server.clone())] {
            let server = silent(at, mode);
            cases.push((at, server.address("r"), Some(server)));
        }
    }
    let hanging = unanswering();
    match &hanging {
        Some((address, _, _)) => cases.push(("connect", address.clone(), None)),
        None => println!("skipped: this system does not leave a connection unanswered"),
    }
    // The server's own certificates are those of `trust` here.
    let connector = Http::new(settings(Some(&trust.file), Limits::default()));
    for (at, address, server) in &cases {
        let cancel = Cancel::new();
        let context = CallContext::new(cancel.clone(), None);
        let due = Instant::now() + Duration::from_millis(100);
        let failure = thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(due.saturating_duration_since(Instant::now()));
                cancel.cancel();
            });
            whole(&connector, &context, address).unwrap_err()
        });
        let late = Instant::now().saturating_duration_since(due);
        assert_eq!(failure.kind(), FailureKind::Cancelled, "{at}: {failure}");
        assert!(late < Duration::from_millis(200), "{at}: {late:?}");
        if let Some(server) = server {
            server.seen.quiet();
        }
    }
}

#[test]
fn a_silent_server_is_given_up_on_at_every_stage() {
    let limit = Duration::from_millis(400);
    let limits = Limits {
        silence: Some(limit),
        ..Limits::default()
    };
    let (connector, _files) = connector_for("stops-client-silent", limits);
    let trust = trusted("stops-silence");
    let connector_of_trust = Http::new(settings(Some(&trust.file), limits));
    let mute = serve(Mode::Mute, |_| Vec::new());
    let mut cases = vec![("tls", mute.address("r"), Some(mute), &connector)];
    for at in ["headers", "middle"] {
        let server = silent(at, Mode::Plain);
        cases.push((at, server.address("r"), Some(server), &connector));
        let server = silent(at, Mode::Tls(trust.server.clone()));
        cases.push((at, server.address("r"), Some(server), &connector_of_trust));
    }
    let hanging = unanswering();
    if let Some((address, _, _)) = &hanging {
        cases.push(("connect", address.clone(), None, &connector));
    }
    for (at, address, server, connector) in &cases {
        let started = Instant::now();
        let context = CallContext::new(Cancel::new(), Some(started + Duration::from_secs(10)));
        let failure = whole(connector, &context, address).unwrap_err();
        let spent = started.elapsed();
        assert_eq!(failure.kind(), FailureKind::TimedOut, "{at}: {failure}");
        assert!(failure.to_string().contains("silent"), "{at}: {failure}");
        assert!(spent >= limit && spent < limit * 4, "{at}: {spent:?}");
        if let Some(server) = server {
            server.seen.quiet();
        }
    }
}

/// Bytes that keep coming are no silence, however long one call has to wait: here for
/// a head that arrives in pieces.
#[test]
fn a_slow_answer_is_not_a_silent_one() {
    let server = serve(Mode::Plain, |_| {
        let Act::Send(head) = head(LIST) else {
            return Vec::new();
        };
        let mut acts = Vec::new();
        for piece in head.chunks(head.len().div_ceil(6)) {
            acts.push(Act::Send(piece.to_vec()));
            acts.push(Act::Pause(Duration::from_millis(150)));
        }
        acts.push(Act::Send(b"0\r\n\r\n".to_vec()));
        acts
    });
    let limits = Limits {
        silence: Some(Duration::from_millis(400)),
        ..Limits::default()
    };
    let (connector, _files) = connector_for("stops-client-second", limits);
    let started = Instant::now();
    whole(&connector, &crate::far::context(), &server.address("r")).unwrap();
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[test]
fn connecting_has_a_limit_also_without_one_on_silence() {
    let limits = Limits {
        silence: None,
        connect: Duration::from_millis(500),
        ..Limits::default()
    };
    let (connector, _files) = connector_for("stops-client-third", limits);
    let mute = serve(Mode::Mute, |_| Vec::new());
    let mut cases = vec![mute.address("r")];
    let hanging = unanswering();
    cases.extend(hanging.iter().map(|(address, _, _)| address.clone()));
    for address in cases {
        let started = Instant::now();
        let context = CallContext::new(Cancel::new(), Some(started + Duration::from_secs(10)));
        let failure = whole(&connector, &context, &address).unwrap_err();
        let spent = started.elapsed();
        assert_eq!(failure.kind(), FailureKind::TimedOut, "{failure}");
        assert!(failure.to_string().contains("too long"), "{failure}");
        assert!(spent < Duration::from_secs(3), "{spent:?}");
    }
    mute.seen.quiet();
}

/// The name has an address of each family on most systems, and only one is served.
#[test]
fn a_host_with_a_dead_first_address_is_reached() {
    let server = serve(Mode::Plain, crate::far::good);
    let text = format!("http://localhost:{}/r", server.port);
    let connector = Http::new(settings(None, Limits::default()));
    let started = Instant::now();
    whole(&connector, &crate::far::context(), &address(&text)).unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
}

/// Runs `call` on a thread of its own, so that one that never returns fails the test.
fn returns<T: Send + 'static>(within: Duration, call: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, answer) = mpsc::channel();
    thread::spawn(move || done.send(call()));
    answer.recv_timeout(within).expect("the call returns")
}

#[test]
fn a_server_that_never_stops_sending_heads_does_not_hold_a_call() {
    let server = serve(Mode::Plain, |_| {
        let heads = "HTTP/1.1 100 Continue\r\n\r\n".repeat(2000);
        vec![Act::Flood(heads.into_bytes())]
    });
    let address = server.address("r");
    let late = returns(Duration::from_secs(5), move || {
        let due = Instant::now() + Duration::from_millis(300);
        let context = CallContext::new(Cancel::new(), Some(due));
        let failure = whole(&connector(None), &context, &address).unwrap_err();
        assert_eq!(failure.kind(), FailureKind::TimedOut, "{failure}");
        Instant::now().saturating_duration_since(due)
    });
    assert!(late < Duration::from_millis(200), "{late:?}");
    server.seen.quiet();
}

/// Small parts that keep coming: neither the end of an answer nor the words of a
/// refusal are waited for longer for that.
#[test]
fn a_trickle_does_not_hold_what_is_read_out() {
    for status in ["200 OK", "404 x"] {
        let kind = match status {
            "200 OK" => LIST,
            _ => "text/plain",
        };
        let server = serve(Mode::Plain, move |_| {
            let head = format!("HTTP/1.1 {status}\r\nContent-Type: {kind}\r\n");
            let mut acts = vec![Act::Send(
                format!("{head}Transfer-Encoding: chunked\r\n\r\n").into_bytes(),
            )];
            acts.push(chunk(b"list"));
            for _ in 0..100 {
                acts.push(Act::Pause(Duration::from_millis(60)));
                acts.push(chunk(b"x"));
            }
            acts
        });
        let address = server.address("r");
        returns(Duration::from_secs(3), move || {
            let connector = connector(None);
            let mut exchange = open(&connector, &address, Service::UploadPackList).unwrap();
            match exchange.read(&context(), &mut [0; 4]) {
                Ok(_) => exchange.finish(&context()).unwrap(),
                Err(failure) => assert_eq!(failure.kind(), FailureKind::ServerRefused),
            }
        });
    }
}

#[test]
fn a_connect_limit_without_an_end_is_none() {
    let server = serve(Mode::Plain, good);
    let limits = Limits {
        connect: Duration::MAX,
        ..Limits::default()
    };
    let connector = Http::new(settings(None, limits));
    list(&connector, &server.address("r")).unwrap();
}

/// What has not left the machine when a request is given up never does.
#[test]
fn a_cancelled_request_is_not_delivered() {
    let (tell, told) = mpsc::channel();
    let tell = std::sync::Mutex::new(tell);
    let (port, _) = raw(move |mut socket| {
        // Takes nothing until the client has given up.
        thread::sleep(Duration::from_millis(800));
        let mut some = vec![0; 2 << 20];
        let there = socket.peek(&mut some).unwrap_or(0);
        let mut got = 0;
        while let Ok(count @ 1..) = socket.read(&mut some) {
            got += count;
        }
        let _ = tell.lock().unwrap().send((there, got));
    });
    let connector = connector(None);
    let cancel = Cancel::new();
    let context = CallContext::new(cancel.clone(), None);
    let target = address(&format!("http://{HOST}:{port}/r"));
    let mut push = open(&connector, &target, Service::ReceivePack).unwrap();
    push.write(&context, &vec![7; 1 << 20]).unwrap();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        cancel.cancel();
    });
    let failure = push.read(&context, &mut [0; 9]).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::Cancelled, "{failure}");
    drop(push);
    let (there, got) = told.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(got <= there, "{got} of which {there} had arrived");
}

#[test]
fn the_time_between_two_calls_is_not_silence() {
    let server = serve(Mode::Plain, |_| {
        vec![
            head(LIST),
            chunk(b"li"),
            Act::Pause(Duration::from_millis(900)),
            chunk(b"st"),
            Act::Send(b"0\r\n\r\n".to_vec()),
        ]
    });
    let limits = Limits {
        silence: Some(Duration::from_millis(500)),
        ..Limits::default()
    };
    let connector = Http::new(settings(None, limits));
    let address = server.address("r");
    let mut exchange = open(&connector, &address, Service::UploadPackList).unwrap();
    assert_eq!(exchange.read(&context(), &mut [0; 9]).unwrap(), 2);
    thread::sleep(Duration::from_millis(700));
    assert_eq!(read_all(&mut *exchange).unwrap(), b"st");
}

/// The hooks of a server may be quiet for long while a push ends, but not for ever.
#[test]
fn the_end_of_a_push_has_a_limit_of_its_own() {
    let push = |work, end: fn() -> Act| {
        let server = serve(Mode::Plain, move |_| {
            vec![
                head("application/x-git-receive-pack-result"),
                chunk(b"ok"),
                Act::Pause(Duration::from_millis(500)),
                end(),
            ]
        });
        let limits = Limits {
            silence: Some(Duration::from_millis(200)),
            work,
            ..Limits::default()
        };
        let connector = Http::new(settings(None, limits));
        let address = server.address("r");
        let mut push = open(&connector, &address, Service::ReceivePack).unwrap();
        push.write(&context(), b"refs").unwrap();
        push.finish(&context())
    };
    let ends = || Act::Send(b"0\r\n\r\n".to_vec());
    push(Duration::from_secs(10), ends).unwrap();
    let failure = push(Duration::from_millis(800), || Act::Hang).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::TimedOut, "{failure}");
    assert!(failure.to_string().contains("did not end"), "{failure}");
}
