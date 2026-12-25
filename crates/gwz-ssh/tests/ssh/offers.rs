//! What is agreed with servers that are old, slow or say why they refuse.

use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, Choice, Connector, FailureKind, Service};
use gwz_connect_testkit::Step;
use gwz_ssh::{Limits, Settings, Ssh};
use russh::{Preferred, cipher, kex, mac};
use tokio::net::{TcpSocket, TcpStream};
use tokio::runtime::Runtime;
use tokio::time::timeout;

use crate::far::stand_in::Mood;
use crate::far::{Act, At, Conduct, Far, address, context, fails, open};

fn silent_for(time: Duration) -> Limits {
    Limits {
        silence: Some(time),
        ..Limits::default()
    }
}

fn good(name: &str) -> Far {
    Far::new(name, Mood::Signs, |_, _| Vec::new())
}

/// 1.0.22 signs in to each of these too, and to none of the last three.
#[test]
fn a_server_that_knows_only_one_way_is_understood() {
    let far = good("ways");
    let knows = |preferred: Preferred| {
        far.serve(move || Conduct {
            knows: Some(preferred.clone()),
            ..Conduct::new(At::Never, Act::Hang)
        })
    };
    let exchange = |name: kex::Name| Preferred {
        kex: vec![name].into(),
        ..Preferred::DEFAULT
    };
    let code = |cipher: cipher::Name, mac: mac::Name| Preferred {
        cipher: vec![cipher].into(),
        mac: vec![mac].into(),
        ..Preferred::DEFAULT
    };
    for name in [
        kex::MLKEM768X25519_SHA256,
        kex::MLKEM768NISTP256_SHA256,
        kex::MLKEM1024NISTP384_SHA384,
        kex::CURVE25519,
        kex::CURVE25519_PRE_RFC_8731,
        kex::ECDH_SHA2_NISTP256,
        kex::ECDH_SHA2_NISTP384,
        kex::ECDH_SHA2_NISTP521,
        kex::DH_G14_SHA256,
        kex::DH_G16_SHA512,
        kex::DH_G18_SHA512,
    ] {
        let port = knows(exchange(name));
        let opened = open(&far.connector(), &context(), &address(port, "/r"));
        assert!(opened.is_ok(), "{name:?}: {:?}", opened.err());
    }
    for (cipher, mac) in [
        (cipher::CHACHA20_POLY1305, mac::HMAC_SHA256),
        (cipher::AES_256_GCM, mac::HMAC_SHA256),
        (cipher::AES_128_GCM, mac::HMAC_SHA256),
        (cipher::AES_256_CTR, mac::HMAC_SHA256),
        (cipher::AES_192_CTR, mac::HMAC_SHA512),
        (cipher::AES_128_CTR, mac::HMAC_SHA256_ETM),
        (cipher::AES_128_CTR, mac::HMAC_SHA512_ETM),
    ] {
        let port = knows(code(cipher, mac));
        let opened = open(&far.connector(), &context(), &address(port, "/r"));
        assert!(opened.is_ok(), "{cipher:?} {mac:?}: {:?}", opened.err());
    }
    for old in [
        exchange(kex::DH_G14_SHA1),
        exchange(kex::DH_GEX_SHA1),
        code(cipher::AES_128_CTR, mac::HMAC_SHA1),
    ] {
        let failure = fails(&far.connector(), &address(knows(old), "/r"));
        assert_eq!(failure.kind(), FailureKind::Protocol);
        assert!(failure.to_string().contains("too old"), "{failure}");
    }
}

/// The system does not answer for a program that leaves too many connections waiting.
#[test]
fn a_host_that_does_not_take_the_connection_is_given_up_after_the_limit() {
    const LIMIT: Duration = Duration::from_millis(300);
    let mut waiting = Vec::new();
    let runtime = Runtime::new().unwrap();
    let filled = runtime.block_on(async {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let full = socket.listen(1).unwrap();
        let place = full.local_addr().unwrap();
        loop {
            match timeout(LIMIT, TcpStream::connect(place)).await {
                Ok(Ok(stream)) if waiting.len() < 500 => waiting.push(stream),
                Err(_) => return Ok((full, place)),
                taken => return Err(taken),
            }
        }
    });
    let (_full, place) = match filled {
        Ok(filled) => filled,
        Err(taken) => return println!("not run: this system does not stay silent: {taken:?}"),
    };
    let far = good("backlog");
    let connector = Ssh::new(Settings {
        limits: silent_for(LIMIT),
        ..far.settings()
    });
    let started = Instant::now();
    let failure = fails(&connector, &address(place.port(), "/r"));
    let spent = started.elapsed();
    assert_eq!(failure.kind(), FailureKind::TimedOut, "{failure}");
    assert!(failure.to_string().contains("the host did not answer"));
    assert!(spent >= LIMIT && spent < LIMIT * 4, "{spent:?}");
}

/// With no deadline in the call. The limit is also kept by a host that accepts.
#[test]
fn a_host_that_does_not_answer_is_given_up_after_the_limit() {
    const LIMIT: Duration = Duration::from_millis(300);
    let far = good("limit-of-time");
    let connector = Ssh::new(Settings {
        limits: silent_for(LIMIT),
        ..far.settings()
    });
    for at in [At::Accept, At::Greeting] {
        let port = far.stops(at, Act::Hang);
        let started = Instant::now();
        let context = CallContext::new(Cancel::new(), None);
        let failure = open(&connector, &context, &address(port, "/r"))
            .map(drop)
            .unwrap_err();
        let spent = started.elapsed();
        assert_eq!(failure.kind(), FailureKind::TimedOut, "{at:?}");
        assert!(failure.to_string().contains("did not answer in time"));
        assert!(spent >= LIMIT && spent < LIMIT * 4, "{at:?}: {spent:?}");
        assert_eq!(failure.report().unwrap().attempts, 1);
    }
    // The call's own deadline is not taken for the host's, also on a used connection.
    let port = far.serve(|| Conduct {
        from: 2,
        ..Conduct::new(At::Channel, Act::Hang)
    });
    let mut first = open(&connector, &context(), &address(port, "/r")).unwrap();
    first.finish(&context()).unwrap();
    for port in [port, far.stops(At::Accept, Act::Hang)] {
        let soon = CallContext::new(Cancel::new(), Some(Instant::now() + LIMIT / 3));
        let failure = open(&connector, &soon, &address(port, "/r")).map(drop);
        let text = failure.unwrap_err().to_string();
        assert!(text.contains("ran out of time"), "{text}");
    }
}

/// L12: a limit on connecting does not run while the borrower is in the queue.
#[test]
fn waiting_for_a_place_is_not_connecting() {
    let far = Far::new("queue", Mood::Signs, |_, _| vec![Step::Open, Step::Hang]);
    let port = far.stops(At::Never, Act::Hang);
    let limit = Duration::from_millis(500);
    let connector = Ssh::new(Settings {
        limits: silent_for(limit),
        ..far.settings()
    });
    let held = open(&connector, &context(), &address(port, "/r")).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(limit * 3);
            drop(held);
        });
        let next = open(&connector, &context(), &address(port, "/r")).unwrap();
        assert!(next.report().waiting > limit * 2);
    });
}

/// As 1.0.22, which shows what comes instead of an answer, whatever the status says.
#[test]
fn a_refusal_shows_the_servers_words() {
    let far = good("words");
    for (words, status, shown) in [
        (
            "ERROR: Repository not found.\r\nfatal: \x1b[31mno\n",
            1,
            Some("The server said: ERROR: Repository not found. fatal: [31mno"),
        ),
        ("not for you\n", 0, Some("The server said: not for you")),
        ("", 1, Some("may not exist, or not be open to the key")),
        ("", 0, None),
    ] {
        let port = far.serve(move || Conduct {
            words,
            status,
            ..Conduct::new(At::Never, Act::Hang)
        });
        for service in [Service::UploadPackList, Service::ReceivePackList] {
            let connector = far.connector();
            let opened = connector.open(
                &context(),
                &address(port, "/r"),
                service,
                &Choice::default(),
            );
            let mut exchange = opened.unwrap();
            let read = exchange.read(&context(), &mut [0; 64]);
            let Some(shown) = shown else {
                assert_eq!(read.unwrap(), 0);
                continue;
            };
            let failure = read.unwrap_err();
            assert_eq!(failure.kind(), FailureKind::ServerRefused);
            assert!(failure.to_string().contains(shown), "{failure}");
            let hidden = format!("{failure:?} {:?}", exchange.report());
            assert!(!hidden.contains("found"), "{hidden}");
        }
    }
}

/// Words beside an answer are not a failure.
#[test]
fn words_beside_an_answer_do_no_harm() {
    let far = Far::new("beside", Mood::Signs, |_, _| {
        vec![Step::Open, Step::Answer(b"list".into())]
    });
    let port = far.serve(|| Conduct {
        words: "welcome",
        ..Conduct::new(At::Never, Act::Hang)
    });
    let mut exchange = open(&far.connector(), &context(), &address(port, "/r")).unwrap();
    assert_eq!(exchange.read(&context(), &mut [0; 64]).unwrap(), 4);
    assert_eq!(exchange.read(&context(), &mut [0; 64]).unwrap(), 0);
    exchange.finish(&context()).unwrap();
}
