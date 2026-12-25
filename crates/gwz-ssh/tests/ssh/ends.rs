//! No call outlives its context, and nothing outlives an exchange.

use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, FailureKind};
use gwz_connect_testkit::Step;
use gwz_git_url::Address;
use tokio::net::TcpSocket;

use crate::far::stand_in::Mood;
use crate::far::{Act, At, Far, HOST, address, context, open};

const BEFORE: Duration = Duration::from_millis(300);
const PROMPT: Duration = Duration::from_millis(200);

/// Opens against a silence, which a cancel and then a deadline must end.
fn ends(far: &Far, address: &Address, silence: &str) {
    for (kind, deadline) in [
        (FailureKind::Cancelled, None),
        (FailureKind::TimedOut, Some(BEFORE)),
    ] {
        // A machine under load may be late, but not three times.
        for attempt in 1..=3 {
            let cancel = Cancel::new();
            let due = Instant::now() + BEFORE;
            let context = CallContext::new(cancel.clone(), deadline.map(|_| due));
            let (opened, late) = thread::scope(|scope| {
                if deadline.is_none() {
                    scope.spawn(|| {
                        thread::sleep(BEFORE);
                        cancel.cancel();
                    });
                }
                let opened = open(&far.connector(), &context, address).map(drop);
                (opened, Instant::now().saturating_duration_since(due))
            });
            let failure = opened.expect_err(silence);
            assert_eq!(failure.kind(), kind, "{silence}: {failure}");
            if late <= PROMPT {
                break;
            }
            assert!(attempt < 3, "{silence}: {late:?} late");
        }
    }
    gone(far, silence);
}

/// Waits until the servers have seen the end of every connection.
fn gone(far: &Far, what: &str) {
    let started = Instant::now();
    while far.seen.live.load(Ordering::SeqCst) > 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{what}: a socket is left"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn every_silence_ends_with_the_context() {
    for at in [At::Accept, At::Greeting, At::SignIn, At::Channel, At::Exec] {
        let far = Far::new(&format!("silent-{at:?}"), Mood::Signs, |_, _| Vec::new());
        let port = far.stops(at, Act::Hang);
        ends(&far, &address(port, "/r"), &format!("{at:?}"));
    }
}

#[test]
fn a_silent_agent_ends_with_the_context() {
    for mood in [Mood::Silent, Mood::SilentWhenAskedToSign] {
        let far = Far::new(&format!("{mood:?}"), mood, |_, _| Vec::new());
        let port = far.stops(At::Never, Act::Hang);
        ends(&far, &address(port, "/r"), &format!("{mood:?}"));
        assert_eq!(far.agent.asked.load(Ordering::SeqCst), 2, "{mood:?}");
    }
}

/// A listener with no room left does not answer, as an unreachable host does not.
/// On Windows it refuses instead, which is no silence.
#[test]
fn a_host_that_does_not_answer_ends_with_the_context() {
    let far = Far::new("full", Mood::Signs, |_, _| Vec::new());
    let (listener, guests) = far.block_on(async {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(format!("{HOST}:0").parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let place = listener.local_addr().unwrap();
        let mut guests = Vec::new();
        loop {
            let limit = Duration::from_millis(300);
            let guest = tokio::net::TcpStream::connect(place);
            match tokio::time::timeout(limit, guest).await {
                Ok(Ok(guest)) => guests.push(guest),
                Ok(Err(_)) => return (None, guests),
                Err(_) => return (Some(listener), guests),
            }
        }
    });
    if let Some(listener) = &listener {
        let port = listener.local_addr().unwrap().port();
        ends(&far, &address(port, "/r"), "full");
    }
    drop(guests);
}

/// Wherever it is, a drop returns at once and closes the connection.
#[test]
fn a_dropped_exchange_leaves_nothing() {
    let far = Far::new("drops", Mood::Signs, |address, _| {
        let count = if address.path() == "/busy" { 4000 } else { 1 };
        let mut steps = vec![Step::Open];
        steps.extend((0..count).map(|_| Step::Answer(vec![0; 30_000])));
        steps.push(Step::Hang);
        steps
    });
    let port = far.stops(At::Never, Act::Hang);
    for path in ["/idle", "/busy"] {
        for _ in 0..10 {
            let connector = far.connector();
            let mut exchange = open(&connector, &context(), &address(port, path)).unwrap();
            exchange.read(&context(), &mut [0; 10]).unwrap();
            let dropped = Instant::now();
            drop((exchange, connector));
            let spent = dropped.elapsed();
            assert!(spent < Duration::from_millis(100), "{path}: {spent:?}");
        }
        gone(&far, path);
    }
    no_thread_is_left();
}

cfg_if::cfg_if! {
    if #[cfg(target_os = "linux")] {
        /// The other tests of this process have connections of their own, and pools that
        /// keep them, so that it waits for a moment without any.
        fn no_thread_is_left() {
            let started = Instant::now();
            let named = || {
                let threads = std::fs::read_dir("/proc/self/task").unwrap();
                let names = threads.filter_map(|thread| {
                    std::fs::read_to_string(thread.ok()?.path().join("comm")).ok()
                });
                names.filter(|name| name.trim() == "gwz-ssh").count()
            };
            while named() > 0 {
                assert!(started.elapsed() < Duration::from_secs(300), "a thread is left");
                thread::sleep(Duration::from_millis(1));
            }
        }
    } else {
        /// Told by the sockets alone: each thread closes its own as the last thing.
        fn no_thread_is_left() {}
    }
}
