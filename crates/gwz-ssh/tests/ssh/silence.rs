//! L16: the clock for a silent server runs while it owes something, and not else.

use std::sync::Barrier;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{Choice, Connector, Exchange, FailureKind, Service};
use gwz_connect_testkit::Step;
use gwz_ssh::{Limits, Settings, Ssh};

use crate::far::stand_in::Mood;
use crate::far::{Act, At, Conduct, Far, address, context, fails, open};

const SILENCE: Duration = Duration::from_millis(400);

fn within(far: &Far, silence: Option<Duration>, work: Duration) -> Ssh {
    Ssh::new(Settings {
        limits: Limits {
            silence,
            work,
            ..Limits::default()
        },
        ..far.settings()
    })
}

fn push(connector: &Ssh, port: u16) -> Box<dyn Exchange> {
    let place = address(port, "/r");
    let choice = Choice::default();
    let opened = connector.open(&context(), &place, Service::ReceivePackList, &choice);
    opened.unwrap()
}

#[test]
fn a_silent_server_is_given_up_wherever_it_is() {
    let far = Far::new("mute", Mood::Signs, |_, _| {
        vec![Step::Open, Step::Answer(b"list".into()), Step::Hang]
    });
    let connector = within(&far, Some(SILENCE), SILENCE);
    let timely = |started: Instant| {
        let spent = started.elapsed();
        assert!(spent >= SILENCE && spent < SILENCE * 3, "{spent:?}");
    };
    for at in [At::Channel, At::Exec] {
        let port = far.stops(at, Act::Hang);
        let started = Instant::now();
        let failure = fails(&connector, &address(port, "/r"));
        assert_eq!(failure.kind(), FailureKind::TimedOut, "{at:?}: {failure}");
        timely(started);
    }
    let port = far.stops(At::Never, Act::Hang);
    let mut exchange = open(&connector, &context(), &address(port, "/r")).unwrap();
    assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
    let started = Instant::now();
    let failure = exchange.read(&context(), &mut [0; 8]).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::TimedOut);
    assert!(failure.to_string().contains("did not answer in time"));
    timely(started);

    // More than the server has room for, which it does not take.
    let mut exchange = push(&connector, port);
    let started = Instant::now();
    let failure = exchange.write(&context(), &vec![0; 20_000_000]);
    assert_eq!(failure.unwrap_err().kind(), FailureKind::TimedOut);
    timely(started);
}

/// L16a: without a limit, only the call's own end counts.
#[test]
fn no_limit_is_no_limit() {
    let far = Far::new("patient", Mood::Signs, |_, _| {
        vec![
            Step::Open,
            Step::Pause(SILENCE * 2),
            Step::Answer(b"list".into()),
        ]
    });
    let port = far.serve(|| Conduct {
        slow: SILENCE,
        ..Conduct::new(At::Never, Act::Hang)
    });
    let connector = within(&far, None, SILENCE);
    let mut exchange = open(&connector, &context(), &address(port, "/r")).unwrap();
    assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
}

/// Each word and each part begins the time again, however long all of it takes.
#[test]
fn a_slow_server_is_not_a_silent_one() {
    let far = Far::new("drip", Mood::Signs, |_, _| {
        let mut steps = vec![Step::Open];
        for _ in 0..2 {
            steps.push(Step::Pause(SILENCE * 2));
            steps.push(Step::Answer(b"word".into()));
        }
        steps.push(Step::Take);
        steps.push(Step::Answer(b"done".into()));
        steps
    });
    let port = far.serve(|| Conduct {
        drip: SILENCE / 5,
        ..Conduct::new(At::Never, Act::Hang)
    });
    let mut exchange = push(&within(&far, Some(SILENCE), SILENCE), port);
    let started = Instant::now();
    let mut read = 0;
    while read < 8 {
        read += exchange.read(&context(), &mut [0; 8]).unwrap();
    }
    assert!(started.elapsed() > SILENCE * 3);
    // All that the server had room for is still on its way when the last write returns.
    let started = Instant::now();
    exchange.write(&context(), &vec![0; 32_000_000]).unwrap();
    exchange.write(&context(), b"0000").unwrap();
    assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
    let spent = started.elapsed();
    assert!(spent > SILENCE * 2, "{spent:?} is too fast to show it");
}

/// Git reads a whole object before it sends the first byte of it.
#[test]
fn the_time_between_two_calls_is_not_the_servers() {
    let far = Far::new("packs", Mood::Signs, |_, _| {
        let answer = |text: &[u8]| Step::Answer(text.into());
        vec![Step::Open, answer(b"list"), Step::Take, answer(b"done")]
    });
    let port = far.stops(At::Never, Act::Hang);
    let mut exchange = push(&within(&far, Some(SILENCE), SILENCE * 10), port);
    assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
    thread::sleep(SILENCE * 2);
    exchange.write(&context(), b"0000").unwrap();
    assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
    exchange.finish(&context()).unwrap();
}

/// A packer that never finishes keeps neither the connection nor its place.
#[test]
fn a_caller_that_never_comes_back_loses_the_connection() {
    let far = Far::new("lost", Mood::Signs, |_, _| {
        vec![Step::Open, Step::Answer(b"list".into()), Step::Take]
    });
    let port = far.stops(At::Never, Act::Hang);
    let connector = within(&far, None, SILENCE);
    let mut exchange = open(&connector, &context(), &address(port, "/r")).unwrap();
    // Each call begins the time again.
    for _ in 0..4 {
        thread::sleep(SILENCE / 2);
        exchange.write(&context(), b"part").unwrap();
    }
    let next = open(&connector, &context(), &address(port, "/r")).unwrap();
    assert!(next.report().waiting > SILENCE / 2, "{:?}", next.report());
    let failure = exchange.write(&context(), b"0000").unwrap_err();
    assert_eq!(failure.kind(), FailureKind::TimedOut);
    assert!(failure.to_string().contains("nothing for the server"));
    assert_eq!(far.seen.most.load(Ordering::SeqCst), 1);
}

/// L10: hooks that run after the report owe no word, but do not run for ever.
#[test]
fn a_push_is_done_when_the_hooks_are() {
    let hook = SILENCE * 2;
    let far = Far::new("hooks", Mood::Signs, move |_, _| {
        let answer = |text: &[u8]| Step::Answer(text.into());
        vec![
            Step::Open,
            answer(b"list"),
            Step::Take,
            answer(b"done"),
            Step::Pause(hook),
        ]
    });
    let port = far.stops(At::Never, Act::Hang);
    let both = Barrier::new(2);
    let done = |work: Duration| {
        let mut exchange = push(&within(&far, Some(SILENCE), work), port);
        assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
        exchange.write(&context(), b"0000").unwrap();
        assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
        both.wait();
        let started = Instant::now();
        let finished = exchange.finish(&context());
        (finished, started.elapsed())
    };
    thread::scope(|scope| {
        let short = scope.spawn(|| done(SILENCE));
        let (finished, spent) = done(SILENCE * 10);
        finished.unwrap();
        assert!(spent > SILENCE, "{spent:?}");
        let (finished, spent) = short.join().unwrap();
        let failure = finished.unwrap_err();
        assert_eq!(failure.kind(), FailureKind::TimedOut);
        assert!(failure.to_string().contains("after the push"));
        assert!(spent < hook, "{spent:?}");
    });
}

/// Without a limit for a silence, the connection itself tells that the server is gone.
#[test]
fn a_server_without_a_sign_of_life_has_lost_the_connection() {
    let far = Far::new("lifeless", Mood::Signs, |_, _| Vec::new());
    let connector = Ssh::new(Settings {
        limits: Limits {
            silence: None,
            life: SILENCE / 8,
            ..Limits::default()
        },
        ..far.settings()
    });
    for at in [At::Channel, At::Exec] {
        let started = Instant::now();
        let failure = fails(&connector, &address(far.stops(at, Act::Hang), "/r"));
        assert_eq!(failure.kind(), FailureKind::ConnectionLost, "{failure}");
        assert!(failure.to_string().contains("no sign of life"), "{failure}");
        assert!(started.elapsed() < SILENCE * 5);
    }
}
