//! Which exchanges share a connection, and when one is replaced.

use std::num::NonZeroUsize;
use std::sync::Barrier;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, Choice, Connector, Exchange, FailureKind, Report, Service};
use gwz_connect_testkit::Step;
use gwz_ssh::{Limits, Settings, Ssh};

use crate::far::stand_in::{self, Mood};
use crate::far::{Act, At, Conduct, Far, address, context};

const LIST: &[u8] = b"a list";

/// Servers that list, take a request, answer it if it is a push, and end.
fn good(name: &str) -> Far {
    Far::new(name, Mood::Signs, |_, service| {
        let mut steps = vec![Step::Open, Step::Answer(LIST.into()), Step::Take];
        if service == Service::ReceivePackList {
            steps.push(Step::Answer(b"done".into()));
        }
        steps
    })
}

fn begin(connector: &Ssh, port: u16, service: Service, limit: usize) -> Box<dyn Exchange> {
    let choice = Choice {
        per_host: NonZeroUsize::new(limit),
        ..Choice::default()
    };
    let opened = connector.open(&context(), &address(port, "/r"), service, &choice);
    opened.expect("a good server")
}

fn list(exchange: &mut dyn Exchange) {
    let mut found = [0; LIST.len()];
    let mut done = 0;
    while done < LIST.len() {
        done += exchange.read(&context(), &mut found[done..]).unwrap();
    }
    assert_eq!(found, LIST);
}

/// One whole exchange.
fn whole(connector: &Ssh, port: u16, service: Service) -> Report {
    let mut exchange = begin(connector, port, service, 1);
    list(&mut *exchange);
    exchange.write(&context(), b"0000").unwrap();
    if service == Service::ReceivePackList {
        assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
    }
    exchange.finish(&context()).unwrap();
    exchange.report()
}

fn connections(far: &Far) -> usize {
    far.seen.connections.load(Ordering::SeqCst)
}

/// L8, L9, L10: whatever they are, one after the other, and also of another operation.
#[test]
fn exchanges_share_a_connection() {
    let far = good("share");
    let port = far.stops(At::Never, Act::Hang);
    let first = far.connector();
    let report = whole(&first, port, Service::UploadPackList);
    assert!(!report.reused && report.connecting > Duration::ZERO);
    let second = first.clone();
    drop(first);
    for service in [
        Service::ReceivePackList,
        Service::UploadPackList,
        Service::ReceivePackList,
    ] {
        let report = whole(&second, port, service);
        assert!(report.reused);
        assert_eq!((report.attempts, report.identity.is_some()), (1, true));
        assert_eq!(report.connecting + report.signing_in, Duration::ZERO);
    }
    assert_eq!(connections(&far), 1);
    assert_eq!(far.agent.asked.load(Ordering::SeqCst), 1);
    // Another user is another connection.
    let text = format!("ssh://you@127.0.0.1:{port}/r");
    let other = gwz_git_url::parse(&text, gwz_git_url::Platform::Unix);
    let other = second.open(
        &context(),
        &other,
        Service::UploadPackList,
        &Choice::default(),
    );
    assert!(!other.unwrap().report().reused);
}

/// More than the server takes at once, so that the end of the service before this one
/// must not be taken for the end of this one.
#[test]
fn a_long_push_goes_through_a_connection_that_was_used() {
    let far = good("long");
    let port = far.stops(At::Never, Act::Hang);
    let connector = far.connector();
    for reused in [false, true, true] {
        let mut exchange = begin(&connector, port, Service::ReceivePackList, 1);
        assert_eq!(exchange.report().reused, reused);
        list(&mut *exchange);
        let pack = vec![b'x'; 8_000_000];
        exchange.write(&context(), &pack).unwrap();
        exchange.write(&context(), b"0000").unwrap();
        assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
        exchange.finish(&context()).unwrap();
    }
}

/// L9: its `sshd` can take the request of one service for that of the next.
#[test]
fn a_server_on_windows_gets_a_connection_for_each_exchange() {
    let far = good("windows");
    let port = far.serve(|| Conduct {
        name: "SSH-2.0-OpenSSH_for_Windows_9.5",
        ..Conduct::new(At::Never, Act::Hang)
    });
    let connector = far.connector();
    for service in [Service::UploadPackList, Service::ReceivePackList] {
        for _ in 0..2 {
            assert!(!whole(&connector, port, service).reused);
            // The server notices the end of a connection a little after it.
            let late = Instant::now() + Duration::from_secs(5);
            while far.seen.live.load(Ordering::SeqCst) > 0 {
                assert!(Instant::now() < late, "the connection stays open");
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
    assert_eq!(connections(&far), 4);
    assert_eq!(far.seen.most.load(Ordering::SeqCst), 1);
}

/// L8: what is cancelled or given up ends its own connection only.
#[test]
fn a_cancelled_operation_leaves_the_connections_of_others() {
    let far = good("others");
    let port = far.stops(At::Never, Act::Hang);
    let one = far.connector();
    let other = one.for_operation();
    let mut kept = begin(&other, port, Service::UploadPackList, 2);
    let mut ended = begin(&one, port, Service::ReceivePackList, 2);
    list(&mut *ended);
    let cancel = Cancel::new();
    cancel.cancel();
    let failure = ended.read(&CallContext::new(cancel, None), &mut [0; 8]);
    assert_eq!(failure.unwrap_err().kind(), FailureKind::Cancelled);
    drop((ended, one));
    list(&mut *kept);
    kept.write(&context(), b"0000").unwrap();
    kept.finish(&context()).unwrap();
    let third = other.for_operation();
    assert!(whole(&third, port, Service::UploadPackList).reused);
    assert_eq!(connections(&far), 2);
}

/// L3: a connection that the server has ended meanwhile, one on which it does not answer
/// any more, and one that is good for a single service only.
#[test]
fn a_connection_that_does_not_work_is_replaced_before_the_exchange() {
    let far = good("stale");
    let connector = Ssh::new(Settings {
        limits: Limits {
            silence: Some(Duration::from_millis(400)),
            ..Limits::default()
        },
        ..far.settings()
    });
    let port = far.stops(At::Never, Act::Hang);
    whole(&connector, port, Service::ReceivePackList);
    thread::sleep(Duration::from_millis(50));
    far.hang_up();
    let report = whole(&connector, port, Service::ReceivePackList);
    assert_eq!((report.reused, report.attempts), (false, 2));
    for act in [Act::Lose, Act::Hang, Act::Refuse] {
        let port = far.serve(move || Conduct {
            from: 2,
            ..Conduct::new(At::Channel, act)
        });
        whole(&connector, port, Service::ReceivePackList);
        for _ in 0..2 {
            let report = whole(&connector, port, Service::ReceivePackList);
            assert_eq!((report.reused, report.attempts), (false, 2), "{act:?}");
        }
    }
    let commands = far.seen.commands.lock().unwrap().len();
    assert_eq!(commands, 2 + 3 * 3, "a service was started twice");
}

/// L3: once the server was asked for the service, nothing is tried again.
#[test]
fn a_service_that_was_asked_for_is_not_asked_for_again() {
    let far = good("asked");
    let port = far.serve(|| Conduct {
        from: 2,
        ..Conduct::new(At::Exec, Act::Lose)
    });
    let connector = far.connector();
    whole(&connector, port, Service::ReceivePackList);
    let failure = crate::far::fails(&connector, &address(port, "/r"));
    assert_eq!(failure.kind(), FailureKind::ConnectionLost);
    assert_eq!(failure.report().unwrap().attempts, 1);
    assert_eq!(connections(&far), 1);
}

/// L1, L10a, L12: many at once queue under the limit, and share what there is.
#[test]
fn no_more_connections_than_the_limit() {
    const LIMIT: usize = 4;
    let far = good("limit");
    let port = far.stops(At::Never, Act::Hang);
    let (connector, start) = (far.connector(), Barrier::new(32));
    thread::scope(|scope| {
        for _ in 0..32 {
            scope.spawn(|| {
                start.wait();
                for service in [Service::UploadPackList, Service::ReceivePackList] {
                    let mut exchange = begin(&connector, port, service, LIMIT);
                    list(&mut *exchange);
                    exchange.write(&context(), b"0000").unwrap();
                    exchange.finish(&context()).unwrap();
                }
            });
        }
    });
    assert_eq!(connections(&far), LIMIT);
    assert_eq!(far.seen.most.load(Ordering::SeqCst), LIMIT);
}

/// L10: a service that the server does not end keeps its connection to itself, and
/// after a while that is closed.
#[test]
fn a_connection_is_not_lent_before_its_service_has_ended() {
    let far = Far::new("open", Mood::Signs, |_, _| {
        vec![Step::Open, Step::Answer(LIST.into()), Step::Hang]
    });
    let port = far.stops(At::Never, Act::Hang);
    let connector = far.connector();
    let mut exchange = begin(&connector, port, Service::UploadPackList, 1);
    list(&mut *exchange);
    let started = Instant::now();
    exchange.finish(&context()).unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "finish waits"
    );
    let next = begin(&connector, port, Service::UploadPackList, 1).report();
    assert!(
        !next.reused && next.waiting > Duration::from_secs(1),
        "{next:?}"
    );
    assert_eq!(far.seen.most.load(Ordering::SeqCst), 1);
}

/// After a night's sleep, say: all are dead, and nobody told. One wait shows it.
#[test]
fn the_dead_connections_of_a_server_cost_one_wait() {
    const SILENCE: Duration = Duration::from_millis(400);
    let far = good("asleep");
    let connector = Ssh::new(Settings {
        limits: Limits {
            silence: Some(SILENCE),
            ..Limits::default()
        },
        ..far.settings()
    });
    let port = far.serve(|| Conduct {
        from: 2,
        ..Conduct::new(At::Channel, Act::Hang)
    });
    let mut all: Vec<_> = (0..4)
        .map(|_| begin(&connector, port, Service::ReceivePackList, 4))
        .collect();
    for exchange in &mut all {
        list(&mut **exchange);
        exchange.write(&context(), b"0000").unwrap();
        assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
        exchange.finish(&context()).unwrap();
    }
    drop(all);
    thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    let next = begin(&connector, port, Service::UploadPackList, 4);
    let spent = started.elapsed();
    let report = next.report();
    assert_eq!((report.reused, report.attempts), (false, 2));
    assert!(spent >= SILENCE && spent < SILENCE * 2, "{spent:?}");
    assert_eq!(connections(&far), 5);
}

/// L9a: once for a connection, and not within one operation.
#[test]
fn a_later_operation_proves_itself_before_it_uses_a_connection() {
    let far = good("later");
    let port = far.stops(At::Never, Act::Hang);
    let asked = || far.agent.asked.swap(0, Ordering::SeqCst);
    let first = far.connector();
    whole(&first, port, Service::UploadPackList);
    whole(&first, port, Service::UploadPackList);
    assert_eq!(asked(), 1);
    let second = first.for_operation();
    for (asks, signs) in [(1, true), (0, false)] {
        let report = whole(&second, port, Service::UploadPackList);
        assert!(report.reused && report.identity.is_some());
        assert_eq!(report.signing_in > Duration::ZERO, signs);
        assert_eq!(asked(), asks);
    }
    // The first is as good as the second, but not what the second has proved.
    assert!(whole(&first, port, Service::UploadPackList).reused);
    assert_eq!(asked(), 1);
    assert_eq!(connections(&far), 1);
}

/// L9a: one touch is enough for all, if the key wants one.
#[test]
fn a_key_signs_once_for_all_connections_of_a_later_operation() {
    let far = good("once");
    let port = far.stops(At::Never, Act::Hang);
    let first = far.connector();
    for (connector, asked) in [(first.clone(), 4), (first.for_operation(), 1)] {
        far.agent.asked.store(0, Ordering::SeqCst);
        let mut all: Vec<_> = (0..4)
            .map(|_| begin(&connector, port, Service::ReceivePackList, 4))
            .collect();
        for exchange in &mut all {
            assert_eq!(exchange.report().reused, asked == 1);
            list(&mut **exchange);
            exchange.write(&context(), b"0000").unwrap();
            assert_eq!(exchange.read(&context(), &mut [0; 8]).unwrap(), 4);
            exchange.finish(&context()).unwrap();
        }
        drop(all);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(far.agent.asked.load(Ordering::SeqCst), asked);
    }
    assert_eq!(connections(&far), 4);
}

/// L9a: the server took both, so one of them says too little.
#[test]
fn a_connection_that_took_two_keys_serves_one_operation() {
    let keys = [1, 2].map(|number| stand_in::key(number).into());
    let far = Far::holding("two", keys.into(), Mood::Signs, |_, _| {
        vec![Step::Open, Step::Answer(LIST.into()), Step::Take]
    });
    let port = far.serve(|| Conduct {
        takes: Some(vec![1, 2]),
        keys: 2,
        ..Conduct::new(At::Never, Act::Hang)
    });
    let first = far.connector();
    whole(&first, port, Service::UploadPackList);
    assert!(whole(&first, port, Service::UploadPackList).reused);
    *far.agent.held.lock().unwrap() = vec![stand_in::key(2).into()];
    let failure = crate::far::fails(&first.for_operation(), &address(port, "/r"));
    assert_eq!(failure.kind(), FailureKind::SignInRefused);
}

/// The first key that the server takes says who signs in, and so a new one before the old
/// one counts. One after it, or one less that was refused, changes nothing.
#[test]
fn a_connection_is_used_again_only_by_the_key_that_would_sign_in_now() {
    let far = Far::holding(
        "order",
        [5, 1].map(|number| stand_in::key(number).into()).into(),
        Mood::Signs,
        |_, _| vec![Step::Open, Step::Answer(LIST.into()), Step::Take],
    );
    let port = far.serve(|| Conduct {
        takes: Some(vec![1, 7]),
        ..Conduct::new(At::Never, Act::Hang)
    });
    let first = far.connector();
    whole(&first, port, Service::UploadPackList);
    for (held, reused) in [
        (vec![5, 1, 7], true),
        (vec![1], true),
        (vec![7, 1], false),
        (vec![1, 7], false),
    ] {
        let keys = held.iter().map(|number| stand_in::key(*number).into());
        *far.agent.held.lock().unwrap() = keys.collect();
        let report = whole(&first.for_operation(), port, Service::UploadPackList);
        assert_eq!(report.reused, reused, "{held:?}");
    }
}

/// The same with two servers, whichever is reached first: what one has refused says nothing
/// about the other, though the key signs for both at once.
#[test]
fn what_one_server_refused_says_nothing_about_another() {
    for both in [true, false] {
        let far = good(&format!("servers-{both}"));
        let [one, other] = [vec![1], vec![1, 7]].map(|takes| {
            far.serve(move || Conduct {
                takes: Some(takes.clone()),
                ..Conduct::new(At::Never, Act::Hang)
            })
        });
        let hold = |keys: &[u8]| {
            let keys = keys.iter().map(|number| stand_in::key(*number).into());
            *far.agent.held.lock().unwrap() = keys.collect();
        };
        // With room for both: they have the same host.
        let whole = |connector: &Ssh, port| {
            let mut exchange = begin(connector, port, Service::UploadPackList, 4);
            list(&mut *exchange);
            exchange.write(&context(), b"0000").unwrap();
            exchange.finish(&context()).unwrap();
            thread::sleep(Duration::from_millis(50));
            exchange.report().reused
        };
        let first = far.connector();
        hold(&[1]);
        whole(&first, other);
        hold(&[7, 1]);
        whole(&first, one);
        let next = first.for_operation();
        if both {
            assert!(whole(&next, one));
        }
        // Key 7 would sign in there now.
        assert!(!whole(&next, other));
        // That said nothing about key 1, which the first server alone had taken.
        assert!(whole(&next, one));
    }
}

/// An agent that says nothing is waited for once, however many connections there are.
#[test]
fn a_silent_agent_costs_a_later_operation_one_wait() {
    const WAIT: Duration = Duration::from_millis(500);
    let far = good("speaks");
    let silent = Far::new("says-nothing", Mood::SilentWhenAskedToSign, |_, _| {
        Vec::new()
    });
    let port = far.stops(At::Never, Act::Hang);
    let first = Ssh::new(Settings {
        limits: Limits {
            silence: None,
            agent: WAIT,
            ..Limits::default()
        },
        ..far.settings()
    });
    let mut all: Vec<_> = (0..4)
        .map(|_| begin(&first, port, Service::UploadPackList, 4))
        .collect();
    for exchange in &mut all {
        list(&mut **exchange);
        exchange.write(&context(), b"0000").unwrap();
        exchange.finish(&context()).unwrap();
    }
    drop(all);
    thread::sleep(Duration::from_millis(100));
    std::fs::rename(&silent.agent.place, &far.agent.place).unwrap();
    let next = first.for_operation();
    let started = Instant::now();
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let failure = crate::far::fails(&next, &address(port, "/r"));
                assert_eq!(failure.kind(), FailureKind::TimedOut, "{failure}");
            });
        }
    });
    let spent = started.elapsed();
    assert!(spent >= WAIT && spent < WAIT * 2, "{spent:?}");
}

/// L9a: what the user has taken away meanwhile counts, and the failure says what it is.
#[test]
fn a_key_or_a_server_that_is_not_there_any_more_ends_the_reuse() {
    type Take = fn(&Far);
    let rows: [(Take, FailureKind, &str, usize); 3] = [
        (
            |far| far.agent.held.lock().unwrap().clear(),
            FailureKind::SignInRefused,
            "the SSH agent holds no key",
            2,
        ),
        (
            |far| far.know(""),
            FailureKind::UnknownServer,
            "known_hosts",
            2,
        ),
        (
            |far| {
                let other = stand_in::key(7).into();
                *far.agent.held.lock().unwrap() = vec![other];
            },
            FailureKind::SignInRefused,
            "the server refused",
            2,
        ),
    ];
    for (row, (take, kind, text, connected)) in rows.into_iter().enumerate() {
        let far = good(&format!("taken-{row}"));
        let port = far.serve(|| Conduct {
            takes: Some(vec![1]),
            ..Conduct::new(At::Never, Act::Hang)
        });
        let first = far.connector();
        whole(&first, port, Service::UploadPackList);
        take(&far);
        // Nothing changes for the operation that has signed in.
        assert!(whole(&first, port, Service::UploadPackList).reused);
        let started = far.seen.commands.lock().unwrap().len();
        let failure = crate::far::fails(&first.for_operation(), &address(port, "/r"));
        assert_eq!(failure.kind(), kind, "{failure}");
        assert!(failure.to_string().contains(text), "{failure}");
        assert_eq!(connections(&far), connected);
        assert_eq!(far.seen.commands.lock().unwrap().len(), started);
    }
}

/// A password says nothing about who asks now.
#[test]
fn a_connection_without_a_key_serves_one_operation() {
    let far = good("no-key");
    let port = far.serve(|| Conduct {
        password: Some("pw"),
        ..Conduct::new(At::Never, Act::Hang)
    });
    let to = format!("ssh://me:pw@127.0.0.1:{port}/r");
    let to = gwz_git_url::parse(&to, gwz_git_url::Platform::Unix);
    let first = far.connector();
    for (connector, reused) in [
        (first.clone(), false),
        (first.clone(), true),
        (first.for_operation(), false),
    ] {
        let opened = crate::far::open(&connector, &context(), &to);
        let mut exchange = opened.unwrap();
        assert_eq!(exchange.report().reused, reused);
        list(&mut *exchange);
        exchange.write(&context(), b"0000").unwrap();
        exchange.finish(&context()).unwrap();
    }
}

/// The agent may wait for a person, and the operation for neither longer than it wants.
#[test]
fn a_cancel_ends_the_second_proof() {
    let far = Far::new("late", Mood::SignsLate(Duration::from_secs(2)), |_, _| {
        vec![Step::Open, Step::Answer(LIST.into()), Step::Take]
    });
    let port = far.stops(At::Never, Act::Hang);
    let first = far.connector();
    whole(&first, port, Service::UploadPackList);
    let soon = CallContext::new(
        Cancel::new(),
        Some(Instant::now() + Duration::from_millis(200)),
    );
    let started = Instant::now();
    let opened = crate::far::open(&first.for_operation(), &soon, &address(port, "/r"));
    assert_eq!(opened.map(drop).unwrap_err().kind(), FailureKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(1));
}
