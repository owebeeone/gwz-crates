//! R5, L4: many calls end at once, wherever they are, and leave nothing.

use std::num::NonZeroUsize;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, Choice, Connector, FailureKind, Service};
use gwz_connect_testkit::Step;
use gwz_ssh::Ssh;

use crate::far::stand_in::Mood;
use crate::far::{Act, At, Far, address, context};

const MEMBERS: usize = 32;
const LIMIT: usize = 8;
const PROMPT: Duration = Duration::from_millis(200);

fn choice() -> Choice {
    Choice {
        per_host: NonZeroUsize::new(LIMIT),
        ..Choice::default()
    }
}

/// How late the last of all members returned from the end of the operation.
fn all_end(connector: &Ssh, port: u16, kind: FailureKind) -> Duration {
    let cancel = Cancel::new();
    let due = Instant::now() + Duration::from_millis(600);
    let deadline = (kind == FailureKind::TimedOut).then_some(due);
    let call = CallContext::new(cancel.clone(), deadline);
    thread::scope(|scope| {
        let member = |number: usize| {
            let service = match number % 2 {
                0 => Service::UploadPackList,
                _ => Service::ReceivePackList,
            };
            let work = || {
                let mut exchange =
                    connector.open(&call, &address(port, "/r"), service, &choice())?;
                exchange.read(&call, &mut [0; 8])?;
                exchange.write(&call, &vec![0; 20_000_000])?;
                exchange.finish(&call)
            };
            let failure = work().unwrap_err();
            assert_eq!(failure.kind(), kind, "{failure}");
            Instant::now().saturating_duration_since(due)
        };
        let members: Vec<_> = (0..MEMBERS)
            .map(|number| scope.spawn(move || member(number)))
            .collect();
        if deadline.is_none() {
            thread::sleep(due.saturating_duration_since(Instant::now()));
            cancel.cancel();
        }
        let late = members.into_iter().map(|member| member.join().unwrap());
        late.max().unwrap()
    })
}

/// Until the server has seen the end of every connection.
fn quiet(far: &Far, what: &str) {
    let started = Instant::now();
    while far.seen.live.load(Ordering::SeqCst) > 0 {
        let spent = started.elapsed();
        assert!(spent < Duration::from_secs(5), "{what}: a socket is left");
        thread::sleep(Duration::from_millis(5));
    }
}

/// All members end in time, and then there is room again for as many as before.
fn ends(far: &Far, port: u16, room: bool, what: &str) {
    let good = far.stops(At::Never, Act::Hang);
    for kind in [FailureKind::Cancelled, FailureKind::TimedOut] {
        // A machine under load may be late, but not three times.
        let mut tries = 0;
        let connector = loop {
            quiet(far, what);
            tries += 1;
            let connector = far.connector();
            let late = all_end(&connector, port, kind);
            if late <= PROMPT {
                break connector;
            }
            println!("{what}, {kind:?}: {late:?} late");
            assert!(tries < 3, "{what}, {kind:?}: {late:?} late");
        };
        quiet(far, what);
        if room {
            // The same host and user, so the same places.
            let place = address(good, "/r");
            let open = |_| connector.open(&context(), &place, Service::UploadPackList, &choice());
            let all: Result<Vec<_>, _> = (0..LIMIT).map(open).collect();
            assert_eq!(all.expect(what).len(), LIMIT);
        }
    }
    let most = far.seen.most.load(Ordering::SeqCst);
    assert!(most <= LIMIT, "{what}: {most} at once");
}

#[test]
fn many_members_stop_together_wherever_they_are() {
    for at in [
        At::Accept,
        At::Greeting,
        At::SignIn,
        At::Channel,
        At::Exec,
        // In the middle of the request.
        At::Never,
    ] {
        let far = Far::new(&format!("many-{at:?}"), Mood::Signs, |_, _| {
            vec![Step::Open, Step::Answer(b"list".into()), Step::Hang]
        });
        ends(&far, far.stops(at, Act::Hang), true, &format!("{at:?}"));
    }
}

#[test]
fn many_members_stop_together_while_the_agent_is_asked() {
    for mood in [Mood::Silent, Mood::SilentWhenAskedToSign] {
        let far = Far::new(&format!("many-{mood:?}"), mood, |_, _| Vec::new());
        ends(&far, far.stops(At::Never, Act::Hang), false, "agent");
        assert!(far.agent.asked.load(Ordering::SeqCst) >= LIMIT);
    }
}
