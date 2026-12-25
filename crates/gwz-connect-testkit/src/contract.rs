use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Exchange, Failure, FailureKind, Report, Service, Shape,
};
use gwz_git_url::Address;

use crate::Step;

const KINDS: [(&str, FailureKind); 8] = [
    ("fail-unreachable", FailureKind::Unreachable),
    ("fail-timed-out", FailureKind::TimedOut),
    ("fail-connection-lost", FailureKind::ConnectionLost),
    ("fail-sign-in-refused", FailureKind::SignInRefused),
    ("fail-server-identity", FailureKind::ServerIdentity),
    ("fail-server-refused", FailureKind::ServerRefused),
    ("fail-protocol", FailureKind::Protocol),
    ("fail-busy", FailureKind::Busy),
];
/// The parts of a request. Like Git's, it ends in a flush packet, so that a far
/// end which sees only bytes knows where it ends.
const REQUEST: [&[u8]; 3] = [b"want ", b"this", b"0000"];
const LIST: &str = "pushes ";
const ROUNDS: usize = 3;
/// How soon a call returns once its context ends, and how long before it does.
const PROMPT: Duration = Duration::from_millis(200);
const MIDWAY: Duration = Duration::from_millis(50);

fn answer(request: &[u8]) -> Vec<u8> {
    [b"got ", request].concat()
}

/// The far end that [`contract`] needs, as scripts for a [`Fake`](crate::Fake)
/// of the same shape. The last part of an address's path names the scene:
///
/// | Scene | The far end |
/// |---|---|
/// | `rounds` | Answers each request with `got ` and the request; a conversation takes three |
/// | `fail-KIND` | Fails that way before it answers: `unreachable`, `timed-out`, `connection-lost`, `sign-in-refused`, `server-identity`, `server-refused`, `protocol`, `busy` |
/// | `hang-open`, `hang-write`, `hang-read`, `hang-finish` | Goes silent: before the open succeeds; after it, reading nothing; after a request; after its answer, without closing |
/// | `lose-open` | Drops the first connection, and every other one after it, before the open succeeds |
/// | `lose-write`, `lose-read`, `lose-finish` | Drops the connection: before a request; in the middle of its answer; after it |
///
/// Every list is `pushes ` and four digits: how many exchanges that could push
/// were started in a `lose-` scene so far. The other scenes hang or lose the
/// transfer, not the list before it.
pub fn far_end(shape: Shape) -> impl Fn(&Address, Service) -> Vec<Step> + Send + Sync + 'static {
    let (pushes, opens) = (AtomicUsize::new(0), AtomicUsize::new(0));
    move |address, service| {
        let scene = address.path().rsplit('/').next().unwrap_or_default();
        let list = matches!(service, Service::UploadPackList | Service::ReceivePackList);
        let pushing = match shape {
            Shape::Conversation => Service::ReceivePackList,
            Shape::Requests => Service::ReceivePack,
        };
        if scene.starts_with("lose-") && service == pushing {
            pushes.fetch_add(1, Ordering::SeqCst);
        }
        if let Some((_, kind)) = KINDS.iter().find(|(name, _)| *name == scene) {
            return vec![Step::Fail(*kind)];
        }
        if scene == "hang-open" {
            return vec![Step::Hang];
        }
        if scene == "lose-open" && opens.fetch_add(1, Ordering::SeqCst) % 2 == 0 {
            return vec![Step::Fail(FailureKind::ConnectionLost)];
        }
        let mut steps = vec![Step::Open];
        if list {
            let text = format!("{LIST}{:04}", pushes.load(Ordering::SeqCst));
            steps.push(Step::Answer(text.into()));
        }
        if list && shape == Shape::Requests {
            return steps;
        }
        let lost = || Step::Fail(FailureKind::ConnectionLost);
        let reply = || Step::Reply(Box::new(answer));
        steps.extend(match scene {
            "hang-write" => vec![Step::Hang],
            "hang-read" => vec![Step::Take, Step::Hang],
            "hang-finish" => vec![Step::Take, reply(), Step::Hang],
            "lose-write" => vec![lost()],
            "lose-read" => vec![Step::Take, Step::Answer(b"got".into()), lost()],
            "lose-finish" => vec![Step::Take, reply(), lost()],
            _ if shape == Shape::Requests => vec![Step::Take, reply()],
            _ => (0..ROUNDS).flat_map(|_| [Step::Take, reply()]).collect(),
        });
        steps
    }
}

/// Where a call in the middle of a transfer waits or fails.
#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    Write,
    Read,
    Finish,
}

/// Each with the scene that goes silent there, and the one that loses the
/// connection there.
const BOUNDARIES: [(At, &str, &str); 3] = [
    (At::Write, "hang-write", "lose-write"),
    (At::Read, "hang-read", "lose-read"),
    (At::Finish, "hang-finish", "lose-finish"),
];

/// Tests that `connector` does what [`Connector`] and [`Exchange`] promise, and
/// panics with the promise it breaks. `address` gives the address of a scene;
/// behind it a far end acts as [`far_end`] says. All scenes are on one host.
pub fn contract(connector: &dyn Connector, address: &dyn Fn(&str) -> Address) {
    let shape = connector.shape(&address("rounds"));
    let shape = shape.expect("the connector serves the address of the test");
    let bench = |per_host| Bench {
        connector,
        address,
        shape,
        choice: Choice {
            identity: None,
            per_host,
        },
    };
    bench(None).carries_requests();
    bench(None).keeps_kinds();
    bench(None).replaces_only_in_open();
    bench(None).ends_with_its_context();
    bench(NonZeroUsize::new(1)).frees_its_place();
}

struct Bench<'a> {
    connector: &'a dyn Connector,
    address: &'a dyn Fn(&str) -> Address,
    shape: Shape,
    choice: Choice,
}

/// The contexts of calls that should succeed. The limit only stops a hang.
fn enough() -> CallContext {
    CallContext::new(Cancel::new(), Some(Instant::now() + Duration::from_secs(5)))
}

/// Reads `count` bytes in small pieces.
fn take(exchange: &mut dyn Exchange, count: usize) -> Result<Vec<u8>, Failure> {
    let (mut all, mut piece) = (Vec::new(), [0; 5]);
    while all.len() < count {
        let room = piece.len().min(count - all.len());
        let read = exchange.read(&enough(), &mut piece[..room])?;
        assert!(read > 0, "an answer ended early and the read said complete");
        all.extend_from_slice(&piece[..read]);
    }
    Ok(all)
}

fn ask(exchange: &mut dyn Exchange) -> Result<(), Failure> {
    REQUEST
        .iter()
        .try_for_each(|part| exchange.write(&enough(), part))
}

/// Brings a transfer to where only `at` is left to do.
fn lead(exchange: &mut dyn Exchange, at: At) -> Result<(), Failure> {
    if at != At::Write {
        ask(exchange)?;
    }
    if at == At::Finish {
        take(exchange, answer(&REQUEST.concat()).len())?;
    }
    Ok(())
}

/// Does what is left. The far end takes nothing, so writes must stop in the end.
fn act(exchange: &mut dyn Exchange, at: At, context: &CallContext) -> Result<(), Failure> {
    match at {
        At::Write => (0..1024).try_for_each(|_| exchange.write(context, &[b'x'; 65536])),
        At::Read => {
            while exchange.read(context, &mut [0; 64])? > 0 {}
            Ok(())
        }
        At::Finish => exchange.finish(context),
    }
}

impl Bench<'_> {
    fn open(
        &self,
        context: &CallContext,
        scene: &str,
        service: Service,
    ) -> Result<Box<dyn Exchange>, Failure> {
        let address = (self.address)(scene);
        let opened = self
            .connector
            .open(context, &address, service, &self.choice);
        let reported = opened.as_ref().err().is_none_or(|f| f.report().is_some());
        assert!(reported, "{scene}: a failed open has no report");
        opened
    }

    /// Reads a list, which gives its number, and leaves its exchange open.
    fn list(&self, scene: &str, push: bool) -> Result<(usize, Box<dyn Exchange>), Failure> {
        let service = match push {
            true => Service::ReceivePackList,
            false => Service::UploadPackList,
        };
        let mut exchange = self.open(&enough(), scene, service)?;
        let list = take(&mut *exchange, LIST.len() + 4)?;
        let list = String::from_utf8_lossy(&list);
        let number = list.strip_prefix(LIST).and_then(|n| n.parse().ok());
        Ok((number.expect("the whole list arrives"), exchange))
    }

    /// Reads a list, finishes, and gives its number and the report.
    fn whole_list(&self, scene: &str) -> Result<(usize, Report), Failure> {
        let (number, mut exchange) = self.list(scene, false)?;
        exchange.finish(&enough())?;
        Ok((number, exchange.report()))
    }

    /// An exchange that is ready for the first request of a transfer.
    fn begin(&self, scene: &str, push: bool) -> Box<dyn Exchange> {
        let (_, exchange) = self.list(scene, push).expect("the list before a transfer");
        self.next(exchange, scene, push)
    }

    /// Goes on to the next request: on the same exchange in a conversation.
    fn next(&self, mut last: Box<dyn Exchange>, scene: &str, push: bool) -> Box<dyn Exchange> {
        if self.shape == Shape::Conversation {
            return last;
        }
        last.finish(&enough()).expect("the end of an answer");
        let service = match push {
            true => Service::ReceivePack,
            false => Service::UploadPack,
        };
        // `last` still lives: a finished exchange holds no place.
        self.open(&enough(), scene, service).expect("a transfer")
    }

    /// Three rounds after one list; a read completes the request before it.
    fn carries_requests(&self) {
        for push in [false, true] {
            let started = Instant::now();
            let mut exchange = self.begin("rounds", push);
            for round in 1..=ROUNDS {
                if round > 1 {
                    exchange = self.next(exchange, "rounds", push);
                }
                ask(&mut *exchange).expect("a request is written");
                let expected = answer(&REQUEST.concat());
                let found = take(&mut *exchange, expected.len());
                let found = found.expect("the first read after a write completes the request");
                assert_eq!(found, expected, "round {round}: all of the request arrives");
            }
            let end = exchange.read(&enough(), &mut [0; 8]);
            assert_eq!(end.expect("the end"), 0, "a complete answer ends with 0");
            exchange.finish(&enough()).expect("a clean end");
            let after = exchange.read(&enough(), &mut [0; 8]);
            assert!(after.is_err(), "a finished exchange is over");
            let report = exchange.report();
            assert!(report.attempts > 0, "a report counts its connection");
            let spent =
                report.waiting + report.connecting + report.signing_in + report.transferring;
            assert!(spent <= started.elapsed(), "the reported times overlap");
        }
    }

    fn keeps_kinds(&self) {
        for (scene, kind) in KINDS {
            let failure = self.whole_list(scene).expect_err(scene);
            assert_eq!(failure.kind(), kind, "{scene}: the kind is kept");
            let (address, text) = ((self.address)(scene), format!("{failure} {failure:?}"));
            for secret in [address.host().unwrap_or(scene), address.path()] {
                assert!(!text.contains(secret), "{scene}: it names the address");
            }
        }
    }

    /// A connection may be replaced before the exchange starts, never later.
    fn replaces_only_in_open(&self) {
        match self.whole_list("lose-open") {
            Ok((_, report)) => assert!(report.attempts > 1, "a replaced connection is counted"),
            Err(failure) => assert_eq!(failure.kind(), FailureKind::ConnectionLost, "lose-open"),
        }
        let count = || self.whole_list("rounds").expect("a list").0;
        for (at, _, scene) in BOUNDARIES {
            for push in [false, true] {
                let before = count();
                let mut exchange = self.begin(scene, push);
                let attempts = exchange.report().attempts;
                let led = lead(&mut *exchange, at);
                match led.and_then(|()| act(&mut *exchange, at, &enough())) {
                    Err(failure) => {
                        let lost = FailureKind::ConnectionLost;
                        assert_eq!(failure.kind(), lost, "{scene}: the kind is kept");
                    }
                    // A fetch need not wait for the server's end.
                    Ok(()) if at == At::Finish && !push => continue,
                    Ok(()) => panic!("{scene}: a lost connection went unnoticed"),
                }
                for (again, ..) in BOUNDARIES {
                    let after = act(&mut *exchange, again, &enough());
                    assert!(after.is_err(), "{scene}: a failed exchange is over");
                }
                let tried = exchange.report().attempts;
                assert_eq!(tried, attempts, "{scene}: replaced after the open");
                let expected = before + usize::from(push);
                assert_eq!(count(), expected, "{scene}: a push is never sent again");
            }
        }
    }

    /// Cancel and deadline end every call, wherever it waits.
    fn ends_with_its_context(&self) {
        let mut services = vec![Service::UploadPackList, Service::ReceivePackList];
        if self.shape == Shape::Requests {
            services.extend([Service::UploadPack, Service::ReceivePack]);
        }
        for service in services {
            ends("hang-open", false, &|| (), &|context, ()| {
                self.open(context, "hang-open", service).map(drop)
            });
        }
        for (at, scene, _) in BOUNDARIES {
            for push in [false, true] {
                let ready = || {
                    let mut exchange = self.begin(scene, push);
                    lead(&mut *exchange, at).expect("the way to the silence");
                    exchange
                };
                // The exchange is dropped in there too: that never blocks.
                let may_succeed = at == At::Finish && !push;
                ends(scene, may_succeed, &ready, &|context, mut exchange| {
                    act(&mut *exchange, at, context)
                });
            }
        }
    }

    /// With a limit of one: it queues, and a dropped exchange gives its place back.
    fn frees_its_place(&self) {
        let mut held = self.begin("rounds", false);
        ends("the limit", false, &|| (), &|context, ()| {
            let service = Service::UploadPackList;
            self.open(context, "rounds", service).map(drop)
        });
        ask(&mut *held).expect("a request");
        take(&mut *held, 2).expect("a part of the answer");
        let next = thread::scope(|scope| {
            scope.spawn(move || {
                thread::sleep(MIDWAY);
                drop(held);
            });
            self.whole_list("rounds")
        });
        let (_, report) = next.expect("a dropped exchange gives its place back");
        assert!(report.waiting > Duration::ZERO, "the wait is reported");
    }
}

/// Makes `call` with a context that ends before it, during it by cancel, and
/// during it by deadline. A machine under load may be late, but not three times.
fn ends<T>(
    what: &str,
    may_succeed: bool,
    ready: &dyn Fn() -> T,
    call: &dyn Fn(&CallContext, T) -> Result<(), Failure>,
) {
    for end in ["before", "cancel", "deadline"] {
        for attempt in 1..=3 {
            let (made, cancel) = (ready(), Cancel::new());
            let mut context = CallContext::new(cancel.clone(), None);
            let mut kind = FailureKind::Cancelled;
            let mut due = Instant::now();
            if end == "before" {
                cancel.cancel();
            } else {
                due += MIDWAY;
            }
            if end == "deadline" {
                context = context.with_deadline(due);
                kind = FailureKind::TimedOut;
            }
            let (result, returned) = thread::scope(|scope| {
                if end == "cancel" {
                    scope.spawn(|| {
                        thread::sleep(due.saturating_duration_since(Instant::now()));
                        cancel.cancel();
                    });
                }
                (call(&context, made), Instant::now())
            });
            match result {
                Err(failure) => assert_eq!(failure.kind(), kind, "{what}, {end}: the kind"),
                Ok(()) => assert!(
                    may_succeed && end != "before",
                    "{what}, {end}: it succeeded"
                ),
            }
            let late = returned.saturating_duration_since(due);
            if late <= PROMPT {
                break;
            }
            assert!(attempt < 3, "{what}, {end}: returned {late:?} too late");
        }
    }
}
