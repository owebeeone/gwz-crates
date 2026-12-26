use std::cell::Cell;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Exchange, Failure, FailureKind, IdentityKind, Report,
    Service, Shape,
};
use gwz_git_url::Address;

use crate::Step;

const KINDS: [(&str, FailureKind); 8] = [
    ("unreachable", FailureKind::Unreachable),
    ("timed-out", FailureKind::TimedOut),
    ("connection-lost", FailureKind::ConnectionLost),
    ("sign-in-refused", FailureKind::SignInRefused),
    ("server-identity", FailureKind::ServerIdentity),
    ("server-refused", FailureKind::ServerRefused),
    ("protocol", FailureKind::Protocol),
    ("busy", FailureKind::Busy),
];
/// What a request is about, between a first part and a last. Like Git's, it ends
/// in a flush packet, so that a far end which sees only bytes knows where it ends.
const SHORT: &[u8] = b"this";
const LIST: &str = "pushes ";
const ROUNDS: usize = 3;
/// How soon a call returns once its context ends, and how long before it does.
const PROMPT: Duration = Duration::from_millis(200);
const MIDWAY: Duration = Duration::from_millis(50);

/// Longer than what may be held back or read at once. No part of it is like another,
/// and none ends a request.
fn long() -> Vec<u8> {
    let byte = |at: u32| (at ^ (at >> 6) ^ (at >> 12)) as u8 | 0x40;
    (0..300_000).map(byte).collect()
}

fn answer(request: &[u8]) -> Vec<u8> {
    [b"got ", request].concat()
}

fn expected(about: &[u8]) -> Vec<u8> {
    answer(&[b"want ", about, b"0000"].concat())
}

/// Whether a failure of this kind can come after the open, which connects and signs in.
fn comes_later(kind: FailureKind) -> bool {
    use FailureKind::{Busy, ConnectionLost, Protocol, ServerRefused, TimedOut};
    matches!(
        kind,
        TimedOut | ConnectionLost | ServerRefused | Protocol | Busy
    )
}

/// The service whose exchanges can push.
fn pushing(shape: Shape) -> Service {
    match shape {
        Shape::Conversation => Service::ReceivePackList,
        Shape::Requests => Service::ReceivePack,
    }
}

/// The far end that [`contract`] needs, as scripts for a [`Fake`](crate::Fake)
/// of the same shape. The last part of an address's path names the scene:
///
/// | Scene | The far end |
/// |---|---|
/// | `rounds` | Answers each request with `got ` and the request, up to 300 KB; a conversation takes three |
/// | `fail-KIND` | Fails that way before the open succeeds: `unreachable`, `timed-out`, `connection-lost`, `sign-in-refused`, `server-identity`, `server-refused`, `protocol`, `busy` |
/// | `list-fail-KIND`, `read-fail-KIND` | Fails that way after the open, before the list; after a request, before its answer. Only the kinds that can come so late: `timed-out`, `connection-lost`, `server-refused`, `protocol`, `busy` |
/// | `hang-open`, `hang-write`, `hang-read`, `hang-finish` | Goes silent: before the open succeeds; after it, reading nothing; after a request; after its answer, without closing |
/// | `hang-list`, `hang-answer` | Goes silent in the middle of a list; in the middle of an answer |
/// | `lose-open` | Drops the first connection, and every other one after it, before the open succeeds |
/// | `lose-write`, `lose-read`, `lose-finish` | Drops the connection: before a request; in the middle of its answer; after it |
///
/// Every list is `pushes ` and four digits: how many exchanges that could push
/// were started so far, in any scene, those not counted whose open failed. Where
/// the table does not say so, a scene concerns the transfer, not the list before it.
pub fn far_end(shape: Shape) -> impl Fn(&Address, Service) -> Vec<Step> + Send + Sync + 'static {
    let (pushes, opens) = (AtomicUsize::new(0), AtomicUsize::new(0));
    move |address, service| {
        let scene = address.path().rsplit('/').next().unwrap_or_default();
        let list = matches!(service, Service::UploadPackList | Service::ReceivePackList);
        let (place, fails) = scene.split_once("fail-").unwrap_or((scene, ""));
        let kind = KINDS.iter().find(|(name, _)| *name == fails);
        let fail = kind.map(|(_, kind)| Step::Fail(*kind));
        if place.is_empty() {
            return Vec::from_iter(fail);
        }
        if scene == "hang-open" {
            return vec![Step::Hang];
        }
        if scene == "lose-open" && opens.fetch_add(1, Ordering::SeqCst) % 2 == 0 {
            return vec![Step::Fail(FailureKind::ConnectionLost)];
        }
        if service == pushing(shape) {
            pushes.fetch_add(1, Ordering::SeqCst);
        }
        let mut steps = vec![Step::Open];
        if list && place == "list-" {
            steps.extend(fail);
            return steps;
        }
        if list && scene == "hang-list" {
            steps.extend([Step::Answer(LIST[..3].into()), Step::Hang]);
            return steps;
        }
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
            _ if place == "read-" => Vec::from_iter([Step::Take].into_iter().chain(fail)),
            "hang-write" => vec![Step::Hang],
            "hang-read" => vec![Step::Take, Step::Hang],
            "hang-answer" => vec![Step::Take, Step::Answer(b"got".into()), Step::Hang],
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

fn list_service(push: bool) -> Service {
    match push {
        true => Service::ReceivePackList,
        false => Service::UploadPackList,
    }
}

/// Where a call in the middle of a transfer waits or fails.
#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    Write,
    Read,
    Finish,
}

/// The scenes that go silent there, and those that lose the connection there.
const SILENCES: [(At, &str); 4] = [
    (At::Write, "hang-write"),
    (At::Read, "hang-read"),
    (At::Read, "hang-answer"),
    (At::Finish, "hang-finish"),
];
const LOSSES: [(At, &str); 3] = [
    (At::Write, "lose-write"),
    (At::Read, "lose-read"),
    (At::Finish, "lose-finish"),
];

/// Tests that `connector` does what [`Connector`] and [`Exchange`] promise, and
/// panics with the promise it breaks. `address` gives the address of a scene;
/// behind it a far end acts as [`far_end`] says. All scenes are on one host. `key`
/// is a key file that this host accepts, for a connector that signs in with one.
///
/// A connector that holds a whole request until the first read cannot wait in a write
/// or notice a loss there. For it `address` gives, for `hang-write` and `lose-write`,
/// an address without a host, and those two are not tried.
pub fn contract(connector: &dyn Connector, address: &dyn Fn(&str) -> Address, key: Option<&Path>) {
    let shape = connector.shape(&address("rounds"));
    let mut bench = Bench {
        connector,
        address,
        shape: shape.expect("the connector serves the address of the test"),
        choice: Choice::default(),
        before: 0,
        pushed: Cell::new(0),
    };
    bench.before = bench.whole_list("rounds").expect("a list").0;
    bench.carries_requests();
    bench.keeps_kinds();
    bench.replaces_only_in_open();
    bench.ends_with_its_context();
    if key.is_some() {
        bench.choice.identity = key.map(Path::to_owned);
        let (_, report) = bench.whole_list("rounds").expect("a list, with the key");
        let used = report.identity;
        assert_eq!(
            used,
            Some(IdentityKind::KeyFile),
            "the chosen identity is used"
        );
    }
    bench.choice.per_host = NonZeroUsize::new(1);
    bench.frees_its_place();
    bench.leaves_nothing_behind();
}

struct Bench<'a> {
    connector: &'a dyn Connector,
    address: &'a dyn Fn(&str) -> Address,
    shape: Shape,
    choice: Choice,
    /// The pushes that the far end had seen before the test, and those since.
    before: usize,
    pushed: Cell<usize>,
}

/// The contexts of calls that should succeed. The limit only stops a hang.
fn enough() -> CallContext {
    within(5)
}

fn within(seconds: u64) -> CallContext {
    let limit = Duration::from_secs(seconds);
    CallContext::new(Cancel::new(), Some(Instant::now() + limit))
}

/// Reads `count` bytes, in small pieces and then in larger ones.
fn take(exchange: &mut dyn Exchange, count: usize) -> Result<Vec<u8>, Failure> {
    let (mut all, mut done) = (vec![0; count], 0);
    while done < count {
        let end = count.min(done * 2 + 5);
        let read = exchange.read(&enough(), &mut all[done..end])?;
        assert!(read > 0, "an answer ended early and the read said complete");
        done += read;
    }
    Ok(all)
}

fn ask(exchange: &mut dyn Exchange, about: &[u8]) -> Result<(), Failure> {
    let mut parts = [b"want ", about, b"0000"].into_iter();
    parts.try_for_each(|part| exchange.write(&enough(), part))
}

/// Brings a transfer to where only `at` is left to do.
fn lead(exchange: &mut dyn Exchange, at: At) -> Result<(), Failure> {
    if at != At::Write {
        ask(exchange, SHORT)?;
    }
    if at == At::Finish {
        take(exchange, expected(SHORT).len())?;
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
        if opened.is_ok() && service == pushing(self.shape) {
            self.pushed.set(self.pushed.get() + 1);
        }
        opened
    }

    /// Checks what a failure says.
    fn check(&self, scene: &str, failure: &Failure, kind: FailureKind) {
        assert_eq!(failure.kind(), kind, "{scene}: the kind is kept");
        let (address, text) = ((self.address)(scene), format!("{failure} {failure:?}"));
        for secret in [address.host().unwrap_or(scene), address.path()] {
            assert!(!text.contains(secret), "{scene}: it names the address");
        }
    }

    fn check_pushes(&self, scene: &str) {
        let (count, _) = self.whole_list("rounds").expect("a list");
        let expected = self.before + self.pushed.get();
        assert_eq!(count, expected, "{scene}: a push is never sent again");
    }

    /// Reads a list, which gives its number, and leaves its exchange open.
    fn list(&self, scene: &str, push: bool) -> Result<(usize, Box<dyn Exchange>), Failure> {
        let mut exchange = self.open(&enough(), scene, list_service(push))?;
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
                let about = if round == 2 { long() } else { SHORT.into() };
                ask(&mut *exchange, &about).expect("a request is written");
                let expected = expected(&about);
                let found = take(&mut *exchange, expected.len());
                let found = found.expect("the first read after a write completes the request");
                let same = found == expected;
                assert!(same, "round {round}: all of the request arrives");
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
            self.check_pushes("rounds");
        }
    }

    fn keeps_kinds(&self) {
        let fails = |scene: String, kind, result: Result<(), Failure>| {
            let failure = result.expect_err(&format!("{scene}: it succeeded"));
            self.check(&scene, &failure, kind);
        };
        for (name, kind) in KINDS {
            let scene = format!("fail-{name}");
            // It may try a few times, and Windows takes 2 s to find a port closed.
            let opened = self.open(&within(15), &scene, list_service(false));
            let result = opened.and_then(|mut it| take(&mut *it, 1).map(drop));
            fails(scene, kind, result);
        }
        for (name, kind) in KINDS.into_iter().filter(|(_, kind)| comes_later(*kind)) {
            for push in [false, true] {
                let scene = format!("list-fail-{name}");
                let mut exchange = self
                    .open(&enough(), &scene, list_service(push))
                    .expect("the open before the failure");
                fails(scene, kind, act(&mut *exchange, At::Read, &enough()));
                let scene = format!("read-fail-{name}");
                let mut exchange = self.begin(&scene, push);
                let asked = ask(&mut *exchange, SHORT);
                let result = asked.and_then(|()| act(&mut *exchange, At::Read, &enough()));
                fails(scene, kind, result);
            }
            self.check_pushes(name);
        }
    }

    /// A connection may be replaced before the exchange starts, never later.
    fn replaces_only_in_open(&self) {
        match self.whole_list("lose-open") {
            Ok((_, report)) => assert!(report.attempts > 1, "a replaced connection is counted"),
            Err(failure) => self.check("lose-open", &failure, FailureKind::ConnectionLost),
        }
        for (at, scene) in LOSSES {
            if at == At::Write && (self.address)(scene).host().is_none() {
                continue;
            }
            for push in [false, true] {
                let mut exchange = self.begin(scene, push);
                let attempts = exchange.report().attempts;
                let led = lead(&mut *exchange, at);
                match led.and_then(|()| act(&mut *exchange, at, &enough())) {
                    Err(failure) => self.check(scene, &failure, FailureKind::ConnectionLost),
                    // A fetch need not wait for the server's end.
                    Ok(()) if at == At::Finish && !push => continue,
                    Ok(()) => panic!("{scene}: a lost connection went unnoticed"),
                }
                for (again, _) in LOSSES {
                    let after = act(&mut *exchange, again, &enough());
                    assert!(after.is_err(), "{scene}: a failed exchange is over");
                }
                let tried = exchange.report().attempts;
                assert_eq!(tried, attempts, "{scene}: replaced after the open");
                self.check_pushes(scene);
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
            self.ends("hang-open", false, &|| (), &|context, ()| {
                self.open(context, "hang-open", service).map(drop)
            });
            self.check_pushes("hang-open");
        }
        for push in [false, true] {
            let ready = || {
                self.open(&enough(), "hang-list", list_service(push))
                    .expect("the open before the silence")
            };
            self.ends("hang-list", false, &ready, &|context, mut exchange| {
                act(&mut *exchange, At::Read, context)
            });
            self.check_pushes("hang-list");
        }
        for (at, scene) in SILENCES {
            if at == At::Write && (self.address)(scene).host().is_none() {
                continue;
            }
            for push in [false, true] {
                let ready = || {
                    let mut exchange = self.begin(scene, push);
                    lead(&mut *exchange, at).expect("the way to the silence");
                    exchange
                };
                // The exchange is dropped in there too: that never blocks.
                let may_succeed = at == At::Finish && !push;
                self.ends(scene, may_succeed, &ready, &|context, mut exchange| {
                    act(&mut *exchange, at, context)
                });
                self.check_pushes(scene);
            }
        }
    }

    /// What was not read of an answer is not taken for the start of the next one.
    fn leaves_nothing_behind(&self) {
        let mut exchange = self.begin("rounds", false);
        ask(&mut *exchange, &long()).expect("a request");
        take(&mut *exchange, 2).expect("a part of the answer");
        let end = exchange.finish(&enough());
        end.expect("an end before that of the answer");
        self.whole_list("rounds").expect("a list after it");
    }

    /// With a limit of one: it queues, and a dropped exchange gives its place back.
    fn frees_its_place(&self) {
        let mut held = self.begin("rounds", false);
        self.ends("rounds", false, &|| (), &|context, ()| {
            let service = Service::UploadPackList;
            self.open(context, "rounds", service).map(drop)
        });
        ask(&mut *held, SHORT).expect("a request");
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

    /// Makes `call` with a context that ends before it, during it by cancel, and
    /// during it by deadline. A machine under load may be late, but not three times.
    fn ends<T>(
        &self,
        scene: &str,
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
                    Err(failure) => self.check(scene, &failure, kind),
                    Ok(()) => assert!(
                        may_succeed && end != "before",
                        "{scene}, {end}: it succeeded"
                    ),
                }
                let late = returned.saturating_duration_since(due);
                if late <= PROMPT {
                    break;
                }
                assert!(attempt < 3, "{scene}, {end}: returned {late:?} too late");
            }
        }
    }
}
