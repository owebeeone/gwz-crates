//! Both sides in one process, joined by two pipes of the system.

use std::io::{PipeReader, PipeWriter, Read, Write, pipe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Exchange, Failure, FailureKind, Report, Service, Shape,
};
use gwz_connect_testkit::{Fake, Step, contract, far_end};
use gwz_git_url::{Address, Platform, parse};
use gwz_wire::{Call, Core, PIECE, accept, serve};

const ENOUGH: Duration = Duration::from_secs(20);

fn address(path: &str) -> Address {
    parse(&format!("ssh://far.test/{path}"), Platform::native())
}

fn fake(shape: Shape) -> Arc<dyn Connector> {
    Arc::new(Fake::new(shape, far_end(shape)))
}

fn call(request: &str) -> Call {
    Call {
        method: "a method".to_owned(),
        request: request.into(),
    }
}

fn forever() -> CallContext {
    CallContext::new(Cancel::new(), None)
}

/// The core's two ends, and the client's.
fn pipes() -> ((PipeReader, PipeWriter), (PipeReader, PipeWriter)) {
    let (to_core, from_client) = pipe().unwrap();
    let (to_client, from_core) = pipe().unwrap();
    ((to_core, from_core), (to_client, from_client))
}

/// Runs `core` against a client with `connector`, and gives what the client got.
fn run(
    context: &CallContext,
    connector: &Arc<dyn Connector>,
    core: impl FnOnce(Core, Call) + Send,
) -> (Result<Vec<u8>, Failure>, Vec<Vec<u8>>) {
    let (theirs, ours) = pipes();
    let mut events = Vec::new();
    let answer = thread::scope(|scope| {
        scope.spawn(move || {
            let (ready, call) = accept(theirs.0, theirs.1, "1", || ()).expect("a call");
            core(ready, call);
        });
        let mut event = |bytes: &[u8]| events.push(bytes.to_vec());
        serve(
            context,
            ours.0,
            ours.1,
            "1",
            connector,
            call("a request"),
            &mut event,
        )
    });
    (answer, events)
}

/// Through the wire a connector does all that the seam asks of it.
#[test]
fn a_remote_connector_keeps_the_contract() {
    for shape in [Shape::Conversation, Shape::Requests] {
        let (answer, _) = run(&forever(), &fake(shape), |core, _| {
            let connector = core.connector();
            contract(&*connector, &address, Some("/keys/one".as_ref()));
            core.answer(b"kept");
        });
        assert_eq!(answer.unwrap(), b"kept");
    }
}

#[test]
fn a_call_has_its_request_its_events_and_its_answer() {
    let (answer, events) = run(&forever(), &fake(Shape::Requests), |core, call| {
        assert_eq!(
            (&*call.method, &*call.request),
            ("a method", &b"a request"[..])
        );
        for number in 0..5000_u32 {
            core.event(&number.to_le_bytes());
        }
        core.answer(&vec![7; 3 * PIECE]);
    });
    assert_eq!(answer.unwrap(), vec![7; 3 * PIECE]);
    let numbers = events
        .iter()
        .map(|event| u32::from_le_bytes(event[..].try_into().unwrap()));
    assert!(numbers.eq(0..5000), "all events come, in order");
}

/// The core learns what the client serves, and an address of another kind is nobody's.
#[test]
fn the_core_knows_what_the_client_serves() {
    struct Web;
    impl Connector for Web {
        fn shape(&self, address: &Address) -> Option<Shape> {
            (!address.over_ssh()).then_some(Shape::Requests)
        }
        fn open(
            &self,
            _: &CallContext,
            _: &Address,
            _: Service,
            _: &Choice,
        ) -> Result<Box<dyn Exchange>, Failure> {
            Err(Failure::new(FailureKind::BadSetting, "no").with_server_words(b"words"))
        }
    }
    let (answer, _) = run(
        &forever(),
        &(Arc::new(Web) as Arc<dyn Connector>),
        |core, _| {
            let connector = core.connector();
            let shape = |text: &str| connector.shape(&parse(text, Platform::native()));
            assert_eq!(shape("https://host/x"), Some(Shape::Requests));
            assert_eq!(shape("http://host/x"), Some(Shape::Requests));
            for other in [
                "ssh://host/x",
                "host:x",
                "git://host/x",
                "/x",
                "x::y",
                "https://",
            ] {
                assert_eq!(shape(other), None, "{other}");
            }
            let web = parse("https://host/x", Platform::native());
            let opened = connector.open(
                &forever(),
                &web,
                Service::UploadPackList,
                &Choice::default(),
            );
            let failure = opened.err().expect("a failure");
            assert_eq!(failure.kind(), FailureKind::BadSetting);
            assert_eq!(failure.to_string(), "no. The server said: words");
            core.answer(b"");
        },
    );
    answer.unwrap();
}

#[test]
fn two_versions_do_not_work_together() {
    let (theirs, ours) = pipes();
    let core = thread::spawn(move || {
        accept(theirs.0, theirs.1, "1.2", || ())
            .err()
            .expect("refused")
    });
    let answer = serve(
        &forever(),
        ours.0,
        ours.1,
        "1.3",
        &fake(Shape::Requests),
        call(""),
        &mut |_| panic!("an event"),
    );
    for failure in [answer.unwrap_err(), core.join().unwrap()] {
        let text = failure.to_string();
        assert!(text.contains("1.2 ") && text.contains("1.3 "), "{text}");
    }
}

#[test]
fn what_is_no_core_is_told_from_one() {
    for (said, kind) in [
        (&b""[..], FailureKind::ConnectionLost),
        (b"usage: gwz", FailureKind::Protocol),
    ] {
        let (input, mut their_output) = pipe().unwrap();
        their_output.write_all(said).unwrap();
        drop(their_output);
        let connector = fake(Shape::Requests);
        let answer = serve(
            &forever(),
            input,
            std::io::sink(),
            "1",
            &connector,
            call(""),
            &mut |_| (),
        );
        assert_eq!(answer.unwrap_err().kind(), kind);
    }
}

/// While data moves in every direction, a cancel arrives at once, and the core still
/// answers. Half of the exchanges read, and half write.
#[test]
fn a_cancel_arrives_under_load() {
    for busy in [1, 2, 8, 24] {
        for _ in 0..8 {
            cancel_under_load(busy);
        }
    }
}

fn cancel_under_load(busy: usize) {
    let (context, moved) = (forever(), Arc::new(AtomicUsize::new(0)));
    let (cancel, counted) = (context.cancel().clone(), Arc::clone(&moved));
    let asked = Arc::new(Mutex::new(None));
    let noted = Arc::clone(&asked);
    thread::spawn(move || {
        while counted.load(Ordering::SeqCst) < 50 * busy {
            thread::sleep(Duration::from_millis(1));
        }
        *noted.lock().unwrap() = Some(Instant::now());
        cancel.cancel();
    });
    let (answer, _) = run(&context, &(Arc::new(Easy) as _), |core, _| {
        let connector = core.connector();
        let context = CallContext::new(core.cancel().clone(), None);
        let all_open = Barrier::new(busy);
        thread::scope(|scope| {
            for number in 0..busy {
                let (connector, context, all_open) = (&connector, &context, &all_open);
                let moved = &moved;
                scope.spawn(move || {
                    let mut exchange = open(&**connector, context).expect("an exchange");
                    all_open.wait();
                    let mut buffer = vec![0; PIECE];
                    let mut next = || match number % 2 {
                        0 => exchange.write(context, &buffer),
                        _ => exchange.read(context, &mut buffer).map(drop),
                    };
                    let failure = loop {
                        match next() {
                            Ok(()) => moved.fetch_add(1, Ordering::SeqCst),
                            Err(failure) => break failure,
                        };
                    };
                    assert_eq!(failure.kind(), FailureKind::Cancelled);
                });
            }
        });
        core.answer(b"stopped");
    });
    assert_eq!(answer.expect("an answer"), b"stopped", "{busy} at once");
    let took = asked.lock().unwrap().expect("it was cancelled").elapsed();
    assert!(took < Duration::from_secs(1), "it took {took:?}");
}

/// Serves everything at once.
struct Easy;

impl Connector for Easy {
    fn shape(&self, _: &Address) -> Option<Shape> {
        Some(Shape::Conversation)
    }

    fn open(
        &self,
        _: &CallContext,
        _: &Address,
        _: Service,
        _: &Choice,
    ) -> Result<Box<dyn Exchange>, Failure> {
        Ok(Box::new(Easy))
    }
}

impl Exchange for Easy {
    fn read(&mut self, _: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        buffer.fill(1);
        Ok(buffer.len())
    }

    fn write(&mut self, context: &CallContext, _: &[u8]) -> Result<(), Failure> {
        context.check()
    }

    fn finish(&mut self, context: &CallContext) -> Result<(), Failure> {
        context.check()
    }

    fn report(&self) -> Report {
        Report::default()
    }
}

fn open(connector: &dyn Connector, context: &CallContext) -> Result<Box<dyn Exchange>, Failure> {
    let service = Service::UploadPackList;
    connector.open(context, &address("x"), service, &Choice::default())
}

/// A call about an exchange may end before the client was asked for that, or after.
#[test]
fn an_exchange_that_was_not_asked_for_is_not_given_up_either() {
    let (answer, _) = run(&forever(), &(Arc::new(Easy) as _), |core, _| {
        let connector = core.connector();
        for left in 0..40_000 {
            let end = Instant::now() + Duration::from_nanos(left % 2000);
            let _ = open(&*connector, &CallContext::new(Cancel::new(), Some(end)));
        }
        core.answer(b"ok");
    });
    assert_eq!(answer.expect("an answer"), b"ok");
    for _ in 0..50 {
        let context = forever();
        let cancel = context.cancel().clone();
        let (answer, _) = run(&context, &(Arc::new(Easy) as _), |core, _| {
            let connector = core.connector();
            let context = CallContext::new(core.cancel().clone(), None);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(5));
                cancel.cancel();
            });
            thread::scope(|scope| {
                for _ in 0..16 {
                    scope.spawn(|| while open(&*connector, &context).is_ok() {});
                }
            });
            core.answer(b"stopped");
        });
        assert_eq!(answer.expect("an answer"), b"stopped");
    }
}

fn frame(kind: u8, id: u32, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len() + 5).unwrap();
    [&length.to_le_bytes()[..], &[kind], &id.to_le_bytes(), body].concat()
}

/// A core that asks on and on and reads no reply cannot fill the client's memory.
#[test]
fn a_core_that_does_not_read_is_given_up() {
    let text = |text: &str| [&(text.len() as u64).to_le_bytes(), text.as_bytes()].concat();
    let hello = [b"gwz-wire", &1_u64.to_le_bytes()[..], &text("1")].concat();
    let ask = [&text("https://host/x")[..], &[1, 0], &[0; 8], &[0, 0]].concat();
    let (reads, both) = (
        |_| frame(6, 0, &[]),
        |id| [frame(5, id, &ask), frame(9, id, &[])].concat(),
    );
    let reading: (&str, &dyn Fn(u32) -> Vec<u8>) = ("reads", &reads);
    for (what, next) in [reading, ("exchanges", &both)] {
        let ((_unread, mut out), ours) = pipes();
        let client = thread::spawn(move || {
            let connector = Arc::new(Easy) as _;
            serve(
                &forever(),
                ours.0,
                ours.1,
                "1",
                &connector,
                call(""),
                &mut |_| (),
            )
        });
        out.write_all(&frame(0, 0, &hello)).unwrap();
        if what == "reads" {
            out.write_all(&frame(5, 0, &ask)).unwrap();
        }
        // So many that the replies to all would not fit in the pipe.
        let written = (1..=20_000).take_while(|id| {
            if what == "reads" {
                thread::sleep(Duration::from_millis(2));
            }
            out.write_all(&next(*id)).is_ok()
        });
        let written = written.count();
        drop(out);
        let told = client
            .join()
            .unwrap()
            .err()
            .map(|failure| failure.to_string());
        println!("{what}: {written}, {told:?}");
        match what {
            "reads" => {
                assert!(written < 100, "{written}");
                assert!(told.unwrap().contains("keep to the rules"));
            }
            // On a slow machine too many of those that it dropped have not ended yet.
            _ => {
                let told = told.unwrap();
                let dropped = told.contains("keep to the rules");
                assert!(
                    dropped || told.contains("before it gave an answer"),
                    "{told}"
                );
            }
        }
    }
}

/// A signal may interrupt a read, which is then to be tried again.
#[test]
fn a_read_that_is_interrupted_goes_on() {
    struct Interrupted<R>(R, bool);
    impl<R: Read> Read for Interrupted<R> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.1 = !self.1;
            match self.1 {
                true => Err(std::io::ErrorKind::Interrupted.into()),
                false => self.0.read(buffer),
            }
        }
    }
    let (theirs, ours) = pipes();
    let core = thread::spawn(move || {
        let input = Interrupted(theirs.0, false);
        let (core, call) = accept(input, theirs.1, "1", || ()).expect("a call");
        core.answer(&call.request);
    });
    let (input, connector) = (Interrupted(ours.0, false), Arc::new(Easy) as _);
    let (call, none) = (call("a request"), &mut |_: &[u8]| ());
    let answer = serve(&forever(), input, ours.1, "1", &connector, call, none);
    assert_eq!(answer.expect("an answer"), b"a request");
    core.join().unwrap();
}

/// A client that is gone cancels the core, and ends what it waits for.
#[test]
fn a_core_notices_that_its_client_is_gone() {
    let (theirs, (input, mut output)) = pipes();
    // What a client says first, taken from a real one.
    let (mut heard, said) = pipe().unwrap();
    let connector = fake(Shape::Conversation);
    thread::spawn(move || {
        let _ = serve(
            &forever(),
            input,
            said,
            "1",
            &connector,
            call(""),
            &mut |_| (),
        );
    });
    let core = thread::spawn(move || accept(theirs.0, theirs.1, "1", || ()).expect("a call").0);
    let mut first = [0; 4096];
    while !core.is_finished() {
        let count = heard.read(&mut first).unwrap();
        output.write_all(&first[..count]).unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    let core = core.join().unwrap();
    let waiting = {
        let connector = core.connector();
        thread::spawn(move || {
            let service = Service::UploadPackList;
            let opened = connector.open(
                &forever(),
                &address("hang-open"),
                service,
                &Choice::default(),
            );
            opened.err().expect("a failure").kind()
        })
    };
    thread::sleep(Duration::from_millis(50));
    assert!(!core.cancel().is_cancelled());
    drop((output, heard));
    assert_eq!(waiting.join().unwrap(), FailureKind::ConnectionLost);
    let end = Instant::now() + ENOUGH;
    while !core.cancel().is_cancelled() {
        assert!(Instant::now() < end, "the core goes on without its client");
        thread::sleep(Duration::from_millis(1));
    }
    // Nobody reads this, and it returns all the same.
    core.answer(&vec![0; 100 * PIECE]);
}

/// A core that ends without an answer ends the call, and what the client did for it.
#[test]
fn a_client_notices_that_its_core_is_gone() {
    let (answer, _) = run(&forever(), &fake(Shape::Conversation), |core, _| {
        let connector = core.connector();
        let service = Service::UploadPackList;
        let opened = connector.open(
            &forever(),
            &address("hang-list"),
            service,
            &Choice::default(),
        );
        // Neither finished nor answered.
        drop((opened, core));
    });
    assert_eq!(answer.unwrap_err().kind(), FailureKind::ConnectionLost);
}

/// A connector that panics costs its exchange, not the whole core.
#[test]
fn a_panic_is_a_failure_of_its_exchange() {
    let broken = |_: &Address, _: Service| -> Vec<Step> { panic!("as the test wants") };
    let connector: Arc<dyn Connector> = Arc::new(Fake::new(Shape::Requests, broken));
    let (answer, _) = run(&forever(), &connector, |core, _| {
        let connector = core.connector();
        let service = Service::UploadPackList;
        let opened = connector.open(&forever(), &address("x"), service, &Choice::default());
        assert_eq!(
            opened.err().expect("a failure").kind(),
            FailureKind::Protocol
        );
        core.answer(b"went on");
    });
    assert_eq!(answer.unwrap(), b"went on");
}
