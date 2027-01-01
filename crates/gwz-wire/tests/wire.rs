//! Both sides in one process, joined by two pipes of the system.

use std::io::{PipeReader, PipeWriter, Read, Write, pipe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, Choice, Connector, Failure, FailureKind, Service, Shape};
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
            let (ready, call) = accept(theirs.0, theirs.1, "1").expect("a call");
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
        ) -> Result<Box<dyn gwz_connect::Exchange>, Failure> {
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
    let core = thread::spawn(move || accept(theirs.0, theirs.1, "1.2").err().expect("refused"));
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

/// While data moves in every direction, a cancel arrives at once, and the core still answers.
#[test]
fn a_cancel_arrives_under_load() {
    const BUSY: usize = 24;
    let endless = |_: &Address, _: Service| {
        let mut steps = vec![Step::Open];
        steps.extend((0..40_000).map(|_| Step::Reply(Box::new(|_| vec![1; PIECE]))));
        steps
    };
    let connector: Arc<dyn Connector> = Arc::new(Fake::new(Shape::Conversation, endless));
    let (context, moved) = (forever(), Arc::new(AtomicUsize::new(0)));
    let (cancel, counted) = (context.cancel().clone(), Arc::clone(&moved));
    let asked = Arc::new(Mutex::new(None));
    let noted = Arc::clone(&asked);
    thread::spawn(move || {
        while counted.load(Ordering::SeqCst) < 50 * BUSY {
            thread::sleep(Duration::from_millis(1));
        }
        *noted.lock().unwrap() = Some(Instant::now());
        cancel.cancel();
    });
    let (answer, _) = run(&context, &connector, |core, _| {
        let (connector, context) = (
            core.connector(),
            CallContext::new(core.cancel().clone(), None),
        );
        let all_open = Barrier::new(BUSY);
        thread::scope(|scope| {
            for _ in 0..BUSY {
                scope.spawn(|| {
                    let service = Service::UploadPackList;
                    let choice = Choice::default();
                    let mut exchange = connector
                        .open(&context, &address("x"), service, &choice)
                        .expect("an exchange");
                    all_open.wait();
                    let mut buffer = vec![0; PIECE];
                    let failure = loop {
                        match exchange.read(&context, &mut buffer) {
                            Ok(_) => moved.fetch_add(1, Ordering::SeqCst),
                            Err(failure) => break failure,
                        };
                    };
                    assert_eq!(failure.kind(), FailureKind::Cancelled);
                });
            }
        });
        core.answer(b"stopped");
    });
    assert_eq!(answer.unwrap(), b"stopped");
    let took = asked.lock().unwrap().expect("it was cancelled").elapsed();
    assert!(took < Duration::from_secs(1), "it took {took:?}");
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
    let core = thread::spawn(move || accept(theirs.0, theirs.1, "1").expect("a call").0);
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
