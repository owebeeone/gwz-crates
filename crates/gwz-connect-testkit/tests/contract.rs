//! The contract holds for the fake, and catches a connector that breaks it.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Exchange, Failure, FailureKind, IdentityKind, Report,
    Service, Shape,
};
use gwz_connect_testkit::{Fake, Step, contract, far_end};
use gwz_git_url::{Address, Platform, parse};

const SHAPES: [Shape; 2] = [Shape::Conversation, Shape::Requests];

fn address(scene: &str) -> Address {
    parse(&format!("ssh://h.invalid/kit/{scene}"), Platform::Unix)
}

fn context() -> CallContext {
    CallContext::new(
        Cancel::new(),
        Some(Instant::now() + Duration::from_secs(20)),
    )
}

#[test]
fn the_fake_keeps_the_contract_in_both_shapes() {
    for shape in SHAPES {
        contract(&Fake::new(shape, far_end(shape)), &address);
    }
}

/// How a connector breaks the contract, and what the test then says.
#[derive(Clone, Copy, Debug)]
enum Fault {
    LosesTheKind,
    NamesTheAddress,
    LeavesOutTheReport,
    CallsALossTheEnd,
    EndsAPushEarly,
    SendsAPushAgain,
    ReturnsLate,
    KeepsItsPlace,
    WaitsForNoRead,
}

/// A fake with one fault.
struct Faulty(std::sync::Arc<Fake>, Fault);

struct FaultyExchange {
    inner: Option<Box<dyn Exchange>>,
    fault: Fault,
    again: Box<dyn Fn() + Send>,
    /// Whether a write has failed.
    over: bool,
}

fn bend<T>(fault: Fault, result: Result<T, Failure>) -> Result<T, Failure> {
    result.map_err(|failure| match fault {
        Fault::LosesTheKind => {
            let report = failure.report().cloned().unwrap_or_default();
            Failure::new(FailureKind::Protocol, "failed").with_report(report)
        }
        Fault::ReturnsLate if failure.kind() == FailureKind::Cancelled => {
            thread::sleep(Duration::from_millis(300));
            failure
        }
        _ => failure,
    })
}

impl Connector for Faulty {
    fn shape(&self, address: &Address) -> Option<Shape> {
        self.0.shape(address)
    }

    fn open(
        &self,
        context: &CallContext,
        address: &Address,
        service: Service,
        choice: &Choice,
    ) -> Result<Box<dyn Exchange>, Failure> {
        let opened = self.0.open(context, address, service, choice);
        let opened = opened.map_err(|failure| {
            let kind = failure.kind();
            let report = failure.report().cloned().unwrap_or_default();
            match self.1 {
                Fault::LeavesOutTheReport => Failure::new(kind, "failed"),
                Fault::NamesTheAddress => {
                    let text = format!("no answer from {}", address.host().unwrap_or("it"));
                    Failure::new(kind, text).with_report(report)
                }
                _ => failure,
            }
        });
        let (fake, address, choice) = (self.0.clone(), address.clone(), choice.clone());
        let again = move || drop(fake.open(&self::context(), &address, service, &choice));
        Ok(Box::new(FaultyExchange {
            inner: Some(bend(self.1, opened)?),
            fault: self.1,
            again: Box::new(again),
            over: false,
        }))
    }
}

impl FaultyExchange {
    fn inner(&mut self) -> &mut dyn Exchange {
        &mut **self.inner.as_mut().expect("until the drop")
    }
}

impl Exchange for FaultyExchange {
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        if matches!(self.fault, Fault::WaitsForNoRead) {
            return Ok(0);
        }
        match self.inner().read(context, buffer) {
            Err(lost) if lost.kind() == FailureKind::ConnectionLost => match self.fault {
                Fault::CallsALossTheEnd if !self.over => Ok(0),
                Fault::SendsAPushAgain => {
                    (self.again)();
                    Err(lost)
                }
                _ => bend(self.fault, Err(lost)),
            },
            result => bend(self.fault, result),
        }
    }

    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        let result = self.inner().write(context, data);
        self.over |= result.is_err();
        bend(self.fault, result)
    }

    fn finish(&mut self, context: &CallContext) -> Result<(), Failure> {
        let result = self.inner().finish(context);
        match self.fault {
            Fault::EndsAPushEarly if !self.over => Ok(()),
            _ => bend(self.fault, result),
        }
    }

    fn report(&self) -> Report {
        self.inner.as_ref().expect("until the drop").report()
    }
}

impl Drop for FaultyExchange {
    fn drop(&mut self) {
        if matches!(self.fault, Fault::KeepsItsPlace) {
            std::mem::forget(self.inner.take());
        }
    }
}

#[test]
fn the_contract_catches_each_fault() {
    let rows = [
        (Fault::LosesTheKind, "the kind is kept"),
        (Fault::NamesTheAddress, "it names the address"),
        (Fault::LeavesOutTheReport, "a failed open has no report"),
        (
            Fault::CallsALossTheEnd,
            "lose-read: a lost connection went unnoticed",
        ),
        (
            Fault::EndsAPushEarly,
            "lose-finish: a lost connection went unnoticed",
        ),
        (Fault::SendsAPushAgain, "a push is never sent again"),
        (Fault::ReturnsLate, "too late"),
        (
            Fault::KeepsItsPlace,
            "the list before a transfer: Failure { kind: TimedOut",
        ),
        (Fault::WaitsForNoRead, "the read said complete"),
    ];
    for (fault, expected) in rows {
        let shape = Shape::Conversation;
        let faulty = Faulty(Fake::new(shape, far_end(shape)).into(), fault);
        let caught = catch_unwind(AssertUnwindSafe(|| contract(&faulty, &address)));
        let panic = caught.expect_err("the contract passed a faulty connector");
        let text = match panic.downcast_ref::<String>() {
            Some(text) => text.as_str(),
            None => panic.downcast_ref::<&str>().copied().unwrap_or_default(),
        };
        assert!(text.contains(expected), "{fault:?}: {text}");
    }
}

#[test]
fn a_script_drives_the_fake() {
    let fake = Fake::new(Shape::Requests, |_, _| {
        let pause = Step::Pause(Duration::from_millis(20));
        let reply = Step::Reply(Box::new(|request| request.repeat(2)));
        vec![Step::Open, Step::Take, pause, reply]
    });
    let choice = Choice {
        identity: Some(PathBuf::from("key")),
        ..Choice::default()
    };
    for reused in [false, true] {
        let mut exchange = fake
            .open(&context(), &address("any"), Service::UploadPack, &choice)
            .expect("open");
        exchange.write(&context(), b"ab").expect("write");
        let mut buffer = [0; 8];
        assert_eq!(exchange.read(&context(), &mut buffer).expect("read"), 4);
        assert_eq!(&buffer[..4], b"abab");
        exchange.finish(&context()).expect("finish");
        let report = exchange.report();
        assert_eq!((report.reused, report.attempts), (reused, 1));
        assert_eq!(report.identity, Some(IdentityKind::KeyFile));
        assert!(report.transferring >= Duration::from_millis(20));
    }
    assert_eq!(fake.shape(&parse("/a/path", Platform::Unix)), None);
}
