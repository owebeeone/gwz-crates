//! The contract holds for the fake, and catches a connector that breaks it.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Exchange, Failure, FailureKind, IdentityKind, Report,
    Service, Shape,
};
use gwz_connect_testkit::{Fake, Step, contract, far_end};
use gwz_git_url::{Address, Platform, parse};

const SHAPES: [Shape; 2] = [Shape::Conversation, Shape::Requests];
/// The fake reads no key.
fn key() -> PathBuf {
    PathBuf::from("key")
}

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
        contract(&Fake::new(shape, far_end(shape)), &address, Some(&key()));
    }
}

/// How a connector breaks the contract, and what the test then says.
#[derive(Clone, Copy, Debug)]
enum Fault {
    LosesTheKind,
    LosesTheKindLater,
    NamesTheAddress,
    NamesTheAddressLater,
    LeavesOutTheReport,
    CallsALossTheEnd,
    EndsAPushEarly,
    PushesAgainWhenLost,
    PushesAgainWhenCancelled,
    PushesAgainWhenDone,
    ReturnsLate,
    ReturnsLateInAnAnswer,
    KeepsItsPlace,
    WaitsForNoRead,
    CutsALongWrite,
    CutsALongAnswer,
    HandsOnUnreadBytes,
    IgnoresTheIdentity,
}

/// A fake with one fault, and what an exchange left for the next.
struct Faulty(Arc<Fake>, Fault, Arc<Mutex<Vec<u8>>>);

struct FaultyExchange {
    inner: Option<Box<dyn Exchange>>,
    fault: Fault,
    again: Box<dyn Fn() + Send>,
    /// Whether a write has failed.
    over: bool,
    /// How much was read.
    count: usize,
    left: Arc<Mutex<Vec<u8>>>,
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
        Fault::NamesTheAddressLater => Failure::new(failure.kind(), "h.invalid is gone"),
        Fault::LosesTheKindLater if failure.kind() == FailureKind::ServerRefused => {
            Failure::new(FailureKind::ConnectionLost, "lost")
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
        let mut choice = choice.clone();
        if matches!(self.1, Fault::IgnoresTheIdentity) {
            choice.identity = None;
        }
        let opened = self.0.open(context, address, service, &choice);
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
        let opened = match self.1 {
            Fault::NamesTheAddressLater | Fault::LosesTheKindLater => opened?,
            fault => bend(fault, opened)?,
        };
        let (fake, address) = (self.0.clone(), address.clone());
        let again = move || drop(fake.open(&self::context(), &address, service, &choice));
        Ok(Box::new(FaultyExchange {
            inner: Some(opened),
            fault: self.1,
            again: Box::new(again),
            over: false,
            count: 0,
            left: Arc::clone(&self.2),
        }))
    }
}

impl FaultyExchange {
    fn inner(&mut self) -> &mut dyn Exchange {
        &mut **self.inner.as_mut().expect("until the drop")
    }

    fn after<T>(&self, result: Result<T, Failure>) -> Result<T, Failure> {
        let kind = result.as_ref().err().map(Failure::kind);
        match (self.fault, kind) {
            (Fault::PushesAgainWhenLost, Some(FailureKind::ConnectionLost))
            | (Fault::PushesAgainWhenCancelled, Some(FailureKind::Cancelled)) => (self.again)(),
            _ => {}
        }
        bend(self.fault, result)
    }
}

impl Exchange for FaultyExchange {
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        let mut own = context.clone();
        match self.fault {
            Fault::WaitsForNoRead => return Ok(0),
            Fault::HandsOnUnreadBytes => {
                let mut left = self.left.lock().expect("lock");
                let count = left.len().min(buffer.len());
                if count > 0 {
                    buffer[..count].copy_from_slice(&left[..count]);
                    left.drain(..count);
                    return Ok(count);
                }
            }
            Fault::ReturnsLateInAnAnswer if self.count > 0 => {
                let late = Instant::now() + Duration::from_millis(400);
                own = CallContext::new(Cancel::new(), Some(late));
            }
            Fault::CutsALongAnswer if self.count > 65536 => {
                self.count = 0;
                self.inner().read(context, &mut [0; 1000])?;
            }
            _ => {}
        }
        match self.inner().read(&own, buffer) {
            Err(lost)
                if lost.kind() == FailureKind::ConnectionLost
                    && matches!(self.fault, Fault::CallsALossTheEnd)
                    && !self.over =>
            {
                Ok(0)
            }
            Err(_) if context.check().is_err() => self.after(context.check().map(|()| 0)),
            result => {
                self.count += result.as_ref().unwrap_or(&0);
                self.after(result)
            }
        }
    }

    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        let data = match self.fault {
            Fault::CutsALongWrite => &data[..data.len().min(16384)],
            _ => data,
        };
        let result = self.inner().write(context, data);
        self.over |= result.is_err();
        self.count = 0;
        self.after(result)
    }

    fn finish(&mut self, context: &CallContext) -> Result<(), Failure> {
        if matches!(self.fault, Fault::HandsOnUnreadBytes) {
            let mut rest = [0; 64];
            match self.inner().read(context, &mut rest) {
                Ok(count) => self.left.lock().expect("lock").extend(&rest[..count]),
                // The far end waits for a request.
                Err(waits) if waits.kind() == FailureKind::Protocol => return Ok(()),
                Err(failure) => return Err(failure),
            }
        }
        let result = self.inner().finish(context);
        match self.fault {
            Fault::EndsAPushEarly if !self.over => return Ok(()),
            Fault::PushesAgainWhenDone if result.is_ok() => (self.again)(),
            _ => {}
        }
        self.after(result)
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
    let again = "a push is never sent again";
    // Then the answer ends, or the far end waits for the next request.
    let cut = "the read said complete|completes the request: Failure { kind: Protocol";
    let rows = [
        (Fault::LosesTheKind, "fail-unreachable: the kind is kept"),
        (
            Fault::LosesTheKindLater,
            "list-fail-server-refused: the kind is kept",
        ),
        (
            Fault::NamesTheAddress,
            "fail-unreachable: it names the address",
        ),
        (
            Fault::NamesTheAddressLater,
            "list-fail-timed-out: it names the address",
        ),
        (Fault::LeavesOutTheReport, "a failed open has no report"),
        (
            Fault::CallsALossTheEnd,
            "list-fail-connection-lost: it succeeded",
        ),
        (
            Fault::EndsAPushEarly,
            "lose-finish: a lost connection went unnoticed",
        ),
        (Fault::PushesAgainWhenLost, again),
        (Fault::PushesAgainWhenCancelled, again),
        (Fault::PushesAgainWhenDone, again),
        (Fault::ReturnsLate, "too late"),
        (Fault::ReturnsLateInAnAnswer, "too late"),
        (
            Fault::KeepsItsPlace,
            "the list before a transfer: Failure { kind: TimedOut",
        ),
        (Fault::WaitsForNoRead, "the read said complete"),
        (Fault::CutsALongWrite, cut),
        (Fault::CutsALongAnswer, cut),
        (Fault::HandsOnUnreadBytes, "the whole list arrives"),
        (Fault::IgnoresTheIdentity, "the chosen identity is used"),
    ];
    let wrong = Mutex::new(Vec::new());
    let run = |shape| {
        for (fault, expected) in rows {
            let fake = Fake::new(shape, far_end(shape));
            let faulty = Faulty(fake.into(), fault, Arc::default());
            let test = || contract(&faulty, &address, Some(&key()));
            let text = match catch_unwind(AssertUnwindSafe(test)) {
                Ok(()) => "passed".to_owned(),
                Err(panic) => match panic.downcast::<String>() {
                    Ok(text) => *text,
                    Err(panic) => panic.downcast_ref::<&str>().unwrap_or(&"").to_string(),
                },
            };
            if !expected.split('|').any(|one| text.contains(one)) {
                wrong
                    .lock()
                    .expect("lock")
                    .push(format!("{shape:?} {fault:?}: {text}"));
            }
        }
    };
    let run = &run;
    thread::scope(|scope| SHAPES.map(|shape| drop(scope.spawn(move || run(shape)))));
    let wrong = wrong.into_inner().expect("lock");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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
