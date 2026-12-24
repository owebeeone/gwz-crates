//! The call context and failures through their public surface.

use std::error::Error;
use std::thread;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, Failure, FailureKind};

const LONG: Duration = Duration::from_secs(30);
const SHORT: Duration = Duration::from_millis(20);

fn kind(result: Result<(), Failure>) -> Option<FailureKind> {
    result.err().map(|failure| failure.kind())
}

#[test]
fn check_reports_cancelled_before_expired() {
    let cancel = Cancel::new();
    let open = CallContext::new(cancel.clone(), None);
    assert_eq!(kind(open.check()), None);
    assert_eq!(open.remaining(), None);
    let expired = open.with_deadline(Instant::now());
    assert_eq!(kind(expired.check()), Some(FailureKind::TimedOut));
    assert_eq!(expired.remaining(), Some(Duration::ZERO));
    cancel.cancel();
    assert_eq!(kind(expired.check()), Some(FailureKind::Cancelled));
    assert!(open.cancel().is_cancelled());
}

#[test]
fn a_narrower_copy_never_gets_a_later_deadline() {
    let now = Instant::now();
    let context = CallContext::new(Cancel::new(), Some(now + LONG));
    let later = context.with_deadline(now + LONG * 10);
    assert!(later.remaining().expect("deadline") <= LONG);
    let earlier = context.with_deadline(now + SHORT);
    assert!(earlier.remaining().expect("deadline") <= SHORT);
}

#[test]
fn a_wait_ends_at_the_time_or_the_deadline() {
    let context = CallContext::new(Cancel::new(), None);
    let time = Instant::now() + SHORT;
    assert_eq!(kind(context.wait_until(time)), None);
    assert!(Instant::now() >= time);
    let bounded = context.with_deadline(Instant::now() + SHORT);
    assert_eq!(
        kind(bounded.wait_until(Instant::now() + LONG)),
        Some(FailureKind::TimedOut)
    );
}

#[test]
fn a_wait_ends_when_cancelled() {
    let cancel = Cancel::new();
    let context = CallContext::new(cancel.clone(), None);
    let started = Instant::now();
    let canceller = thread::spawn(move || {
        thread::sleep(SHORT);
        cancel.cancel();
    });
    assert_eq!(
        kind(context.wait_until(started + LONG)),
        Some(FailureKind::Cancelled)
    );
    assert!(started.elapsed() < LONG);
    canceller.join().expect("canceller");
}

#[test]
fn a_failure_shows_its_text_and_keeps_its_source_out_of_sight() {
    let source = std::io::Error::other("server said hello");
    let failure = Failure::new(FailureKind::ConnectionLost, "lost").with_source(source);
    assert_eq!(failure.to_string(), "lost");
    assert!(!format!("{failure:?}").contains("hello"));
    let under = failure.source().expect("source");
    assert_eq!(under.to_string(), "server said hello");
}
